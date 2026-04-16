# 04 — ARCHITECTURE

## Server Design, Client Architecture, TEE Integration & Data Flow

> Cross-reference: [03-PROTOCOL.md](03-PROTOCOL.md) for protocol details
> Cross-reference: [05-MOBILE.md](05-MOBILE.md) for platform-specific hardening
> Cross-reference: [06-IMPLEMENTATION.md](06-IMPLEMENTATION.md) for crate selection and build system

---

## Table of Contents

1. [System Architecture Overview](#1-system-architecture-overview)
2. [Client Architecture](#2-client-architecture)
3. [Server Architecture](#3-server-architecture)
4. [Data Flow](#4-data-flow)
5. [TEE Integration](#5-tee-integration)
6. [Database Design](#6-database-design)
7. [Push Notification Architecture](#7-push-notification-architecture)
8. [CDN & Attachment Storage](#8-cdn--attachment-storage)
9. [Network Topology](#9-network-topology)
10. [High Availability & Disaster Recovery](#10-high-availability--disaster-recovery)
11. [Monitoring & Observability](#11-monitoring--observability)

---

## 1. System Architecture Overview

### 1.1 High-Level Diagram

```
┌─────────────────────────────────────────────────────────────┐
│                    CLIENT DEVICES (GFE)                       │
│                                                             │
│  ┌─────────────────┐            ┌─────────────────┐        │
│  │  iOS (Swift)    │            │ Android (Kotlin) │        │
│  │  ┌───────────┐  │            │  ┌───────────┐  │        │
│  │  │ Rust Core │  │            │  │ Rust Core │  │        │
│  │  │ (UniFFI)  │  │            │  │ (UniFFI)  │  │        │
│  │  └───────────┘  │            │  └───────────┘  │        │
│  │  ┌───────────┐  │            │  ┌───────────┐  │        │
│  │  │ Secure    │  │            │  │ StrongBox │  │        │
│  │  │ Enclave   │  │            │  │ / TEE     │  │        │
│  │  └───────────┘  │            │  └───────────┘  │        │
│  └────────┬────────┘            └────────┬────────┘        │
└───────────┼──────────────────────────────┼─────────────────┘
            │         mTLS 1.3 (CNSA 2.0)  │
            └──────────────┬───────────────┘
                           │
┌──────────────────────────┼─────────────────────────────────┐
│                   SERVER INFRASTRUCTURE                      │
│                          │                                  │
│  ┌───────────────────────▼─────────────────────────────┐   │
│  │              LOAD BALANCER / TLS TERMINATION          │   │
│  └──────────┬─────────────────────────┬────────────────┘   │
│             │                         │                     │
│  ┌──────────▼──────────┐   ┌─────────▼──────────┐         │
│  │  API Gateway        │   │  WebSocket Gateway  │         │
│  │  (REST)             │   │  (Real-time)        │         │
│  └──────────┬──────────┘   └─────────┬──────────┘         │
│             │                         │                     │
│  ┌──────────▼─────────────────────────▼──────────────┐     │
│  │              MESSAGE ROUTER (TEE Enclave)          │     │
│  └──────────┬─────────────────────────┬──────────────┘     │
│             │                         │                     │
│  ┌──────────▼──────────┐   ┌─────────▼──────────┐         │
│  │  Message Queue      │   │  Prekey Store       │         │
│  │  (encrypted blobs)  │   │  (public keys)      │         │
│  └──────────┬──────────┘   └────���────┬──────────┘         │
│             │                         │                     │
│  ┌──────────▼─────────────────────────▼──────────────┐     │
│  │              DATABASE (Encrypted at rest)           │     │
│  └───────────────────────────────────────────────────┘     │
│                                                             │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐     │
│  │  Audit Log   │  │  CDN         │  │  SIEM        │     │
│  │  (append)    │  │  (blobs)     │  │  (export)    │     │
│  └──────────────┘  └──────────────┘  └──────────────┘     │
└─────────────────────────────────────────────────────────────┘
```

### 1.2 Design Principles

| Principle | Implementation |
|---|---|
| Minimal-knowledge server | Server has no access to plaintext content; see §3.4 for precise scope |
| Stateless services | API/WS gateways are stateless; state in database |
| Horizontal scaling | All services scale independently |
| Defense in depth | mTLS + E2EE + TEE + encrypted-at-rest + audit |
| Fail-secure | On error, deny access; never expose plaintext |
| Minimal authority | Each service has least-privilege DB access |

---

## 2. Client Architecture

### 2.1 Layer Diagram

```
┌─────────────────────────────────────────┐
│            UI LAYER                      │
│  Swift (iOS) / Kotlin (Android)         │
│  Conversations, threads, settings       │
├─────────────────────────────────────────┤
│         PLATFORM LAYER                   │
│  CAC/PIV, biometrics, keychain,         │
│  push notifications, MDM policy         │
├─────────────────────────────────────────┤
│         BRIDGE (UniFFI)                  │
│  Auto-generated Swift/Kotlin bindings   │
├─────────────────────────────────────────┤
│         RUST CORE                        │
│  ┌─────────────────────────────────┐    │
│  │ dow-tsm-crypto (FIPS module)    │    │
│  │ AES, SHA, HKDF, ECDH, ML-KEM,  │    │
│  │ ML-DSA, SLH-DSA, DRBG          │    │
│  ├─────────────────────────────────┤    │
│  │ dow-tsm-protocol               │    │
│  │ X3DH, Ratchet, Sealed Sender   │    │
│  ├─────────────────────────────────┤    │
│  │ dow-tsm-store                  │    │
│  │ Messages, sessions, keys       │    │
│  │ (see §6.2 for encryption)      │    │
│  ├─────────────────────────────────┤    │
│  │ dow-tsm-net                    │    │
│  │ mTLS, WebSocket, REST, queue   │    │
│  └─────────────────────────────────┘    │
└─────────────────────────────────────────┘
```

### 2.2 Crate Structure

```
dow-tsm/
├── crates/
│   ├── dow-tsm-crypto/        # FIPS 140-3 module boundary
│   │   └── src/ { aes, sha, hkdf, hmac, ecdh, ecdsa,
│   │             ml_kem, ml_dsa, slh_dsa, drbg,
│   │             hybrid_kem, zeroize, self_test, lib }
│   ├── dow-tsm-protocol/      # Protocol implementation
│   │   └── src/ { x3dh, ratchet, sealed, wire, session,
│   │             group, prekey, lib }
│   ├── dow-tsm-store/         # Encrypted local storage
│   │   └── src/ { db, messages, sessions, keys, contacts, lib }
│   ├── dow-tsm-net/           # Network layer
│   │   └── src/ { tls, ws, api, queue, lib }
│   ├── dow-tsm-core/          # Orchestration
│   │   └── src/ { account, messaging, contacts, groups, sync, lib }
│   └── dow-tsm-ffi/           # UniFFI bindings
│       └── src/ { lib, dow_tsm.udl }
├── ios/                        # Swift iOS app
│   └── DoWTSM/ { App, Views, ViewModels, Services/ }
├── android/                    # Kotlin Android app
│   └── app/src/main/kotlin/
├── server/
│   └── dow-tsm-server/        # Rust server (Tokio)
│       └── src/ { main, api/, ws/, router/, store/, audit/, auth/ }
├── Cargo.toml                  # Workspace root
└── deny.toml                   # cargo-deny config
```

### 2.3 Send Message Data Flow

```
User taps Send → UI Layer
    → UniFFI bridge → dow-tsm-core::messaging::send()
        → Look up session (dow-tsm-store)
        → If no session: fetch prekeys (dow-tsm-net) → X3DH (dow-tsm-protocol)
        → Encrypt (dow-tsm-protocol::ratchet → dow-tsm-crypto::aes)
        → Seal sender (dow-tsm-protocol::sealed → dow-tsm-crypto::hybrid_kem)
        → Encode envelope (dow-tsm-protocol::wire)
        → Send via WebSocket or queue offline (dow-tsm-net)
        → Store locally (dow-tsm-store)
        → Update session state
```

### 2.4 Receive Message Data Flow

```
WebSocket receives envelope → dow-tsm-net::ws
    → dow-tsm-core::messaging::receive()
        → Parse envelope (dow-tsm-protocol::wire)
        → If PREKEY_MESSAGE: X3DH respond (dow-tsm-protocol::x3dh)
        → Unseal sender (dow-tsm-protocol::sealed)
        → Verify sender certificate
        → Decrypt ratchet message (dow-tsm-protocol::ratchet)
        → Store message (dow-tsm-store)
        → Update session state
        → Send delivery receipt
        → Notify UI via callback
```

---

## 3. Server Architecture

### 3.1 Service Components

| Service | Responsibility | Scaling |
|---|---|---|
| **API Gateway** | REST: registration, prekeys, attachments, certs | Horizontal |
| **WebSocket Gateway** | Real-time delivery, typing, presence | Horizontal (sticky) |
| **Message Router** | Route envelopes to recipient queues | Horizontal |
| **Prekey Service** | Store/serve prekey bundles; OPK inventory | Horizontal |
| **Auth Service** | CAC/PIV validation, sender cert issuance | Horizontal |
| **Audit Service** | Append-only log, SIEM export | Vertical (write-heavy) |
| **CDN Service** | Encrypted attachment storage | Horizontal + object store |

### 3.2 API Endpoints

```
POST   /v1/accounts/register              # Register device (CAC auth)
DELETE /v1/accounts/device                 # Deregister device

PUT    /v1/keys/prekeys                    # Upload prekey bundle
GET    /v1/keys/prekeys/{recipient_id}     # Fetch recipient prekeys
GET    /v1/keys/prekeys/count              # Check OPK count

POST   /v1/messages/send                   # Send (REST fallback)
GET    /v1/messages/pending                # Fetch queued messages

POST   /v1/attachments/upload              # Upload encrypted attachment
GET    /v1/attachments/{id}                # Download attachment

POST   /v1/certs/sender                    # Request sender certificate
GET    /v1/certs/server-key                # Server signing public key

GET    /v1/directory/lookup                # User lookup by CAC DN
POST   /v1/directory/batch                 # Batch lookup

GET    /v1/health                          # Health check
GET    /v1/health/ready                    # Readiness probe
```

### 3.3 WebSocket Protocol

```
Connection: wss://server/v1/ws (mTLS 1.3)

Client → Server:
    { "type": "send",   "envelope": "<base64>" }
    { "type": "ack",    "message_id": "<uuid>" }
    { "type": "typing", "recipient": "<id>", "action": "started|stopped" }

Server → Client:
    { "type": "message",    "envelope": "<base64>" }
    { "type": "receipt",    "message_id": "<uuid>", "status": "delivered" }
    { "type": "typing",     "sender": "<id>", "action": "started|stopped" }
    { "type": "prekey_low", "remaining": <count> }
```

### 3.4 Server Knowledge Model

> **Terminology**: We use "minimal-knowledge" rather than "zero-knowledge"
> because the server necessarily learns some metadata for routing and
> operations. The goal is to minimize what the server can observe.

| Data | Server Sees | Server Cannot See |
|---|---|---|
| Message content | Encrypted blob | Plaintext |
| Sender identity | Sealed envelope | Who sent it (sealed sender) |
| Recipient | ID hash (for routing) | Real name (but can correlate with account DB) |
| Attachments | Encrypted blob + size | File content, filename |
| Group membership | Fan-out pattern (N msgs from 1 sender) | Group name, explicit member list |
| Contact lists | Prekey fetch patterns | Full contact list |
| Timing | Message timestamps, online/offline transitions | — |
| Device info | Device IDs, push tokens (encrypted), last active | — |
| Prekey access | Who fetches whose prekeys (new session signal) | — |

**Acknowledged server-observable metadata:**
- Recipient identity hashes (required for routing)
- Message timing and frequency patterns
- Online/offline status transitions
- Prekey fetch patterns (reveals who initiates sessions with whom)
- Group fan-out patterns (reveals approximate group size)
- Push notification events (reveals message arrival to offline users)

**Mitigations**: TEE processing (§5.2), sealed sender (03-PROTOCOL §5),
traffic padding (03-PROTOCOL §12), encrypted push tokens (§7.3).
Future: PIR for prekey/message retrieval (03-PROTOCOL §12.3).

---

## 4. Data Flow

### 4.1 Registration Flow

```
Client                         Server                    DoD PKI
  │ Insert CAC, enter PIN        │                         │
  │ Generate IK (ML-DSA-87)      │                         │
  │ Generate IK_ecdh (P-384)     │                         │
  │ Generate IK_kem (ML-KEM-1024)│                         │
  │ Sign with CAC private key    │                         │
  │                              │                         │
  │ POST /register ─────────────▶│                         │
  │ {ik_pub, cac_cert, sigs}     │ Validate cert ─────────▶│
  │                              │◀──── OCSP: valid ───────│
  │                              │ Verify sigs, store ID   │
  │◀──── 201 {device_id} ───────│                         │
  │                              │                         │
  │ Generate SPK + 100 OPKs      │                         │
  │ PUT /keys/prekeys ──────────▶│ Store prekeys           │
  │◀──── 200 OK ────────────────│                         │
```

### 4.2 Message Delivery Flow

```
Alice                          Server                         Bob
  │ Encrypt (Ratchet)            │                              │
  │ Seal sender                  │                              │
  │ WS: send envelope ─────────▶│                              │
  │                              │ Validate format (no decrypt) │
  │                              │ Route to Bob's queue         │
  │                              │                              │
  │                              │ If online: WS push ─────────▶│
  │                              │ If offline: queue (72h TTL)  │
  │                              │                              │
  │                              │◀──── WS: ack ───────────────│
  │◀──── delivery receipt ──────│                              │
  │                              │                              │
  │                              │    Bob: unseal → decrypt     │
```

---

## 5. TEE Integration

### 5.1 Client-Side TEE

#### iOS: Secure Enclave

- **Limitation**: SE only supports P-256 natively, not P-384 or PQ algorithms
- **Solution**: Store a SE-protected AES-256 wrapping key; use it to wrap all
  non-P-256 keys stored in the keychain

```
SE-AES-256 Key (non-extractable, in Secure Enclave)
    └── Wraps: IK_sign (ML-DSA-87) in keychain
    └── Wraps: IK_ecdh (P-384) in keychain
    └── Wraps: IK_kem  (ML-KEM-1024) in keychain
    └── Wraps: SPK keys in keychain
    └── Wraps: DB encryption key in keychain
```

- Biometric gate via `LAContext` + `kSecAccessControlBiometryCurrentSet`
- Device attestation via `DCAppAttestService`

#### Android: StrongBox / TEE

- `AndroidKeyStore` with `setIsStrongBoxBacked(true)` (fallback to TEE)
- Same wrapping pattern: HW-backed AES key wraps PQ keys
- `BiometricPrompt` for key access gating
- `KeyAttestation` for device integrity proof

### 5.2 Server-Side TEE

**Primary target: AWS Nitro Enclaves** (for GovCloud/C2S deployments).
Alternative: Azure Confidential Computing (ACC) for Azure Gov regions.
Intel SGX is **not** a target — limited memory (EPC) and attestation
complexity make it unsuitable for high-throughput message routing.

| Component | Technology | Purpose |
|---|---|---|
| Message Router | AWS Nitro Enclaves (primary) | Route without exposing metadata to host OS |
| Auth Service | AWS Nitro Enclaves (primary) | CAC validation + sender cert signing in enclave |
| TLS Termination | **Inside Nitro Enclave** | TLS private key never on host; see §5.3 |

> **TEE property differences:**
> - **Nitro Enclaves**: Full VM isolation; no persistent storage; no external
>   networking (vsock only); attestation via PCR measurements. Best for
>   stateless processing (routing, auth).
> - **Azure Confidential VMs (SEV-SNP)**: Full VM encryption; attestation via
>   AMD SEV-SNP report. Suitable for stateful workloads if Azure Gov is target.
> - **SGX (not used)**: Limited EPC memory (~256MB), side-channel history,
>   complex SDK. Not recommended for this workload.

Remote attestation proves enclave code integrity to clients. Clients verify
attestation documents before trusting server-issued sender certificates.

### 5.3 TLS Termination Architecture

The load balancer in §1.1 performs **TCP pass-through only** (L4), NOT TLS
termination. TLS is terminated **inside the Nitro Enclave**:

```
Client ──── TLS 1.3 (encrypted) ────▶ LB (TCP L4 pass-through)
                                          │
                                          │ TCP forwarding (still encrypted)
                                          ▼
                                     Nitro Enclave
                                     ├── TLS termination (private key inside)
                                     ├── mTLS client cert validation
                                     └── Plaintext processing (routing only)
```

This ensures the TLS private key and any decrypted transport-layer data
never exist on the host OS. The host only sees encrypted TCP streams.

---

## 6. Database Design

### 6.1 Server Database (PostgreSQL)

```sql
CREATE TABLE accounts (
    id              UUID PRIMARY KEY,
    ik_sign_public  BYTEA NOT NULL,       -- ML-DSA-87 pub (2592 B)
    ik_ecdh_public  BYTEA NOT NULL,       -- P-384 pub (49 B)
    ik_kem_public   BYTEA NOT NULL,       -- ML-KEM-1024 ek (1568 B)
    cac_subject_dn  TEXT NOT NULL UNIQUE,
    cac_cert_hash   BYTEA NOT NULL,
    registered_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE devices (
    id              UUID PRIMARY KEY,
    account_id      UUID NOT NULL REFERENCES accounts(id),
    push_token      BYTEA,                -- Encrypted
    registered_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_active     TIMESTAMPTZ
);

CREATE TABLE signed_prekeys (
    id              SERIAL PRIMARY KEY,
    device_id       UUID NOT NULL REFERENCES devices(id),
    spk_ecdh_public BYTEA NOT NULL,       -- 49 B
    spk_kem_public  BYTEA NOT NULL,       -- 1568 B
    signature       BYTEA NOT NULL,       -- 4627 B
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at      TIMESTAMPTZ NOT NULL
);

CREATE TABLE one_time_prekeys (
    id              SERIAL PRIMARY KEY,
    device_id       UUID NOT NULL REFERENCES devices(id),
    opk_id          INTEGER NOT NULL,
    opk_ecdh_public BYTEA NOT NULL,       -- 49 B
    opk_kem_public  BYTEA NOT NULL,       -- 1568 B
    consumed        BOOLEAN DEFAULT FALSE,
    UNIQUE(device_id, opk_id)
);

CREATE TABLE message_queue (
    id              UUID PRIMARY KEY,
    recipient_id    UUID NOT NULL REFERENCES devices(id),
    envelope        BYTEA NOT NULL,       -- Encrypted envelope
    queued_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at      TIMESTAMPTZ NOT NULL, -- 72h TTL
    delivered       BOOLEAN DEFAULT FALSE
);

CREATE TABLE audit_log (
    id              BIGSERIAL PRIMARY KEY,
    event_type      TEXT NOT NULL,
    actor_id        UUID,
    event_data      JSONB NOT NULL,
    timestamp       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    previous_hash   BYTEA NOT NULL,       -- Chain integrity
    entry_hash      BYTEA NOT NULL
);
```

### 6.2 Client Database

**Encryption strategy**: The client database uses a two-layer approach:

1. **Database engine**: SQLite (unmodified) for storage
2. **Encryption layer**: `dow-tsm-store` implements page-level encryption
   using **AES-256-GCM** from the `dow-tsm-crypto` FIPS module, NOT SQLCipher

> **Why not SQLCipher**: SQLCipher uses AES-256-CBC (not GCM) with PBKDF2 for
> key derivation. This falls outside our FIPS 140-3 module boundary and does
> not meet CNSA 2.0 requirements (which mandate AES-256-GCM). By implementing
> page-level encryption within `dow-tsm-crypto`, all local storage encryption
> uses the same validated cryptographic module as the protocol layer.

**Key derivation for DB encryption:**
```
db_key = HKDF-SHA-384(
    IKM  = platform_keychain_key (SE/StrongBox-wrapped),
    salt = device_unique_salt (stored in keychain),
    info = "dow-tsm-storage-v1",
    L    = 32                    // AES-256 key
)
```

```sql
-- Entire DB encrypted with AES-256-GCM via dow-tsm-crypto
-- Key derived from platform keychain via HKDF-SHA-384

CREATE TABLE messages (
    id              TEXT PRIMARY KEY,
    conversation_id TEXT NOT NULL,
    sender_ik_hash  BLOB NOT NULL,
    content_type    INTEGER NOT NULL,
    content         BLOB NOT NULL,
    timestamp       INTEGER NOT NULL,
    status          INTEGER NOT NULL,     -- Sent/Delivered/Read/Failed
    expires_at      INTEGER
);

CREATE TABLE sessions (
    id              TEXT PRIMARY KEY,
    peer_ik_hash    BLOB NOT NULL,
    state           BLOB NOT NULL,        -- Serialized ratchet state
    last_activity   INTEGER NOT NULL
);

CREATE TABLE skipped_keys (
    ratchet_pub     BLOB NOT NULL,
    message_number  INTEGER NOT NULL,
    message_key     BLOB NOT NULL,
    expires_at      INTEGER NOT NULL,     -- 7 day TTL
    PRIMARY KEY (ratchet_pub, message_number)
);
```

---

## 7. Push Notification Architecture

### 7.1 Design: Silent Push, Zero Content

Push notifications **never** contain message content or metadata:

```
iOS (APNs):
{
    "aps": {
        "content-available": 1    // Silent push — wake app
    }
    // NO alert, NO body, NO title
}

Android (FCM):
{
    "data": {
        "signal": "new_message"   // Opaque wake signal
    }
    // NO notification payload
}
```

### 7.2 Flow

```
1. Server receives message for offline recipient
2. Server stores in message queue
3. Server sends silent push via APNs/FCM
4. Device wakes, establishes mTLS WebSocket
5. Device fetches pending messages over encrypted channel
6. Device decrypts and displays notification locally
```

### 7.3 Push Token Protection

Push tokens are encrypted before storage on server:

```
encrypted_token = AES-256-GCM(
    key   = server_push_key (HSM-protected),
    nonce = random,
    pt    = push_token,
    ad    = device_id
)
```

**HSM Key Lifecycle for `server_push_key`:**

| Property | Value |
|---|---|
| Generation | Inside FIPS 140-2 Level 3 HSM (AWS CloudHSM or equivalent) |
| Storage | Non-extractable; HSM-resident only |
| Access | Nitro Enclave via vsock → HSM API; host OS cannot access |
| Rotation | Every 90 days; old key retained for 30 days to decrypt existing tokens |
| Rotation process | Generate new key in HSM → re-encrypt all tokens in batch → delete old key |
| Compromise recovery | Revoke HSM key → generate new key → force all clients to re-register push tokens → invalidate old tokens |
| Backup | HSM cluster replication (same classification network); no plaintext export |
| Audit | All HSM operations logged to tamper-evident audit log |

---

## 8. CDN & Attachment Storage

### 8.1 Upload Flow

```
1. Client generates random AES-256 key + nonce
2. Client encrypts file: AES-256-GCM(key, nonce, file, ad=content_type)
3. Client uploads encrypted blob to CDN endpoint (mTLS)
4. Server returns cdn_id (UUID)
5. Client includes AttachmentPointer in ratchet-encrypted message:
   { cdn_id, key, nonce, digest, content_type, size }
6. Recipient fetches blob from CDN, decrypts with key from message
```

### 8.2 Storage Properties

| Property | Value |
|---|---|
| Max file size | 100 MB |
| Retention | 30 days (configurable) |
| Encryption | Client-side AES-256-GCM (server has no key) |
| Deduplication | None (encrypted blobs are unique) |
| Access control | cdn_id is unguessable UUID; mTLS required |

---

## 9. Network Topology

### 9.1 Deployment Networks

| Network | Classification | Connectivity | Deployment |
|---|---|---|---|
| **NIPR** | Unclassified | Internet-accessible | Development, testing |
| **SIPR** | SECRET | Isolated DoD network | SECRET deployment |
| **JWICS** | TS/SCI | Isolated IC network | Primary TS/SCI deployment |

Each network has an **independent server deployment** — no cross-network bridges.

### 9.2 Network Architecture

```
┌─────────────────────────────────────────┐
│              JWICS Enclave               │
│                                         │
│  ┌─────────┐  ┌─────────┐  ┌────────┐  │
│  │ LB (HA) │──│ App x3  │──│ DB (HA)│  │
│  └─────────┘  └─────────┘  └────────┘  │
│  ┌─────────┐  ┌─────────┐              │
│  │ CDN     │  │ SIEM    │              │
│  └─────────┘  └─────────┘              │
│                                         │
│  All traffic within enclave boundary    │
│  No egress to lower classification      │
└─────────────────────────────────────────┘
```

---

## 10. High Availability & Disaster Recovery

### 10.1 HA Architecture

| Component | HA Strategy | RPO | RTO |
|---|---|---|---|
| API Gateway | 3+ instances, load balanced | 0 (stateless) | < 30s |
| WebSocket Gateway | 3+ instances, sticky sessions | 0 (reconnect) | < 30s |
| Message Router | 3+ instances | 0 (stateless) | < 30s |
| Database | Primary + synchronous replica | 0 | < 60s (auto-failover) |
| Message Queue | Replicated across DB nodes | 0 | < 60s |
| Audit Log | Synchronous replication | 0 | < 60s |
| CDN / Object Store | Multi-AZ replication | 0 | < 30s |

### 10.2 Backup Strategy

| Data | Backup Frequency | Retention | Encryption |
|---|---|---|---|
| Account data | Continuous replication | 90 days | AES-256-GCM at rest |
| Prekeys | Not backed up (regenerated) | N/A | N/A |
| Message queue | Not backed up (ephemeral, 72h TTL) | N/A | N/A |
| Audit log | Daily snapshot + continuous WAL | 7 years | AES-256-GCM |
| Attachments | Multi-AZ replication | 30 days | Client-encrypted |

### 10.3 Disaster Recovery

- **Active-active** for stateless services (API, WS, Router) across availability
  zones — consistent with §10.1 multi-instance load-balanced design
- **Active-passive** for the database layer only — single primary with synchronous
  replica; automatic failover via Patroni (RPO=0, RTO < 60s)
- **Stateless services**: Auto-scaling group replaces failed instances across AZs;
  no failover needed (all instances are active)
- **Client resilience**: Offline queue (72h); automatic reconnection with
  exponential backoff; session state persisted locally

> **Clarification**: "Active-active" applies to stateless application services
> (horizontally scaled, all serving traffic). "Active-passive" applies only to
> the PostgreSQL primary/replica pair, where only one node accepts writes.

---

## 11. Monitoring & Observability

### 11.1 Metrics

| Category | Metrics | Tool |
|---|---|---|
| **Infrastructure** | CPU, memory, disk, network | Prometheus + Grafana |
| **Application** | Request latency, error rates, WebSocket connections | Prometheus |
| **Security** | Failed auth attempts, cert validation failures, anomalies | SIEM |
| **Business** | Active users, messages/sec, prekey inventory | Custom dashboards |
| **Crypto** | Self-test results, key rotation events, DRBG reseeds | Audit log |

### 11.2 Alerting

| Alert | Condition | Severity | Response |
|---|---|---|---|
| High error rate | > 1% 5xx responses (5 min window) | P1 | Page on-call |
| Auth failures spike | > 10 failed auths/min from single IP | P2 | Block IP; investigate |
| Prekey depletion | Any device < 5 OPKs remaining | P3 | Push notification to device |
| Self-test failure | Any FIPS self-test fails | P0 | Immediate: isolate module |
| DB replication lag | > 1 second | P2 | Investigate; prepare failover |
| Certificate expiry | Server cert < 30 days | P2 | Auto-renew; alert if fails |
| Disk usage | > 80% | P3 | Scale storage |
| Queue depth | > 10,000 undelivered messages | P2 | Investigate delivery issues |

### 11.3 Logging

All logs follow structured JSON format. **No plaintext message content or key
material in any log level.**

```json
{
    "timestamp": "2025-07-11T12:00:00Z",
    "level": "INFO",
    "service": "message-router",
    "event": "message_routed",
    "recipient_hash": "a1b2c3...",
    "envelope_size": 2048,
    "latency_ms": 3,
    "trace_id": "uuid"
}
```

---

*End of 04-ARCHITECTURE.md — Continue to [05-MOBILE.md](05-MOBILE.md)*