# 03 — PROTOCOL

## Wire Format, X3DH, Double Ratchet, Sealed Sender & State Machines

> Cross-reference: [02-CRYPTOGRAPHY.md](02-CRYPTOGRAPHY.md) for primitive details and KDF chains
> Cross-reference: [04-ARCHITECTURE.md](04-ARCHITECTURE.md) for server relay behavior

---

## Table of Contents

1. [Protocol Overview](#1-protocol-overview)
2. [X3DH — Extended Triple Diffie-Hellman (Post-Quantum)](#2-x3dh--extended-triple-diffie-hellman-post-quantum)
3. [Double Ratchet Protocol](#3-double-ratchet-protocol)
4. [Wire Format](#4-wire-format)
5. [Sealed Sender](#5-sealed-sender)
6. [Group Messaging Protocol](#6-group-messaging-protocol)
7. [Message Types](#7-message-types)
8. [Session Management](#8-session-management)
9. [Error Handling & Recovery](#9-error-handling--recovery)
10. [Protocol State Machines](#10-protocol-state-machines)
11. [Anti-Replay & Ordering](#11-anti-replay--ordering)
12. [Traffic Analysis Mitigations](#12-traffic-analysis-mitigations)

---

## 1. Protocol Overview

### 1.1 Protocol Stack

```
┌──────────────────────────────────────────────┐
│  Application Layer                            │
│  Message types, UI events, file attachments  │
├──────────────────────────────────────────────┤
│  Session Layer                                │
│  Double Ratchet, message encrypt/decrypt     │
├──────────────────────────────────────────────┤
│  Key Agreement Layer                          │
│  X3DH (PQ-enhanced), prekey management       │
├──────────────────────────────────────────────┤
│  Sealed Sender Layer                          │
│  Sender identity encryption, metadata hiding │
├──────────────────────────────────────────────┤
│  Envelope Layer                               │
│  Wire format, framing, versioning            │
├──────────────────────────────────────────────┤
│  Transport Layer                              │
│  mTLS 1.3 (CNSA 2.0 cipher suites)          │
├──────────────────────────────────────────────┤
│  Network Layer                                │
│  TCP/IP (NIPR, SIPR, or JWICS)              │
└───────────────���──────────────────────────────┘
```

### 1.2 Protocol Properties

| Property | Guarantee | Mechanism |
|---|---|---|
| **Confidentiality** | Messages readable only by sender and recipient | AES-256-GCM with per-message keys |
| **Forward Secrecy** | Compromise of long-term keys doesn't reveal past messages | DH ratchet + symmetric ratchet |
| **Break-in Recovery** | Compromise of session state is healed after one DH round-trip | DH ratchet with fresh key pairs |
| **Authentication** | Messages provably from claimed sender | IK signature chain + X3DH transcript |
| **Deniability** | Limited — CAC binding reduces deniability by design | Acceptable trade-off for audit requirements |
| **Post-Quantum Security** | Resistant to CRQC "harvest now, decrypt later" | Hybrid ML-KEM-1024 ⊕ ECDH-P384 |
| **Metadata Protection** | Server cannot see sender identity | Sealed sender envelope |
| **Replay Protection** | Duplicate messages detected and rejected | Message counters + ratchet state |
| **Ordering** | Out-of-order delivery handled gracefully | Skipped message key cache |

### 1.3 Deniability Note

Unlike Signal, this system **intentionally reduces deniability**:

- All identity keys are bound to CAC/PIV certificates (non-repudiation)
- Audit logs record message relay events
- This is a **feature** for government use — accountability is required

The protocol still provides **cryptographic deniability** at the session level
(no MAC on messages that a third party can verify), but the operational context
(CAC binding, audit logs) means deniability is not a practical property.

**Residual deniability analysis:**
- **What remains**: Session keys are derived from ephemeral DH + KEM; a third
  party cannot prove a specific message was sent by a specific user using only
  the cryptographic transcript (no non-repudiable signatures on messages).
- **What is lost**: CAC-signed identity keys create a verifiable binding between
  a real-world identity and the IK. Audit logs record relay events with
  timestamps. Sender certificates (§5.2) are server-signed attestations.
- **Formal property**: The protocol provides *offline deniability* (no
  transferable proof to a third party who was not a session participant) but
  NOT *online deniability* (the server and recipient can prove participation
  via audit logs and CAC binding).
- **Acceptable for use case**: Government messaging requires accountability;
  full deniability would conflict with audit and compliance requirements.

---

## 2. X3DH — Extended Triple Diffie-Hellman (Post-Quantum)

### 2.1 Overview

X3DH enables asynchronous session establishment — Alice can initiate a session
with Bob even when Bob is offline, using Bob's prekey bundle stored on the server.

Our X3DH variant extends the original Signal X3DH with:
- ECDH P-384 instead of X25519
- Hybrid KEM (ML-KEM-1024 ⊕ ECDH-P384) for post-quantum security
- ML-DSA-87 signatures instead of Ed25519
- SHA-384 / HKDF-SHA-384 instead of SHA-256

### 2.2 Prekey Bundle Retrieval

```
Alice                          Server                          Bob
  │                              │                              │
  │  1. Request Bob's prekeys    │                              │
  │─────────────────────────────▶│                              │
  │                              │                              │
  │  2. PreKeyBundle {           │                              │
  │     IK_B_sign (ML-DSA-87)   │                              │
  │     IK_B_ecdh (P-384)       │                              │
  │     IK_B_kem  (ML-KEM-1024) │  (identity KEM key)          │
  │     IK_B_kem_sig (ML-DSA)   │  (IK_sign over IK_kem.ek)   │
  │     SPK_B (P-384 + ML-KEM)  │                              │
  │     SPK_B_sig (ML-DSA-87)   │                              │
  │     OPK_B (P-384 + ML-KEM)  │  (if available)              │
  │     CAC_B_cert (X.509)      │                              │
  │  }                           │                              │
  │◀─────────────────────────────│                              │
  │                              │                              │
```

### 2.3 Initiator (Alice) Processing

```
Function: X3DH_Initiate(alice_state, bob_bundle)
──────────────────────────────────────────────────

// Step 1: Validate Bob's bundle
1. Verify bob_bundle.CAC_cert chains to DoD Root CA
2. Verify bob_bundle.CAC_cert is not revoked (OCSP)
3. Verify bob_bundle.IK_B_ecdh is signed by bob_bundle.IK_B_sign
4. Verify bob_bundle.SPK_B_sig over (SPK_B_ecdh || SPK_B_kem || timestamp)
   using bob_bundle.IK_B_sign
5. Verify SPK_B timestamp is within acceptable window (< 30 days)
6. If any verification fails → ABORT, report error

// Step 2: Generate ephemeral key pair
7. EK_A = ECDH-P384.GenerateKeyPair()

// Step 3: Compute DH outputs
8.  DH1 = ECDH(alice_state.IK_A_ecdh.secret, bob_bundle.SPK_B_ecdh)
9.  DH2 = ECDH(EK_A.secret, bob_bundle.IK_B_ecdh)
10. DH3 = ECDH(EK_A.secret, bob_bundle.SPK_B_ecdh)

// Step 4: KEM encapsulations
11. (KEM1_ct, KEM1_ss) = HybridKEM.Encapsulate(
        bob_bundle.SPK_B_ecdh, bob_bundle.SPK_B_kem)

// Step 5: OPK (if available)
12. If bob_bundle.OPK_B is present:
        DH4 = ECDH(EK_A.secret, bob_bundle.OPK_B_ecdh)
        (KEM2_ct, KEM2_ss) = HybridKEM.Encapsulate(
            bob_bundle.OPK_B_ecdh, bob_bundle.OPK_B_kem)
        combined = DH1 || DH2 || DH3 || DH4 || KEM1_ss || KEM2_ss
        info_label = "dow-tsm-x3dh-v1"
    Else:
        combined = DH1 || DH2 || DH3 || KEM1_ss
        info_label = "dow-tsm-x3dh-no-opk-v1"

// Step 6: Derive master secret (identity-binding salt)
13. transcript = IK_A_sign.public || IK_B_sign.public
              || EK_A.public || SPK_B_ecdh.public || SPK_B_kem.ek
              || KEM1_ct || KEM2_ct (if OPK used)
              || OPK_B_ecdh.public || OPK_B_kem.ek (if OPK used)
    x3dh_salt = SHA-384(transcript)
14. master_secret = HKDF-SHA-384(
        IKM  = combined,
        salt = x3dh_salt,
        info = info_label,
        L    = 48
    )

// Step 7: Initialize Double Ratchet
14. (RK, CKs) = KDF_RK(master_secret, DH3)
15. state = {
        RK, CKs, CKr: None,
        DHs: EK_A, DHr: bob_bundle.SPK_B_ecdh,
        Ns: 0, Nr: 0, PN: 0, MKSKIPPED: {}
    }

// Step 8: Build initial message
16. initial_message = X3DHHeader {
        IK_A_sign_public, IK_A_ecdh_public, EK_A_public,
        OPK_B_id, SPK_B_id, KEM1_ct, KEM2_ct
    }

17. Zeroize(DH1, DH2, DH3, DH4, KEM1_ss, KEM2_ss, combined, master_secret)
18. Return (state, initial_message)
```

### 2.4 Responder (Bob) Processing

```
Function: X3DH_Respond(bob_state, x3dh_header, first_message)
──────────────────────────────────────────────────────────────

// Step 1: Validate Alice's identity
1. Verify x3dh_header.IK_A_sign_public is registered on server
2. Verify Alice's CAC certificate chain
3. Verify IK_A_ecdh_public is signed by IK_A_sign_public

// Step 2: Look up prekeys
4. SPK_B = bob_state.signed_prekeys[x3dh_header.SPK_B_id]
5. If OPK_B_id present:
       OPK_B = bob_state.one_time_prekeys.remove(x3dh_header.OPK_B_id)
       If OPK_B is None → ABORT (replay or consumed)

// Step 3: Compute DH outputs (mirror of Alice)
6. DH1 = ECDH(SPK_B.ecdh.secret, x3dh_header.IK_A_ecdh_public)
7. DH2 = ECDH(bob_state.IK_B_ecdh.secret, x3dh_header.EK_A_public)
8. DH3 = ECDH(SPK_B.ecdh.secret, x3dh_header.EK_A_public)

// Step 4: KEM decapsulations
9. KEM1_ss = HybridKEM.Decapsulate(SPK_B, x3dh_header.KEM1_ct)

// Step 5: OPK
10. If OPK_B present:
        DH4 = ECDH(OPK_B.ecdh.secret, x3dh_header.EK_A_public)
        KEM2_ss = HybridKEM.Decapsulate(OPK_B, x3dh_header.KEM2_ct)
        combined = DH1 || DH2 || DH3 || DH4 || KEM1_ss || KEM2_ss
        info_label = "dow-tsm-x3dh-v1"
        Zeroize(OPK_B)
    Else:
        combined = DH1 || DH2 || DH3 || KEM1_ss
        info_label = "dow-tsm-x3dh-no-opk-v1"

// Step 6: Derive master secret (identity-binding salt — mirrors Alice)
11. transcript = x3dh_header.IK_A_sign_public || bob_state.IK_B_sign.public
              || x3dh_header.EK_A_public || SPK_B.ecdh.public || SPK_B.kem.ek
              || x3dh_header.KEM1_ct || x3dh_header.KEM2_ct (if OPK used)
              || OPK_B.ecdh.public || OPK_B.kem.ek (if OPK used)
    x3dh_salt = SHA-384(transcript)
12. master_secret = HKDF-SHA-384(
        IKM = combined, salt = x3dh_salt, info = info_label, L = 48)

// Step 7: Initialize Double Ratchet
12. (RK, CKr) = KDF_RK(master_secret, DH3)
13. state = {
        RK, CKs: None, CKr,
        DHs: SPK_B, DHr: x3dh_header.EK_A_public,
        Ns: 0, Nr: 0, PN: 0, MKSKIPPED: {}
    }

14. plaintext = Decrypt(state, first_message)
15. Zeroize all intermediates
16. Return (state, plaintext)
```

### 2.5 X3DH Security Properties

| Property | Mechanism |
|---|---|
| Mutual authentication | DH1 uses both parties' identity keys; verified via CAC chain |
| Forward secrecy | Ephemeral EK_A zeroized after X3DH; OPK is single-use |
| Post-quantum protection | KEM1/KEM2 provide PQ security via ML-KEM-1024 |
| Replay protection | OPK consumed and deleted; replayed X3DH fails |
| Offline initiation | Bob's prekeys on server enable async session setup |
| Transcript binding | Identity-binding salt commits master secret to full exchange transcript |
| Unknown key-share prevention | Salt includes both IK_A and IK_B; prevents misbinding attacks |

> **Transcript binding**: The X3DH salt (§2.3 step 13) is computed as
> `SHA-384(IK_A || IK_B || EK_A || SPK_B || KEM_cts || OPK_B)`, which binds
> the derived master secret to the complete exchange transcript. Both parties
> independently compute the same salt, ensuring they agree on all session
> parameters. This prevents unknown key-share attacks where an adversary
> tricks two parties into deriving the same key with different beliefs about
> the session context.

---

## 3. Double Ratchet Protocol

See [02-CRYPTOGRAPHY.md](02-CRYPTOGRAPHY.md) §5 for the complete key schedule.

### 3.1 Ratchet Lifecycle

```
Session Init (X3DH)
    │
    ▼
┌─────────────┐     Alice sends message      ┌─────────────┐
│ Symmetric   │────────────────────────────▶  │ Symmetric   │
│ Ratchet     │  (CKs advances, MK derived)   │ Ratchet     │
│ (Sending)   │                                │ (Receiving) │
└─────────────┘                                └─────────────┘
    │                                              │
    │  Bob replies (new DH ratchet public key)     │
    │◀─────────────────────────────────────────────│
    ▼                                              ▼
┌─────────────┐                                ┌─────────────┐
│ DH Ratchet  │  New ECDH+KEM key pair         │ DH Ratchet  │
│ Step        │  New RK, new chain keys        │ Step        │
└─────────────┘                                └─────────────┘
```

### 3.2 DH Ratchet Key Pair

Each DH ratchet step generates a **hybrid key pair**:

```
RatchetKeyPair {
    ecdh: ECDH-P384 key pair,
    kem:  ML-KEM-1024 key pair,
}

RatchetPublicKey (in message header):
    ecdh_public: [u8; 49],      // SEC1 compressed P-384
    kem_ek:      [u8; 1568],    // ML-KEM-1024 encapsulation key
    Total: 1617 bytes
```

### 3.3 Header Overhead Analysis

| Field | Size | Notes |
|---|---|---|
| `ratchet_ecdh_public` | 49 bytes | SEC1 compressed P-384 (sender's new ECDH key) |
| `ratchet_kem_ek` | 1568 bytes | ML-KEM-1024 encapsulation key (sender's new KEM key) |
| `kem_ct` | 1568 bytes | ML-KEM-1024 ciphertext (encapsulated to recipient's KEM key) |
| `previous_chain_length` | 4 bytes | u32 |
| `message_number` | 4 bytes | u32 |
| **Total header** | **3193 bytes** | ~3.1 KB |

**Comparison with Signal**: Signal headers are ~33 bytes (X25519 + counters).
Ours are ~97x larger due to hybrid ML-KEM (two 1568-byte fields + ECDH key).
Negligible on modern networks but significant for constrained environments.

> **Note**: The `kem_ct` field carries the KEM ciphertext that the recipient
> decapsulates during the DH ratchet step. The `kem_ek` field carries the
> sender's new encapsulation key for the recipient to encapsulate to in their
> next ratchet step. See 02-CRYPTOGRAPHY.md §5.4 for the full ratchet design.

### 3.4 Header Compression

For consecutive messages in the same chain (no DH ratchet step):

```
If ratchet keys unchanged from previous message (same chain):
    header_flag = SAME_RATCHET_KEY (1 byte)
    Header: 1 + 4 + 4 = 9 bytes
Else (new DH ratchet step):
    header_flag = NEW_RATCHET_KEY (1 byte)
    Header: 1 + 49 + 1568 + 1568 + 4 + 4 = 3194 bytes
```

---

## 4. Wire Format

### 4.1 Envelope Structure

```
Envelope (outer — visible to server for routing):
┌─────────────────────────────────────────────────────┐
│ Version          │ 2 bytes  │ 0x0001 (v1)          │
│ Envelope Type    │ 1 byte   │ See §4.2             │
│ Timestamp        │ 8 bytes  │ Unix millis (u64)    │
│ Recipient ID     │ 48 bytes │ SHA-384(recipient IK)│
│ Payload Length   │ 4 bytes  │ u32, big-endian      │
│ Payload          │ variable │ Encrypted content    │
│ Envelope MAC     │ 48 bytes │ HMAC-SHA-384         │
└─────────────────────────────────────────────────────┘
Total overhead: 111 bytes + payload

// Note: All identity fingerprints use SHA-384 per CNSA 2.0 requirements.
// SHA-256 MUST NOT be used for identity or key fingerprinting anywhere
// in the protocol. See 02-CRYPTOGRAPHY.md §6.3 for AD construction.
```

### 4.2 Envelope Types

| Type | Value | Description |
|---|---|---|
| `SEALED_SENDER_MESSAGE` | 0x01 | Standard E2EE message with sealed sender |
| `PREKEY_MESSAGE` | 0x02 | Initial X3DH message (includes X3DH header) |
| `KEY_UPDATE` | 0x03 | Prekey replenishment upload |
| `RECEIPT` | 0x04 | Delivery/read receipt (encrypted) |
| `TYPING_INDICATOR` | 0x05 | Ephemeral typing notification |
| `GROUP_MESSAGE` | 0x06 | Group message (fan-out by sender) |
| `SESSION_RESET` | 0x07 | Request session reset |
| `HEARTBEAT` | 0x08 | Connection keepalive |

### 4.3 Sealed Sender Payload

```
SealedSenderPayload:
┌─────────────────────────────────────────────────────┐
│ Ephemeral Public Key │ 49 bytes  │ ECDH P-384      │
│ KEM Ciphertext       │ 1568 bytes│ ML-KEM-1024     │
│ Encrypted Content    │ variable  │ AES-256-GCM     │
│ GCM Tag              │ 16 bytes  │                 │
└─────────────────────────────────────────────────────┘

Decrypted content reveals:
┌─────────────────────────────────────────────────────┐
│ Sender IK Hash       │ 48 bytes  │ SHA-384(IK)     │
│ Sender Certificate   │ variable  │ 24h validity    │
│ Message Type         │ 1 byte    │                 │
│ Message Content      │ variable  │ Ratchet message │
└─────────────────────────────────────────────────────┘
```

### 4.4 Prekey Message Format

```
PrekeyMessage (first message in session):
┌─────────────────────────────────────────────────────┐
│ X3DH Header                                         │
│ ├── IK_A_sign_public  │ 2592 bytes │ ML-DSA-87     │
│ ├── IK_A_ecdh_public  │ 49 bytes   │ P-384         │
│ ├── EK_A_public       │ 49 bytes   │ P-384         │
│ ├── SPK_B_id          │ 4 bytes    │ u32           │
│ ├── OPK_B_id          │ 5 bytes    │ Option<u32>   │
│ ├── KEM1_ct           │ 1568 bytes │ ML-KEM-1024   │
│ ├── KEM1_ecdh_eph     │ 49 bytes   │ P-384         │
│ ├── KEM2_ct           │ 1573 bytes │ Optional      │
│ ├── KEM2_ecdh_eph     │ 49 bytes   │ Optional      │
│ └── Total X3DH Header │ ~5938 bytes│               │
├─────────────────────────────────────────────────────┤
│ Ratchet Message                                      │
│ ├── Ratchet Header    │ 1625 bytes │               │
│ ├── Ciphertext        │ variable   │               │
│ └── GCM Tag           │ 16 bytes   │               │
└─────────────────────────────────────────────────────┘

First message overhead: ~9.1 KB + plaintext
Subsequent (new ratchet): ~3.2 KB + plaintext
Subsequent (same chain): ~25 bytes + plaintext
```

### 4.5 Padding

All payloads padded to next multiple of **256 bytes** (ISO/IEC 7816-4):

```
padded = plaintext || 0x80 || 0x00 * pad_length
pad_length = 256 - ((len(plaintext) + 1) % 256)
```

---

## 5. Sealed Sender

### 5.1 Purpose

Sealed sender hides the **sender's identity** from the server. The server sees
the recipient (for routing) but cannot determine who sent the message.

### 5.2 Sender Certificate

```
SenderCertificate {
    sender_ik_hash:  SHA-384(sender.IK_sign.public),    // 48 bytes
    sender_device:   device_id,                           // 4 bytes
    expires:         timestamp,                           // 8 bytes — 24h
    signature:       ML-DSA-87.Sign(server_key, above)   // Server-signed
}
```

Server issues certificates upon CAC/PIV-authenticated request. Valid 24 hours.

### 5.3 Sealed Sender Encryption

```
Function: SealSender(recipient_ik_ecdh, recipient_ik_kem,
                     sender_cert, ratchet_message)
───────────────────────────────────────────────────────────
1. content = sender_cert || ratchet_message
2. (ss, kem_ct, ecdh_eph) = HybridKEM.Encapsulate(
       recipient_ik_ecdh, recipient_ik_kem)
3. (enc_key, nonce) = HKDF-SHA-384(
       IKM=ss, salt="dow-tsm-sealed-sender-v1",
       info=recipient_ik_hash, L=44)
4. ciphertext = AES-256-GCM.Encrypt(enc_key, nonce, content,
       ad = ecdh_eph || kem_ct)
5. Return { ecdh_eph, kem_ct, ciphertext, tag }
```

### 5.4 Sealed Sender Decryption

```
Function: UnsealSender(recipient_state, sealed_payload)
────────────────────────────────────────────────────────
1. ss = HybridKEM.Decapsulate(recipient_state, sealed_payload)
2. Derive (enc_key, nonce) from ss
3. Decrypt content → (sender_cert, ratchet_message)
4. Verify sender_cert.signature (server's public key)
5. Verify sender_cert.expires > now
6. Look up session for sender; decrypt ratchet_message
7. Return (sender_identity, plaintext)
```

---

## 6. Group Messaging Protocol

### 6.1 Architecture: Sender-Side Fan-Out

```
Alice sends to Group {Alice, Bob, Carol, Dave}:

Alice ──┬── Encrypt(session_AB, msg) ──▶ Server ──▶ Bob
        ├── Encrypt(session_AC, msg) ──▶ Server ──▶ Carol
        └── Encrypt(session_AD, msg) ──▶ Server ──▶ Dave
```

**Rationale**: Simpler and more secure than shared group keys. Full Double
Ratchet properties per member. Scales to groups ≤ 100 (DoW use case).

### 6.2 Group Metadata

```
GroupState {
    group_id:       UUID v4,
    group_name:     Encrypted(group_metadata_key, name),
    members:        Vec<MemberInfo>,
    admin_ids:      Vec<IK_hash>,
    version:        u64,            // Increments on membership change
    metadata_key:   AES-256 key,    // Rotated on member removal
}
```

### 6.3 Group Operations

| Operation | Initiator | Process |
|---|---|---|
| **Create** | Any user | Generate group_id; add self as admin; invite members |
| **Add member** | Admin | Send group state to new member; establish pairwise session |
| **Remove member** | Admin | Notify remaining; rotate group_metadata_key |
| **Leave** | Any member | Notify group; rotate metadata_key |
| **Send message** | Any member | Fan-out encrypt to all other members |

### 6.4 Group Key Rotation on Member Removal

```
new_metadata_key = HKDF-SHA-384(
    IKM  = random(48),
    salt = old_metadata_key,
    info = "dow-tsm-group-key-v1" || group_id || version
)
```

---

## 7. Message Types

### 7.1 Content Message

```
ContentMessage {
    type:           0x01,
    body:           UTF-8 text (max 64 KB),
    attachments:    Vec<AttachmentPointer>,
    quote:          Option<QuoteReference>,
    timestamp:      u64,
    expire_timer:   Option<u32>,        // Seconds until disappear
}
```

### 7.2 Attachment

```
AttachmentPointer {
    cdn_id:         UUID v4,
    content_type:   MIME type string,
    size:           u64,
    digest:         SHA-384(ciphertext),
    key:            [u8; 32],           // AES-256-GCM key
    nonce:          [u8; 12],
    thumbnail:      Option<EncryptedThumbnail>,
    filename:       Option<String>,
    max_size:       100 MB,
}
```

Attachment flow: generate random key → encrypt file → upload to CDN → include
pointer (with key) in ratchet-encrypted message.

### 7.3 Receipt

```
Receipt {
    type:           0x02,
    receipt_type:   Delivered | Read,
    message_ids:    Vec<UUID>,
    timestamp:      u64,
}
```

### 7.4 Disappearing Messages

```
DisappearingMessageConfig {
    type:           0x04,
    timer:          u32,    // Seconds (0 = disabled)
}
```

---

## 8. Session Management

### 8.1 Session States

```
enum SessionState {
    NoSession,
    Initiating { x3dh_header, ratchet_state, created_at },
    Active { ratchet_state, last_activity, msg_count },
    NeedsReset { reason, previous_state },
    Terminated { terminated_at },
}
```

### 8.2 Session Reset Triggers

| Scenario | Trigger | Action |
|---|---|---|
| Decryption failure (> 3 consecutive) | Protocol error | Send SESSION_RESET; re-X3DH |
| Identity key change | Key rotation | Prompt user; require acceptance |
| Device re-provisioning | New device | New X3DH with new IK |
| Admin-initiated | Security incident | Force reset |
| Stale session (> 30 days) | Timeout | Auto-reset on next message |

### 8.3 Multi-Device

Each device has its own identity key and sessions. Messages sent to **all**
recipient devices via fan-out, plus sender's own other devices for sync.

---

## 9. Error Handling & Recovery

### 9.1 Error Categories

| Category | Examples | Recovery |
|---|---|---|
| **Decryption Failure** | Invalid MAC, unknown session | Try skipped keys → session reset |
| **Authentication Failure** | Invalid sig, expired cert, revoked CAC | Reject; alert user |
| **Protocol Violation** | Bad type, oversized payload | Drop message; log |
| **Network Error** | Timeout, connection reset | Queue locally; exponential backoff |
| **State Corruption** | Database error, inconsistent ratchet | Session reset; re-X3DH |

### 9.2 Retry Policy

```
RetryPolicy {
    max_retries:        5,
    initial_backoff:    1 second,
    max_backoff:        60 seconds,
    backoff_multiplier: 2.0,
    jitter:             0.1..0.5,       // Random jitter factor
}
```

### 9.3 Message Queue (Offline)

```
OutboundQueue {
    messages:       BTreeMap<Timestamp, QueuedMessage>,
    max_age:        72 hours,           // Discard after 72h
    max_size:       1000 messages,
    persistence:    Encrypted local DB,
    retry_on:       Network reconnection,
}
```

---

## 10. Protocol State Machines

### 10.1 Session Establishment State Machine

```
                    ┌──────────┐
                    │ NO_SESSION│
                    └─────┬────┘
                          │ Initiate (fetch prekeys)
                          ▼
                    ┌──────────┐
                    │ FETCHING │
                    │ PREKEYS  │
                    └─────┬────┘
                          │ Prekeys received
                          ▼
                    ┌──────────┐
                    │ X3DH     │
                    │ COMPUTING│
                    └─────┬────┘
                          │ X3DH complete
                          ▼
                    ┌──────────┐
                    │ AWAITING │
                    │ RESPONSE │
                    └─────┬────┘
                          │ First response received + decrypted
                          ▼
                    ┌──────────┐
              ┌────▶│ ACTIVE   │◀────┐
              │     └─────┬────┘     │
              │           │          │
              │     Error │    Reset │
              │           ▼    success
              │     ┌──────────┐     │
              │     │ NEEDS    │─────┘
              │     │ RESET    │
              │     └──────────┘
              │
              │ Re-provisioned
        ┌──────────┐
        │TERMINATED│
        └──────────┘
```

### 10.2 Message Processing State Machine

```
Receive Envelope
    │
    ├── Validate envelope format
    │   └── Invalid → DROP, log
    │
    ├── Check envelope type
    │   ├── PREKEY_MESSAGE → X3DH_Respond() → Decrypt()
    │   ├── SEALED_SENDER → UnsealSender() → Decrypt()
    │   ├── RECEIPT → UnsealSender() → Process receipt
    │   ├── SESSION_RESET → Initiate session reset
    │   └── HEARTBEAT → Update connection state
    │
    ├── Decrypt ratchet message
    │   ├── Success → Deliver to application layer
    │   ├── Skipped key found → Decrypt with cached key → Deliver
    │   └── Failure → Increment error count
    │       ├── < 3 errors → Request retransmission
    │       └── ≥ 3 errors → Session reset
    │
    └── Post-processing
        ├── Update ratchet state
        ├── Zeroize consumed keys
        ├── Store new skipped keys (if any)
        └── Send delivery receipt
```

---

## 11. Anti-Replay & Ordering

### 11.1 Replay Protection

| Mechanism | Scope | Implementation |
|---|---|---|
| **OPK consumption** | X3DH | Each OPK used once; server deletes on fetch |
| **Message counter** | Per-chain | Monotonically increasing; reject duplicates |
| **Ratchet state** | Per-session | Each ratchet step is irreversible |
| **Timestamp window** | Envelope | Reject messages > 24h old (configurable) |
| **Sender cert expiry** | Sealed sender | 24h validity; reject expired |

### 11.2 Out-of-Order Handling

Messages may arrive out of order. The protocol handles this via:

1. **Skipped message keys**: When message N+2 arrives before N+1, derive and
   cache MK for N+1 (see `SkipMessageKeys` in 02-CRYPTOGRAPHY §5.6)
2. **MAX_SKIP = 1000**: Limit cached skipped keys to prevent DoS
3. **TTL = 7 days**: Expire cached skipped keys after 7 days
4. **Chain identification**: Each message identifies its chain via ratchet
   public key, enabling correct chain key selection

---

## 12. Traffic Analysis Mitigations

### 12.1 Techniques

| Technique | Implementation | Effectiveness |
|---|---|---|
| **Sealed sender** | Sender identity encrypted; server sees only recipient | Hides sender from server |
| **Uniform padding** | All payloads padded to 256-byte multiples | Reduces size-based correlation |
| **Dummy traffic** | Periodic encrypted heartbeats when idle | Masks activity patterns |
| **Connection pooling** | Single persistent mTLS connection per device | Hides per-message connection patterns |
| **Batch delivery** | Server batches queued messages on reconnect | Reduces timing correlation |

### 12.2 Limitations

- **Recipient visible to server**: Required for routing; mitigated by server
  TEE processing (see 04-ARCHITECTURE)
- **Timing correlation**: Partially mitigated by batching and dummy traffic;
  not fully resistant to global passive adversary
- **Group fan-out metadata**: Group fan-out creates N messages for N members;
  an observer seeing N near-simultaneous messages from one sender to N
  recipients can infer group membership and size. Mitigations:
  - **Staggered delivery**: Server introduces random delay (50-500ms) per
    fan-out message to decorrelate timing
  - **Uniform message size**: All group messages padded to same size class
  - **Cover traffic**: Dummy messages mixed into fan-out batches
  - **Future: Server-side mixing**: Route group messages through different
    relay paths to prevent single-point observation
  - **Acknowledged limitation**: Against a global passive adversary with
    access to all network links, fan-out correlation remains possible.
    This is documented as an accepted risk for v1.

### 12.3 Future Enhancements

- **Private Information Retrieval (PIR)**: Recipient fetches messages without
  revealing which mailbox they access
- **Mixnet relay**: Route messages through multiple servers to decorrelate
  sender/recipient timing
- **Constant-rate channels**: Fixed bandwidth allocation regardless of activity

These are **not in v1** but documented as future privacy enhancements.

---

*End of 03-PROTOCOL.md — Continue to [04-ARCHITECTURE.md](04-ARCHITECTURE.md)*