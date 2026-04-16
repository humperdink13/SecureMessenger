# 06 — IMPLEMENTATION

## Crate Selection, API Contracts, Build System & Project Structure

> Cross-reference: [04-ARCHITECTURE.md](04-ARCHITECTURE.md) §2.2 for crate structure
> Cross-reference: [02-CRYPTOGRAPHY.md](02-CRYPTOGRAPHY.md) for algorithm specifications

---

## Table of Contents

1. [Rust Crate Selection](#1-rust-crate-selection)
2. [Dependency Policy](#2-dependency-policy)
3. [FIPS Module Implementation](#3-fips-module-implementation)
4. [API Contracts (UniFFI)](#4-api-contracts-uniffi)
5. [Server Implementation](#5-server-implementation)
6. [Build System](#6-build-system)
7. [Testing Strategy](#7-testing-strategy)
8. [CI/CD Pipeline](#8-cicd-pipeline)
9. [Code Quality & Standards](#9-code-quality--standards)
10. [Versioning & Release](#10-versioning--release)
11. [Supply Chain Security](#11-supply-chain-security)

---

## 1. Rust Crate Selection

### 1.1 Cryptographic Crates

| Function | Crate | Version | License | Rationale |
|---|---|---|---|---|
| AES-256-GCM | `aes-gcm` | 0.10+ | MIT/Apache-2.0 | RustCrypto; HW-accelerated; audited |
| SHA-384 | `sha2` | 0.10+ | MIT/Apache-2.0 | RustCrypto; HW-accelerated |
| HMAC | `hmac` | 0.12+ | MIT/Apache-2.0 | RustCrypto |
| HKDF | `hkdf` | 0.12+ | MIT/Apache-2.0 | RustCrypto |
| ECDH/ECDSA P-384 | `p384` | 0.13+ | MIT/Apache-2.0 | RustCrypto elliptic-curves |
| ML-KEM-1024 | `ml-kem` | 0.2+ | MIT/Apache-2.0 | RustCrypto; FIPS 203 |
| ML-DSA-87 | `ml-dsa` | 0.1+ | MIT/Apache-2.0 | RustCrypto; FIPS 204 |
| SLH-DSA | `slh-dsa` | 0.1+ | MIT/Apache-2.0 | RustCrypto; FIPS 205 |
| Zeroize | `zeroize` | 1.7+ | MIT/Apache-2.0 | Secure memory clearing |
| Constant-time | `subtle` | 2.5+ | BSD-3 | Constant-time comparisons |
| Random | `rand_core` | 0.6+ | MIT/Apache-2.0 | CSPRNG trait interface |

**Development fallback only**: If RustCrypto PQ crates are immature at build
time, `pqcrypto` (C bindings to reference implementations) can substitute
**for development and testing only**. `pqcrypto` introduces C code that would
fall outside the Rust-only FIPS module boundary and invalidate the FIPS 140-3
validation. Production builds **must** use RustCrypto pure-Rust implementations
within the `dow-tsm-crypto` module boundary. The API boundary abstracts the
implementation, making the swap transparent to callers.

**FIPS path**: RustCrypto provides algorithms. `dow-tsm-crypto` wraps them with
self-tests, approved-mode gating, and module boundary. CMVP lab tests the
module as a whole.

### 1.2 Protocol & Networking Crates

| Function | Crate | License | Rationale |
|---|---|---|---|
| Serialization | `serde` + `bincode` | MIT/Apache-2.0 | Standard + compact binary (see §1.4) |
| UUID | `uuid` | MIT/Apache-2.0 | UUID v4 generation |
| Async runtime | `tokio` | MIT | Industry standard |
| HTTP client | `reqwest` | MIT/Apache-2.0 | TLS via rustls |
| TLS | `rustls` + `aws-lc-rs` | MIT + Apache-2.0 | Pure Rust TLS; FIPS-capable backend |
| WebSocket | `tokio-tungstenite` | MIT | Async WebSocket |
| X.509 | `x509-cert` | MIT/Apache-2.0 | RustCrypto X.509 parsing |

### 1.3 Storage & Server Crates

| Function | Crate | License | Rationale |
|---|---|---|---|
| SQLite (encrypted) | `rusqlite` + `dow-tsm-crypto` page-level AES-256-GCM | MIT | FIPS-boundary encryption; no SQLCipher dependency |
| Migrations | `refinery` | MIT | DB migration management |
| FFI bindings | `uniffi` | MPL-2.0 | Mozilla; Swift + Kotlin generation |
| Web framework | `axum` | MIT | Tokio-native; tower middleware |
| PostgreSQL | `sqlx` | MIT/Apache-2.0 | Async; compile-time queries |
| Metrics | `prometheus` | Apache-2.0 | Prometheus export |
| Logging | `tracing` | MIT | Structured; no key material |

### 1.4 Wire Format Versioning (bincode)

`bincode` is a compact binary format but is **not self-describing** — it has no
built-in schema evolution, field tags, or version negotiation. To ensure forward
compatibility across client and server versions:

```rust
/// Every wire message is wrapped in a versioned envelope.
/// This is the ONLY structure that may never change layout.
#[derive(Serialize, Deserialize)]
pub struct WireEnvelope {
    /// Protocol version (currently 1). Increment on breaking changes.
    pub version: u8,
    /// Length of the inner payload in bytes (for framing).
    pub payload_len: u32,
    /// bincode-serialized inner message (version-specific schema).
    pub payload: Vec<u8>,
}
```

**Schema evolution rules:**
1. **Adding fields**: New optional fields appended to end of structs only.
   Older clients ignore trailing bytes they don't understand.
2. **Removing fields**: Never remove — deprecate and stop populating.
3. **Breaking changes**: Increment `version` in `WireEnvelope`. Server and
   clients must support current version and one prior version during rollout.
4. **Negotiation**: During X3DH handshake, both parties advertise their
   maximum supported protocol version. Session uses `min(alice, bob)`.

> **Alternative considered**: `postcard` (also serde-compatible, smaller output,
> `#[no_std]` friendly) was evaluated. If bincode proves problematic for
> embedded or `#[no_std]` contexts in `dow-tsm-crypto`, `postcard` is a
> drop-in replacement behind the same `WireEnvelope` abstraction.

---

## 2. Dependency Policy

### 2.1 Approval Criteria

Every dependency must meet **all**:

| Criterion | Requirement |
|---|---|
| License | MIT, Apache-2.0, BSD-2/3, MPL-2.0, or ISC only |
| Maintenance | Updated within last 6 months |
| Audit | `cargo-vet` certified or exempted with justification |
| Transitive | All transitive deps also meet criteria |
| Unsafe | Minimal; justified and documented |
| SBOM | Included in Software Bill of Materials |

### 2.2 cargo-deny Configuration

```toml
# deny.toml
[advisories]
vulnerability = "deny"
unmaintained = "warn"
yanked = "deny"

[licenses]
unlicensed = "deny"
allow = ["MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "MPL-2.0"]
copyleft = "deny"

[bans]
multiple-versions = "warn"
wildcards = "deny"
deny = [
    { name = "openssl" },
    { name = "openssl-sys" },
    { name = "ring" },          # Use aws-lc-rs for FIPS
]

[sources]
unknown-registry = "deny"
unknown-git = "deny"
allow-registry = ["https://github.com/rust-lang/crates.io-index"]
```

---

## 3. FIPS Module Implementation

### 3.1 Module Boundary

```rust
// dow-tsm-crypto/src/lib.rs
//! FIPS 140-3 Cryptographic Module — dow-tsm-crypto v1.0.0
//! Security Level: Level 1 (software)

use std::sync::atomic::{AtomicBool, Ordering};

static APPROVED_MODE: AtomicBool = AtomicBool::new(false);

/// Initialize module — runs all power-on self-tests
pub fn initialize() -> Result<(), FipsError> {
    self_test::integrity_check()?;       // HMAC of module binary
    self_test::kat_aes_256_gcm()?;
    self_test::kat_sha_384()?;
    self_test::kat_hmac_sha_384()?;
    self_test::kat_hkdf_sha_384()?;
    self_test::kat_ecdh_p384()?;
    self_test::kat_ecdsa_p384()?;
    self_test::kat_ml_kem_1024()?;
    self_test::kat_ml_dsa_87()?;
    self_test::kat_slh_dsa()?;
    self_test::kat_hmac_drbg()?;
    self_test::drbg_health()?;
    APPROVED_MODE.store(true, Ordering::SeqCst);
    Ok(())
}

fn require_approved() -> Result<(), FipsError> {
    if !APPROVED_MODE.load(Ordering::SeqCst) {
        return Err(FipsError::NotInApprovedMode);
    }
    Ok(())
}

fn enter_error_state() {
    APPROVED_MODE.store(false, Ordering::SeqCst);
}
```

### 3.2 Key API Examples

```rust
// AES-256-GCM
pub fn aes_encrypt(key: &AesKey, nonce: &[u8; 12], pt: &[u8], aad: &[u8])
    -> Result<AesGcmOutput, FipsError> {
    require_approved()?;
    // ... implementation
}

// Hybrid KEM
pub fn hybrid_encapsulate(ecdh_pub: &[u8], kem_ek: &[u8])
    -> Result<EncapsulationResult, FipsError> {
    require_approved()?;
    let (kem_ct, kem_ss) = ml_kem::encaps(kem_ek)?;
    let ecdh_eph = ecdh::generate_keypair()?;
    let ecdh_ss = ecdh::dh(&ecdh_eph.secret, ecdh_pub)?;
    let combined = [kem_ss.as_ref(), ecdh_ss.as_ref()].concat();
    let salt = sha::hash_384(&[&kem_ct[..], &ecdh_eph.public[..]].concat());
    let ss = hkdf::derive(&combined, &salt, b"dow-tsm-hybrid-kem-v1", 48)?;
    Ok(EncapsulationResult { shared_secret: ss, kem_ct, ecdh_eph_pub: ecdh_eph.public })
}
```

### 3.3 All key types implement `Zeroize` + `ZeroizeOnDrop`

```rust
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct AesKey([u8; 32]);

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SharedSecret([u8; 48]);

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ChainKey([u8; 48]);

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MessageKey([u8; 48]);
```

---

## 4. API Contracts (UniFFI)

### 4.1 Core Interface Definition

> **UniFFI approach**: This spec uses UDL (UniFFI Definition Language) files for
> clarity. However, UniFFI also supports **proc-macro** annotations directly in
> Rust source (`#[uniffi::export]`), which is the modern preferred approach and
> avoids maintaining a separate `.udl` file. The implementation may use either:
>
> - **UDL** (below): Better for spec documentation; single-file API overview
> - **Proc-macros**: Better for development; keeps interface and impl co-located
>
> Both generate identical Swift and Kotlin bindings.

```
// dow-tsm-ffi/src/dow_tsm.udl

namespace dow_tsm { [Throws=TsmError] void initialize(); };

[Error]
enum TsmError {
    "CryptoModuleNotInitialized", "AuthenticationFailed",
    "SessionNotFound", "DecryptionFailed", "NetworkError",
    "StorageError", "InvalidInput", "CACError", "ServerError",
    "SessionResetRequired",
};

interface Account {
    [Throws=TsmError]
    constructor(string server_url, bytes cac_cert_der,
                bytes cac_signature, string device_name);
    bytes get_identity_key_public();
    string get_device_id();
    [Throws=TsmError] void deregister();
};

interface Messenger {
    [Throws=TsmError] constructor(Account account);
    [Throws=TsmError] string send_message(string recipient, string text,
                                           u32? disappear_timer);
    [Throws=TsmError] string send_attachment(string recipient,
                      string file_path, string content_type, u32? timer);
    [Throws=TsmError] sequence<DecryptedMessage> fetch_messages();
    [Throws=TsmError] sequence<DecryptedMessage> get_conversation(
                      string conv_id, u32 limit, u64? before);
    [Throws=TsmError] void send_receipt(string msg_id, ReceiptType type);
    void set_message_listener(MessageListener listener);
    [Throws=TsmError] void connect();
    void disconnect();
};

interface GroupManager {
    [Throws=TsmError] constructor(Messenger messenger);
    [Throws=TsmError] string create_group(string name, sequence<string> members);
    [Throws=TsmError] void add_member(string group_id, string member);
    [Throws=TsmError] void remove_member(string group_id, string member);
    [Throws=TsmError] string send_group_message(string group_id, string text);
    [Throws=TsmError] void leave_group(string group_id);
};

callback interface MessageListener {
    void on_message(DecryptedMessage message);
    void on_receipt(string message_id, ReceiptType type);
    void on_typing(string sender, TypingAction action);
    void on_connection_state(ConnectionState state);
};

interface KeyManager {
    [Throws=TsmError] constructor(Account account);
    [Throws=TsmError] void rotate_signed_prekey();
    [Throws=TsmError] void replenish_one_time_prekeys(u32 count);
    u32 get_remaining_prekeys();
    [Throws=TsmError] bytes get_identity_public_key();
    [Throws=TsmError] string get_safety_number(string peer_ik_hash);
    [Throws=TsmError] void force_session_reset(string peer_ik_hash);
};

interface SessionManager {
    [Throws=TsmError] constructor(Account account);
    [Throws=TsmError] sequence<SessionInfo> list_sessions();
    [Throws=TsmError] SessionInfo? get_session(string peer_ik_hash);
    [Throws=TsmError] void delete_session(string peer_ik_hash);
    [Throws=TsmError] void delete_all_sessions();
    boolean has_session(string peer_ik_hash);
};

interface ContactDirectory {
    [Throws=TsmError] constructor(Account account);
    [Throws=TsmError] sequence<Contact> lookup(sequence<string> ik_hashes);
    [Throws=TsmError] Contact? lookup_single(string ik_hash);
    [Throws=TsmError] void set_display_name(string ik_hash, string name);
    [Throws=TsmError] void set_verified(string ik_hash, boolean verified);
    [Throws=TsmError] sequence<Contact> get_all_contacts();
};

dictionary SessionInfo {
    string peer_ik_hash; string? peer_display_name;
    u64 created_at; u64 last_message_at;
    u32 messages_sent; u32 messages_received;
    boolean peer_identity_changed;
};

dictionary Contact {
    string ik_hash; string? display_name;
    boolean verified; u64 last_seen;
    boolean has_active_session;
};

dictionary DecryptedMessage {
    string id; string conversation_id; string sender_ik_hash;
    string? sender_display_name; MessageType message_type;
    string? text; AttachmentInfo? attachment; u64 timestamp;
    MessageStatus status; u32? disappear_timer;
};

enum MessageType { "Text", "Attachment", "VoiceNote" };
enum MessageStatus { "Sending", "Sent", "Delivered", "Read", "Failed" };
enum ReceiptType { "Delivered", "Read" };
enum TypingAction { "Started", "Stopped" };
enum ConnectionState { "Connecting", "Connected", "Disconnected", "Reconnecting" };
```

### 4.2 Swift Usage Example

```swift
import DoWTSM

// Initialize FIPS module
try dowTsm.initialize()

// Register with CAC
let account = try Account(serverUrl: "https://tsm.dow.mil/v1",
    cacCertDer: cacCertData, cacSignature: sigData, deviceName: "iPhone-GFE")

// Create messenger and connect
let messenger = try Messenger(account: account)
messenger.setMessageListener(self)
try messenger.connect()

// Send message
let msgId = try messenger.sendMessage(
    recipient: recipientHash, text: "Secure message", disappearTimer: 3600)
```

---

## 5. Server Implementation

### 5.1 Axum Server Structure

```rust
// server/dow-tsm-server/src/main.rs
#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let config = Config::load()?;
    let db = sqlx::PgPool::connect(&config.database_url).await?;
    sqlx::migrate!("./migrations").run(&db).await?;
    dow_tsm_crypto::initialize()?;

    let app = Router::new()
        .route("/v1/accounts/register", post(api::accounts::register))
        .route("/v1/keys/prekeys", put(api::keys::upload))
        .route("/v1/keys/prekeys/:id", get(api::keys::fetch))
        .route("/v1/messages/send", post(api::messages::send))
        .route("/v1/messages/pending", get(api::messages::pending))
        .route("/v1/attachments/upload", post(api::attachments::upload))
        .route("/v1/attachments/:id", get(api::attachments::download))
        .route("/v1/certs/sender", post(api::certs::issue))
        .route("/v1/directory/lookup", get(api::directory::lookup))
        .route("/v1/ws", get(ws::handler))
        .route("/v1/health", get(api::health::check))
        .layer(axum::middleware::from_fn(auth::require_mtls))
        .layer(axum::middleware::from_fn(audit::log_request))
        .with_state(AppState { db, config });

    let listener = tokio::net::TcpListener::bind(&config.bind_addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}
```

### 5.2 mTLS Middleware

```rust
pub async fn require_mtls(req: Request, next: Next) -> Result<Response, StatusCode> {
    let cert = req.extensions().get::<ClientCert>()
        .ok_or(StatusCode::UNAUTHORIZED)?;
    validate_chain(&cert.chain, &DOD_ROOT_CAS)
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
    check_ocsp_cached(&cert.leaf).await
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
    let identity = extract_identity(&cert.leaf)?;
    let mut req = req;
    req.extensions_mut().insert(identity);
    Ok(next.run(req).await)
}
```

---

## 6. Build System

### 6.1 Workspace Cargo.toml

```toml
[workspace]
resolver = "2"
members = [
    "crates/dow-tsm-crypto", "crates/dow-tsm-protocol",
    "crates/dow-tsm-store", "crates/dow-tsm-net",
    "crates/dow-tsm-core", "crates/dow-tsm-ffi",
    "server/dow-tsm-server",
]

[workspace.package]
version = "0.1.0"
edition = "2021"
rust-version = "1.75"

[profile.release]
opt-level = 3
lto = "fat"
codegen-units = 1
strip = "none"       # Keep symbols for FIPS integrity check
panic = "abort"      # No unwinding — prevents key leaks in stack traces
```

### 6.2 Cross-Compilation

```makefile
# iOS
ios:
	cargo build --release --target aarch64-apple-ios -p dow-tsm-ffi
	cargo run -p uniffi-bindgen generate crates/dow-tsm-ffi/src/dow_tsm.udl \
		--language swift --out-dir ios/DoWTSM/Generated/

# Android
android:
	cargo ndk -t arm64-v8a -t x86_64 build --release -p dow-tsm-ffi
	cargo run -p uniffi-bindgen generate crates/dow-tsm-ffi/src/dow_tsm.udl \
		--language kotlin --out-dir android/app/src/main/kotlin/generated/

# Server
server:
	cargo build --release -p dow-tsm-server

# FIPS integrity hash
fips-hash:
	./scripts/compute_module_hmac.sh target/release/libdow_tsm_crypto.a \
		crates/dow-tsm-crypto/module_hmac.bin
```

### 6.3 Reproducible Builds

```toml
# rust-toolchain.toml
[toolchain]
channel = "1.78.0"
components = ["rustfmt", "clippy", "rust-src"]
targets = [
    "aarch64-apple-ios", "aarch64-linux-android",
    "x86_64-linux-android", "x86_64-unknown-linux-gnu",
]
```

```toml
# .cargo/config.toml
[env]
CARGO_INCREMENTAL = "0"
RUSTFLAGS = "--remap-path-prefix=${HOME}=/build"
```

---

## 7. Testing Strategy

### 7.1 Test Pyramid

| Level | Scope | Tool | Coverage |
|---|---|---|---|
| **Crypto KATs** | dow-tsm-crypto | CAVP vectors | 100% algorithms |
| **Unit tests** | All crates | `cargo test` | 90%+ line coverage |
| **Fuzz testing** | crypto + protocol | `cargo-fuzz` | Continuous |
| **Property tests** | crypto + protocol | `proptest` | Key invariants |
| **Integration** | Full send/receive | `cargo test --workspace` | All paths |
| **Platform** | iOS + Android | XCTest + JUnit | CAC, keychain, push |
| **Server** | API + WebSocket | `cargo test` + httptest | All endpoints |
| **Load** | Server | k6 / Locust | 10K concurrent |
| **Security** | All | Pentest + automated | Quarterly |

### 7.2 CAVP Test Vectors

```rust
#[test]
fn test_aes_256_gcm_nist_vector() {
    let key = AesKey(hex!("feffe9928665731c..."));
    let nonce = hex!("cafebabefacedbaddecaf888");
    let pt = hex!("d9313225f88406e5...");
    let aad = hex!("feedfacedeadbeef...");
    let expected_ct = hex!("522dc1f099567d07...");
    let expected_tag = hex!("b094dac5d93471bd...");

    let result = aes_encrypt(&key, &nonce, &pt, &aad).unwrap();
    assert_eq!(result.ciphertext, expected_ct);
    assert_eq!(result.tag, expected_tag);

    let decrypted = aes_decrypt(&key, &nonce, &result.ciphertext,
                                 &result.tag, &aad).unwrap();
    assert_eq!(decrypted, pt);
}
```

### 7.3 Protocol Property Tests

```rust
use proptest::prelude::*;

proptest! {
    #[test]
    fn ratchet_encrypt_decrypt_roundtrip(msg in any::<Vec<u8>>()) {
        let (mut alice, mut bob) = create_test_session();
        let (header, ct) = alice.encrypt(&msg, &[]).unwrap();
        let pt = bob.decrypt(&header, &ct, &[]).unwrap();
        prop_assert_eq!(pt, msg);
    }

    #[test]
    fn out_of_order_delivery(msgs in prop::collection::vec(any::<Vec<u8>>(), 2..20)) {
        let (mut alice, mut bob) = create_test_session();
        let encrypted: Vec<_> = msgs.iter()
            .map(|m| alice.encrypt(m, &[]).unwrap()).collect();

        // Deliver in reverse order
        for (i, (header, ct)) in encrypted.into_iter().rev().enumerate() {
            let pt = bob.decrypt(&header, &ct, &[]).unwrap();
            assert_eq!(pt, msgs[msgs.len() - 1 - i]);
        }
    }
}
```

---

## 8. CI/CD Pipeline

### 8.1 Pipeline Stages

```yaml
# .github/workflows/ci.yml (conceptual — actual CI may be GitLab/Jenkins)
stages:
  - lint:
      - cargo fmt --check
      - cargo clippy -- -D warnings
      - cargo deny check

  - test:
      - cargo test --workspace
      - cargo test --workspace --release  # Test optimized builds too

  - fuzz:
      - cargo fuzz run fuzz_aes -- -max_total_time=300
      - cargo fuzz run fuzz_ratchet -- -max_total_time=300
      - cargo fuzz run fuzz_wire_format -- -max_total_time=300

  - build:
      - make ios
      - make android
      - make server
      - make fips-hash

  - security:
      - cargo audit
      - cargo vet
      - ./scripts/sbom_generate.sh

  - deploy (staging):
      - Deploy server to staging
      - Run integration tests against staging
      - Run load tests

  - deploy (production):
      - Manual approval gate
      - Blue-green deployment
      - Smoke tests
      - Rollback on failure
```

### 8.2 Build Artifacts

| Artifact | Format | Destination |
|---|---|---|
| `libdow_tsm_ffi.a` (iOS) | Static library | Xcode project |
| `libdow_tsm_ffi.so` (Android) | Shared library | `jniLibs/` |
| Swift bindings | `.swift` files | `ios/Generated/` |
| Kotlin bindings | `.kt` files | `android/generated/` |
| Server binary | Linux ELF | Container image |
| SBOM | CycloneDX JSON | Compliance archive |
| FIPS module hash | Binary | Embedded in module |

---

## 9. Code Quality & Standards

### 9.1 Rust Standards

| Standard | Enforcement |
|---|---|
| `cargo fmt` | Required; CI blocks on format violations |
| `cargo clippy` | All warnings are errors (`-D warnings`) |
| No `unsafe` in protocol/store/net/core | Enforced by `#![forbid(unsafe_code)]` |
| `unsafe` in crypto crate | Allowed with `// SAFETY:` comment; reviewed |
| Documentation | All public APIs must have `///` doc comments |
| Error handling | `thiserror` for library errors; no `unwrap()` in non-test code |
| Logging | `tracing` macros only; no `println!`; no key material in logs |

### 9.2 Security Coding Standards

| Rule | Rationale |
|---|---|
| All key types implement `ZeroizeOnDrop` | Prevent key material in freed memory |
| No `Debug` impl for key types | Prevent key material in log output |
| No `Clone` for secret keys | Prevent uncontrolled key copies |
| Constant-time comparison for all secrets | Prevent timing side channels |
| `panic = "abort"` in release | Prevent key material in stack unwind |
| No `format!` with key material | Prevent key material in strings |

---

## 10. Versioning & Release

### 10.1 Semantic Versioning

```
MAJOR.MINOR.PATCH

MAJOR: Breaking protocol changes (wire format, X3DH, ratchet)
MINOR: New features, backward-compatible protocol extensions
PATCH: Bug fixes, security patches

Pre-release: 0.x.y (current — pre-certification)
First release: 1.0.0 (post-FIPS validation)
```

### 10.2 Release Signing

All release artifacts signed with ML-DSA-87:

```
release/
├── dow-tsm-server-v1.0.0-linux-amd64.tar.gz
├── dow-tsm-server-v1.0.0-linux-amd64.tar.gz.sig    # ML-DSA-87
├── dow-tsm-ios-v1.0.0.xcframework.zip
├── dow-tsm-ios-v1.0.0.xcframework.zip.sig
├── dow-tsm-android-v1.0.0.aar
├── dow-tsm-android-v1.0.0.aar.sig
├── SBOM.json
├── SBOM.json.sig
└── SHA384SUMS
```

---

## 11. Supply Chain Security

### 11.1 Measures

| Measure | Tool | Purpose |
|---|---|---|
| Dependency audit | `cargo-deny` | License + vulnerability + ban checks |
| Dependency vetting | `cargo-vet` | Audit trail for all dependencies |
| Vulnerability scanning | `cargo-audit` | CVE database check |
| SBOM generation | `cargo-sbom` / CycloneDX | Software Bill of Materials |
| Reproducible builds | Pinned toolchain + `--remap-path-prefix` | Verify build output |
| Binary transparency | Internal transparency log (Trillian or custom Merkle tree) | **Not** Sigstore/Rekor — those are public logs inappropriate for DoD/classified context. Internal append-only Merkle log records all release hashes, accessible only within the enclave network. |
| Lock file | `Cargo.lock` committed | Exact dependency versions |

### 11.2 SBOM Requirements

Every release includes a CycloneDX SBOM containing:
- All direct and transitive dependencies
- Version, license, and hash for each
- Known vulnerabilities at build time
- Build environment details

---

*End of 06-IMPLEMENTATION.md — Continue to [07-OPERATIONS.md](07-OPERATIONS.md)*