# 02 — CRYPTOGRAPHY

## Primitives, Key Hierarchy, KDF Chains & Test Vectors

> Cross-reference: [00-OVERVIEW.md](00-OVERVIEW.md) §7.3 for primitive summary
> Cross-reference: [01-COMPLIANCE.md](01-COMPLIANCE.md) §2-3 for FIPS/CNSA compliance

---

## Table of Contents

1. [Cryptographic Primitive Catalog](#1-cryptographic-primitive-catalog)
2. [Key Hierarchy](#2-key-hierarchy)
3. [Hybrid Key Encapsulation (KEM)](#3-hybrid-key-encapsulation-kem)
4. [Key Derivation Functions](#4-key-derivation-functions)
5. [Double Ratchet Key Schedule](#5-double-ratchet-key-schedule)
6. [Symmetric Encryption](#6-symmetric-encryption)
7. [Digital Signatures](#7-digital-signatures)
8. [Random Number Generation](#8-random-number-generation)
9. [Key Serialization & Encoding](#9-key-serialization--encoding)
10. [Algorithm Negotiation](#10-algorithm-negotiation)
11. [Test Vectors](#11-test-vectors)
12. [Cryptographic Agility Migration](#12-cryptographic-agility-migration)

---

## 1. Cryptographic Primitive Catalog

### 1.1 Complete Algorithm Table

| Function | Algorithm | Parameters | Standard | Security Level |
|---|---|---|---|---|
| Symmetric Encryption | AES-256-GCM | 256-bit key, 96-bit nonce, 128-bit tag | FIPS 197 + SP 800-38D | 256-bit |
| Hash | SHA-384 | 384-bit output | FIPS 180-4 | 192-bit collision |
| MAC | HMAC-SHA-384 | 384-bit key minimum | FIPS 198-1 | 192-bit |
| KDF | HKDF-SHA-384 | Variable IKM, salt, info | RFC 5869 + SP 800-56C Rev 2 | Depends on IKM |
| Key Agreement (classical) | ECDH P-384 | 384-bit curve | FIPS 186-5 + SP 800-56A Rev 3 | ~192-bit |
| KEM (post-quantum) | ML-KEM-1024 | k=4, η₁=2, η₂=2 | FIPS 203 | NIST Level 5 |
| Signature (primary) | ML-DSA-87 | k=8, l=7 | FIPS 204 | NIST Level 5 |
| Signature (backup) | SLH-DSA-SHAKE-256f | n=32, h=68, d=17 | FIPS 205 | NIST Level 5 |
| Signature (X.509) | ECDSA P-384 | SHA-384 digest | FIPS 186-5 | ~192-bit |
| DRBG | HMAC_DRBG (SHA-384) | 384-bit security strength | SP 800-90A Rev 1 | 192-bit |

### 1.2 Key Sizes

| Key Type | Size (bytes) | Notes |
|---|---|---|
| AES-256 key | 32 | Symmetric |
| AES-GCM nonce | 12 | MUST be unique per key |
| AES-GCM tag | 16 | MUST NOT be truncated |
| SHA-384 digest | 48 | |
| ECDH P-384 private key | 48 | Scalar |
| ECDH P-384 public key (compressed) | 49 | 0x02/0x03 + x-coordinate |
| ECDH P-384 public key (uncompressed) | 97 | 0x04 + x + y |
| ECDH P-384 shared secret | 48 | x-coordinate of shared point |
| ML-KEM-1024 encapsulation key (ek) | 1568 | Public key |
| ML-KEM-1024 decapsulation key (dk) | 3168 | Private key |
| ML-KEM-1024 ciphertext | 1568 | Encapsulated shared secret |
| ML-KEM-1024 shared secret | 32 | Output of decapsulation |
| ML-DSA-87 public key | 2592 | |
| ML-DSA-87 secret key | 4896 | |
| ML-DSA-87 signature | 4627 | |
| SLH-DSA-SHAKE-256f public key | 64 | |
| SLH-DSA-SHAKE-256f secret key | 128 | |
| SLH-DSA-SHAKE-256f signature | 49856 | ~49 KB — use sparingly |
| ECDSA P-384 signature (raw r‖s) | 96 | |

### 1.3 Performance Characteristics (Apple A17 / Snapdragon 8 Gen 3)

| Operation | Algorithm | Time (approx) |
|---|---|---|
| Key generation | ECDH P-384 | < 1 ms |
| Key agreement | ECDH P-384 | < 2 ms |
| Keygen + Encaps | ML-KEM-1024 | < 2 ms |
| Decapsulation | ML-KEM-1024 | < 1 ms |
| Sign | ML-DSA-87 | < 10 ms |
| Verify | ML-DSA-87 | < 5 ms |
| Sign | SLH-DSA-SHAKE-256f | ~100-200 ms (**slow — backup only**) |
| Encrypt 1 KB | AES-256-GCM | < 0.1 ms (HW-accelerated) |
| Hash 1 KB | SHA-384 | < 0.1 ms (HW-accelerated) |

---

## 2. Key Hierarchy

### 2.1 Overview

```
                    ┌──────────────────┐
                    │  CAC/PIV Root    │
                    │  (Hardware HSM)  │
                    │  DoD PKI Chain   │
                    └────────┬─────────┘
                             │ signs
                             ▼
                    ┌──────────────────┐
                    │  Identity Key    │
                    │  (IK)           │
                    │  ML-DSA-87 +    │
                    │  ECDH P-384 +   │
                    │  ML-KEM-1024    │
                    │  TEE-protected  │
                    └────────┬─────────┘
                             │ signs
                    ┌────────┴──────────────────┐
                    ▼                            ▼
          ┌──────────────────┐        ┌──────────────────┐
          │  Signed Prekey   │        │  Backup Identity │
          │  (SPK)           │        │  SLH-DSA-256f   │
          │  ECDH P-384 +   │        │  (offline escrow)│
          │  ML-KEM-1024    │        └──────────────────┘
          │  Rotates: 7-30d │
          └────────┬─────────┘
                   │
          ┌────────┴──────────────────┐
          ▼                            ▼
┌──────────────────┐        ┌──────────────────┐
│  One-Time Prekey │        │  OPK₂ ... OPKₙ  │
│  (OPK₁)         │        │  Single use      │
│  ECDH P-384 +   │        └──────────────────┘
│  ML-KEM-1024    │
└────────┬─────────┘
         │ X3DH
         ▼
┌──────────────────┐
│  Root Key (RK)   │
│  From X3DH       │
└────────┬─────────┘
         │ DH Ratchet
         ▼
┌──────────────────┐        ┌──────────────────┐
│  Chain Key (CK)  │        │  Chain Key (CK)  │
│  Sending chain   │        │  Receiving chain │
└────────┬─────────┘        └────────┬─────────┘
         │ Symmetric Ratchet          │
         ▼                            ▼
┌──────────────────┐        ┌──────────────────┐
│  Message Key (MK)│        │  Message Key (MK)│
│  Single use      │        │  Single use      │
│  then zeroize    │        │  then zeroize    │
└──────────────────┘        └──────────────────┘
```

### 2.2 Key Type Specifications

#### Identity Key (IK)

| Property | Value |
|---|---|
| Algorithm | ML-DSA-87 (signing) + ECDH P-384 (key agreement) + ML-KEM-1024 (identity KEM) |
| Purpose | Sign prekeys; prove identity in X3DH; anchor trust |
| Storage | TEE / Secure Enclave (wrapped) |
| Lifetime | Device lifetime; annual rotation recommended |
| Binding | Signed by CAC/PIV certificate → DoD PKI chain |

**Identity Key Set per user:**
```
├── IK_sign:  ML-DSA-87 key pair     (signing, prekey signatures)
├── IK_ecdh:  ECDH P-384 key pair    (X3DH identity DH operations)
├── IK_kem:   ML-KEM-1024 key pair   (sealed sender encapsulation, identity KEM)
├── IK_ecdh is signed by IK_sign and included in prekey bundle
└── IK_kem.ek is signed by IK_sign and included in prekey bundle
```

**Registration payload:**
```
{
    "ik_public": IK_sign.public_key,           // ML-DSA-87 (2592 bytes)
    "ik_ecdh_public": IK_ecdh.public_key,      // P-384 (49 bytes)
    "ik_kem_public": IK_kem.ek,                // ML-KEM-1024 (1568 bytes)
    "ik_ecdh_sig": ML-DSA-87.Sign(IK_sign.sk, IK_ecdh.public_key),
    "ik_kem_sig": ML-DSA-87.Sign(IK_sign.sk, IK_kem.ek),
    "cac_signature": CAC_SIGN(SHA-384(ik_public || ik_ecdh_public || ik_kem_public || timestamp)),
    "cac_certificate": X509_auth_cert,
    "ik_self_sig": ML-DSA-87.Sign(IK_sign.sk, all_above_fields)
}
```

#### Signed Prekey (SPK)

| Property | Value |
|---|---|
| Algorithm | Dual: ECDH P-384 + ML-KEM-1024 |
| Lifetime | 7-30 days (configurable) |
| Signature | Signed by IK (ML-DSA-87) |
| Rotation | New before expiry; old retained 48h |

#### One-Time Prekey (OPK)

| Property | Value |
|---|---|
| Algorithm | Dual: ECDH P-384 + ML-KEM-1024 |
| Lifetime | Single use — consumed and zeroized |
| Batch size | 100; replenish when < 20 remain |

### 2.3 Prekey Bundle Size

```
IK_sign public:     2,592 bytes
IK_ecdh public:        49 bytes
IK_kem public:      1,568 bytes
IK_kem signature:   4,627 bytes
SPK_ecdh public:       49 bytes
SPK_kem public:     1,568 bytes
SPK signature:      4,627 bytes
OPK_ecdh public:       49 bytes
OPK_kem public:     1,568 bytes
CAC certificate:   ~1,500 bytes
─────────────────────────────
Total:            ~18,197 bytes (~18 KB per initial fetch)
```

---

## 3. Hybrid Key Encapsulation (KEM)

### 3.1 Construction

```
Function: HybridKEM.Encapsulate(ecdh_public, kem_ek)
─────────────────────────────────────────────────────
1. (kem_ct, kem_ss) ← ML-KEM-1024.Encaps(kem_ek)
2. ecdh_eph ← ECDH-P384.GenerateKeyPair()
3. ecdh_ss ← ECDH-P384.DH(ecdh_eph.secret, ecdh_public)
4. combined ← kem_ss || ecdh_ss               // 32 + 48 = 80 bytes
5. salt ← SHA-384(kem_ct || ecdh_eph.public)
6. shared_secret ← HKDF-SHA-384(
       IKM=combined, salt=salt,
       info="dow-tsm-hybrid-kem-v1", L=48)
7. Zeroize(combined, kem_ss, ecdh_ss)
8. Return (shared_secret, kem_ct, ecdh_eph.public)

Function: HybridKEM.Decapsulate(ecdh_secret, kem_dk, kem_ct, ecdh_eph_pub)
────────────────────────────────────────────────────────────────────────────
1. kem_ss ← ML-KEM-1024.Decaps(kem_dk, kem_ct)
2. ecdh_ss ← ECDH-P384.DH(ecdh_secret, ecdh_eph_pub)
3. combined ← kem_ss || ecdh_ss
4. salt ← SHA-384(kem_ct || ecdh_eph_pub)
5. shared_secret ← HKDF-SHA-384(
       IKM=combined, salt=salt,
       info="dow-tsm-hybrid-kem-v1", L=48)
6. Zeroize(combined, kem_ss, ecdh_ss)
7. Return shared_secret
```

### 3.2 Security Analysis

| Attack | ML-KEM-1024 | ECDH P-384 | Hybrid |
|---|---|---|---|
| Classical | Secure | Secure | **Secure** |
| Quantum (Shor's) | Secure | Broken | **Secure** (ML-KEM holds) |
| Bug in ML-KEM | Vulnerable | Secure | **Secure** (ECDH holds) |
| Bug in ECDH | Secure | Vulnerable | **Secure** (ML-KEM holds) |

The salt binds the derived secret to the specific ciphertext, preventing
component substitution attacks.

**Salt clarification:** The `SHA-384(kem_ct || ecdh_eph.public)` salt in
§3.1 is the *per-operation* KEM combiner salt, used whenever HybridKEM is
invoked (prekey exchange, ratchet steps, sealed sender). This is distinct
from the *session-level* transcript hash used in X3DH (§4.3), which binds
the master secret to both parties' identity keys and all exchange material.
The compliance document's reference to `session_transcript_hash` refers to
the X3DH salt, not the KEM combiner salt.

---

## 4. Key Derivation Functions

### 4.1 HKDF-SHA-384

```
HKDF-Extract(salt, IKM) → PRK = HMAC-SHA-384(salt, IKM)    // 48 bytes
HKDF-Expand(PRK, info, L) → OKM
    T(i) = HMAC-SHA-384(PRK, T(i-1) || info || i)
    OKM = T(1) || ... || T(N), truncated to L bytes
```

### 4.2 KDF Labels (Domain Separation)

```
"dow-tsm-hybrid-kem-v1"          Hybrid KEM
"dow-tsm-x3dh-v1"               X3DH master secret (with OPK)
"dow-tsm-x3dh-no-opk-v1"        X3DH master secret (without OPK)
"dow-tsm-ratchet-root-v1"       Root key ratchet step
"dow-tsm-ratchet-chain-v1"      Chain key derivation
"dow-tsm-ratchet-message-v1"    Message key derivation
"dow-tsm-msg-encrypt-v1"        Message encryption key from MK
"dow-tsm-msg-nonce-v1"          Message nonce from MK
"dow-tsm-sealed-sender-v1"      Sealed sender encryption
"dow-tsm-storage-v1"            Local storage key
"dow-tsm-group-key-v1"          Group metadata key
```

### 4.3 X3DH Key Derivation

```
// Identity-binding salt (prevents cross-session confusion):
transcript = IK_A_sign.public || IK_B_sign.public
           || EK_A.public || SPK_B_ecdh.public || SPK_B_kem.ek
           || KEM1.ct || KEM2.ct (if OPK used)
           || OPK_B_ecdh.public || OPK_B_kem.ek (if OPK used)
x3dh_salt = SHA-384(transcript)

// With OPK:
DH1 = ECDH(IK_A_ecdh, SPK_B_ecdh)
DH2 = ECDH(EK_A, IK_B_ecdh)
DH3 = ECDH(EK_A, SPK_B_ecdh)
DH4 = ECDH(EK_A, OPK_B_ecdh)
KEM1 = HybridKEM.Encapsulate(SPK_B_kem.ek)
KEM2 = HybridKEM.Encapsulate(OPK_B_kem.ek)

combined = DH1 || DH2 || DH3 || DH4 || KEM1.ss || KEM2.ss  // 288 bytes
master_secret = HKDF-SHA-384(IKM=combined, salt=x3dh_salt, info="dow-tsm-x3dh-v1")

// Without OPK:
combined = DH1 || DH2 || DH3 || KEM1.ss                     // 192 bytes
master_secret = HKDF-SHA-384(IKM=combined, salt=x3dh_salt, info="dow-tsm-x3dh-no-opk-v1")

// Note: The salt binds the derived master secret to the full exchange
// transcript including both parties' identities, all ephemeral keys,
// and KEM ciphertexts. This prevents unknown key-share attacks and
// ensures both parties agree on the session context.
```

---

## 5. Double Ratchet Key Schedule

### 5.1 Session State

```
Session State:
├── RK:  Root Key (48 bytes)
├── CKs: Sending Chain Key (48 bytes)
├── CKr: Receiving Chain Key (48 bytes)
├── DHs: Current ratchet key pair
│   ├── ecdh_secret / ecdh_public  (ECDH P-384)
│   └── kem_dk / kem_ek            (ML-KEM-1024)
├── DHr_ecdh:   Remote party's current ECDH ratchet public key
├── DHr_kem_ek: Remote party's current ML-KEM encapsulation key
├── Ns:  Sending message counter
├── Nr:  Receiving message counter
├── PN:  Previous chain message count
├── pending_kem_ct: KEM ciphertext for next outgoing header (1568 bytes)
└── MKSKIPPED: Map<(ratchet_ecdh_pub, n), MK>  // Skipped message keys
```

### 5.2 Root Key KDF

```
Function: KDF_RK(rk, dh_output)
    PRK = HKDF-Extract(salt=rk, IKM=dh_output)
    new_rk = HKDF-Expand(PRK, "dow-tsm-ratchet-root-v1", 48)
    ck     = HKDF-Expand(PRK, "dow-tsm-ratchet-chain-v1", 48)
    Return (new_rk, ck)
```

### 5.3 Chain Key → Message Key

```
Function: KDF_CK(ck)
    new_ck = HMAC-SHA-384(ck, 0x02)
    mk     = HMAC-SHA-384(ck, 0x01)
    Return (new_ck, mk)

Function: DeriveMessageKeys(mk)
    enc_key = HKDF-Expand(mk, "dow-tsm-msg-encrypt-v1", 32)  // AES-256
    nonce   = HKDF-Expand(mk, "dow-tsm-msg-nonce-v1", 12)    // GCM nonce
    Return (enc_key, nonce)
```

### 5.4 DH Ratchet Step

The ratchet step is asymmetric: the receiving side **decapsulates** the
sender's KEM ciphertext, while the sending side **encapsulates** to the
remote party's KEM public key. Each ratchet header carries both an ECDH
public key and a KEM ciphertext so the recipient can decapsulate.

```
Function: DHRatchetStep_Receive(state, header)
    // Receiving half: decapsulate sender's KEM ct + DH with sender's eph key
1.  state.PN = state.Ns; state.Ns = 0; state.Nr = 0
2.  state.DHr_ecdh = header.dh_ecdh_public
3.  state.DHr_kem_ek = header.kem_ek           // sender's new KEM encaps key
4.  ecdh_ss = ECDH-P384.DH(state.DHs.ecdh_secret, state.DHr_ecdh)
5.  kem_ss = ML-KEM-1024.Decaps(state.DHs.kem_dk, header.kem_ct)
6.  dh_out = HKDF-SHA-384(IKM=kem_ss || ecdh_ss,
                           salt=SHA-384(header.kem_ct || state.DHr_ecdh),
                           info="dow-tsm-ratchet-hybrid-v1", L=48)
7.  (state.RK, state.CKr) = KDF_RK(state.RK, dh_out)
8.  Zeroize(ecdh_ss, kem_ss, dh_out)

Function: DHRatchetStep_Send(state)
    // Sending half: generate new key pair, encapsulate to remote's KEM key
9.  state.DHs = GenerateHybridKeyPair()        // new ECDH + ML-KEM key pair
10. ecdh_ss = ECDH-P384.DH(state.DHs.ecdh_secret, state.DHr_ecdh)
11. (kem_ct, kem_ss) = ML-KEM-1024.Encaps(state.DHr_kem_ek)
12. dh_out = HKDF-SHA-384(IKM=kem_ss || ecdh_ss,
                           salt=SHA-384(kem_ct || state.DHs.ecdh_public),
                           info="dow-tsm-ratchet-hybrid-v1", L=48)
13. (state.RK, state.CKs) = KDF_RK(state.RK, dh_out)
14. state.pending_kem_ct = kem_ct              // attach to next outgoing header
15. Zeroize(ecdh_ss, kem_ss, dh_out)

Function: DHRatchetStep(state, header)
    // Combined: receive then send
    DHRatchetStep_Receive(state, header)
    DHRatchetStep_Send(state)
```

### 5.5 Encrypt / Decrypt

```
Encrypt(state, plaintext, ad):
1. (state.CKs, mk) = KDF_CK(state.CKs)
2. (key, nonce) = DeriveMessageKeys(mk)
3. header = {
       dh_ecdh_public: state.DHs.ecdh_public,   // 49 bytes
       kem_ek:         state.DHs.kem_ek,         // 1568 bytes (sender's new encaps key)
       kem_ct:         state.pending_kem_ct,     // 1568 bytes (encapsulated to remote)
       pn:             state.PN,
       n:              state.Ns
   }
4. ct = AES-256-GCM.Encrypt(key, nonce, plaintext, ad || Serialize(header))
5. state.Ns += 1; Zeroize(mk, key, nonce)
6. Return (header, ct)

Decrypt(state, header, ct, ad):
1. If header.dh_ecdh_public ≠ state.DHr_ecdh:
       SkipMessageKeys(state, header.pn)
       DHRatchetStep(state, header)
2. SkipMessageKeys(state, header.n)
3. (state.CKr, mk) = KDF_CK(state.CKr)
4. (key, nonce) = DeriveMessageKeys(mk)
5. pt = AES-256-GCM.Decrypt(key, nonce, ct, ad || Serialize(header))
6. state.Nr += 1; Zeroize(mk, key, nonce)
7. Return pt
```

### 5.6 Skipped Message Keys

```
Function: SkipMessageKeys(state, until)
    If (until - state.Nr) > MAX_SKIP (1000): Error
    While state.Nr < until:
        (state.CKr, mk) = KDF_CK(state.CKr)
        state.MKSKIPPED[(state.DHr, state.Nr)] = mk
        state.Nr += 1

Skipped key TTL: 7 days
Storage: Encrypted local database
```

---

## 6. Symmetric Encryption

### 6.1 AES-256-GCM Parameters

| Parameter | Value |
|---|---|
| Key size | 256 bits (32 bytes) |
| Nonce size | 96 bits (12 bytes) |
| Tag size | 128 bits (16 bytes) — MUST NOT truncate |
| Max plaintext per key | 1 message (single-use keys) |
| Max plaintext size | 256 KB (protocol limit) |

### 6.2 Nonce Uniqueness

Each message key is unique (from unique chain key position) → deterministic
nonce from HKDF is unique → (key, nonce) pair guaranteed unique without counter.

### 6.3 Associated Data

```
AD = protocol_version (2B) || message_type (1B)
   || sender_ik_hash (48B)                        // SHA-384(IK_sign.public)
   || recipient_ik_hash (48B)                     // SHA-384(IK_sign.public)
   || Serialize(header)

// Note: Both sender and recipient identity hashes use SHA-384 per CNSA 2.0.
// All identity fingerprints throughout the protocol MUST use SHA-384.
// SHA-256 MUST NOT be used for any identity or key fingerprinting.
```

---

## 7. Digital Signatures

### 7.1 ML-DSA-87 (Primary)

Used for: identity signatures, prekey signing, protocol auth, update signing.

All signatures use domain-separated hash:
```
M = SHA-384("dow-tsm-sig-" || purpose || "-v1" || 0x00 || content)
σ = ML-DSA-87.Sign(sk, M)
```

Purposes: `"prekey"`, `"protocol"`, `"update"`, `"audit"`, `"identity"`

### 7.2 SLH-DSA-SHAKE-256f (Backup)

- Hash-based; relies only on hash function security
- ~49 KB signatures — use sparingly
- Each IK registration includes both ML-DSA and SLH-DSA signatures
- If ML-DSA compromised: fall back to SLH-DSA without re-registration

### 7.3 ECDSA P-384 (X.509 Compatibility Only)

Used **only** for TLS client cert auth (CAC/PIV) and IK registration binding.
Not used for any protocol-level signatures.

---

## 8. Random Number Generation

### 8.1 DRBG Architecture

```
OS CSPRNG (SecRandomCopyBytes / getrandom)
    │ Seed (≥ 48 bytes)
    ▼
HMAC_DRBG (SHA-384) — SP 800-90A Rev 1
    Security Strength: 192 bits
    Reseed Interval: 2^48 requests
    Prediction Resistance: Enabled (reseed before key generation)
    Continuous Health Test: Compare consecutive outputs
```

### 8.2 Seeding

| Platform | Source | API |
|---|---|---|
| iOS | Secure Enclave TRNG | `SecRandomCopyBytes` |
| Android | Linux kernel CSPRNG | `getrandom(2)` |

Reseeded from OS CSPRNG before every key generation operation.

---

## 9. Key Serialization & Encoding

### 9.1 Wire Format

| Key Type | Encoding | Size |
|---|---|---|
| ECDH P-384 public | SEC1 compressed | 49 bytes |
| ML-KEM-1024 ek | Raw (FIPS 203) | 1568 bytes |
| ML-KEM-1024 ciphertext | Raw | 1568 bytes |
| ML-DSA-87 public | Raw (FIPS 204) | 2592 bytes |
| ML-DSA-87 signature | Raw | 4627 bytes |

### 9.2 Storage Format

```
StoredKey {
    key_id:      UUID v4,
    algorithm:   AlgorithmIdentifier,
    created_at:  u64,
    expires_at:  Option<u64>,
    wrapped_key: AES-256-GCM(platform_keychain_key, raw_key_bytes,
                              ad = key_id || algorithm || created_at),
    nonce:       [u8; 12],
    tag:         [u8; 16],
}
```

---

## 10. Algorithm Negotiation

### 10.1 Cipher Suite

v1 uses a single mandatory cipher suite:

```
CipherSuite::DOW_TSM_V1 = 0x0001
    KEM:    ML-KEM-1024 ⊕ ECDH-P384 (hybrid)
    Sig:    ML-DSA-87 (primary) + SLH-DSA-SHAKE-256f (backup)
    Enc:    AES-256-GCM
    Hash:   SHA-384
    KDF:    HKDF-SHA-384
    MAC:    HMAC-SHA-384
    DRBG:   HMAC_DRBG (SHA-384)
```

### 10.2 Negotiation Protocol

```
Prekey bundle includes: supported_suites = [0x0001]
Initiator selects: highest mutually supported suite
v1: Only 0x0001 exists — no negotiation needed

Future: New suites added; old suites deprecated with timeline
Constraint: Only CNSA 2.0 approved algorithms in any suite
No downgrade: Non-compliant suites are never offered
```

### 10.3 Version Signaling

```
Envelope header byte 0-1: protocol version (0x0001)
If recipient doesn't support sender's version:
    → Return VERSION_MISMATCH error
    → Sender must upgrade or use compatible version
```

---

## 11. Test Vectors

### 11.1 HKDF-SHA-384 Test Vector

```
IKM  = 0x0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b (22 bytes)
salt = 0x000102030405060708090a0b0c (13 bytes)
info = 0xf0f1f2f3f4f5f6f7f8f9 (10 bytes)
L    = 42

PRK  = HMAC-SHA-384(salt, IKM)
OKM  = HKDF-Expand(PRK, info, 42)
     = [implementation must match RFC 5869 SHA-384 vectors]
```

### 11.2 Protocol Test Vectors

Full protocol test vectors (X3DH + Ratchet round-trip) will be generated
from the reference implementation and published as JSON fixtures:

```json
{
    "test_name": "x3dh_with_opk_then_ratchet",
    "alice_ik_sign_seed": "hex...",
    "alice_ik_ecdh_seed": "hex...",
    "bob_ik_sign_seed": "hex...",
    "bob_ik_ecdh_seed": "hex...",
    "bob_spk_seed": "hex...",
    "bob_opk_seed": "hex...",
    "alice_ephemeral_seed": "hex...",
    "expected_master_secret": "hex...",
    "messages": [
        {
            "sender": "alice",
            "plaintext": "hex...",
            "expected_ciphertext": "hex...",
            "expected_header": "hex..."
        }
    ]
}
```

### 11.3 CAVP Validation

All algorithms will be validated through NIST's Automated Cryptographic
Validation Protocol (ACVP). Test vector files from ACVP will be integrated
into the CI test suite.

---

## 12. Cryptographic Agility Migration

### 12.1 Migration Path: Pure Post-Quantum (2030+)

When CNSA 2.0 permits pure PQ (no hybrid), the migration path:

```
Phase 1 (Current): Hybrid ML-KEM-1024 ⊕ ECDH-P384
    CipherSuite: 0x0001

Phase 2 (2028-2030): Add pure PQ suite
    CipherSuite: 0x0002 = ML-KEM-1024 only (no ECDH)
    Both 0x0001 and 0x0002 supported
    Negotiation selects highest mutual suite

Phase 3 (2030-2033): Deprecate hybrid
    CipherSuite: 0x0001 deprecated (warning in logs)
    CipherSuite: 0x0002 preferred

Phase 4 (2033+): Remove classical
    CipherSuite: 0x0001 removed
    Only pure PQ suites available
```

### 12.2 Migration Path: Algorithm Replacement

If ML-KEM or ML-DSA is found vulnerable:

```
1. NIST publishes advisory
2. Identify replacement algorithm (e.g., new NIST standard)
3. Implement in dow-tsm-crypto behind feature flag
4. Define new CipherSuite (e.g., 0x0003)
5. Deploy to clients via app update
6. Negotiation automatically selects new suite
7. Grace period: old suite supported for 90 days
8. Remove vulnerable algorithm from module
9. Re-submit for FIPS validation (delta evaluation)
```

### 12.3 Backward Compatibility

- Active sessions continue with their established cipher suite
- New sessions use the highest mutually supported suite
- Session reset forces re-negotiation with current best suite
- Server can enforce minimum cipher suite version via policy

---

*End of 02-CRYPTOGRAPHY.md — Continue to [03-PROTOCOL.md](03-PROTOCOL.md)*