# 01 — COMPLIANCE

## Regulatory Frameworks, Control Mappings & Certification Roadmap

> Cross-reference: [00-OVERVIEW.md](00-OVERVIEW.md) §6 for the compliance landscape summary

---

## Table of Contents

1. [Applicable Frameworks](#1-applicable-frameworks)
2. [FIPS 140-3 — Cryptographic Module Validation](#2-fips-140-3--cryptographic-module-validation)
3. [CNSA 2.0 — Algorithm Compliance](#3-cnsa-20--algorithm-compliance)
4. [NIST SP 800-53 Rev 5 — Security Controls (FedRAMP High)](#4-nist-sp-800-53-rev-5--security-controls-fedramp-high)
5. [DISA STIG — System Hardening](#5-disa-stig--system-hardening)
6. [CSfC — Commercial Solutions for Classified](#6-csfc--commercial-solutions-for-classified)
7. [Common Criteria EAL4+](#7-common-criteria-eal4)
8. [ICD 503 — Intelligence Community Risk Management](#8-icd-503--intelligence-community-risk-management)
9. [NIST SP 800-57 — Key Management](#9-nist-sp-800-57--key-management)
10. [NIST SP 800-63B — Digital Identity / Authentication](#10-nist-sp-800-63b--digital-identity--authentication)
11. [Certification Roadmap](#11-certification-roadmap)
12. [Compliance Traceability Matrix](#12-compliance-traceability-matrix)

---

## 1. Applicable Frameworks

| Priority | Framework | Governing Body | Scope | Mandatory? |
|---|---|---|---|---|
| **P0** | FIPS 140-3 | NIST / CMVP | Cryptographic module boundary | Yes — all crypto ops |
| **P0** | CNSA 2.0 | NSA | Algorithm selection for classified | Yes — TS/SCI ceiling |
| **P1** | NIST SP 800-53 Rev 5 (High) | NIST / FedRAMP PMO | Server infrastructure controls | Yes — cloud hosting |
| **P1** | DISA STIG | DISA | Mobile + server hardening | Yes — DoD deployment |
| **P1** | CSfC | NSA | Layered commercial product approval | Yes — classified mobile |
| **P2** | Common Criteria EAL4+ | NIAP / Common Criteria | Product security evaluation | Required for CSfC listing |
| **P2** | ICD 503 | ODNI | IC system risk management | Yes — SCI processing |
| **P3** | NIST SP 800-57 | NIST | Key management lifecycle | Yes — informs design |
| **P3** | NIST SP 800-63B | NIST | Authentication assurance | Yes — AAL3 required |
| **P3** | NIST SP 800-90A/B/C | NIST | Random number generation | Yes — DRBG selection |

**Priority Legend**: P0 = blocks all development; P1 = blocks deployment; P2 = blocks certification; P3 = informs design decisions

---

## 2. FIPS 140-3 — Cryptographic Module Validation

### 2.1 Module Boundary Definition

The FIPS 140-3 cryptographic module is the **Rust core library** (`dow-tsm-crypto`).
Everything outside this boundary — Swift UI, Kotlin UI, server application logic,
network transport — is **not** part of the validated module.

```
┌────────────────────��────────────────────────────────┐
│              FIPS 140-3 MODULE BOUNDARY              │
│                  dow-tsm-crypto                      │
│                                                     │
│  ┌─────────────┐  ┌─────────────┐  ┌────────────┐  │
│  │ Key Mgmt    │  │ Algorithms  │  │ DRBG       │  │
│  │ • Generate  │  │ • AES-256   │  │ • HMAC_DRBG│  │
│  │ • Derive    │  │ • SHA-384   │  │   (SHA-384)│  │
│  │ • Store API │  │ • ECDH P384 │  │ • Seed from│  │
│  │ • Destroy   │  │ • ML-KEM   │  │   OS CSPRNG│  │
│  │ • Zeroize   │  │ • ML-DSA   │  │            │  │
│  │             │  │ • SLH-DSA  │  │            │  │
│  │             │  │ • HKDF     │  │            │  │
│  │             │  │ • HMAC     │  │            │  │
│  └─────────────┘  └─────────────┘  └────────────┘  │
│                                                     │
│  ┌─────────────────────────────────────────────────┐│
│  │ Self-Tests (Power-on + Conditional)             ││
│  │ • KAT for each algorithm                       ││
│  │ • Integrity check (HMAC of module binary)      ││
│  │ • Pairwise consistency for key generation      ││
│  └─────────────────────────────────────────────────┘│
│                                                     │
│  API Surface: Rust FFI exports via UniFFI           │
│  Approved Mode: ONLY CNSA 2.0 algorithms enabled   │
│  Error State: Zeroize all keys, return error code   │
└─────────────────────────────────────────────────────┘

**Explicitly OUTSIDE the module boundary** (not part of FIPS validation):

| Component | Rationale |
|---|---|
| UniFFI-generated Swift/Kotlin bindings | Marshalling layer only; no crypto operations |
| Platform keychain/keystore (iOS Keychain, Android Keystore) | Platform-provided storage; separately validated by Apple/Google |
| Platform TLS stack (`rustls` + `aws-lc-rs`) | Outer transport layer; separately FIPS-validated via `aws-lc-rs` |
| SQLite database engine (`rusqlite`) | Storage engine; encryption performed by `dow-tsm-crypto` before data reaches SQLite |
| Application logic (`dow-tsm-core`, `dow-tsm-protocol`, `dow-tsm-net`) | Protocol and networking; call into `dow-tsm-crypto` for all crypto operations |
| Server application (`dow-tsm-server`) | Relay logic; never performs cryptographic operations on user data |
```

### 2.2 Security Level Targets

| FIPS 140-3 Area | Target Level | Justification |
|---|---|---|
| **Overall** | Level 1 | Software module (no physical boundary). Note: individual areas may target higher levels (see below) — the overall level is the minimum across all areas. |
| Cryptographic Module Specification | Level 1 | Documented module boundary |
| Cryptographic Module Interfaces | Level 1 | Defined API surface |
| Roles, Services, Authentication | Level 2 (aspirational) | Role-based auth (operator vs. admin). Level 2 requires identity-based authentication — achievable via CAC-bound operator roles. This is a stretch goal; Level 1 is acceptable for initial validation. |
| Software/Firmware Security | Level 1 | Rust memory safety; integrity checks |
| Operational Environment | Level 1 | Runs on commodity mobile OS |
| Physical Security | N/A | Software module — no physical requirements |
| Non-Invasive Security | N/A | Software module |
| Sensitive Security Parameter Mgmt | Level 1 | Zeroize on drop; no plaintext export |
| Self-Tests | Level 1 | Power-on KATs + conditional tests |
| Life-Cycle Assurance | Level 2 (aspirational) | CM system, secure delivery, guidance docs. Level 2 requires documented CM procedures and secure delivery — achievable with our CI/CD pipeline and code signing. Stretch goal; Level 1 acceptable initially. |
| Mitigation of Other Attacks | N/A | Documented but not rated |

### 2.3 Approved Algorithms (Module Scope)

Every algorithm in the module must have a CAVP certificate. The following
algorithms will be submitted for validation:

| Algorithm | CAVP Test | Standard | Use |
|---|---|---|---|
| AES-256-GCM | ACVP AES-GCM | FIPS 197 + SP 800-38D | Message encryption, storage encryption |
| SHA-384 | ACVP SHA | FIPS 180-4 | Hashing, KDF input |
| HMAC-SHA-384 | ACVP HMAC | FIPS 198-1 | MAC, KDF, DRBG |
| HKDF-SHA-384 | ACVP KDF | SP 800-56C Rev 2 | Key derivation |
| ECDH P-384 | ACVP KAS-ECC | SP 800-56A Rev 3 | Classical key agreement |
| ECDSA P-384 | ACVP ECDSA | FIPS 186-5 | Transitional signatures (X.509 compat) |
| ML-KEM-1024 | ACVP ML-KEM | FIPS 203 | Post-quantum key encapsulation |
| ML-DSA-87 | ACVP ML-DSA | FIPS 204 | Post-quantum digital signatures |
| SLH-DSA-SHAKE-256f | ACVP SLH-DSA | FIPS 205 | Backup stateless hash-based signatures |
| HMAC_DRBG (SHA-384) | ACVP DRBG | SP 800-90A Rev 1 | Deterministic random bit generation |

### 2.4 Self-Test Requirements

| Test Type | Trigger | Algorithms Tested | Action on Failure |
|---|---|---|---|
| **Power-On Self-Test (POST)** | Module initialization | All approved algorithms (KAT) | Enter error state; zeroize; refuse all operations |
| **Integrity Test** | Module initialization | HMAC-SHA-384 of module binary | Enter error state; refuse all operations |
| **Conditional Self-Test** | Key pair generation | ECDH P-384, ML-KEM-1024, ML-DSA-87 | Zeroize generated keys; return error |
| **Conditional Self-Test** | RNG output | HMAC_DRBG continuous test | Discard output; reseed; retry |

### 2.5 Key Zeroization

All sensitive security parameters (SSPs) must be zeroized when no longer needed:

- Rust `zeroize` crate with `ZeroizeOnDrop` derive macro on all key types
- Stack-allocated keys preferred; heap allocations use `zeroize` + `mlock`
- No key material in log output, error messages, or debug builds
- Panic handler performs emergency zeroization before abort

---

## 3. CNSA 2.0 — Algorithm Compliance

### 3.1 CNSA 2.0 Required Algorithms

| Function | CNSA 2.0 Algorithm | Our Selection | Compliant? |
|---|---|---|---|
| Symmetric encryption | AES-256 | AES-256-GCM | ✅ |
| Hashing | SHA-384 | SHA-384 | ✅ |
| Key agreement (classical) | ECDH P-384 | ECDH P-384 | ✅ |
| Key agreement (post-quantum) | ML-KEM-1024 | ML-KEM-1024 | ✅ |
| Digital signature (post-quantum) | ML-DSA-87 | ML-DSA-87 (primary) | ✅ |
| Digital signature (hash-based backup) | SLH-DSA | SLH-DSA-SHAKE-256f | ✅ |
| Key derivation | HKDF per SP 800-56C | HKDF-SHA-384 | ✅ |
| Random generation | SP 800-90A approved DRBG | HMAC_DRBG (SHA-384) | ✅ |

### 3.2 Algorithms NOT Permitted

The following algorithms are **explicitly excluded** from the system. The
cryptographic module will not implement them, and algorithm negotiation will
reject any attempt to use them:

| Algorithm | Reason for Exclusion |
|---|---|
| RSA (any key size) | Not in CNSA 2.0; deprecated for new systems |
| X25519 / Curve25519 | Not a NIST curve; not in CNSA 2.0 |
| Ed25519 | Not in CNSA 2.0 |
| SHA-256 | Below CNSA 2.0 minimum (SHA-384) |
| ChaCha20-Poly1305 | Not FIPS approved; not in CNSA 2.0 |
| AES-128 | Below CNSA 2.0 minimum (AES-256) |
| AES-256-CBC | GCM required for authenticated encryption |
| CRYSTALS-Kyber (pre-FIPS) | Must use FIPS 203 ML-KEM, not draft Kyber |
| CRYSTALS-Dilithium (pre-FIPS) | Must use FIPS 204 ML-DSA, not draft Dilithium |

### 3.3 Hybrid Key Exchange Rationale

CNSA 2.0 mandates hybrid key exchange (classical + PQ) until 2030, when pure PQ
becomes acceptable. Our hybrid construction:

```
shared_secret = HKDF-SHA-384(
    IKM = ML-KEM-1024_shared_secret || ECDH-P-384_shared_secret,
    salt = session_transcript_hash,
    info = "dow-tsm-hybrid-kem-v1"
)
```

This follows SP 800-56C Rev 2 concatenation KDF approach. Security depends on
the **stronger** of the two components — if either ML-KEM or ECDH remains
unbroken, the shared secret is secure.

---

## 4. NIST SP 800-53 Rev 5 — Security Controls (FedRAMP High)

### 4.1 Control Families — Coverage Map

FedRAMP High baseline requires 421 controls across 20 families. The following
maps each family to system components and implementation approach.

| Family | ID | Controls | Primary Component | Implementation Approach |
|---|---|---|---|---|
| Access Control | AC | 25 | Server + Client | CAC/PIV auth; RBAC; session management |
| Awareness & Training | AT | 4 | Operations | Security training program; documented in 07-OPERATIONS |
| Audit & Accountability | AU | 16 | Server + Client | Append-only audit log; SIEM export; tamper evidence |
| Assessment & Authorization | CA | 9 | Operations | Continuous monitoring; POA&M tracking |
| Configuration Management | CM | 11 | All | Immutable infrastructure; IaC; STIG baselines |
| Contingency Planning | CP | 13 | Server | Multi-region; automated failover; backup/restore |
| Identification & Authentication | IA | 12 | Client + Server | CAC/PIV X.509; OCSP; no passwords |
| Incident Response | IR | 10 | Operations | IR playbook; automated alerting; forensic capability |
| Maintenance | MA | 6 | Operations | Patch management; vulnerability scanning |
| Media Protection | MP | 8 | Client | Encrypted storage; secure delete; no removable media |
| Physical & Environmental | PE | 20 | Infrastructure | Data center controls (cloud provider + overlay) |
| Planning | PL | 4 | Operations | System security plan; rules of behavior |
| Personnel Security | PS | 8 | Operations | Background checks; access agreements; separation |
| Risk Assessment | RA | 5 | Operations | Continuous vulnerability assessment; threat modeling |
| System & Services Acquisition | SA | 22 | Development | Secure SDLC; supply chain risk management; SBOM |
| System & Communications Protection | SC | 44 | All | E2EE; TLS 1.3; network segmentation; FIPS crypto |
| System & Information Integrity | SI | 16 | All | Integrity monitoring; malware defense; patching |
| Program Management | PM | 16 | Operations | ISSO/ISSM roles; continuous monitoring program |
| PII Processing | PT | 8 | Client + Server | Minimal PII; no phone numbers; encrypted identifiers |
| Supply Chain Risk Management | SR | 12 | Development | cargo-vet; cargo-deny; reproducible builds |

### 4.2 Critical Control Deep-Dives

#### SC-8: Transmission Confidentiality and Integrity

| Enhancement | Requirement | Implementation |
|---|---|---|
| SC-8 (base) | Protect confidentiality and integrity of transmitted info | E2EE via Double Ratchet + mTLS 1.3 |
| SC-8(1) | Cryptographic protection | FIPS-validated AES-256-GCM + HKDF-SHA-384 |
| SC-8(2) | Pre/post transmission handling | Encrypted at rest on device; zeroize on send confirmation |

#### SC-12: Cryptographic Key Establishment and Management

| Enhancement | Requirement | Implementation |
|---|---|---|
| SC-12 (base) | Establish and manage crypto keys | HKDF-SHA-384 key hierarchy; see 02-CRYPTOGRAPHY |
| SC-12(1) | NIST-compliant key management | SP 800-57 lifecycle; documented in §9 below |
| SC-12(2) | Symmetric keys using FIPS-approved methods | HKDF from hybrid KEM output |
| SC-12(3) | Asymmetric keys using FIPS-approved methods | ECDH P-384 + ML-KEM-1024 key generation |

#### SC-13: Cryptographic Protection

| Enhancement | Requirement | Implementation |
|---|---|---|
| SC-13 (base) | FIPS-validated cryptography | All crypto via dow-tsm-crypto FIPS module |
| SC-13(1) | NSA-approved for classified | CNSA 2.0 algorithm suite; see §3 above |

#### IA-2: Identification and Authentication (Organizational Users)

| Enhancement | Requirement | Implementation |
|---|---|---|
| IA-2 (base) | Uniquely identify and authenticate users | CAC/PIV X.509 certificate |
| IA-2(1) | Multi-factor to privileged accounts | CAC (something you have) + PIN (something you know) |
| IA-2(2) | Multi-factor to non-privileged accounts | Same — all users use CAC/PIV |
| IA-2(6) | Access to accounts — separate device | CAC is a separate hardware token |
| IA-2(12) | PIV credential acceptance | Native PIV support via platform smart card APIs |

#### AU-2: Audit Events

| Event Category | Events Logged | Sensitive Data Handling |
|---|---|---|
| Authentication | Login, logout, failed auth, CAC insertion/removal | No credentials logged |
| Key Management | Key generation, rotation, destruction, prekey upload | No key material logged |
| Message Relay | Message ID, timestamp, sender hash, recipient hash, size | No plaintext, no cleartext metadata |
| Administrative | Config changes, user provisioning, role changes | Full audit trail |
| Security | Self-test results, integrity failures, anomalies | Alert on failure |

---

## 5. DISA STIG — System Hardening

### 5.1 Applicable STIGs

| STIG | Version | Applicability |
|---|---|---|
| Apple iOS/iPadOS STIG | V2R1+ | iOS client on GFE |
| Google Android STIG | V2R1+ | Android client on GFE |
| Application Security & Development STIG | V5R3+ | Application code |
| Container Platform STIG | V1R4+ | Server containers (if containerized) |
| PostgreSQL STIG | V2R3+ | Database (if PostgreSQL selected) |
| Transport Layer Security STIG | V2R2+ | TLS configuration |
| Web Server STIG | V2R5+ | API server |

### 5.2 Key STIG Requirements — Mobile Client

| STIG ID | Requirement | Implementation |
|---|---|---|
| APPLE-XX-000100 | Device must enforce a screen lock timeout ≤ 15 min | MDM policy; app enforces 5 min auto-lock |
| APPLE-XX-000200 | Device must not allow backup to non-DoD systems | MDM restriction; app excludes data from backup |
| APPLE-XX-000300 | Device must use DoD PKI for authentication | CAC/PIV via CryptoTokenKit (iOS) / SmartCardIO (Android) |
| APPLE-XX-000400 | Device must disable screenshot capture for classified apps | `UIScreen.isCaptured` detection; blank screen on capture |
| APPLE-XX-000500 | Device must wipe after 10 failed unlock attempts | MDM policy; app performs local key destruction |
| ANDROID-XX-000100 | Device must enforce full-disk encryption | Verified by app at launch; refuse to run if unencrypted |
| ANDROID-XX-000200 | Device must disable USB debugging | MDM policy; app checks `Settings.Secure.ADB_ENABLED` |

### 5.3 Key STIG Requirements — Server

| STIG ID | Requirement | Implementation |
|---|---|---|
| SRG-APP-000014 | Use FIPS-validated crypto for data in transit | mTLS 1.3 with CNSA 2.0 cipher suites |
| SRG-APP-000015 | Use FIPS-validated crypto for data at rest | AES-256-GCM for all stored data |
| SRG-APP-000033 | Enforce approved TLS versions only | TLS 1.3 only; TLS 1.2 and below disabled |
| SRG-APP-000065 | Enforce account lockout after failures | 5 failed attempts → 30 min lockout |
| SRG-APP-000089 | Generate audit records for defined events | All events in AU-2 table above |
| SRG-APP-000108 | Protect audit records from unauthorized modification | Append-only log; cryptographic chaining |
| SRG-APP-000148 | Unique session identifiers | Cryptographic session ID per Double Ratchet session |
| SRG-APP-000175 | Validate certificates by constructing cert path | Full chain validation to DoD Root CA |
| SRG-APP-000219 | Protect the integrity of transmitted information | E2EE + mTLS; HMAC on all protocol messages |

---

## 6. CSfC — Commercial Solutions for Classified

### 6.1 CSfC Architecture

CSfC requires a **layered** approach — two independent layers of encryption from
different vendors (or validated modules). Our architecture:

```
┌─────────────────────────────────────────────┐
│           OUTER LAYER (Transport)            │
│  mTLS 1.3 — CNSA 2.0 cipher suite          │
│  • TLS_AES_256_GCM_SHA384                   │
│  • ECDHE P-384 key exchange                 │
│  • Server cert: ECDSA P-384                 │
│  • Client cert: CAC/PIV X.509              │
│  Component: Platform TLS stack (validated)   │
└─────────────────────────────────────────────┘
                    │
                    ▼
┌─────────────────────────────────────────────┐
│           INNER LAYER (Application)          │
│  E2EE — Double Ratchet with CNSA 2.0       │
│  • AES-256-GCM per-message encryption       │
│  • Hybrid PQ KEM key agreement             │
│  • ML-DSA-87 identity signatures            │
│  Component: dow-tsm-crypto (FIPS module)    │
└─────────────────────────────────────────────┘
```

### 6.2 CSfC Component Requirements

| Component Type | CSfC Requirement | Our Approach |
|---|---|---|
| **Inner Data-at-Rest** | NIAP-evaluated FDE or file encryption | Platform FDE (iOS/Android) + app-level AES-256-GCM |
| **Outer Data-at-Rest** | Second layer of encryption | TEE-protected key wrapping |
| **Inner Data-in-Transit** | NIAP-evaluated VPN or TLS | dow-tsm-crypto E2EE layer |
| **Outer Data-in-Transit** | Second layer (different product) | Platform mTLS 1.3 |
| **Mobile Platform** | NIAP-evaluated mobile OS | iOS / Android with NIAP PP conformance |

### 6.3 CSfC Listing Path

1. Achieve FIPS 140-3 validation for `dow-tsm-crypto`
2. Complete Common Criteria evaluation against relevant Protection Profile
3. Submit to NSA CSfC Components List
4. Document approved CSfC architecture with two independent layers

---

## 7. Common Criteria EAL4+

### 7.1 Target Protection Profile

The evaluation will target conformance to:

- **PP_APP_v1.4** — Protection Profile for Application Software
- **PP_MDF_v3.3** — Protection Profile for Mobile Device Fundamentals (for platform claims)
- **EP_ESM_AC_v2.1** — Extended Package for Enterprise Security Management — Access Control

### 7.2 Security Functional Requirements (SFRs) — Key Mappings

| SFR | Requirement | Implementation |
|---|---|---|
| FCS_CKM.1 | Cryptographic key generation | ECDH P-384, ML-KEM-1024, ML-DSA-87 via FIPS module |
| FCS_CKM.2 | Cryptographic key distribution | X3DH prekey protocol; server-mediated prekey bundles |
| FCS_CKM.4 | Cryptographic key destruction | `zeroize` on drop; platform keychain secure delete |
| FCS_COP.1(1) | Encryption/decryption | AES-256-GCM |
| FCS_COP.1(2) | Hashing | SHA-384 |
| FCS_COP.1(3) | Signing | ML-DSA-87, SLH-DSA-SHAKE-256f |
| FCS_COP.1(4) | Keyed hashing | HMAC-SHA-384 |
| FCS_RBG_EXT.1 | Random bit generation | HMAC_DRBG seeded from OS CSPRNG |
| FCS_TLSC_EXT.1 | TLS client protocol | TLS 1.3 with CNSA 2.0 cipher suites |
| FDP_DAR_EXT.1 | Data-at-rest protection | AES-256-GCM; keys in TEE/Secure Enclave |
| FIA_X509_EXT.1 | X.509 certificate validation | Full chain to DoD Root CA; OCSP checking |
| FIA_X509_EXT.2 | X.509 certificate authentication | CAC/PIV client certificate for mTLS |
| FMT_SMF_EXT.1 | Security management functions | MDM policy enforcement; remote wipe |
| FPT_AEX_EXT.1 | Anti-exploitation | ASLR, stack canaries, Rust memory safety |
| FPT_TUD_EXT.1 | Trusted update | Code-signed updates; ML-DSA-87 signature verification |

### 7.3 Security Assurance Requirements (SARs)

EAL4+ adds augmented assurance:

| SAR | Requirement | Deliverable |
|---|---|---|
| ADV_ARC.1 | Security architecture description | Architecture document (04-ARCHITECTURE) |
| ADV_FSP.4 | Complete functional specification | API documentation + this spec |
| ADV_IMP.1 | Implementation representation | Source code access for evaluator |
| ADV_TDS.3 | Architectural design | Module decomposition document |
| AGD_OPE.1 | Operational user guidance | Administrator and user guides |
| AGD_PRE.1 | Preparative procedures | Installation and configuration guide |
| ALC_CMC.4 | Production support and procedures | Build system documentation (06-IMPLEMENTATION) |
| ALC_CMS.4 | Problem tracking CM coverage | Issue tracker with security classification |
| ALC_DEL.1 | Delivery procedures | Secure software delivery process |
| ALC_DVS.1 | Development security | Secure development environment documentation |
| ALC_FLR.2 | Flaw reporting procedures | Vulnerability disclosure and patch process |
| ATE_COV.2 | Analysis of coverage | Test coverage report (≥ 90% for crypto module) |
| ATE_DPT.2 | Testing: security enforcing modules | Penetration testing + fuzzing results |
| ATE_FUN.1 | Functional testing | Test suite with CAVP vectors |
| AVA_VAN.3 | Vulnerability analysis | Independent penetration test report |

---

## 8. ICD 503 — Intelligence Community Risk Management

### 8.1 Applicability

ICD 503 governs risk management for IC information systems processing SCI.
Since the system has a TS/SCI ceiling, ICD 503 applies.

### 8.2 Key Requirements

| ICD 503 Area | Requirement | Implementation |
|---|---|---|
| **System Categorization** | Categorize per CNSSI 1253 | HIGH-HIGH-HIGH (C-I-A) |
| **Security Control Selection** | NIST 800-53 High + IC overlay | FedRAMP High + IC-specific controls |
| **Risk Assessment** | Threat-informed risk assessment | Threat model in 00-OVERVIEW §4 |
| **Authorization** | ATO from DAA/AO | Documentation package prepared for ATO submission |
| **Continuous Monitoring** | Ongoing assessment | Automated vulnerability scanning; SIEM; POA&M |
| **Incident Response** | IC-specific IR procedures | IR plan in 07-OPERATIONS with IC notification chain |
| **Cross-Domain** | Cross-domain solution if bridging networks | Not applicable — single classification level per deployment |

### 8.3 CNSSI 1253 Security Categorization

```
System: Department of War Top Secret Messenger
Classification: TOP SECRET / SCI
Impact Levels: Confidentiality=HIGH, Integrity=HIGH, Availability=HIGH

Categorization: {(Confidentiality, HIGH), (Integrity, HIGH), (Availability, HIGH)}

Baseline: NIST 800-53 HIGH + IC Overlay + DoW-specific overlay
```

---

## 9. NIST SP 800-57 — Key Management

### 9.1 Key Types and Lifecycle

| Key Type | Algorithm | Lifetime | Generation | Storage | Destruction |
|---|---|---|---|---|---|
| **Identity Key (IK)** | ML-DSA-87 | Device lifetime (re-key annually) | On-device DRBG | TEE / Secure Enclave | Zeroize on device wipe |
| **Signed Prekey (SPK)** | ECDH P-384 + ML-KEM-1024 | 7-30 days (configurable) | On-device DRBG | TEE / Secure Enclave | Zeroize after rotation + grace period |
| **One-Time Prekey (OPK)** | ECDH P-384 + ML-KEM-1024 | Single use | On-device DRBG; batch of 100 | TEE / Secure Enclave | Zeroize immediately after use |
| **Root Key (RK)** | Derived (HKDF-SHA-384) | Per-session; evolves with DH ratchet | Derived from X3DH | Memory only (zeroize on drop) | Zeroize on ratchet step |
| **Chain Key (CK)** | Derived (HKDF-SHA-384) | Per-message; one step of symmetric ratchet | Derived from RK | Memory only | Zeroize after deriving message key |
| **Message Key (MK)** | Derived (HKDF-SHA-384) | Single use | Derived from CK | Memory only | Zeroize immediately after encrypt/decrypt |
| **Storage Key** | AES-256 | Device lifetime | Derived from platform keychain | TEE / Secure Enclave | Zeroize on device wipe |

### 9.2 Key Lifecycle States (SP 800-57 Part 1)

```
Pre-Activation → Active → Deactivated → Compromised → Destroyed
                                ↓
                          Suspended (temporary hold)
```

| State | Permitted Operations | Transition Trigger |
|---|---|---|
| **Pre-Activation** | None (generated but not yet distributed) | Prekey uploaded to server |
| **Active** | Encrypt, decrypt, sign, verify, derive | Normal operation |
| **Deactivated** | Decrypt only (old messages); no new encryption | Key rotation; expiry |
| **Suspended** | No operations | Suspected compromise; pending investigation |
| **Compromised** | No operations; trigger session reset | Confirmed compromise |
| **Destroyed** | N/A — key material zeroized | End of lifecycle; device wipe; user deprovisioning |

### 9.3 Key Rotation Schedule

| Key Type | Rotation Trigger | Grace Period |
|---|---|---|
| Identity Key | Annual or on suspected compromise | 48h overlap for message decryption |
| Signed Prekey | Every 7 days (configurable to 30) | Previous SPK retained for 48h |
| One-Time Prekeys | Consumed on use; replenished when < 20 remain | N/A — single use |
| Session Keys (RK/CK/MK) | Every DH ratchet step / every message | None — immediate zeroization |

---

## 10. NIST SP 800-63B — Digital Identity / Authentication

### 10.1 Authentication Assurance Level

The system requires **AAL3** — the highest assurance level:

| AAL3 Requirement | Implementation |
|---|---|
| Multi-factor authentication | CAC/PIV (hardware token) + PIN |
| Hardware-based authenticator | CAC/PIV smart card (FIPS 201-3) |
| Verifier impersonation resistance | mTLS with certificate pinning |
| Replay resistance | TLS 1.3 session tickets; nonce in challenge-response |
| Authentication intent | User must physically insert/tap CAC and enter PIN |
| Phishing resistance | Certificate-based auth; no passwords to phish |

### 10.2 Authentication Flow

```
1. User inserts CAC into reader (or taps NFC-enabled PIV)
2. App detects card via CryptoTokenKit (iOS) / SmartCardIO (Android)
3. App prompts for CAC PIN
4. App reads X.509 authentication certificate from card
5. App validates certificate chain to DoD Root CA
6. App checks OCSP responder for revocation status
7. App uses private key on card to sign TLS client certificate challenge
8. Server validates client certificate + signature
9. Server checks OCSP independently
10. Session established with mutual authentication
```

### 10.3 Session Management

| Parameter | Value | Rationale |
|---|---|---|
| Session timeout (idle) | 15 minutes | STIG requirement; configurable by MDM |
| Session timeout (absolute) | 12 hours | Force re-authentication daily |
| Re-authentication trigger | App backgrounded > 5 min | Prevent unauthorized access on shared device |
| CAC removal behavior | Immediate session termination | Hardware token is the authentication factor |
| Failed PIN attempts | 3 → card locked (CAC standard) | Hardware-enforced; not application-controlled |

---

## 11. Certification Roadmap

### 11.1 Phase Timeline

```
Phase 1: Development + FIPS Preparation (Months 1-12)
├── Implement dow-tsm-crypto module
├── CAVP algorithm testing (automated via ACVP)
├── Engage FIPS 140-3 testing lab
├── Begin CC evaluation preparation (Security Target document)
└── STIG compliance self-assessment

Phase 2: FIPS Validation (Months 9-18, overlaps Phase 1)
├── Submit to CMVP via accredited lab
├── Lab testing (IUT — Implementation Under Test)
├── Address lab findings
├── CMVP review queue (historically 6-12 months)
└── Certificate issued

Phase 3: Common Criteria Evaluation (Months 12-24)
├── Security Target finalized
├── Evaluation by NIAP-approved lab (CCTL)
├── Evaluator testing + vulnerability analysis
├── Evaluation Technical Report (ETR)
└── Certificate issued; NIAP PCL listing

Phase 4: CSfC Listing (Months 24-30)
├── Submit FIPS + CC certificates to NSA
├── CSfC architecture review
├── Component listing on CSfC Components List
└── Approved for classified deployment

Phase 5: FedRAMP + ATO (Months 18-30, parallel with Phase 3-4)
├── 3PAO assessment
├── FedRAMP High authorization package
├── Agency ATO with IC overlay
└── Continuous monitoring program activated
```

### 11.2 Cost Estimates (Order of Magnitude)

| Activity | Estimated Cost | Duration |
|---|---|---|
| FIPS 140-3 validation | $150K - $350K | 12-18 months |
| Common Criteria EAL4+ | $300K - $600K | 12-18 months |
| FedRAMP High 3PAO assessment | $500K - $1M | 6-12 months |
| DISA STIG development | $100K - $200K | 3-6 months |
| Penetration testing (annual) | $100K - $200K | 4-6 weeks |
| **Total certification budget** | **$1.15M - $2.35M** | **24-30 months** |

---

## 12. Compliance Traceability Matrix

This matrix maps each major system capability to its governing requirements:

| Capability | FIPS 140-3 | CNSA 2.0 | 800-53 | STIG | CSfC | CC | ICD 503 |
|---|---|---|---|---|---|---|---|
| E2EE messaging | §2.3 | §3.1 | SC-8, SC-13 | SRG-APP-000014 | Inner DIT | FCS_COP.1 | — |
| CAC/PIV authentication | — | — | IA-2 | §5.2 | — | FIA_X509 | §8.2 |
| Key management | §2.3, §2.5 | §3.1 | SC-12 | — | — | FCS_CKM | §8.2 |
| Audit logging | — | — | AU-2 | SRG-APP-000089 | — | — | §8.2 |
| Data at rest encryption | §2.3 | §3.1 | SC-28 | SRG-APP-000015 | Inner DAR | FDP_DAR | — |
| TLS transport | — | §3.1 | SC-8(1) | SRG-APP-000033 | Outer DIT | FCS_TLSC | — |
| Secure updates | — | — | SI-7 | — | — | FPT_TUD | — |
| Remote wipe | — | — | MP-6 | §5.2 | — | FMT_SMF | — |
| Random generation | §2.3 | — | — | — | — | FCS_RBG | — |
| Anti-exploitation | — | — | SI-16 | — | — | FPT_AEX | — |

---

*End of 01-COMPLIANCE.md — Continue to [02-CRYPTOGRAPHY.md](02-CRYPTOGRAPHY.md)*