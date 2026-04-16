# 00 — OVERVIEW

## Department of War Top Secret Messenger — System Specification

| Field | Value |
|---|---|
| **Classification Ceiling** | TOP SECRET / SCI |
| **Document Version** | 0.1.0-DRAFT |
| **Date** | 2025-07-11 |
| **Authority** | DoW Chief Information Officer |
| **Distribution** | FOUO — Pre-decisional Draft |

---

## Table of Contents

1. [Executive Summary](#1-executive-summary)
2. [Problem Statement](#2-problem-statement)
3. [Design Philosophy](#3-design-philosophy)
4. [Threat Model](#4-threat-model)
5. [System Identity](#5-system-identity)
6. [Compliance Landscape](#6-compliance-landscape)
7. [Technology Decisions](#7-technology-decisions)
8. [Document Map](#8-document-map)
9. [Glossary](#9-glossary)

---

## 1. Executive Summary

The Department of War Top Secret Messenger (working title) is a purpose-built
secure messaging platform designed to replace commercial messaging applications
(Signal, WhatsApp, Wickr) for communications at the **TOP SECRET / SCI** level
within the Department of War and authorized interagency partners.

### Why Not Signal?

Signal Protocol is the gold standard for commercial end-to-end encryption. It is
**not suitable** for TS/SCI government use for the following reasons:

| Gap | Signal Today | Required |
|---|---|---|
| **Key Agreement** | X25519 (Curve25519) | ECDH P-384 (CNSA 2.0) |
| **Hash / KDF** | SHA-256 / HKDF-SHA-256 | SHA-384 / HKDF-SHA-384 (CNSA 2.0) |
| **Post-Quantum KEM** | CRYSTALS-Kyber-1024 (draft) | ML-KEM-1024 (FIPS 203, mandatory by 2030) |
| **Signatures** | Ed25519 | ML-DSA-87 primary + SLH-DSA-SHAKE-256f backup (FIPS 204/205) |
| **Symmetric Cipher** | AES-256-CBC (messages) | AES-256-GCM (FIPS 197 + SP 800-38D) |
| **FIPS Validation** | None | FIPS 140-3 Level 1 minimum (software module) |
| **Authentication** | Phone number + PIN | CAC / PIV (X.509 + OCSP), no phone dependency |
| **Identity Binding** | Trust-on-first-use (TOFU) | PKI-anchored with OCSP stapling |
| **Audit** | None | Immutable audit log, SIEM integration |
| **Ratchet Label** | `WhisperText_X25519_SHA-256_CRYSTALS-KYBER-1024` | Must be rebuilt with CNSA 2.0 primitives |
| **Certification** | N/A | CSfC-listed components, DISA STIG, CC EAL4+ |

Signal's cryptographic core (`libsignal`) hardcodes X25519 and SHA-256 throughout
its ratchet, sealed-sender, and session layers. These are **not parameterized** —
replacing them requires a ground-up reimplementation of the Double Ratchet and
X3DH (or PQXDH) protocols with CNSA 2.0 primitives.

### What This System Delivers

A **from-scratch** secure messenger built on:

- **Rust core library** — memory-safe, FIPS-validated cryptographic module
- **Swift (iOS) + Kotlin (Android) clients** — native UX via UniFFI bindings
- **Hybrid post-quantum key exchange** — ML-KEM-1024 ⊕ ECDH-P-384
- **CNSA 2.0 compliant** — every primitive on the approved list
- **Zero-trust architecture** — server never sees plaintext, metadata minimized
- **CAC/PIV authentication** — hardware-bound identity, no phone numbers
- **Designed for certification** — FedRAMP High, DISA STIG, CC EAL4+

---

## 2. Problem Statement

### 2.1 Operational Need

Warfighters, intelligence analysts, and senior leadership require a mobile-first
secure messaging capability that:

1. Operates at **TS/SCI** classification on government-furnished equipment (GFE)
2. Provides **end-to-end encryption** where the server infrastructure has
   **no access** to plaintext message content and **minimal access** to metadata
   (see §3.1 P2 for the minimal-knowledge principle)
3. Supports **1:1 messaging, group messaging, file transfer, and voice notes**
   as initial capabilities, with voice/video calls on the roadmap
4. Functions on **NIPR, SIPR, and JWICS** networks with graceful degradation
5. Authenticates users via **CAC/PIV smart cards** — no phone numbers, no PINs
6. Produces **auditable evidence** of message delivery without exposing content
7. Resists **nation-state adversaries** including quantum-capable attackers
   (Cryptographically Relevant Quantum Computer — CRQC timeline: 2030-2040)

### 2.2 Current State

Existing solutions fall into two categories:

**Commercial (Signal, WhatsApp, Wickr):**
- Strong encryption but non-compliant primitives
- No FIPS validation, no CAC integration
- Phone-number identity model incompatible with operational security
- No audit trail, no SIEM integration
- Vendor-controlled infrastructure outside government enclaves

**Government (SIPRNet email, JWICS chat):**
- Compliant but poor user experience
- Not mobile-first
- High latency, limited availability
- No modern E2EE — rely on network-layer classification

Neither category meets the requirement for a **mobile-first, E2EE, TS/SCI-rated
messenger with modern UX**.

### 2.3 Success Criteria

| Criterion | Measurable Target |
|---|---|
| Message confidentiality | Zero plaintext exposure at server; forward secrecy within 1 ratchet step |
| Authentication | CAC/PIV X.509 chain validated to DoD Root CA, OCSP checked < 24h |
| Post-quantum readiness | Hybrid KEM active from day one; pure PQ migration path documented |
| Compliance | Pass DISA STIG checklist; FedRAMP High readiness assessment |
| Availability | 99.9% uptime on primary network; offline queueing for 72h |
| Latency | Message delivery < 500ms on-network (P95) |
| Audit | Every auth event, key rotation, and message relay logged to SIEM |

---

## 3. Design Philosophy

### 3.1 Core Principles

**P1 — Compliance by Construction**
Every cryptographic primitive, protocol step, and key lifecycle decision is
derived from CNSA 2.0, FIPS 140-3, and SP 800-57. Compliance is not bolted on
after the fact — it is the foundation the system is built upon.

**P2 — Zero Trust, Minimal Knowledge**
The server is an **untrusted relay**. It never possesses plaintext and never holds
long-term decryption keys. However, the server necessarily observes some
operational metadata (see [04-ARCHITECTURE.md](04-ARCHITECTURE.md) §3 for the
honest metadata table). We use the term **"minimal-knowledge"** rather than
"zero-knowledge" to accurately reflect that the server sees:
- Encrypted envelope sizes and delivery timestamps
- Sender certificate (for sealed sender validation, short-lived)
- Recipient device ID (for routing)
- IP addresses (at transport layer, not logged in cleartext)

Metadata is minimized through sealed-sender techniques adapted from Signal's
design but rebuilt with compliant primitives. The goal is to reduce server
knowledge to the **operational minimum** required for message relay.

**P3 — Cryptographic Agility with Guardrails**
The system supports algorithm negotiation to enable future primitive upgrades
(e.g., transitioning from ML-KEM-1024 to a future NIST standard). However,
agility is **constrained** — the negotiation space only includes CNSA 2.0
approved algorithms. There is no downgrade path to non-compliant primitives.

**P4 — Defense in Depth**
Security does not depend on any single layer:

| Layer | Mechanism |
|---|---|
| Identity | CAC/PIV hardware token + X.509 PKI |
| Transport | mTLS 1.3 with CNSA 2.0 cipher suites |
| Session | Hybrid PQ Double Ratchet (per-message forward secrecy) |
| Storage | AES-256-GCM at rest, keys in platform keychain/TEE |
| Platform | iOS/Android hardening (no screenshots, no backups, secure enclave) |
| Server | TEE enclaves for metadata processing, encrypted-at-rest databases |
| Audit | Append-only log, cryptographic commitment, SIEM export |

**P5 — Native Performance, Shared Core**
The cryptographic engine and protocol state machine are implemented **once** in
Rust and exposed to Swift and Kotlin via Mozilla's UniFFI. This ensures:

- Single source of truth for security-critical code
- FIPS validation targets one codebase
- Platform teams focus on UX, not crypto implementation
- Consistent behavior across iOS and Android

**P6 — Offline-First Resilience**
Disconnected operations are expected in field conditions. The system:

- Queues outbound messages locally with encrypted store-and-forward
- Pre-distributes one-time prekeys in batches to reduce server round-trips
- Supports asynchronous key exchange (recipient offline during session init)
- Degrades gracefully: no crash, no plaintext leak, no state corruption

### 3.2 Non-Goals (Explicit Exclusions)

| Exclusion | Rationale |
|---|---|
| Browser / web client | WebCrypto API cannot provide FIPS 140-3 Level 1; attack surface too large |
| Desktop client (v1) | Mobile-first; desktop deferred to v2 after mobile certification |
| Federation with commercial messengers | No interop with Signal/WhatsApp; closed ecosystem by design |
| Anonymity | Users are authenticated DoW personnel; anonymity is antithetical to audit |
| Custom cryptographic primitives | Only NIST-standardized, FIPS-validated algorithms; no novel crypto |

---

## 4. Threat Model

### 4.1 Adversary Classes

| ID | Adversary | Capability | Examples |
|---|---|---|---|
| **A1** | Nation-State SIGINT | Passive collection of all network traffic; active MITM on non-pinned connections; quantum computing (CRQC) within planning horizon | NSA-peer agencies, MSS, GRU, GCHQ |
| **A2** | Nation-State CNE | Targeted device exploitation, supply chain compromise, zero-day exploits against mobile OS | APT groups (APT28, APT41, Equation Group) |
| **A3** | Insider Threat | Authorized user with valid CAC; attempts exfiltration, unauthorized sharing, or coercion | Disgruntled employee, recruited asset |
| **A4** | Compromised Server | Attacker gains root on relay infrastructure; can read/modify stored data, inject messages | Server-side breach, cloud provider compromise |
| **A5** | Physical Device Theft | Attacker obtains unlocked or locked GFE device | Battlefield loss, theft, border seizure |
| **A6** | Supply Chain | Compromised dependencies, malicious crate injection, tampered build pipeline | SolarWinds-class attacks, typosquatting |

### 4.2 Threat Matrix

| Threat | Adversary | Mitigation | Spec Reference |
|---|---|---|---|
| Passive traffic collection | A1 | Hybrid PQ KEM + mTLS; no plaintext metadata | `02-CRYPTOGRAPHY`, `03-PROTOCOL` |
| Quantum decryption of archived traffic | A1 | ML-KEM-1024 hybrid from day one; "harvest now, decrypt later" defeated | `02-CRYPTOGRAPHY §KEM` |
| MITM on key exchange | A1, A4 | CAC/PIV identity binding; certificate pinning; X3DH with signed prekeys | `03-PROTOCOL §X3DH` |
| Server compromise | A4 | Zero-knowledge server; sealed sender; encrypted-at-rest; TEE for routing | `04-ARCHITECTURE §Server` |
| Device theft (locked) | A5 | Platform keychain/TEE; biometric + CAC unlock; remote wipe | `05-MOBILE §Device Security` |
| Device theft (unlocked) | A5 | Auto-lock timer; disappearing messages; no export; screenshot prevention | `05-MOBILE §Data Protection` |
| Insider exfiltration | A3 | No copy/paste to external apps; watermarked screenshots; audit log | `05-MOBILE`, `07-OPERATIONS` |
| Malicious dependency | A6 | `cargo-vet`, `cargo-deny`, reproducible builds, SBOM generation | `06-IMPLEMENTATION §Supply Chain` |
| Rogue push notification | A2 | No message content in push payload; silent push with encrypted signal | `05-MOBILE §Push` |
| Key compromise impersonation | A1, A3 | Ratchet forward secrecy; session reset on anomaly; key transparency log | `03-PROTOCOL §Ratchet` |
| Metadata correlation | A1, A4 | Sealed sender; uniform message sizes; traffic padding | `03-PROTOCOL §Sealed Sender` |

### 4.3 Trust Boundaries

```
┌─────────────────────────────────────────────────────────┐
│                    TRUSTED DOMAIN                        │
│                                                         │
│  ┌──────────┐    ┌──────────────┐    ┌──────────────┐  │
│  │ CAC/PIV  │───▶│  Mobile App  │───▶│  Rust Core   │  │
│  │ Hardware │    │  (Swift/     │    │  (FIPS       │  │
│  │ Token    │    │   Kotlin)    │    │   Module)    │  │
│  └──────────┘    └──────┬───────┘    └──────────────┘  │
│                         │                               │
└─────────────────────────┼───────────────────────────────┘
                          │ mTLS 1.3 (CNSA 2.0)
                          │
┌─────────────────────────┼───────────────────────────────┐
│                  UNTRUSTED DOMAIN                        │
│                         │                               │
│  ┌──────────────────────▼────────────────────────────┐  │
│  │              Relay Server (minimal-knowledge)       │  │
│  │  • Encrypted message store (no plaintext access)  │  │
│  │  • Prekey distribution                            │  │
│  │  • Delivery receipts (encrypted)                  │  │
│  │  • Audit log (append-only, signed)                │  │
│  │  • Sees: envelope sizes, timestamps, routing IDs  │  │
│  └───────────────────────────────────────────────────┘  │
│                                                         │
└─────────────────────────────────────────────────────────┘
```

**Key Insight**: The trust boundary is at the **device edge**. The Rust core
library and the CAC hardware token are the only components trusted with
plaintext. Everything beyond the mTLS tunnel — including the server — is
treated as potentially hostile.

### 4.4 Assumptions

1. **GFE devices are MDM-managed** — jailbreak/root detection is enforced
2. **CAC/PIV tokens are not cloned** — hardware security module integrity holds
3. **DoD Root CA is trustworthy** — PKI chain is not compromised
4. **Platform OS is not backdoored** — iOS/Android kernel integrity assumed
   (mitigated by TEE isolation for key material)
5. **CRQC does not exist today** — but may within 10-15 years; hybrid KEM
   provides pre-emptive defense

---

## 5. System Identity

### 5.1 Working Title

**Department of War Top Secret Messenger**

The final product name is TBD. The working title is used throughout this
specification. Name candidates should be:

- Ambiguous (not overtly military)
- Confidence-inspiring
- Evocative of secure communication
- Amenable to backronym formation
- Free of trademark collisions in the secure messaging space

### 5.2 System Designation

For programmatic references, configuration keys, and crate naming, the system
uses the placeholder prefix `dow-tsm` until a final name is selected.

---

## 6. Compliance Landscape

This section provides a high-level map of applicable compliance frameworks.
Detailed control mappings are in `01-COMPLIANCE.md`.

| Framework | Applicability | Key Requirement |
|---|---|---|
| **FIPS 140-3** | Cryptographic module validation | All crypto operations through validated module |
| **CNSA 2.0** | Algorithm selection | P-384, SHA-384, AES-256, ML-KEM-1024, ML-DSA-87 |
| **CSfC** | Component selection | Listed components in approved configurations |
| **FedRAMP High** | Cloud infrastructure | 421 controls (NIST 800-53 Rev 5 High baseline) |
| **DISA STIG** | System hardening | Configuration checklist for mobile + server |
| **Common Criteria EAL4+** | Product evaluation | Protection Profile conformance |
| **ICD 503** | IC systems | Risk management for TS/SCI processing |
| **NIST SP 800-57** | Key management | Key lifecycle: generation, distribution, destruction |
| **NIST SP 800-63B** | Authentication | AAL3 — hardware-bound authenticator (CAC/PIV) |

### 6.1 CNSA 2.0 Timeline Alignment

| Milestone | CNSA 2.0 Deadline | System Plan |
|---|---|---|
| Software/firmware signing with ML-DSA | 2025 | Day-one: ML-DSA-87 for all signatures |
| Symmetric and hashing transition | 2025 | Day-one: AES-256-GCM, SHA-384 |
| Hybrid PQ key exchange in protocols | 2027 | Day-one: ML-KEM-1024 ⊕ ECDH-P-384 |
| Pure PQ key exchange | 2030 | Migration path documented; feature-flagged |
| Legacy algorithm removal | 2033 | No legacy algorithms included in v1 |

This system **exceeds** CNSA 2.0 timelines by implementing all post-quantum
primitives from initial release rather than waiting for mandate deadlines.

---

## 7. Technology Decisions

### 7.1 Language Selection

| Component | Language | Rationale |
|---|---|---|
| Cryptographic core | **Rust** | Memory safety without GC; `#[no_std]` capable; FIPS module boundary; single codebase for both platforms |
| iOS client | **Swift** | Native UIKit/SwiftUI; platform keychain and Secure Enclave access |
| Android client | **Kotlin** | Native Jetpack Compose; Android Keystore and StrongBox access |
| FFI bridge | **UniFFI (Mozilla)** | Generates Swift and Kotlin bindings from Rust; type-safe; actively maintained |
| Server | **Rust** | Consistent toolchain; async runtime (Tokio); memory safety for long-running services |

### 7.2 Why Not Fork Signal?

Forking `libsignal` was evaluated and rejected:

1. **Hardcoded primitives**: X25519 and SHA-256 are woven through every layer —
   `ratchet.rs`, `sealed_sender.rs`, `session.rs`, KEM integration. Replacing
   them is not parameterized; it requires rewriting the core.
2. **No FIPS module boundary**: libsignal does not isolate cryptographic
   operations behind a FIPS-validatable boundary.
3. **License constraints**: libsignal is AGPL-3.0, which creates distribution
   complications for government-furnished equipment.
4. **Maintenance burden**: A fork diverges immediately; upstream security patches
   cannot be cleanly merged when primitives differ.
5. **Certification risk**: FIPS validation and CC evaluation require a clean,
   auditable codebase — a heavily patched fork increases evaluation cost and risk.

Building from scratch with Signal's **design principles** (Double Ratchet,
sealed sender, prekey bundles) but **compliant primitives** is the correct path.

### 7.3 Cryptographic Primitive Summary

Full details in `02-CRYPTOGRAPHY.md`.

| Function | Algorithm | Standard |
|---|---|---|
| Key Agreement | ECDH P-384 | FIPS 186-5, SP 800-56A |
| Post-Quantum KEM | ML-KEM-1024 | FIPS 203 |
| Hybrid KEM | ML-KEM-1024 ⊕ ECDH-P-384 | SP 800-56C Rev 2 |
| Identity Key (signing) | ML-DSA-87 | FIPS 204 |
| Identity Key (KEM) | ML-KEM-1024 | FIPS 203 — enables X3DH identity-binding KEM |
| Digital Signature (backup/stateless) | SLH-DSA-SHAKE-256f | FIPS 205 |
| Symmetric Encryption | AES-256-GCM | FIPS 197 + SP 800-38D |
| Hash | SHA-384 | FIPS 180-4 |
| KDF | HKDF-SHA-384 | RFC 5869 + SP 800-56C |
| MAC | HMAC-SHA-384 | FIPS 198-1 |
| DRBG | HMAC_DRBG (SHA-384) | SP 800-90A Rev 1 |

---

## 8. Document Map

This specification is organized into eight documents. Each is self-contained
but cross-references related sections in sibling documents.

| # | Document | Scope |
|---|---|---|
| **00** | `00-OVERVIEW.md` | This document — executive summary, threat model, philosophy |
| **01** | `01-COMPLIANCE.md` | Framework details, control mappings, certification roadmap |
| **02** | `02-CRYPTOGRAPHY.md` | Primitives, key hierarchy, KDF chains, test vectors |
| **03** | `03-PROTOCOL.md` | Wire format, X3DH, Double Ratchet, sealed sender, state machines |
| **04** | `04-ARCHITECTURE.md` | Server design, client architecture, TEE integration, data flow |
| **05** | `05-MOBILE.md` | iOS/Android hardening, keychain, push, MDM, biometrics |
| **06** | `06-IMPLEMENTATION.md` | Crate selection, API contracts, project structure, build system |
| **07** | `07-OPERATIONS.md` | Deployment, monitoring, incident response, key ceremony, audit |

### Reading Order

- **Decision makers**: 00 → 01 → 07
- **Cryptographers**: 00 → 02 → 03
- **Engineers**: 00 → 04 → 06 → 05
- **Security assessors**: 00 → 01 → 02 → 03 → 04

---

## 9. Glossary

| Term | Definition |
|---|---|
| **CAC** | Common Access Card — DoD smart card for identity and PKI authentication |
| **CNSA 2.0** | Commercial National Security Algorithm Suite 2.0 — NSA-approved algorithms for classified systems |
| **CRQC** | Cryptographically Relevant Quantum Computer — a quantum computer capable of breaking current public-key cryptography |
| **CSfC** | Commercial Solutions for Classified — NSA program allowing commercial products in layered classified solutions |
| **DISA** | Defense Information Systems Agency |
| **Double Ratchet** | Key management algorithm providing forward secrecy and break-in recovery via symmetric + DH ratchets |
| **E2EE** | End-to-End Encryption — only sender and recipient can read message content |
| **FIPS** | Federal Information Processing Standards — NIST cryptographic standards |
| **GFE** | Government-Furnished Equipment |
| **HKDF** | HMAC-based Key Derivation Function (RFC 5869) |
| **ICD 503** | Intelligence Community Directive 503 — risk management for IC information systems |
| **JWICS** | Joint Worldwide Intelligence Communications System — TS/SCI network |
| **KEM** | Key Encapsulation Mechanism — post-quantum key exchange primitive |
| **MDM** | Mobile Device Management |
| **ML-DSA** | Module-Lattice Digital Signature Algorithm (FIPS 204, formerly CRYSTALS-Dilithium) |
| **ML-KEM** | Module-Lattice Key Encapsulation Mechanism (FIPS 203, formerly CRYSTALS-Kyber) |
| **mTLS** | Mutual TLS — both client and server authenticate via certificates |
| **NIPR** | Non-classified Internet Protocol Router Network |
| **OCSP** | Online Certificate Status Protocol — real-time certificate revocation checking |
| **PIV** | Personal Identity Verification — FIPS 201 smart card standard |
| **PQ** | Post-Quantum — cryptographic algorithms resistant to quantum attacks |
| **SIPR** | Secret Internet Protocol Router Network |
| **SLH-DSA** | Stateless Hash-Based Digital Signature Algorithm (FIPS 205, formerly SPHINCS+) |
| **STIG** | Security Technical Implementation Guide — DISA hardening checklists |
| **TEE** | Trusted Execution Environment — hardware-isolated secure processing (e.g., ARM TrustZone, Intel SGX) |
| **UniFFI** | Mozilla's Rust FFI binding generator for Swift and Kotlin |
| **X3DH** | Extended Triple Diffie-Hellman — asynchronous key agreement protocol |

---

*End of 00-OVERVIEW.md — Continue to [01-COMPLIANCE.md](01-COMPLIANCE.md)*