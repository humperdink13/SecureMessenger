# 07 — OPERATIONS

## Deployment, Monitoring, Incident Response, Key Ceremony & Audit

> Cross-reference: [04-ARCHITECTURE.md](04-ARCHITECTURE.md) §10-11 for HA and monitoring overview
> Cross-reference: [01-COMPLIANCE.md](01-COMPLIANCE.md) §4 for FedRAMP controls
> Cross-reference: [01-COMPLIANCE.md](01-COMPLIANCE.md) §11 for certification roadmap

---

## Table of Contents

1. [Deployment Architecture](#1-deployment-architecture)
2. [Infrastructure as Code](#2-infrastructure-as-code)
3. [Key Ceremony](#3-key-ceremony)
4. [Certificate Management](#4-certificate-management)
5. [Operational Procedures](#5-operational-procedures)
6. [Monitoring & Alerting](#6-monitoring--alerting)
7. [Audit System](#7-audit-system)
8. [Incident Response](#8-incident-response)
9. [Backup & Recovery](#9-backup--recovery)
10. [Patch Management](#10-patch-management)
11. [User Provisioning & Deprovisioning](#11-user-provisioning--deprovisioning)
12. [Operational Security (OPSEC)](#12-operational-security-opsec)
13. [Capacity Planning](#13-capacity-planning)
14. [Runbooks](#14-runbooks)

---

## 1. Deployment Architecture

### 1.1 Environment Tiers

| Environment | Network | Purpose | Data |
|---|---|---|---|
| **Development** | NIPR / isolated | Feature development, unit testing | Synthetic only |
| **Staging** | NIPR / isolated | Integration testing, load testing | Synthetic only |
| **Production (SECRET)** | SIPR | SECRET-level deployment | Real operational |
| **Production (TS/SCI)** | JWICS | Primary TS/SCI deployment | Real operational |

Each environment is **fully independent** — separate infrastructure, databases,
keys, and certificates. No data flows between environments.

### 1.2 Deployment Topology

```
Per-environment deployment:

┌─────────────────────────────────────────────────────┐
│                  Availability Zone A                  │
│  ┌─────────┐  ┌─────────┐  ┌─────────┐             │
│  │ API x2  │  │ WS x2   │  │ Router  │             │
│  │         │  │         │  │ x2      │             │
│  └────┬────┘  └────┬────┘  └────┬────┘             │
│       └─────────────┼───────────┘                    │
│                     │                                │
│  ┌──────────────────▼──────────────────────────┐    │
│  │  PostgreSQL Primary                          │    │
│  │  + Patroni (HA manager)                     │    │
│  └──────���───────────┬──────────────────────────┘    │
│                     │ Sync replication               │
└─────────────────────┼───────────────────────────────┘
                      │
┌─────────────────────┼───────────────────────────────┐
│                  Availability Zone B                  │
│  ┌─────────┐  ┌─────────┐  ┌─────────┐             │
│  │ API x2  │  │ WS x2   │  │ Router  │             │
│  │         │  │         │  │ x2      │             │
│  └─────────┘  └─────────┘  └─────────┘             │
│                     │                                │
│  ┌──────────────────▼──────────────────────────┐    │
│  │  PostgreSQL Replica (sync)                   │    │
│  │  + Patroni (auto-failover)                  │    │
│  └─────────────────────────────────────────────┘    │
└─────────────────────────────────────────────────────┘
```

### 1.3 Container Strategy

```dockerfile
# Server container — minimal attack surface
FROM rust:1.78-slim AS builder
WORKDIR /build
COPY . .
RUN cargo build --release -p dow-tsm-server

FROM gcr.io/distroless/cc-debian12
COPY --from=builder /build/target/release/dow-tsm-server /
COPY --from=builder /build/server/config/ /config/
USER nonroot:nonroot
EXPOSE 8443
ENTRYPOINT ["/dow-tsm-server"]
```

**Container hardening:**
- Distroless base image (no shell, no package manager)
- Non-root user
- Read-only filesystem (except designated volumes)
- No capabilities beyond NET_BIND_SERVICE
- Resource limits enforced by orchestrator
- Image signed with ML-DSA-87

---

## 2. Infrastructure as Code

### 2.1 IaC Stack

| Layer | Tool | Purpose |
|---|---|---|
| Infrastructure | Terraform | VMs, networking, load balancers, storage |
| Configuration | Ansible | OS hardening, STIG application |
| Orchestration | Kubernetes (or Nomad) | Container scheduling, scaling |
| Secrets | HashiCorp Vault | Server keys, DB credentials, TLS certs |
| Monitoring | Prometheus + Grafana | Metrics and dashboards |
| Logging | Fluentd → Elasticsearch | Centralized log aggregation |
| Alerting | Alertmanager → PagerDuty | Incident notification |

### 2.2 STIG Automation

```yaml
# Ansible playbook for server STIG compliance
- name: Apply DISA STIG baseline
  hosts: tsm_servers
  roles:
    - role: os_hardening
      vars:
        stig_profile: "DISA-STIG-RHEL9"
        fips_mode: enabled
        ssh_protocol: 2
        ssh_ciphers: "aes256-gcm@openssh.com"
        ssh_macs: "hmac-sha2-384"
        password_min_length: 15
        audit_rules: "stig_full"
        selinux_mode: enforcing

    - role: tls_hardening
      vars:
        tls_min_version: "1.3"
        tls_ciphersuites: "TLS_AES_256_GCM_SHA384"
        certificate_path: "/etc/pki/tls/certs/server.pem"
        key_path: "/etc/pki/tls/private/server.key"

    - role: postgres_hardening
      vars:
        stig_profile: "DISA-STIG-PostgreSQL"
        ssl_mode: "verify-full"
        log_connections: true
        log_disconnections: true
        pgaudit_enabled: true
```

---

## 3. Key Ceremony

### 3.1 Server Signing Key Generation

The server signing key (used to issue sender certificates) is the most critical
server-side secret. Its generation follows a formal key ceremony.

#### Ceremony Participants

| Role | Count | Responsibility |
|---|---|---|
| **Ceremony Lead** | 1 | Directs procedure; does not touch keys |
| **Key Custodian** | 2 | Generate and split key shares |
| **Witness** | 2 | Observe and attest to procedure |
| **Auditor** | 1 | Record all actions; maintain chain of custody |

#### Ceremony Procedure

```
LOCATION: SCIF or equivalent secure facility
EQUIPMENT: Air-gapped workstation, HSM, tamper-evident bags

1. PREPARATION
   a. Verify air-gapped workstation integrity (boot from known-good media)
   b. Verify HSM firmware version and tamper seals
   c. All participants present credentials; auditor records attendance
   d. Ceremony Lead reads procedure aloud

2. KEY GENERATION
   a. Initialize HSM with fresh entropy
   b. Generate ML-DSA-87 key pair on HSM:
      - server_signing_key (secret) → stored in HSM
      - server_signing_public (public) → exported
   c. Generate ECDSA P-384 key pair for TLS server certificate:
      - tls_key (secret) → stored in HSM
      - tls_csr → exported for CA signing
   d. HSM displays key fingerprints (SHA-384 of public keys)
   e. All participants verify and record fingerprints

3. KEY SPLITTING (Backup)
   a. Export encrypted backup of HSM contents
   b. Split backup encryption key using Shamir's Secret Sharing (3-of-5)
   c. Each share placed in tamper-evident bag, labeled, and sealed
   d. Shares distributed to 5 designated custodians (geographically separated)

4. VERIFICATION
   a. Verify server_signing_public by signing test message and verifying
   b. Verify TLS key by generating test CSR and validating
   c. Record all key IDs, fingerprints, and serial numbers

5. DOCUMENTATION
   a. Auditor produces ceremony report with:
      - Participant list and credentials
      - Timestamps for each step
      - Key fingerprints and IDs
      - HSM serial number and firmware version
      - Photos of tamper-evident seals
   b. All participants sign the report
   c. Report stored in secure document management system

6. CLEANUP
   a. Securely wipe air-gapped workstation
   b. Verify no key material remains outside HSM and shares
   c. Ceremony Lead declares ceremony complete
```

### 3.2 Key Rotation Schedule

| Key | Rotation Period | Ceremony Required? | Procedure |
|---|---|---|---|
| Server signing key (ML-DSA-87) | Annual | Yes — full ceremony | Generate new; publish new public key; 30-day overlap |
| TLS server certificate | 90 days | No — automated via ACME/internal CA | Auto-renew; Vault manages |
| Database encryption key | Annual | No — Vault rotation | Vault auto-rotates; re-encrypt at rest |
| Push notification key | Annual | No — admin procedure | Rotate in Vault; update push service config |
| Audit log signing key | Annual | Yes — ceremony | Ensures audit chain integrity across rotation |

### 3.3 Emergency Key Revocation

```
TRIGGER: Suspected or confirmed compromise of server signing key

1. IMMEDIATE (< 1 hour)
   a. Revoke compromised key in server configuration
   b. Generate emergency replacement key (abbreviated ceremony — 2 custodians)
   c. Push new server_signing_public to all clients via forced update
   d. Invalidate all outstanding sender certificates

2. SHORT-TERM (< 24 hours)
   a. Notify all users: "Session reset required"
   b. Force re-authentication for all active sessions
   c. Conduct full ceremony for permanent replacement key
   d. Forensic investigation of compromise vector

3. LONG-TERM (< 7 days)
   a. Complete forensic report
   b. Update threat model if new attack vector discovered
   c. Implement additional controls to prevent recurrence
   d. Notify oversight authorities per ICD 503
```

---

## 4. Certificate Management

### 4.1 Certificate Inventory

| Certificate | Algorithm | Issuer | Lifetime | Storage |
|---|---|---|---|---|
| Server TLS cert | ECDSA P-384 | Internal CA (or DoD CA) | 90 days | Vault → TEE |
| Server signing cert | ML-DSA-87 | Self-signed (ceremony) | 1 year | HSM |
| Client TLS cert | ECDSA P-384 | CAC/PIV (DoD PKI) | CAC lifetime | Smart card |
| Code signing cert | ML-DSA-87 | Build CA | 1 year | Offline HSM |

### 4.2 OCSP Infrastructure

```
Client                    Server                    DoD OCSP
  │ mTLS handshake          │                         │
  │ (client cert)           │                         │
  │────────────────────────▶│                         │
  │                         │ Check OCSP cache        │
  │                         │ Cache miss?             │
  │                         │ ──── OCSP request ─────▶│
  │                         │ ◀─── OCSP response ────│
  │                         │ Cache for 1 hour        │
  │                         │                         │
  │                         │ Cert valid? Continue    │
  │                         │ Cert revoked? Reject    │
```

**OCSP stapling**: Server pre-fetches OCSP responses for its own TLS certificate
and staples them to the TLS handshake, reducing client-side OCSP lookups.

### 4.3 Certificate Pinning Updates

When server certificates rotate, clients need updated pins:

```
1. New certificate generated (90 days before expiry)
2. New pin hash added to "upcoming pins" list in app config
3. App update pushed with both current and upcoming pins
4. Certificate rotated on server
5. Old pin removed in next app update cycle
6. Emergency: MDM can push pin updates via managed app config
```

---

## 5. Operational Procedures

### 5.1 Daily Operations Checklist

```
□ Review overnight alerts in SIEM dashboard
□ Verify all services healthy (health check endpoints)
□ Check database replication lag (< 1 second)
□ Review failed authentication attempts (threshold: < 50/day normal)
□ Verify prekey inventory (no devices below 20 OPKs)
□ Check certificate expiry (> 30 days remaining)
□ Review audit log integrity (chain hash verification)
□ Verify backup completion (last 24h)
□ Check disk usage (< 80% all volumes)
□ Review message queue depth (< 1000 pending)
```

### 5.2 Weekly Operations

```
□ Run vulnerability scan (Nessus / OpenVAS)
□ Review and triage scan findings
□ Verify STIG compliance scan results
□ Review access logs for anomalies
□ Test failover procedure (read replica promotion)
□ Verify monitoring alert delivery (test alert)
□ Review and rotate any expiring credentials in Vault
□ Update threat intelligence feeds
```

### 5.3 Monthly Operations

```
□ Full STIG compliance audit
□ Review and update POA&M (Plan of Action & Milestones)
□ Capacity planning review (growth trends)
□ Dependency vulnerability review (cargo audit)
□ Tabletop incident response exercise
□ Review and update runbooks
□ Backup restoration test (full recovery drill)
□ Review user access list (deprovisioning check)
```

### 5.4 Change Management

All changes follow a formal change management process:

```
1. Change Request (CR) submitted with:
   - Description of change
   - Risk assessment
   - Rollback plan
   - Testing evidence
   - Security impact analysis

2. Change Advisory Board (CAB) review:
   - Security team approval
   - Operations team approval
   - ISSO approval (for security-relevant changes)

3. Implementation:
   - Staging deployment + testing
   - Production deployment during maintenance window
   - Post-deployment verification

4. Documentation:
   - Update system documentation
   - Update runbooks if applicable
   - Close CR with results
```

---

## 6. Monitoring & Alerting

### 6.1 Metrics Collection

```yaml
# Prometheus scrape configuration
scrape_configs:
  - job_name: 'tsm-api'
    metrics_path: '/metrics'
    scheme: 'https'
    tls_config:
      cert_file: '/etc/prom/client.pem'
      key_file: '/etc/prom/client.key'
    static_targets:
      - targets: ['api-1:8443', 'api-2:8443', 'api-3:8443']

  - job_name: 'tsm-ws'
    static_targets:
      - targets: ['ws-1:8443', 'ws-2:8443', 'ws-3:8443']

  - job_name: 'tsm-db'
    static_targets:
      - targets: ['db-primary:9187', 'db-replica:9187']
```

### 6.2 Key Metrics

| Metric | Type | Alert Threshold |
|---|---|---|
| `tsm_http_requests_total` | Counter | N/A (rate for dashboards) |
| `tsm_http_request_duration_seconds` | Histogram | P99 > 1s → P2 |
| `tsm_http_errors_total` | Counter | > 1% 5xx rate → P1 |
| `tsm_ws_connections_active` | Gauge | < 10 → P2 (possible outage) |
| `tsm_messages_relayed_total` | Counter | Rate for capacity planning |
| `tsm_messages_queued` | Gauge | > 10,000 → P2 |
| `tsm_prekeys_remaining` | Gauge | Any device < 5 → P3 |
| `tsm_auth_failures_total` | Counter | > 10/min single source → P2 |
| `tsm_fips_self_test_failures` | Counter | Any > 0 → P0 |
| `tsm_db_replication_lag_seconds` | Gauge | > 1s → P2 |
| `tsm_cert_expiry_days` | Gauge | < 30 → P2; < 7 → P1 |
| `tsm_audit_chain_valid` | Gauge | 0 (invalid) → P0 |

### 6.3 Alert Routing

| Severity | Response Time | Notification | Escalation |
|---|---|---|---|
| **P0** (Critical) | < 15 min | Page on-call + backup | ISSO + management at 30 min |
| **P1** (High) | < 1 hour | Page on-call | Lead engineer at 2 hours |
| **P2** (Medium) | < 4 hours | Slack/Teams notification | On-call reviews next shift |
| **P3** (Low) | Next business day | Email | Tracked in ticket system |

### 6.4 Dashboard Layout

```
┌─────────────────────────────────────────────────────┐
│  DoW TSM Operations Dashboard                        │
├─────────────┬─────────────┬─────────────────────────┤
│ Active Users│ Messages/sec│ Error Rate              │
│    1,247    │    342      │   0.02%                 │
├─────────────┴─────────────┴─────────────────────────┤
│ [Graph: Request latency P50/P95/P99 over 24h]       │
├─────────────────────────────────────────────────────┤
│ [Graph: WebSocket connections over 24h]              │
├─────────────────────────────────────────────────────┤
│ [Graph: Message queue depth over 24h]                │
├──────────────────────┬──────────────────────────────┤
│ DB Replication: 0.1s │ Cert Expiry: 67 days        │
│ Disk Usage: 42%      │ FIPS Status: ✅ Approved     │
│ Prekey Inventory: OK │ Audit Chain: ✅ Valid         │
└──────────────────────┴──────────────────────────────┘
```

---

## 7. Audit System

### 7.1 Audit Log Architecture

```
┌──────────────┐     ┌──────────────┐     ┌──────────────┐
│  API Gateway │────▶│  Audit       │────▶│  PostgreSQL  │
│  WS Gateway  │     │  Service     │     │  audit_log   │
│  Auth Service│     │              │     │  (append-only)│
└──────────────┘     │  • Validate  │     └──────┬───────┘
                     │  • Chain hash│            │
                     │  • Sign entry│            │
                     │  • Buffer    │     ┌──────▼───────┐
                     └──────────────┘     │  SIEM Export │
                                          │  (Splunk /   │
                                          │   Elastic)   │
                                          └──────────────┘
```

### 7.2 Audit Event Schema

```json
{
    "id": 123456,
    "event_type": "MESSAGE_RELAYED",
    "timestamp": "2025-07-11T15:30:00.000Z",
    "actor": {
        "device_id": "uuid",
        "account_id": "uuid",
        "ip_hash": "sha384(source_ip)"
    },
    "details": {
        "recipient_id_hash": "sha384(recipient)",
        "envelope_size": 2048,
        "envelope_type": "SEALED_SENDER_MESSAGE"
    },
    "previous_hash": "base64(sha384(previous_entry))",
    "entry_hash": "base64(sha384(this_entry))"
}
```

**Critical rule**: No plaintext message content, no key material, no cleartext
identifiers in audit logs. Only hashed identifiers and metadata.

### 7.3 Audit Event Types

| Event Type | Trigger | Data Recorded |
|---|---|---|
| `ACCOUNT_REGISTERED` | New device registration | Account ID, device ID, timestamp |
| `ACCOUNT_DEREGISTERED` | Device removal | Account ID, device ID, reason |
| `AUTH_SUCCESS` | Successful mTLS auth | Device ID, cert fingerprint |
| `AUTH_FAILURE` | Failed authentication | Source IP hash, failure reason |
| `PREKEYS_UPLOADED` | Prekey bundle upload | Device ID, count, SPK ID |
| `PREKEYS_FETCHED` | Prekey bundle retrieval | Requester ID, target ID hash |
| `MESSAGE_RELAYED` | Message routed | Envelope size, type, recipient hash |
| `MESSAGE_QUEUED` | Message stored for offline recipient | Recipient hash, queue depth |
| `MESSAGE_DELIVERED` | Message delivered via WebSocket | Message ID, recipient hash |
| `MESSAGE_EXPIRED` | Queued message TTL exceeded | Message ID, age |
| `SENDER_CERT_ISSUED` | Sender certificate issued | Device ID, expiry |
| `SESSION_RESET` | Session reset initiated | Initiator hash, target hash, reason |
| `KEY_ROTATION` | Server key rotated | Key ID, old fingerprint, new fingerprint |
| `SELF_TEST_PASS` | FIPS self-test passed | Module version, test suite |
| `SELF_TEST_FAIL` | FIPS self-test failed | Module version, failed test, action taken |
| `CONFIG_CHANGE` | Server configuration changed | Change description, approver |
| `ADMIN_ACTION` | Administrative action | Admin ID, action, target |

### 7.4 Audit Chain Integrity

Each audit entry includes a hash chain for tamper detection:

```
entry_hash = SHA-384(
    event_type || timestamp || actor || details || previous_hash
)
```

Verification:
```
For each entry E[i] in audit_log:
    computed = SHA-384(E[i].event_type || ... || E[i].previous_hash)
    assert computed == E[i].entry_hash
    assert E[i].previous_hash == E[i-1].entry_hash
```

If any entry fails verification → **P0 alert** — audit log tampered.

### 7.5 SIEM Integration

```
Export format: CEF (Common Event Format) or JSON
Transport: Syslog over TLS (RFC 5424 + RFC 5425)
Frequency: Real-time streaming
Retention: 7 years (per ICD 503 / FedRAMP High)
```

---

## 8. Incident Response

### 8.1 IR Team Structure

| Role | Responsibility | On-Call |
|---|---|---|
| **Incident Commander (IC)** | Overall coordination; communication | Rotating weekly |
| **Security Lead** | Forensic analysis; threat assessment | Rotating weekly |
| **Engineering Lead** | Technical remediation; system recovery | Rotating weekly |
| **Communications Lead** | Stakeholder notification; status updates | Business hours |
| **ISSO** | Compliance reporting; authority notification | Business hours + P0 |

### 8.2 Incident Severity Classification

| Severity | Definition | Examples | Response |
|---|---|---|---|
| **SEV-1** | Active compromise; data exfiltration | Server breach, key compromise | All hands; 15 min response |
| **SEV-2** | Potential compromise; service degradation | Anomalous access, partial outage | On-call team; 1 hour response |
| **SEV-3** | Security concern; no active threat | Vulnerability discovered, config drift | Next business day |
| **SEV-4** | Informational; improvement opportunity | Minor policy violation, enhancement | Tracked in backlog |

### 8.3 Incident Response Playbook

```
PHASE 1: DETECTION & TRIAGE (0-15 minutes)
├── Alert received via monitoring/SIEM
├── On-call acknowledges alert
├── Initial assessment: Is this a real incident?
├── Classify severity (SEV-1 through SEV-4)
├── If SEV-1 or SEV-2: Activate IR team
└── Open incident channel (secure comms)

PHASE 2: CONTAINMENT (15 min - 2 hours)
├── Isolate affected systems (network segmentation)
├── Preserve evidence (snapshots, log exports)
├── Block attack vector if identified
├── If key compromise suspected:
│   ├── Revoke compromised keys immediately
│   ├── Force session resets for affected users
│   └── Issue new sender certificates
├── If server compromise:
│   ├── Isolate affected nodes
│   ├── Redirect traffic to clean nodes
│   └── Preserve disk images for forensics
└── Status update to stakeholders

PHASE 3: ERADICATION (2-24 hours)
├── Root cause analysis
├── Remove attacker access/persistence
├── Patch vulnerability
├── Verify clean state of all systems
├── Rebuild compromised systems from known-good images
└── Update threat model

PHASE 4: RECOVERY (24-72 hours)
├── Restore services from clean state
├── Gradual traffic restoration with monitoring
├── Verify all security controls operational
├── Confirm audit log integrity
├── User notification if required
└── Resume normal operations

PHASE 5: POST-INCIDENT (1-2 weeks)
├── Detailed incident report
├── Timeline reconstruction
├── Lessons learned meeting
├── Update runbooks and procedures
├── Implement preventive measures
├── Report to oversight authorities (ICD 503, FedRAMP)
└── Close incident
```

### 8.4 Specific Incident Playbooks

#### Server Signing Key Compromise

```
1. IMMEDIATE: Revoke key in all server instances
2. Generate emergency replacement (abbreviated ceremony)
3. Push new public key to clients (forced app update + MDM config)
4. Invalidate ALL outstanding sender certificates
5. Force session reset for ALL users
6. Forensic analysis of compromise vector
7. Full key ceremony for permanent replacement
8. Notify NSA (CSfC listing), DISA, FedRAMP PMO
```

#### Client Device Compromise

```
1. Remote wipe via MDM
2. Revoke device registration on server
3. Delete all prekeys for compromised device
4. Notify contacts of compromised user (admin action)
5. Issue new device; fresh provisioning
6. Forensic analysis of compromised device (if recoverable)
```

#### Database Breach

```
1. Isolate database from network
2. Assess: What data was accessed?
   - Account metadata: Notify affected users
   - Encrypted message queue: No plaintext exposure (but notify)
   - Audit logs: Verify chain integrity
3. Rotate all database credentials
4. Rebuild database from clean backup
5. Full security audit of access controls
```

---

## 9. Backup & Recovery

### 9.1 Backup Strategy

| Data | Method | Frequency | Retention | Encryption |
|---|---|---|---|---|
| Account database | pg_dump + WAL archiving | Continuous WAL; daily full | 90 days | AES-256-GCM |
| Audit log | Separate pg_dump + WAL | Continuous WAL; daily full | 7 years | AES-256-GCM |
| Server config | Git repository | On every change | Indefinite | Vault-encrypted secrets |
| HSM backup | Shamir shares | On key ceremony | Indefinite | HSM-encrypted |
| Message queue | **Not backed up** | N/A | 72h TTL | N/A |
| Prekeys | **Not backed up** | N/A | Regenerated by clients | N/A |
| Attachments | Object store replication | Continuous | 30 days | Client-encrypted |

### 9.2 Recovery Procedures

#### Full Server Recovery

```
1. Provision new infrastructure (Terraform)
2. Apply STIG hardening (Ansible)
3. Restore database from backup
4. Verify audit log chain integrity
5. Restore server signing key from HSM (or Shamir shares)
6. Deploy application containers
7. Update DNS / load balancer
8. Verify health checks pass
9. Clients auto-reconnect via WebSocket
10. Verify message delivery resumes
```

#### Recovery Time Objectives

| Scenario | RTO | RPO |
|---|---|---|
| Single node failure | < 5 min (auto-healing) | 0 |
| AZ failure | < 15 min (failover) | 0 |
| Full environment rebuild | < 4 hours | < 1 hour |
| HSM key recovery (Shamir) | < 24 hours | 0 |

---

## 10. Patch Management

### 10.1 Patch Classification

| Classification | Response Time | Examples |
|---|---|---|
| **Critical** (CVSS ≥ 9.0) | < 24 hours | RCE, crypto bypass, auth bypass |
| **High** (CVSS 7.0-8.9) | < 72 hours | Privilege escalation, data leak |
| **Medium** (CVSS 4.0-6.9) | < 30 days | XSS, information disclosure |
| **Low** (CVSS < 4.0) | Next release cycle | Minor issues |

### 10.2 Patch Process

```
1. Vulnerability identified (cargo audit, scan, advisory)
2. Assess impact on DoW TSM
3. Develop and test patch in staging
4. Security review of patch
5. CAB approval (expedited for Critical/High)
6. Deploy to production (blue-green)
7. Verify fix; monitor for regressions
8. Update SBOM and vulnerability tracking
```

### 10.3 Dependency Update Policy

```
Weekly:  cargo audit (automated, CI)
Monthly: cargo update (minor/patch versions, with testing)
Quarterly: Major version upgrades (with full regression testing)
Immediate: Critical security advisories
```

---

## 11. User Provisioning & Deprovisioning

### 11.1 Provisioning Flow

```
1. User receives GFE device with MDM profile
2. User installs DoW TSM app (MDM-pushed or app store)
3. App launches → compliance checks pass
4. User inserts CAC → enters PIN
5. App reads X.509 certificate from CAC
6. App generates identity keys (ML-DSA-87 + ECDH P-384)
7. App registers with server (CAC-signed registration)
8. Server validates CAC chain + OCSP
9. Server creates account + device record
10. App generates and uploads prekeys
11. User is operational — can send/receive messages
```

### 11.2 Deprovisioning Flow

```
TRIGGER: User separation, device loss, role change, security incident

1. Admin initiates deprovisioning via admin console
2. Server marks account as deactivated
3. Server deletes all prekeys for user's devices
4. Server purges message queue for user's devices
5. MDM sends remote wipe command to all user's devices
6. Devices receive wipe → delete all local data
7. Server retains account record (tombstone) for audit trail
8. Audit log entry: ACCOUNT_DEPROVISIONED
9. Contacts notified: "[User] is no longer available"
```

### 11.3 Device Replacement

```
1. User receives new GFE device
2. Old device remotely wiped (if not already)
3. User provisions new device (same flow as §11.1)
4. New identity keys generated (NOT transferred from old device)
5. New prekeys uploaded
6. Existing contacts see "identity key changed" notification
7. Contacts must verify new identity (safety number comparison)
```

---

## 12. Operational Security (OPSEC)

### 12.1 Access Control

| System | Access Level | Personnel | MFA |
|---|---|---|---|
| Production servers | SSH (emergency only) | 3 senior engineers | CAC + SSH key |
| Database (direct) | Read-only | 2 DBAs | CAC + DB cert |
| Admin console | Web UI | ISSO + 2 admins | CAC + TOTP |
| Monitoring | Read-only dashboards | Operations team | CAC |
| Vault (secrets) | Policy-based | Automated + 2 admins | CAC + Vault token |
| HSM | Physical access | 2 key custodians | Physical key + PIN |

### 12.2 Privileged Access Management

```
- No standing privileged access — all access is just-in-time (JIT)
- Break-glass procedure for emergency access (requires 2 approvals)
- All privileged sessions recorded and audited
- SSH sessions via jump host with session recording
- Database access via read-only replica for investigations
- Production changes only via CI/CD pipeline (no manual deployment)
```

### 12.3 Network Security

| Control | Implementation |
|---|---|
| Network segmentation | Separate VLANs for app, DB, management |
| Firewall rules | Default deny; explicit allow for required flows |
| DDoS protection | Rate limiting at load balancer; geo-blocking if applicable |
| Intrusion detection | Network IDS (Suricata/Snort) on all segments |
| DNS security | DNSSEC; internal DNS for service discovery |

---

## 13. Capacity Planning

### 13.1 Sizing Estimates

| Parameter | Estimate | Basis |
|---|---|---|
| Initial users | 5,000 | Pilot deployment |
| Growth target | 50,000 | Full DoW deployment |
| Messages per user per day | 50 | Based on Signal usage patterns |
| Average message size (encrypted) | 2 KB | Text + overhead |
| Peak messages per second | 500 | 50K users × 50 msgs/day / 86400 × 10x peak |
| Prekey storage per user | ~200 KB | 100 OPKs × ~1.6 KB + SPK + IK |
| Message queue storage | ~500 MB | 72h × 500 msg/s × 2 KB (with turnover) |

### 13.2 Infrastructure Sizing

| Component | Pilot (5K users) | Full (50K users) |
|---|---|---|
| API Gateway | 2 instances (2 CPU, 4 GB) | 4 instances (4 CPU, 8 GB) |
| WebSocket Gateway | 2 instances (4 CPU, 8 GB) | 6 instances (8 CPU, 16 GB) |
| Message Router | 2 instances (2 CPU, 4 GB) | 4 instances (4 CPU, 8 GB) |
| PostgreSQL | 1 primary + 1 replica (8 CPU, 32 GB, 500 GB SSD) | 1 primary + 2 replicas (16 CPU, 64 GB, 2 TB SSD) |
| Object Storage (CDN) | 1 TB | 10 TB |
| Total vCPU | ~24 | ~96 |
| Total RAM | ~96 GB | ~384 GB |

---

## 14. Runbooks

### 14.1 Runbook: Service Restart

```
TRIGGER: Service unhealthy; not responding to health checks

1. Verify alert is genuine (check from multiple monitoring points)
2. Check service logs for error cause:
   kubectl logs -f deployment/tsm-api -n tsm
3. If OOM: Increase memory limit; investigate leak
4. If crash loop: Check recent deployments; rollback if needed
5. If healthy but slow: Check DB connection pool; check upstream deps
6. Restart service:
   kubectl rollout restart deployment/tsm-api -n tsm
7. Verify health check passes within 60 seconds
8. Monitor for 15 minutes for recurrence
9. If recurring: Escalate to engineering
```

### 14.2 Runbook: Database Failover

```
TRIGGER: Primary database unreachable; Patroni initiates failover

AUTOMATIC (Patroni handles):
1. Patroni detects primary failure
2. Promotes synchronous replica to primary
3. Updates service discovery / DNS
4. Applications reconnect automatically

MANUAL VERIFICATION:
1. Confirm new primary is accepting writes
2. Verify replication to remaining replicas
3. Check audit log chain integrity
4. Monitor for data consistency issues
5. Plan replacement of failed node

MANUAL FAILOVER (if Patroni fails):
1. Verify primary is truly down (not network partition)
2. Stop Patroni on failed primary
3. Promote replica: patronictl failover --leader <replica>
4. Verify promotion successful
5. Update DNS if needed
6. Restart applications to pick up new primary
```

### 14.3 Runbook: FIPS Self-Test Failure

```
TRIGGER: tsm_fips_self_test_failures counter > 0

SEVERITY: P0 — IMMEDIATE RESPONSE

1. IMMEDIATE: Affected service instance is already in error state
   (crypto module refuses all operations)
2. Verify: Is this a single instance or widespread?
   - Single instance: Likely hardware/memory issue
   - Widespread: Possible binary corruption or attack
3. If single instance:
   a. Remove from load balancer
   b. Capture diagnostics (memory dump, logs)
   c. Restart instance
   d. If self-test passes on restart: Monitor closely
   e. If fails again: Replace instance; investigate hardware
4. If widespread:
   a. CRITICAL: Possible supply chain attack
   b. Halt all deployments
   c. Verify binary integrity against known-good hash
   d. If binary tampered: Activate incident response (SEV-1)
   e. If binary clean: Investigate environmental cause
5. Document in incident report regardless of cause
```

### 14.4 Runbook: Prekey Depletion

```
TRIGGER: Device has < 5 one-time prekeys remaining

1. Server sends prekey_low notification via WebSocket
2. Client should auto-generate and upload new batch (100 OPKs)
3. If client doesn't respond within 1 hour:
   a. Send silent push notification to wake device
4. If still depleted after 24 hours:
   a. Flag device as "prekey-depleted" in admin console
   b. New sessions to this device will use SPK-only X3DH (reduced forward secrecy)
   c. Alert operations team
5. If depleted > 7 days:
   a. Possible device issue (offline, broken, lost)
   b. Contact user via alternative channel
   c. Consider device deprovisioning if unreachable
```

### 14.5 Runbook: HSM Hardware Failure

```
TRIGGER: HSM unresponsive, tamper alert, or hardware diagnostic failure

SEVERITY: P1 — server signing and TLS key operations are unavailable

1. IMMEDIATE ASSESSMENT
   a. Is this a single HSM or all HSMs?
   b. Check tamper-evident seals — if broken, treat as SEV-1 compromise
   c. If tamper seals intact, proceed with hardware recovery

2. IF SINGLE HSM (HA pair available):
   a. Failover to backup HSM (automatic if configured)
   b. Verify backup HSM is serving signing operations
   c. Order replacement HSM hardware
   d. When replacement arrives: Initialize from Shamir shares (see §3)
   e. Restore HA pair configuration

3. IF ALL HSMs UNAVAILABLE (catastrophic):
   a. Server cannot issue sender certificates — new sessions blocked
   b. Existing sessions continue to function (no HSM needed for relay)
   c. Activate Shamir share recovery:
      - Contact 3 of 5 key custodians
      - Assemble in secure facility (SCIF)
      - Reconstruct HSM backup encryption key
      - Initialize new HSM from encrypted backup
   d. RTO for Shamir recovery: < 24 hours (see §9.2)

4. IF TAMPER ALERT (potential compromise):
   a. Treat as SEV-1 — activate incident response (§8.3)
   b. Do NOT attempt to recover from this HSM
   c. Revoke all keys associated with compromised HSM
   d. Full key ceremony for replacement (§3.1)
   e. Forensic analysis of HSM and physical environment

5. POST-RECOVERY
   a. Verify all signing operations functional
   b. Verify audit log chain integrity
   c. Document incident and root cause
   d. Review HSM monitoring alerts for early warning gaps
```

### 14.6 Runbook: Network Partition Handling

```
TRIGGER: Split-brain detected between availability zones; services in AZ-A
         cannot reach services in AZ-B

1. DETECTION
   a. Patroni reports split-brain or loss of consensus
   b. Cross-AZ health checks failing
   c. WebSocket connections dropping for subset of users

2. DATABASE (highest priority — prevent split-brain writes):
   a. Patroni's synchronous replication prevents split-brain by design:
      - Only the primary with quorum accepts writes
      - Replica in isolated AZ becomes read-only automatically
   b. VERIFY: Only ONE primary is accepting writes
   c. If both claim primary: EMERGENCY — fence the isolated node immediately
      (Patroni watchdog or manual: systemctl stop patroni on isolated node)

3. APPLICATION SERVICES
   a. Load balancer health checks will route traffic to reachable AZ
   b. Users connected to isolated AZ will experience disconnection
   c. Clients auto-reconnect via WebSocket → routed to healthy AZ
   d. Messages queued during partition are delivered on reconnection

4. RESOLUTION
   a. When network connectivity restored:
      - Patroni automatically re-syncs replica from primary WAL
      - Verify replication lag returns to < 1 second
      - Verify no data loss (compare WAL positions)
   b. Restore load balancer to both AZs
   c. Monitor for 1 hour for stability

5. POST-INCIDENT
   a. Review: Was the partition caused by network failure or configuration?
   b. Verify audit log chain integrity across the partition window
   c. Document timeline and any message delivery delays
```

### 14.7 Runbook: Audit Event Classification

All audit events carry a data classification label to ensure proper handling
in SIEM systems and long-term storage:

| Classification | Events | Handling |
|---|---|---|
| **UNCLASSIFIED** | `SELF_TEST_PASS`, `SELF_TEST_FAIL`, `CONFIG_CHANGE`, health metrics | Standard SIEM ingestion |
| **CUI** (Controlled Unclassified) | `AUTH_SUCCESS`, `AUTH_FAILURE`, `ADMIN_ACTION`, `KEY_ROTATION` | Encrypted transport to SIEM; access-controlled |
| **CLASSIFIED at system level** | `MESSAGE_RELAYED`, `MESSAGE_DELIVERED`, `PREKEYS_FETCHED`, `SENDER_CERT_ISSUED` | Retained within enclave SIEM only; no export to lower-classification networks |

> **Note on geographic sovereignty**: All audit data, database backups, and
> operational infrastructure for TS/SCI deployments **must** reside within
> CONUS (Continental United States) or approved OCONUS facilities with
> appropriate SCIFs. Cloud regions must be GovCloud (AWS) or equivalent
> sovereign cloud offerings. No data replication to commercial regions.
> Geographic constraints are enforced via Terraform provider configuration
> and validated in CI/CD pipeline pre-deployment checks.

---

*End of 07-OPERATIONS.md — This completes the 8-document specification suite*

---

## Document Suite Summary

| # | Document | Lines | Status |
|---|---|---|---|
| 00 | OVERVIEW.md | 428 | ✅ Complete |
| 01 | COMPLIANCE.md | 600 | ✅ Complete |
| 02 | CRYPTOGRAPHY.md | ~550 | ✅ Complete |
| 03 | PROTOCOL.md | 767 | ✅ Complete |
| 04 | ARCHITECTURE.md | 630 | ✅ Complete |
| 05 | MOBILE.md | 944 | ✅ Complete |
| 06 | IMPLEMENTATION.md | 644 | ✅ Complete |
| 07 | OPERATIONS.md | This file | ✅ Complete |
| **Total** | | **~5,200+** | **All complete** |