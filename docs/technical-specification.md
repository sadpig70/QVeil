# QVeil Technical Specification

> **QVeil** — Quantum-Transparent API Security Layer  
> Version: 0.3.0  
> Date: 2026-05-05  
> Status: v0.1 MVP Complete + v0.2/v0.3 Ecosystem Extensions  
> ⚠️ **Not production-ready** — see [Status & Limitations](#status--limitations) below

---

## Table of Contents

0. [Status & Limitations](#status--limitations)
1. [Overview](#1-overview)
2. [Background and Problem Statement](#2-background-and-problem-statement)
3. [Core Design Principles](#3-core-design-principles)
4. [System Architecture](#4-system-architecture)
5. [Component Reference](#5-component-reference)
6. [Cryptographic Specification](#6-cryptographic-specification)
7. [Deployment Guide](#7-deployment-guide)
8. [Compliance Coverage](#8-compliance-coverage)
9. [HNDL Threat Detection](#9-hndl-threat-detection)
10. [Roadmap](#10-roadmap)
11. [Glossary](#11-glossary)

---

## Status & Limitations

This is an **MVP** intended for evaluation and contribution, not production deployment. Known gaps as of v0.3.0:

- **Default `qveil` CLI build uses placeholder PQC primitives.** Production requires `-tags liboqs` with cgo bindings.
- **BoringSSL OCSP stapling glue is not yet wired** into the Envoy filter (cache and refresh logic complete).
- **Helm chart repository (`charts.qveil.io`) is not yet published.** Build from source until the first release.
- **Public CA support for ML-DSA certificates** does not exist as of 2026-Q2; expect to operate an internal PQC CA via the cross-signing module.
- **liboqs 0.10+ is required** for FIPS-standardized algorithm names. Older liboqs builds use the legacy Kyber/Dilithium identifiers.
- v0.2/v0.3 components have unit test coverage but have not yet been validated against a real Envoy + Kubernetes environment end-to-end.

---

## 1. Overview

QVeil upgrades all TLS traffic to post-quantum cryptography (PQC) without modifying existing API service code. A single Kubernetes annotation triggers automatic sidecar injection; from that point forward every API connection is protected by hybrid TLS using ML-KEM-768 alongside X25519.

### Name Origin

| Part | Meaning |
|------|---------|
| **Q** | Quantum — post-quantum cryptographic identity |
| **Veil** | Invisible cloak — operates transparently beneath applications |

The Veil metaphor directly encodes QVeil's core deployment philosophy: **zero application change**.

---

## 2. Background and Problem Statement

### 2.1 The Quantum Threat

RSA-2048 and ECC — the algorithms securing today's HTTPS — can be broken by a sufficiently large quantum computer in minutes to hours. In 2019, Google researchers estimated 20 million qubits were required to break RSA-2048. By March 2026, a joint Oratomic/Caltech/Berkeley study reduced that estimate to 10,000 qubits through AI-driven algorithm optimization alone — a 2,000× reduction without any new hardware.

### 2.2 Harvest-Now-Decrypt-Later (HNDL)

```
[2021–2023]  Adversary collects and stores encrypted TLS traffic
     |
     v
[Q-Day]      Quantum computer decrypts all stored traffic in bulk
```

This is not a future threat. Nation-state actors are presumed to be conducting HNDL collection today. Medical records, financial transactions, and classified data encrypted between 2021 and 2023 may already be stored in adversary archives awaiting Q-Day.

### 2.3 Regulatory Landscape

| Standard | Body | Deadline | Requirement |
|----------|------|----------|-------------|
| **NSA CNSA 2.0** | NSA (USA) | **2025–2033 (phased)** | Web/cloud/software-signing PQC by 2025–2027; OS by 2027; full NSS by 2033 |
| **NIST FIPS 203/204/205** | NIST (USA) | Finalized 2024 | ML-KEM, ML-DSA, SLH-DSA standardized |
| **EU NIS2** | European Union | In force 2024 | Strengthened encryption for critical infrastructure |
| **CMMC Level 2/3** | US DoD | Ongoing | PQC compliance for defense contractors |

As of 2026, **91% of organizations have no PQC migration plan** (Keyfactor 2024 survey).

### 2.4 Why Previous Approaches Failed

Past PQC adoption attempts failed not because of immature technology, but because of **deployment friction**.

```
Legacy approach:
  Modify service A  →  Modify service B  →  ...  →  Modify service N
  (hundreds of services, months to years of engineering effort)

QVeil approach:
  Add one Kubernetes annotation  →  Done
```

---

## 3. Core Design Principles

### Principle 1: Zero Application Change

No application code, configuration, or deployment pipeline is modified. PQC is applied transparently at the infrastructure proxy layer.

### Principle 2: Hybrid First

Compatibility with classical-only peers is never sacrificed during migration. X25519 (classical) + ML-KEM-768 (PQC) hybrid is the default cipher suite.

### Principle 3: Cryptographic Agility

Algorithms are treated as runtime configuration values, not compile-time constants. If a vulnerability is discovered in ML-KEM, emergency algorithm rotation is possible without redeployment.

### Principle 4: Observable Migration

PQC adoption status is measured and visualized in real time. The question "which traffic is still using classical crypto?" always has a concrete answer.

---

## 4. System Architecture

### 4.1 High-Level Structure

```
+----------------------------------------------------------+
|                  Kubernetes Cluster                       |
|                                                          |
|  +---------------------------------------------------+   |
|  |                    Pod                            |   |
|  |                                                   |   |
|  |  +--------------+    +-------------------------+  |   |
|  |  |              |    |   QVeil Sidecar          |  |   |
|  |  | App Service  |<-->|                         |  |   |
|  |  | (no changes) |    |  +-------------------+  |  |   |
|  |  |              |    |  | Envoy + PQC Filter|  |  |   |
|  |  +--------------+    |  | ML-KEM-768 (FIPS) |  |  |   |
|  |                      |  | ML-DSA-65  (FIPS) |  |  |   |
|  |                      |  +-------------------+  |  |   |
|  |                      +-------------------------+  |   |
|  +---------------------------------------------------+   |
|                          |                              |
|  +-----------------------+--------------------------+   |
|  |         QVeil Control Plane                      |   |
|  |                                                  |   |
|  |  +----------+  +-------------+  +-----------+   |   |
|  |  | Operator |  | CertManager |  | Dashboard |   |   |
|  |  | (K8s)    |  | (ACME/SPIRE)|  | (React)   |   |   |
|  |  +----------+  +-------------+  +-----------+   |   |
|  |                                                  |   |
|  |  +----------+  +-------------+                  |   |
|  |  |Compliance|  |    HNDL     |                  |   |
|  |  | (Reports)|  | (AI Detect) |                  |   |
|  |  +----------+  +-------------+                  |   |
|  +--------------------------------------------------+   |
+----------------------------------------------------------+
```

### 4.2 Traffic Flow

```
External Client
      |
      |  TLS ClientHello
      |  supported_groups: [X25519Kyber768 (0x6399), X25519]
      v
QVeil Sidecar (Envoy + PQC Filter)
      |
      +-- PQC-capable client  -->  ML-KEM-768 + X25519 hybrid key exchange
      |                            ss = ss_x25519 || ss_mlkem  -->  TLS KDF
      |
      +-- Classical client    -->  X25519 only  (when FallbackPolicy: hybrid)
      |
      v
App Service (no changes, plain local socket)
```

---

## 5. Component Reference

### 5.1 PQC Cryptographic Engine (pqc-primitives)

**Language**: Rust  
**Path**: `src/core/pqc-primitives/`  
**Dependency**: liboqs 0.10+ (FIPS 203/204 standard algorithm names)

A Rust crate wrapping liboqs that provides ML-KEM-768 and ML-DSA-65 primitives. Exposed to the C++ Envoy filter via FFI.

**Public API**:

```rust
// ML-KEM-768  (NIST FIPS 203) — Key Encapsulation
pub fn mlkem768_keygen() -> Result<(PublicKey, SecretKey)>
pub fn mlkem768_encap(pk: &PublicKey) -> Result<(Ciphertext, SharedSecret)>
pub fn mlkem768_decap(ct: &Ciphertext, sk: &SecretKey) -> Result<SharedSecret>

// ML-DSA-65  (NIST FIPS 204) — Digital Signature
pub fn mldsa65_keygen() -> Result<(SigningKey, VerifyKey)>
pub fn mldsa65_sign(msg: &[u8], sk: &SigningKey) -> Result<Signature>
pub fn mldsa65_verify(msg: &[u8], sig: &Signature, pk: &VerifyKey) -> Result<bool>
```

**liboqs version compatibility**:

```toml
# liboqs 0.10+ (standardized FIPS names — default)
features = ["liboqs-sys", "liboqs-ml-kem"]

# liboqs < 0.10 (draft names fallback)
features = ["liboqs-sys"]
```

---

### 5.2 Hybrid TLS Filter (HybridTlsFilter)

**Language**: C++ (Envoy Transport Socket layer)  
**Path**: `src/core/hybrid-tls-filter/`

Intercepts TLS handshakes at the Envoy Transport Socket layer and performs X25519 + ML-KEM-768 hybrid key exchange.

**Key Exchange Flow**:

```
1. Server key material generation
   - Generate ephemeral X25519 key pair
   - Generate ML-KEM-768 key pair
   - Send (x25519_pk || mlkem_pk) in ServerHello key_share

2. Client key material received
   - Receive (ecdh_share || mlkem_ct)

3. Shared secret combination  (X25519Kyber768Draft00 spec)
   ss = ss_x25519 || ss_mlkem   // 64-byte direct concatenation
   --> fed as IKM into TLS 1.3 HKDF-Extract
   // No extra HKDF applied at this layer — TLS handles extraction
```

**FallbackPolicy values**:

| Policy | Behavior |
|--------|----------|
| `pqc_only` | Reject connections from PQC-incapable clients |
| `hybrid` | Hybrid for PQC-capable; classical fallback otherwise (default) |
| `classical_fallback` | Attempt PQC, downgrade to classical on failure |

---

### 5.3 Certificate Manager (CertManager)

**Language**: Go  
**Path**: `src/certmanager/`

Manages the full lifecycle of PQC certificates: issuance, identity binding, and zero-downtime rotation.

**Sub-components**:

- **AcmePqcClient** — ACME RFC 8555 client that generates ML-DSA-65 CSRs using OID `2.16.840.1.101.3.4.3.18` (NIST CSOR `id-ml-dsa-65`).
- **SpiffeIntegration** — Binds pod workload identity (SPIFFE URI) to ML-DSA-65 key material via the SPIRE Workload API.
- **CertRotationLoop** — Pre-issues a replacement certificate at 80% of current certificate lifetime, then performs a zero-downtime swap using Envoy Admin API drain/resume.

```
Certificate lifetime
  0%–80%   Active certificate in use
  80%      Replacement certificate pre-issued
  80%–95%  Old and new certificates served in parallel
  95%      Old certificate retired; new certificate sole active
```

---

### 5.4 Kubernetes Operator

**Language**: Go (kubebuilder framework)  
**Path**: `src/operator/`

**CRD: PqcGateway** (`pqcgateways.pqc.io/v1alpha1`)

```yaml
apiVersion: pqc.io/v1alpha1
kind: PqcGateway
metadata:
  name: my-service-gateway
  namespace: production
spec:
  envoyImage: qveil/envoy-pqc:0.1.0
  fallbackPolicy: hybrid          # pqc_only | hybrid | classical_fallback
  certManagerRef: my-ca           # issuing CA reference
  hndlEnabled: true               # enable HNDL threat detection
```

**Mutating Webhook**: Automatically injects two containers into any pod annotated with `pqc.io/inject: "true"`:

```
Injected containers:
  1. pqc-cert-fetch  (Init Container)
     - Requests ML-DSA-65 certificate from SPIRE
     - Writes certificate to shared volume
     - Exits after successful fetch

  2. pqc-envoy  (Sidecar)
     - Envoy proxy with PQC filter loaded
     - Handles external TLS <-> local plaintext translation
```

---

### 5.5 Dashboard

**Language**: Go (API server) + TypeScript/React (UI)  
**Path**: `src/dashboard/`

Scrapes Envoy `/stats/prometheus` and aggregates cipher suite metrics for real-time visualization of PQC adoption progress.

**REST API**:

| Endpoint | Description |
|----------|-------------|
| `GET /api/v1/ciphers` | Connection count per cipher suite |
| `GET /api/v1/pqc-ratio` | PQC connection ratio over time |
| `GET /api/v1/latency` | PQC handshake latency overhead |
| `GET /api/v1/alerts` | HNDL detection alert list |
| `GET /api/v1/connections` | Active connection list |

**UI Panels**:
- PQC vs. classical connection ratio (donut chart)
- PQC adoption rate timeline
- Active connections table (cipher suite, latency, SNI)
- HNDL alert feed

---

### 5.6 Compliance Engine

**Language**: Go  
**Path**: `src/compliance/`

Evaluates PQC deployment against five regulatory frameworks and produces ML-DSA-65-signed attestation reports in JSON and PDF formats.

**Supported Frameworks**:

| ID | Framework | Key Requirement |
|----|-----------|----------------|
| FIPS-203 | NIST FIPS 203 | ML-KEM-512/768/1024 in use |
| FIPS-204 | NIST FIPS 204 | ML-DSA-44/65/87 in use |
| FIPS-205 | NIST FIPS 205 | SLH-DSA in use |
| CNSA-2.0 | NSA CNSA 2.0 | Phased deadlines (web/cloud 2027, OS 2027, full NSS 2033) |
| EU-NIS2 | EU NIS2 Directive | TLS 1.3 minimum, strong cipher suites |

**Report signing**: Reports are signed with ML-DSA-65 via the `pqc-sign` subprocess. Key material is managed separately from the compliance binary.

---

### 5.7 HNDL Detection

**Language**: Python (scikit-learn, FastAPI)  
**Path**: `src/hndl/`

An AI-based anomaly detection module that identifies Harvest-Now-Decrypt-Later traffic collection patterns.

**Detection approach**:  
HNDL adversaries produce abnormal per-connection network patterns while collecting TLS traffic at scale. QVeil extracts a 14-dimensional feature vector from connection metadata and classifies anomalies using an Isolation Forest model.

**Feature vector (14 dimensions)**:

```
[0]  bytes_sent_total         total bytes sent
[1]  bytes_recv_total         total bytes received
[2]  duration_ms              connection duration
[3]  cipher_suite_id          cipher suite as integer
[4]  tls_version              TLS version as integer
[5]  sni_entropy              Shannon entropy of SNI string
[6]  packet_count             total packet count
[7]  inter_arrival_stddev_ms  std dev of inter-arrival times
[8]  is_hybrid_pqc            1 if hybrid PQC KEM used, 0 otherwise
[9]  cert_age_days            server certificate age in days
[10] unique_dest_ports        number of distinct destination ports
[11] handshake_duration_ms    TLS handshake duration
[12] session_resumption       1 if resumed session, 0 otherwise
[13] byte_rate_bps            bytes per second transfer rate
```

**Inference API**:

```bash
POST /score
Content-Type: application/json

{
  "connection_id": "conn-abc123",
  "bytes_sent": 50000000,
  "bytes_recv": 20000000,
  "duration_ms": 1800000,
  ...
}

Response:
{
  "score": 0.87,
  "alert": true,
  "threshold": 0.70,
  "model_version": "1.0.0"
}
```

---

### 5.8 Dual-Certificate Serving (v0.2)

**Language**: C++ (Envoy filter) + Go (configuration)
**Path**: `src/core/dual-cert/`

Serves both an RSA-2048 certificate and an ML-DSA-65 certificate simultaneously. The Envoy filter inspects the client's `signature_algorithms` extension during TLS handshake and selects the appropriate chain.

**Selection logic**:

```
client advertises ML-DSA sig alg (0x0903 / 0x0904 / 0x0905)
    --> serve ML-DSA-65 chain
client advertises only classical sig algs
    --> serve RSA-2048 chain
```

**Why this matters**: Public CAs do not yet issue ML-DSA certificates, and browser trust stores do not include ML-DSA roots. Dual-certificate serving allows a single endpoint to satisfy both modern PQC-capable clients and legacy classical clients during the multi-year migration window.

---

### 5.9 OCSP Stapling Optimization (v0.2)

**Language**: Go
**Path**: `src/certmanager/ocsp/`

Pre-fetches and caches OCSP responses for ML-DSA certificates, then staples them into the TLS handshake. ML-DSA OCSP responses are roughly 7.5× larger than RSA equivalents (≈3.5 KB vs ≈470 B), making per-handshake OCSP requests prohibitively expensive at scale.

**Components**:
- `Stapler` — manages OCSP response lifecycle with background refresh
- `Cache` — LRU + TTL cache with `NextUpdate`-bounded expiry
- `ResponderClient` — RFC 6960 OCSP request/response with exponential backoff
- Background goroutine refreshes responses at 50% of validity window

---

### 5.10 `qveil` CLI Toolkit (v0.2)

**Language**: Go (cobra framework)
**Path**: `src/cli/qveil/`

A single binary that PQC-aware operators use for everyday TLS troubleshooting — replacement for `openssl s_client` in PQC contexts.

**Command tree**:

| Command | Purpose |
|---------|---------|
| `qveil connect host:port` | PQC-aware TLS handshake; prints negotiated cipher, group, certificate chain |
| `qveil inspect cert.pem` | Parses ML-DSA certificates; prints algorithm, key size, validity, extensions |
| `qveil keygen --algo ml-dsa-65` | Generates ML-DSA key pairs |
| `qveil sign --key X --hash-hex HEX` | ML-DSA-65 signing (used by compliance engine) |
| `qveil verify --pubkey X --in F --sig S` | ML-DSA-65 signature verification |
| `qveil scan --cluster KUBECONFIG` | Cluster-wide TLS endpoint scan + classification |
| `qveil version` | Build info |

**Build modes**:
- Default — placeholder PQC primitives for CLI surface testing
- `-tags liboqs` — real ML-DSA via cgo bindings to liboqs

---

### 5.11 Cryptographic Asset Scanner (v0.2)

**Language**: Go
**Path**: `src/cli/qveil/scanner/`

Crawls a Kubernetes cluster's `Service` and `Ingress` resources, probes every TLS endpoint, and classifies them into four buckets to drive migration prioritization.

**Classification**:

| Bucket | Definition |
|--------|-----------|
| `pqc_ready` | Endpoint negotiates pure PQC (ML-KEM-768) |
| `hybrid` | Endpoint negotiates hybrid (X25519 + ML-KEM-768) |
| `classical_only` | Endpoint supports only classical algorithms — migration target |
| `error` | Probe failed (timeout, TLS error, etc.) |

**Output formats**: table, JSON, HTML report. Sortable by traffic volume to prioritize highest-impact migrations first.

---

### 5.12 Admission Controller (v0.3)

**Language**: Go
**Path**: `src/admission/`

A Kubernetes `ValidatingAdmissionWebhook` that prevents new `Pod`/`Deployment`/`StatefulSet`/`DaemonSet` creates from exposing TLS without PQC support. Acts as a CI/CD gate to enforce migration completeness.

**Validation rules**:

```
IF pod has Service/Ingress with TLS port (443, 8443, etc.)
   AND pod does NOT have annotation `pqc.io/inject: "true"`
   AND pod is NOT in exemption list (kube-system, qveil-system, etc.)
THEN reject create with descriptive error
```

**Exemption configuration**: ConfigMap-driven policy with namespace allowlist, label allowlist, and per-resource opt-out for documented legacy services.

---

### 5.13 Key Audit Log (v0.3)

**Language**: Go (stdlib only)
**Path**: `src/audit/`

Append-only, hash-chained audit log of all PQC key lifecycle events. Tamper detection via SHA-256 chain links between events.

**Event types**:
- `KeyCreated`, `KeyRotated`, `KeyRetired`
- `SignatureProduced`
- `CertIssued`, `CertRevoked`

**Storage backends**:
- `FileStorage` — append-only JSONL with fsync, recovers chain state on reopen
- `S3Storage` — one object per event; pair with S3 Object Lock for immutability
- `KafkaStorage` — per-event keyed messages for stream processing

**Tamper detection**: `VerifyChain()` walks the event log and returns the index of any broken hash link, identifying exactly when tampering occurred.

---

### 5.14 PQC CA Cross-Signing (v0.3)

**Language**: Go + Bash
**Path**: `src/certmanager/cross-sign/`

Helper tooling and operator guide for setting up an internal PQC CA cross-signed with an existing classical (RSA) root CA. Allows existing trust chains to extend to PQC certificates without requiring browser/OS trust store updates.

**Three architecture options** (documented in `docs/cross-signing-guide.md`):

| Option | Description | Use Case |
|--------|-------------|----------|
| **Hybrid Chain** | Single chain mixing classical + PQC certs | Gradual transition, single endpoint |
| **Dual Chain** | Two parallel chains, one classical one PQC | Maximum compatibility, dual-cert serving |
| **Transition Chain** | PQC intermediate cross-signed by classical root | Internal services, time-bounded migration |

**CLI**: `qveil-cross-sign` — accepts CSR + issuer cert/key, produces cross-signed certificate.

---

### 5.15 TCP Tunnel Mode (v0.3)

**Language**: C++ (Envoy L4 filter) + Go (configuration)
**Path**: `src/core/tcp-tunnel/`

Extends QVeil to handle non-HTTP TLS protocols. The L7 HTTP filter cannot intercept database, message queue, or other binary protocol TLS — TCP Tunnel Mode adds a transport-layer (L4) PQC filter.

**Supported protocols**:

| Protocol | Detection Method | Handshake Style |
|----------|-----------------|-----------------|
| PostgreSQL | `SSLRequest` (8 bytes: `0x00000008 0x04D2162F`) | STARTTLS upgrade |
| MySQL | `CLIENT_SSL` capability bit (`0x0800`) | STARTTLS upgrade |
| Redis | RESP `*<n>\r\n` framing | Direct TLS |
| Kafka | BE32 length + ApiKey ≤ 70 | Direct TLS |
| AMQP | `"AMQP"` magic bytes | Direct TLS |
| SMTP/IMAP | `STARTTLS` verb | STARTTLS upgrade |
| Generic | Fallback (raw TCP TLS) | Direct TLS |

**New CRD**: `PqcTcpTunnel` (`pqctcptunnels.pqc.io/v1alpha1`)

```yaml
apiVersion: pqc.io/v1alpha1
kind: PqcTcpTunnel
metadata:
  name: postgres-tunnel
spec:
  protocol: postgresql
  listen:
    port: 5432
  upstream:
    host: postgres-primary.production.svc
    port: 5432
  tls:
    fallbackPolicy: hybrid
```

**Coexistence with L7 filter**: Both filters can run on the same Envoy instance with separate listeners and filter chains. The L7 filter is registered as a `Network::TransportSocket` (HTTPS); the L4 filter is a `Network::Filter` (TCP listener) — distinct registration paths, no conflict.

---

## 6. Cryptographic Specification

### 6.1 Algorithm Summary

| Use Case | Algorithm | Standard | Key Sizes |
|----------|-----------|----------|-----------|
| Key Encapsulation | ML-KEM-768 | NIST FIPS 203 | PK 1,184 B / SK 2,400 B / CT 1,088 B |
| Digital Signature | ML-DSA-65 | NIST FIPS 204 | Signing 4,032 B / Verify 1,952 B / Sig 3,293 B |
| Classical KEM (hybrid) | X25519 | RFC 7748 | 32 B |

### 6.2 Hybrid Key Exchange Detail

Specification: X25519Kyber768Draft00 (`draft-tls-westerbaan-xyber768d00`)  
IANA group code: `0x6399`

```
Key combination:
  combined_ikm = ss_x25519 (32 B) || ss_mlkem (32 B)  =  64 B total
  --> passed directly as IKM to TLS 1.3 HKDF-Extract

No additional HKDF layer is applied by QVeil.
TLS 1.3 key schedule is solely responsible for extraction.

Security property:
  If X25519 is secure  -> overall handshake is secure  (classical guarantee)
  If ML-KEM-768 is secure -> overall handshake is quantum-resistant (PQC guarantee)
  Security requires only ONE of the two algorithms to be secure (not both).
```

### 6.3 Certificate Size Comparison

| Item | RSA-2048 | ML-DSA-65 | Ratio |
|------|---------|----------|-------|
| Public key | 256 B | 1,952 B | ×7.6 |
| Signature | 256 B | 3,293 B | ×12.9 |
| CSR | ~1 KB | ~5 KB | ×5 |

The increased certificate size affects OCSP, revocation, and certificate store infrastructure. Load testing at target enterprise scale (10K+ certificates, 100K+ TLS connections/sec) is recommended before general availability.

---

## 7. Deployment Guide

### 7.1 Prerequisites

- Kubernetes 1.28+
- cert-manager v1.14+ (with PQC CRD extensions)
- SPIRE (optional, for SPIFFE workload identity)
- Helm 3.12+

### 7.2 Installation

```bash
# 1. Install QVeil Operator
#    NOTE: Helm chart repository (charts.qveil.io) is not yet published.
#    For now, build from source — see CONTRIBUTING.md or docs/build-from-source.md.
#
# Once published:
# helm repo add qveil https://charts.qveil.io
# helm install qveil-operator qveil/qveil-operator \
#   --namespace qveil-system \
#   --create-namespace

# 2. Verify CRD installation
kubectl get crds | grep pqc.io
# pqcgateways.pqc.io

# 3. Create a PqcGateway resource
kubectl apply -f - <<EOF
apiVersion: pqc.io/v1alpha1
kind: PqcGateway
metadata:
  name: my-gateway
  namespace: default
spec:
  fallbackPolicy: hybrid
  hndlEnabled: true
EOF
```

### 7.3 Enabling QVeil on a Service

```yaml
# Add one annotation to an existing pod spec — no other changes
apiVersion: apps/v1
kind: Deployment
metadata:
  name: my-api-service
spec:
  template:
    metadata:
      annotations:
        pqc.io/inject: "true"       # triggers QVeil sidecar injection
        pqc.io/gateway: my-gateway  # references the PqcGateway resource
    spec:
      containers:
      - name: my-app
        image: my-app:latest
        # no code changes required
```

### 7.4 Local Demo (Kind Cluster)

```bash
cd src/integration/demo

# Start a 3-node Kind cluster with the full QVeil stack
make demo

# Verify PQC handshake
curl -v --cacert demo-ca.crt https://demo.local:8443/
# ...
# * SSL connection using TLSv1.3 / X25519Kyber768Draft00
# * Server certificate: CN=demo.local (ML-DSA-65)

# Open dashboard
open http://localhost:3000

# Tear down
make demo-clean
```

---

## 8. Compliance Coverage

### 8.1 NSA CNSA 2.0 Checklist

| Item | Requirement | QVeil Support |
|------|-------------|---------------|
| Key Encapsulation | ML-KEM-768 minimum (ML-KEM-1024 preferred for NSS) | ML-KEM-768 default; 1024 configurable |
| Digital Signature | ML-DSA-44/65/87 | ML-DSA-65 |
| TLS Version | TLS 1.3 | Enforced |
| Transition Deadline | Web/cloud 2027, full NSS 2033 (phased) | Ready for immediate deployment |

### 8.2 Generating a Compliance Report

```bash
# Generate a signed JSON attestation report
pqc-compliance generate \
  --org "ACME Corp" \
  --frameworks FIPS-203,FIPS-204,CNSA-2.0 \
  --output report.json

# Verify the report signature
pqc-sign verify \
  --report report.json \
  --key verify-key.mldsa65
```

---

## 9. HNDL Threat Detection

### 9.1 Typical Attack Pattern vs. Normal Traffic

```
Normal connection:
  bytes_sent: ~1 MB, duration: ~30 s, packet_rate: moderate

HNDL collection pattern:
  bytes_sent: 50 MB+, duration: 30 min+, packet_rate: anomalously high
  --> Isolation Forest score: high (outlier)
  --> alert: true
```

### 9.2 SIEM Integration Example (Splunk)

```bash
curl -X POST http://hndl-service:8001/score \
  -H "Content-Type: application/json" \
  -d @connection_metadata.json \
  | jq 'select(.alert == true)' \
  | splunk-forward
```

### 9.3 Model Performance Targets

| Metric | Target |
|--------|--------|
| Precision | ≥ 0.80 |
| Recall | ≥ 0.70 |
| Inference latency (p99) | < 200 ms |

---

## 10. Roadmap

### v0.1 — Core Gateway (Complete)
- Envoy PQC filter (ML-KEM-768 + X25519 hybrid)
- Kubernetes Operator with automatic sidecar injection
- Zero-downtime PQC certificate rotation
- Basic traffic dashboard
- HNDL detection (Isolation Forest)
- Compliance reports: FIPS 203/204/205, NSA CNSA 2.0, EU NIS2

### v0.2 — Ecosystem Bridge (Complete)
- **Dual-certificate serving** — RSA + ML-DSA-65 simultaneous, client-capability-driven selection
- **OCSP stapling optimization** — pre-fetch + cache for 7.5× larger ML-DSA OCSP responses
- **`qveil` CLI toolkit** — PQC-aware replacement for `openssl s_client` with 7 commands
- **Cryptographic asset scanner** — cluster-wide TLS endpoint classification (4 buckets)

### v0.3 — Operations & Governance (Complete)
- **Admission Controller** — Kubernetes webhook gating new TLS deployments without PQC
- **Key audit log** — append-only, hash-chained event log with file/S3/Kafka backends
- **PQC CA cross-signing** — internal PQC CA bridged into existing RSA trust chains
- **TCP tunnel mode (L4)** — PQC for PostgreSQL, MySQL, Redis, Kafka, AMQP, SMTP/IMAP

### v0.4 (next) — Agility Platform
- Hot-swap algorithm rotation (no redeployment required)
- PQC extended to SSH, code signing, S/MIME, IKEv2 VPN
- Private PQC CA service for air-gapped environments
- QRNG (quantum random number generator) session key seeding
- Language-specific SDK shims (Go / Python / Java) for app-layer TLS
- HSM abstraction layer (until HSMs natively support ML-DSA)

### v1.0 (18+ months) — Quantum-Native Zero-Trust
- Full mTLS replacement: every service-to-service call ML-DSA-65 authenticated
- Commercial QKD network integration
- Multi-jurisdiction compliance automation (CNSA 2.0 + FIPS + NIS2 + DORA simultaneously)
- Enterprise security platform integration partnerships

---

## 11. Glossary

| Term | Definition |
|------|-----------|
| **PQC** | Post-Quantum Cryptography. Algorithms resistant to attacks by quantum computers. |
| **ML-KEM** | Module-Lattice Key Encapsulation Mechanism. NIST FIPS 203. Formerly known as Kyber. |
| **ML-DSA** | Module-Lattice Digital Signature Algorithm. NIST FIPS 204. Formerly known as Dilithium. |
| **HNDL** | Harvest-Now-Decrypt-Later. Strategy of storing encrypted traffic today for quantum decryption later. |
| **Hybrid TLS** | TLS using both classical and PQC algorithms simultaneously. Secure if either algorithm is secure. |
| **CNSA 2.0** | Commercial National Security Algorithm Suite 2.0. NSA's encryption standard for National Security Systems. |
| **SPIFFE** | Secure Production Identity Framework for Everyone. Workload identity standard. |
| **Envoy** | Open-source edge and service proxy widely used in cloud-native environments. |
| **liboqs** | Open Quantum Safe library. PQC implementation maintained by UWaterloo, IBM, and AWS. |
| **FIPS** | Federal Information Processing Standards. US federal cryptography standards issued by NIST. |
| **Q-Day** | The hypothetical future date when a quantum computer can break current public-key cryptography at scale. |
| **ACME** | Automatic Certificate Management Environment. RFC 8555 protocol for automated certificate issuance. |

---

*QVeil Technical Specification v0.3.0 — 2026-05-05*
