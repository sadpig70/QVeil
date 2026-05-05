# QVeil

![QVeil — Quantum-Transparent API Security Layer](assets/qveil_infographic.png)

**Quantum-Transparent API Security Layer**

> ⚠️ **Status: MVP (v0.3.0)** — evaluation & contribution only, not production-ready.
> See [Status & Limitations](docs/technical-specification.md#status--limitations) for known gaps.

QVeil upgrades all TLS traffic to post-quantum cryptography with a single Kubernetes annotation — no application code changes required.

```yaml
# Before QVeil: nothing
# After QVeil: add one annotation
annotations:
  pqc.io/inject: "true"
```

That's it. Every API connection through that pod is now protected by hybrid ML-KEM-768 + X25519 TLS.

---

## Why QVeil

**The threat is real today.** Nation-state actors are collecting encrypted traffic now to decrypt it once quantum computers arrive (Harvest-Now-Decrypt-Later). NIST finalized post-quantum standards in 2024. NSA mandates full PQC for national security systems by January 2027. 91% of organizations have no migration plan.

**The problem was never technical.** Previous PQC adoption failed because it required modifying every service. QVeil solves the deployment friction problem by inserting PQC at the Envoy proxy layer — invisible to applications.

---

## How It Works

```
External Client                      App Service
      |                                   |
      |  TLS with ML-KEM-768 + X25519     |
      |-------------------------------->  |
      |                                   |
      |         QVeil Sidecar             |
      |       (Envoy + PQC Filter)        |
      |   translates to local plaintext   |
      |                                   |
```

QVeil injects an Envoy sidecar into annotated pods. The sidecar handles PQC key exchange on behalf of the application. Classical clients fall back to X25519 automatically (hybrid mode).

---

## Components

### v0.1 — Core Gateway

| Component | Language | Description |
|-----------|----------|-------------|
| `pqc-primitives` | Rust | ML-KEM-768 and ML-DSA-65 via liboqs |
| `hybrid-tls-filter` | C++ | Envoy transport socket filter (RFC 9258) |
| `filter-config` | Go | Filter schema and xDS bootstrap |
| `certmanager` | Go | ACME + SPIFFE PQC certificate lifecycle |
| `operator` | Go | Kubernetes CRD + mutating webhook |
| `dashboard` | Go + React | Real-time PQC adoption metrics |
| `compliance` | Go | FIPS 203/204/205, CNSA 2.0, NIS2 reports |
| `hndl` | Python | Harvest-Now-Decrypt-Later anomaly detection |

### v0.2 — Ecosystem Bridge

| Component | Language | Description |
|-----------|----------|-------------|
| `dual-cert` | C++ + Go | Serve RSA + ML-DSA-65 chains simultaneously |
| `ocsp` | Go | Pre-fetch + cache OCSP for ML-DSA (7.5× larger than RSA) |
| `cli/qveil` | Go (cobra) | PQC-aware replacement for `openssl s_client` |
| `cli/qveil/scanner` | Go | Cluster-wide TLS endpoint classification |

### v0.3 — Operations & Governance

| Component | Language | Description |
|-----------|----------|-------------|
| `admission` | Go | Kubernetes webhook — CI/CD gate for PQC migration |
| `audit` | Go | Hash-chained, tamper-evident key lifecycle audit log |
| `cross-sign` | Go + Bash | Internal PQC CA cross-signed by existing RSA root |
| `tcp-tunnel` | C++ + Go | L4 PQC for PostgreSQL, MySQL, Redis, Kafka, AMQP |

---

## Quick Start

**Prerequisites:** Kubernetes 1.28+, cert-manager v1.14+, Helm 3.12+, Go 1.22+ (for source build)

```bash
# Install the operator
# NOTE: charts.qveil.io is not yet published — build from source for now.
# Once released:
#   helm repo add qveil https://charts.qveil.io
#   helm install qveil-operator qveil/qveil-operator -n qveil-system --create-namespace

# Create a gateway resource
kubectl apply -f - <<EOF
apiVersion: pqc.io/v1alpha1
kind: PqcGateway
metadata:
  name: default-gateway
  namespace: default
spec:
  fallbackPolicy: hybrid
  hndlEnabled: true
EOF

# Annotate your deployment
kubectl annotate deployment my-service pqc.io/inject=true pqc.io/gateway=default-gateway
```

**Local demo (Kind cluster):**

```bash
cd src/integration/demo
make demo
curl -v --cacert demo-ca.crt https://demo.local:8443/
# Expected output (curl built with oqs-provider):
# * SSL connection using TLSv1.3 / X25519Kyber768Draft00
```

---

## Project Structure

```
QVeil/
├── src/
│   ├── core/
│   │   ├── pqc-primitives/      # Rust: ML-KEM-768, ML-DSA-65
│   │   ├── hybrid-tls-filter/   # C++: L7 Envoy transport socket
│   │   ├── filter-config/       # Go: xDS config + schema
│   │   ├── dual-cert/           # C++/Go: RSA + ML-DSA dual serving (v0.2)
│   │   └── tcp-tunnel/          # C++/Go: L4 PQC for DB/MQ protocols (v0.3)
│   ├── certmanager/
│   │   ├── acme/                # ACME RFC 8555 + ML-DSA-65 CSR
│   │   ├── spiffe/              # SPIFFE/SPIRE workload identity
│   │   ├── rotation/            # Zero-downtime cert rotation
│   │   ├── ocsp/                # OCSP stapling for ML-DSA (v0.2)
│   │   └── cross-sign/          # PQC CA cross-signing (v0.3)
│   ├── operator/                # Go: CRD, controller, webhook
│   ├── dashboard/               # Go API + React UI
│   ├── compliance/              # Go: rule engine + report generator
│   ├── hndl/                    # Python: ML-based HNDL detection
│   ├── cli/qveil/               # Go: qveil CLI + scanner (v0.2)
│   ├── admission/               # Go: K8s admission controller (v0.3)
│   ├── audit/                   # Go: hash-chained audit log (v0.3)
│   └── integration/             # Go e2e tests + Kind demo
└── docs/
    ├── technical-specification.md
    ├── cross-signing-guide.md
    └── tcp-tunnel-deployment.md
```

---

## Cryptographic Standards

| Algorithm | Standard | Use |
|-----------|----------|-----|
| ML-KEM-768 | NIST FIPS 203 | Key encapsulation (quantum-resistant) |
| ML-DSA-65 | NIST FIPS 204 | Digital signatures (quantum-resistant) |
| X25519 | RFC 7748 | Classical KEM component of hybrid |

Hybrid TLS combines both algorithms: `ss = ss_x25519 || ss_mlkem`. Security holds if *either* algorithm is secure.

---

## Compliance

QVeil generates signed attestation reports for:
- NSA CNSA 2.0 (January 2027 deadline)
- NIST FIPS 203 / 204 / 205
- EU NIS2

---

## Documentation

- [Technical Specification](docs/technical-specification.md) — full architecture, component reference, cryptographic spec
- [Cross-Signing Guide](docs/cross-signing-guide.md) — internal PQC CA bridged into existing RSA trust chains
- [TCP Tunnel Deployment](docs/tcp-tunnel-deployment.md) — PQC for PostgreSQL, MySQL, Redis, Kafka, AMQP

## Security

For security-sensitive PQC issues, please follow responsible disclosure — do not open public GitHub issues for vulnerabilities. (A `SECURITY.md` with the disclosure address will be added before the first tagged release.)

---

## License

MIT
See [LICENSE](LICENSE) for details.
