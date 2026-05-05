# Dual-Certificate Serving (Feature A1)

QVeil v0.2 — Track A.

This module lets the QVeil PQC API gateway present **two independent X.509
certificate chains** on the same TLS listener and pick which one to send in
ServerHello on a per-handshake basis:

| Chain      | Algorithm   | Key size       | Used when                         |
|------------|-------------|----------------|-----------------------------------|
| Classical  | RSA-2048    | 2048-bit RSA   | Client advertises only classical sig algs |
| PQC        | ML-DSA-65   | FIPS 204       | Client advertises any `ml_dsa_{44,65,87}` |

## Why dual-cert?

During the PQC migration window (2025–2030), most clients will not yet
understand ML-DSA signatures. Issuing only an ML-DSA cert would break
compatibility; issuing only RSA leaves PQC clients with no quantum-safe
authentication path. Dual-cert lets the gateway serve both populations from a
single listener with no SNI tricks required.

The selection rule lives in `cert_selector.cc` and uses the client's TLS 1.3
`signature_algorithms` extension (RFC 8446 §4.2.3) — IANA codepoints:

```
ml_dsa_44 = 0x0903
ml_dsa_65 = 0x0904
ml_dsa_87 = 0x0905
```

## Files

| File                   | Purpose                                              |
|------------------------|------------------------------------------------------|
| `cert_selector.h`      | C++ header — `DualCertSelector`, `CertChain` types   |
| `cert_selector.cc`     | C++ impl — selection logic                           |
| `cert_selector_test.cc`| GoogleTest unit tests                                |
| `dual_cert_config.go`  | Go config loader + Envoy xDS projection              |

## Usage (Go config side)

```go
cfg, err := dualcert.LoadFromYAML("/etc/qveil/dual_cert.yaml")
if err != nil { log.Fatal(err) }

xds := cfg.ToEnvoyXDS()
// Merge xds into the DownstreamTlsContext rendered by filter-config.
```

Example `dual_cert.yaml`:

```yaml
rsa_cert_path:   /etc/qveil/certs/rsa2048.crt
rsa_key_path:    /etc/qveil/keys/rsa2048.key
mldsa_cert_path: /etc/qveil/certs/mldsa65.crt
mldsa_key_path:  /etc/qveil/keys/mldsa65.key
```

## Usage (C++ filter side)

```cpp
using QVeil::Filter::CertChain;
using QVeil::Filter::DualCertSelector;

CertChain rsa{...}, mldsa{...};
DualCertSelector selector(std::move(rsa), std::move(mldsa));

// During ClientHello processing:
const auto& chosen = selector.SelectCert(parsed_sig_algs);
ssl_ctx->UseCertificate(chosen.cert_pem_path, chosen.key_pem_path);
```

## Selection rule

1. Client advertises ML-DSA AND ML-DSA chain configured → ML-DSA chain.
2. Otherwise, RSA chain configured → RSA chain.
3. Otherwise → whichever non-empty chain exists (graceful degradation).
4. Otherwise → empty chain (handshake will fail; logged as
   `qveil_dualcert_no_chain` metric).

## Testing

```bash
# C++ tests (assumes the parent BUILD/CMake target exists):
bazel test //src/core/dual-cert:cert_selector_test

# Go tests (none currently — the Go side is pure config plumbing).
```
