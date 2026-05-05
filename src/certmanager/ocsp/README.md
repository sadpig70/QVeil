# OCSP Stapling for ML-DSA Certificates (Feature A2)

QVeil v0.2 — Track A.

## Why a special module for ML-DSA OCSP?

OCSP stapling lets a TLS server attach a freshly signed certificate-status
response to its handshake (RFC 6066 §8 / RFC 6961), saving the client an
extra round-trip to the issuer's OCSP responder.

For RSA the practical impact is small. For **ML-DSA-65** (FIPS 204) it is
significant:

| Property                    | RSA-2048 OCSP   | ML-DSA-65 OCSP   |
|-----------------------------|-----------------|------------------|
| Typical response size       | ~470 B          | **~3,500 B**     |
| Signature size              | 256 B           | **3,309 B**      |
| Cold-fetch latency (p50)    | 30–60 ms        | 30–60 ms         |
| Cost of *not* stapling      | one extra RTT for ~500 B | one extra RTT for ~3.5 KB |

If clients have to fetch ML-DSA OCSP themselves, every TLS handshake adds
~3.5 KB of data on a fresh path to the responder. Pre-fetching and
**stapling from a hot in-memory cache** lets the gateway absorb that cost
once per validity window (typically every few hours) instead of per
connection.

## Architecture

```
   ┌─────────────────────────┐         ┌────────────────────┐
   │  Stapler (this package) │ ──────▶ │  ResponderClient   │ ──HTTP──▶ OCSP responder
   │   - Track(cert)         │         │  (retries, ML-DSA  │
   │   - Refresh(cert)       │ ◀────── │   sig parsing)     │ ◀──ocsp-response──
   │   - Get(certHash)       │         └────────────────────┘
   │   - Start/Stop          │
   │       │                 │
   │       ▼                 │
   │   ┌─────────┐           │
   │   │  Cache  │  LRU+TTL  │
   │   └─────────┘           │
   └─────────────────────────┘
              │
              ▼
   Envoy filter reads stapled response from Stapler.Get()
   during handshake — zero network I/O on hot path.
```

A single goroutine wakes on `pollInterval` and refreshes any tracked cert
whose `nextRefresh` (set to **50% of the OCSP response validity window**)
has elapsed. Errors reschedule with a `pollInterval` backoff so an
unreachable responder cannot starve other certs.

## Files

| File                  | Purpose                                                   |
|-----------------------|-----------------------------------------------------------|
| `stapler.go`          | `Stapler` — public API, background refresh loop           |
| `cache.go`            | LRU+TTL `Cache` keyed by SHA-256 of the certificate DER   |
| `responder_client.go` | HTTP+ASN.1 plumbing, retries, ML-DSA OID detection        |
| `stapler_test.go`     | Unit tests for cache, scheduler, and certificate hashing  |

## Usage

```go
import (
    "context"
    "github.com/pqc-gateway/certmanager/ocsp"
)

s := ocsp.NewStapler("http://ocsp.example.com/")
defer s.Stop()

if err := s.Track(ctx, leafCert, issuerCert); err != nil {
    log.Fatal(err)
}
s.Start(ctx) // background refresh

// During TLS handshake:
if resp, ok := s.GetByCert(leafCert); ok {
    staple(resp.Raw) // attach to CertificateStatus message
}
```

## ML-DSA OID detection

`responder_client.go` recognizes the FIPS 204 OIDs:

```
id-ml-dsa-44 = 2.16.840.1.101.3.4.3.17
id-ml-dsa-65 = 2.16.840.1.101.3.4.3.18
id-ml-dsa-87 = 2.16.840.1.101.3.4.3.19
```

When a responder cert uses one of these, `OCSPResponse.SignatureAlg` is
populated with `"ML-DSA-44"`, `"ML-DSA-65"`, or `"ML-DSA-87"` so observability
(logs/metrics) can distinguish PQC stapling from classical.

## Tunables

| Stapler field              | Default          | Notes                            |
|----------------------------|------------------|----------------------------------|
| `OcspURL`                  | (constructor)    | Fallback if cert lacks AIA-OCSP  |
| `pollInterval`             | 30 s             | Refresh-loop wake interval       |
| `Cache` capacity           | 64               | Number of certs cached           |
| `Cache` TTL                | 24 h             | Hard upper bound regardless of NextUpdate |
| `ResponderClient.MaxRetries` | 3              | After first failure              |
| `ResponderClient.MaxBodyBytes` | 64 KiB       | Generous for ML-DSA-87 chains    |

## Testing

```bash
cd src/certmanager/ocsp
go test ./...
```
