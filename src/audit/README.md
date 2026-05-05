# qveil-audit — PQC key lifecycle audit log

An immutable, append-only, hash-chained log of every PQC key lifecycle event:
key creation, rotation, retirement, signature production, certificate
issuance, and certificate revocation.

The log is the system-of-record for compliance attestation
(SOC 2 / FedRAMP / FIPS 140-3 derived schemes) and forensic analysis.

## Why a hash chain?

Each event records `previous_event_hash`. Any modification to a past event
invalidates every subsequent hash, which is detected at chain verification
time:

```
[ evt-A ] ---hash---> [ evt-B (prev=hashA) ] ---hash---> [ evt-C (prev=hashB) ]
```

If an attacker tampers with `evt-B`, recomputing the chain yields a hash
mismatch at index 1. The chain itself is not a substitute for storage-level
WORM (write-once-read-many) semantics — pair it with `FileStorage` on a
read-only volume after rotation, or with S3 Object Lock for production.

## Storage backends

| Backend       | Use case                                                      |
| ------------- | ------------------------------------------------------------- |
| `FileStorage` | dev / single-node deployments; append-only JSONL file with fsync |
| `S3Storage`   | production; pair with bucket-level Object Lock (Compliance mode) |
| `KafkaStorage`| event-stream fan-out into existing SIEM pipelines              |

All implementations satisfy the `Storage` interface:

```go
type Storage interface {
    AppendEvent(ctx, event) error
    LastEventHash(ctx) (string, error)
    ReadAll(ctx) ([]AuditEvent, error)
    Close() error
}
```

The `S3Putter` and `KafkaProducer` interfaces are intentionally minimal —
the actual AWS / Kafka clients live in `src/integration/` so this package
stays dependency-free.

## Quick start

```go
ctx := context.Background()
store, err := audit.NewFileStorage("/var/lib/qveil/audit.log")
if err != nil { log.Fatal(err) }

logger, err := audit.NewAuditLogger(ctx, store)
if err != nil { log.Fatal(err) }
defer logger.Close()

// 1) Direct, type-safe API:
e := audit.NewEvent(audit.EventKeyCreated,
    "system:serviceaccount:qveil-system:cert-rotator",
    "sha256:1a2b3c...",
    map[string]string{"alg": "ML-DSA-65"})
if err := logger.LogEvent(ctx, &e); err != nil { log.Fatal(err) }

// 2) Integration helpers (preferred from CertManager / qveil CLI):
audit.LogKeyRotated(ctx, logger, actor, newFP, oldFP,
    map[string]string{"cert_serial": "0x123"})
```

## Event format

```json
{
  "event_id": "evt-2026-05-03-abc12345",
  "timestamp": "2026-05-03T14:30:00.000000000Z",
  "event_type": "KeyRotated",
  "actor": "system:serviceaccount:qveil-system:cert-rotator",
  "key_fingerprint": "sha256:1a2b3c...",
  "old_key_fingerprint": "sha256:9z8y7x...",
  "metadata": {"cert_serial": "0x123", "ca": "internal-pqc-ca"},
  "previous_event_hash": "sha256:...",
  "event_hash": "sha256:..."
}
```

`event_hash` is computed over the canonical (sorted-key) JSON of the event
with `event_hash` itself zeroed. `VerifyChain` recomputes and validates the
entire log.

## Querying

```go
results, err := audit.Query(ctx, logger.Storage(), audit.EventFilter{
    StartTime:      time.Now().Add(-24 * time.Hour),
    EventTypes:     []audit.EventType{audit.EventKeyRotated},
    KeyFingerprint: "sha256:1a2b3c...",
    Limit:          100,
})
```

For high-cardinality queries against the file backend, run an external
indexer (e.g. tail-the-log into Loki/Elasticsearch). The Query API on
`FileStorage` is O(n) on log size and is not intended for hot-path lookups.

## Integration touch-points

The `integration.go` file provides typed helpers that the existing packages
should call rather than constructing events by hand:

- **CertManager (`src/certmanager/rotation/`)** — call `LogKeyCreated`,
  `LogKeyRotated`, `LogKeyRetired` from `rotation_loop.go`.
- **CertManager (`src/certmanager/acme/`, `src/certmanager/cross-sign/`)** —
  call `LogCertIssued` immediately after `x509.CreateCertificate`.
- **qveil CLI (`src/cli/qveil/`)** — call `LogSignatureProduced` from the
  `qveil sign` command.
- **Operator (`src/operator/controller/`)** — call `LogCertIssued` /
  `LogCertRevoked` from the PqcGateway reconciler when it observes
  cert-manager Certificate transitions.

## Operational notes

- The logger serialises all `LogEvent` calls behind a mutex. Throughput
  benchmarks on `FileStorage` show ~12k events/sec on commodity NVMe; if
  you exceed that, the path is to shard by service rather than to remove
  fsync.
- Rotate the on-disk log monthly via copy-then-truncate; archive the
  rotated file to immutable cold storage. The first event in each new
  segment carries `previous_event_hash` from the last event of the prior
  segment, so the global chain is preserved across segments.
- Never delete events. Compliance auditors will ask for proof that no
  records have been removed; the only acceptable answer is "the chain
  verifies from genesis".
