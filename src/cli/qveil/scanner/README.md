# `qveil scan` — Cryptographic Asset Scanner

`qveil scan` crawls a Kubernetes cluster (or a static endpoint list),
opens a TLS connection to every endpoint it finds, and classifies each
one to drive PQC migration prioritization.

## Classifications

| Class           | Trigger                                                              |
|-----------------|----------------------------------------------------------------------|
| `pqc_ready`     | Leaf cert signed with ML-DSA, **or** pure-PQC group negotiated       |
| `hybrid`        | Hybrid PQC+classical group negotiated (e.g. `X25519MLKEM768`)        |
| `classical_only`| RSA/ECDSA leaf and classical group only — **migration target**       |
| `error`         | Unreachable endpoint or handshake failure                            |

Detection rules live in `classifier.go`. Probe-side code is in
`probe.go`; cluster discovery in `k8s_discovery.go`; report rendering
in `report.go`.

## Usage

```bash
# Discover via a kubeconfig (Services + Ingresses, all namespaces)
qveil scan --cluster ~/.kube/config

# Static endpoint list
qveil scan --endpoints prod-tls.txt

# Choose output format
qveil scan --endpoints prod-tls.txt --format json --out scan.json
qveil scan --endpoints prod-tls.txt --format html --out scan.html

# Tune probe behaviour
qveil scan --endpoints prod-tls.txt --timeout 5s --concurrency 32
```

## Endpoint file format

One target per line. `#` starts a comment. An optional
`conn/min=N` suffix records the traffic hint used by Top-N reporting:

```
# production gateway
payment-svc.prod:443 conn/min=1240
user-svc.prod:443    conn/min=890
auth-svc.prod:443    conn/min=412
internal-api.prod:8443
```

## Cluster discovery

Given a `--cluster <kubeconfig>` value:

- Every `Service` whose port is named `https`, ends in `-https`, is
  named `tls`, or has port `443` / `8443` contributes one endpoint
  per matching port. The endpoint host is the cluster-internal DNS
  name (`<svc>.<ns>.svc.cluster.local`).
- Every `Ingress` contributes one endpoint per host listed in its
  `spec.tls[*].hosts`, dialed on port 443.

The kubeconfig may include any auth method `client-go` supports
(token, exec plugin, certificate). Discovery is read-only — no cluster
mutations.

## Output formats

### `--format=table` (default)

```
QVeil Migration Scan Report
Cluster: production
Scanned: 142 endpoints

CLASSICAL_ONLY:  87  (61%)  ← migration targets
HYBRID:          42  (30%)
PQC_READY:       13  ( 9%)

Top 10 classical-only endpoints by traffic:
  1. payment-svc.prod    cipher=ECDHE-RSA-AES256-GCM-SHA384  conn/min=1240
  2. user-svc.prod       cipher=ECDHE-RSA-AES256-GCM-SHA384  conn/min=890
  ...
```

### `--format=json`

The full per-endpoint result, suitable for ingestion by the QVeil
control plane:

```json
{
  "cluster": "production",
  "generated_at": "2026-05-03T10:23:00Z",
  "total": 142,
  "by_class": {"classical_only": 87, "hybrid": 42, "pqc_ready": 13},
  "results": [
    {
      "endpoint": {"name": "payment-svc.prod", "host_port": "payment-svc.prod:443", "conn_per_min": 1240},
      "reachable": true,
      "tls_version": "TLS 1.3",
      "cipher_suite": "TLS_AES_256_GCM_SHA384",
      "leaf_sig_algorithm": "SHA256-RSA",
      "classification": "classical_only"
    }
  ]
}
```

### `--format=html`

A self-contained HTML page (no external CSS/JS) with a colour-coded
endpoint table — drop it into S3 / a static site and link it from the
migration tracker.

## Tests

`scanner_test.go` covers the classifier matrix, the report renderer's
Top-N ranking, and endpoint-file parsing. Run with:

```bash
cd src/cli/qveil
go test ./scanner/...
```
