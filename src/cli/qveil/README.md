# `qveil` — PQC-aware operator CLI

`qveil` is a single Go binary that PQC operators reach for instead of
`openssl s_client`. It wraps liboqs (ML-KEM-768, ML-DSA-65) and
provides commands the OpenSSL CLI cannot.

It is also the same binary the QVeil control plane invokes as
`pqc-sign` (see `src/compliance/report/generator.go`) and as the
cluster crypto-asset scanner (`qveil scan`).

## Build

```bash
# Default (placeholder PQC primitives — usable in dev environments
# without liboqs, signature interop is broken on purpose)
cd src/cli/qveil
go build -o qveil .

# Production (real liboqs ML-KEM-768 / ML-DSA-65 via cgo)
go build -tags liboqs -o qveil .
```

## Command tree

```
qveil
├── connect <host:port>     PQC TLS handshake + cert-chain dump
├── inspect <cert.pem>      Parse X.509 incl. ML-DSA OIDs
├── keygen                  Generate ML-DSA keypair
├── sign                    ML-DSA detached signature (pqc-sign contract)
│   └── keygen              Backward-compat alias for `qveil keygen`
├── verify                  ML-DSA detached signature verification
├── scan                    Cluster crypto-asset scanner
└── version
```

## Examples

### `qveil connect`

PQC-aware equivalent of `openssl s_client -connect host:port -showcerts`:

```bash
qveil connect api.example.com:443
qveil connect 10.0.0.5:8443 --servername gateway.prod
qveil connect api.example.com:443 --insecure --timeout 5s
```

Output includes the negotiated TLS version + cipher, the PQC
classification of the leaf certificate (`pqc_ready` / `classical_only`),
the full certificate chain with ML-DSA OIDs decoded as
`ML-DSA-65 (PQC, FIPS 204)`, and the OCSP-stapling status.

### `qveil inspect`

Parse a PEM-encoded certificate:

```bash
qveil inspect server.pem
qveil inspect /etc/qveil/leaf.pem --chain     # walk every CERTIFICATE block
cat cert.pem | qveil inspect -
```

Reports subject, issuer, signature algorithm (with ML-DSA detection),
public-key algorithm, validity (with `EXPIRED` / `NOT-YET-VALID`
warnings), SAN list, key usage, and basic constraints.

### `qveil keygen`

Generate an ML-DSA keypair:

```bash
qveil keygen --algo ml-dsa-65 --out signing-key.pem
qveil keygen --output /tmp/ephemeral.mldsa65        # pqc-sign legacy form
qveil sign keygen --output /tmp/key.pem             # backward-compat alias
```

The matching public key is written to `<out>.pub`. Supported
algorithms: `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`. Use `--force` to
overwrite an existing file.

### `qveil sign`

ML-DSA-65 detached signature. Two input modes:

```bash
# 1. File or stdin → binary signature file
qveil sign --key signing.pem --in report.json --out report.sig
cat report.json | qveil sign --key signing.pem --in - --out report.sig

# 2. pre-computed digest → hex signature on stdout
#    (this is the contract the control plane's report generator uses)
qveil sign --key signing.pem --hash-hex 9f86d081884c7d659a2feaa0c55ad015...
```

### `qveil verify`

```bash
qveil verify --pubkey signing.pem.pub --in report.json --sig report.sig
qveil verify --pubkey signing.pem.pub --hash-hex 9f86d0... --sig-hex 1a2b3c...
```

Exits 0 on valid, non-zero on invalid.

### `qveil scan`

See [`scanner/README.md`](scanner/README.md) for full details.

```bash
qveil scan --cluster ~/.kube/config
qveil scan --endpoints prod-tls.txt
qveil scan --endpoints prod-tls.txt --format json --out scan.json
qveil scan --cluster ~/.kube/config --format html --out scan.html
```

### `qveil version`

```bash
qveil version
qveil version --short
```

## pqc-sign compatibility

`src/compliance/report/generator.go` invokes this binary with two
contracts that `qveil` honours unchanged:

| Legacy `pqc-sign` invocation                                | `qveil` equivalent                       |
|-------------------------------------------------------------|------------------------------------------|
| `pqc-sign --key <path> --hash-hex <hex>` → stdout: hex sig  | `qveil sign --key <path> --hash-hex <hex>` |
| `pqc-sign keygen --output <path>`                           | `qveil sign keygen --output <path>` (alias) or `qveil keygen --output <path>` |

Either symlink `qveil` to `pqc-sign`, or set
`PQC_SIGN_BIN=/usr/local/bin/qveil` in the gateway's environment.
