# Internal PQC CA Cross-Signing Guide

**Audience**: cluster operators, PKI engineers, security architects rolling
out QVeil v0.3 in environments that already have an internal classical
(RSA / ECDSA) PKI.

This guide walks through standing up an internal **PQC** Certificate
Authority and **cross-signing** it with your existing classical root, so
that today's TLS clients still trust the chain while you progressively
migrate to pure-PQC chains.

---

## 1. Why cross-sign?

A pure ML-DSA root cannot be used directly today because:

1. **Browser trust stores** ship classical roots only. Mozilla, Apple,
   Microsoft, and Chrome trust stores will not include PQC roots before
   ~2027 at the earliest.
2. **Existing internal PKI** — `kubernetes`, `service mesh`, `application
   pinning`, code-signing — are pinned to classical roots. Replacing the
   root invalidates years of accumulated trust artifacts in one cut.
3. **Standards are still draft**. The IETF LAMPS pq-composite drafts
   (`draft-ietf-lamps-pq-composite-sigs`, `draft-ietf-lamps-pq-composite-kem`)
   are not yet RFCs, and dual-signature certificate formats are not
   universally implemented.

Cross-signing lets you:

- Issue PQC end-entity certificates **today**, served on a chain that
  classical clients accept (because the chain ends in your classical root).
- Build the parallel PQC trust path, so that PQC-aware clients can lock
  down to the PQC root once available.
- Roll out without flag days: classical and PQC chains coexist for a
  multi-year transition window.

---

## 2. Architecture options

### 2a. Hybrid chain (single chain, dual signatures)

```
[ Classical Root ]
        |    (classical signature)
        v
[ PQC Intermediate ]   <- subject key is ML-DSA
        |    (ML-DSA signature)
        v
[ Service leaf ]       <- subject key is ML-DSA
```

The intermediate's **public key** is ML-DSA; the **issuer signature** on
the intermediate is RSA (the classical root signs it). The intermediate
then signs leafs with ML-DSA. A classical-only client validates the chain
via the classical root signature on the intermediate; a PQC-aware client
validates the leaf-to-intermediate signature with ML-DSA.

This is the recommended option for QVeil v0.3.

### 2b. Dual chain (parallel issuance)

Issue every leaf twice — once under the classical chain, once under the
PQC chain — and let the TLS server pick the chain based on client
capability negotiation (e.g. ALPN-based selection, or by serving both via
SNI-keyed virtual hosts). More operational complexity, more flexibility.

### 2c. Transition chain (cross-signed pair, no PQC subject)

Cross-sign your existing classical intermediate **with** the PQC root.
Useful in the late phase of migration when most clients trust the PQC
root and a small minority still need the classical chain.

---

## 3. Concrete commands (recommended path: 2a)

The QVeil repository ships a Go helper (`src/certmanager/cross-sign/`)
plus a `setup.sh` that wraps `cfssl` + `openssl` for the common case.

### 3.1 Build the helper

```bash
cd QVeil/src/certmanager/cross-sign
go build -o ./bin/qveil-cross-sign ./cmd/qveil-cross-sign
```

### 3.2 Generate the PQC intermediate CSR

If your local `cfssl` is built with the OQS provider:

```bash
cfssl genkey templates/intermediate-csr.json | \
    cfssljson -bare out/pqc-intermediate
```

If not, use the QVeil keygen helper from `src/cli/qveil/`:

```bash
qveil keygen --algo ml-dsa-65 --out out/pqc-intermediate.key
qveil csr   --key out/pqc-intermediate.key \
            --template templates/intermediate-csr.json \
            --out out/pqc-intermediate.csr
```

### 3.3 Cross-sign with the existing classical root

```bash
./bin/qveil-cross-sign \
    --csr        out/pqc-intermediate.csr \
    --issuer-cert /etc/pki/internal/root.crt \
    --issuer-key  /etc/pki/internal/root.key \
    --is-ca \
    --path-len 0 \
    --signature-algorithm SHA256-RSA \
    --not-after 2031-05-03T00:00:00Z \
    --out out/pqc-intermediate-classic.crt
```

### 3.4 Build the chain file you'll serve

```bash
cat out/pqc-intermediate-classic.crt /etc/pki/internal/root.crt \
    > out/chain-classical.pem
```

This is the file you give cert-manager / Envoy as the `ca-bundle`. Leaves
are signed by the PQC intermediate; clients validate via your existing
classical root.

### 3.5 Optional: parallel PQC chain

```bash
./bin/qveil-cross-sign \
    --csr        out/pqc-intermediate.csr \
    --issuer-cert /etc/pki/pqc/root.crt \
    --issuer-key  /etc/pki/pqc/root.key \
    --signature-algorithm ML-DSA-65 \
    --is-ca \
    --path-len 0 \
    --out out/pqc-intermediate-pqc.crt
cat out/pqc-intermediate-pqc.crt /etc/pki/pqc/root.crt > out/chain-pqc.pem
```

You now have two chains for the same PQC intermediate key:
- `chain-classical.pem` — accepted by today's clients
- `chain-pqc.pem` — accepted by future PQC-only clients

### 3.6 Wire into cert-manager

```yaml
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata:
  name: qveil-internal-pqc-ca
spec:
  ca:
    secretName: qveil-pqc-intermediate
    crlDistributionPoints:
      - http://crl.internal.example/qveil-pqc.crl
---
apiVersion: v1
kind: Secret
metadata:
  name: qveil-pqc-intermediate
  namespace: cert-manager
type: kubernetes.io/tls
data:
  tls.crt: <base64 of out/chain-classical.pem>
  tls.key: <base64 of out/pqc-intermediate.key>
  ca.crt:  <base64 of /etc/pki/internal/root.crt>
```

---

## 4. Trust validation

After cross-signing, run all four of these checks before promoting the
new issuer to production:

### 4.1 OpenSSL chain verify (classical client)

```bash
openssl verify -CAfile /etc/pki/internal/root.crt \
    out/pqc-intermediate-classic.crt
# expected: out/pqc-intermediate-classic.crt: OK
```

### 4.2 Live TLS handshake — classical client

```bash
openssl s_client -connect svc.example.internal:443 \
    -CAfile /etc/pki/internal/root.crt \
    -showcerts -brief
# Verify: 0 (ok)
```

### 4.3 Live TLS handshake — PQC-aware client

```bash
openssl s_client -connect svc.example.internal:443 \
    -CAfile out/chain-pqc.pem \
    -groups X25519MLKEM768 \
    -sigalgs mldsa65 \
    -brief
```

### 4.4 Major-client matrix

| Client                  | Trust path used      | Status |
| ----------------------- | -------------------- | ------ |
| curl 8.x + system roots | classical            | OK     |
| Chrome / Edge stable    | classical            | OK     |
| Firefox stable          | classical            | OK     |
| Java 21 (`keytool`)     | classical            | OK after `keytool -importcert root` |
| Go 1.22 stdlib          | classical            | OK     |
| BoringSSL + PQC patch   | classical or PQC     | OK     |
| Envoy 1.30 + BoringSSL  | classical or PQC     | OK     |

Run `src/integration/trust-matrix-check.sh` to automate this matrix.

---

## 5. Migration timeline

```
                +-----------------------------+
2025 Q4 ──────► |  Classical-only             |
                +-----------------------------+
                            |
                            v
                +-----------------------------+
2026 Q1 ──────► | Cross-signed PQC intermediate |
                |   - leaves issued under PQC   |
                |   - chain rooted at classical |
                |   - QVeil admission gate ON   |
                |     (this guide ends here)    |
                +-----------------------------+
                            |
                            v
                +-----------------------------+
2027 Q2 ──────► | Dual chain (PQC root added) |
                |   - parallel chain-pqc.pem   |
                |   - PQC-aware clients pin    |
                |     directly to PQC root     |
                +-----------------------------+
                            |
                            v
                +-----------------------------+
2029 Q1 ──────► | PQC-only                    |
                |   - classical root retired  |
                |   - cross-sign decommissioned |
                +-----------------------------+
```

Phase gates:

- **Q1 2026**: cross-signed intermediate in production for at least one
  non-customer-facing service. Audit log (`src/audit/`) shows
  `CertIssued` events under the new CA.
- **Q3 2026**: 100% of internal mTLS uses PQC subject keys (cross-signed).
  Verified via the QVeil dashboard's "PQC subject key %" panel.
- **Q2 2027**: PQC root admitted to internal trust store on all clients.
  Begin serving `chain-pqc.pem` to PQC-aware clients via ALPN selection.
- **Q1 2029**: classical root removed. The cross-sign tooling becomes
  legacy and the helper binary should be archived.

---

## 6. Operational warnings

- **Key compromise of the classical root invalidates the PQC chain too**,
  because the cross-signed intermediate is signed by it. Rotate the
  classical root on schedule even after PQC migration begins.
- **Both chain files MUST be served identically** for the same intermediate
  public key. Mismatched intermediates will produce `unknown issuer`
  errors that are hard to diagnose.
- **Audit every cross-signing operation**. The `src/audit/` package's
  `LogCertIssued` helper should be called from the cross-sign tool when
  it runs in production. The bundled `setup.sh` does not invoke the audit
  log — wrap it in your release pipeline.
- **Do not use `failurePolicy: Ignore` on the QVeil admission webhook
  during this phase**. If the gate fails open, it is possible to deploy
  TLS workloads that bypass migration entirely.
- **CRL/OCSP coverage**: cert-manager's CA issuer does not publish CRLs
  by default. Configure the `crlDistributionPoints` on the ClusterIssuer
  and run the QVeil OCSP responder (`src/certmanager/ocsp/`).
