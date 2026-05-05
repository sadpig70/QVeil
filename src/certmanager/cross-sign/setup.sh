#!/usr/bin/env bash
#
# setup.sh — bootstrap an internal QVeil PQC CA cross-signed with an
# existing classical root.
#
# Prerequisites:
#   - openssl >= 3.2 (for ML-DSA via the OQS provider) or oqs-openssl
#   - cfssl + cfssljson (Cloudflare PKI toolkit)
#   - The cross-signer Go binary built from this directory:
#       go build -o ./bin/qveil-cross-sign ./
#
# Outputs (under $OUT_DIR, default ./out):
#   - pqc-intermediate.key       PQC private key (DO NOT COMMIT)
#   - pqc-intermediate.csr       PQC intermediate CSR
#   - pqc-intermediate-classic.crt  intermediate signed by the classical root
#   - pqc-intermediate-pqc.crt   intermediate self-issued under PQC root (optional)
#   - chain-classical.pem        leaf chain rooted at classical (browser-trusted)
#   - chain-pqc.pem              leaf chain rooted at PQC root (future-trust)

set -euo pipefail

OUT_DIR="${OUT_DIR:-./out}"
TEMPLATE="${TEMPLATE:-./templates/intermediate-csr.json}"
CLASSICAL_ROOT_CERT="${CLASSICAL_ROOT_CERT:?Set CLASSICAL_ROOT_CERT to your existing root cert PEM}"
CLASSICAL_ROOT_KEY="${CLASSICAL_ROOT_KEY:?Set CLASSICAL_ROOT_KEY to your existing root key PEM}"
CROSS_SIGN_BIN="${CROSS_SIGN_BIN:-./bin/qveil-cross-sign}"

mkdir -p "$OUT_DIR"

echo "[1/5] Generating PQC intermediate key + CSR via cfssl template..."
cfssl genkey "$TEMPLATE" | cfssljson -bare "$OUT_DIR/pqc-intermediate"
# cfssl emits .key and .csr. The .key is ML-DSA-65 if the OQS provider is
# linked into your local cfssl build; otherwise replace this step with the
# QVeil keygen helper:
#   qveil-keygen --algo ml-dsa-65 --out $OUT_DIR/pqc-intermediate.key
#   qveil-csr --key $OUT_DIR/pqc-intermediate.key --template $TEMPLATE --out $OUT_DIR/pqc-intermediate.csr

echo "[2/5] Cross-signing PQC intermediate with classical root..."
"$CROSS_SIGN_BIN" \
    --csr "$OUT_DIR/pqc-intermediate.csr" \
    --issuer-cert "$CLASSICAL_ROOT_CERT" \
    --issuer-key "$CLASSICAL_ROOT_KEY" \
    --is-ca \
    --path-len 0 \
    --not-after "$(date -u -d '+5 years' +%Y-%m-%dT%H:%M:%SZ)" \
    --out "$OUT_DIR/pqc-intermediate-classic.crt"

echo "[3/5] Building classical-rooted chain (for browsers / existing PKI)..."
cat "$OUT_DIR/pqc-intermediate-classic.crt" "$CLASSICAL_ROOT_CERT" \
    > "$OUT_DIR/chain-classical.pem"

echo "[4/5] (Optional) self-issuing under a parallel PQC root..."
if [[ -n "${PQC_ROOT_CERT:-}" && -n "${PQC_ROOT_KEY:-}" ]]; then
    "$CROSS_SIGN_BIN" \
        --csr "$OUT_DIR/pqc-intermediate.csr" \
        --issuer-cert "$PQC_ROOT_CERT" \
        --issuer-key "$PQC_ROOT_KEY" \
        --signature-algorithm ml-dsa-65 \
        --is-ca \
        --path-len 0 \
        --not-after "$(date -u -d '+5 years' +%Y-%m-%dT%H:%M:%SZ)" \
        --out "$OUT_DIR/pqc-intermediate-pqc.crt"
    cat "$OUT_DIR/pqc-intermediate-pqc.crt" "$PQC_ROOT_CERT" \
        > "$OUT_DIR/chain-pqc.pem"
else
    echo "    PQC_ROOT_CERT / PQC_ROOT_KEY unset; skipping parallel chain."
fi

echo "[5/5] Verifying classical chain..."
openssl verify -CAfile "$CLASSICAL_ROOT_CERT" "$OUT_DIR/pqc-intermediate-classic.crt"

echo
echo "Done. Outputs in: $OUT_DIR"
echo "  - chain-classical.pem  -> serve to TLS clients today"
if [[ -f "$OUT_DIR/chain-pqc.pem" ]]; then
    echo "  - chain-pqc.pem        -> serve once classical retires"
fi
echo
echo "Next: configure cert-manager ClusterIssuer 'qveil-internal-pqc-ca' to"
echo "use $OUT_DIR/pqc-intermediate-classic.crt + pqc-intermediate.key."
