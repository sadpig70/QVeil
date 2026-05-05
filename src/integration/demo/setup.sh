#!/usr/bin/env bash
# setup.sh — Demo cluster setup and smoke test script for PqcFirstApiGateway
# Usage:
#   ./setup.sh [smoke|full|clean]

set -euo pipefail

CLUSTER_NAME="${CLUSTER_NAME:-pqc-demo}"
NAMESPACE="${NAMESPACE:-pqc-demo}"
ENVOY_URL="${ENVOY_URL:-https://localhost:8443}"
DASHBOARD_URL="${DASHBOARD_URL:-http://localhost:8080}"
HNDL_URL="${HNDL_URL:-http://localhost:8001}"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

pass() { echo -e "${GREEN}[PASS]${NC} $1"; }
fail() { echo -e "${RED}[FAIL]${NC} $1"; FAILED=1; }
info() { echo -e "${YELLOW}[INFO]${NC} $1"; }

FAILED=0

# ─── Functions ────────────────────────────────────────────────────────────────

check_prerequisites() {
    info "Checking prerequisites..."
    for cmd in docker kind kubectl curl; do
        if ! command -v "$cmd" &>/dev/null; then
            fail "Required command not found: $cmd"
        else
            pass "$cmd found: $(command -v $cmd)"
        fi
    done
}

wait_for_url() {
    local url="$1"
    local max_attempts="${2:-30}"
    local delay="${3:-5}"
    local attempt=0

    info "Waiting for $url to be ready..."
    while [[ $attempt -lt $max_attempts ]]; do
        if curl -sf --max-time 5 "$url" >/dev/null 2>&1; then
            pass "$url is ready"
            return 0
        fi
        attempt=$((attempt + 1))
        sleep "$delay"
    done
    fail "$url not ready after $((max_attempts * delay))s"
    return 1
}

smoke_test() {
    info "=== PqcFirstApiGateway Smoke Tests ==="
    echo ""

    # Test 1: Dashboard API health
    info "Test 1: Dashboard API health"
    if curl -sf "${DASHBOARD_URL}/health" | grep -q '"status"'; then
        pass "Dashboard API /health returns JSON"
    else
        fail "Dashboard API /health did not return JSON"
    fi

    # Test 2: Cipher API endpoint
    info "Test 2: Cipher distribution endpoint"
    if curl -sf "${DASHBOARD_URL}/api/v1/ciphers" | python3 -c "import json,sys; json.load(sys.stdin)" 2>/dev/null; then
        pass "GET /api/v1/ciphers returns valid JSON"
    else
        fail "GET /api/v1/ciphers failed or returned non-JSON"
    fi

    # Test 3: HNDL service health
    info "Test 3: HNDL service health"
    if curl -sf "${HNDL_URL}/health" | grep -q '"status"'; then
        pass "HNDL service /health returns JSON"
    else
        info "HNDL service not reachable (may not be deployed in minimal mode)"
    fi

    # Test 4: HNDL scoring endpoint
    info "Test 4: HNDL /score endpoint (benign payload)"
    SCORE_PAYLOAD='{
        "connection_id": "smoke-test-001",
        "bytes_sent": 4096,
        "bytes_recv": 1024,
        "duration_ms": 150,
        "cipher_suite": "X25519Kyber768Draft00",
        "tls_version": "TLSv1.3",
        "sni": "api.example.com"
    }'
    if curl -sf -X POST "${HNDL_URL}/score" \
        -H "Content-Type: application/json" \
        -d "$SCORE_PAYLOAD" | grep -q '"score"'; then
        pass "POST /score returns score field"
    else
        info "HNDL /score not available (may not be deployed)"
    fi

    # Test 5: PQC cipher in Envoy stats (optional — requires traffic)
    info "Test 5: Envoy admin /stats check (informational)"
    if curl -sf --max-time 3 "http://localhost:9901/stats?filter=ssl" 2>/dev/null | grep -qi "kyber\|ML-KEM\|6399"; then
        pass "PQC cipher detected in Envoy stats"
    else
        info "PQC cipher not yet in stats (requires active PQC-capable client traffic)"
    fi

    # Test 6: PqcGateway CR status
    info "Test 6: PqcGateway CR status"
    GW_STATUS=$(kubectl --context "kind-${CLUSTER_NAME}" \
        get pqcgateway demo-gateway -n "${NAMESPACE}" \
        -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null || echo "")
    if [[ "$GW_STATUS" == "True" ]]; then
        pass "PqcGateway demo-gateway is Ready"
    else
        info "PqcGateway demo-gateway not Ready (status=${GW_STATUS:-unknown})"
    fi

    echo ""
    if [[ $FAILED -eq 0 ]]; then
        echo -e "${GREEN}All smoke tests passed!${NC}"
    else
        echo -e "${RED}Some smoke tests failed. Check output above.${NC}"
        exit 1
    fi
}

clean() {
    info "Cleaning up demo cluster..."
    kind delete cluster --name "${CLUSTER_NAME}" && \
        pass "Cluster '${CLUSTER_NAME}' deleted" || \
        fail "Failed to delete cluster"
}

# ─── Main ─────────────────────────────────────────────────────────────────────

case "${1:-smoke}" in
    smoke)
        check_prerequisites
        smoke_test
        ;;
    full)
        check_prerequisites
        info "Provisioning demo cluster..."
        make -C "$(dirname "$0")" demo
        smoke_test
        ;;
    clean)
        clean
        ;;
    *)
        echo "Usage: $0 [smoke|full|clean]"
        echo "  smoke  — Run smoke tests (cluster must be running)"
        echo "  full   — Provision cluster and run smoke tests"
        echo "  clean  — Delete demo cluster"
        exit 1
        ;;
esac
