# Makefile for PqcFirstApiGateway demo cluster
# Requires: docker, kind (v0.23+), kubectl, curl

.PHONY: demo demo-clean demo-status e2e smoke-test help

CLUSTER_NAME ?= pqc-demo
NAMESPACE    ?= pqc-demo
KUBECTL      := kubectl --context kind-$(CLUSTER_NAME)

## Provision Kind cluster and deploy all PQC components
demo: cluster-create load-images deploy wait-ready
	@echo ""
	@echo "============================================"
	@echo "  PqcFirstApiGateway demo is ready!"
	@echo "============================================"
	@echo "  PQC Envoy:     https://localhost:8443"
	@echo "  Dashboard UI:  http://localhost:3000"
	@echo "  Dashboard API: http://localhost:8080"
	@echo "  HNDL service:  http://localhost:8001"
	@echo ""
	@echo "Verify PQC handshake:"
	@echo "  curl -v https://localhost:8443 2>&1 | grep -i 'kyber\|ML-KEM\|6399'"
	@echo ""
	@echo "Run smoke test:"
	@echo "  make smoke-test"
	@echo ""
	@echo "Clean up:"
	@echo "  make demo-clean"

## Create the Kind cluster
cluster-create:
	@echo "==> Creating Kind cluster '$(CLUSTER_NAME)'"
	@if kind get clusters 2>/dev/null | grep -q "$(CLUSTER_NAME)"; then \
		echo "Cluster '$(CLUSTER_NAME)' already exists"; \
	else \
		kind create cluster --config kind-config.yaml --name $(CLUSTER_NAME); \
	fi

## Load pre-built images into Kind cluster
load-images:
	@echo "==> Loading images into Kind cluster"
	@for image in \
		ghcr.io/pqc-gateway/envoy-pqc:latest \
		ghcr.io/pqc-gateway/pqc-hndl-server:0.1.0 \
		ghcr.io/pqc-gateway/pqc-dashboard-api:latest \
		ghcr.io/pqc-gateway/pqc-operator:latest; do \
		if docker image inspect $$image >/dev/null 2>&1; then \
			kind load docker-image $$image --name $(CLUSTER_NAME); \
		else \
			echo "WARNING: Image $$image not found locally, skipping load"; \
		fi; \
	done

## Deploy all manifests to the cluster
deploy:
	@echo "==> Installing CRDs"
	$(KUBECTL) apply -f ../../operator/crd/manifests/pqcgateway_crd.yaml || true
	@echo "==> Deploying PQC demo stack"
	$(KUBECTL) apply -f deploy.yaml
	@echo "==> Waiting for namespace to be ready"
	$(KUBECTL) wait --for=condition=Ready namespace/$(NAMESPACE) --timeout=60s || true

## Wait for all pods to be Running
wait-ready:
	@echo "==> Waiting for pods to be ready (up to 5min)"
	$(KUBECTL) wait --for=condition=Ready pods \
		--all -n $(NAMESPACE) \
		--timeout=300s || \
		(echo "WARNING: Some pods not ready — checking status..."; \
		 $(KUBECTL) get pods -n $(NAMESPACE); \
		 $(KUBECTL) describe pods -n $(NAMESPACE) | grep -A5 "Events:")

## Show cluster and pod status
demo-status:
	@echo "==> Cluster status"
	kind get clusters
	@echo ""
	@echo "==> Pod status in $(NAMESPACE)"
	$(KUBECTL) get pods -n $(NAMESPACE) -o wide
	@echo ""
	@echo "==> PqcGateway status"
	$(KUBECTL) get pqcgateways -n $(NAMESPACE) -o wide 2>/dev/null || echo "No PqcGateway resources found"
	@echo ""
	@echo "==> Service endpoints"
	$(KUBECTL) get svc -n $(NAMESPACE)

## Run smoke tests against the demo cluster
smoke-test:
	@echo "==> Running smoke tests"
	@bash setup.sh smoke

## Run full e2e test suite against the demo cluster
e2e:
	@echo "==> Running e2e tests against Kind cluster"
	cd ../tests && \
		E2E_ENVOY_ADDR=localhost:8443 \
		E2E_DASHBOARD_ADDR=localhost:8080 \
		E2E_HNDL_ADDR=localhost:8001 \
		make e2e

## Delete the Kind cluster
demo-clean:
	@echo "==> Deleting Kind cluster '$(CLUSTER_NAME)'"
	kind delete cluster --name $(CLUSTER_NAME)
	@echo "Demo cluster deleted."

## Show help
help:
	@echo "PqcFirstApiGateway Demo Makefile"
	@echo ""
	@echo "Targets:"
	@echo "  demo         — Full demo: provision cluster + deploy + verify"
	@echo "  demo-clean   — Delete the Kind cluster"
	@echo "  demo-status  — Show cluster and pod status"
	@echo "  smoke-test   — Quick smoke tests"
	@echo "  e2e          — Full e2e test suite"
	@echo ""
	@echo "Variables:"
	@echo "  CLUSTER_NAME — Kind cluster name (default: $(CLUSTER_NAME))"
	@echo "  NAMESPACE    — Kubernetes namespace (default: $(NAMESPACE))"
