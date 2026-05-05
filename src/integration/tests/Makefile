# Makefile for PqcFirstApiGateway integration tests

.PHONY: e2e e2e-short unit clean help

# Default test timeout
E2E_TIMEOUT ?= 10m
SHORT_TIMEOUT ?= 60s

# Service addresses (override with env vars for non-default deployments)
E2E_ENVOY_ADDR        ?= localhost:8443
E2E_DASHBOARD_ADDR    ?= localhost:8080
E2E_HNDL_ADDR         ?= localhost:8001
E2E_COMPLIANCE_ADDR   ?= localhost:8082
E2E_ENVOY_ADMIN_ADDR  ?= localhost:9901

GOTEST_FLAGS = -v -count=1 -race

## Run full e2e test suite (requires running Kind cluster)
e2e:
	@echo "==> Running E2E tests (timeout=$(E2E_TIMEOUT))"
	E2E_ENVOY_ADDR=$(E2E_ENVOY_ADDR) \
	E2E_DASHBOARD_ADDR=$(E2E_DASHBOARD_ADDR) \
	E2E_HNDL_ADDR=$(E2E_HNDL_ADDR) \
	E2E_COMPLIANCE_ADDR=$(E2E_COMPLIANCE_ADDR) \
	E2E_ENVOY_ADMIN_ADDR=$(E2E_ENVOY_ADMIN_ADDR) \
	go test $(GOTEST_FLAGS) -timeout $(E2E_TIMEOUT) ./...

## Run short e2e tests (skip tests that require a cluster)
e2e-short:
	@echo "==> Running short E2E tests (unit mode, no cluster required)"
	go test $(GOTEST_FLAGS) -timeout $(SHORT_TIMEOUT) ./... -short

## Run unit tests only
unit:
	@echo "==> Running unit tests"
	go test $(GOTEST_FLAGS) -short -timeout $(SHORT_TIMEOUT) ./...

## Run tests and generate JUnit XML report
report:
	@echo "==> Running tests with JUnit output"
	go test $(GOTEST_FLAGS) -timeout $(E2E_TIMEOUT) \
		-v ./... 2>&1 | go-junit-report -set-exit-code > test-report.xml
	@echo "JUnit report: test-report.xml"

## Clean test artifacts
clean:
	@rm -f test-report.xml
	@go clean -testcache

## Show help
help:
	@echo "Available targets:"
	@echo "  e2e        — Full e2e test suite (requires Kind cluster)"
	@echo "  e2e-short  — Unit mode (no cluster required)"
	@echo "  unit       — Unit tests only"
	@echo "  report     — Tests + JUnit XML output"
	@echo "  clean      — Remove test artifacts"
	@echo ""
	@echo "Service address overrides:"
	@echo "  E2E_ENVOY_ADDR        (default: $(E2E_ENVOY_ADDR))"
	@echo "  E2E_DASHBOARD_ADDR    (default: $(E2E_DASHBOARD_ADDR))"
	@echo "  E2E_HNDL_ADDR         (default: $(E2E_HNDL_ADDR))"
	@echo "  E2E_COMPLIANCE_ADDR   (default: $(E2E_COMPLIANCE_ADDR))"
	@echo "  E2E_ENVOY_ADMIN_ADDR  (default: $(E2E_ENVOY_ADMIN_ADDR))"
