# qveil-admission — PQC Migration Gate

A Kubernetes `ValidatingAdmissionWebhook` that enforces PQC sidecar adoption
on any workload that exposes TLS ports. Works as a CI/CD gate so that new
deployments cannot regress migration progress.

## How it gates

For each `CREATE` of a `Pod`, `Deployment`, `StatefulSet`, or `DaemonSet`:

1. If the namespace is on the system allowlist, allow.
2. If the workload exposes no TLS port (443, 853, 993, 995, 6443, 8443, 9443,
   15443, or any `*-tls/*-https` named port, plus `additionalTLSPorts`), allow.
3. If the workload carries the `pqc.io/inject: "true"` annotation **or** the
   `pqc.io/enabled: "true"` label, allow — the QVeil mutating webhook will
   inject the sidecar.
4. If the workload carries `pqc.io/exempt: "true"` (with
   `pqc.io/exempt-reason: ...` when `requireExemptReason` is on), allow.
5. Otherwise — deny with a descriptive error message.

## Install

```bash
kubectl create ns qveil-system
kubectl apply -f manifests/rbac.yaml
kubectl apply -f manifests/deployment.yaml
kubectl apply -f manifests/webhook.yaml
```

The webhook expects TLS material under `qveil-admission-tls` Secret, ideally
provisioned by cert-manager via the `qveil-internal-pqc-ca` ClusterIssuer set
up in `docs/cross-signing-guide.md`.

## Configure exemptions

Edit the `qveil-admission-policy` ConfigMap:

```yaml
allowedNamespaces:
  - qveil-system
  - kube-system
  - cert-manager
exemptLabels:
  pqc.io/migration-deferred: "true"
exemptDeprecatedServices:
  - legacy-billing      # name prefix
  - mainframe-bridge
additionalTLSPorts:
  - 4443
  - 7443
requireExemptReason: true
```

Pods can declare in-flight exemption directly:

```yaml
metadata:
  annotations:
    pqc.io/exempt: "true"
    pqc.io/exempt-reason: "Phase-2 migration; pinned to Q3 2026"
```

## CI/CD integration

Plug this into existing pipelines via `kubectl --dry-run=server`:

```bash
kubectl apply --dry-run=server -f my-app.yaml
```

A non-zero exit indicates the manifest violates the gate; the failure message
includes the exact annotation that needs to be added. ArgoCD's *PreSync* and
Flux's *Kustomization* health checks both surface these errors directly.

For a soft-launch in legacy clusters, set `failurePolicy: Ignore` in
`webhook.yaml` and run a separate scanner that posts denials as GitHub
status checks rather than blocking apply.

## Testing

```bash
go test ./...
```

Unit tests cover: TLS detection on Pods/Deployments, namespace allowlisting,
inject-annotation pass-through, exempt-with-reason flow, malformed objects,
and additional-TLS-port handling.

## Operational notes

- **failurePolicy: Fail** by default — if the controller is unhealthy,
  workload creation in non-system namespaces is blocked. Run with
  `replicas >= 2` and a PodDisruptionBudget in production.
- The controller is read-only against the API and never mutates workloads;
  the QVeil mutating webhook (in `src/operator/webhook/`) handles injection.
- Denials are also emitted as Kubernetes Events on the parent namespace,
  which makes them visible in `kubectl describe ns/<ns>`.
