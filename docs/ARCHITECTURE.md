# FerrisCD Architecture

FerrisCD reconciles Kubernetes manifests from Git repositories and OCI registries directly into one or more clusters. Kubernetes itself (`etcd`) is the only durable state store—there is no Redis, PostgreSQL, or external cache to run or back up.

The design pairs an Argo CD-style operator model (`Application`, `AppProject`, `ApplicationSet`, sync waves, hooks, and live resource graphs) with a Flux-style Server-Side Apply (SSA) core written in Rust.

## System Topology

The controller and REST API run inside a single `ferriscd` binary. Sharing one process lets `GET .../diff` and `GET .../resources` reuse the controller's repository, render, discovery, and cluster caches in memory without extra RPC hops or stale duplicate caches.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="brand/architecture-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="brand/architecture-light.svg">
    <img src="brand/architecture-dark.svg" alt="FerrisCD Overall Architecture" width="100%">
  </picture>
</p>

### Core Components

| Crate / App | Responsibility |
|---|---|
| `ferriscd-crd` | `Application`, `AppProject`, and `ApplicationSet` CRDs (`ferriscd.io/v1alpha1`), compact GKNN inventory, and deterministic CRD generation. |
| `ferriscd-engine` | Pure GitOps engine: Git (`gix`) & OCI clients, symlink/YAML sandboxes, YAML/Kustomize/Helm renderers, diffing, Secret redaction, policy gates, sync state machine, health lattice, and `ApplicationSet` generators. Zero `kube-client` dependency. |
| `ferriscd-controller` | `kube-rs` controller loops, composite watch predicates, `DiscoveryCache`, `DriftWatcher`, `ServiceAccount` impersonation pool, `ClusterManager`, `Lease` HA, sharding, metrics, tracing, events, audit, and notifications. |
| `ferriscd-server` | Embedded `axum` REST API, `utoipa` OpenAPI 3.1 contract, SSE streaming, `TokenReview` + OIDC/BFF auth, live-reloading `ferriscd-rbac-cm`, and GitHub/GitLab webhooks. |
| `ferriscd-cli` | Unified `ferriscd` binary (`server`, `controller`, `login`, `app`, `project`, `cluster`, `backup`, `apply`, `crd`). |
| `apps/ferriscd-web` | Decoupled React + TypeScript SPA consuming generated types from `docs/api/openapi.json`. |

Three Architectural Decision Records capture the foundational trade-offs:

- [ADR-0001](adr/0001-hybrid-ssa-architecture.md) — Server-Side Apply (`force: false` default) with zero external DB.
- [ADR-0002](adr/0002-modular-monolith-workspace.md) — Five-crate modular monolith and `k8s-openapi` version-feature hygiene.
- [ADR-0003](adr/0003-gknn-inventory-and-tracking-id.md) — Version-agnostic GKNN inventory and `tracking-id` prune safety.

## Reconciliation Flow

Every reconcile pass follows the same deterministic pipeline:

```mermaid
flowchart LR
    S["1. Fetch & Render"] --> P["2. Normalize & Policy"]
    P --> D["3. SSA Dry-Run Diff"]
    D --> X["4. Waves, Hooks & Prune"]
    X --> H["5. Health & /status"]
```

1. **Fetch & Render:** Resolve Git (via `gix` with per-URL bare mirrors, 30s single-flight ref cache, and LRU worktrees) or digest-pinned OCI artifacts. Before any parser or subprocess runs, the entire checkout is checked by a symlink jail. Plain YAML, Kustomize, or Helm (`env_clear()`, timeouts, 20 MiB cap, blocked remote bases) then emit manifests through `serde-saphyr` under strict alias/size budgets.
2. **Normalize & Policy:** Strip `.status` and server fields, convert `Secret.stringData` to base64 `.data`, resolve cluster vs. namespaced scope via `DiscoveryCache`, and inject `destination.namespace` where needed. Every rendered object is checked against its `AppProject` allow-lists, pre-sync CEL (or optional OPA/Rego) policy rules, and `syncWindows`.
3. **SSA Dry-Run Diff:** Fetch live objects on demand (`desired ∪ prev_inventory`)—no cluster-wide full-object informers—and run `Patch::Apply` with `dryRun=All`. Brand-new CRDs and Namespaces are deferred instead of failing dry-run; `ignoreDifferences` (RFC 6901 JSON pointers) are applied on clones; all `Secret` values are redacted before leaving the engine.
4. **Waves, Hooks & Prune:** Execute `PreSync` → `Sync(wave)` (with optional Prometheus metric gates between waves) → `PostSync` (or `SyncFail`). Workers never sleep waiting for rollouts or bakes—progress is persisted in `status.operationState` and requeued. Pruning runs in reverse dependency order, re-verifies `ferriscd.io/tracking-id` right before `DELETE`, and skips CRDs and Namespaces unless opted in.
5. **Health & Status:** Update inventory crash-safely with `next = (prev \ pruned_ok) ∪ applied_ok`, evaluate orthogonal health across core workloads and progressive-delivery CRDs (Gateway API, Argo Rollouts, Flagger), and patch `/status`. Errors and state changes always write `/status`; identical steady-state `Ready=True` passes elide the patch to save `etcd` writes.

### Field Ownership (3-Tier SSA)

FerrisCD never steals fields from HPA, VPA, or other controllers by default:

1. **Default (`serverSideForce: false`):** Surfacing `409 FieldConflict` reports which manager owns which field without overwriting it.
2. **Surgical brownfield adoption (`takeoverFieldManagers: [...]`):** Retries a single resource with `force: true` only when every conflicting manager is in the allow-list.
3. **Explicit override (`serverSideForce: true`):** Forces ownership across dry-run and apply (except namespaces created via `createNamespace: true`, which stay `force: false`).

## Example: Multi-Tenant `AppProject` + `Application`

```yaml
apiVersion: ferriscd.io/v1alpha1
kind: AppProject
metadata:
  name: payments
  namespace: ferriscd-system
spec:
  sourceRepos: ["https://github.com/acme/payments-*"]
  sourceNamespaces: ["team-payments"]
  destinations:
    - cluster: prod-eu
      namespace: payments-prod
  allowedServiceAccounts:
    - payments-prod/deployer
---
apiVersion: ferriscd.io/v1alpha1
kind: Application
metadata:
  name: checkout-api
  namespace: team-payments
spec:
  project: payments
  serviceAccountName: deployer
  source:
    git:
      repoURL: https://github.com/acme/payments-manifests
      targetRevision: main
      path: overlays/prod
  destination:
    cluster: prod-eu
    namespace: payments-prod
  syncPolicy:
    automated:
      prune: true
      selfHeal: true
    syncOptions:
      createNamespace: false
```

Because `checkout-api` lives outside `ferriscd-system`, FerrisCD requires `spec.serviceAccountName`, checks `payments-prod/deployer` against `allowedServiceAccounts`, and impersonates that `ServiceAccount` on `prod-eu` for every workload read, dry-run, apply, hook, and cascade delete.

## Key Engineering Constraints

- **No runtime panics:** `unwrap()` and `expect()` are denied by Clippy outside tests; errors are classified as retryable vs. terminal.
- **Clean crate dependencies:** Library crates never enable a `k8s-openapi` version feature (`v1_35` is set only in `ferriscd-cli` and dev/test crates), and `ferriscd-crd` / `ferriscd-engine` never link `kube-client`.
- **Non-blocking async runtime:** Blocking `gix` and filesystem work runs in `tokio::task::spawn_blocking`.
- **Watch predicates & finalizers:** Watch streams hash `(generation, deletionTimestamp, finalizers, control annotations)` so `/status` writes never loop while deletions and control annotations are never missed. Deleting an `Application` orphans workloads unless `ferriscd.io/cascade-delete: "true"` is set, and `ferriscd.io/force-delete: "true"` provides a deadlock escape hatch.
- **Bounded etcd status:** `status.inventory` stores compact GKNN keys and `status.history` caps at 20 entries so objects stay well under `etcd`'s 1.5 MiB limit.

## Stack & Verification

| Area | Implementation |
|---|---|
| Core & K8s | Rust `1.100.0` (MSRV `1.99`, Edition 2024), `kube 5.1`, `k8s-openapi 0.29`, `schemars 1`, native `Lease` HA |
| Git, OCI & Parsing | `gix` (`rustls` + `openssh-client`), bounded HTTPS OCI client, `serde-saphyr` (YAML 1.2), `jsonptr` |
| API, Auth & Policy | `axum`, `tower`, `utoipa` (OpenAPI 3.1), `TokenReview` + OIDC/JWKS + AEAD BFF cookies, in-house fuel-metered CEL evaluator (`ferriscd_engine::policy::cel`), optional `regorus` (`opa-policy`) |
| Observability & UI | `tracing`, `prometheus-client` (`:9090/metrics`), OTLP, K8s Events, React 19 + TypeScript + React Flow |
| Packaging | SHA-256-pinned `helm v4.3.2` & `kustomize v5.8.3`, non-root UID `65532`, Cosign / CycloneDX / SLSA |

Changes are verified across four layers: unit/contract tests (`cargo test --workspace`, Vitest), drift guards (`crd generate --check`, `server openapi --check`, `schema.d.ts`, `deploy_docs.rs`, `schema_compat.rs`, `rustdoc -D warnings`), hermetic chaos & Playwright E2E suites, and live `kind` (Kubernetes v1.35) integration and soak benchmarks ([`v2.0` report](benchmarks/v2.0.md)).
