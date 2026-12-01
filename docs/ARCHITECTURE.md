# FerrisCD — System Architecture

FerrisCD is a Kubernetes-native GitOps Continuous Delivery platform written in **Rust (Edition 2024)** with a decoupled **React 19 + TypeScript** Web Dashboard. It reconciles declarative Kubernetes desired state stored in Git repositories and OCI registries continuously into one or more Kubernetes clusters—using Kubernetes itself (`etcd`) as the sole durable state store, with **no Redis or external database**.

---

## 1. Design Philosophy & Architectural Pillars

FerrisCD combines an **Argo CD-grade operator and developer experience** (`Application`, `AppProject`, and `ApplicationSet` CRDs; sync waves and lifecycle hooks; orthogonal Sync vs. Health status; redacted live diffs; interactive resource DAG) with a **Flux-inspired Server-Side Apply (SSA) reconciliation engine**:

- **OpenGitOps-Native:** Declarative, versioned and immutable sources (Git and OCI), pulled automatically, and continuously reconciled.
- **SSA-First (`serverSideForce: false` default):** Uses `Patch::Apply` and `dryRun=All` directly against `kube-apiserver` instead of legacy client-side 3-way strategic merge ([ADR-0001](adr/0001-hybrid-ssa-architecture.md)).
- **Single-Binary Modular Monolith:** Five cohesive Rust crates run in a single control-plane binary (`ferriscd`) so the controller and embedded REST API share in-process repository, render, discovery, project, and cluster caches without RPC duplication ([ADR-0002](adr/0002-modular-monolith-workspace.md)).
- **Version-Agnostic GKNN Inventory:** Keys `status.inventory` strictly on `Group + Kind + Namespace + Name` (never API `version`) and verifies `ferriscd.io/tracking-id` immediately before deleting any object ([ADR-0003](adr/0003-gknn-inventory-and-tracking-id.md)).
- **Defense-in-Depth Multi-Tenancy:** Untrusted repository sandboxing (worktree-wide symlink jail, YAML 1.2 parser budgets, isolated renderer subprocesses), fail-closed `AppProject` boundaries, pooled `ServiceAccount` impersonation, default-deny live-reloading RBAC, and `Secret`/credential redaction on every output path.

---

## 2. High-Level System Architecture

```mermaid
flowchart LR
    Sources["Sources (Git HTTPS/SSH · OCI · Multi-Source)"] --> Repo["Repo & OCI Engine (gix + Symlink Jail + Tar Guard)"]
    Repo --> Render["Manifest Engine (YAML 1.2 / Kustomize v5 / Helm v4 + RenderCache)"]
    Render --> Policy["AppProject Policy, Scope Normalizer & Pre-Sync Gates (CEL / OPA Rego)"]
    Policy --> Windows["Sync Windows & Graph (Tiers, Waves, Hooks)"]
    Windows --> Diff["SSA Dry-Run Diff & Secret Redactor"]
    K8s["Target K8s Cluster(s) (API Server + Discovery)"] <--> Diff
    K8s <--> Sync["Ordered Sync, Metric Gates & Tracking-Verified Pruner"]
    Diff --> Sync
    Sync --> Health["Health Lattice Engine (Workloads, CRDs, Rollouts, Gateway API)"]
    Health --> Status["Application /status + Events + Notifications + Audit"]

    subgraph ControlPlane["ferriscd process (Single-Binary Modular Monolith)"]
        Controller["ferriscd-controller (Application + ApplicationSet + DriftWatcher + Lease HA)"]
        Server["ferriscd-server (Axum REST + OpenAPI 3.1 + OIDC/TokenReview + Live RBAC + Webhooks + SSE)"]
        Repo
        Render
        Policy
        Windows
        Diff
        Sync
        Health
        Status
    end

    CRs["Application / AppProject / ApplicationSet CRs"] <--> Controller
    Server <--> CRs
    Server -. "in-process live diff & resources" .-> Diff
    CLI["ferriscd CLI (app, project, cluster, login, backup)"] <--> Server
    WebUI["apps/ferriscd-web (React 19 + TS + React Flow)"] <--> Server
```

---

## 3. Workspace Layout & Crate Boundaries

```text
ferris-cd/
├── Cargo.toml                      # Rust 1.100.0 (MSRV 1.99, Edition 2024)
├── crates/
│   ├── ferriscd-crd/               # Application, AppProject, ApplicationSet CRDs & compact status types
│   ├── ferriscd-engine/            # Pure GitOps engine (repo, oci, manifest, inventory, diff, graph, sync, health, policy, applicationset)
│   ├── ferriscd-controller/        # kube-rs controllers, DiscoveryCache, DriftWatcher, impersonation, ClusterManager, Lease HA, sharding, metrics/OTLP/audit/notifications
│   ├── ferriscd-server/            # Axum REST API, utoipa OpenAPI 3.1, TokenReview + OIDC/BFF AuthN, live RBAC, webhooks, SSE
│   └── ferriscd-cli/               # Unified `ferriscd` binary (server, controller, login, app, project, cluster, backup, apply, apply-file, crd)
├── apps/
│   └── ferriscd-web/               # Decoupled React 19 + TypeScript + Vite + Tailwind CSS v4 + TanStack Query + React Flow SPA
├── deploy/
│   ├── crds/                       # Deterministically generated CRD manifests
│   ├── helm/ferriscd/              # Production Helm chart (+ HA overlay & values JSON schema)
│   └── manifests/                  # Kustomize install overlays
├── examples/                       # Reproducible YAML, Kustomize, Helm, CRD+CR, wave/hook fixtures
├── benchmarks/                     # Reproducible scale & sharded soak harnesses
├── tests/integration/              # Hermetic chaos & live `kind` (K8s v1.35) integration suites
└── docs/                           # Architecture, ADRs, Runbook, Benchmarks, OpenAPI contract, 20 Lessons
```

### Hard Dependency Invariants
- **`k8s-openapi` version hygiene:** Library crates (`ferriscd-crd`, `ferriscd-engine`, `ferriscd-controller`, `ferriscd-server`) never enable a `k8s-openapi` version feature (`v1_35`) in `[dependencies]`; only binary crates (`ferriscd-cli`) and `[dev-dependencies]` / integration tests pin `v1_35`.
- **`kube` feature hygiene:** Workspace `kube` sets `default-features = false, features = ["derive"]`. Neither `ferriscd-crd` nor `ferriscd-engine` links `kube-client`, `kube-runtime`, or TLS stacks (`ferriscd-engine` imports `kube::core::DynamicObject`).
- **Async & panic hygiene:** No `unwrap()`/`expect()`/`panic!()` in runtime code; blocking `gix`/filesystem work runs inside `tokio::task::spawn_blocking`; reconcile workers never sleep waiting on rollouts, waves, hooks, or metric gates (progress persists to `status.operationState` and requeues).

---

## 4. Architecture Decision Records

| ADR | Decision | Summary |
|---|---|---|
| [ADR-0001](adr/0001-hybrid-ssa-architecture.md) | Hybrid SSA Architecture | Argo CD-style declarative CRDs, waves/hooks, and orthogonal Sync/Health paired with Kubernetes SSA `Patch::Apply` + `dryRun=All` and zero external database. |
| [ADR-0002](adr/0002-modular-monolith-workspace.md) | Modular Monolith Workspace | Five cohesive Rust crates in one binary sharing repo, render, discovery, and cluster caches; strictly decoupled React/TS frontend via generated OpenAPI 3.1 contract (`docs/api/openapi.json`). |
| [ADR-0003](adr/0003-gknn-inventory-and-tracking-id.md) | Version-Agnostic GKNN Inventory | Key inventory strictly on `Group/Kind/Namespace/Name` (storing `version` as a non-key hint) with crash-safe set math and `ferriscd.io/tracking-id` ownership checks before pruning. |

---

## 5. Reconciliation Pipeline & Safety Guarantees

1. **Composite Watch Predicate & Sharding:**
   - Watches `Application` CRs (control-plane namespace by default; opt-in tenant namespaces via `--application-namespaces`) and filters by deterministic shard ownership (`sha256(namespace, name) % total_shards`) before enqueueing.
   - Hashes `(metadata.generation, metadata.deletion_timestamp, metadata.finalizers, control annotations)` so pure `/status` patches never cause reconcile loops while deletions, finalizers, and `ferriscd.io/{refresh,operation,cascade-delete,force-delete}` annotations are never swallowed.
2. **Finalizer Gate with Deadlock Escape:**
   - Default deletion orphans managed workloads unless `ferriscd.io/cascade-delete: "true"` is set.
   - Cascading deletes re-validate `AppProject` policy and tenant `ServiceAccount` impersonation, verify `ferriscd.io/tracking-id`, delete in reverse tier order, and treat `404`/`410`/`NoMatchesForKind` as already deleted. Deleted cluster registrations or `ferriscd.io/force-delete: "true"` release the finalizer with a `Warning` event instead of wedging in `Terminating`.
3. **Source Acquisition & Untrusted-Input Sandboxing:**
   - **Git:** `gix` behind `GitClient` with persistent per-URL bare mirrors, commit-keyed LRU worktree cache, 30s single-flight revision resolution cache (bypassed once per new `ferriscd.io/refresh` token and on unpinned manual syncs), and worktree-wide symlink sanitization before any renderer runs.
   - **OCI & Multi-Source:** Digest-pinned OCI registry client with SSRF-guarded DNS resolution and streaming tar-safe extraction; `spec.sources[]` composes charts and values repositories atomically via `$ref` aliases.
   - **Renderers:** `serde-saphyr` YAML 1.2 parser with strict alias/size budgets, recursive `v1/List` flattening, and sandboxed `kustomize` / `helm` subprocesses (`env_clear()`, timeouts, 20 MiB output caps, blocked remote bases, opt-in CRDs).
4. **Two-Stage Normalization, Policy Gates & Sync Windows:**
   - Stage 1 (offline): strip `.status` and server metadata, normalize `Secret.stringData` → base64 `.data`, reject duplicate GKNN keys.
   - Stage 2 (cluster-aware): resolve `Namespaced` vs `Cluster` scope via `DiscoveryCache` (or in-bundle CRDs), inject `destination.namespace` only on namespaced objects missing one, re-verify `AppProject` rules against **every rendered resource's actual namespace, cluster, and GroupKind**, enforce pre-sync CEL (and optional OPA/Rego) policy rules, and evaluate `AppProject.spec.syncWindows`.
5. **Scoped Live State, SSA Dry-Run Diff & 3-Tier SSA Ownership:**
   - Model 1 on-demand union fetch (`desired ∪ prev_inventory`) plus opt-in label-scoped `PartialObjectMetadata` `DriftWatcher` with `SelfEchoCache` suppression.
   - Runs `Patch::Apply` (`dryRun=All`, `fieldManager: "ferriscd"`) on existing resources (deferring brand-new CRDs/Namespaces cleanly), applies RFC 6901 `ignoreDifferences` on clones, and redacts all `Secret` values before diff output/logs/events.
   - **3-tier SSA ownership model:**
     1. Default (`serverSideForce: false`, `takeoverFieldManagers: []`): surfaces `409 FieldConflict` without clobbering HPA/other controllers.
     2. Surgical adoption (`takeoverFieldManagers: [...]`): retries a single resource with `force=true` only when every conflicting manager is allowlisted.
     3. Explicit opt-in (`serverSideForce: true`): forces ownership across dry-run and apply (while `createNamespace` stays unmanaged at `force: false`).
6. **Re-Entrant Sync Waves, Hooks, Metric Gates, Safe Pruning & Health:**
   - Executes `PreSync` → `Sync(wave)` (with optional Prometheus metric gates between waves) → `PostSync` (or `SyncFail` on error/timeout) in deterministic tier order, persisting progress in `status.operationState` and requeuing instead of blocking workers.
   - Updates `status.inventory` crash-safely via `next_inventory = (prev_inventory \ pruned_ok) ∪ applied_ok`, never auto-prunes CRDs or Namespaces unless explicitly opted in, and computes orthogonal aggregated health across core workloads, CRDs, Gateway API, Argo Rollouts, and Flagger.
   - Always patches `/status` on `Err` and state transitions; elides identical steady-state `Ready=True` `/status` patches to cut etcd write amplification; spreads steady-state requeues (`±10%`) and retryable backoffs (`[0.5d, 1.0d]`) with jitter.

---

## 6. Declarative CRDs (`ferriscd.io/v1alpha1`)

- **`Application`:** Declares single (`spec.source`) or multi-source (`spec.sources[]`) Git/OCI manifests, destination cluster/namespace, `AppProject` reference, optional tenant `serviceAccountName`, sync policy (`automated`, `syncOptions`, `retry`, `metricGates`), `ignoreDifferences`, and bounded status (`conditions`, `sync`, `health`, compact GKNN `inventory`, `operationState`, bounded `resources` & `history` capped at 20 entries to stay well under `etcd`'s 1.5 MiB object budget).
- **`AppProject`:** Control-plane-scoped tenancy boundary defining allowed `sourceRepos`, `sourceNamespaces`, `destinations`, `clusterResourceWhitelist`/`namespaceResourceWhitelist`, `allowedServiceAccounts`, `syncWindows`, and `policyRules` (CEL / Rego).
- **`ApplicationSet`:** Fleet generator supporting `list`, `git` (directories/files), `clusters`, and 2-way `matrix` generators with safe default `preserveResourcesOnDeletion: true` and single-writer execution on shard `0`.

---

## 7. Technology Stack & Verification Pyramid

| Layer | Implementation |
|---|---|
| **Rust Toolchain** | Rust `1.100.0` (MSRV `1.99`, Edition 2024) |
| **Kubernetes Client & CRDs** | `kube 5.1`, `k8s-openapi 0.29`, `schemars 1`, native `coordination.k8s.io/v1` Lease HA |
| **Git, OCI & YAML** | `gix` (HTTPS `rustls` + `openssh-client`), bounded HTTPS OCI transport, `serde-saphyr` (YAML 1.2 + budgets), `jsonptr` |
| **API, Auth & Policy** | `axum`, `tower`, `utoipa` (OpenAPI 3.1), `TokenReview` + OIDC/JWKS + AEAD BFF cookies, in-house fuel-metered CEL subset evaluator (`ferriscd_engine::policy::cel`), optional `regorus` (`opa-policy`) |
| **Observability** | `tracing`, `prometheus-client` (`:9090/metrics`), `opentelemetry-otlp`, rate-limited K8s Events, structured compliance audit log |
| **Web Frontend** | React 19, TypeScript, Vite, Tailwind CSS v4, TanStack Query v5, React Flow, `openapi-typescript`, ESLint, Vitest, Playwright |
| **Renderers & Containers** | SHA-256-pinned `helm v4.3.2` & `kustomize v5.8.3`, non-root UID `65532`, `readOnlyRootFilesystem: true`, Cosign/CycloneDX/SLSA |

### Four-Layer Verification
1. **Unit & Contract Tests:** Pure engine invariants, YAML/symlink/SSRF sandboxes, SSA diff & Secret redaction, controller state machines, server AuthN/RBAC/OIDC/webhooks, and Vitest frontend + accessibility suites.
2. **Schema & Doc Guards:** `ferriscd crd generate --check`, `ferriscd server openapi --check`, `schema.d.ts` codegen drift check, `RUSTDOCFLAGS="-D warnings" cargo doc`, `schema_compat.rs`, and `deploy_docs.rs`.
3. **Hermetic Chaos & Playwright E2E:** `SIGKILL` mid-sync, Git/API outage backoff and recovery, and mocked-API browser smoke/a11y/visual suites.
4. **Live `kind` (K8s v1.35) Integration & Scale Soak:** Real SSA `managedFields`, CRD+CR single-sync, impersonation `403`, remote clusters, Lease HA failover, OCI registries, OIDC login, `v1.0 -> v2.0` upgrades, and 250-app / 2,500-resource 3-shard soak benchmarks ([`docs/benchmarks/v2.0.md`](benchmarks/v2.0.md)).
