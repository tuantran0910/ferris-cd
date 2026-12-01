# FerrisCD

<p align="center">
  <img src="docs/brand/ferriscd-logo.svg" alt="FerrisCD" width="260">
</p>

[![CI](https://github.com/tuantran0910/ferris-cd/actions/workflows/ci.yml/badge.svg)](https://github.com/tuantran0910/ferris-cd/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-1.100%20(Edition%202024)-orange.svg)](rust-toolchain.toml)
[![Kubernetes](https://img.shields.io/badge/Kubernetes-v1.35-326CE5.svg)](deploy/kind-config.yaml)

**FerrisCD** is a Kubernetes-native GitOps Continuous Delivery platform written in **Rust** (`Edition 2024`, `kube 5.1`, `k8s-openapi 0.29`) with a modern **React 19 + TypeScript** Web Dashboard, built with two equal goals:

1. **The Engineering Platform:** A memory-safe, zero-Redis GitOps engine, Kubernetes controller (`Application`, `AppProject`, `ApplicationSet`), opt-in near-real-time `DriftWatcher`, in-process `axum` REST/OpenAPI 3.1/SSE server, unified `ferriscd` CLI (including `backup export/restore`), React 19 + React Flow Web Dashboard, hardened non-root OCI container images (signed by immutable digest with keyless Cosign, CycloneDX SBOMs, and SLSA provenance), a SHA-256 checksummed & SLSA-attested Helm chart, and in-repo Kustomize manifests.
2. **The Knowledge Base:** Architecture Decision Records ([`docs/adr/`](docs/adr/)) and **20 hands-on engineering lessons** ([`docs/lessons/`](docs/lessons/README.md)) paired with reproducible local `kind` Kubernetes experiments.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/dashboard-detail-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="docs/brand/dashboard-detail-light.png">
    <img src="docs/brand/dashboard-detail-dark.png" alt="FerrisCD Web Dashboard showing Application detail and live React Flow resource graph" width="920">
  </picture>
</p>

---

## Architecture Highlights

FerrisCD combines an **Argo CD-grade operator UX** (`Application`, `AppProject`, and `ApplicationSet` CRDs, sync waves & lifecycle hooks, orthogonal Sync vs. Health status, interactive resource DAG, fleet overview) with a **Flux-inspired Server-Side Apply (SSA) core**:

- **SSA-First with 3-Tier Ownership Control:** Uses `Patch::Apply` and `dryRun=All` directly against `kube-apiserver` with zero external database or Redis ([ADR-0001](docs/adr/0001-hybrid-ssa-architecture.md)). Defaults to `serverSideForce: false` (surfacing `409 FieldConflict` cleanly), supports surgical `takeoverFieldManagers` brownfield adoption, and allows explicit `serverSideForce: true` opt-in.
- **Version-Agnostic GKNN Inventory & Safe Pruning:** Keys `.status.inventory` strictly on `Group + Kind + Namespace + Name` (never `version`), updates crash-safely via `next = (prev \ pruned_ok) ∪ applied_ok`, verifies `ferriscd.io/tracking-id` immediately before delete, and protects CRDs/Namespaces from accidental auto-pruning ([ADR-0003](docs/adr/0003-gknn-inventory-and-tracking-id.md)).
- **Single-Binary Modular Monolith + Typed Web UI:** Five cohesive Rust crates (`ferriscd-crd`, `ferriscd-engine`, `ferriscd-controller`, `ferriscd-server`, `ferriscd-cli`) share in-process repo, render, discovery, project, and cluster caches ([ADR-0002](docs/adr/0002-modular-monolith-workspace.md)). `ferriscd-server` exports an OpenAPI 3.1 contract ([`docs/api/openapi.json`](docs/api/openapi.json)) generating strict TypeScript types for `apps/ferriscd-web`.
- **Full Enterprise GitOps Capabilities:** Pure-Rust `gix` Git sources, digest-pinned OCI artifact sources, multi-source `spec.sources[]` (`$ref` composition), sandboxed Kustomize v5 & Helm v4 renderers, worktree-wide symlink jail & YAML 1.2 parser budgets, pre-sync CEL & optional OPA/Rego policy gates, `AppProject` sync windows, progressive delivery (Gateway API / Rollouts / Flagger + re-entrant Prometheus metric gates), `ApplicationSet` (`list`/`git`/`clusters`/`matrix`), opt-in `PartialObjectMetadata` `DriftWatcher`, OIDC SSO (PKCE / BFF) + `TokenReview` + live-reloading default-deny `ferriscd-rbac-cm`, `ServiceAccount` impersonation, compliance audit trail, SSRF-hardened notifications, Lease HA + sharding, and secret-free `ferriscd backup`.

```mermaid
flowchart LR
    Sources["Git / OCI / Multi-Source"] --> Repo["Repo & OCI Engine (gix + Symlink Jail + Tar Guard)"]
    Repo --> Render["Manifest Engine (YAML 1.2 / Kustomize v5 / Helm v4)"]
    Render --> Policy["AppProject Policy, Scope Normalizer & Policy Gates (CEL / Rego)"]
    Policy --> Graph["Sync Windows & Graph (Tiers, Waves, Hooks)"]
    Graph --> Diff["SSA Dry-Run Diff & Secret Redactor"]
    K8s["Target K8s Cluster(s)"] <--> Diff
    K8s <--> Sync["Ordered Sync, Metric Gates & Tracking-Verified Pruner"]
    Diff --> Sync
    Sync --> Health["Health Lattice Engine"]
    Health --> Status["Application /status + Events + Notifications + Audit"]
    API["ferriscd-server (Axum REST + OpenAPI 3.1 + OIDC/RBAC + Webhooks + SSE)"] <--> Diff
    UI["apps/ferriscd-web (React 19 + React Flow)"] --> API
    CLI["ferriscd CLI"] --> API
```

---

## Workspace Layout

| Path | Description |
|---|---|
| `crates/ferriscd-crd` | `Application`, `AppProject`, and `ApplicationSet` CRDs (`ferriscd.io/v1alpha1`), compact GKNN inventory, `OperationState`, deterministic CRD generator |
| `crates/ferriscd-engine` | Pure GitOps engine (`repo`, `oci`, `manifest`, `inventory`, `diff`, `graph`, `sync`, `health`, `policy`, `applicationset`) with zero `kube-client` dependency |
| `crates/ferriscd-controller` | `kube-rs` Application & ApplicationSet controllers, composite predicates, `DiscoveryCache`, `DriftWatcher`, finalizers, impersonation, `ClusterManager`, Lease HA, sharding, metrics/OTLP/events/audit/notifications |
| `crates/ferriscd-server` | In-process `axum` REST API + `utoipa` OpenAPI 3.1 + SSE server, hardened GitHub/GitLab webhooks, `TokenReview` + OIDC/BFF AuthN, live-reloading `ferriscd-rbac-cm` RBAC |
| `crates/ferriscd-cli` | Unified `ferriscd` binary (`server`, `controller`, `login`, `app`, `project`, `cluster`, `backup`, `apply`, `apply-file`, `crd`) |
| `apps/ferriscd-web` | React 19 + TypeScript + Vite + Tailwind CSS v4 + TanStack Query v5 + React Flow Web Dashboard generated from `docs/api/openapi.json` |
| `deploy/` | Production Helm chart (`deploy/helm/ferriscd/`), Kustomize overlay (`deploy/manifests/`), generated CRDs (`deploy/crds/`), and `kind` v1.35 config |
| `examples/` | Reproducible plain YAML, Kustomize, Helm, CRD+CR, and sync-wave/hook fixtures |
| `benchmarks/` | Reproducible single-replica and 250-app / 2,500-resource 3-shard soak harnesses |
| `docs/` | [Architecture](docs/ARCHITECTURE.md), [Roadmap](docs/ROADMAP.md), [Operations Runbook](docs/operations/RUNBOOK.md), [Knowledge Base (20 Lessons)](docs/lessons/README.md), [ADRs](docs/adr/), and [Benchmarks (`v1.0` & `v2.0`)](docs/benchmarks/v2.0.md) |

---

## 10-Minute Quick Start (`kind` Cluster)

**Prerequisites:** Rust `1.100.0` (Edition 2024, MSRV `1.99`), Docker, `kind` (`v0.33+`), `kubectl` (`v1.35+`), `git`, and optionally `helm` (`v4.3+`) & Node.js `22+` (for the Web Dashboard).

### 1. Spin up a local `kind` cluster & install CRDs + `default` `AppProject`

```bash
# Start local Kubernetes v1.35 kind cluster (`ferriscd-dev`)
make kind-up

# Always verify context safety guard before applying anything
kubectl config current-context | grep -q '^kind-'

# Apply FerrisCD CRDs, control-plane namespace, default AppProject, and an admin RBAC ConfigMap
kubectl apply --server-side -f deploy/crds/
kubectl wait --for=condition=Established --timeout=60s \
  crd/applications.ferriscd.io crd/appprojects.ferriscd.io crd/applicationsets.ferriscd.io
kubectl apply -f deploy/manifests/namespace.yaml
kubectl apply -f deploy/manifests/default-project.yaml

# Create a ServiceAccount for local CLI/UI login and grant it admin in ferriscd-rbac-cm
kubectl -n ferriscd-system create serviceaccount ferriscd-admin \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl apply -f - <<'EOF'
apiVersion: v1
kind: ConfigMap
metadata:
  name: ferriscd-rbac-cm
  namespace: ferriscd-system
data:
  policy.yaml: |
    rules:
      - subject:
          kind: user
          name: system:serviceaccount:ferriscd-system:ferriscd-admin
        project: "*"
        actions: [admin]
EOF
```

### 2. Run `ferriscd server` (Controller + REST API + Metrics)

```bash
# Build the unified binary once
cargo build --bin ferriscd

# Start controller + REST API (:8080) + Prometheus /metrics (:9090)
./target/debug/ferriscd server \
  --namespace ferriscd-system \
  --allow-local-repos \
  --api-addr 127.0.0.1:8080 \
  --metrics-addr 127.0.0.1:9090 \
  --auth-policy token-review &
SERVER_PID=$!

# Confirm API liveness (retries briefly while the listener binds)
curl -sf --retry 10 --retry-delay 1 --retry-connrefused http://127.0.0.1:8080/healthz && echo ""
```

### 3. Deploy an example `Application` & inspect via `ferriscd` CLI

```bash
# Seed a local Git repository from examples/basic
DEMO_REPO="$(mktemp -d)/demo-repo"
mkdir -p "${DEMO_REPO}/app"
cp examples/basic/configmap.yaml examples/basic/deployment.yaml examples/basic/service.yaml "${DEMO_REPO}/app/"
git -C "${DEMO_REPO}" init -b main
git -C "${DEMO_REPO}" config user.name "FerrisCD Demo"
git -C "${DEMO_REPO}" config user.email "demo@ferriscd.local"
git -C "${DEMO_REPO}" add . && git -C "${DEMO_REPO}" commit -m "initial demo app"

# Submit an Application CR pointing at the local Git repo
kubectl apply -f - <<EOF
apiVersion: ferriscd.io/v1alpha1
kind: Application
metadata:
  name: demo-app
  namespace: ferriscd-system
spec:
  project: default
  source:
    git:
      repoURL: "file://${DEMO_REPO}"
      targetRevision: main
      path: app
  destination:
    cluster: in-cluster
    namespace: ferriscd-demo
  syncPolicy:
    automated:
      prune: true
      selfHeal: true
    syncOptions:
      createNamespace: true
EOF

# Mint a short-lived Kubernetes ServiceAccount token and authenticate the CLI via TokenReview
kubectl -n ferriscd-system create token ferriscd-admin --duration=1h > /tmp/ferriscd-admin.token
chmod 0600 /tmp/ferriscd-admin.token
./target/debug/ferriscd login http://127.0.0.1:8080 --token-file /tmp/ferriscd-admin.token

# Inspect Sync/Health status, live Secret-redacted SSA dry-run diff, and deployment history
./target/debug/ferriscd app list
./target/debug/ferriscd app get demo-app -n ferriscd-system
./target/debug/ferriscd app diff demo-app -n ferriscd-system
./target/debug/ferriscd app history demo-app -n ferriscd-system
```

### 4. Launch the Modern Web Dashboard (optional)

```bash
cd apps/ferriscd-web
npm ci
npm run dev
# Open http://127.0.0.1:5173 and paste the token from /tmp/ferriscd-admin.token
```

*(When finished, stop the server with `kill -TERM "${SERVER_PID}"`, remove `/tmp/ferriscd-admin.token` and `${DEMO_REPO}`, or delete the cluster with `make kind-down`.)*

---

## Deploying In-Cluster (Helm & Kustomize)

For production or full in-cluster `kind` deployments using the hardened non-root images ([`Dockerfile`](Dockerfile) & [`apps/ferriscd-web/Dockerfile`](apps/ferriscd-web/Dockerfile)):

```bash
# Single-replica Helm install (with restricted PodSecurityStandard & default-deny NetworkPolicy)
helm install ferriscd deploy/helm/ferriscd -n ferriscd-system --create-namespace

# Production HA Helm install (2 replicas + Lease leader election + PDB + anti-affinity)
helm install ferriscd deploy/helm/ferriscd \
  -n ferriscd-system --create-namespace \
  -f deploy/helm/ferriscd/values-ha.yaml

# Or Kustomize overlay install
kubectl apply --server-side -f deploy/crds/
kubectl wait --for=condition=Established --timeout=60s \
  crd/applications.ferriscd.io crd/appprojects.ferriscd.io crd/applicationsets.ferriscd.io
kubectl apply -k deploy/manifests
```

See [Lesson 16](docs/lessons/16-packaging-hardening-and-production-gitops.md) for building/loading local container images into `kind`, and [docs/operations/RUNBOOK.md](docs/operations/RUNBOOK.md) for Day-2 upgrades, HA failover, RBAC, disaster recovery, and incident triage.

---

## CLI Surface Overview (`ferriscd`)

| Command | Purpose |
|---|---|
| `ferriscd server` | Run controller + in-process REST API (`:8080`) + Prometheus metrics (`:9090`) + webhooks + OIDC/BFF + SSE |
| `ferriscd server openapi [--check]` | Export or verify `docs/api/openapi.json` (source of truth for Web UI codegen) |
| `ferriscd controller` | Run the Kubernetes controller standalone (`--leader-election`, `--shard-id`/`--total-shards`, `--enable-drift-watcher`) |
| `ferriscd login <url> [--token-file <path> \| --oidc]` | Authenticate via Kubernetes bearer token or OIDC SSO (`0600` in `~/.config/ferriscd/config.json`) |
| `ferriscd app {list\|get\|diff\|sync\|rollback\|history}` | Manage applications via REST API (`--output table\|json\|yaml`; `diff` exits `2` on drift, `3` on policy gate refusal) |
| `ferriscd project list` / `ferriscd cluster list` | Inspect authorized `AppProject`s and registered clusters |
| `ferriscd backup {export\|restore}` | Export or restore a secret-free control-plane DR bundle via Server-Side Apply |
| `ferriscd apply` / `ferriscd apply-file` | Standalone Git-to-SSA / single-file YAML-budgeted SSA applier |
| `ferriscd crd generate [--check]` | Deterministically generate or verify `deploy/crds/*.yaml` |

---

## Benchmarks & Milestones

All milestones from **M0** through **`v2.0`** are implemented and verified against live `kind` Kubernetes v1.35 clusters. See [docs/ROADMAP.md](docs/ROADMAP.md) for the milestone overview and forward-looking backlog, and our published benchmark reports:

- **Single-replica soak (`v1.0`):** 50 Applications / 500 resources — [docs/benchmarks/v1.0.md](docs/benchmarks/v1.0.md)
- **Sharded fleet scale (`v2.0`):** 250 Applications / 2,500 resources across 3 shards — [docs/benchmarks/v2.0.md](docs/benchmarks/v2.0.md)

---

## Documentation & Knowledge Base

- [System Architecture](docs/ARCHITECTURE.md)
- [Knowledge Base Curriculum Index (All 20 Lessons & ADRs)](docs/lessons/README.md)
- [Production Operations Runbook](docs/operations/RUNBOOK.md)
- [Roadmap & Milestones](docs/ROADMAP.md)
- [Benchmarks (`v1.0` & `v2.0`)](docs/benchmarks/v2.0.md)
- [Deployment & RBAC Matrix Notes](deploy/README.md)

## Contributing & Security

- Please read [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) before opening a pull request.
- For our threat model, supply-chain verification (`Cosign`, `CycloneDX`, `SLSA`), and vulnerability disclosure process, see [SECURITY.md](SECURITY.md).
- Licensed under the [Apache License, Version 2.0](LICENSE).
