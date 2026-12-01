<p align="center">
  <img src="docs/brand/ferriscd-logo.svg" alt="FerrisCD" width="260">
</p>

<p align="center">
  <strong>A memory-safe, zero-Redis GitOps Continuous Delivery platform for Kubernetes, built in Rust.</strong>
</p>

<p align="center">
  <a href="https://github.com/tuantran0910/ferris-cd/actions/workflows/ci.yml"><img src="https://github.com/tuantran0910/ferris-cd/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="License: Apache-2.0"></a>
  <a href="rust-toolchain.toml"><img src="https://img.shields.io/badge/Rust-1.100-orange.svg" alt="Rust"></a>
  <a href="deploy/kind-config.yaml"><img src="https://img.shields.io/badge/Kubernetes-v1.35-326CE5.svg" alt="Kubernetes"></a>
</p>

FerrisCD combines an Argo CD-grade operator experience (`Application`, `AppProject`, `ApplicationSet`, sync waves & hooks, live resource graph) with a Flux-inspired Server-Side Apply (SSA) core. It ships as a single Rust binary paired with a React Web Dashboard and requires no external database or cache.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/dashboard-detail-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="docs/brand/dashboard-detail-light.png">
    <img src="docs/brand/dashboard-detail-dark.png" alt="FerrisCD Web Dashboard showing Application detail and live resource graph" width="920">
  </picture>
</p>

---

## Core Capabilities

- **SSA-First & Safe Pruning:** Direct `Patch::Apply` and `dryRun=All` diffing with 3-tier field ownership (`serverSideForce: false` by default, selective `takeoverFieldManagers`, opt-in force), version-agnostic GKNN inventory, and `ferriscd.io/tracking-id` verification before delete.
- **Flexible Sources & Sandboxed Rendering:** Pure-Rust `gix` Git, digest-pinned OCI artifacts, and multi-source `spec.sources[]` composition rendered via YAML 1.2, Kustomize, or Helm inside a worktree symlink jail with bounded YAML parsing.
- **Progressive Delivery & Policy Gates:** Sync waves & lifecycle hooks, pre-sync CEL (and optional OPA/Rego) policy gates, `AppProject` sync windows, Gateway API / Rollouts / Flagger health evaluators, and Prometheus metric gates with automated rollback.
- **Multi-Tenancy & Fleet Scale:** `AppProject` isolation, Apps-in-any-namespace with `ServiceAccount` impersonation, `ApplicationSet` generators, opt-in near-real-time `DriftWatcher`, native `Lease` HA, and deterministic sharding.
- **Unified Control Plane & UI:** Single-binary controller + in-process REST/OpenAPI 3.1/SSE API (`TokenReview`, OIDC PKCE/BFF, default-deny live RBAC, hardened webhooks), unified `ferriscd` CLI (including secret-free DR `backup export/restore`), and React Web Dashboard.
- **Hardened Supply Chain:** Non-root UID `65532` read-only OCI images signed by digest (Cosign, CycloneDX SBOM, SLSA provenance), SHA-256 checksummed & SLSA-attested Helm chart, and default-deny `NetworkPolicy`.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/adr/](docs/adr/) for the full reconciliation pipeline, safety invariants, and crate architecture.

---

## Architecture

FerrisCD runs as a single-binary modular monolith so the controller and API server share repository, render, discovery, and cluster caches in memory without Redis or inter-service RPC.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/architecture-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/brand/architecture-light.svg">
    <img src="docs/brand/architecture-dark.svg" alt="FerrisCD Overall Architecture" width="100%">
  </picture>
</p>

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/adr/](docs/adr/) for the full reconciliation pipeline, safety invariants, and crate architecture.

---

## Try It Out in 60 Seconds

Requires any Kubernetes `v1.29+` cluster (e.g., `kind`, `k3s`, `minikube`, or Docker Desktop) and `helm` + `kubectl`.

**1. Install FerrisCD** (control plane, CRDs, `default` project, and an admin RBAC rule for the demo):

```bash
helm install ferriscd \
  https://github.com/tuantran0910/ferris-cd/releases/download/v1.0.0/ferriscd-1.0.0.tgz \
  -n ferriscd-system --create-namespace \
  --set 'rbacPolicy.rules[0].subject.kind=user' \
  --set 'rbacPolicy.rules[0].subject.name=system:serviceaccount:ferriscd-system:ferriscd' \
  --set 'rbacPolicy.rules[0].project=*' \
  --set 'rbacPolicy.rules[0].actions[0]=admin' \
  --wait
```

**2. Deploy a sample GitOps `Application`** straight from [`examples/basic`](examples/basic):

```bash
kubectl apply -f - <<'EOF'
apiVersion: ferriscd.io/v1alpha1
kind: Application
metadata:
  name: demo-app
  namespace: ferriscd-system
spec:
  project: default
  source:
    git:
      repoURL: https://github.com/tuantran0910/ferris-cd.git
      targetRevision: main
      path: examples/basic
  destination:
    cluster: in-cluster
    namespace: ferriscd-demo
  syncPolicy:
    automated: { prune: true, selfHeal: true }
    syncOptions: { createNamespace: true }
EOF
```

**3. Watch it converge to `Synced` and `Healthy`:**

```bash
kubectl -n ferriscd-system get applications -w
# Verify the reconciled workloads in ferriscd-demo
kubectl -n ferriscd-demo get pods,svc,cm
```

*(Clean up anytime with `kubectl -n ferriscd-system delete app demo-app && kubectl delete ns ferriscd-demo && helm -n ferriscd-system uninstall ferriscd`.)*

---

## Install CLI & Production Deployments

- **CLI binary** (Linux `x86_64`/`aarch64`, macOS `aarch64` on [GitHub Releases](https://github.com/tuantran0910/ferris-cd/releases)):
  ```bash
  curl -fsSLO https://github.com/tuantran0910/ferris-cd/releases/download/v1.0.0/ferriscd-1.0.0-aarch64-apple-darwin.tar.gz
  tar -xzf ferriscd-1.0.0-aarch64-apple-darwin.tar.gz
  ./ferriscd-1.0.0-aarch64-apple-darwin/ferriscd --version
  ```
- **Production HA (Helm):** pass `--set replicaCount=2 --set leaderElection.enabled=true --set podDisruptionBudget.enabled=true` (or `-f deploy/helm/ferriscd/values-ha.yaml`).
- **Kustomize:** `kubectl apply --server-side -f deploy/crds/ && kubectl apply -k deploy/manifests`.
- **Local dev (`kind`):** `make kind-up` and `cargo run --bin ferriscd -- server --namespace ferriscd-system --allow-local-repos`.

For full RBAC configuration, OIDC/SSO setup, CLI workflows, and Web Dashboard local development, see [deploy/README.md](deploy/README.md), [apps/ferriscd-web/README.md](apps/ferriscd-web/README.md), and [docs/operations/RUNBOOK.md](docs/operations/RUNBOOK.md).

---

## Documentation

| Topic | Link |
|---|---|
| System Architecture & ADRs | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · [docs/adr/](docs/adr/) |
| Deployment, Helm & RBAC Matrix | [deploy/README.md](deploy/README.md) |
| Production Operations & DR Runbook | [docs/operations/RUNBOOK.md](docs/operations/RUNBOOK.md) |
| Security Policy, Threat Model & Verification | [SECURITY.md](SECURITY.md) |
| Scale & Memory Soak Benchmarks | [v1.0 (50 Apps)](docs/benchmarks/v1.0.md) · [v2.0 (250 Apps / 3 Shards)](docs/benchmarks/v2.0.md) |
| Roadmap & Milestones | [docs/ROADMAP.md](docs/ROADMAP.md) |
| Engineering Deep-Dive Lessons (20 Guides) | [docs/lessons/README.md](docs/lessons/README.md) |
| Contributing & Code of Conduct | [CONTRIBUTING.md](CONTRIBUTING.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) |

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
