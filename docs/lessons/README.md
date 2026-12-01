# FerrisCD Engineering Lessons

These 20 hands-on guides walk through how FerrisCD works under the hood, with reproducible local `kind` Kubernetes experiments.

If you are new to the codebase, start with the three Architecture Decision Records ([ADR-0001](../adr/0001-hybrid-ssa-architecture.md), [ADR-0002](../adr/0002-modular-monolith-workspace.md), [ADR-0003](../adr/0003-gknn-inventory-and-tracking-id.md)) and [ARCHITECTURE.md](../ARCHITECTURE.md).

## Local Lab Setup

You need Rust `1.100.0` (pinned in [`rust-toolchain.toml`](../../rust-toolchain.toml)), Docker, `kind` (`v0.33+`), `kubectl` (`v1.35+`), `helm` (`v4.3+`), `kustomize` (`v5.8+`), and Node.js `22+` for the Web UI. Run `make kind-up` to create the local cluster, and always check `kubectl config current-context | grep -q '^kind-'` before running live cluster commands.

## Core Engine & Controller (`01–06`)

1. [OpenGitOps, Server-Side Apply, and the Walking Skeleton](01-gitops-and-ssa-walking-skeleton.md) — SSA `managedFields`, `k8s-openapi` hygiene, `ferriscd apply-file`.
2. [Git Internals, Protocol v2, and Concurrent Repository Caching](02-git-internals-and-repo-caching.md) — `gix`, `spawn_blocking`, bare mirrors, LRU worktrees, SSH `known_hosts`, symlink jail.
3. [Kubernetes Manifests, YAML 1.2, and Offline Normalization](03-kubernetes-manifests-yaml-and-normalization.md) — `serde-saphyr` parser budgets, `v1/List` flattening, `Secret.stringData`, `ferriscd apply`.
4. [Designing CRDs in Rust: OpenAPI Schemas, `/status`, and the `etcd` Budget](04-crd-design-openapi-and-etcd-limits.md) — `kube::CustomResource`, compact GKNN status, deterministic CRD generation.
5. [Controller Runtime: Discovery, Predicates, Finalizers, and Scope](05-kube-controller-runtime-predicates-and-finalizers.md) — `DiscoveryCache`, composite watch predicates, finalizer escape hatches.
6. [Inventory, `tracking-id`, and Union Live State](06-inventory-tracking-and-live-state.md) — on-demand `desired ∪ prev_inventory` fetches, ownership stamping, crash-safe inventory updates.

## Diff, Sync, Health & Waves (`07–10`)

7. [SSA Dry-Run Diffing, `managedFields`, and Secret Redaction](07-ssa-dry-run-diffing-and-field-ownership.md) — `dryRun=All`, deferred CRDs/Namespaces, `409 FieldConflict`, `ignoreDifferences`, redaction.
8. [Ordered Sync, CRD Establishment, and Safe Pruning](08-ordered-sync-crd-refresh-and-safe-pruning.md) — 12-tier ordering, single-sync CRD+CR refresh, `Replace`, `takeoverFieldManagers`, safe pruning.
9. [Kubernetes Workload Health Machines, `observedGeneration`, and Why Sync ≠ Health](09-kubernetes-workload-health-machines.md) — monotonic health lattice, stale-generation traps, workload & CRD evaluators.
10. [Sync Waves, Lifecycle Hooks, and GitOps-Safe Rollback](10-sync-waves-hooks-and-gitops-rollback.md) — re-entrant `OperationState` machine, `PreSync`/`PostSync`/`SyncFail` hooks, safe rollback.

## Renderers, Multi-Tenancy & Multi-Cluster (`11–13`)

11. [Safe Manifest Rendering (Kustomize v5 & Helm v4)](11-safe-manifest-rendering-helm-and-kustomize.md) — `SandboxedCommand`, remote-URL blocking, `RenderCache`.
12. [Multi-Tenancy, Impersonation, and the Confused Deputy](12-multi-tenancy-impersonation-and-confused-deputy.md) — `AppProject` allow-lists, Apps-in-any-namespace, pooled `ServiceAccount` impersonation.
13. [Multi-Cluster, Leases, and Deterministic Sharding](13-multi-cluster-leases-and-sharding.md) — `ClusterManager`, native `Lease` active/standby HA, deterministic sharding.

## API, Observability, UI & Production (`14–16`)

14. [Control-Plane API, Webhooks, TokenReview & Project RBAC](14-control-plane-api-webhooks-and-rbac.md) — in-process `axum` API, OpenAPI 3.1, GitHub/GitLab webhooks, `TokenReview`, default-deny RBAC, CLI.
15. [Observability, Scale Benchmarking & Chaos Engineering](15-observability-benchmarking-and-chaos-engineering.md) — low-cardinality Prometheus metrics, OTLP tracing, deduplicated Events, soak & chaos tests.
16. [Packaging, Hardening, OpenAPI Codegen & Production GitOps](16-packaging-hardening-and-production-gitops.md) — React + React Flow Web UI, non-root containers, `NetworkPolicy`, Helm & Kustomize.

## Enterprise Evolution (`17–20`)

17. [Production Hardening, Live Governance & Supply-Chain Security](17-production-hardening-live-governance-and-supply-chain.md) — `/readyz`, hot-reloading RBAC, audit trail, sync windows, Cosign/CycloneDX/SLSA.
18. [Drift Watchers & OCI GitOps Sources](18-drift-watchers-and-oci-gitops-sources.md) — opt-in `PartialObjectMetadata` `DriftWatcher`, `SelfEchoCache`, digest-pinned OCI sources.
19. [Enterprise SSO, ApplicationSets & Event-Driven Notifications](19-enterprise-sso-applicationsets-and-notifications.md) — OIDC PKCE & BFF cookies, `ApplicationSet` generators, SSRF-guarded notifications.
20. [Multi-Source, Policy Gates, Progressive Delivery, DR & Fleet Scale](20-multi-source-policy-progressive-delivery-and-fleet-scale.md) — `spec.sources[]`, CEL/Rego policy gates, metric-gated rollouts, `ferriscd backup`, 250-app sharded soak.
