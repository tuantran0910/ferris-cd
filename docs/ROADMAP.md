# FerrisCD Roadmap

All milestones from initial walking skeleton through `v2.0` are shipped and verified against live Kubernetes v1.35 (`kind`) clusters. See [ARCHITECTURE.md](ARCHITECTURE.md) for the current system design and [benchmarks/](benchmarks/v2.0.md) for measured scale results.

## Release History

| Release | Highlights |
|---|---|
| **`v0.1`** | Pure-Rust `gix` repo cache, worktree symlink jail, YAML 1.2 parser budgets, offline normalizer, standalone `ferriscd apply`. |
| **`v0.2`** | `Application` & `AppProject` CRDs, single-flight `DiscoveryCache`, composite watch predicates, finalizers, GKNN inventory & `tracking-id`. |
| **`v0.3`** | SSA `dryRun=All` diffing, `ignoreDifferences`, Secret redaction, ordered sync (CRD+CR single-sync), safe pruning, health lattice, re-entrant waves/hooks & rollback. |
| **`v0.4`** | Sandboxed Kustomize v5 & Helm v4 renderers, remote-base SSRF blocking, `RenderCache`. |
| **`v0.5`** | `AppProject` policy enforcement, Apps-in-any-namespace, pooled `ServiceAccount` impersonation, multi-cluster `ClusterManager`, `Lease` HA & sharding. |
| **`v1.0`** | In-process `axum` REST/OpenAPI 3.1 API, GitHub/GitLab webhooks, `TokenReview` + RBAC, full CLI, Prometheus/OTLP/Events, React + React Flow Web UI, hardened containers, Helm & Kustomize, chaos & 50-app soak benchmark. |
| **`v1.1`** | Watch-backed `/readyz`, live-reloading `ferriscd-rbac-cm`, compliance audit trail, sync windows, SSE & WCAG 2.2 AA UI, Cosign/CycloneDX/SLSA supply chain. |
| **`v1.2`** | Opt-in label-scoped `PartialObjectMetadata` `DriftWatcher` with self-echo suppression, digest-pinned OCI artifact sources. |
| **`v1.3`** | OIDC SSO (PKCE + AEAD BFF cookies, `ferriscd login --oidc`), `ApplicationSet` (`list`/`git`/`clusters`/`matrix`), SSRF-hardened notifications. |
| **`v2.0`** | Multi-source `spec.sources[]` (`$ref`), pre-sync CEL & optional OPA/Rego policy gates, progressive delivery (Gateway API / Rollouts / Flagger + Prometheus metric gates), secret-free `ferriscd backup`, zero-downtime upgrade, 250-app / 3-shard soak & Fleet Overview UI. |

## Up Next (Post-`v2.0`)

Planned improvements for larger fleets and internal maintainability:

- **Fleet-scale performance:**
  - Reflector-backed `GET /api/v1/applications` and revision-gated SSE snapshots to avoid polling `LIST` calls under busy dashboards.
  - Shard-filtered `DriftWatcher` planning so per-shard watch count and memory scale linearly with shard count.
  - Configurable `RenderCache` byte budgets, O(1) LRU eviction, render single-flight coalescing, and a global renderer subprocess semaphore.
  - Probe `RenderCache` before `RepoCache::checkout` on cache hits; cache `PolicyRule` ConfigMaps and repo credential Secrets.
  - Client-side Kubernetes API rate limiting honoring `429 Retry-After`, concurrent wave steps in `SyncExecutor`, and LRU `ImpersonationPool`.
- **Internal refactors:**
  - Split large modules (`sync.rs`, `controller/src/lib.rs`, `server/src/api.rs`) into smaller submodules while preserving the 5-crate monolith.
  - Consolidate shared URL redactors, OCI validators, and state wrappers.
