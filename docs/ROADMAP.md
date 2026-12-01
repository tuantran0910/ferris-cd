# FerrisCD — Roadmap & Milestones

> **Architecture Reference:** [ARCHITECTURE.md](ARCHITECTURE.md) · **Knowledge Base:** [20 Lessons & ADRs](lessons/README.md) · **Benchmarks:** [v1.0](benchmarks/v1.0.md) · [v2.0](benchmarks/v2.0.md)

---

## 1. Shipped Milestones (`M0` → `v2.0`)

All milestones across Phases 01–20 are implemented and verified against live Kubernetes v1.35 (`kind`) clusters:

| Milestone | Phases | Status | Key Capabilities |
|---|---|---|---|
| **M0 — Walking Skeleton** | Phase 01 | Verified | Cargo workspace, CI, ADRs 0001–0003, `ferriscd apply-file`, Lesson 01 |
| **`v0.1` — Standalone Engine** | Phases 02–03 | Verified | Pure-Rust `gix` repo cache & symlink jail, YAML 1.2 + parser budgets + normalizer, `ferriscd apply` |
| **`v0.2` — K8s-Native Controller** | Phases 04–06 | Verified | `Application` & `AppProject` CRDs, `DiscoveryCache`, composite watch predicates, finalizers, GKNN inventory & `tracking-id` |
| **`v0.3` — Intelligent Diff & Health** | Phases 07–10 | Verified | SSA `dryRun=All` diffing, `ignoreDifferences`, `Secret` redaction, ordered sync & CRD+CR single-sync, safe pruning, workload health lattice, re-entrant waves/hooks & rollback |
| **`v0.4` — Ecosystem Renderers** | Phase 11 | Verified | Sandboxed Kustomize v5 & Helm v4 renderers, remote-base SSRF blocking, collision-free `RenderCache` |
| **`v0.5` — Multi-Tenant & HA** | Phases 12–13 | Verified | `AppProject` enforcement on every resource's actual namespace, pooled `ServiceAccount` impersonation, multi-cluster `ClusterManager`, native `Lease` HA & deterministic sharding |
| **`v1.0` — Platform & Modern Web UI** | Phases 14–16 | Verified | In-process `axum` REST/OpenAPI 3.1 API, GitHub/GitLab webhooks, `TokenReview` + RBAC, full CLI, Prometheus/OTLP/Events, chaos & 50-app soak benchmark, React 19 + React Flow Web UI, hardened containers, Helm & Kustomize |
| **`v1.1` — Hardening & Live Governance** | Phase 17 | Verified | Watch-backed `/readyz`, live-reloading `ferriscd-rbac-cm`, project-scoped clusters, compliance audit trail, sync windows, Projects/Clusters/Events UI + WCAG 2.2 AA + SSE, Cosign/CycloneDX/SLSA supply chain |
| **`v1.2` — Drift Detection & OCI Sources** | Phase 18 | Verified | `ClusterManager` lifecycle broadcast, `ferriscd.io/app-hash` labels, opt-in `PartialObjectMetadata` `DriftWatcher` + `SelfEchoCache`, digest-pinned OCI sources with tar-safe extraction |
| **`v1.3` — OIDC SSO, ApplicationSets & Notifications** | Phase 19 | Verified | `OidcTokenAuthenticator` + `CompositeTokenAuthenticator`, Web PKCE & AEAD BFF sessions, `ferriscd login --oidc`, `ApplicationSet` (`list`/`git`/`clusters`/`matrix`), SSRF-hardened Slack/Teams/PagerDuty/Webhook notifications |
| **`v2.0` — Multi-Source, Policy Gates, Progressive Delivery & DR** | Phase 20 | Verified | Multi-source `spec.sources[]` (`$ref`), pre-sync CEL & optional OPA/Rego policy gates, Gateway API/Rollouts/Flagger health + re-entrant metric-gated rollouts, secret-free `ferriscd backup export/restore`, zero-downtime upgrade, 250-app / 2,500-resource 3-shard soak & Fleet Overview UI |

---

## 2. Phase Dependency Overview

```mermaid
flowchart TD
    P01["P01–P03: Core Git & Manifest Engine (v0.1)"] --> P04["P04–P06: CRDs, Controller & GKNN Inventory (v0.2)"]
    P04 --> P07["P07–P10: SSA Diff, Ordered Sync, Health, Waves & Hooks (v0.3)"]
    P07 --> P11["P11: Sandboxed Kustomize & Helm Renderers (v0.4)"]
    P11 --> P12["P12–P13: Multi-Tenancy, Impersonation, Multi-Cluster & HA (v0.5)"]
    P12 --> P14["P14–P16: REST/OpenAPI, Observability, Web UI & Packaging (v1.0)"]
    P14 --> P17["P17: Live RBAC, Audit, Sync Windows & Supply Chain (v1.1)"]
    P17 --> P18["P18: DriftWatcher & OCI Sources (v1.2)"]
    P17 --> P19["P19: OIDC SSO, ApplicationSets & Notifications (v1.3)"]
    P18 --> P20["P20: Multi-Source, Policy Gates, Rollouts, DR & Fleet Scale (v2.0)"]
    P19 --> P20
```

---

## 3. Forward-Looking Backlog (Post-`v2.0`)

Planned engineering follow-ups for higher fleet scale and modularity:

- **Fleet-Scale Performance:**
  - Reflector-backed `GET /api/v1/applications` and revision-gated SSE snapshots (eliminating polling `LIST` under large multi-tab dashboards).
  - Shard-filtered `DriftWatcher` planning and sharded router lookup to cut per-shard watch count and RSS linearly with shard count.
  - Configurable `RenderCache` byte budgets, O(1) LRU eviction, render single-flight coalescing, and global subprocess concurrency semaphore.
  - Probe `RenderCache` before `RepoCache::checkout` on cache hits; cache `PolicyRule` ConfigMap and repo credential Secrets; guard steady-state CRD discovery refreshes.
  - Client-side Kubernetes API QPS/concurrency limiter honoring `429 Retry-After` hints, concurrent `SyncExecutor` wave steps, and higher-capacity/LRU `ImpersonationPool`.
- **Internal Structural Refactors:**
  - Split large modules (`sync.rs`, `controller/src/lib.rs`, `server/src/api.rs`) into focused submodules while keeping the 5-crate modular monolith intact.
  - Consolidate shared URL redactors, OCI validators, and `Arc<...Inner>` state wrappers.
