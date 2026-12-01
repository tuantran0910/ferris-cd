# FerrisCD — Workspace Rules & Coordinator Protocol

FerrisCD is a Kubernetes-native GitOps Continuous Delivery platform written in Rust (`rustc 1.100.0`, MSRV `1.99`, Edition 2024) with a React 19 / TypeScript Web Dashboard (`apps/ferriscd-web`).

## Authoritative Project Docs
- System architecture, ADRs, CRD design, and stack: `docs/ARCHITECTURE.md`
- Roadmap & milestones: `docs/ROADMAP.md`
- Architecture Decision Records: `docs/adr/`
- Production operations & DR procedures: `docs/operations/RUNBOOK.md`
- Security policy & threat model: `SECURITY.md`

---

## Multi-Agent Workflow (Coordinator Model)

Project subagents are committed in `.commandcode/agents/` and load on the next turn:

| Agent | Role | Model / effort |
|---|---|---|
| `ferriscd-researcher` | Read-only API/library research (exact signatures, feature flags) | `deepseek/deepseek-v4.1-flash` / medium |
| `ferriscd-implementer` | Scoped implementation + tests, runs the gate | `deepseek/deepseek-v4.1-flash` / high |
| `ferriscd-fast-fix` | Applies a supplied review-findings list only | `deepseek/deepseek-v4.1-flash` / low |
| `ferriscd-reviewer` | Read-only adversarial review | `deepseek/deepseek-v4.1-flash` / high |

**Model policy: use only `deepseek/deepseek-v4.1-flash`.** Vary `reasoningEffort` instead of switching models: `high` for implementers and reviewers, `medium` for research, `low` for narrow fix rounds. Do not use `deepseek/deepseek-v4-pro` or the aliases `"flash"`/`"pro"`.

The **main agent is the Coordinator**. For any non-trivial change, follow the `ferriscd-task-cycle` skill:

1. **Coordinator (Main Agent):** Owns architecture, cross-crate invariants, user alignment, short task briefs, and final acceptance. Handles trivial edits (<30 lines of glue/docs/typos) directly without subagents.
2. **Research:** Delegate to `ferriscd-researcher` only when a crate API (`kube 5.1`, `gix`, `serde-saphyr`, `utoipa`) or Kubernetes edge case is uncertain. Ask for exact signatures and flags, not tutorials.
3. **Implementer:** Delegate to `ferriscd-implementer` with a compact brief — scope, outputs, safety invariants/trap guards, branch, and any research facts. The agent reads the affected modules itself, writes tests, runs `make gate`, and self-reviews.
   - Use `deepseek/deepseek-v4.1-flash` with `reasoningEffort: high` for all tasks, including high-risk areas (`gix` cloning/locking/SSH, YAML budgets & normalizer, watch predicates/finalizers/`DiscoveryCache`, GKNN inventory & SSA dry-run diff/redaction, re-entrant wave/hook/metric-gate state machine & rollback, renderer sandboxing/SSRF & multi-tenancy/impersonation, native Lease HA & webhook/OIDC/RBAC security). Split subtle work into smaller tasks rather than switching models.
   - If running two Implementers in parallel, use a git worktree or strictly disjoint crates/files.
4. **Gate:** Require `make gate` (`fmt` + `clippy` + `RUSTDOCFLAGS="-D warnings" cargo doc` + CRD/OpenAPI drift checks + `cargo test --workspace`) green before review. Never review code that does not compile, lint, or pass tests.
5. **Reviewer:** Delegate to `ferriscd-reviewer`, read-only and fresh-context, scoped to the diff plus untracked files. First pass is exhaustive; fix-round confirmations audit only the new hunks.
6. **Fix loop:** Use `ferriscd-fast-fix` for exact Critical/High findings (plus explicitly approved Medium). Re-run `make gate`, then one confirmatory review pass. Escalate after 2 rounds.

Speed rules: batch independent research in parallel; never re-audit unchanged files; prefer `make gate` as the single gate command; keep per-task prompts short because the agent files carry the standing instructions.

---

## Hard FerrisCD Engineering Invariants (Never Violate)

### Rust & Workspace
- **Modular monolith (5 crates):** Keep `ferriscd-crd`, `ferriscd-engine`, `ferriscd-controller`, `ferriscd-server`, and `ferriscd-cli`. Do not fragment into extra crates.
- **`k8s-openapi` & `kube` feature hygiene:** Pin `kube 5.1`, `k8s-openapi 0.29`, `schemars 1`. Enable `k8s-openapi` version feature (`v1_35`) **only** in binary (`ferriscd-cli`) and `[dev-dependencies]` / integration-test crates—**never** in library `[dependencies]` (`ferriscd-crd`, `ferriscd-engine`, `ferriscd-controller`, `ferriscd-server`). Keep `kube` workspace default features disabled (`default-features = false, features = ["derive"]`) so `ferriscd-crd` and `ferriscd-engine` never link `kube-client`.
- **No panics in runtime code:** Never use `unwrap()`, `expect()`, or `panic!()` in library, controller, or server runtime code (tests only). Classify engine errors as retryable vs. terminal (`is_retryable()`).
- **Async hygiene:** Run blocking `gix`/disk/network operations inside `tokio::task::spawn_blocking`. Never sleep/block a reconcile worker waiting for a wave, Job, or metric gate to finish (persist `operationState` and requeue).

### Kubernetes, SSA & GitOps Safety
- **Version-agnostic GKNN keys:** Key `ResourceKey` and `status.inventory` strictly on `Group + Kind + Namespace + Name` (store `version` only as a non-key hint) so API upgrades never self-prune.
- **Crash-safe inventory formula:** `next_inventory = (prev_inventory \ pruned_ok) ∪ applied_ok`.
- **Always-update-status & composite predicate:** Always patch `/status` on `Err` and state changes (steady-state no-op elision applies strictly to identical `Ready=True` passes). Never use bare `predicates::generation` (it swallows deletions/finalizers/annotations).
- **SSA defaults:** `serverSideForce` defaults to `false` (3-tier ownership: default conflict reporting, selective `takeoverFieldManagers`, opt-in `serverSideForce: true`; `createNamespace` stays `force: false`); normalize `Secret.stringData` → base64 `.data`; strip `.status` before apply; skip dry-run for `DeferredPendingCrd` / `DeferredPendingNamespace`.
- **Prune safety:** Verify `ferriscd.io/tracking-id` immediately before delete. Never auto-prune `CustomResourceDefinition` or `Namespace` unless explicitly opted in.
- **Scoped drift detection:** Model 1 on-demand union fetch (`desired ∪ prev_inventory`) plus opt-in label-scoped `PartialObjectMetadata` `DriftWatcher` with `SelfEchoCache` suppression; no background cluster-wide full-object informers.

### Security & Testing
- **Secret hygiene:** Redact all `Secret` `.data`/`.stringData` values in diffs/logs/events; redact `RepoCredentials`, bearer tokens, and webhook secrets in `Debug`/`Display`/errors.
- **Untrusted repo defense:** Sanitize symlinks across the entire checked-out worktree before running any renderer; configure `serde-saphyr` parser budgets; block Kustomize remote URLs and clear subprocess env; enforce SSRF DNS guards on outbound HTTP transports.
- **Safe `kind` testing:** Before running any live Kubernetes integration test, assert `kubectl config current-context` starts with `kind-`. Never touch a non-`kind` cluster.

---

## Git, Branch & Commit Convention (Strictly Enforced)

Every commit message and Pull Request title MUST follow **Conventional Commits 1.0.0** (enforced locally by `.githooks/commit-msg` and in CI by `.github/workflows/commit-lint.yml`):

- **Header format:** `<type>(<scope>): <summary>` (scope optional; append `!` before `:` for breaking changes).
- **Allowed `<type>`:** `feat`, `fix`, `docs`, `refactor`, `perf`, `test`, `build`, `ci`, `chore`, `style`, `revert`.
- **Allowed `<scope>` (strict allow-list — never use task IDs or phase labels):**
  - Workspace & crates: `workspace`, `crd`, `engine`, `controller`, `cli`, `server`, `web` (use `workspace` for cross-crate changes)
  - Infra & docs: `deploy`, `examples`, `adr`, `lessons`, `docs`, `ci`, `deps`, `repo`
- **Subject rules:** imperative present tense (`add`, not `added`/`adds`), lowercase first word, no trailing period, target ≤ 72 chars (hard CI limit: 100 chars).
- **PR & branch hygiene:**
  - Branch naming: `<type>/<short-kebab-description>` (e.g., `feat/git-client-trait`, `docs/modernize-architecture`, `ci/enforce-workspace-scopes`).
  - Keep PRs small, atomic, and stacked linearly when dependent; PR titles MUST obey the same Conventional Commits header rule so Squash & Merge preserves a clean `main` history.
  - Never bypass GPG signing (`--no-gpg-sign`) or git hooks (`--no-verify`).
