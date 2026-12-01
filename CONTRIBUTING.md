# Contributing to FerrisCD

Thanks for contributing to FerrisCD. This guide covers local setup, verification checks, and our commit/PR conventions.

## Prerequisites

- **Rust:** `1.100.0` (Edition 2024, MSRV `1.99`, pinned in [`rust-toolchain.toml`](rust-toolchain.toml)) with `rustfmt` and `clippy`
- **Web UI (`apps/ferriscd-web`):** Node.js `22+` and `npm`
- **Local Kubernetes tests:** Docker, `kind` (`v0.33+`), `kubectl` (`v1.35+`)
- **Packaging checks:** `helm` (`v4.3+`), `kustomize` (`v5.8+`), `ruby`

Enable the local commit-message hook once per clone:

```bash
git config core.hooksPath .githooks
```

## Day-to-Day Verification

### Rust Workspace

```bash
make gate-fast   # fmt + clippy (quick inner loop)
make gate        # full gate: fmt, clippy (+ opa-policy), rustdoc -D warnings, CRD/OpenAPI drift, tests
```

When changing CRD types in `crates/ferriscd-crd`, regenerate and sync all three CRD copies:

```bash
cargo run -p ferriscd-cli -- crd generate
cp deploy/crds/*.yaml deploy/helm/ferriscd/crds/
cp deploy/crds/*.yaml deploy/manifests/crds/
```

When changing REST API types or routes in `crates/ferriscd-server`, regenerate the OpenAPI contract and TypeScript types:

```bash
cargo run -p ferriscd-cli -- server openapi
npm --prefix apps/ferriscd-web run generate-api
```

### Web Dashboard (`apps/ferriscd-web`)

```bash
cd apps/ferriscd-web
npm ci
npm run generate-api && git diff --exit-code src/api/schema.d.ts
npm run lint && npm run typecheck && npm test && npm run build
```

### Helm, Kustomize & Live `kind` Tests

```bash
helm lint deploy/helm/ferriscd
helm lint deploy/helm/ferriscd -f deploy/helm/ferriscd/values-ha.yaml
kustomize build deploy/manifests > /dev/null

# Live integration tests (always verify context is kind-*)
make kind-up
kubectl config current-context | grep -q '^kind-'
make test-integration
```

## Engineering Rules to Keep in Mind

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [AGENTS.md](AGENTS.md) for the full list; the non-negotiables are:

- **Five-crate monolith:** Keep `ferriscd-crd`, `ferriscd-engine`, `ferriscd-controller`, `ferriscd-server`, and `ferriscd-cli` cleanly separated from `apps/ferriscd-web`.
- **Feature hygiene:** Never enable a `k8s-openapi` version feature (`v1_35`) in library `[dependencies]`, and keep `kube-client` out of `ferriscd-crd` and `ferriscd-engine`.
- **No runtime panics:** `unwrap()` and `expect()` are denied outside tests.
- **Async hygiene:** Offload blocking `gix` / disk work to `tokio::task::spawn_blocking`; never sleep inside a reconcile worker.
- **GitOps & Secret safety:** Key inventory strictly by GKNN, default `serverSideForce` to `false`, strip `.status` before apply, never prune on fetch/render error, and redact Secret values everywhere.

## Commits & Pull Requests

Commits and PR titles follow [Conventional Commits 1.0.0](https://www.conventionalcommits.org/), enforced by `.githooks/commit-msg` and CI:

```text
<type>(<scope>): <imperative lowercase summary, <= 72 chars, no trailing period>
```

- **Types:** `feat`, `fix`, `docs`, `refactor`, `perf`, `test`, `build`, `ci`, `chore`, `style`, `revert` (add `!` before `:` for breaking changes).
- **Allowed scopes:** `workspace`, `crd`, `engine`, `controller`, `cli`, `server`, `web`, `deploy`, `examples`, `adr`, `lessons`, `docs`, `ci`, `deps`, `repo`.

Examples:

```text
feat(server): add TokenReview authentication middleware
fix(engine): redact Secret.stringData before rendering dry-run diff
docs(repo): streamline README for concise production overview
```

### PR Checklist

1. Branch from `main` as `<type>/<short-kebab-description>`.
2. Keep PRs small and focused on one cohesive change.
3. Ensure the PR title follows Conventional Commits (used for Squash & Merge).
4. Never bypass GPG signing (`--no-gpg-sign`) or git hooks (`--no-verify`).
5. Run the relevant local gates before requesting review.
