# Security Policy & Threat Model

## Reporting a Vulnerability

**Do not report security vulnerabilities via public GitHub issues or pull requests.**

Use GitHub's **Private Vulnerability Reporting** under the **Security** tab of `tuantran0910/ferris-cd`. Include a brief impact summary, minimal reproduction steps, and the affected crate, container image, or Helm configuration.

### Supported Versions & Triage Targets

- **`main` & latest minor release:** full security fixes and patch releases.
- **Previous minor release:** critical security backports.
- **Older releases:** unsupported—upgrade to a supported release.

| Severity (CVSS v3.1 / RUSTSEC) | Acknowledgement | Fix Target |
|---|---|---|
| Critical (`9.0–10.0`) | ≤ 24 hours | ≤ 48 hours |
| High (`7.0–8.9`) | ≤ 48 hours | ≤ 7 days |
| Medium / Low (`< 7.0`) | ≤ 72 hours | Next minor/patch (≤ 30 days) |

PR checks run `npm audit --omit=dev --audit-level=high` on production Web UI dependencies (dev toolchain advisories in `vitest`/`tinypool` are tracked in issue #51 and reported as warnings by the weekly audit workflow). Any temporary Rust advisory exception in [`deny.toml`](deny.toml) and [`.cargo/audit.toml`](.cargo/audit.toml) must prove the vulnerable path is unreachable and include a written rationale, expiry date, and issue link.

## Trust Boundaries & API Auth Model

```mermaid
flowchart LR
    Browser["Browser / CLI"] --> Public["Public: /healthz, /readyz, /api/v1/auth/config"]
    Browser --> BFF["Optional BFF: /api/v1/auth/{login,callback,logout}"]
    Browser --> Protected["Protected API: /api/v1/{applications*,projects,applicationsets,clusters,openapi.json}"]
    GitHost["GitHub / GitLab"] --> Webhooks["Webhooks: /api/v1/webhooks/{github,gitlab}"]
    Protected --> RBAC["Live Default-Deny RBAC (ferriscd-rbac-cm)"]
    RBAC --> Target["Target Cluster (Impersonated Tenant SA)"]
```

- **Protected API routes** (`/api/v1/applications*`, `/api/v1/projects`, `/api/v1/applicationsets`, `/api/v1/clusters`, `/api/v1/openapi.json`) sit behind the authentication middleware:
  - Under authenticating policies (`--auth-policy token-review` [default], `oidc`, or `token-review-or-oidc`), every request requires a verified identity via Kubernetes `TokenReview` (optional `--token-review-audiences`), OIDC JWT/JWKS validation (asymmetric `RS256`/`ES256`/`ES384`/`EdDSA` allowlist, mandatory non-`system:` prefixes, per-entry `exp` TTL clamping), or server-side BFF sessions (`__Host-` ChaCha20-Poly1305 AEAD cookies, double-submit CSRF on mutating requests, `Sec-Fetch-Site` logout guard, SSRF-guarded IdP HTTP client).
  - `--auth-policy deny-all` rejects every protected request without calling Kubernetes or an IdP.
  - `--auth-policy pass-through` is a development-only escape hatch that forwards protected requests with an `anonymous` identity (and logs a startup warning on non-loopback binds).
  - SSE streams enforce credential expiry deadlines and connection caps.
- **Explicit route-group exceptions outside bearer auth:**
  - `GET /api/v1/auth/config` — public sign-in discovery document (auth mode, OIDC issuer, public client ID, scopes; never secrets or CA bundles).
  - `/api/v1/auth/login`, `/api/v1/auth/callback`, `/api/v1/auth/logout` — optional BFF session-lifecycle routes (return `404` unless `--oidc-bff-enabled`), guarded by `S256` PKCE, a short-lived `HttpOnly` `__Host-` state cookie carrying a random 32-byte `state` nonce compared in constant time against the callback `state` query parameter before consuming the single-use server-side transaction, per-client rate limiting, and CSRF/`Sec-Fetch-Site` checks.
  - `/api/v1/webhooks/github` and `/api/v1/webhooks/gitlab` — authenticated by constant-time HMAC-SHA256 (`X-Hub-Signature-256` with `10,000`-entry / `15 min` `X-GitHub-Delivery` replay dedupe) or `X-Gitlab-Token`, with a `1 MiB` body limit and per-repo debounce.
  - `/healthz` and `/readyz` — unauthenticated probes; `/metrics` runs on an isolated internal port (`:9090`).
- **Default-deny live RBAC (`ferriscd-rbac-cm`):** Ships with `rules: []` (refusing all authenticated callers until granted), hot-reloads without restart, keeps the last-good policy on malformed edits, and fails closed to default-deny if deleted. Callers with no grant on a project receive `404` (preventing name enumeration); read-only callers receive `403` on `sync`/`rollback`.

## Threat Model & Controls

### Untrusted Sources & Rendering

| Threat | Control |
|---|---|
| Symlink traversal reading pod files (`/var/run/secrets/...`) | Worktree-wide symlink jail (`crates/ferriscd-engine/src/repo/sanitize.rs`) runs before any parser or renderer, rejecting escapes and enforcing `100,000`-file / `512 MiB` caps. |
| OCI tar-slip, archive bombs, or registry SSRF | OCI layers are `sha256:`-verified before decompression, extracted via an allowlist-only streaming tar reader with size/entry caps, and fetched over an SSRF-blocking DNS resolver. |
| YAML alias / billion-laughs DoS | `serde-saphyr` budgets (`10,000` replayed events, depth `32`, `100` expansions/anchor) enforced on manifests, `apply-file`, RBAC policies, and backup bundles; loader caps at `10,000` files / `128 MiB`. |
| Kustomize SSRF or env exfiltration | Pinned, SHA-256-verified `kustomize` (`v5.8.3`) and `helm` (`v4.3.2`) run via `SandboxedCommand` with `env_clear()`, explicit `PATH`, strict timeouts, and `20 MiB` output caps. Remote Kustomize URLs are blocked; Helm CRDs stay off unless `includeCRDs: true`. |
| Plaintext Git or SSH MITM | Production policy rejects `http://` and `file://` (`--allow-local-repos` is dev-only). SSH deploy keys use ephemeral `0600` files in `/tmp`, RAII zeroization, and mandatory `known_hosts` checks. |
| Hostile policy expressions | Pre-sync CEL and optional I/O-free OPA/Rego (`regorus`) rules are fuel-metered and fail closed on compile or evaluation errors. |
| Outbound SSRF | Notification, audit, Prometheus metric-gate, OCI, and OIDC HTTP clients share an SSRF DNS guard blocking loopback, link-local, and cloud IMDS ranges (`169.254.0.0/16`, `100.100.100.200`, `fd00:ec2::254`, IPv4-mapped IPv6). |

> **Note on Go renderers:** Go's HTTP client bypasses proxy settings for loopback destinations. Do not treat a dead proxy as a network jail—keep privileged listeners off the renderer loopback and enforce egress with `NetworkPolicy`.

### Secrets, Multi-Tenancy & Containers

- **Secret redaction:** `Secret` `.data`/`.stringData` values are replaced with deterministic placeholders (`***REDACTED(...)***`) before diffs leave the engine. `RepoCredentials`, `WebhookSecret`, CLI args, and OTLP endpoints redact secrets in `Debug`/`Display`/errors. `TokenReview` caches key on token SHA-256 hashes only.
- **Least-privilege Secret RBAC:** Repository and remote-cluster Secrets (`ferriscd.io/secret-type={repository,cluster}`) are read only from the control-plane namespace via a namespaced `Role`, never a `ClusterRole`. Cluster kubeconfigs reject `exec`, `auth-provider`, `proxy-url`, `tokenFile`, and filesystem cert paths.
- **Confused-deputy defense:** Tenant `Application`s outside the control-plane namespace must set `spec.serviceAccountName` listed in `AppProject.spec.allowedServiceAccounts` and reconcile as that `ServiceAccount` (Kubernetes derives its groups; FerrisCD never impersonates `users` or `groups`). Cascade deletes re-check policy before deleting.
- **Pod hardening & NetworkPolicy:** Both [`Dockerfile`](Dockerfile) and [`apps/ferriscd-web/Dockerfile`](apps/ferriscd-web/Dockerfile) run as UID/GID `65532` with `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, and `RuntimeDefault` seccomp. `ferriscd-web` sets `automountServiceAccountToken: false`; `ferriscd` mounts its token for controller/TokenReview API calls, so treat `ferriscd-system` as a privileged boundary. Shipped `NetworkPolicy` manifests default-deny ingress/egress and exclude cloud IMDS ranges.

## Verifying Release Artifacts

Tagged releases (`vX.Y.Z`) built by [`.github/workflows/release.yml`](.github/workflows/release.yml) publish keyless Cosign signatures on immutable `sha256:` digests for both OCI container images and the OCI Helm chart (`oci://ghcr.io/tuantran0910/ferris-cd/charts/ferriscd`), per-platform CycloneDX SBOM attestations, and SLSA Level 3 provenance for binaries, Helm `.tgz` archives, and images. All third-party GitHub Actions are pinned to 40-char commit SHAs.

Always verify by **immutable `sha256:` digest**, never a mutable tag:

```bash
IMAGE="ghcr.io/tuantran0910/ferris-cd"
DIGEST="$(crane digest "${IMAGE}:1.0.0")"

# 1. Verify Cosign signature on image digest
cosign verify \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  --certificate-identity-regexp "^https://github\.com/tuantran0910/ferris-cd/\.github/workflows/release\.yml@refs/tags/v" \
  "${IMAGE}@${DIGEST}"

# 2. Verify CycloneDX SBOM attestation on a platform manifest
PLATFORM_DIGEST="$(crane digest --platform linux/amd64 "${IMAGE}@${DIGEST}")"
cosign verify-attestation \
  --type cyclonedx \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  --certificate-identity-regexp "^https://github\.com/tuantran0910/ferris-cd/\.github/workflows/release\.yml@refs/tags/v" \
  "${IMAGE}@${PLATFORM_DIGEST}"

# 3. Verify SLSA Level 3 provenance (binary, Helm chart, or OCI image)
gh attestation verify ferriscd-1.0.0-x86_64-unknown-linux-gnu.tar.gz --repo tuantran0910/ferris-cd
gh attestation verify ferriscd-1.0.0.tgz --repo tuantran0910/ferris-cd
gh attestation verify "oci://${IMAGE}@${DIGEST}" --repo tuantran0910/ferris-cd
```

Pin verified digests in production Helm values:

```yaml
image:
  repository: ghcr.io/tuantran0910/ferris-cd
  tag: "1.0.0@sha256:<verified-control-plane-digest>"
web:
  image:
    repository: ghcr.io/tuantran0910/ferris-cd-web
    tag: "1.0.0@sha256:<verified-web-digest>"
```
