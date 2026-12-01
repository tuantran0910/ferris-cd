# Security Policy & Threat Model

## Supported Versions

| Version | Supported |
|---|---|
| `main` / latest minor release | Supported (security fixes applied to `main` and tagged patch releases) |
| Previous minor release | Supported (critical security backports) |
| Older releases | Unsupported — upgrade to the latest supported release |

## Reporting a Vulnerability & CVE Triage SLAs

**Please do not report security vulnerabilities through public GitHub issues or pull requests.**

Use GitHub's **Private Vulnerability Reporting** ("Report a vulnerability" under the **Security** tab of `tuantran0910/ferris-cd`). Please include:

- A clear description of the vulnerability and its potential impact
- Minimal reproduction steps or proof-of-concept manifest/request
- Affected crate, container image, Helm value, or renderer configuration

### Remediation & Triage Targets

| Severity (CVSS v3.1 / RUSTSEC) | Initial Acknowledgement | Remediation / Patch Release Target |
|---|---|---|
| **Critical** (`9.0–10.0`) | `<= 24 hours` | `<= 48 hours` |
| **High** (`7.0–8.9`) | `<= 48 hours` | `<= 7 days` |
| **Medium / Low** (`< 7.0`) | `<= 72 hours` | Next scheduled minor/patch release (`<= 30 days`) |

The PR gate audits only **production** Web UI dependencies (`npm audit --omit=dev --audit-level=high`)
because the current dev toolchain (`vitest`/`tinypool`) carries open advisories that require a
breaking major upgrade (tracked in issue #51); the weekly `security-audit.yml` job reports the
full dependency tree, dev included, as a warning.

Temporary dependency advisory exceptions in [`deny.toml`](deny.toml) and [`.cargo/audit.toml`](.cargo/audit.toml) are permitted **only** when the vulnerable code path is demonstrably unreachable (e.g., disabled Cargo feature), and MUST carry a written technical justification, an explicit expiry date, and a tracking reference.

---

## Supply-Chain Verification & Artifact Provenance

Every tagged release (`vX.Y.Z`) published by [`.github/workflows/release.yml`](.github/workflows/release.yml) provides:

1. **Keyless Sigstore Cosign signatures** bound to the immutable `sha256:` image digest (never a mutable tag) using GitHub Actions OIDC identity.
2. **CycloneDX SBOMs** for the Rust workspace (`ferriscd-<version>-workspace.cdx.json`) and each Linux platform of both OCI images (`ferriscd[-web]-<version>-image-linux-<arch>.cdx.json`), attested onto the corresponding platform manifest digests.
3. **SLSA Level 3 build provenance** attestations via `actions/attest-build-provenance` for release binary tarballs, Helm chart `.tgz` archives, and container image digests.
4. **Immutable CI supply chain:** Every third-party GitHub Action in `.github/workflows/` is pinned to a full 40-character commit SHA and enforced automatically on every PR.

### Verifying Container Image Signatures & SBOM Attestations

Always resolve and verify against the **immutable `sha256:` digest**, never a mutable tag.
The commands below require [`cosign`](https://docs.sigstore.dev/cosign/system_config/installation/),
the GitHub CLI (`gh attestation verify`), and [`crane`](https://github.com/google/go-containerregistry)
(or `docker buildx imagetools inspect`) to resolve the digest:

```bash
IMAGE="ghcr.io/tuantran0910/ferris-cd"
DIGEST="$(crane digest "${IMAGE}:1.1.0")"

# 1. Verify keyless Sigstore Cosign signature (GitHub Actions OIDC identity)
cosign verify \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  --certificate-identity-regexp "^https://github\.com/tuantran0910/ferris-cd/\.github/workflows/release\.yml@refs/tags/v" \
  "${IMAGE}@${DIGEST}"

# 2. Resolve the platform manifest from the verified index and verify its CycloneDX SBOM
PLATFORM_DIGEST="$(crane digest --platform linux/amd64 "${IMAGE}@${DIGEST}")"
cosign verify-attestation \
  --type cyclonedx \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  --certificate-identity-regexp "^https://github\.com/tuantran0910/ferris-cd/\.github/workflows/release\.yml@refs/tags/v" \
  "${IMAGE}@${PLATFORM_DIGEST}"
```

To exercise this path **without cutting a release**, dispatch the workflow with
`sign_dry_run=true`; it pushes `<version>-dryrun` images and runs the same `cosign verify` /
`cosign verify-attestation` checks inside the job:

```bash
gh workflow run release.yml -f dry_run_version=0.0.0-dryrun -f sign_dry_run=true
```

### Verifying SLSA Level 3 Provenance (Binaries, Helm Charts & Images)

```bash
# Verify a release binary archive or Helm chart `.tgz`
gh attestation verify ferriscd-1.1.0-x86_64-unknown-linux-gnu.tar.gz --repo tuantran0910/ferris-cd
gh attestation verify ferriscd-1.1.0.tgz --repo tuantran0910/ferris-cd

# Verify an OCI container image digest
gh attestation verify "oci://${IMAGE}@${DIGEST}" --repo tuantran0910/ferris-cd
```

### Pinning Immutable Digests in Helm Production Deployments

In production, pin immutable digests instead of mutable tags in your Helm values override:

```yaml
image:
  repository: ghcr.io/tuantran0910/ferris-cd
  tag: "1.1.0@sha256:<verified-control-plane-digest>"

web:
  image:
    repository: ghcr.io/tuantran0910/ferris-cd-web
    tag: "1.1.0@sha256:<verified-web-digest>"
```

---

## Security Architecture & Threat Model

FerrisCD operates as a high-trust Kubernetes control plane reconciling untrusted Git and OCI repositories.
Every stage of the pipeline applies defense-in-depth controls:

### 1. Untrusted Repositories, OCI Artifacts & Manifest Rendering

| Threat | Mitigation |
|---|---|
| Symlink traversal reading pod files (`/var/run/secrets/...`, `/etc/...`) | Worktree-wide symlink sanitization (`crates/ferriscd-engine/src/repo/sanitize.rs`) runs across the **entire checked-out worktree** before any YAML parser or external renderer executes, rejecting symlinks escaping the checkout root and enforcing file-count (`100,000`) and byte (`512 MiB`) ceilings. |
| OCI tar-slip / archive bomb / registry SSRF | OCI artifacts are digest-verified (`sha256:`) before decompression, extracted through an allowlist-only streaming tar extractor with byte and entry caps, and fetched over an SSRF-guarded DNS resolver blocking loopback, link-local, and cloud IMDS endpoints. |
| YAML alias/billion-laughs DoS | `serde-saphyr` parser budgets (`10,000` replayed events, depth `32`, `100` expansions per anchor) enforced on every rendered manifest, `apply-file`, RBAC policy, and backup bundle, alongside plain-YAML loader limits (`10,000` files / `128 MiB`). |
| Malicious Kustomize remote bases / SSRF / env exfiltration | `SandboxedCommand` executes pinned, SHA-256-verified `kustomize` (`v5.8.3`) and `helm` (`v4.3.2`) binaries with `env_clear()`, explicit `PATH`, strict timeouts, and `20 MiB` stdout/stderr caps. Kustomize remote URLs and load restrictions outside the worktree are blocked; Helm CRDs are disabled unless `includeCRDs: true`. |
| Plaintext Git or unverified SSH MITM | Production policy rejects plaintext `http://` and `file://` repos (`--allow-local-repos` is opt-in for local dev only). SSH deploy keys use ephemeral `0600` files under `/tmp`, RAII zeroization, and mandatory `known_hosts` verification. |
| Policy bypass or hostile policy expressions | Pre-sync policy gates evaluate fuel-metered CEL and optional compile-time I/O-free OPA/Rego (`regorus`) rules on every rendered resource before live reads, dry-run, or apply, failing closed on errors. |

Go's HTTP client bypasses proxy settings for loopback destinations. The dead
proxy is not a network jail; keep privileged listeners off the renderer's
loopback network and enforce workload egress policy separately.

### 2. Secret & Credential Hygiene

- **Diffs, Logs & Kubernetes Events:** All `Secret` `.data` and `.stringData` values are replaced
  with deterministic redacted placeholders (`***REDACTED(...)***`) before diffs are returned over
  the REST API, rendered in the CLI/Web UI, or emitted in logs/Events.
- **Credentials in memory & error paths:** `RepoCredentials`, `WebhookSecret`, `LoginArgs`,
  `ServerArgs`, and OTLP endpoints redact secrets in `Debug`, `Display`, and error chains.
  `TokenReview` caching is keyed by one-way token SHA-256 hashes (never raw bearer tokens).
- **Control-plane-scoped Secret RBAC:** Repository credentials (`ferriscd.io/secret-type=repository`)
  and remote-cluster registrations (`ferriscd.io/secret-type=cluster`) are read **only** from the
  control-plane namespace via a namespaced `Role`. `secrets` is **never** granted in the default
  `ClusterRole`, and remote-cluster kubeconfig Secrets reject `exec`, `auth-provider`, `proxy-url`,
  `tokenFile`, and filesystem certificate paths.

### 3. API Authentication (TokenReview & OIDC/BFF), Live RBAC & Hardened Webhooks

- **Kubernetes `TokenReview` & OIDC/BFF AuthN (`--auth-policy token-review` default):** Every
  **protected** API route (`/api/v1/applications*`, `/api/v1/projects`, `/api/v1/applicationsets`,
  `/api/v1/clusters`, `/api/v1/openapi.json`) sits behind the authentication middleware. Under the
  authenticating policies (`token-review`, `oidc`, and `token-review-or-oidc`), every protected
  request requires a verified identity via Kubernetes `TokenReview` (optional scoped
  `--token-review-audiences`), OIDC JWT/JWKS validation (strict asymmetric `RS256`/`ES256`/`ES384`/`EdDSA`
  allowlist, mandatory non-`system:` prefixes, per-entry `exp` TTL clamping), or server-side BFF
  sessions (`__Host-` ChaCha20-Poly1305 AEAD cookies, double-submit CSRF on mutating requests,
  `Sec-Fetch-Site` logout guard, SSRF-guarded IdP discovery/JWKS/token HTTP client).
  `--auth-policy deny-all` rejects every protected request without calling Kubernetes or an IdP,
  whereas `--auth-policy pass-through` is a development-only escape hatch that forwards protected
  requests with an `anonymous` identity (and logs a startup warning on non-loopback binds). SSE
  streams enforce credential expiry deadlines and connection caps. The router registers the
  following explicit route-group exceptions outside bearer authentication:
  - `GET /api/v1/auth/config` — public sign-in discovery document (publishes only auth mode, OIDC
    issuer, public client ID, and scopes; never secrets or CA bundles).
  - `/api/v1/auth/login`, `/api/v1/auth/callback`, `/api/v1/auth/logout` — optional BFF
    session-lifecycle routes (return `404` unless `--oidc-bff-enabled`) guarded by `S256` PKCE, a
    short-lived `HttpOnly` `__Host-` state cookie carrying a random 32-byte `state` nonce compared
    in constant time against the callback `state` query parameter before consuming the single-use
    server-side transaction, per-client rate limiting, and CSRF/`Sec-Fetch-Site` checks.
  - `/api/v1/webhooks/github` and `/api/v1/webhooks/gitlab` — authenticated by constant-time
    HMAC-SHA256 / shared-token verification (see below) rather than user bearer credentials.
  - `/healthz` and `/readyz` — unauthenticated liveness/readiness probes; `/metrics` is served on
    an isolated internal port (`:9090`).
- **Default-deny live-reloading project RBAC (`ferriscd-rbac-cm`):** Ships with `rules: []`
  (refuses all authenticated callers until explicit grants are configured), hot-reloads without
  restart, retains last-good policy on malformed edits, and fails closed to default-deny if deleted.
  Callers with zero grants on an `Application`'s project receive `404 Not Found` (preventing name
  enumeration), while read-only callers receive `403 Forbidden` on `sync`/`rollback`.
- **Hardened webhooks (`/api/v1/webhooks/{github,gitlab}`):** Enforces a `1 MiB`
  `DefaultBodyLimit` before parsing, constant-time (`subtle`) verification of `X-Hub-Signature-256`
  (GitHub HMAC-SHA256) with `X-GitHub-Delivery` bounded TTL replay deduplication (`10,000` entries
  / `15 min`), constant-time `X-Gitlab-Token` validation for GitLab, and per-repo debounce +
  bounded jittered fan-out against monorepo thundering herds.
- **Outbound SSRF protection:** Notification webhooks, audit webhooks, Prometheus metric-gate
  providers, OCI registries, and OIDC discovery/JWKS clients all enforce a shared SSRF-blocking DNS
  resolver blocking loopback, link-local, and cloud metadata IPs (`169.254.0.0/16`, `100.100.100.200`,
  `fd00:ec2::254`, IPv4-mapped IPv6).

### 4. Multi-Tenancy & `ServiceAccount` Impersonation

- **`AppProject` boundary:** Every rendered resource's resolved namespace, cluster, GroupKind, and
  source repository is validated against its `AppProject` before dry-run or apply.
- **Confused-deputy defense:** Tenant `Application`s outside the control-plane namespace must
  declare `spec.serviceAccountName` listed in `AppProject.spec.allowedServiceAccounts` and are
  reconciled as that ServiceAccount. Kubernetes derives its standard groups; FerrisCD
  never requests explicit groups. The chart does not grant `users` or `groups` impersonation.
  Cascade deletes re-verify project policy before deleting anything.

### 5. Container Hardening, Mounted ServiceAccount Token & NetworkPolicy

- **Restricted PodSecurityStandard:** Both [`Dockerfile`](Dockerfile) (`ferriscd`) and
  [`apps/ferriscd-web/Dockerfile`](apps/ferriscd-web/Dockerfile) (`ferriscd-web`) run as non-root
  UID/GID `65532` with `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`,
  `capabilities.drop: ["ALL"]`, `seccompProfile.type: RuntimeDefault`, and a size-bounded
  `emptyDir` at `/tmp`.
- **Mounted ServiceAccount token note:**
  - **`ferriscd-web`** sets `automountServiceAccountToken: false` — the static SPA container never
    receives a Kubernetes API token and has zero cluster API access.
  - **`ferriscd` (controller + server)** sets `automountServiceAccountToken: true` (`serviceAccount.automount: true`)
    because the in-cluster controller and `TokenReview` middleware must authenticate to
    `kube-apiserver`. Operators should treat the control-plane namespace (`ferriscd-system`) as a
    privileged cluster boundary: restrict `kubectl exec`/pod-creation access to cluster admins,
    keep `rbac.manageCrds` / `rbac.manageRbacResources` / `rbac.impersonation.enabled` disabled
    unless needed, and never add cluster-wide `secrets` or `*/*` wildcards to the `ClusterRole`.
- **Default-deny `NetworkPolicy` + IMDS blocking:** Both Helm ([`deploy/helm/ferriscd/templates/networkpolicy.yaml`](deploy/helm/ferriscd/templates/networkpolicy.yaml))
  and Kustomize ([`deploy/manifests/networkpolicy.yaml`](deploy/manifests/networkpolicy.yaml))
  enforce `policyTypes: [Ingress, Egress]`. Every egress rule specifies an explicit `to:` peer
  (never omitted) and excludes link-local and cloud metadata ranges (`169.254.0.0/16`,
  `100.100.100.200/32`) whenever `0.0.0.0/0` is used. In production, pin
  `networkPolicy.egress.kubeApi.cidrs`, `gitHttps.cidrs`, and `gitSsh.cidrs` to your cluster and
  Git infrastructure CIDRs.
