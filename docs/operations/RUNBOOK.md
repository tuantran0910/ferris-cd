# FerrisCD Operations Runbook

Day-2 procedures for installing, upgrading, troubleshooting, and recovering FerrisCD in production. Always confirm your active cluster before running commands (`kubectl config current-context`).

## Contents

- [Install & Upgrade](#install--upgrade)
- [Stuck Finalizers (`Terminating`)](#stuck-finalizers-terminating)
- [SSA `409 FieldConflict` (Brownfield Adoption)](#ssa-409-fieldconflict-brownfield-adoption)
- [Rollback & Resuming Sync](#rollback--resuming-sync)
- [HA Lease Failover & Sharding Migration](#ha-lease-failover--sharding-migration)
- [Metrics, Alerts, Tracing & Events](#metrics-alerts-tracing--events)
- [AuthN, Live RBAC & Webhooks](#authn-live-rbac--webhooks)
- [Disaster Recovery (`ferriscd backup`)](#disaster-recovery-ferriscd-backup)
- [Zero-Downtime Major Upgrade (`v1.0` → `v2.0`)](#zero-downtime-major-upgrade-v10--v20)

## Install & Upgrade

### Helm (Recommended)

Install from the packaged [GitHub Release](https://github.com/tuantran0910/ferris-cd/releases) chart tarball (or replace the URL with local `deploy/helm/ferriscd` when installing from a clone):

```bash
CHART="https://github.com/tuantran0910/ferris-cd/releases/download/v1.0.0/ferriscd-1.0.0.tgz"

# Single-replica
helm install ferriscd "${CHART}" -n ferriscd-system --create-namespace

# Production HA (2 replicas + Lease election + PDB + anti-affinity)
helm install ferriscd "${CHART}" \
  -n ferriscd-system --create-namespace \
  -f deploy/helm/ferriscd/values-ha.yaml \
  -f values-prod.yaml
```

Set these overrides in `values-prod.yaml` before going live:

- `image.repository` & `web.image.repository` — defaults target `ghcr.io/tuantran0910/ferris-cd{,-web}`; point forks to your registry.
- `rbacPolicy.rules` — `ferriscd-rbac-cm` ships empty (`rules: []`), denying all API callers until granted.
- `networkPolicy.ingress.{apiFrom,metricsFrom}` — allow your Ingress (`:8080`) and Prometheus (`:9090`).
- `networkPolicy.egress.{kubeApi,gitHttps}.cidrs` — pin your API server and Git CIDRs.
- `defaultProject` — narrow `sourceRepos`, `destinations`, and `allowedServiceAccounts` before enabling multi-tenancy (`multiTenant.applicationNamespaces` + `rbac.impersonation.enabled: true`).

Verify rollout:

```bash
kubectl -n ferriscd-system rollout status deployment/ferriscd
kubectl -n ferriscd-system rollout status deployment/ferriscd-web
```

### Kustomize

Apply CRDs first so `appprojects.ferriscd.io` establishes before `default-project.yaml`:

```bash
kubectl apply --server-side -f deploy/crds/
kubectl wait --for=condition=Established --timeout=60s \
  crd/applications.ferriscd.io crd/appprojects.ferriscd.io crd/applicationsets.ferriscd.io
kubectl apply -k deploy/manifests
```

### CRD Upgrades with Helm

Helm does not update files in `crds/` during `helm upgrade`. Always apply CRDs with Server-Side Apply first:

```bash
kubectl diff --server-side -f deploy/crds/
kubectl apply --server-side -f deploy/crds/
kubectl wait --for=condition=Established --timeout=60s \
  crd/applications.ferriscd.io crd/appprojects.ferriscd.io crd/applicationsets.ferriscd.io
helm upgrade ferriscd deploy/helm/ferriscd -n ferriscd-system \
  -f deploy/helm/ferriscd/values-ha.yaml -f values-prod.yaml
kubectl -n ferriscd-system rollout status deployment/ferriscd
```

## Stuck Finalizers (`Terminating`)

Every `Application` carries `ferriscd.io/finalizer`. Without `ferriscd.io/cascade-delete: "true"`, deletion releases the finalizer immediately and leaves workloads running. With `cascade-delete: "true"`, FerrisCD re-checks `AppProject` policy, verifies `ferriscd.io/tracking-id`, deletes owned resources in reverse order, and then removes the finalizer.

Diagnose a stuck deletion:

```bash
kubectl -n ferriscd-system describe application <app-name>
```

| Condition / Symptom | Cause | Fix |
|---|---|---|
| `reason=PolicyViolation` | Project removed or app fails namespace/source/destination/SA policy | Restore policy or abandon cascade with `ferriscd.io/force-delete: "true"`. |
| `reason=CleanupSkipped` | Authorized remote cluster Secret was deleted | Finalizer is released with a warning; clean up remote workloads manually if needed. |
| Transient API / RBAC error | Cluster unreachable or tenant SA lacks `delete` | Restore connectivity or grant `delete` to the tenant `ServiceAccount`. |

To abandon cascade cleanup and release the finalizer cleanly (for example, after decommissioning a cluster):

```bash
kubectl -n ferriscd-system annotate application <app-name> \
  ferriscd.io/force-delete="true" --overwrite
```

Only if the controller itself cannot run at all, clear the finalizer directly:

```bash
kubectl -n ferriscd-system patch application <app-name> \
  --type=merge -p '{"metadata":{"finalizers":[]}}'
```

## SSA `409 FieldConflict` (Brownfield Adoption)

FerrisCD defaults `serverSideForce: false` so it never silently overwrites fields owned by HPA, VPA, cert-manager, or legacy tooling.

Inspect the conflict and live field managers:

```bash
ferriscd app diff <app-name> -n ferriscd-system
kubectl -n <dest-ns> get <kind> <resource-name> -o yaml --show-managed-fields
```

Resolve in this order:

1. **External controller (e.g., HPA owns `spec.replicas`):** Remove `spec.replicas` from Git or add a narrow RFC 6901 pointer in `spec.ignoreDifferences`. Do not force takeover.
2. **Legacy brownfield manager (e.g., `kubectl-client-side-apply` or `helm`):** Temporarily allowlist that manager only:

```yaml
spec:
  syncPolicy:
    syncOptions:
      serverSideForce: false
      takeoverFieldManagers:
        - kubectl-client-side-apply
```

FerrisCD retries with `force: true` only when every conflicting manager on that resource is listed. Once `ferriscd app diff <app-name>` exits `0`, remove `takeoverFieldManagers` from Git.

If you explicitly want to take over all conflicting managers, set `serverSideForce: true` (takes precedence over `takeoverFieldManagers`; namespaces created via `createNamespace: true` are never forced).

## Rollback & Resuming Sync

Rolling back deploys a prior commit from `status.history` (default limit `10`, max `20`) and **automatically pauses `spec.syncPolicy.automated`** so self-heal does not revert the rollback back to broken `HEAD`.

```bash
# 1. Inspect history and roll back to a known-good ID
ferriscd app history <app-name> -n ferriscd-system
ferriscd app rollback <app-name> 3 -n ferriscd-system

# 2. Verify convergence (spec.syncPolicy.automated is now paused)
ferriscd app get <app-name> -n ferriscd-system
```

Without REST API access, trigger the same rollback via annotation:

```bash
kubectl -n ferriscd-system annotate application <app-name> \
  ferriscd.io/operation='{"rollback":{"id":3}}' --overwrite
```

To resume normal GitOps after fixing Git:

```bash
# 1. Fix or revert in Git, then verify diff exits 0 (2 = OutOfSync)
ferriscd app diff <app-name> -n ferriscd-system

# 2. Re-enable automated sync
kubectl -n ferriscd-system patch application <app-name> --type=merge -p '{
  "spec": {"syncPolicy": {"automated": {"prune": true, "selfHeal": true}}}
}'
ferriscd app sync <app-name> -n ferriscd-system --watch
```

> Pruning is declarative (`spec.syncPolicy.automated.prune`); `ferriscd app sync --prune` is rejected with HTTP `422`.

## HA Lease Failover & Sharding Migration

### Active/Standby Leader Election

With `--leader-election`, replicas contend for the namespaced Lease `ferriscd-controller-leader` in `ferriscd-system`:

```bash
kubectl -n ferriscd-system get lease ferriscd-controller-leader -o yaml
```

- **Planned failover:** Deleting the leader pod voluntarily releases the Lease on `SIGTERM` so a standby takes over immediately.
- **Crash / node loss:** A standby takes over after `leaseDurationSeconds` (default `15s`) plus one retry interval.
- **Startup guard:** `--leader-election-renew-interval-seconds` (default `4`) must be strictly less than one-third of `--leader-election-lease-duration-seconds` (default `15`). Keep node clocks synchronized with NTP.

### Deterministic Sharding (Stop-Then-Start Only)

Sharding partitions apps by `sha256(namespace, name) % total-shards`, with one Lease per shard (`ferriscd-leader-shard-<id>`). It requires `--leader-election` and forbids `--leader-election-lease-name`.

**Never rolling-update between unsharded and sharded fleets or when changing `--total-shards`.** Different Lease names do not exclude each other and would cause concurrent applies and racing prunes. Always stop-then-start:

```bash
# 1. Scale existing controller to 0 and wait for pods to stop
kubectl -n ferriscd-system scale deployment/ferriscd --replicas=0
kubectl -n ferriscd-system wait --for=delete pod \
  -l app.kubernetes.io/name=ferriscd,app.kubernetes.io/component=server --timeout=60s

# 2. Check / clear stale Leases before starting the new topology
kubectl -n ferriscd-system get leases

# 3. Deploy the new sharded StatefulSet/releases with identical --total-shards, then verify
kubectl -n ferriscd-system get leases
```

## Metrics, Alerts, Tracing & Events

Prometheus metrics are served on an isolated port (`:9090/metrics`):

```bash
kubectl -n ferriscd-system port-forward svc/ferriscd 9090:9090 &
curl -sS http://127.0.0.1:9090/metrics | grep '^ferriscd_'
```

Recommended alert rules:

```yaml
groups:
  - name: ferriscd.rules
    rules:
      - alert: FerrisCDTerminalReconcileErrors
        expr: increase(ferriscd_reconcile_total{result="terminal"}[10m]) > 0
        for: 2m
        labels: { severity: warning }
        annotations:
          summary: "Terminal reconcile failure (invalid spec, policy violation, or bad credentials)"
      - alert: FerrisCDHighRetryableErrorRate
        expr: rate(ferriscd_reconcile_total{result="retryable"}[5m]) > 0.1
        for: 5m
        labels: { severity: warning }
        annotations:
          summary: "Sustained retryable reconcile errors (Git outage, API 429/503, or network fault)"
      - alert: FerrisCDApplicationDegraded
        expr: ferriscd_app_health_status{status="Degraded"} == 1
        for: 5m
        labels: { severity: critical }
        annotations:
          summary: "Application {{ $labels.app_namespace }}/{{ $labels.app_name }} is Degraded"
      - alert: FerrisCDApplicationOutOfSyncStuck
        expr: ferriscd_app_sync_status{status="OutOfSync"} == 1
        for: 15m
        labels: { severity: warning }
        annotations:
          summary: "Application {{ $labels.app_namespace }}/{{ $labels.app_name }} OutOfSync > 15m"
      - alert: FerrisCDHighReconcileLatency
        expr: |
          histogram_quantile(0.95,
            sum by (le) (rate(ferriscd_reconcile_duration_seconds_bucket{result="success"}[5m]))
          ) > 5
        for: 10m
        labels: { severity: warning }
        annotations:
          summary: "p95 successful reconcile latency exceeds 5s"
```

- **OTLP tracing:** Enable with `--set telemetry.otlpEndpoint=http://otel-collector.monitoring:4318 --set telemetry.serviceName=ferriscd-controller` on `helm upgrade --reuse-values`.
- **Kubernetes Events:** Run `kubectl -n ferriscd-system describe application <app-name>` (`Normal SyncSucceeded`, `Normal ResourcePruned`, `Warning SyncFailed`). Identical consecutive warnings deduplicate for 5 minutes and reset immediately on `SyncSucceeded`.

## AuthN, Live RBAC & Webhooks

### `401 Unauthorized` (`TokenReview`)

1. Mint a fresh projected token (`kubectl -n ferriscd-system create token <sa> --duration=1h > /tmp/token && chmod 0600 /tmp/token && ferriscd login <url> --token-file /tmp/token && rm -f /tmp/token`).
2. Verify the controller can call `TokenReview`:
   ```bash
   kubectl auth can-i create tokenreviews.authentication.k8s.io \
     --as=system:serviceaccount:ferriscd-system:ferriscd
   ```
3. Check logs for the one-way token fingerprint (raw tokens are never logged):
   `kubectl -n ferriscd-system logs deploy/ferriscd --tail=100 | grep -i -E 'auth|tokenreview'`

### `403 Forbidden` / `404 Not Found` (`ferriscd-rbac-cm`)

`ConfigMap/ferriscd-rbac-cm` (`policy.yaml`) hot-reloads in ≤ 2s without restarting pods:

- **Valid update:** swaps atomically (`ferriscd_rbac_reload_total{outcome="ok"}`).
- **Malformed edit:** retains the last good policy and increments `outcome="error"` (watch blips track separately on `ferriscd_rbac_watch_errors_total`).
- **Deleted ConfigMap:** fails closed to `rules: []` (`outcome="deleted"`).
- **Visibility rule:** callers with zero grants on a project receive `404` (never leaking app existence); read-only callers receive `403` on `sync`/`rollback`.

```bash
kubectl -n ferriscd-system get configmap ferriscd-rbac-cm -o jsonpath='{.data.policy\.yaml}{"\n"}'
```

Example `policy.yaml`:

```yaml
rules:
  - subject: { kind: group, name: platform-admins }
    project: "*"
    actions: [admin]
  - subject: { kind: user, name: system:serviceaccount:ferriscd-system:ci }
    project: default
    actions: [get, diff, sync]
```

### GitHub & GitLab Webhooks

Webhooks (`/api/v1/webhooks/{github,gitlab}`) authenticate via `FERRISCD_GITHUB_WEBHOOK_SECRET` / `FERRISCD_GITLAB_WEBHOOK_TOKEN` (`webhooks.existingSecret`).

| Status | Cause | Fix |
|---|---|---|
| `422` | Secret env var unset | Create Secret in `ferriscd-system` and set `webhooks.existingSecret`. |
| `401` | Signature/token mismatch | Verify secret parity and ensure proxies do not alter the raw body. |
| `413` | Body > `1 MiB` | Subscribe only to `push` events. |
| `200 duplicate` | Replayed `X-GitHub-Delivery` (15m / 10k cache) | Expected replay protection; use a fresh delivery ID. |
| `200 ignored` | No app matched repo URL + branch/tag | Check `spec.source.git.{repoURL,targetRevision}`. |

## Disaster Recovery (`ferriscd backup`)

`ferriscd backup export` creates a deterministic, **secret-free** YAML bundle (`ferriscd.io/backup/v1`, SHA-256 integrity digest, capped at 8 MiB / 1,000 items) containing:

- `ConfigMap`s (`ferriscd-rbac-cm`, `ferriscd-notifications-cm`, `ferriscd-policies-cm`, `ferriscd-metrics-providers-cm`), `AppProject`s, `ApplicationSet`s, and non-generated `Application`s (in dependency order).
- **Secret stubs** (names, `ferriscd.io/*` labels, and key names—never values) for `ferriscd.io/secret-type={repository,cluster,oidc,notifications}` in `--control-plane-namespace`.

`ApplicationSet`-generated `Application`s and terminating objects are intentionally excluded (regenerated on restore). Secrets mounted via env vars (`webhooks.existingSecret`) are restored via Helm values or your secret store.

### Export

```bash
# Full export (writes atomically with mode 0600; refuses symlinks)
ferriscd backup export --output ferriscd-dr-$(date -u +%Y%m%dT%H%M%SZ).yaml

# Single namespace (useful for fleets > 1,000 items)
ferriscd backup export --namespace payments --control-plane-namespace ferriscd-system \
  --output payments-dr.yaml

# Pin timestamp for clean Git diffs in a DR repo
stamp=$(yq -r '.exportedAt' ferriscd-dr.yaml)
ferriscd backup export --exported-at "$stamp" --output ferriscd-dr.yaml
```

Use `--skip-secret-inventory` if your exporting identity cannot list Secrets in `--control-plane-namespace`. Encrypt/sign bundles out of band (`age`, `cosign sign-blob`, or `git-crypt`) if storing externally.

### Restore & DR Drill

```bash
# 1. Pre-flight + SSA dry-run (checks namespaces, DNS-1123 names, and secret stubs)
ferriscd backup restore ferriscd-dr.yaml --dry-run

# 2. Apply idempotently under field manager `ferriscd-backup` (force: false)
ferriscd backup restore ferriscd-dr.yaml
```

- `--on-conflict=abort` (default) stops on the first `409`; `--on-conflict=skip` logs and continues. Restore never forces (`force: false`).
- Missing namespaces fail pre-flight. Missing Secret stubs fail pre-flight unless `--allow-missing-secrets` is passed (which warns for each missing Secret so you can recreate them from your secret store).
- For a quarterly drill on a disposable `kind` cluster: install CRDs → create `ferriscd-system` → run `--dry-run` then restore → recreate Secrets → start FerrisCD → verify `ferriscd app list`.

## Zero-Downtime Major Upgrade (`v1.0` → `v2.0`)

```mermaid
flowchart LR
    B["1. Export DR Backup"] --> C["2. SSA Apply v2.0 CRDs"]
    C --> W["3. Wait Established"]
    W --> H["4. helm upgrade (RollingUpdate)"]
    H --> R["5. /readyz Gate (503 -> 200)"]
    R --> V["6. Verify 0 Restarts & UIDs"]
```

All `v2.0` CRD changes are additive (verified by `schema_compat.rs` against frozen `v1.0` fixtures). Always apply CRDs **before** upgrading the control-plane image:

```bash
# 1. Snapshot pre-upgrade state
ferriscd backup export --output pre-v2.0-$(date -u +%Y%m%dT%H%M%SZ).yaml
ferriscd app list --output table

# 2. Apply v2.0 CRDs via Server-Side Apply
kubectl diff --server-side -f deploy/crds/
kubectl apply --server-side -f deploy/crds/
kubectl wait --for=condition=Established --timeout=60s \
  crd/applications.ferriscd.io crd/appprojects.ferriscd.io crd/applicationsets.ferriscd.io

# 3. Roll out v2.0 (new pod stays 503 on /readyz until watches, clusters, and RBAC finish InitDone)
helm upgrade ferriscd deploy/helm/ferriscd -n ferriscd-system \
  -f deploy/helm/ferriscd/values-ha.yaml \
  --set image.tag=v2.0.0 --set web.image.tag=v2.0.0
kubectl -n ferriscd-system rollout status deployment/ferriscd --timeout=300s

# 4. Verify zero disruption (pod UIDs unchanged, restartCount=0, apps Synced/Healthy)
ferriscd app list --output table
kubectl -n <app-namespace> get pods -o custom-columns=\
  NAME:.metadata.name,UID:.metadata.uid,RESTARTS:.status.containerStatuses[0].restartCount
```

> Note: Automated live tests (`tests/integration/v2_0_upgrade_soak.rs`) verify the CRD + controller rollout sequence directly on `kind`; rehearse the full Helm chart upgrade on staging before production.

**Rollback if needed:** Run `helm rollback ferriscd -n ferriscd-system`. Keep the `v2.0` CRDs in place—all new fields are optional and ignored by `v1.0`. Do not delete `Application` CRs (their `tracking-id` preserves workload ownership); restore from `pre-v2.0-*.yaml` if the control plane objects themselves need recovery.
