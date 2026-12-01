//! The wired sync pipeline: `Application` -> Git -> manifests -> scope -> live state ->
//! SSA `dryRun=All` diff -> sync decision -> [`SyncPlan`] -> [`SyncExecutor`] -> crash-safe
//! inventory -> `/status`.
//!
//! Phase 07 replaced the `v0.2` "apply everything on every pass" loop with a diff-gated one: the
//! pipeline classifies the whole bundle with a Server-Side Apply dry-run (T07.1–T07.3) and asks
//! [`ferriscd_engine::diff::should_sync`] whether this reconcile may apply anything (T07.4).
//! Phase 08 turns that verdict into an explicit [`SyncPlan`] (T08.2) and executes it with
//! [`SyncExecutor`] (T08.3–T08.5) instead of looping over the desired set here.
//!
//! | Concern | Here |
//! |---|---|
//! | Drift detection | `crate::dry_run` (SSA `dryRun=All`, `ignoreDifferences` honoured) |
//! | Sync decision gate | `ferriscd_engine::diff::should_sync` (`automated`, `selfHeal`, source change, manual operation) |
//! | What may be mutated | `ferriscd_engine::sync::SyncPlan` (pure: order, rails, skip reasons) |
//! | How it is mutated | [`SyncExecutor`]: SSA apply, `Replace` (delete → `404` → apply), ownership-verified prune, CRD `Established` wait + discovery refresh |
//! | Force / takeover | SSA defaults to no force; named managers permit one selective retry, or `serverSideForce` explicitly forces from the first attempt |
//! | Prune | `automated.prune` + the gate; `OwnedBySelf` only, re-verified immediately before `Delete`; `CRD`/`Namespace` need `pruneCRDs`/`pruneNamespaces`; exact reverse apply order (T08.5) |
//! | CRD `Established` wait | bounded poll + `DiscoveryCache::invalidate_and_refresh()` before the CRs, so a CRD + CR pair lands on the **first** sync (T08.3) |
//! | `createNamespace: true` | `SyncPlan::pre_create_namespace`: the namespace is SSA-applied (unstamped, so never prunable) before the first step |
//! | Rendering | `spec.source.renderer` via the Phase 11 `RenderPipeline` (auto-detected plain/YAML, Kustomize, or Helm; one parse+normalize funnel; tier-sorted; cached per render tuple) |
//! | Waves | `ferriscd_engine::graph::waves`: the permanent set grouped by `ferriscd.io/sync-wave`, applied one wave per pass, gated on the wave being `Healthy` (`T10.2`) |
//! | Hooks | `crate::hooks`: created with `Api::create` (so `generateName` works), tracked in `status.operationState.activeHooks`, reaped by their delete policy, never in `status.inventory` (`T10.3`/`T10.4`) |
//! | Operation state | `ferriscd_engine::sync::SyncMachine`: `PreSync` -> `Sync(wave)` -> `PostSync` -> `Succeeded`, persisted before the requeue, 5 s while waiting, 10 min timeouts (`T10.1`) |
//! | Metric gates | `crate::metric_gate` (`T20.3`): `spec.syncPolicy.metricGates[]` holds promotion **off** a converged wave until one bounded Prometheus query per pass has satisfied `successCondition` `count` times. Progress lives in `status.operationState.metricGate`, so a restart resumes the bake; a breach aborts the operation (`Pause`) or re-enters the `T10.5` rollback path (`Rollback`) |
//! | History & rollback | `ferriscd_engine::sync::history`: bounded `status.history`, and `{"rollback":{"id":N}}` pinned before the diff gate with automation disabled (`T10.5`) |
//! | Tenancy policy | `ferriscd_engine::policy::AppProjectPolicy`: the referenced `AppProject` is read from the control-plane namespace and enforced **before** the repository is resolved, then re-checked on **every** rendered resource after scope normalization (`T12.1`) |
//! | Application namespaces | `--application-namespaces` widens the watch (`T12.2`), and a tenant `Application` is refused unless its project lists its namespace and it names its own authorized `serviceAccountName` |
//! | Impersonation | `crate::impersonation` (`T12.3`): an `Application` with `spec.serviceAccountName` deploys as that ServiceAccount in `spec.destination.namespace` — live reads, `dryRun=All` diffs, applies, deletes/hooks and the cascade cleanup all run as it — while the `Application`'s own `/status` and finalizer stay with the controller |
//! | Destination clusters | `crate::cluster_manager` (`T13.1`): `in-cluster` uses the controller's own seams, any other name resolves through the `ClusterManager` registry, and **every** workload call of the pass (live reads, `dryRun=All` diffs, applies, deletes, hooks, prune, cascade) runs over that cluster's client and discovery — while the `Application`'s `/status` and finalizer stay on the control plane |
//! | Git credentials | `ferriscd.io/secret-type=repository` Secrets in the control-plane namespace (`T12.4`): exact URL or longest-prefix match, one scoped label-filtered list per resolve, no match is anonymous |
//! | Health | evaluated from the pass-level live read on **every** pass (including a `Skip`), into `status.health` + `status.resources`, and it is what the wave gate waits on (`T09.5`, `T10.2`) |
//!
//! Blocking work never runs on a Tokio worker: manifest file I/O and YAML parsing run in
//! `tokio::task::spawn_blocking` here, and the repo/git layer does the same internally. Every
//! Kubernetes call — the live GETs, the `dryRun=All` PATCHes and the real applies — is a plain
//! async `kube` request. The diff *comparison* itself is CPU-only engine code over the payloads
//! the API server returned, so it never blocks a worker on a syscall either.
//!
//! A resource whose namespace is created *by this bundle's* `Namespace` manifest is deferred to
//! the next pass (`DeferredPendingNamespace`): the namespace has to exist before anything can be
//! applied into it, and the requeue is the documented "not an error" path
//! ([`PENDING_REQUEUE`]). `syncOptions.createNamespace` removes that wait by creating the
//! namespace up front.
//!
//! Three safety properties are non-negotiable and implemented here:
//!
//! * **Ownership is verified before any mutation** (the `T06.4` trap guard, trap T10). Every
//!   desired key whose live object carries a *foreign* `ferriscd.io/tracking-id` fails the
//!   reconcile **before** a single `Patch` is issued — before the dry-run pass too — so two
//!   `Application`s pointing at the same manifest can never fight over (or prune) each other's
//!   workloads. The failure is terminal (retrying cannot help) and still reports
//!   `status.sync.status = OutOfSync`. Prunes and `Replace`s re-verify the same marker
//!   immediately before their `Delete`.
//! * **Nothing is applied without proof it is needed.** The dry-run diff decides; a `Skip` from
//!   [`should_sync`] issues **zero** mutating `Patch` calls, and a second reconcile of an
//!   already-synced `Application` converges to exactly that (the assertion the T07.5 live test
//!   makes against a real API server).
//! * **The inventory is crash-safe.** It is only ever `next_inventory(prev, confirmed,
//!   pruned_ok)`, and a mid-sync failure still persists the partial inventory
//!   ([`ReconcileError::PartialSync`] / [`ReconcileError::SyncConflict`]), so a create that
//!   already succeeded can never become an untracked orphan (finding C1).
//! * **A wave is only done when it is `Healthy`** (`T10.2`). A pass applies **one** wave per
//!   requeue and never sleeps waiting for it: the phase (`Sync(wave -1)`, …) lives in
//!   `status.operationState`, which is patched *before* the requeue, so a controller restart resumes
//!   where it stopped. A wave that carries a `CustomResourceDefinition` refreshes discovery before
//!   the next wave (`WavePlan::contains_crd`), which is the `T08.3` rule lifted to the wave boundary.
//! * **A hook is never desired state** (`T10.3`). Hooks are partitioned out before anything is
//!   stamped, planned, diffed or inventoried; they are created with `Api::create` and tracked in
//!   `status.operationState.activeHooks` by their rendered id, so a requeue observes the `Job` the
//!   previous pass created instead of running the migration again (finding H2).
//! * **A metric gate never sleeps** (`T20.3`). A gate at a wave boundary issues at most one
//!   bounded (5 s) query per pass, records `gatePhase`/`consecutiveSuccesses`/`lastCheckedAt` in
//!   `status.operationState.metricGate`, and requeues; the hold moves both timeout clocks so a bake
//!   is never mistaken for a stuck wave. The provider is named by a `ConfigMap` key, never a URL.
//! * **A remediation pass is never gated** (`T20.3` finding C1). The pass that honours a rollback —
//!   the one a *failed gate* requested, and every pass that keeps redeploying the revision the
//!   rollback warning pinned — renders a known-good revision, so its gates are inert
//!   (`PassRequest::gate_suppressed`). Sampling it would re-run the query that just failed and
//!   overwrite the request, and the remediation would never land.
//! * **A rollback is pinned, not compared** (`T10.5`). `{"rollback":{"id":N}}` is parsed before the
//!   diff gate: the pass renders the *historical* commit, removes `spec.syncPolicy.automated` and
//!   records a `Warning` condition, because a rollback `selfHeal` immediately reverts is not a
//!   rollback.
//! * **`Synced` is never reported as `Healthy`** (`T09.5` trap guard). `status.sync.status` comes
//!   from the diff, `status.health.status` from the live objects' `status` blocks; a pass that
//!   applies nothing still assesses health, and a pass that applied everything still reports
//!   `Progressing` for the objects it just created (the live read predates the write).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use ferriscd_crd::status::{
    ApplicationStatus, Condition, HealthState, OperationPhase, OperationState,
    REASON_SYNC_SUCCEEDED, ResourceStatus, RevisionHistoryEntry, SyncPhase, SyncState, SyncStatus,
};
use ferriscd_crd::{Application, SyncOptions, annotations};
use ferriscd_engine::diff::{
    DiffStatus, DiffSummary, IgnoreRuleSet, ResourceDiff, SkipReason, SyncDecision, SyncTrigger,
    SyncWindowGate, should_sync, source_spec_hash,
};
use ferriscd_engine::graph::sort_keys_prune_order;
use ferriscd_engine::health::{
    self, HealthConfig, HealthInput, HealthRegistry, HealthStatus, HealthSummary,
};
use ferriscd_engine::inventory::{self, Inventory, Ownership};
use ferriscd_engine::manifest::{
    self, COMPOSITE_PREFIX, DeclaredSource, DesiredResource, ManifestLoaderConfig, RenderContext,
    RenderPipeline, RendererBinaries, ResourceKey, SourceIdentity, SourceRevisions, SourceRoots,
    declared_sources,
};
use ferriscd_engine::policy::{
    AppProjectPolicy, ApplicationScope, MAX_POLICY_RULES, PolicyError, PolicyGate, PolicyGateInput,
    PolicyGateOutcome, PolicyRule, SyncWindowSet, SyncWindowTarget, SyncWindowVerdict,
};
use ferriscd_engine::repo::{
    GitSource, OciClient, OciSource, OciUrlPolicy, RepoCache, RepoCredentials, RepoUrlPolicy,
};
use ferriscd_engine::sync::{
    DEFAULT_REQUEUE_AFTER, OrphanCandidate, OrphanOwnership, PlanRequest, RollbackDecision,
    RollbackError, StepAction, SyncMachine, SyncPlan, SyncStep, parse_rollback_request,
    plan_rollback, record_operation_success, recorded_revisions,
};
use futures::future::BoxFuture;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
use kube::ResourceExt;
use kube::api::{Api, ApiResource, DeleteParams, DynamicObject, Patch, PatchParams, PostParams};
use tracing::{Instrument as _, warn};

use crate::cluster_manager::{ClusterError, ClusterSource, ClusterTarget};
use crate::controller::FailureClass;
use crate::credentials::CredentialSource;
use crate::discovery::DiscoveryCache;
use crate::dry_run::{DryRunApi, DryRunEvaluator};
use crate::hooks::{self, HookCluster, HookRun};
use crate::impersonation::{
    ClusterAccess, ClusterIdentity, Impersonation, ImpersonationError, ImpersonationSource,
};
use crate::live_state::{
    ClusterStateReader, LiveObjectSource, LiveState, LiveStateMap, TrackingOwner, plan_fetch,
};
use crate::project::{ProjectSource, ProjectStatusSink, sync_window_condition};
use crate::prune::{OwnershipVerifiedPruner, PruneResult};
use crate::reconcile::{
    ApplyOutcome, CleanupMode, CleanupOutcome, DiffPreview, PolicyGateRefusal, REASON_PENDING,
    REASON_SYNC_SKIPPED, REASON_SYNC_WINDOW_ACTIVE, ReconcileError, SyncPipeline, now,
};
use crate::scope::{self, InBundleCrd};
use crate::sync_executor::{
    ActionFailure, ExecutionPolicy, ExecutionReport, LiveCrdStatusReader, SyncExecutor,
};
use crate::waves::{self, BundleWaves};

/// Requeue delay while any resource is pending on a `CustomResourceDefinition` or namespace.
///
/// A pending resource is not an error (it is the documented `DeferredPending*` behaviour), so
/// the controller retries quickly instead of waiting for the full `spec.requeueAfterSeconds`.
pub const PENDING_REQUEUE: Duration = Duration::from_secs(10);

/// Upper bound on the requeue delay while an `Application` is `Progressing` (`T09.5`).
///
/// A rollout is expected to converge in seconds, so a settled interval of three minutes means the
/// operator (and the sync wave that waits for it, in Phase 10) waits three minutes for a `Healthy`
/// verdict that was available after ten seconds. While anything is still converging the controller
/// polls at least this often; the interval is never *longer* than the configured
/// `spec.requeueAfterSeconds` (so an operator who asked for a 3 s interval keeps it).
pub const PROGRESSING_REQUEUE: Duration = Duration::from_secs(10);

/// `Ready` reason while a multi-wave/hook operation is between requeues (`T10.2`).
///
/// A pass that dispatched one wave is neither `Synced` (later waves have not been applied yet) nor
/// idle: the operator has to be able to tell "FerrisCD is working through the waves" from "nothing
/// happened".
pub const REASON_SYNC_IN_PROGRESS: &str = "SyncInProgress";

/// The destination cluster name that means "the cluster the controller runs in".
///
/// Every other name is resolved through the [`ClusterSource`] registry (`T13.1`); this one is
/// always available and never goes through a `Secret`.
pub const IN_CLUSTER: &str = crate::cluster_manager::IN_CLUSTER;

/// Opt-in switch for syncing an **empty** desired set over a non-empty inventory.
///
/// An empty desired set (a wrong `spec.source.git.path`, an empty repository, a botched
/// template render) is indistinguishable from "the operator removed everything". Refusing it by
/// default is the only way to keep prune from deleting an entire `Application` by accident;
/// setting `FERRISCD_ALLOW_EMPTY_DESIRED=1` (or `true`) restores the literal GitOps behaviour.
pub const ALLOW_EMPTY_DESIRED_ENV: &str = "FERRISCD_ALLOW_EMPTY_DESIRED";

/// How many invalid `ignoreDifferences` pointers are logged individually per reconcile.
///
/// The rule set is compiled on every pass, so an `Application` with thousands of typos must not
/// turn each reconcile into thousands of log lines. The full count still reaches
/// `Application.status` through the `Ready` message.
pub const MAX_LOGGED_INVALID_POINTERS: usize = 8;

/// What the `Ready` condition message reports.
#[derive(Clone, Debug, Default)]
struct SyncCounts {
    /// Resources in the desired set.
    desired: usize,
    /// Resources whose SSA apply was confirmed.
    applied: usize,
    /// Orphans whose delete (or absence) was confirmed.
    pruned: usize,
    /// Orphans left in place: not verifiably ours, still deferred, or protected by a rail.
    retained_orphans: usize,
    /// Resources deferred on a `CustomResourceDefinition` or a `Namespace`.
    pending: usize,
    /// `ignoreDifferences` pointers that are not valid RFC 6901 and were therefore ignored
    /// (finding H1).
    invalid_ignore_pointers: usize,
    /// Whether `spec.syncPolicy.automated.prune` is enabled.
    ///
    /// It decides how a retained orphan is reported: with pruning enabled an orphan still means
    /// "a prune is due" (`OutOfSync`), with pruning disabled it can never be deleted, so it must
    /// not pin the status (finding H2).
    prune_enabled: bool,
    /// The aggregated health verdict of this pass (`T09.5`).
    ///
    /// It only selects the requeue interval ([`plan_requeue`]): a `Progressing` `Application` is
    /// polled every [`PROGRESSING_REQUEUE`] instead of every `spec.requeueAfterSeconds`. It never
    /// touches `status.sync.status` — synced and healthy are different questions.
    health: HealthStatus,
    /// Whether this pass completed the sync and may therefore claim `Synced`.
    ///
    /// A pass that dispatched one wave of a multi-wave rollout applied everything it was asked to,
    /// but it is **not** a finished sync: the remaining waves have not been applied yet.
    settled: bool,
    /// The step an in-flight operation is waiting on (`Sync(wave 0)`, `PreSync`, …).
    phase: Option<String>,
    /// The state machine's requeue hint, which wins over the adaptive interval.
    requeue: Option<Duration>,
}

/// One Server-Side Apply call.
#[derive(Debug)]
pub struct ApplyRequest<'a> {
    /// The desired resource (already normalized, scoped and tracking-id stamped).
    pub resource: &'a DesiredResource,
    /// Discovered resource (carries the real plural name and served version).
    pub api_resource: &'a ApiResource,
    /// Namespace for a namespaced resource; `None` for a cluster-scoped one.
    pub namespace: Option<&'a str>,
    /// `force` for the apply patch. `v0.2` always passes `false`.
    pub force: bool,
}

/// One delete call.
#[derive(Debug)]
pub struct DeleteRequest<'a> {
    /// Version-agnostic identity of the object to delete.
    pub key: &'a ResourceKey,
    /// Discovered resource of the object's kind.
    pub api_resource: &'a ApiResource,
    /// Namespace for a namespaced resource; `None` for a cluster-scoped one.
    pub namespace: Option<&'a str>,
}

/// Whether a delete confirmed that the object is gone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeleteOutcome {
    /// The API server accepted the delete.
    Deleted,
    /// The object was already absent (`404`/`410`), which counts as a confirmed prune.
    AlreadyGone,
}

/// One imperative create of a lifecycle hook (`T10.3`).
#[derive(Debug)]
pub struct CreateRequest<'a> {
    /// The hook's rendered object (it is never part of the desired state).
    pub resource: &'a DesiredResource,
    /// Discovered resource of the hook's kind.
    pub api_resource: &'a ApiResource,
    /// Namespace for a namespaced hook; `None` for a cluster-scoped one.
    pub namespace: Option<&'a str>,
}

/// One JSON merge patch on the `Application`'s **own** object (`T10.5`).
///
/// A rollback mutates `spec.syncPolicy.automated` and consumes the `ferriscd.io/operation`
/// annotation, neither of which is part of the `/status` subresource. Both go through this narrow,
/// typed seam so a test can assert exactly which patch a pass issued without an API server.
#[derive(Debug)]
pub struct ApplicationPatch<'a> {
    /// Namespace of the `Application`.
    pub namespace: &'a str,
    /// Name of the `Application`.
    pub name: &'a str,
    /// Merge-patch body (never contains a manifest, never a secret).
    pub patch: serde_json::Value,
}

/// Cluster mutation seam, so the pipeline is testable without an API server.
pub trait Applier: Send + Sync + 'static {
    /// Server-Side Applies one desired resource.
    fn apply<'a>(
        &'a self,
        request: ApplyRequest<'a>,
    ) -> BoxFuture<'a, Result<DynamicObject, ReconcileError>>;

    /// Deletes one previously managed resource.
    fn delete<'a>(
        &'a self,
        request: DeleteRequest<'a>,
    ) -> BoxFuture<'a, Result<DeleteOutcome, ReconcileError>>;

    /// Creates one lifecycle hook (`Api::create`, so `metadata.generateName` is honoured).
    ///
    /// Default: a terminal error. A hook is never applied as desired state, so a cluster seam that
    /// only knows how to patch cannot run one, and silently doing nothing would report a
    /// `PreSync` migration as done.
    fn create<'a>(
        &'a self,
        _request: CreateRequest<'a>,
    ) -> BoxFuture<'a, Result<DynamicObject, ReconcileError>> {
        Box::pin(async {
            Err(ReconcileError::Invalid {
                message: "this cluster seam cannot create lifecycle hooks (Api::create is \
                          required for generateName hooks)"
                    .to_owned(),
            })
        })
    }

    /// Patches the `Application`'s own object (`spec`/`metadata`, never `/status`).
    ///
    /// Deliberately **not** impersonated (`T12.3`): the object is the tenant's `Application` CR,
    /// which the tenant's ServiceAccount typically cannot write, and the controller must always be
    /// able to record a rollback (`T10.5`) even when the destination is unavailable.
    fn patch_application<'a>(
        &'a self,
        _request: ApplicationPatch<'a>,
    ) -> BoxFuture<'a, Result<(), ReconcileError>> {
        Box::pin(async {
            Err(ReconcileError::Invalid {
                message: "this cluster seam cannot patch the Application spec/metadata".to_owned(),
            })
        })
    }
}

/// [`Applier`] backed by dynamic `Api` clients.
#[derive(Clone)]
pub struct DynamicApiApplier {
    client: kube::Client,
    field_manager: String,
}

impl std::fmt::Debug for DynamicApiApplier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DynamicApiApplier")
            .field("field_manager", &self.field_manager)
            .finish_non_exhaustive()
    }
}

impl DynamicApiApplier {
    /// Builds an applier that always applies with the FerrisCD field manager.
    #[must_use]
    pub fn new(client: kube::Client) -> Self {
        Self {
            client,
            field_manager: Self::field_manager(),
        }
    }

    /// The field manager every apply uses (trap T5: one stable manager, never `client-side`).
    ///
    /// Split out of [`Self::new`] so tests can prove the construction path without a cluster:
    /// it must be [`ferriscd_engine::default_field_manager`], never a literal.
    #[must_use]
    fn field_manager() -> String {
        ferriscd_engine::default_field_manager().to_owned()
    }
}

/// Builds the `PatchParams` of one Server-Side Apply patch.
///
/// `force` is the trap T5 lever: `true` silently steals fields an HPA or another controller
/// owns. `v0.2` pins it to `false`, so a `409` stays visible instead of being resolved by
/// clobbering.
fn apply_patch_params(field_manager: &str, force: bool) -> PatchParams {
    let mut params = PatchParams::apply(field_manager);
    params.force = force;
    params
}

impl Applier for DynamicApiApplier {
    fn apply<'a>(
        &'a self,
        request: ApplyRequest<'a>,
    ) -> BoxFuture<'a, Result<DynamicObject, ReconcileError>> {
        let client = self.client.clone();
        let field_manager = self.field_manager.clone();
        Box::pin(async move {
            let name = request.resource.key.name.clone();
            let resource = request.resource.key.canonical();
            let api: Api<DynamicObject> =
                dynamic_api(&client, request.api_resource, request.namespace);
            // Strip `.status` (and be idempotent if the caller already did).
            let body = apply_body(&request.resource.object);

            let params = apply_patch_params(&field_manager, request.force);

            api.patch(&name, &params, &Patch::Apply(&body))
                .await
                .map_err(|source| ReconcileError::Apply { resource, source })
        })
    }

    fn delete<'a>(
        &'a self,
        request: DeleteRequest<'a>,
    ) -> BoxFuture<'a, Result<DeleteOutcome, ReconcileError>> {
        let client = self.client.clone();
        Box::pin(async move {
            let resource = request.key.canonical();
            let api: Api<DynamicObject> =
                dynamic_api(&client, request.api_resource, request.namespace);
            // `background()` (finding H1): the API server owns garbage collection, so a
            // finalizer can never block this worker while the object drains.
            match api
                .delete(&request.key.name, &DeleteParams::background())
                .await
            {
                Ok(_) => Ok(DeleteOutcome::Deleted),
                Err(err) if is_absent(&err) => Ok(DeleteOutcome::AlreadyGone),
                Err(source) => Err(ReconcileError::Delete { resource, source }),
            }
        })
    }

    /// Creates a hook with `Api::create`, which is the *only* way `metadata.generateName` works.
    ///
    /// A `PreSync` migration must not be Server-Side Applied: SSA needs a name, so a
    /// `generateName: migrate-` Job would either be rejected or (worse) overwrite the previous
    /// run of a hook that has the same explicit name (finding H2).
    fn create<'a>(
        &'a self,
        request: CreateRequest<'a>,
    ) -> BoxFuture<'a, Result<DynamicObject, ReconcileError>> {
        let client = self.client.clone();
        Box::pin(async move {
            let resource = request.resource.key.canonical();
            let api: Api<DynamicObject> =
                dynamic_api(&client, request.api_resource, request.namespace);
            let body = apply_body(&request.resource.object);
            api.create(&PostParams::default(), &body)
                .await
                .map_err(|source| ReconcileError::Apply { resource, source })
        })
    }

    fn patch_application<'a>(
        &'a self,
        request: ApplicationPatch<'a>,
    ) -> BoxFuture<'a, Result<(), ReconcileError>> {
        let client = self.client.clone();
        Box::pin(async move {
            let api: Api<Application> = Api::namespaced(client, request.namespace);
            api.patch(
                request.name,
                &PatchParams::default(),
                &Patch::Merge(&request.patch),
            )
            .await?;
            Ok(())
        })
    }
}

/// Builds the dynamic `Api` for `api_resource`, namespaced when `namespace` is set.
fn dynamic_api(
    client: &kube::Client,
    api_resource: &ApiResource,
    namespace: Option<&str>,
) -> Api<DynamicObject> {
    match namespace {
        Some(namespace) => Api::namespaced_with(client.clone(), namespace, api_resource),
        None => Api::all_with(client.clone(), api_resource),
    }
}

/// Returns whether `err` means "the object is not there" (`404`/`410`).
fn is_absent(err: &kube::Error) -> bool {
    matches!(err, kube::Error::Api(status) if status.code == 404 || status.code == 410)
}

/// Returns a copy of `object` with the top-level `status` field removed.
///
/// `manifest::normalize` strips it too; doing it again immediately before the apply keeps the
/// SSA safety default intact even if a caller hands the applier an unnormalized object.
#[must_use]
pub fn apply_body(object: &DynamicObject) -> DynamicObject {
    let mut body = object.clone();
    if let Some(map) = body.data.as_object_mut() {
        map.remove("status");
    }
    body
}

/// Everything one pass needs once the diff gate has decided (`T08.2`, `T10.2`).
struct PassRequest<'a> {
    app: &'a Application,
    /// The cluster access this pass acts through (`T12.3`): the pipeline's own seams for a
    /// controller-identity `Application`, the pooled impersonated client for a tenant one.
    access: ClusterAccess,
    /// The destination cluster's discovery cache (`T13.1`): a remote cluster's API surface is not
    /// the control plane's, so nothing in the pass may fall back to it.
    discovery: &'a DiscoveryCache,
    owner: &'a TrackingOwner,
    revision: &'a str,
    /// The per-source list `revision` is the composite digest of (`T20.1`).
    ///
    /// Empty for a `v1.0` `spec.source` `Application`. A failure raised inside the pass still carries
    /// it, so the identity a failed pass reports and the per-source rows shown beside it always
    /// describe the same deployment.
    revisions: &'a [String],
    bundle: &'a BundleWaves,
    live: &'a LiveStateMap,
    statuses: &'a BTreeMap<ResourceKey, DiffStatus>,
    deferred: &'a BTreeSet<ResourceKey>,
    orphans: &'a [OrphanCandidate],
    options: &'a SyncOptions,
    decision: SyncDecision,
    /// The sync-window verdict behind `decision` (`T17.4`): a `Skip` pass applies and prunes
    /// nothing, and a paused operation requeues for the window boundary.
    window: &'a SyncWindowVerdict,
    /// `T20.3`: the metric gates declared by `spec.syncPolicy.metricGates` (empty when none).
    ///
    /// Carried on the request so the pass-local boundary check cannot disagree with what the diff
    /// gate ran against: `prepare_pass` validated them and refused an unwired pipeline already.
    gates: &'a [ferriscd_crd::MetricGate],
    /// `T20.3` finding C1: this pass is a **remediation**, so no gate may hold it.
    ///
    /// A pass that renders a pinned revision — the first pass of a `{"rollback":{"id":N}}` request
    /// and every pass after it while the rollback's `warning` pin stands — is deploying a *known
    /// good* revision, not promoting this revision forward. Sampling a gate on it would re-run the
    /// same query against the same dashboard that just failed, fail again, and overwrite the
    /// `ferriscd.io/operation` request the rollback path is trying to honour: the remediation never
    /// lands and the controller oscillates between the two revisions forever. It is the same rule as
    /// "a failing wave is never gated", one level up.
    gate_suppressed: bool,
    prune_enabled: bool,
    prev_inventory: &'a Inventory,
    now: &'a Time,
}

/// What one pass executed, aggregated over the plans it ran (one per wave, plus the prune step).
#[derive(Debug, Default)]
struct PassExecution {
    /// One report per executed plan, in execution order.
    reports: Vec<ExecutionReport>,
    /// Mutating applies issued outside a `SyncPlan` report (e.g. `createNamespace` before `PreSync`).
    extra_apply_calls: usize,
    /// Orphans deliberately kept (planner `Skip`s and deletes the pruner declined).
    retained: usize,
    /// The `status.operationState` to persist (`None` = leave it untouched).
    operation: Option<OperationState>,
    /// Whether this pass completed the sync, i.e. may claim `Synced` and advance `lastSynced*`.
    settled: bool,
    /// The state machine's requeue hint while an operation is in flight.
    requeue: Option<Duration>,
}

impl PassExecution {
    /// Everything the pass confirmed (applies plus diff-verified live state).
    fn confirmed(&self) -> Inventory {
        let mut confirmed = Inventory::new();
        for report in &self.reports {
            for (key, entry) in report.confirmed() {
                confirmed.entry(key).or_insert(entry);
            }
        }
        confirmed
    }

    /// How many resources this pass actually wrote.
    fn applied(&self) -> usize {
        self.reports
            .iter()
            .map(|report| report.applied_ok.len())
            .sum()
    }

    /// Every confirmed prune.
    fn pruned_ok(&self) -> Vec<ResourceKey> {
        self.reports
            .iter()
            .flat_map(|report| report.pruned_ok.iter().cloned())
            .collect()
    }

    /// Everything still to do (deferred on a CRD/namespace).
    fn pending(&self) -> BTreeSet<ResourceKey> {
        let mut pending = BTreeSet::new();
        for report in &self.reports {
            pending.extend(report.pending.iter().cloned());
        }
        pending
    }

    /// How many mutating Server-Side Apply calls the pass issued.
    fn apply_calls(&self) -> usize {
        self.extra_apply_calls
            + self
                .reports
                .iter()
                .map(|report| report.apply_calls)
                .sum::<usize>()
    }

    /// The first failure, in execution order.
    fn first_failure(&self) -> Option<&ActionFailure> {
        self.reports.iter().find_map(ExecutionReport::first_failure)
    }
}

/// A rollback this pass must honour (`T10.5`).
struct RollbackRequested {
    decision: RollbackDecision,
    /// Whether `spec.syncPolicy.automated` still has to be cleared for the pin to hold.
    ///
    /// The write is **deferred** until the policy gate has accepted the bundle (finding M6): a
    /// rollback whose historical manifests violate a policy must leave `spec` exactly as the
    /// operator wrote it, instead of disabling automation for a pass that never applies anything.
    spec_patch_required: bool,
}

/// Whether a prepared pass may write to the cluster (`T14.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PassMode {
    /// A full reconcile: applies, prunes, `/status` patches, and the documented rollback spec edit.
    Apply,
    /// A read-only preview (`SyncPipeline::diff`): **nothing** may be written, so a rollback keeps
    /// its revision pin but does not clear `spec.syncPolicy.automated` here — that write belongs to
    /// the reconcile that actually redeploys the pin.
    Preview,
}

/// What the OCI fetch half of a pass produced (`T18.4`).
///
/// Either the render cache already holds the digest's bundle (so nothing was fetched), or the
/// artifact was materialized and still has to be rendered. The distinction is what makes the
/// "cached digest hits execute zero registry fetches and zero renderer subprocesses" criterion
/// observable from a test rather than inferred from timings.
enum OciFetch {
    /// The digest was already rendered: no registry request beyond resolution, no subprocess.
    Cached {
        digest: String,
        bundle: Arc<Vec<DesiredResource>>,
    },
    /// The artifact was fetched and extracted; it still has to go through the renderer.
    Fetched {
        digest: String,
        checkout: ferriscd_engine::repo::RepoCheckout,
    },
}

/// Everything one pass learns before it writes anything (`T14.1`).
///
/// Shared by [`InventorySyncPipeline::sync_apply`] and [`InventorySyncPipeline::diff_preview`], so
/// the API's diff and the controller's reconcile cannot diverge: both resolve policy, cluster,
/// identity, render, live state and the SSA dry-run through this one path.
struct PreparedPass {
    owner: TrackingOwner,
    access: ClusterAccess,
    /// The destination cluster (`T13.1`): its discovery cache answers every kind lookup.
    target: ClusterTarget,
    options: SyncOptions,
    prev_inventory: Inventory,
    previous_status: ApplicationStatus,
    pass_started: Time,
    rollback: Option<RollbackRequested>,
    /// The deployment identity of the pass: the resolved commit for a single source, the composite
    /// digest over every declared source for a multi-source `Application` (`T20.1`).
    revision: String,
    /// Per-source revisions in declaration order (`T20.1`); exactly one entry for a single-source
    /// `Application`.
    revisions: SourceRevisions,
    bundle: BundleWaves,
    live: LiveStateMap,
    diffs: Vec<ResourceDiff>,
    summary: DiffSummary,
    spec_hash: String,
    decision: SyncDecision,
    /// The `AppProject` sync-window verdict this pass was decided with (`T17.4`), evaluated at
    /// `pass_started` — the same instant the gate and the requeue hint use, so they cannot disagree.
    window: SyncWindowVerdict,
    statuses: BTreeMap<ResourceKey, DiffStatus>,
    orphans: Vec<OrphanCandidate>,
    deferred: BTreeSet<ResourceKey>,
    prune_enabled: bool,
    desired_inventory: Inventory,
    invalid_ignore_pointers: usize,
    /// `T20.2`: the pre-sync policy gate's verdict over the rendered bundle.
    policy_gate: PolicyGateOutcome,
    /// `T20.3`: the metric gates declared by the spec, copied once so the pass cannot re-read a
    /// different `spec` than the one it validated.
    metric_gates: Vec<ferriscd_crd::MetricGate>,
    /// `T20.3` finding C1: this pass renders a **pinned** (remediation) revision, so its gates are
    /// inert. Computed here — before anything is fetched — from the same two facts that pin the
    /// revision, so `pinned_revision` and the suppression can never disagree.
    gate_suppressed: bool,
}

/// The wired [`SyncPipeline`].
pub struct InventorySyncPipeline {
    repos: Arc<RepoCache>,
    discovery: DiscoveryCache,
    reader: ClusterStateReader,
    applier: Arc<dyn Applier>,
    dry_run: Arc<dyn DryRunApi>,
    /// Phase 11 render pipeline: `spec.source.renderer` (auto-detected by default) → raw manifests
    /// → Phase 03/04 parse + normalize → tier-sorted `DesiredResource`s, with a collision-free
    /// render cache in front of the subprocess.
    render: RenderPipeline,
    /// `kustomize`/`helm` binary overrides handed to every render context.
    renderer_binaries: RendererBinaries,
    loader: ManifestLoaderConfig,
    url_policy: RepoUrlPolicy,
    /// Phase 09 health registry: `(group, kind)` -> evaluator, unknown kinds falling back to the
    /// generic `status.conditions` heuristic.
    health: HealthRegistry,
    /// Phase 09 health tunables (`LoadBalancer` on a local cluster, spec-only CRs).
    health_config: HealthConfig,
    /// Phase 08 executor pacing (CRD `Established` wait, `Replace` delete wait).
    execution_policy: ExecutionPolicy,
    /// Phase 10 wave/hook state machine (timeouts, wave gate, requeue hint).
    machine: SyncMachine,
    /// `T12.1`: reads the `AppProject` an `Application` references. `None` is a wiring bug and
    /// refuses every sync (fail closed) — policy is never silently skipped.
    project_source: Option<Arc<dyn ProjectSource>>,
    /// `T17.4`: reports an unusable `spec.syncWindows` entry on the `AppProject` `/status`.
    project_status: Option<Arc<dyn ProjectStatusSink>>,
    /// Projects that have already produced the "`spec.syncWindows` cannot be evaluated" warning
    /// (finding M3). A permanently broken project fails closed on every single pass, so without
    /// this the same line would be repeated by every reconcile forever and bury everything else;
    /// the first occurrence stays a `warn!` (it is actionable) and the rest is `debug!`.
    ///
    /// Only project names are stored: a broken project that is fixed and broken again warns again,
    /// because the entry is removed as soon as the windows evaluate.
    invalid_window_warned: std::sync::Mutex<BTreeSet<String>>,
    /// `T12.2`: which namespaces may host `Application` objects; the safe default is the
    /// control-plane namespace only.
    application_scope: ApplicationScope,
    /// `T12.3`: how an `Application`'s `serviceAccountName` is turned into cluster access. `None`
    /// means impersonation is not wired, and an `Application` that asks for it is refused rather
    /// than silently deployed with the controller's own identity.
    impersonation: Option<Arc<dyn ImpersonationSource>>,
    /// `T12.4`: how a repository URL is turned into `RepoCredentials`. `None` — the default —
    /// clones every repository anonymously, exactly as before `T12.4`; that stays correct for
    /// public repositories, which is why a missing source is not an error (unlike a missing
    /// [`ProjectSource`], which would disable multi-tenancy).
    credentials: Option<Arc<dyn CredentialSource>>,
    /// `T13.1`: how `spec.destination.cluster` is resolved to a client and a discovery cache.
    /// `None` means only `in-cluster` is addressable, and any other name is a terminal error —
    /// never a silent fallback to the control plane, which would deploy into the wrong cluster.
    clusters: Option<Arc<dyn ClusterSource>>,
    /// `T15.1`: the Prometheus recorder, or `None` (metrics disabled). It observes the Git fetch
    /// duration and bridges the render cache's own counters — nothing else in the pipeline is
    /// instrumented, so the metric surface stays small and matching the roadmap's families.
    metrics: Option<crate::metrics::Metrics>,
    /// `T17.2`: optional compliance audit logger for `controller.impersonation` resolutions.
    audit: Option<crate::audit::AuditLogger>,
    /// `T20.2`: cluster-wide policy rules (`ConfigMap/ferriscd-policies-cm`). `None` means the
    /// cluster configures none, which leaves `AppProject.spec.policyRules[]` in force.
    policy_rule_source: Option<Arc<dyn crate::policy_rules::PolicyRuleSource>>,
    /// `T20.2`: the policy gate, held across passes so the compiled-program cache is reused.
    policy_gate: PolicyGate,
    /// `T20.3`: the admin-allowlisted Prometheus providers
    /// (`ConfigMap/ferriscd-metrics-providers-cm`), read on demand — one scoped `GET`, and only for
    /// an `Application` that actually declares a metric gate.
    ///
    /// `None` means this build cannot resolve a provider, and an `Application` that declares a gate
    /// is refused **terminally** rather than promoted without a sample (fail closed).
    metric_providers: Option<Arc<dyn crate::metric_gate::MetricProviderSource>>,
    /// `T20.3`: the bounded Prometheus query transport. `None` fails closed exactly like an
    /// unwired provider source: a gate that cannot be sampled must never be skipped.
    metric_transport: Option<Arc<dyn crate::metric_gate::MetricQueryTransport>>,
    /// `T18.1`: what ownership stamp every permanent resource receives before the diff and the
    /// apply. The default (`StampOptions::tracking_id_only`) is the `v1.0` behaviour; the opt-in
    /// `--enable-drift-watcher` adds the `ferriscd.io/managed-by` / `ferriscd.io/app-hash` label
    /// pair a label-scoped `DriftWatcher` selects on (`T18.2`).
    stamp: ferriscd_engine::inventory::StampOptions,
    /// `T18.2`: where every confirmed apply/prune records its `metadata.resourceVersion`, so the
    /// opt-in drift watcher can suppress the watch event FerrisCD's own write produces. `None`
    /// (the default) records nothing, which is exactly the pre-`v1.2` behaviour.
    self_echo: Option<Arc<crate::drift_watcher::SelfEchoCache>>,
    /// `T18.4`: the registry transport that materializes `spec.source.oci`.
    ///
    /// `None` means this build cannot fetch an artifact, and an OCI `Application` is refused
    /// **terminally** — never rendered as an empty bundle and never silently fetched from Git.
    oci: Option<Arc<dyn OciClient>>,
    /// `T18.4`: which `spec.source.oci.url` schemes that client may dial.
    ///
    /// [`OciUrlPolicy::Production`] (the default) is HTTPS-only; plaintext is reachable only through
    /// the controller's explicit local-development opt-in (`--allow-local-repos`), which a
    /// `kind`-hosted `registry:2` needs. It is enforced here *as well as* inside the client, so a
    /// pipeline with a different client cannot widen it by accident.
    oci_url_policy: OciUrlPolicy,
    /// Last `(uid, token)` of `ferriscd.io/refresh` honoured per `<namespace>/<name>`.
    ///
    /// `ferriscd.io/refresh` is never cleared from `metadata.annotations`, so remembering the
    /// `(uid, token)` pair each `Application` last refreshed with ensures a manual refresh or
    /// webhook bypasses the revision TTL cache **once** instead of disabling the cache permanently
    /// on every subsequent periodic reconcile, while a re-created `Application` with a new UID
    /// never inherits the old object's honoured token. Guarded by a single mutex so capacity
    /// checks, eviction, and insert are atomic under concurrent reconciles, and also pruned on
    /// `cleanup` and `ObjectNotFound`.
    honoured_refresh_tokens:
        std::sync::Mutex<std::collections::HashMap<String, (Option<String>, String)>>,
    mutating_applies: Arc<AtomicUsize>,
}

impl std::fmt::Debug for InventorySyncPipeline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InventorySyncPipeline")
            .field("discovery", &self.discovery)
            .field("render", &self.render)
            .field("renderer_binaries", &self.renderer_binaries)
            .field("loader", &self.loader)
            .field("url_policy", &self.url_policy)
            .field("health", &self.health)
            .field("health_config", &self.health_config)
            .field("application_scope", &self.application_scope)
            .field("impersonation", &self.impersonation.is_some())
            .field("credentials", &self.credentials.is_some())
            .field("clusters", &self.clusters.is_some())
            .field("metrics", &self.metrics.is_some())
            .field("policy_rule_source", &self.policy_rule_source.is_some())
            .field("oci", &self.oci.is_some())
            .field("oci_url_policy", &self.oci_url_policy)
            .finish_non_exhaustive()
    }
}

/// What a metric gate allowed at a wave boundary (`T20.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Promotion {
    /// Promotion may continue: the state machine's action stands.
    Continue,
    /// Promotion is held for the gate: the operation state and requeue hint are already persisted.
    Held,
}

/// Persists "the gate is holding promotion" (`T20.3`).
///
/// The operation stays `Running` on the wave it converged from, so a controller restart resumes at
/// exactly that boundary. Both timeout clocks move to `now`: a bake is not a stuck rollout (the
/// `T17.4` sync-window rule), and the wait is expressed as a requeue hint — never a `sleep`.
fn hold_promotion(
    request: &PassRequest<'_>,
    step: SyncStep,
    state: &OperationState,
    pass: &mut PassExecution,
    gate_state: ferriscd_crd::status::MetricGateState,
    requeue_after: Duration,
) {
    let mut held = state.clone();
    held.message = gate_state.message.clone().or_else(|| {
        Some(format!(
            "waiting for the metric gate after wave {} to pass",
            step.wave
        ))
    });
    held.metric_gate = Some(gate_state);
    held.phase = OperationPhase::Running;
    held.sync_phase = Some(SyncPhase::Sync);
    held.current_wave = step.wave;
    held.phase_started_at = Some(request.now.clone());
    held.started_at = request.now.clone();
    held.finished_at = None;
    pass.operation = Some(held);
    pass.requeue = Some(requeue_after);
}

/// The deployment before `current` in `status.history`, as `(history id, revision)`.
///
/// `status.history` is newest-first and only records **settled** deployments, so the first entry
/// whose revision differs from the running one is exactly "the deployment to go back to". Returning
/// `None` (a first rollout, or a history that only holds the current revision) is what makes
/// `failureAction: Rollback` degrade to a pause instead of inventing a target.
fn previous_deployment(status: &ApplicationStatus, current: &str) -> Option<(i64, String)> {
    status.history.iter().find_map(|entry| {
        let revision = entry.revision.as_deref()?;
        (!revision.trim().is_empty() && revision != current)
            .then(|| (entry.id, revision.to_owned()))
    })
}

impl InventorySyncPipeline {
    /// Builds the pipeline from its collaborators.
    ///
    /// `dry_run` is required, not optional: without it the pipeline cannot tell "already synced"
    /// from "drifted", and guessing would either apply everything on every pass (the `v0.2`
    /// behaviour) or apply nothing at all.
    #[must_use]
    pub fn new(
        repos: Arc<RepoCache>,
        discovery: DiscoveryCache,
        live: Arc<dyn LiveObjectSource>,
        applier: Arc<dyn Applier>,
        dry_run: Arc<dyn DryRunApi>,
    ) -> Self {
        Self {
            repos,
            discovery,
            reader: ClusterStateReader::new(live),
            applier,
            dry_run,
            render: RenderPipeline::default(),
            renderer_binaries: RendererBinaries::default(),
            loader: ManifestLoaderConfig::default(),
            url_policy: RepoUrlPolicy::Production,
            health: HealthRegistry::builtin(),
            health_config: HealthConfig::default(),
            execution_policy: ExecutionPolicy::default(),
            machine: SyncMachine::default(),
            project_source: None,
            project_status: None,
            invalid_window_warned: std::sync::Mutex::new(BTreeSet::new()),
            application_scope: ApplicationScope::default(),
            impersonation: None,
            credentials: None,
            clusters: None,
            metrics: None,
            audit: None,
            policy_rule_source: None,
            policy_gate: default_policy_gate(),
            metric_providers: None,
            metric_transport: None,
            stamp: ferriscd_engine::inventory::StampOptions::tracking_id_only(),
            self_echo: None,
            oci: None,
            oci_url_policy: OciUrlPolicy::Production,
            honoured_refresh_tokens: std::sync::Mutex::new(std::collections::HashMap::new()),
            mutating_applies: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Wires the Prometheus recorder (`T15.1`).
    ///
    /// Without one the pipeline behaves exactly as before: no allocation, no lock, no metric. The
    /// recorder observes the Git fetch duration (`Self::fetch_desired`) and bridges the render
    /// cache's existing counters — the pipeline does not keep its own copy of any of them.
    #[must_use]
    pub fn with_metrics(mut self, metrics: crate::metrics::Metrics) -> Self {
        self.metrics = Some(metrics);
        self
    }

    /// Wires the compliance audit logger (`T17.2`) for `controller.impersonation` resolutions.
    #[must_use]
    pub fn with_audit(mut self, audit: crate::audit::AuditLogger) -> Self {
        self.audit = Some(audit);
        self
    }

    /// Selects what the ownership stamp writes (`T18.1`).
    ///
    /// `StampOptions::tracking_id_only` (the default) stamps the `ferriscd.io/tracking-id`
    /// annotation only. `StampOptions::with_drift_labels` additionally stamps the
    /// `ferriscd.io/managed-by` and `ferriscd.io/app-hash` labels, which is what lets a
    /// label-scoped `DriftWatcher` filter server-side (`T18.2`, `--enable-drift-watcher`).
    #[must_use]
    pub fn with_stamp_options(mut self, stamp: ferriscd_engine::inventory::StampOptions) -> Self {
        self.stamp = stamp;
        self
    }

    /// The ownership stamp this pipeline applies (`T18.1`).
    #[must_use]
    pub fn stamp_options(&self) -> ferriscd_engine::inventory::StampOptions {
        self.stamp
    }

    /// Wires the `T18.2` self-echo cache: every confirmed apply/prune records the write it made, so
    /// the opt-in drift watcher can drop the watch event that write produces (without it, a
    /// generation-less `ConfigMap`/`Secret` would loop apply → watch → apply forever).
    ///
    /// Not wired by default, matching `--enable-drift-watcher=false`: a deployment that did not opt
    /// in pays nothing.
    #[must_use]
    pub fn with_self_echo(mut self, echo: Arc<crate::drift_watcher::SelfEchoCache>) -> Self {
        self.self_echo = Some(echo);
        self
    }

    /// The wired self-echo cache, if any (`T18.2`).
    #[must_use]
    pub fn self_echo(&self) -> Option<&Arc<crate::drift_watcher::SelfEchoCache>> {
        self.self_echo.as_ref()
    }

    /// Wires the OCI registry client that serves `spec.source.oci` (`T18.4`).
    ///
    /// Without one, an OCI `Application` is refused with a **terminal** diagnostic: the pre-`T18.4`
    /// behaviour, kept honest rather than turned into a silent empty render. The production
    /// controller always wires a [`RegistryOciClient`](ferriscd_engine::repo::RegistryOciClient) —
    /// this seam exists so a test can script the registry without a socket.
    #[must_use]
    pub fn with_oci_client(mut self, client: Arc<dyn OciClient>) -> Self {
        self.oci = Some(client);
        self
    }

    /// Selects the `spec.source.oci.url` transport policy (`T18.4`).
    ///
    /// [`OciUrlPolicy::Production`] (the default) accepts `oci://`/`https://` only. The
    /// local-development opt-in (`--allow-local-repos`) selects [`OciUrlPolicy::AllowLocal`], which
    /// additionally allows a plaintext `http://` registry such as the `kind` test's `registry:2`.
    #[must_use]
    pub fn with_oci_url_policy(mut self, policy: OciUrlPolicy) -> Self {
        self.oci_url_policy = policy;
        self
    }

    /// The wired OCI registry client, if any (`T18.4`).
    #[must_use]
    pub fn oci_client(&self) -> Option<&Arc<dyn OciClient>> {
        self.oci.as_ref()
    }

    /// The `spec.source.oci.url` transport policy (`T18.4`).
    #[must_use]
    pub fn oci_url_policy(&self) -> OciUrlPolicy {
        self.oci_url_policy
    }

    /// Number of mutating Server-Side Apply calls this pipeline has issued so far.
    ///
    /// A metric/test seam, not part of the stable API. Every in-place mutation goes through
    /// [`Applier`]; every *prediction* goes through [`DryRunApi`] (`dryRun=All`) and is
    /// deliberately **not** counted here. The delta across two reconciles is therefore exactly
    /// "how many mutating `Patch` calls did that pass issue", which is the seam the T07.5
    /// invariant is asserted on: an already-synced `Application` performs zero of them (its
    /// dry-run PATCHes still happen, and must).
    #[doc(hidden)]
    #[must_use]
    pub fn mutating_applies(&self) -> usize {
        self.mutating_applies.load(Ordering::SeqCst)
    }

    /// Accepts `file://` and local repository paths (tests/dev only; never a production
    /// default).
    #[must_use]
    pub fn with_url_policy(mut self, policy: RepoUrlPolicy) -> Self {
        self.url_policy = policy;
        self
    }

    /// Wires the `AppProject` `/status` writer (`T17.4`).
    ///
    /// Without one, a project with an unparseable `spec.syncWindows` is still deny-all (the runtime
    /// guard does not depend on the reporter) — the operator just has to read the sync-pipeline log
    /// instead of `kubectl describe appproject`.
    #[must_use]
    pub fn with_project_status(mut self, sink: Arc<dyn ProjectStatusSink>) -> Self {
        self.project_status = Some(sink);
        self
    }

    /// Wires the `AppProject` reader the policy enforcer uses (`T12.1`).
    ///
    /// Without one the pipeline refuses every sync (`Ready=False`): a missing project source is a
    /// wiring bug, and treating it as "permissive" would silently disable multi-tenancy.
    #[must_use]
    pub fn with_project_source(mut self, source: Arc<dyn ProjectSource>) -> Self {
        self.project_source = Some(source);
        self
    }

    /// Wires the cluster-wide policy rule reader (`T20.2`).
    ///
    /// Without one only `AppProject.spec.policyRules[]` is enforced, which is the documented
    /// behaviour of a cluster that configures no `ConfigMap/ferriscd-policies-cm`.
    #[must_use]
    pub fn with_policy_rule_source(
        mut self,
        source: Arc<dyn crate::policy_rules::PolicyRuleSource>,
    ) -> Self {
        self.policy_rule_source = Some(source);
        self
    }

    /// Replaces the policy gate (bounds, or an injected OPA/Rego evaluator under `opa-policy`).
    #[must_use]
    pub fn with_policy_gate(mut self, gate: PolicyGate) -> Self {
        self.policy_gate = gate;
        self
    }

    /// Wires the `T20.3` Prometheus provider allowlist
    /// (`ConfigMap/ferriscd-metrics-providers-cm`).
    ///
    /// Without it an `Application` that declares `spec.syncPolicy.metricGates` is refused
    /// terminally: promoting a metric-gated wave without ever sampling it would defeat the gate
    /// entirely, and a silent skip is exactly the fail-open the roadmap forbids.
    #[must_use]
    pub fn with_metric_providers(
        mut self,
        source: Arc<dyn crate::metric_gate::MetricProviderSource>,
    ) -> Self {
        self.metric_providers = Some(source);
        self
    }

    /// Wires the `T20.3` bounded Prometheus query transport (see [`Self::with_metric_providers`]).
    #[must_use]
    pub fn with_metric_transport(
        mut self,
        transport: Arc<dyn crate::metric_gate::MetricQueryTransport>,
    ) -> Self {
        self.metric_transport = Some(transport);
        self
    }

    /// Sets the namespaces that may host `Application` objects (`T12.2`).
    ///
    /// The safe default is [`ApplicationScope::default`] (`ferriscd-system` only); the controller
    /// passes the same scope it watches, so the guard and the watch never disagree.
    #[must_use]
    pub fn with_application_scope(mut self, scope: ApplicationScope) -> Self {
        self.application_scope = scope;
        self
    }

    /// The namespace scope this pipeline enforces.
    #[must_use]
    pub fn application_scope(&self) -> &ApplicationScope {
        &self.application_scope
    }

    /// Wires the pooled `ServiceAccount` impersonation seam (`T12.3`).
    ///
    /// Without it an `Application` that sets `spec.serviceAccountName` is **refused**
    /// ([`ReconcileError::Impersonation`] via [`ImpersonationError::NotWired`]): deploying it with
    /// the controller's own identity instead would hand a tenant the controller's privileges
    /// (trap T12). `Application`s that name no `serviceAccountName` are unaffected.
    #[must_use]
    pub fn with_impersonation_source(mut self, source: Arc<dyn ImpersonationSource>) -> Self {
        self.impersonation = Some(source);
        self
    }

    /// Wires the Secret-backed repository credential store (`T12.4`).
    ///
    /// Without one every clone is anonymous — the pre-`T12.4` behaviour, which is still the right
    /// answer for public repositories and therefore not an error. With one, an `Application`'s
    /// `spec.source.git.repoUrl` is matched against the labeled
    /// [`SecretCredentialStore`](crate::credentials::SecretCredentialStore) templates and the
    /// result is handed to the Git client; a URL that matches nothing is `Anonymous`, and a
    /// `Secret` that cannot be used is a **terminal** [`ReconcileError::Credentials`] (never a
    /// silent fallback to anonymity).
    #[must_use]
    pub fn with_credential_source(mut self, source: Arc<dyn CredentialSource>) -> Self {
        self.credentials = Some(source);
        self
    }

    /// Wires the remote-cluster registry (`T13.1`).
    ///
    /// Without one, only `spec.destination.cluster: in-cluster` is addressable and any other name
    /// is a **terminal** [`ReconcileError::Cluster`]: silently deploying a remote `Application`
    /// into the control plane would apply manifests to the wrong cluster. The production
    /// controller always wires a [`ClusterManager`](crate::cluster_manager::ClusterManager), which
    /// answers every registered name from the matching `ferriscd.io/secret-type=cluster` `Secret`;
    /// `in-cluster` is answered here, from the pipeline's own seams, and never goes through the
    /// registry.
    #[must_use]
    pub fn with_cluster_source(mut self, source: Arc<dyn ClusterSource>) -> Self {
        self.clusters = Some(source);
        self
    }

    /// Resolves the credentials one repository is cloned with (`T12.4`).
    ///
    /// The lookup happens **after** the `AppProject` policy has authorized the repository URL
    /// (`T12.1`), so a credential is never resolved for an `Application` the project does not
    /// permit, and **before** the URL is fetched, so the clone never starts anonymously.
    ///
    /// # Errors
    ///
    /// [`ReconcileError::Credentials`] for an unusable `Secret` (terminal), and any API failure of
    /// the namespaced read itself.
    async fn credentials_for(&self, repo_url: &str) -> Result<RepoCredentials, ReconcileError> {
        let Some(source) = self.credentials.as_deref() else {
            return Ok(RepoCredentials::Anonymous);
        };
        let credentials = source.credentials_for(repo_url).await?;
        tracing::debug!(
            // Finding M4: this line and the `/status` message that may quote it go through the
            // shared redaction helper — a Git remote routinely embeds a personal access token.
            repo = %manifest::redact_repo_url(repo_url),
            credentials = %credentials,
            "resolved repository credentials"
        );
        Ok(credentials)
    }

    /// Resolves the destination cluster of `app` to the seams this pass uses (`T13.1`).
    ///
    /// Called **after** [`AppProjectPolicy::check_application`] authorized
    /// `(spec.destination.cluster, spec.destination.namespace)`, so a tenant can only ever probe
    /// cluster names its own project lists. `in-cluster` never consults the registry: it is the
    /// controller's own applier, live source, dry-run source and discovery cache, i.e. exactly the
    /// wiring Phases 05–12 had. Any other name resolves through the [`ClusterSource`]; a name
    /// nothing registers is a **terminal** [`ReconcileError::Cluster`] — never a silent fallback to
    /// the control plane, which would apply the manifests into the wrong cluster.
    ///
    /// # Errors
    ///
    /// [`ReconcileError::Cluster`] (`NotFound`) when the cluster is not registered, and any
    /// registry error (an unusable `Secret` is reported too).
    fn target_for(&self, app: &Application) -> Result<ClusterTarget, ReconcileError> {
        // The name is compared **trimmed**, consistently with `AppProjectPolicy` (which trims both
        // the `Application`'s destination and the project's entries). A blank name is a typo, never
        // an implicit `in-cluster`: `serde(default)` already covers the omitted field (finding M11).
        let cluster = app.spec.destination.cluster.trim();
        if cluster.is_empty() {
            return Err(ReconcileError::Cluster(ClusterError::InvalidName {
                name: app.spec.destination.cluster.clone(),
                reason: format!(
                    "a destination cluster must not be blank: omit the field to mean \
                     {IN_CLUSTER:?}, or name a registered cluster"
                ),
            }));
        }
        if cluster == IN_CLUSTER {
            return Ok(ClusterTarget::new(
                IN_CLUSTER,
                self.discovery.clone(),
                ClusterAccess::new(
                    ClusterIdentity::Controller,
                    self.applier.clone(),
                    self.reader.source().clone(),
                    self.dry_run.clone(),
                ),
                self.impersonation.clone(),
            ));
        }
        let Some(clusters) = self.clusters.as_deref() else {
            return Err(ReconcileError::Cluster(ClusterError::NotFound {
                cluster: cluster.to_owned(),
                namespace: self.application_scope.control_plane().to_owned(),
            }));
        };
        clusters.target(cluster)
    }

    /// Resolves the cluster access one `Application` deploys through (`T12.3`).
    ///
    /// The `ServiceAccount` is resolved in `spec.destination.namespace` — never in the
    /// `Application`'s own namespace (ADR-007) — and only after the caller has run
    /// [`AppProjectPolicy::check_application`], i.e. after the project has authorized the
    /// destination *and* the `ServiceAccount` name. The identity is resolved **on the target
    /// cluster**: a remote `Application` is impersonated with the remote cluster's own pool
    /// (`T13.1`), so a tenant never inherits the control plane's connector.
    ///
    /// # Errors
    ///
    /// [`ReconcileError::Impersonation`] for an invalid name, a forbidden group, or an
    /// `Application` that asks for impersonation when none is wired. Every variant is terminal:
    /// the alternative (falling back to the controller's identity) is a privilege escalation.
    fn access_for(
        &self,
        app: &Application,
        target: &ClusterTarget,
    ) -> Result<ClusterAccess, ReconcileError> {
        let app_namespace = app.namespace();
        let app_name = app.name_any();
        let project = &app.spec.project;
        let cluster = &app.spec.destination.cluster;
        let impersonation = match Impersonation::for_application(app) {
            Ok(Some(impersonation)) => impersonation,
            Ok(None) => {
                // No `serviceAccountName`: the target cluster's credential (the controller's own
                // identity in-cluster). Cloning a `ClusterAccess` is four `Arc` clones, so the
                // non-impersonated path costs what it did before `T12.3`.
                return Ok(target.access().clone());
            }
            Err(error) => {
                if let Some(audit) = &self.audit {
                    let requested = app
                        .spec
                        .service_account_name
                        .as_deref()
                        .unwrap_or("<invalid>");
                    crate::audit::record_impersonation(
                        audit,
                        requested,
                        &[],
                        app_namespace.as_deref(),
                        &app_name,
                        project,
                        cluster,
                        crate::audit::AuditOutcome::Denied,
                        Some(&error.to_string()),
                    );
                }
                return Err(ReconcileError::Impersonation(error));
            }
        };
        let Some(source) = target.impersonation() else {
            let error = ImpersonationError::NotWired {
                service_account: impersonation.user().to_owned(),
            };
            if let Some(audit) = &self.audit {
                crate::audit::record_impersonation(
                    audit,
                    impersonation.user(),
                    impersonation.groups(),
                    app_namespace.as_deref(),
                    &app_name,
                    project,
                    cluster,
                    crate::audit::AuditOutcome::Failed,
                    Some(&error.to_string()),
                );
            }
            return Err(ReconcileError::Impersonation(error));
        };
        let access = match source.access_for(&impersonation) {
            Ok(access) => access,
            Err(error) => {
                if let Some(audit) = &self.audit {
                    crate::audit::record_impersonation(
                        audit,
                        impersonation.user(),
                        impersonation.groups(),
                        app_namespace.as_deref(),
                        &app_name,
                        project,
                        cluster,
                        crate::audit::AuditOutcome::Failed,
                        Some(&error.to_string()),
                    );
                }
                return Err(error);
            }
        };
        if let Some(audit) = &self.audit {
            crate::audit::record_impersonation(
                audit,
                impersonation.user(),
                impersonation.groups(),
                app_namespace.as_deref(),
                &app_name,
                project,
                cluster,
                crate::audit::AuditOutcome::Allowed,
                None,
            );
        }
        tracing::debug!(
            app.namespace = %app_namespace.as_deref().unwrap_or_default(),
            app.name = %app_name,
            identity = %access.identity(),
            "reconciling as an impersonated ServiceAccount"
        );
        Ok(access)
    }

    /// Overrides the manifest loader budgets.
    #[must_use]
    pub fn with_loader_config(mut self, loader: ManifestLoaderConfig) -> Self {
        self.loader = loader;
        self
    }

    /// Overrides the `kustomize`/`helm` binaries used to render `Application`s.
    ///
    /// Operators normally pin the renderers by container image, so this exists for non-standard
    /// images and for hermetic tests (a fake renderer script instead of the real tool). Each entry
    /// must be an absolute path or a bare `PATH` name; the sandbox rejects relative paths.
    #[must_use]
    pub fn with_renderer_binaries(mut self, binaries: RendererBinaries) -> Self {
        self.renderer_binaries = binaries;
        self
    }

    /// Render-cache counters (`hits`/`misses`/`entries`), for Phase 15 metrics and tests.
    #[must_use]
    pub fn render_cache_stats(&self) -> ferriscd_engine::manifest::RenderCacheStats {
        self.render.cache().stats()
    }

    /// Overrides the health tunables (`T09.5`).
    ///
    /// A local cluster needs `health_config.load_balancer = LoadBalancerPolicy::Ignore`, otherwise
    /// every `Service: LoadBalancer` stays `Progressing` forever (there is no cloud provider to
    /// publish an address). The per-object annotation
    /// [`ferriscd_engine::health::LOAD_BALANCER_HEALTH_ANNOTATION`] remains the narrower lever.
    #[must_use]
    pub fn with_health_config(mut self, config: HealthConfig) -> Self {
        self.health_config = config;
        self
    }

    /// Replaces the health registry (a test/metric seam; production uses
    /// [`HealthRegistry::builtin`]).
    #[must_use]
    pub fn with_health_registry(mut self, registry: HealthRegistry) -> Self {
        self.health = registry;
        self
    }

    /// The health tunables this pipeline evaluates with.
    #[must_use]
    pub fn health_config(&self) -> &HealthConfig {
        &self.health_config
    }

    /// Overrides the executor's pacing (CRD `Established` wait, `Replace` delete wait).
    ///
    /// Production uses [`ExecutionPolicy::default`]; hermetic tests use
    /// [`ExecutionPolicy::without_waits`] so a scripted cluster never sleeps.
    #[must_use]
    pub fn with_execution_policy(mut self, policy: ExecutionPolicy) -> Self {
        self.execution_policy = policy;
        self
    }

    /// The configured repository URL policy (production rejects local paths).
    #[must_use]
    pub fn url_policy(&self) -> RepoUrlPolicy {
        self.url_policy
    }

    /// Overrides the wave/hook state machine (`T10.1` tunables).
    ///
    /// Production uses [`SyncMachine::default`] (5 s requeue, 10 min wave and operation timeouts);
    /// hermetic tests shorten the timeouts so a stuck wave is provable without sleeping.
    #[must_use]
    pub fn with_sync_machine(mut self, machine: SyncMachine) -> Self {
        self.machine = machine;
        self
    }

    /// The wave/hook state machine this pipeline drives.
    #[must_use]
    pub fn machine(&self) -> &SyncMachine {
        &self.machine
    }

    /// Runs one apply pass.
    ///
    /// The pass is one of two shapes, and which one is a property of the **commit**, not of a
    /// configuration flag (see [`BundleWaves::needs_operation`]):
    ///
    /// * a single hook-less wave is applied in one pass exactly like Phase 08
    ///   ([`Self::run_single_pass`]);
    /// * anything with several waves, a lifecycle hook, or an operation that is already running is
    ///   driven by [`SyncMachine`] across requeues ([`Self::run_operation`]).
    async fn sync_apply(&self, app: &Application) -> Result<ApplyOutcome, ReconcileError> {
        let prepared = self.prepare_pass(app, PassMode::Apply).await?;
        // `T20.1`: the per-source list this pass publishes, computed once from the same resolution
        // `prepared.revision` was derived from. Every path that reports a revision — success, a
        // partial/terminal sync failure, a history entry — publishes this list with it, so
        // `status.sync.revision` and `status.sync.revisions` can never describe different passes.
        let published = prepared.revisions.published(&app.spec);

        // --- Phase 08/10: execute -------------------------------------------------------
        let request = PassRequest {
            app,
            access: prepared.access.clone(),
            discovery: prepared.target.discovery(),
            owner: &prepared.owner,
            revision: &prepared.revision,
            revisions: &published,
            bundle: &prepared.bundle,
            live: &prepared.live,
            statuses: &prepared.statuses,
            deferred: &prepared.deferred,
            orphans: &prepared.orphans,
            options: &prepared.options,
            decision: prepared.decision,
            window: &prepared.window,
            gates: prepared.metric_gates.as_slice(),
            gate_suppressed: prepared.gate_suppressed,
            prune_enabled: prepared.prune_enabled,
            prev_inventory: &prepared.prev_inventory,
            now: &prepared.pass_started,
        };
        let sync_span = tracing::info_span!(
            "sync_execute",
            decision = %prepared.decision,
            waves = prepared.bundle.plan.wave_count(),
            prune_enabled = prepared.prune_enabled,
        );
        // `T20.3`: a declared metric gate forces the operation state machine even for a
        // single-wave, hook-less bundle. Without it the gate would be silently unreachable (there
        // is no wave boundary to promote off in a single pass), and a `spec` that asks for a bake
        // would be promoted in one shot — the exact fail-open the gate exists to prevent.
        let needs_operation = prepared
            .bundle
            .needs_operation(BundleWaves::operation_running(app.status.as_ref()))
            || !prepared.metric_gates.is_empty();
        let pass = async {
            if needs_operation {
                self.run_operation(&request).await
            } else {
                Ok(self.run_single_pass(&request).await)
            }
        }
        .instrument(sync_span)
        .await?;
        // The zero-mutation seam (T07.5): only the SSA applies are counted, never a
        // `dryRun=All` prediction.
        self.mutating_applies
            .fetch_add(pass.apply_calls(), Ordering::SeqCst);

        // Crash-safe inventory: `next_inventory = (prev \ pruned_ok) ∪ (applied_ok ∪ synced)`.
        let pruned_ok = pass.pruned_ok();
        let next_inventory =
            inventory::next_inventory(&prepared.prev_inventory, &pass.confirmed(), &pruned_ok);

        if let Some(failure) = pass.first_failure() {
            // A policy failure (immutable field without `Replace`, an unlisted field manager, a
            // foreign owner) can never be fixed by retrying; everything else is a partial sync the
            // next pass converges from. Both carry the inventory that is already true, so a create
            // that succeeded never becomes an untracked orphan (finding C1). The retryable case also
            // carries the `operationState` this pass reached (finding M4): its `activeHooks` records
            // are the only thing that keeps the next pass from creating a second `generateName` hook
            // (a second database migration) instead of observing the one that already exists.
            let message = failure.error.to_string();
            let operation = pass.operation.clone().map(Box::new);
            // `T20.1` finding M1: the failure still resolved every source, so it publishes the
            // composite identity **and** the per-source list that identity is computed from. Reporting
            // the new composite next to the previous deployment's list would describe a commit set
            // that is not what `status.sync.revision` names.
            let revisions = published.clone();
            return Err(match failure.error.failure_class() {
                FailureClass::Terminal => ReconcileError::SyncConflict {
                    message,
                    inventory: next_inventory,
                    revision: Some(prepared.revision.clone()),
                    revisions,
                    // Finding H-A: a terminal failure drops nothing either. The state (and with it
                    // `activeHooks`) has to reach `/status` for both failure classes, or the next
                    // pass sees a hook that already exists as untracked.
                    operation,
                },
                FailureClass::Retryable => ReconcileError::PartialSync {
                    message,
                    inventory: next_inventory,
                    revision: Some(prepared.revision.clone()),
                    revisions,
                    operation,
                },
            });
        }

        // --- Phase 10: history, and consuming a completed rollback request ---------------
        let deployment_is_new = prepared
            .previous_status
            .sync
            .as_ref()
            .and_then(|sync| sync.last_synced_revision.as_deref())
            != Some(prepared.revision.as_str());
        let operation = pass.operation.clone().or_else(|| {
            // A single-pass sync is an operation too (`T10.5`): recording it is what makes a later
            // `{"rollback":{"id":N}}` possible for an application that has no waves.
            pass.settled.then(|| {
                succeeded_operation(
                    &prepared.revision,
                    &prepared.pass_started,
                    prepared.bundle.plan.last_wave(),
                )
            })
        });
        let history = match (&operation, pass.settled && deployment_is_new) {
            (Some(operation), true) => record_history(
                &prepared.previous_status,
                app,
                operation,
                // `T20.1`: a deployment of an `Application` that declares `spec.sources` records
                // every source revision in the history entry, which is what a later rollback
                // re-pins.
                &published,
            ),
            _ => None,
        };
        if pass.settled
            && let Some(value) = honoured_operation(app)
        {
            // The request has been honoured: consuming it keeps it from re-triggering forever. A
            // rollback's pin now lives in `/status`, next to its warning condition; a manual sync has
            // no trace at all, and `manual_operation()` reads this annotation, so leaving it behind
            // would keep bypassing `automated: None` on every requeue (finding `P14-C1`).
            self.consume_operation(app, value, prepared.rollback.as_ref())
                .await?;
        }

        // --- Phase 09: health --------------------------------------------------------------
        // Assessed from the pass-level live read on **every** pass, including a `Skip` one: health
        // and sync are orthogonal (T09.5 trap guard). A `Deployment` can be `Synced` and
        // `ImagePullBackOff` at the same time, and it can be `OutOfSync` (an HPA owns
        // `spec.replicas`) while every pod is serving.
        let assessment = self.assess_health(
            prepared.bundle.hooks.permanent(),
            &prepared.live,
            &pass.confirmed(),
            &waves::scheduled_keys(&prepared.bundle.plan, pass.operation.as_ref()),
        );
        let counts = SyncCounts {
            desired: prepared.desired_inventory.len(),
            applied: pass.applied(),
            pruned: pruned_ok.len(),
            // A retained orphan is either a `Skip` the plan refused (foreign, unmanaged,
            // rail-protected, pruning disabled) or a prune the pruner declined at delete time.
            retained_orphans: pass.retained,
            pending: pass.pending().len(),
            invalid_ignore_pointers: prepared.invalid_ignore_pointers,
            prune_enabled: prepared.prune_enabled,
            health: assessment.status,
            settled: pass.settled,
            phase: pass.operation.as_ref().map(|state| {
                let label = waves::step_label(
                    state.sync_phase.unwrap_or(SyncPhase::Sync),
                    state.current_wave,
                );
                // `T20.3`: a held operation is not "waiting for a wave to become Healthy" — the
                // wave already converged and the *gate* is what is holding promotion. Say so, or
                // an operator reads a perfectly working canary as a stuck rollout.
                match state.metric_gate.as_ref() {
                    Some(gate) if !gate.gate_phase.is_terminal() => format!(
                        "{label}, metric gate after wave {} {}/{} sample(s)",
                        gate.after_wave, gate.consecutive_successes, gate.required_successes
                    ),
                    _ => label,
                }
            }),
            requeue: pass.requeue,
        };
        tracing::debug!(
            app.namespace = %prepared.owner.namespace,
            app.name = %prepared.owner.name,
            decision = %prepared.decision,
            waves = prepared.bundle.plan.wave_count(),
            hooks = prepared.bundle.hooks.hooks().len(),
            out_of_sync = prepared.summary.out_of_sync,
            missing = prepared.summary.missing,
            synced = prepared.summary.synced,
            health = %health::status_label(assessment.status),
            "completed a reconcile pass"
        );
        let policy_advisories = advisory_condition(&prepared.policy_gate, app);
        let outcome = build_outcome(
            app,
            GateVerdict {
                decision: prepared.decision,
                window: &prepared.window,
                now: &prepared.pass_started,
            },
            &prepared.summary,
            &prepared.spec_hash,
            counts,
            &prepared.revisions,
            next_inventory,
        )
        .with_health(
            HealthState {
                status: assessment.status,
                message: Some(assessment.message.clone()),
            },
            resource_statuses(&assessment, &prepared.desired_inventory),
        )
        .with_operation_state(operation)
        .with_history(history)
        .with_pruned(pruned_ok)
        .with_policy_advisories(policy_advisories);
        Ok(match &prepared.rollback {
            Some(rollback) => outcome.with_warning(rollback.decision.condition.clone()),
            None => outcome,
        })
    }

    /// Collects everything a pass learns **before** it writes anything (`T14.1`).
    ///
    /// This is the whole read-only half of a reconcile: tenancy policy, the destination cluster and
    /// identity, the desired bundle (resolved commit → render → normalize → scope), the live read of
    /// `desired ∪ status.inventory`, the ownership gate, and the SSA `dryRun=All` diff. Nothing here
    /// applies, prunes, or patches anything (except the documented rollback spec edit, which
    /// [`PassMode::Preview`] suppresses), so the control-plane API's `GET .../diff` can run the very
    /// same code in-process instead of duplicating the engine (finding C9) — a preview can therefore
    /// never disagree with the reconcile that follows it.
    ///
    /// # Errors
    ///
    /// Every refusal a sync would report before touching the cluster: invalid `spec`, a denied
    /// `AppProject` (a missing project is terminal), an unreachable/unknown destination cluster, an
    /// unusable repository or revision, a render/parse failure, a foreign owner, an unusable
    /// credential, a diff that the API server could not answer, or the empty-desired safety rail.
    async fn prepare_pass(
        &self,
        app: &Application,
        mode: PassMode,
    ) -> Result<PreparedPass, ReconcileError> {
        app.spec.validate().map_err(|err| ReconcileError::Invalid {
            message: err.to_string(),
        })?;
        let options = app.spec.sync_options();
        let owner = TrackingOwner::for_application(app).ok_or_else(|| ReconcileError::Invalid {
            message: "the Application has no metadata.namespace, so no ferriscd.io/tracking-id \
                      can be verified"
                .to_owned(),
        })?;

        // --- Phase 12 (`T12.1`/`T12.2`): tenancy policy, *before* anything is cloned ------
        // The project is read from the control-plane namespace and enforced here, before the
        // repository is resolved: an `Application` the project does not permit must never cause a
        // fetch, a render, a `dryRun=All` PATCH, an apply, or a prune. A missing project is a
        // terminal denial, never an implicit "allow".
        let policy = self.load_project_policy(app).await?;
        policy.check_application(app, &self.application_scope)?;
        // `T13.1`: the project has authorized `(destination.cluster, destination.namespace)`, so
        // this is the first point at which the cluster registry may be consulted — a tenant can
        // therefore only probe cluster names its project lists.
        let target = self.target_for(app)?;
        // `T12.3`: the project has also authorized the `serviceAccountName`, so this is the first
        // point at which the identity may be resolved — in the destination namespace, never in the
        // `Application`'s own namespace, and on the destination **cluster**.
        let access = self.access_for(app, &target)?;

        let prev_inventory = status_inventory(app)?;
        let previous_status = app.status.clone().unwrap_or_default();
        let pass_started = now();

        // --- Phase 20 (`T20.3`): metric gates must be samplable or the pass is refused ----------
        // Checked here, before anything is fetched, rendered, diffed or applied: an `Application`
        // that declares a gate a *build* cannot sample would otherwise be promoted silently, which
        // is the fail-open the gate exists to prevent. `spec.syncPolicy.metricGates` is validated by
        // `AppSpec::validate` above (shape, bounds, no URL), so this only decides whether the
        // controller has the two collaborators the gate needs.
        let metric_gates: Vec<ferriscd_crd::MetricGate> = app
            .spec
            .sync_policy
            .as_ref()
            .map(|policy| policy.metric_gates().to_vec())
            .unwrap_or_default();
        if !metric_gates.is_empty()
            && (self.metric_providers.is_none() || self.metric_transport.is_none())
        {
            return Err(ReconcileError::Invalid {
                message: format!(
                    "spec.syncPolicy.metricGates declares {} gate(s) but the controller has no \
                     metrics provider source or query transport wired, so the gate could never be \
                     sampled; refusing to sync. Configure providers in \
                     ConfigMap/{} in the control-plane namespace",
                    metric_gates.len(),
                    crate::metric_gate::METRICS_PROVIDERS_CONFIGMAP_NAME,
                ),
            });
        }

        // --- Phase 10: the rollback request decides *which commit* this pass sees ---------
        // Parsed before the diff gate and before `spec.source` is resolved: a rollback that first
        // applied `HEAD` and then "rolled back" would have mutated the cluster towards the wrong
        // commit (and, with `selfHeal`, fought itself on every requeue).
        let rollback = self
            .plan_rollback(app, &previous_status, &pass_started, mode)
            .await?;
        let pinned_revision = rollback
            .as_ref()
            .map(|rollback| rollback.decision.pinned_revision().to_owned())
            .or_else(|| pinned_rollback_revision(&previous_status));
        // `T20.3` finding C1: both halves of "this pass is a remediation". The first pass renders the
        // revision an operator (or a failed metric gate) asked to go back to; every pass after it
        // renders the revision the standing rollback warning pinned, until automation is re-enabled.
        // Neither is a promotion of the current revision, so neither may be gated.
        let gate_suppressed = rollback.is_some() || pinned_revision.is_some();
        if gate_suppressed && !metric_gates.is_empty() {
            tracing::debug!(
                app.namespace = %owner.namespace,
                app.name = %owner.name,
                gates = metric_gates.len(),
                "remediation pass: metric gates are inert while a pinned revision is redeployed"
            );
        }

        if options.server_side_force && mode == PassMode::Apply {
            tracing::info!(
                app.namespace = %owner.namespace,
                app.name = %owner.name,
                "forcing server-side apply ownership for this Application"
            );
        }

        // `T20.1`: `fetch_desired` resolves **every** declared source before anything is rendered,
        // so a partial fetch failure (source 2 of 2) fails the whole pass atomically: nothing has
        // been applied, and the inventory the caller patches back is the one it read.
        let pending_refresh = self.pending_refresh_token(app);
        // A manual sync (`POST /sync` writes `ferriscd.io/operation`, not `ferriscd.io/refresh`)
        // must also resolve fresh when unpinned so a newly pushed commit is never missed inside
        // the 30s revision TTL before the operation is consumed.
        let manual_sync_fresh =
            mode == PassMode::Apply && manual_operation(app) && pinned_revision.is_none();
        let (revisions, mut resources) = self
            .fetch_desired(
                app,
                pinned_revision.as_deref(),
                target.discovery(),
                pending_refresh.is_some() || manual_sync_fresh,
            )
            .await?;
        // Record the refresh token only after resolution succeeded, and never from a read-only
        // `diff` preview, so a transient Git failure retries fresh and a preview never swallows a
        // pending refresh.
        if mode == PassMode::Apply
            && let Some(token) = pending_refresh
        {
            self.record_refresh_token(app, token);
        }
        let revision = revisions.composite();
        let (in_bundle_crds, in_bundle_namespaces) = self
            .prepare(
                &mut resources,
                &app.spec.destination.namespace,
                target.discovery(),
            )
            .await?;

        // `T12.1`: re-check **every** rendered resource on its *actual* scope. Scope normalization
        // is what makes "namespaced vs cluster-scoped" and the effective namespace facts, so a
        // manifest that hardcodes `metadata.namespace: kube-system` (preserved by Stage 2) or ships
        // a `ClusterRoleBinding` is caught here — before the partition, the ownership stamp, the
        // dry-run diff, the apply, and the prune. Hooks are covered too: they are created
        // imperatively but they are still rendered resources.
        policy.check_resources(&app.spec.destination.cluster, &resources)?;

        // --- Phase 20 (`T20.2`): pre-sync policy gate --------------------------------------
        // Immediately after Stage-2 scope normalization — the resources are the very bodies the
        // applier would receive, namespaces and kinds already resolved — and before the live read,
        // the `dryRun=All` diff, every apply and every prune. An `Enforce` violation therefore
        // costs the cluster nothing: no mutating call, no prune, and `status.inventory` /
        // `lastSyncedRevision` stay exactly as they were.
        //
        // A *manual* sync reaches this same line: `manual_operation(app)` is only consulted later,
        // by the diff gate, so an operator cannot bypass a policy by pressing "sync" in the UI.
        let policy_gate = self.policy_gate_for(app, &policy, &resources).await?;
        if !policy_gate.allowed() && mode == PassMode::Apply {
            return Err(ReconcileError::PolicyGate(Box::new(PolicyGateRefusal {
                message: policy_gate_message(&policy_gate),
                violations: policy_gate.blocking().cloned().collect(),
                advisories: policy_gate.advisories().cloned().collect(),
                advisories_omitted: policy_gate.advisories_omitted,
                rules: policy_gate.rules,
                inventory: prev_inventory,
                revision: Some(revision),
                revisions: revisions.published(&app.spec),
            })));
        }

        // --- Phase 10: the rollback's spec edit, now that the bundle is allowed ------------
        // Finding M6: `spec.syncPolicy.automated` is cleared *after* the policy gate, so a rollback
        // the gate refuses leaves the operator's spec exactly as written — it applies nothing, so
        // it must not silently stop following Git either. A preview never writes at all.
        if let Some(rollback) = &rollback
            && rollback.spec_patch_required
        {
            self.pin_automation_off(app, rollback).await?;
        }

        // --- Phase 17 (`T17.4`): the deployment-governance verdict -------------------------
        // Evaluated after the pre-sync policy gate (a policy refusal is terminal and must cost the
        // cluster nothing, not even the `AppProject` `/status` write this can emit) and before the
        // live read, the `dryRun=All` diff, every apply and every prune. The engine takes the
        // instant as an argument (it never reads a clock), so a blocked pass is reproducible in a
        // unit test.
        let window = self
            .evaluate_sync_windows(&policy, app, &pass_started, mode)
            .await;

        // --- Phase 10: hooks out of the desired state, permanent set into waves ------------
        // The partition is what keeps a hook out of `status.inventory`, the pruner's universe and
        // the drift diff (finding H2), so it happens before anything is stamped, planned or read.
        let mut bundle = BundleWaves::partition(resources).map_err(ReconcileError::Manifest)?;
        // Stamp ownership *after* scope normalization, because the marker is rendered from the
        // final GKNN key (Phase 05 mirrors the effective namespace onto the key) — and only onto
        // the permanent half: a hook is never prunable inventory.
        stamp_ownership(bundle.hooks.permanent_mut(), &owner, self.stamp)?;
        // The wave plan owns clones of the permanent resources, so it has to be re-derived from the
        // stamped half — a plan built before the stamp would apply every wave member without its
        // `ferriscd.io/tracking-id` and report that annotation as permanent drift.
        bundle.replan().map_err(ReconcileError::Manifest)?;

        // --- Phase 20 (`T20.3` finding M6): a gate that matches no wave is never silent ---------
        // A gate is evaluated at the boundary *after* its wave, so one naming a wave this bundle does
        // not render can never fire. That is not a bypass — the promotion it was meant to guard is
        // simply not the one it names — but an operator who typed `afterWave: 2` against a two-wave
        // bundle (`0` and `1`) deserves to be told, on every pass, instead of assuming the bake ran.
        let wave_numbers = bundle.plan.wave_numbers();
        for gate in crate::metric_gate::unmatched_gates(&metric_gates, &wave_numbers) {
            warn!(
                app.namespace = %owner.namespace,
                app.name = %owner.name,
                after_wave = gate.after_wave,
                provider = %gate.provider,
                waves = ?wave_numbers,
                "spec.syncPolicy.metricGates: this gate guards a wave the rendered bundle does not \
                 contain, so it will never be sampled; fix `afterWave` or remove the gate"
            );
        }

        let desired_inventory = bundle.hooks.permanent_inventory();
        // Safety rail: an empty desired set over a non-empty inventory is far more likely to be
        // a wrong source path than an intentional "delete everything". Require an explicit opt-in
        // before a pass that would prune the whole inventory.
        if desired_inventory.is_empty() && !prev_inventory.is_empty() && !empty_desired_allowed() {
            return Err(ReconcileError::Invalid {
                message: format!(
                    "the desired set from {} is empty but {} resource(s) are still tracked in \
                     status.inventory; refusing to sync (check the source paths and the repository \
                     contents). Set {ALLOW_EMPTY_DESIRED_ENV}=1 to allow pruning the entire \
                     inventory",
                    // Finding M4: this message reaches `Application.status`, so every repository URL
                    // is quoted through the shared redaction helper — a Git remote routinely carries
                    // a personal access token. `T20.1`: a multi-source `Application` names all of
                    // them, so the operator can see which source rendered nothing.
                    describe_sources(app),
                    prev_inventory.len()
                ),
            });
        }

        let requests = plan_fetch(&desired_inventory, &prev_inventory);
        let live_span = tracing::info_span!(
            "live_state_fetch",
            resources = requests.len(),
            cluster = %target.name(),
        );
        let live = access
            .reader()
            .fetch_live(
                &requests,
                // The destination cluster's snapshot: a remote cluster resolves the same GKNN to a
                // different plural/scope (or not at all), so the control plane's cache must never
                // answer for it (`T13.1`).
                target.discovery(),
                &in_bundle_crds,
                &in_bundle_namespaces,
                &owner,
            )
            .instrument(live_span)
            .await?;

        // Trap guard: ownership is verified for the whole bundle *before* any mutation — and
        // before the dry-run pass, so an object another `Application` owns never even receives a
        // `dryRun=All` PATCH. The failure is terminal and still reports `OutOfSync`.
        if let Err(err) = reject_foreign_ownership(bundle.hooks.permanent(), &live) {
            return Err(ReconcileError::OwnershipConflict {
                message: err.to_string(),
                inventory: prev_inventory,
                revision: Some(revision),
                // `T20.1` finding M1: this pass already resolved every source, so the composite it
                // reports is published with the list that composite is computed from.
                revisions: revisions.published(&app.spec),
            });
        }

        // --- Phase 07: diff gate -------------------------------------------------------
        // The dry-run diff runs over the *permanent* stamped slice the applier receives (see
        // `DryRunEvaluator::evaluate`'s desired-body contract): diffing a pre-stamp body would look
        // like a request to remove `ferriscd.io/tracking-id`, leaving every resource `OutOfSync`
        // forever. A hook is never diffed: it is created imperatively and its lifetime belongs to
        // its delete policy, not to the cluster-vs-Git comparison.
        let orphan_keys = inventory::orphans(&desired_inventory, &prev_inventory);
        let rules = IgnoreRuleSet::from_ignore_differences(&app.spec.ignore_differences);
        let invalid_ignore_pointers = report_invalid_pointers(&rules, &owner);
        let diff_span = tracing::info_span!(
            "diff_evaluate",
            desired = bundle.hooks.permanent().len(),
            orphans = orphan_keys.len(),
        );
        // Dry-run predictions must use the same identity and force setting as live apply.
        let diffs = DryRunEvaluator::with_api(access.dry_run_arc(), target.discovery().clone())
            .with_force(options.server_side_force)
            .evaluate(bundle.hooks.permanent(), &orphan_keys, &live, &rules)
            .instrument(diff_span)
            .await
            .map_err(ReconcileError::Diff)?;
        let summary = DiffSummary::from_diffs(&diffs);
        let spec_hash = source_spec_hash(&app.spec).map_err(|err| ReconcileError::Invalid {
            message: err.to_string(),
        })?;
        let decision = should_sync(
            app,
            &revision,
            &spec_hash,
            &summary,
            manual_operation(app),
            SyncWindowGate::from_verdict(&window),
        );
        let statuses = status_by_key(&diffs);

        let orphans: Vec<OrphanCandidate> = orphan_keys
            .iter()
            .map(|key| orphan_candidate(key, &live))
            .collect();
        // A resource the pass-level live read deferred on a *Namespace* cannot be applied yet;
        // one deferred on a *CRD* is planned as an apply, because the executor establishes the
        // CRD and refreshes discovery inside this very pass (T08.3, trap T6).
        let deferred: BTreeSet<ResourceKey> = bundle
            .hooks
            .permanent()
            .iter()
            .filter(|resource| {
                matches!(
                    live.get(&resource.key),
                    Some(LiveState::DeferredPendingNamespace)
                )
            })
            .map(|resource| resource.key.clone())
            .collect();
        let prune_enabled = prune_enabled(app);

        Ok(PreparedPass {
            owner,
            access,
            target,
            options,
            prev_inventory,
            previous_status,
            pass_started,
            rollback,
            revision,
            revisions,
            bundle,
            live,
            diffs,
            summary,
            spec_hash,
            decision,
            window,
            statuses,
            orphans,
            deferred,
            prune_enabled,
            desired_inventory,
            invalid_ignore_pointers,
            policy_gate,
            metric_gates,
            gate_suppressed,
        })
    }

    /// Computes the read-only diff preview the control-plane API serves (`T14.1`).
    ///
    /// It is [`Self::prepare_pass`] in [`PassMode::Preview`] and nothing else: no apply, no prune,
    /// no `/status` patch, no annotation patch, no counter for mutating applies. The returned
    /// [`DiffPreview`] carries the engine's own [`ResourceDiff`]s — the only type that can be built
    /// from live/predicted payloads, which is what keeps `Secret` values out of the API response.
    ///
    /// # Errors
    ///
    /// See [`Self::prepare_pass`]: a preview refuses exactly what a sync would refuse.
    async fn diff_preview(&self, app: &Application) -> Result<DiffPreview, ReconcileError> {
        let prepared = self.prepare_pass(app, PassMode::Preview).await?;
        tracing::debug!(
            app.namespace = %prepared.owner.namespace,
            app.name = %prepared.owner.name,
            revision = %prepared.revision,
            desired = prepared.desired_inventory.len(),
            out_of_sync = prepared.summary.out_of_sync,
            missing = prepared.summary.missing,
            synced = prepared.summary.synced,
            decision = %prepared.decision,
            "computed a read-only diff preview"
        );
        Ok(DiffPreview {
            revision: prepared.revision,
            diffs: prepared.diffs,
            summary: prepared.summary,
            desired: prepared.desired_inventory.len(),
            // A blocking policy violation means the next reconcile would refuse this bundle, so a
            // preview must not claim it is applicable (finding C9: the preview and the reconcile
            // cannot disagree).
            would_sync: prepared.decision.is_execute() && prepared.policy_gate.allowed(),
            policy_violations: prepared.policy_gate.violations.clone(),
        })
    }

    /// Applies the whole permanent set in one pass (Phase 08 behaviour).
    ///
    /// Used for a bundle with exactly one wave and no lifecycle hooks: there is nothing to order
    /// and nothing to wait for, so the operation state machine would only add a requeue.
    async fn run_single_pass(&self, request: &PassRequest<'_>) -> PassExecution {
        let (plan, execution) = self
            .execute_plan(
                &request.access,
                request.app.spec.destination.cluster.as_str(),
                request.discovery,
                request.bundle.hooks.permanent(),
                request.decision,
                request.statuses,
                request.deferred,
                request.orphans,
                request.options,
                request.prune_enabled,
                request.owner,
                &request.app.spec.destination.namespace,
                request.prev_inventory,
            )
            .await;
        if request.decision.is_execute() {
            log_plan(request, &plan);
        } else {
            tracing::debug!(
                app.namespace = %request.owner.namespace,
                app.name = %request.owner.name,
                decision = %request.decision,
                "diff gate skipped this reconcile"
            );
        }
        // Only "executed *and* nothing left pending" is a full sync.
        let settled = request.decision.is_execute() && execution.pending.is_empty();
        PassExecution {
            retained: execution.retained + plan.retained_orphans().len(),
            reports: vec![execution],
            extra_apply_calls: 0,
            operation: None,
            settled,
            requeue: None,
        }
    }

    /// Drives one step of a multi-wave / hook operation (`T10.1`, `T10.2`, `T10.3`).
    ///
    /// One pass does exactly one of the following, and every branch persists the state it reached
    /// **before** the caller requeues (crash safety):
    ///
    /// 1. run the hooks of the persisted step (create what is missing, observe what is tracked);
    /// 2. step the pure machine with the health that step is judged on;
    /// 3. execute what the machine asked for — a wave's Server-Side Applies, or nothing at all when
    ///    it asked to wait — and, once every `Sync` wave has converged, the prunes.
    async fn run_operation(
        &self,
        request: &PassRequest<'_>,
    ) -> Result<PassExecution, ReconcileError> {
        let mut pass = PassExecution::default();
        let schedule = request.bundle.schedule();
        let persisted = request
            .app
            .status
            .as_ref()
            .and_then(|status| status.operation_state.clone());

        // 0. `T17.4`: a blocking sync window pauses the operation.
        //
        // The guard runs *before* the state machine is stepped, so a pass the window blocks can
        // neither apply a wave nor reach the prune step (the trap guard: never prune while blocked).
        // The persisted phase/step is left exactly where it was, and the two clocks
        // (`startedAt`/`phaseStartedAt`) are moved to `now`: a change freeze is not a stuck rollout,
        // so it must not accrue against the ten-minute wave/operation timeouts. The requeue hint is
        // the window boundary, so the operation resumes by itself when the window closes.
        if request.decision == SyncDecision::Skip(SkipReason::SyncWindowDenied)
            && let Some(state) = persisted.as_ref()
            && state.phase == OperationPhase::Running
        {
            let mut paused = state.clone();
            paused.phase_started_at = Some(request.now.clone());
            paused.started_at = request.now.clone();
            tracing::debug!(
                app.namespace = %request.owner.namespace,
                app.name = %request.owner.name,
                phase = ?paused.sync_phase,
                wave = paused.current_wave,
                %request.decision,
                "sync window blocked this pass; the running operation is paused instead of applied"
            );
            pass.operation = Some(paused);
            pass.requeue = request.window.requeue_hint(
                request.now.0,
                Duration::from_secs(u64::from(request.app.spec.requeue_after_seconds)),
            );
            return Ok(pass);
        }

        // 1. Start a new operation, or resume the persisted one.
        let mut state = match persisted.as_ref() {
            Some(state) if state.phase == OperationPhase::Running => state.clone(),
            Some(state) if failed_operation_is_not_retried(request, state) => {
                // Finding M5: a `Failed` operation is only restarted for a **new revision** or an
                // explicit manual operation. Restarting it on every requeue would re-run `PreSync`
                // (and `SyncFail`) hooks against an unchanged commit — for a `generateName` hook a
                // brand-new `Job`, i.e. a migration that already failed re-run forever.
                tracing::debug!(
                    app.namespace = %request.owner.namespace,
                    app.name = %request.owner.name,
                    revision = %request.revision,
                    operation_message = state.message.as_deref().unwrap_or_default(),
                    "the persisted operation failed; waiting for a new revision or a manual operation"
                );
                // Reported as-is: the failure reason lives in `operationState.message`.
                pass.operation = Some(state.clone());
                return Ok(pass);
            }
            _ if request.decision.is_execute() => {
                self.machine
                    .start(Some(request.revision.to_owned()), request.now)
                    .state
            }
            // Nothing to do: no operation is running and the gate said `Skip`.
            _ => return Ok(pass),
        };

        // 2. The hooks of the persisted step. Idempotent by construction: a hook that is already
        //    tracked is observed, never created again (finding H2).
        let step = self.machine.current_step(&state);
        // When `syncOptions.createNamespace: true` is set and `PreSync` actually has hooks to run,
        // ensure the destination namespace exists *before* creating `PreSync` hooks: otherwise a
        // `PreSync` migration `Job` into a brand-new namespace fails with `404 Namespace not found`
        // before wave 0's `createNamespace` ever runs. Hook-less multi-wave operations skip this so
        // `SyncPlan::pre_create_namespace` preserves its `declared_in_git` rule in wave 0.
        let destination_ns = request.app.spec.destination.namespace.trim();
        if step.phase == SyncPhase::PreSync
            && request.options.create_namespace
            && !destination_ns.is_empty()
            && !hooks::hooks_for_step(&request.bundle.hooks, step).is_empty()
        {
            match crate::sync_executor::ensure_namespace_exists(
                request.access.applier(),
                request.access.reader(),
                request.discovery,
                destination_ns,
            )
            .await
            {
                Ok(true) => pass.extra_apply_calls += 1,
                Ok(false) => {}
                Err(error) => {
                    return Err(mid_operation_error(
                        request,
                        &error,
                        request.prev_inventory,
                        Some(state),
                    ));
                }
            }
        }
        // Hooks are created and observed as the pass's identity, like every other workload call.
        let hook_cluster = PassHooks {
            pipeline: self,
            access: &request.access,
            discovery: request.discovery,
        };
        let hook_step = hooks::run_step(
            &hook_cluster,
            step,
            &request.bundle.hooks,
            &state.active_hooks,
        )
        .await;
        // The records are merged **before** the error is inspected (finding H-NEW): a hook created
        // before the failure is only protected by its `activeHooks` record, and `apply_once` can
        // only persist the state the error carries. Merging afterwards would let the retry create a
        // second `migrate-*` `Job` for a hook that already exists.
        waves::merge_hook_records(&mut state.active_hooks, &hook_step.run.records);
        log_hooks(request, step, &hook_step.run);
        if let Some(error) = hook_step.error {
            // No wave was applied yet (hooks run before the step executes), so the inventory that
            // is already true is the one the pass read.
            return Err(mid_operation_error(
                request,
                &error,
                request.prev_inventory,
                Some(state),
            ));
        }
        let hook_run = hook_step.run;
        if let Some(name) = &hook_run.pending_delete {
            // `BeforeHookCreation` deleted a previous run of a named hook and Kubernetes has not
            // finished reaping it: re-creating now would answer `409 AlreadyExists` (finding M3), so
            // this pass only requeues.
            tracing::debug!(
                app.namespace = %request.owner.namespace,
                app.name = %request.owner.name,
                hook = %name,
                step = %step,
                "waiting for a previous hook run to be deleted"
            );
            pass.operation = Some(state);
            pass.requeue = Some(DEFAULT_REQUEUE_AFTER);
            return Ok(pass);
        }

        // 3. One pure step: the machine owns the phase graph, the timeouts and the failure path.
        let health = waves::step_health(
            step,
            &request.bundle.plan,
            request.live,
            &hook_run.observed,
            &self.health,
            &self.health_config,
        );
        let outcome = self.machine.step(
            &state,
            &schedule,
            &health,
            Some(request.revision),
            request.now,
        );
        pass.operation = Some(outcome.state.clone());
        pass.requeue = outcome.action.requeue_after();

        // 4. `T20.3`: the metric gate guards promotion **off** the wave that just converged.
        //
        // The machine has already decided to leave `step` (it is `Sync(wave)` and the next action
        // ranks strictly higher). A gate on that boundary turns that decision into a *sample now,
        // promote later*: this pass issues at most one bounded query, persists the progress in
        // `status.operationState.metricGate`, and requeues — no worker ever sleeps on a bake.
        //
        // `gate_suppressed` is finding C1: a pass that renders a **pinned** revision (the rollback a
        // failed gate asked for, or the one the standing rollback warning pins) is a remediation, not
        // a promotion, so it must never be sampled — otherwise the gate fails again on the same
        // dashboard, rewrites the rollback request, and the remediation never lands.
        if !request.gate_suppressed
            && step.phase == SyncPhase::Sync
            && outcome.action.step().is_some_and(|next| {
                // Only a **promotion** is gated. A step that moves to `SyncFail` ranks higher too,
                // and a failing wave must reach the failure hooks with its own reason — never be
                // held by a bake, and never be replaced by a metric-gate verdict.
                next.rank() > step.rank()
                    && !matches!(next.phase, SyncPhase::SyncFail | SyncPhase::Failed)
            })
            && let Some(gate) = crate::metric_gate::gate_after_wave(request.gates, step.wave)
            && matches!(
                self.gate_promotion(request, gate, step, &state, &mut pass)
                    .await?,
                Promotion::Held
            )
        {
            return Ok(pass);
        }

        // 5. Execute what the machine asked for.
        let mut targets = Vec::new();
        if let StepAction::Execute { step: target, .. } = outcome.action {
            targets.push(target);
        }
        for target in targets {
            if target.phase != SyncPhase::Sync {
                // A hook phase was already handled in step 2; its verdict is what moved the machine.
                // (A `Sync` hook of a wave the machine *dispatches* in this pass is created on the
                // next one: the hooks of the persisted step are the ones this pass may act on, and
                // the wave's own `Execute` is idempotent, so nothing is skipped — only ordered.)
                continue;
            }
            let Some(wave) = request.bundle.plan.wave(target.wave) else {
                continue;
            };
            let mut wave_options = request.options.clone();
            // The destination namespace is created once, by the first wave: re-applying it on every
            // wave would bump its `resourceVersion` (and churn `managedFields`) for nothing.
            wave_options.create_namespace = request
                .bundle
                .plan
                .wave_numbers()
                .first()
                .is_some_and(|first| *first == target.wave)
                && request.options.create_namespace;
            let (plan, execution) = self
                .execute_plan(
                    &request.access,
                    request.app.spec.destination.cluster.as_str(),
                    request.discovery,
                    &wave.resources,
                    forced_execute(request.decision),
                    request.statuses,
                    request.deferred,
                    // Pruning never happens between waves: an orphan is reaped once the whole
                    // rollout has converged (see below).
                    &[],
                    &wave_options,
                    false,
                    request.owner,
                    &request.app.spec.destination.namespace,
                    request.prev_inventory,
                )
                .await;
            log_plan(request, &plan);
            pass.retained += execution.retained + plan.retained_orphans().len();
            pass.reports.push(execution);
            // `T10.2` trap guard: a wave that carries a `CustomResourceDefinition` registers new
            // kinds only once the API server establishes it, so the next wave must resolve against a
            // refreshed discovery snapshot (this is `T08.3`'s rule, lifted to the wave boundary).
            if request.bundle.plan.contains_crd(target.wave) {
                // A refresh failure stops the pass, but not the state: the wave that was just
                // applied (and any hook record) must survive the requeue (finding H-NEW).
                if let Err(error) = request.discovery.invalidate_and_refresh().await {
                    let inventory =
                        inventory::next_inventory(request.prev_inventory, &pass.confirmed(), &[]);
                    return Err(mid_operation_error(
                        request,
                        &ReconcileError::from(error),
                        &inventory,
                        pass.operation.take(),
                    ));
                }
            }
        }

        // Pruning runs once every `Sync` wave has converged: on the `PostSync` step, which is always
        // part of the schedule. A prune in the middle of a rollout could delete a resource that a
        // later wave depends on, and a hook-only commit (no permanent resources at all) still has to
        // be able to prune what a previous commit left behind.
        let prune_due = step.phase == SyncPhase::PostSync
            || outcome
                .action
                .step()
                .is_some_and(|target| target.phase == SyncPhase::PostSync);
        if prune_due {
            let mut prune_options = request.options.clone();
            prune_options.create_namespace = false;
            let (plan, execution) = self
                .execute_plan(
                    &request.access,
                    request.app.spec.destination.cluster.as_str(),
                    request.discovery,
                    &[],
                    SyncDecision::Execute(SyncTrigger::PruneRequired),
                    request.statuses,
                    request.deferred,
                    request.orphans,
                    &prune_options,
                    request.prune_enabled,
                    request.owner,
                    &request.app.spec.destination.namespace,
                    request.prev_inventory,
                )
                .await;
            pass.retained += execution.retained + plan.retained_orphans().len();
            pass.reports.push(execution);
        }

        pass.settled = outcome.state.phase == OperationPhase::Succeeded;
        Ok(pass)
    }

    /// Applies the metric gate that guards promotion off `step` (`T20.3`).
    ///
    /// Called only when the pure state machine has decided to leave the converged `Sync(wave)`
    /// step. Exactly one of three things happens, and each of them persists what it learned:
    ///
    /// | Gate | What this pass does |
    /// |---|---|
    /// | none, or already `Passed` | nothing: the machine's action stands |
    /// | due for a sample | issues **one** bounded query, folds the result, then holds or promotes |
    /// | holding | persists the progress, requeues for the remaining interval, applies **nothing** |
    /// | failed | aborts the operation (`Failed`), and for `failureAction: Rollback` writes the
    ///   `ferriscd.io/operation` rollback request the existing safe-rollback path consumes |
    ///
    /// Not called at all for a remediation pass (`request.gate_suppressed`, finding C1): the pinned
    /// revision is redeployed as-is, and the caller never even reads the provider allowlist.
    ///
    /// The hold deliberately resets both timeout clocks (`startedAt`/`phaseStartedAt`), exactly like
    /// the `T17.4` sync-window pause: a bake is not a stuck rollout, so a sixty-second sample
    /// interval with `count: 3` must not trip the ten-minute wave timeout. It is also what keeps the
    /// pass non-blocking — the wait lives in `/status` and in the requeue hint, never in the worker.
    ///
    /// # Errors
    ///
    /// A terminal refusal when the gate names a provider that is not allowlisted
    /// ([`crate::metric_gate::resolve_provider`]), a retryable API error from the provider
    /// `ConfigMap` read, or the terminal [`ReconcileError::SyncConflict`] a gate failure produces.
    async fn gate_promotion(
        &self,
        request: &PassRequest<'_>,
        gate: &ferriscd_crd::MetricGate,
        step: SyncStep,
        state: &OperationState,
        pass: &mut PassExecution,
    ) -> Result<Promotion, ReconcileError> {
        let Some(source) = self.metric_providers.as_deref() else {
            // Unreachable: `prepare_pass` refuses a gated `Application` in such a pipeline. Kept as
            // a refusal rather than an `unwrap`, because "promote without a sample" is the one
            // outcome the gate exists to prevent.
            return Err(ReconcileError::Invalid {
                message: "this controller cannot sample metric gates (no provider source is \
                          wired); refusing to promote"
                    .to_owned(),
            });
        };
        let providers = source.providers().await?;
        let provider = crate::metric_gate::resolve_provider(&providers, gate)?;

        // One pass evaluates the gate once: `plan` says whether a sample is due, the transport
        // issues at most one bounded query, and `record` folds it into the persisted state.
        let mut verdict = crate::metric_gate::plan(gate, state.metric_gate.as_ref(), request.now);
        if let crate::metric_gate::GateStep::Sample { state: sampling } = &verdict {
            let Some(transport) = self.metric_transport.as_deref() else {
                return Err(ReconcileError::Invalid {
                    message: "this controller cannot sample metric gates (no query transport is \
                              wired); refusing to promote"
                        .to_owned(),
                });
            };
            let observation = transport
                .query(crate::metric_gate::MetricQueryRequest {
                    url: provider.url(),
                    query: &gate.query,
                    timeout: crate::metric_gate::METRIC_GATE_QUERY_TIMEOUT,
                })
                .await;
            verdict = crate::metric_gate::record(gate, sampling, &observation, request.now);
        }

        match verdict {
            crate::metric_gate::GateStep::Passed { state: gate_state } => {
                // Promotion is allowed: the machine's action stands, with the gate recorded so a
                // later pass of the same operation never re-samples it.
                if let Some(operation) = pass.operation.as_mut() {
                    operation.metric_gate = Some(gate_state);
                }
                Ok(Promotion::Continue)
            }
            crate::metric_gate::GateStep::Hold {
                state: gate_state,
                requeue_after,
            } => {
                hold_promotion(request, step, state, pass, gate_state, requeue_after);
                tracing::debug!(
                    app.namespace = %request.owner.namespace,
                    app.name = %request.owner.name,
                    wave = step.wave,
                    provider = %gate.provider,
                    requeue_after_seconds = requeue_after.as_secs(),
                    "metric gate holds promotion; requeueing instead of sleeping"
                );
                Ok(Promotion::Held)
            }
            crate::metric_gate::GateStep::Failed {
                state: gate_state,
                action,
                message,
            } => {
                // A failed gate aborts the operation: `Failed` is terminal for this revision, so
                // `failed_operation_is_not_retried` holds it until a new commit or an explicit
                // operator request — never a requeue storm against a broken canary.
                let mut failed = state.clone();
                failed.metric_gate = Some(gate_state);
                failed.phase = OperationPhase::Failed;
                failed.sync_phase = Some(SyncPhase::Failed);
                failed.finished_at = Some(request.now.clone());
                failed.message = Some(message.clone());

                let rollback = match action {
                    ferriscd_crd::MetricGateFailureAction::Pause => None,
                    ferriscd_crd::MetricGateFailureAction::Rollback => {
                        self.request_gate_rollback(request, gate, &message, &failed.clone())
                            .await?
                    }
                };

                let summary = match &rollback {
                    Some(note) => format!("{message}; {note}"),
                    None => format!("{message}; promotion is paused for an operator"),
                };
                failed.message = Some(summary.clone());
                self.audit_gate_failure(request, gate, step, action, &summary);
                tracing::warn!(
                    app.namespace = %request.owner.namespace,
                    app.name = %request.owner.name,
                    wave = step.wave,
                    provider = %gate.provider,
                    action = ?action,
                    "metric gate failed: the rollout stopped promoting"
                );
                Err(ReconcileError::SyncConflict {
                    message: summary,
                    inventory: request.prev_inventory.clone(),
                    revision: Some(request.revision.to_owned()),
                    revisions: request.revisions.to_vec(),
                    operation: Some(Box::new(failed)),
                })
            }
            // Unreachable by construction (`plan` returns `Sample` once and the branch above
            // consumed it). Treated as a hold rather than a panic: a mis-wired gate must never
            // promote without a sample, and a reconcile worker must never abort the process.
            crate::metric_gate::GateStep::Sample { state: gate_state } => {
                hold_promotion(request, step, state, pass, gate_state, gate.interval());
                Ok(Promotion::Held)
            }
        }
    }

    /// Writes the `ferriscd.io/operation` rollback request a failed metric gate asks for (`T20.3`).
    ///
    /// The rollback itself is **not** performed here: patching the annotation is what re-enters the
    /// existing, crash-safe rollback path (`T10.5`) on the next reconcile — it renders the pinned
    /// historical commit, removes `spec.syncPolicy.automated` so `selfHeal` cannot overwrite the pin,
    /// records the `Warning` condition, and consumes the request. Re-implementing that here would be
    /// a second rollback implementation that could disagree with the operator-driven one.
    ///
    /// `state` is the aborted operation state, so a failed patch still carries it to `/status`
    /// (the retry must not lose the gate verdict).
    ///
    /// Returns the sentence to append to the failure message, or `None` when there is no earlier
    /// deployment to roll back to — in which case the rollout is simply paused.
    async fn request_gate_rollback(
        &self,
        request: &PassRequest<'_>,
        gate: &ferriscd_crd::MetricGate,
        message: &str,
        state: &OperationState,
    ) -> Result<Option<String>, ReconcileError> {
        let status = request.app.status.clone().unwrap_or_default();
        let Some((history_id, revision)) = previous_deployment(&status, request.revision) else {
            // `status.history` only records settled deployments, so a gate on the very first
            // rollout of an application has nothing to go back to. Pausing is the safe answer.
            return Ok(None);
        };
        let annotation = serde_json::json!({ "rollback": { "id": history_id } }).to_string();
        self.applier
            .patch_application(ApplicationPatch {
                namespace: &request.owner.namespace,
                name: &request.owner.name,
                patch: serde_json::json!({
                    "metadata": { "annotations": { annotations::OPERATION: annotation } }
                }),
            })
            .await
            .map_err(|error| {
                mid_operation_error(request, &error, request.prev_inventory, Some(state.clone()))
            })?;
        warn!(
            app.namespace = %request.owner.namespace,
            app.name = %request.owner.name,
            provider = %gate.provider,
            history_id,
            revision = %revision,
            gate_message = message,
            "metric gate failed with failureAction: Rollback; requesting a rollback to the \
             previous deployment (the next reconcile pins it and disables automated sync)"
        );
        Ok(Some(format!(
            "requested a rollback to history id {history_id} (revision {})",
            short_sha(&revision)
        )))
    }

    /// Emits the compliance audit record of a metric-gate failure (`T20.3`, `T17.2`).
    ///
    /// Best effort by construction: [`crate::audit::AuditLogger::emit`] never blocks a reconcile.
    /// The reason is the gate's own bounded message, so no URL and no `Secret` value can reach the
    /// audit trail.
    fn audit_gate_failure(
        &self,
        request: &PassRequest<'_>,
        gate: &ferriscd_crd::MetricGate,
        step: SyncStep,
        action: ferriscd_crd::MetricGateFailureAction,
        message: &str,
    ) {
        let Some(audit) = &self.audit else {
            return;
        };
        audit.emit(
            crate::audit::AuditEvent::new(
                crate::audit::AuditCategory::ApiOperation,
                crate::audit::AuditActor::system("controller.metric_gate"),
                crate::audit::AuditTarget {
                    namespace: Some(request.owner.namespace.clone()),
                    name: Some(request.owner.name.clone()),
                    project: Some(request.app.spec.project.clone()),
                    cluster: Some(request.app.spec.destination.cluster.clone()),
                },
                "metric-gate-breach",
                crate::audit::AuditOutcome::Failed,
            )
            .with_reason(format!(
                "wave {} gate on provider {:?} failed with failureAction {action:?}: {message}",
                step.wave, gate.provider
            )),
        );
    }

    /// Builds and executes the plan for one slice of desired resources.
    ///
    /// The single place that turns "these resources, this decision" into cluster calls, so the
    /// Phase 08 executor (its rails, its `Replace` recovery, its ownership-verified prune, its CRD
    /// `Established` wait) is shared bit-for-bit by a single pass, each wave, and the prune step.
    #[allow(clippy::too_many_arguments)]
    async fn execute_plan(
        &self,
        access: &ClusterAccess,
        cluster: &str,
        discovery: &DiscoveryCache,
        desired: &[DesiredResource],
        decision: SyncDecision,
        statuses: &BTreeMap<ResourceKey, DiffStatus>,
        deferred: &BTreeSet<ResourceKey>,
        orphans: &[OrphanCandidate],
        options: &SyncOptions,
        prune_enabled: bool,
        owner: &TrackingOwner,
        destination_namespace: &str,
        prev_inventory: &Inventory,
    ) -> (SyncPlan, ExecutionReport) {
        let request = PlanRequest::new(decision, desired, statuses, options, destination_namespace)
            .with_deferred(deferred)
            .with_orphans(orphans)
            .with_prune(prune_enabled);
        let plan = SyncPlan::build(&request);
        let policy = ExecutionPolicy {
            takeover_field_managers: options.takeover_field_managers.clone(),
            server_side_force: options.server_side_force,
            ..self.execution_policy.clone()
        };
        let crd_status = LiveCrdStatusReader::new(access.reader().clone());
        let pruner = OwnershipVerifiedPruner::new(
            access.applier(),
            access.reader(),
            discovery,
            owner,
            options,
        );
        let execution = SyncExecutor::new(
            access.applier(),
            &pruner,
            access.reader(),
            discovery,
            &crd_status,
            owner,
            &policy,
        )
        // `T18.2`: record every confirmed write so the opt-in drift watcher can tell FerrisCD's own
        // echo from an out-of-band edit. `None` when the watcher is off. The destination cluster is
        // part of the record's identity (finding M-1), so a write in one cluster never suppresses an
        // event from another.
        .with_self_echo_option(self.self_echo.clone(), cluster)
        .execute(&plan, desired, prev_inventory)
        .await;
        (plan, execution)
    }

    /// Resolves a `{"rollback":{"id":N}}` request (`T10.5`).
    ///
    /// Returns the decision when the annotation really is a rollback request, plus whether
    /// `spec.syncPolicy.automated` still has to be cleared. Pinning automation off **before** the
    /// diff gate is what stops the very next reconcile from comparing live state against `HEAD` and
    /// self-healing the rollback away — the classic GitOps rollback-vs-`selfHeal` fight loop.
    ///
    /// The patch itself is deliberately **not** issued here (finding M6). This method runs before
    /// the pre-sync policy gate, so patching here would disable automation for a bundle the gate is
    /// about to refuse — a refused rollback would leave a spec change behind for nothing. The write
    /// happens in [`Self::pin_automation_off`], which the pass calls once the gate has accepted the
    /// bundle.
    async fn plan_rollback(
        &self,
        app: &Application,
        status: &ApplicationStatus,
        now: &Time,
        mode: PassMode,
    ) -> Result<Option<RollbackRequested>, ReconcileError> {
        let Some(raw) = app.annotations().get(annotations::OPERATION).cloned() else {
            return Ok(None);
        };
        let request = match parse_rollback_request(&raw) {
            Ok(request) => request,
            // `{"sync":{...}}` (or any other operation) is a manual sync request, not a rollback.
            Err(RollbackError::NotARollback) => return Ok(None),
            Err(err) => {
                return Err(ReconcileError::Invalid {
                    message: err.to_string(),
                });
            }
        };
        let decision =
            plan_rollback(status, request, now).map_err(|err| ReconcileError::Invalid {
                message: err.to_string(),
            })?;

        // Idempotent: a spec that is already manual-only is not patched again.
        let mut spec = app.spec.clone();
        let spec_patch_required = decision.apply_to_spec(&mut spec);
        if spec_patch_required && mode == PassMode::Preview {
            // A preview must not write: `GET .../diff` reports the pin and the warning the
            // reconcile will produce, and the reconcile that redeploys it is what actually disables
            // automation (`T14.1`).
            tracing::debug!(
                app.namespace = %app.namespace().unwrap_or_default(),
                app.name = %app.name_any(),
                history_id = decision.target.history_id,
                revision = %decision.pinned_revision(),
                "diff preview: the reconcile this previews would disable \
                 spec.syncPolicy.automated so self-heal cannot overwrite the pinned revision"
            );
        }
        Ok(Some(RollbackRequested {
            decision,
            spec_patch_required: spec_patch_required && mode == PassMode::Apply,
        }))
    }

    /// Clears `spec.syncPolicy.automated` so `selfHeal` cannot overwrite a rollback pin (`T10.5`).
    ///
    /// Called **after** the pre-sync policy gate accepted the bundle (finding M6): a refused
    /// rollback leaves `spec` untouched, because it applies nothing and would otherwise silently
    /// stop following Git for a revision it never deployed.
    async fn pin_automation_off(
        &self,
        app: &Application,
        rollback: &RollbackRequested,
    ) -> Result<(), ReconcileError> {
        let owner = TrackingOwner::for_application(app).ok_or_else(|| ReconcileError::Invalid {
            message: "the Application has no metadata.namespace, so its spec cannot be \
                          patched"
                .to_owned(),
        })?;
        self.applier
            .patch_application(ApplicationPatch {
                namespace: &owner.namespace,
                name: &owner.name,
                patch: serde_json::json!({
                    "spec": { "syncPolicy": { "automated": serde_json::Value::Null } }
                }),
            })
            .await?;
        warn!(
            app.namespace = %owner.namespace,
            app.name = %owner.name,
            history_id = rollback.decision.target.history_id,
            revision = %rollback.decision.pinned_revision(),
            "rollback: spec.syncPolicy.automated was removed so self-heal cannot overwrite the \
             pinned revision; revert the commit in Git and re-enable automation"
        );
        Ok(())
    }

    /// Consumes the `ferriscd.io/operation` annotation a settled pass has honoured.
    ///
    /// One path for both operations, because both are the same annotation slot and both are
    /// one-shot requests:
    ///
    /// * a rollback's pin and its `Warning` condition now live in `/status`, so leaving the request
    ///   behind would keep asking for the same rollback on every requeue (`T10.5`);
    /// * a manual sync leaves no trace at all, and [`manual_operation`] reads this annotation — so
    ///   leaving it behind would keep bypassing `automated: None` (and `selfHeal: false`) on every
    ///   requeue forever, and an API `POST .../sync` would block every later sync/rollback (finding
    ///   `P14-C1`).
    ///
    /// `value` is the exact annotation value that was read, which is what the log line reports; it is
    /// never interpreted here.
    async fn consume_operation(
        &self,
        app: &Application,
        value: &str,
        rollback: Option<&RollbackRequested>,
    ) -> Result<(), ReconcileError> {
        let owner = TrackingOwner::for_application(app).ok_or_else(|| ReconcileError::Invalid {
            message: "the Application has no metadata.namespace, so its annotations cannot be \
                      patched"
                .to_owned(),
        })?;
        self.applier
            .patch_application(ApplicationPatch {
                namespace: &owner.namespace,
                name: &owner.name,
                patch: serde_json::json!({
                    "metadata": { "annotations": { annotations::OPERATION: serde_json::Value::Null } }
                }),
            })
            .await?;
        match rollback {
            Some(rollback) => tracing::info!(
                app.namespace = %owner.namespace,
                app.name = %owner.name,
                operation = %value,
                history_id = rollback.decision.target.history_id,
                revision = %rollback.decision.pinned_revision(),
                "rollback applied: consumed the ferriscd.io/operation annotation"
            ),
            None => tracing::info!(
                app.namespace = %owner.namespace,
                app.name = %owner.name,
                operation = %value,
                "manual sync settled: consumed the ferriscd.io/operation annotation"
            ),
        }
        Ok(())
    }

    /// Assesses the health of the desired set from this pass's live read (`T09.5`).
    ///
    /// `scheduled` is the part of `resources` a *later* wave of the running operation owns
    /// (finding M3): those resources have deliberately not been created yet, so they are
    /// `Progressing` (scheduled) instead of `Missing`.
    fn assess_health(
        &self,
        resources: &[DesiredResource],
        live: &LiveStateMap,
        applied: &Inventory,
        scheduled: &BTreeSet<ResourceKey>,
    ) -> HealthSummary {
        let inputs = health_inputs(resources, live, applied, scheduled);
        health::assess(&inputs, &self.health, &self.health_config)
    }

    /// Resolves the `AppProject` an `Application` references and builds its policy (`T12.1`).
    ///
    /// The project is fetched once per reconcile from the control-plane namespace (a scoped read,
    /// never a cluster-wide informer) and reduced to a pure [`AppProjectPolicy`] the engine can
    /// enforce offline.
    ///
    /// # Errors
    ///
    /// * [`PolicyError::ProjectNotFound`] when the referenced project does not exist — terminal, so
    ///   an operator sees "create the AppProject" instead of an unexplained refusal.
    /// * [`ReconcileError::Invalid`] when no project source is wired at all: a pipeline that cannot
    ///   enforce policy must not sync, and must not pretend the project is permissive.
    /// * Any API failure of the fetch itself (retryable by classification).
    async fn load_project_policy(
        &self,
        app: &Application,
    ) -> Result<AppProjectPolicy, ReconcileError> {
        let Some(source) = self.project_source.as_deref() else {
            return Err(ReconcileError::Invalid {
                message: "no AppProject source is wired into the sync pipeline, so AppProject \
                          policy cannot be enforced; refusing to sync (wire `ApiProjectSource` \
                          when building the pipeline)"
                    .to_owned(),
            });
        };
        let project = source.get(&app.spec.project).await?;
        let Some(project) = project else {
            return Err(ReconcileError::Policy(PolicyError::ProjectNotFound {
                project: app.spec.project.clone(),
                namespace: self.application_scope.control_plane().to_owned(),
                application: format!("{}/{}", app.namespace().unwrap_or_default(), app.name_any()),
            }));
        };
        Ok(AppProjectPolicy::from_project(&project))
    }

    /// Evaluates the pre-sync policy gate over the rendered bundle (`T20.2`).
    ///
    /// The rules in force are the union of `AppProject.spec.policyRules[]` and the cluster-wide
    /// `ConfigMap/ferriscd-policies-cm`. Both are read per reconcile through a scoped seam (a
    /// namespaced `GET`, never a cluster-wide informer), while the **evaluation** is the engine's
    /// pure, bounded function: no cluster call, no clock, no process, no filesystem.
    ///
    /// # One `GET` per reconcile
    ///
    /// Reading the cluster-wide rules is exactly **one** namespaced `GET` of
    /// `ConfigMap/ferriscd-policies-cm` per reconcile pass (a 404 means "none configured" and is
    /// not an error). There is no watch and no cache: a policy edit takes effect on the next
    /// reconcile, and the read costs one request against the control-plane namespace — the same
    /// shape as the `AppProject` read above. It is skipped entirely when no rule source is wired
    /// (a cluster that configures no cluster-wide rules).
    ///
    /// # One rule budget, for both sources
    ///
    /// There is exactly one limit — [`MAX_POLICY_RULES`] — and it applies to the **union**, not to
    /// each source separately. Exceeding it is a refusal with a synthesized blocking `<rule-budget>`
    /// violation (never a silently narrowed rule set, which would be a policy bypass):
    ///
    /// | Project rules | ConfigMap rules | Verdict |
    /// |---|---|---|
    /// | ≤ 32 | 0 | project rules are in force |
    /// | 0 | ≤ 32 | the cluster-wide rules are in force |
    /// | 20 | 12 | one union of 32, all in force |
    /// | 33 | 0 | refused: the project alone is over the budget |
    /// | 20 | 13 | refused: the union is over the budget |
    ///
    /// Violations are returned as data, not as errors — `GET .../diff` has to be able to *show* a
    /// refused bundle — and only [`Self::prepare_pass`]'s `Apply` branch turns a blocking verdict
    /// into the terminal [`ReconcileError::PolicyGate`].
    ///
    /// # Errors
    ///
    /// Only the rule *reads* fail: an unreadable `ConfigMap` is retried as an API error, and one
    /// that does not parse is a terminal [`ReconcileError::Invalid`] — a policy the controller
    /// cannot read is never treated as "no policy".
    async fn policy_gate_for(
        &self,
        app: &Application,
        policy: &AppProjectPolicy,
        resources: &[DesiredResource],
    ) -> Result<PolicyGateOutcome, ReconcileError> {
        // Finding H1: the project list is capped *and* the overflow is reported, so the pass can
        // refuse instead of evaluating the first 32 rules of 40.
        let (mut rules, project_overflowed) =
            PolicyRule::set_from_project_spec(&policy.spec().policy_rules);
        if project_overflowed {
            return Ok(rule_budget_outcome(
                policy.spec().policy_rules.len(),
                policy.project_name(),
            ));
        }
        if let Some(source) = &self.policy_rule_source {
            rules.extend(source.rules().await?);
        }
        if rules.is_empty() {
            return Ok(PolicyGateOutcome::default());
        }
        // The union is what counts: a project at the cap plus a cluster-wide rule would otherwise
        // silently drop the cluster rule the security team relies on.
        if rules.len() > MAX_POLICY_RULES {
            return Ok(rule_budget_outcome(rules.len(), policy.project_name()));
        }
        let span = tracing::info_span!(
            "policy_gate",
            project = %policy.project_name(),
            rules = rules.len(),
            resources = resources.len(),
        );
        // CPU-only and bounded (`MAX_POLICY_RULES` x `MAX_POLICY_RESOURCES` x a step budget), so it
        // runs inline: there is no blocking I/O here to move onto a `spawn_blocking` worker.
        let _guard = span.enter();
        let outcome = self.policy_gate.evaluate(&PolicyGateInput {
            app,
            rules: &rules,
            resources,
        });
        if !outcome.allowed() {
            warn!(
                app.namespace = %app.namespace().unwrap_or_default(),
                app.name = %app.name_any(),
                blocking = outcome.blocking_count(),
                advisories = outcome.advisories().count(),
                "the pre-sync policy gate refused this bundle: nothing was applied or pruned"
            );
        }
        Ok(outcome)
    }

    /// Compiles and evaluates the project's `spec.syncWindows` for this `Application` (`T17.4`).
    ///
    /// Three things happen here, in this order:
    ///
    /// 1. every window is compiled once (an unparseable entry is kept as a deny-all reason — the
    ///    evaluation never silently drops a broken change freeze);
    /// 2. the verdict is computed for `(application name, namespace, destination cluster)` at the
    ///    pass's own `now`;
    /// 3. for a project that declares windows — or whose `/status` still records the condition
    ///    (finding H-A: an operator who deleted *every* window must still get the stale report
    ///    removed) — the `AppProject` `/status` is synchronised with that verdict: an unparseable
    ///    entry sets a `Ready=False` (`reason=SyncWindowInvalid`) condition naming the offending
    ///    list entry, and a project whose windows all evaluate **clears** it again (finding H2) —
    ///    otherwise `kubectl describe appproject` would keep announcing a change freeze the operator
    ///    already fixed.
    ///
    /// Reporting is best effort: the sync is denied either way, so a failure to *describe* the
    /// problem must not be escalated into a retryable reconcile error.
    ///
    /// **Nothing is written in [`PassMode::Preview`]** (finding M2). The control-plane API's
    /// `GET .../diff` runs this very code in-process; a read-only request must not patch another
    /// object's `/status`, and the verdict it needs is in the returned [`SyncWindowVerdict`]
    /// anyway.
    async fn evaluate_sync_windows(
        &self,
        policy: &AppProjectPolicy,
        app: &Application,
        now: &Time,
        mode: PassMode,
    ) -> SyncWindowVerdict {
        let windows = SyncWindowSet::from_spec(policy.spec());
        let namespace = app.namespace().unwrap_or_default();
        let name = app.name_any();
        let project = policy.project_name();
        let target = SyncWindowTarget::new(&name, &namespace, &app.spec.destination.cluster);
        let verdict = windows.evaluate(now.0, &target);

        if windows.invalid().is_empty() {
            // The windows evaluate again: the recorded condition (if any) is stale, and the
            // warning was about a state that no longer holds.
            self.clear_invalid_window_report(project);
        } else {
            let message = verdict.message(now.0);
            let first = self.note_invalid_window_report(project);
            if first {
                warn!(
                    app.namespace = %namespace,
                    app.name = %name,
                    project = %project,
                    %message,
                    "AppProject spec.syncWindows cannot be evaluated; every sync of this project is \
                     denied (fail closed)"
                );
            } else {
                // Finding M3: a project that stays broken denies every pass, so the same warning
                // would be logged by every reconcile forever. The first one is the actionable line;
                // the repeats are debug so they do not bury everything else.
                tracing::debug!(
                    app.namespace = %namespace,
                    app.name = %name,
                    project = %project,
                    %message,
                    "AppProject spec.syncWindows still cannot be evaluated (already reported)"
                );
            }
        }

        if mode == PassMode::Apply
            // Finding H-A: the gate is "declares windows **or** still carries the condition". An
            // operator who deletes every window leaves nothing in the spec that asks for a report,
            // so the recorded condition is the only evidence that the stale one has to be removed —
            // and a project that never declared windows records no condition, so it still costs no
            // `/status` read or write at all (the zero-write guarantee).
            && (policy.spec().has_sync_windows() || policy.records_sync_window_invalid())
            && let Some(sink) = self.project_status.as_deref()
        {
            // `None` clears: the sink derives its own generation from the project it reads, so
            // this pipeline never supplies one (finding H1). `sync_window_condition` answers `None`
            // for an empty `invalid` list, which is the same "evaluates again" case (finding M-1).
            let condition = sync_window_condition(windows.invalid(), now.clone());
            if let Err(err) = sink.report(project, condition).await {
                warn!(
                    project = %project,
                    error = %err,
                    "failed to record the AppProject syncWindows condition"
                );
            }
        }
        verdict
    }

    /// Records that `project`'s unusable `spec.syncWindows` is being logged, answering whether
    /// this is the **first** time (`true`) or a repeat (`false`) — finding M3.
    fn note_invalid_window_report(&self, project: &str) -> bool {
        // A poisoned lock only means another pass panicked while taking it; the answer is a log
        // rate limit, so recovering the guard is strictly better than failing the reconcile.
        let mut warned = match self.invalid_window_warned.lock() {
            Ok(warned) => warned,
            Err(poisoned) => poisoned.into_inner(),
        };
        warned.insert(project.to_owned())
    }

    /// Forgets a previous "cannot be evaluated" report for `project`, which now evaluates.
    fn clear_invalid_window_report(&self, project: &str) {
        let mut warned = match self.invalid_window_warned.lock() {
            Ok(warned) => warned,
            Err(poisoned) => poisoned.into_inner(),
        };
        warned.remove(project);
    }

    /// Resolves the revision and renders the desired manifest set.
    ///
    /// Rendering goes through the Phase 11 pipeline (`T11.1`): the renderer is selected by
    /// `spec.source.renderer` (`Auto` → `Chart.yaml`/`kustomization.yaml` detection, else plain
    /// YAML) and every byte it produces flows through the same Phase 03 parse and Phase 04
    /// normalize steps a plain-YAML bundle does. The pipeline returns the bundle already tier
    /// sorted, and its result cache is keyed on the full render tuple, so a periodic requeue at an
    /// unchanged commit costs one hash lookup instead of a `kustomize`/`helm` subprocess.
    ///
    /// `pinned` overrides the source's requested revision (`T10.5`): a rollback — or an application
    /// still holding a rollback warning — must render the revision it was pinned to, never the tip.
    /// For a Git source that is a commit SHA, for an OCI source (`T18.4`) a manifest digest.
    ///
    /// The `AppProject` policy has already authorized this source before this point
    /// ([`Self::prepare_pass`]), which is what keeps an unauthorized `oci://` URL from becoming an
    /// SSRF probe against an internal registry (trap guard `T18.4`).
    /// Returns the `ferriscd.io/refresh` token if it is non-empty and has not yet been honoured
    /// for this `Application` (matching both object key and UID).
    ///
    /// `ferriscd.io/refresh` is written by manual refreshes and webhooks and stays on
    /// `metadata.annotations` afterwards. Tracking `(uid, token)` per `Application` ensures a new
    /// token (or a re-created `Application` with a new UID) bypasses the revision TTL cache once
    /// while subsequent periodic passes with the same token reuse the cache.
    fn pending_refresh_token(&self, app: &Application) -> Option<String> {
        let token = app
            .metadata
            .annotations
            .as_ref()
            .and_then(|annotations| annotations.get(annotations::REFRESH))
            .map(String::as_str)
            .map(str::trim)
            .filter(|token| !token.is_empty())?;
        let key = crate::controller::object_key(app);
        let uid = app.metadata.uid.as_deref();
        let tokens = crate::lock_recover(&self.honoured_refresh_tokens);
        if tokens
            .get(&key)
            .is_some_and(|(seen_uid, seen_token)| seen_uid.as_deref() == uid && seen_token == token)
        {
            return None;
        }
        Some(token.to_owned())
    }

    fn record_refresh_token(&self, app: &Application, token: String) {
        const MAX_HONOURED_REFRESH_TOKENS: usize = 4096;
        let key = crate::controller::object_key(app);
        let mut tokens = crate::lock_recover(&self.honoured_refresh_tokens);
        if !tokens.contains_key(&key) {
            // Check, evict, and insert under the same lock so concurrent reconciles can never
            // push the map past `MAX_HONOURED_REFRESH_TOKENS`.
            while tokens.len() >= MAX_HONOURED_REFRESH_TOKENS {
                let Some(victim) = tokens.keys().next().cloned() else {
                    break;
                };
                tokens.remove(&victim);
            }
        }
        tokens.insert(key, (app.metadata.uid.clone(), token));
    }

    fn forget_refresh_token(&self, app: &Application) {
        crate::lock_recover(&self.honoured_refresh_tokens)
            .remove(&crate::controller::object_key(app));
    }

    fn forget_refresh_token_ref(&self, namespace: Option<&str>, name: &str) {
        let key = format!("{}/{}", namespace.unwrap_or_default(), name);
        crate::lock_recover(&self.honoured_refresh_tokens).remove(&key);
    }

    async fn fetch_desired(
        &self,
        app: &Application,
        pinned: Option<&str>,
        discovery: &DiscoveryCache,
        hard_refresh: bool,
    ) -> Result<(SourceRevisions, Vec<DesiredResource>), ReconcileError> {
        // `T20.1`: `spec.sources` renders through the composition path; a `v1.0` `spec.source`
        // keeps its exact pre-`T20.1` code path (including the OCI digest fast path), so nothing
        // about a single-source `Application` changes.
        if app.spec.is_multi_source() {
            return self
                .fetch_multi_source_desired(app, pinned, discovery, hard_refresh)
                .await;
        }
        match (app.spec.primary_git_source(), app.spec.primary_oci_source()) {
            (Some(_), _) => {
                self.fetch_git_desired(app, pinned, discovery, hard_refresh)
                    .await
            }
            (None, Some(oci)) => {
                let oci = oci.clone();
                let pinned = pinned.map(str::to_owned);
                self.fetch_oci_desired(app, &oci, pinned.as_deref(), discovery)
                    .await
            }
            // `ApplicationSpec::validate` already rejects this, so the arm exists to keep the
            // function total without an `unwrap`.
            (None, None) => Err(ReconcileError::Invalid {
                message: "spec.source must set exactly one of `git` or `oci`".to_owned(),
            }),
        }
    }

    /// Fetches, composes, and renders a multi-source `Application` (`T20.1`).
    ///
    /// The order is deliberate and is what makes the pass deterministic and atomic:
    ///
    /// 1. **Resolve** every declared source's revision (a Git `rev-parse`, an OCI digest lookup).
    ///    Nothing is rendered yet, and a failure here leaves the cluster untouched.
    /// 2. **Build the identity list** — `(url, revision, path, ref)` per source — which is the
    ///    render cache key's multi-source half. Resolving first is what lets the key include a
    ///    source that has not been materialized yet.
    /// 3. **Materialize** the worktrees this pass actually needs: every support source (it has no
    ///    bundle of its own, so its files can only be read from a checkout) and every source that
    ///    carries a `ref` alias (another source may address it as `$ref/...`).
    /// 4. **Probe** the render cache for each rendered entry with the full composite key. A hit
    ///    skips the artifact download *and* the renderer subprocess — the `T18.4` property is
    ///    preserved for a multi-source chart, at the cost of one digest resolution for a movable
    ///    tag (the composite key cannot be computed before every revision is known).
    /// 5. **Render** the misses in declaration order and concatenate. Duplicate GKNN detection runs
    ///    on the concatenated set downstream ([`Self::prepare`]), so two sources can never silently
    ///    ship the same object.
    async fn fetch_multi_source_desired(
        &self,
        app: &Application,
        pinned: Option<&str>,
        discovery: &DiscoveryCache,
        hard_refresh: bool,
    ) -> Result<(SourceRevisions, Vec<DesiredResource>), ReconcileError> {
        let sources = declared_sources(&app.spec);
        if sources.is_empty() {
            return Err(ReconcileError::Invalid {
                message: "spec.sources must declare at least one source".to_owned(),
            });
        }
        // `T20.1` finding H2: a rollback pin that cannot be decomposed into per-source revisions is
        // refused *here*, before the first resolve call — never handed to a resolver as an opaque
        // composite digest.
        let pins = per_source_pins(app, &sources, pinned)?;

        // Helm's `.Capabilities.KubeVersion` must match the destination cluster, and it is part of
        // the render cache key, so the snapshot is refreshed once for the whole pass.
        discovery.ensure_fresh().await?;
        let kube_version = discovery.kube_version();

        // 1. Resolve every revision. A failure aborts the pass before anything is written.
        let mut revisions: Vec<String> = Vec::with_capacity(sources.len());
        for (index, source) in sources.iter().enumerate() {
            let pin = pins.get(index).and_then(|pin| pin.as_deref());
            let revision = self
                .resolve_source_revision(source, pin, hard_refresh)
                .await?;
            revisions.push(revision);
        }
        let revisions = SourceRevisions::new(revisions);

        // 2. The composite identity list every rendered entry's cache key carries.
        let identities: Vec<SourceIdentity> = sources
            .iter()
            .zip(&revisions.all)
            .map(|(source, revision)| SourceIdentity {
                url: source.spec.repo_url().to_owned(),
                revision: revision.clone(),
                path: source.spec.source_path().to_owned(),
                alias: source.alias.clone(),
            })
            .collect();

        // 3. Worktrees this pass needs regardless of the cache.
        //
        // `aliased` is filled as the worktrees are pushed, so building the `$ref` map is one pass
        // over the declared sources rather than a scan per source (a 16-entry list stayed correct
        // but was quadratic).
        let mut roots: Vec<ferriscd_engine::repo::RepoCheckout> = Vec::with_capacity(sources.len());
        let mut root_indices: BTreeMap<usize, usize> = BTreeMap::new();
        let mut aliased: Vec<(String, usize)> = Vec::new();
        for (index, source) in sources.iter().enumerate() {
            let needed = !source.renders || !source.alias.is_empty();
            if !needed {
                continue;
            }
            let checkout = self
                .materialize_source(source, &revisions.all[index])
                .await?;
            if !source.alias.is_empty() {
                aliased.push((source.alias.clone(), roots.len()));
            }
            root_indices.insert(index, roots.len());
            roots.push(checkout);
        }
        // Canonicalization is blocking filesystem work, so it runs off the async worker — exactly
        // like every checkout/extraction step of a multi-source pass.
        let source_roots = SourceRoots::canonicalize(
            aliased
                .iter()
                .map(|(alias, slot)| (alias.clone(), roots[*slot].root_dir().to_path_buf())),
        )
        .await?;

        // 4/5. Render every entry that declares a renderer, in declaration order.
        let mut resources: Vec<DesiredResource> = Vec::new();
        for (index, source) in sources.iter().enumerate() {
            if !source.renders {
                continue;
            }
            let revision = &revisions.all[index];
            // The probe does not need a checkout: the key is the composite identity, not a path.
            let probe = RenderContext::for_application_source(
                std::path::PathBuf::new(),
                app,
                &source.spec,
                &kube_version,
            )
            .with_commit_sha(revision.clone())
            .with_loader_config(self.loader.clone())
            .with_binaries(self.renderer_binaries.clone())
            .with_sources(identities.clone())
            .with_source_roots(source_roots.clone());
            if let Some(cached) = self.render.cached(&probe) {
                tracing::debug!(
                    app.namespace = %app.namespace().unwrap_or_default(),
                    app.name = %app.name_any(),
                    source = %manifest::redact_repo_url(source.spec.repo_url()),
                    revision = %revision,
                    "multi-source bundle already rendered; serving the render cache"
                );
                resources.extend(cached.as_ref().iter().cloned());
                // The cache-hit counter is cumulative and bridged as a delta, so a pass that is
                // served entirely from the cache still has to sample it — otherwise "the same
                // revisions cost zero renderer subprocesses" is invisible to `/metrics`.
                self.record_render_metrics();
                continue;
            }
            let checkout = match root_indices.get(&index) {
                Some(slot) => &roots[*slot],
                None => {
                    let checkout = self.materialize_source(source, revision).await?;
                    let slot = roots.len();
                    roots.push(checkout);
                    root_indices.insert(index, slot);
                    &roots[slot]
                }
            };
            let context = RenderContext::for_application_source(
                checkout.root_dir().to_path_buf(),
                app,
                &source.spec,
                &kube_version,
            )
            .with_commit_sha(revision.clone())
            .with_loader_config(self.loader.clone())
            .with_binaries(self.renderer_binaries.clone())
            .with_sources(identities.clone())
            .with_source_roots(source_roots.clone());
            let render_span = tracing::info_span!(
                "manifest_render",
                commit_sha = %revision,
                path = %source.spec.source_path(),
            );
            let rendered = self.render.render(&context).instrument(render_span).await;
            self.record_render_metrics();
            resources.extend(rendered?.as_ref().iter().cloned());
        }
        Ok((revisions, resources))
    }

    /// Resolves the revision of one declared source (`T20.1`).
    ///
    /// `pin` (a rollback target) overrides the source's own requested revision, exactly like
    /// [`Self::fetch_git_desired`]'s `pinned` does for a single-source `Application`.
    async fn resolve_source_revision(
        &self,
        source: &DeclaredSource,
        pin: Option<&str>,
        hard_refresh: bool,
    ) -> Result<String, ReconcileError> {
        if let Some(git) = source.spec.git_source() {
            let git_source = GitSource::new(
                git.repo_url.clone(),
                pin.map(str::to_owned)
                    .unwrap_or_else(|| git.target_revision.clone()),
                git.path.clone(),
            );
            git_source.validate(self.url_policy)?;
            let credentials = self.credentials_for(&git_source.repo_url).await?;
            let fetch_started = std::time::Instant::now();
            let resolved = if hard_refresh {
                self.repos
                    .resolve_revision_fresh(&git_source, &credentials)
                    .await
            } else {
                self.repos.resolve_revision(&git_source, &credentials).await
            };
            if let Some(metrics) = &self.metrics {
                metrics.record_git_fetch(fetch_started.elapsed());
            }
            return Ok(resolved?.commit_sha);
        }
        let Some(oci) = source.spec.oci_source() else {
            return Err(ReconcileError::Invalid {
                message: "each declared source must set exactly one of `git` or `oci`".to_owned(),
            });
        };
        let client = self.oci.as_deref().ok_or_else(|| ReconcileError::Invalid {
            message: "spec.sources declares an OCI artifact but no OCI registry client is wired.                       No artifact was fetched and nothing in the cluster was changed."
                .to_owned(),
        })?;
        let oci_source = OciSource::new(
            oci.url.clone(),
            pin.is_none().then(|| oci.tag.clone()).flatten(),
            pin.map(str::to_owned).or_else(|| oci.digest.clone()),
            oci.path.clone(),
        );
        oci_source.validate(self.oci_url_policy)?;
        // A pinned digest is authoritative: nothing to resolve and nothing to dial.
        if let Some(digest) = oci_source.digest.clone()
            && oci_source.tag.is_none()
        {
            return Ok(digest);
        }
        let credentials = self.credentials_for(&oci_source.url).await?;
        let fetch_started = std::time::Instant::now();
        let resolved = client.resolve_digest(&oci_source, &credentials).await;
        if let Some(metrics) = &self.metrics {
            metrics.record_source_fetch(crate::metrics::SourceKind::Oci, fetch_started.elapsed());
        }
        Ok(resolved?.manifest_digest)
    }

    /// Materializes the read-only worktree of one declared source at a resolved revision (`T20.1`).
    async fn materialize_source(
        &self,
        source: &DeclaredSource,
        revision: &str,
    ) -> Result<ferriscd_engine::repo::RepoCheckout, ReconcileError> {
        if let Some(git) = source.spec.git_source() {
            let git_source =
                GitSource::new(git.repo_url.clone(), revision.to_owned(), git.path.clone());
            git_source.validate(self.url_policy)?;
            let credentials = self.credentials_for(&git_source.repo_url).await?;
            let fetch_started = std::time::Instant::now();
            let checkout = self
                .repos
                .checkout(&git_source, revision, &credentials)
                .await;
            if let Some(metrics) = &self.metrics {
                metrics.record_git_fetch(fetch_started.elapsed());
            }
            return checkout.map_err(ReconcileError::from);
        }
        let Some(oci) = source.spec.oci_source() else {
            return Err(ReconcileError::Invalid {
                message: "each declared source must set exactly one of `git` or `oci`".to_owned(),
            });
        };
        let client = self.oci.as_deref().ok_or_else(|| ReconcileError::Invalid {
            message: "spec.sources declares an OCI artifact but no OCI registry client is wired.                       No artifact was fetched and nothing in the cluster was changed."
                .to_owned(),
        })?;
        let oci_source = OciSource::new(
            oci.url.clone(),
            oci.tag.clone(),
            Some(revision.to_owned()),
            oci.path.clone(),
        );
        oci_source.validate(self.oci_url_policy)?;
        let credentials = self.credentials_for(&oci_source.url).await?;
        let fetch_started = std::time::Instant::now();
        let checkout = client
            .fetch_artifact(&oci_source, revision, &credentials)
            .await;
        if let Some(metrics) = &self.metrics {
            metrics.record_source_fetch(crate::metrics::SourceKind::Oci, fetch_started.elapsed());
        }
        checkout.map_err(ReconcileError::from)
    }

    /// Fetches and renders a Git-backed `Application` (the `v1.0` path, unchanged).
    async fn fetch_git_desired(
        &self,
        app: &Application,
        pinned: Option<&str>,
        discovery: &DiscoveryCache,
        hard_refresh: bool,
    ) -> Result<(SourceRevisions, Vec<DesiredResource>), ReconcileError> {
        let git = app
            .spec
            .primary_git_source()
            .ok_or_else(|| ReconcileError::Invalid {
                message: "spec.source.git is required for a Git-backed Application".to_owned(),
            })?;
        let source = GitSource::new(
            git.repo_url.clone(),
            pinned
                .map(str::to_owned)
                .unwrap_or_else(|| git.target_revision.clone()),
            git.path.clone(),
        );
        // Explicit, configurable local-repository policy: `Production` rejects `file://` and
        // bare local paths, so a misconfigured `Application` cannot read the pod's filesystem.
        source.validate(self.url_policy)?;

        // `T12.4`: the credentials come from a `ferriscd.io/secret-type=repository` Secret in the
        // control-plane namespace. No match is `Anonymous` (public repositories keep working);
        // an unusable Secret is a terminal error instead of a silent anonymous clone.
        let credentials = self.credentials_for(&source.repo_url).await?;
        // `T15.1`: resolve + checkout is the Git work of one pass (both go through the `RepoCache`,
        // which carries the mirror/worktree state), so they are timed together. The observation is
        // recorded for a failed fetch too — the latency of a timeout is exactly what an operator
        // needs — and the histogram carries only the enum label `source_kind="git"`, so neither the
        // URL nor the error can widen it.
        let fetch_started = std::time::Instant::now();
        let git_span = tracing::info_span!(
            "git_fetch",
            repo = %manifest::redact_repo_url(&source.repo_url),
            target_revision = %source.target_revision,
        );
        let fetched: Result<_, ReconcileError> = async {
            let resolved = if hard_refresh {
                self.repos
                    .resolve_revision_fresh(&source, &credentials)
                    .await?
            } else {
                self.repos.resolve_revision(&source, &credentials).await?
            };
            let checkout = self
                .repos
                .checkout(&source, &resolved.commit_sha, &credentials)
                .await?;
            Ok((resolved, checkout))
        }
        .instrument(git_span)
        .await;
        if let Some(metrics) = &self.metrics {
            // `record_git_fetch` *is* the `source_kind="git"` observation (it writes the historical
            // unlabelled family and forwards to `record_source_fetch`), so it is recorded once. A
            // second `record_source_fetch` call here would double every Git observation in
            // `ferriscd_source_fetch_duration_seconds_count{source_kind="git"}` (finding H1).
            metrics.record_git_fetch(fetch_started.elapsed());
        }
        let (resolved, checkout) = fetched?;

        // Helm's `.Capabilities.KubeVersion` must match the destination cluster, so the discovery
        // snapshot has to be populated *before* the render. This is TTL-gated: an already-fresh
        // snapshot costs no API call. For a remote cluster this is that cluster's snapshot, so a
        // chart templated with `.Capabilities.KubeVersion` renders the version it will meet.
        discovery.ensure_fresh().await?;

        let context = RenderContext::for_application(
            checkout.root_dir().to_path_buf(),
            app,
            &discovery.kube_version(),
        )
        .with_commit_sha(resolved.commit_sha.clone())
        .with_loader_config(self.loader.clone())
        .with_binaries(self.renderer_binaries.clone());

        // File I/O, YAML parsing, and the renderer subprocess all run off the Tokio worker pool
        // inside the pipeline.
        let render_span = tracing::info_span!(
            "manifest_render",
            commit_sha = %resolved.commit_sha,
            path = %source.path,
        );
        let rendered = self.render.render(&context).instrument(render_span).await;
        // `T15.1`: the render cache owns the `hits`/`misses` counters; the recorder turns the
        // increase into `ferriscd_render_cache_total{outcome="hit|miss"}`. Sampled on a failed
        // render too, because a miss is counted before the renderer runs.
        if let Some(metrics) = &self.metrics {
            metrics.record_render_cache(self.render.cache().stats());
        }
        let rendered = rendered?;
        // The pipeline hands back a shared, already-normalized bundle; stamping ownership below
        // mutates the resources, so this pass needs its own copy.
        Ok((
            SourceRevisions::single(resolved.commit_sha),
            rendered.as_ref().clone(),
        ))
    }

    /// Fetches and renders an OCI-backed `Application` (`T18.4`).
    ///
    /// The artifact flows through exactly the same render path as a Git checkout, so
    /// `PlainYaml`/`Kustomize`/`Helm` — and the whole Phase 03/04 parse-and-normalize chain — behave
    /// identically; the only difference is how the read-only checkout was produced. Three rules make
    /// this cheap and safe:
    ///
    /// 1. **The digest is the revision.** `status.sync.lastSyncedRevision`, every
    ///    `status.history[].revision`, and the render cache key all carry `sha256:<64-hex>`, so the
    ///    existing `sourceChanged` decision gate, rollback, and history views work untouched.
    /// 2. **A cached digest costs nothing.** When the digest is already known without asking the
    ///    registry — a pinned `spec.source.oci.digest`, or a rollback pin from `status.history` — the
    ///    render cache is probed *before* the artifact is resolved or downloaded. A hit therefore
    ///    issues **zero** registry requests and starts **zero** renderer subprocesses, which is what
    ///    makes a periodic requeue of an unchanged digest free.
    /// 3. **A pin means a pin — but a moved tag is reported.** A pinned digest is authoritative for
    ///    *what is fetched*: the artifact is asked for by `digest` and verified byte for byte. When
    ///    the operator wrote **both** a `tag` and a `digest` and the cache is cold, the tag is
    ///    resolved first (one `HEAD`) so that a tag which no longer points at the pin is a terminal
    ///    `OciDigestMismatch` instead of a silently ignored tag — which is exactly what
    ///    `spec.source.oci.digest` documents. A digest-only pin (and a rollback pin) resolves
    ///    nothing, and a warm cache still returns before any round trip, so rule 2 is untouched.
    ///
    /// `pinned` (a rollback target) overrides `tag`/`digest` exactly like the Git path overrides
    /// `targetRevision`, so "roll back to history entry N" redeploys that entry's digest.
    async fn fetch_oci_desired(
        &self,
        app: &Application,
        oci: &ferriscd_crd::OciSourceSpec,
        pinned: Option<&str>,
        discovery: &DiscoveryCache,
    ) -> Result<(SourceRevisions, Vec<DesiredResource>), ReconcileError> {
        let client = self.oci.as_deref().ok_or_else(|| ReconcileError::Invalid {
            message: "spec.source.oci is not served by this controller build: no OCI registry \
                      client is wired. No artifact was fetched and nothing in the cluster was \
                      changed."
                .to_owned(),
        })?;
        // The engine's reference type: the *effective* source, with the rollback pin replacing both
        // the tag and the digest.
        let source = OciSource::new(
            oci.url.clone(),
            pinned.is_none().then(|| oci.tag.clone()).flatten(),
            pinned.map(str::to_owned).or_else(|| oci.digest.clone()),
            oci.path.clone(),
        );
        // The transport policy is enforced here as well as inside the client, so a plaintext
        // registry can never be dialled by a pipeline whose client was built for production.
        source.validate(self.oci_url_policy)?;

        // Helm's `.Capabilities.KubeVersion` must match the destination cluster for OCI charts
        // exactly as it does for Git ones, and the render cache key contains it — so the snapshot is
        // refreshed before the probe, not after the download.
        discovery.ensure_fresh().await?;
        let kube_version = discovery.kube_version();
        let probe = |digest: &str| {
            RenderContext::for_application(std::path::PathBuf::new(), app, &kube_version)
                .with_commit_sha(digest.to_owned())
                .with_loader_config(self.loader.clone())
                .with_binaries(self.renderer_binaries.clone())
        };

        // Rule 2: a digest we already hold needs no registry round trip at all.
        if let Some(digest) = source.digest.clone()
            && let Some(cached) = self.render.cached(&probe(&digest))
        {
            tracing::debug!(
                app.namespace = %app.namespace().unwrap_or_default(),
                app.name = %app.name_any(),
                digest = %digest,
                "OCI artifact already rendered; serving the render cache without touching the \
                 registry"
            );
            self.record_render_metrics();
            return Ok((SourceRevisions::single(digest), cached.as_ref().clone()));
        }

        // `T12.4`/`T18.3`: registry credentials come from a
        // `ferriscd.io/secret-type=repository` Secret, matched on the effective `oci://` URL — and
        // only after `AppProjectPolicy::check_application` authorized that URL, so a credential is
        // never resolved for a project that does not permit the registry.
        let credentials = self.credentials_for(&source.url).await?;
        let fetch_started = std::time::Instant::now();
        let oci_span = tracing::info_span!(
            "oci_fetch",
            registry = %manifest::redact_repo_url(&source.url),
            reference = %source.requested_reference().unwrap_or_default(),
        );
        // Resolve (or take the pin), probe the cache once more, and download only on a real miss.
        // All three steps share one fetch span and one duration observation, because together they
        // are "what this pass spent on the registry".
        let fetched: Result<OciFetch, ReconcileError> = async {
            let digest = match (source.digest.clone(), source.tag.clone()) {
                // Rule 3: a digest *without* a tag is authoritative, so there is nothing to
                // resolve.
                (Some(digest), None) => digest,
                // A tag next to the pin is a claim the registry has to confirm: resolve it so a
                // moved tag surfaces as the terminal `OciDigestMismatch` the CRD documents, instead
                // of the tag being silently dropped and the pin fetched anyway. The warm-cache
                // probe above already returned, so this costs one `HEAD` only on a cold cache.
                (_pinned, _) => {
                    let resolved = client
                        .resolve_digest(&source, &credentials)
                        .await?
                        .manifest_digest;
                    // The client compares the resolved digest against `source.digest` and fails with
                    // a terminal `OciDigestMismatch`, so `resolved` *is* the pin when one is set.
                    resolved
                }
            };
            // A mutable tag may resolve to a digest that is already rendered: probe once more so a
            // reconcile that finds nothing new still skips the layer download and the renderer.
            if let Some(cached) = self.render.cached(&probe(&digest)) {
                return Ok(OciFetch::Cached {
                    digest,
                    bundle: cached,
                });
            }
            let checkout = client
                .fetch_artifact(&source, &digest, &credentials)
                .await?;
            Ok(OciFetch::Fetched { digest, checkout })
        }
        .instrument(oci_span)
        .await;
        if let Some(metrics) = &self.metrics {
            metrics.record_source_fetch(crate::metrics::SourceKind::Oci, fetch_started.elapsed());
        }
        let (digest, checkout) = match fetched? {
            OciFetch::Cached { digest, bundle } => {
                // A cached digest hit: no layer download and no subprocess.
                self.record_render_metrics();
                return Ok((SourceRevisions::single(digest), bundle.as_ref().clone()));
            }
            OciFetch::Fetched { digest, checkout } => (digest, checkout),
        };

        // The checkout was materialized by `fetch_artifact` (verified, bounded, and extracted inside
        // `spawn_blocking`); the render key is `(oci.url, digest, oci.path, …)` — the *effective*
        // spec source — so two OCI applications never collide, and a new digest is a new entry.
        let context =
            RenderContext::for_application(checkout.root_dir().to_path_buf(), app, &kube_version)
                .with_commit_sha(digest.clone())
                .with_loader_config(self.loader.clone())
                .with_binaries(self.renderer_binaries.clone());

        let render_span = tracing::info_span!(
            "manifest_render",
            commit_sha = %digest,
            path = %source.path,
        );
        let rendered = self.render.render(&context).instrument(render_span).await;
        self.record_render_metrics();
        let rendered = rendered?;
        Ok((SourceRevisions::single(digest), rendered.as_ref().clone()))
    }

    /// Bridges the render cache's counters to `ferriscd_render_cache_total` (`T15.1`).
    fn record_render_metrics(&self) {
        if let Some(metrics) = &self.metrics {
            metrics.record_render_cache(self.render.cache().stats());
        }
    }

    /// Rejects unsupported manifests, collects in-bundle CRDs/namespaces, refreshes discovery
    /// and normalizes the cluster-aware scope of every resource.
    async fn prepare(
        &self,
        resources: &mut [DesiredResource],
        destination_namespace: &str,
        discovery: &DiscoveryCache,
    ) -> Result<(Vec<InBundleCrd>, Vec<String>), ReconcileError> {
        for resource in resources.iter() {
            reject_unsupported(resource)?;
        }

        let in_bundle_crds = scope::collect_in_bundle_crds(resources)?;
        let in_bundle_namespaces: Vec<String> = resources
            .iter()
            .filter(|resource| resource.gvk.group.is_empty() && resource.gvk.kind == "Namespace")
            .map(|resource| resource.key.name.clone())
            .collect();

        // Refresh before scope normalization: a CRD installed by a previous sync must be
        // visible now (trap T6). A bundle that (re)defines CRDs forces the refresh instead of
        // waiting for the 5-minute TTL, otherwise a `DeferredPendingCrd` resource would spin on
        // a stale snapshot for minutes before its kind resolves.
        if in_bundle_crds.is_empty() {
            discovery.ensure_fresh().await?;
        } else {
            discovery.invalidate_and_refresh().await?;
        }
        scope::normalize_scopes(resources, destination_namespace, discovery, &in_bundle_crds)?;
        // Namespace injection can create GKNN collisions that were absent in the raw set. Hooks are
        // excluded: a `generateName` hook has no name at all, so two of them legitimately share a
        // GKNN — they are distinguishable only by their rendered id (`T10.3`, finding H2).
        manifest::check_duplicate_keys(resources.iter().filter(|resource| !is_hook(resource)))?;
        Ok((in_bundle_crds, in_bundle_namespaces))
    }

    /// Cleans up managed resources when the `Application` is being deleted.
    ///
    /// The cascade uses exactly the same [`OwnershipVerifiedPruner`] as a normal prune (T08.5),
    /// in **reverse apply order** (`sort_keys_prune_order`): a `Namespace` is deleted after the
    /// workloads inside it, and a `CustomResourceDefinition` after its custom resources. Deleting
    /// an `Application` can therefore never delete more than a prune would — every delete is
    /// re-verified against `ferriscd.io/tracking-id` on a freshly read object, and the
    /// `pruneCRDs`/`pruneNamespaces`/`ferriscd.io/prune=false` rails apply unchanged.
    ///
    /// For a real destination, enforce the same Application and AppProject checks as sync before
    /// resolving the target or its identity. A denial retains the finalizer without deleting.
    /// Use `ferriscd.io/force-delete: "true"` to abandon cleanup without pruning. An authorized
    /// destination that is no longer registered, or a blank cluster with no possible target,
    /// also releases the finalizer without pruning.
    ///
    /// Cleanup remains narrower than sync:
    ///
    /// * it only ever deletes keys that are in **this** `Application`'s `status.inventory`, i.e.
    ///   objects FerrisCD itself applied and stamped;
    /// * every delete re-reads the live object and re-verifies `ferriscd.io/tracking-id` before
    ///   issuing it (`OwnershipVerifiedPruner`), so a foreign object is retained, never deleted;
    /// * the `pruneCRDs`/`pruneNamespaces`/`ferriscd.io/prune=false` rails still apply;
    /// * it runs with the `Application`'s own identity (`T12.3`), so the API server's RBAC still
    ///   bounds what a tenant can cascade.
    ///
    /// Tenant Applications without a ServiceAccount never fall back to the controller identity.
    async fn cleanup_inner(
        &self,
        app: &Application,
        mode: CleanupMode,
    ) -> Result<CleanupOutcome, ReconcileError> {
        self.forget_refresh_token(app);
        if mode == CleanupMode::Orphan {
            // Non-cascading is the default: deleting an Application never deletes workloads.
            return Ok(CleanupOutcome::Completed);
        }

        let owner = TrackingOwner::for_application(app).ok_or_else(|| ReconcileError::Invalid {
            message: "the Application has no metadata.namespace".to_owned(),
        })?;
        let inventory = status_inventory(app)?;
        if inventory.is_empty() {
            return Ok(CleanupOutcome::Completed);
        }

        let options = app.spec.sync_options();
        // Use the same tenancy and AppProject checks as sync before resolving a real target or
        // an identity. A blank cluster has no target and retains the cleanup-only escape below.
        if !app.spec.destination.cluster.trim().is_empty() {
            let policy = self.load_project_policy(app).await?;
            policy.check_application(app, &self.application_scope)?;
            for key in inventory.keys() {
                policy.check_inventory_key(&app.spec.destination.cluster, key)?;
            }
        }
        // `T13.1` finding C5 + finding M-new-1: a destination cluster that cannot be resolved — its
        // `Secret` was deleted (or it was never registered), or `spec.destination.cluster` is blank
        // (a spec typo: `serde(default)` covers only the omitted field) — is reported as
        // `TargetUnavailable`, which releases the finalizer with a warning instead of wedging the
        // `Application` in `Terminating` forever: there is nothing left to delete with, and the
        // objects died with the cluster or its credentials.
        let target = match self.target_for(app) {
            Ok(target) => target,
            Err(ReconcileError::Cluster(err)) if err.blocks_cleanup() => {
                return Ok(CleanupOutcome::TargetUnavailable {
                    message: err.to_string(),
                });
            }
            Err(err) => return Err(err),
        };
        // `T12.3`: the cascade runs as the *Application's* identity, like the sync that created
        // the objects — a tenant `Application` must not be able to use the controller's privileges
        // to delete (or to fail to delete) its own namespace's resources. `access_for` is the same
        // resolution the sync path uses, so an unusable ServiceAccount fails here too (retaining
        // the finalizer, with `ferriscd.io/force-delete` as the documented escape hatch).
        let access = self.access_for(app, &target)?;
        let pruner = OwnershipVerifiedPruner::new(
            access.applier(),
            access.reader(),
            target.discovery(),
            &owner,
            &options,
        );
        let keys = sort_keys_prune_order(inventory.keys().cloned().collect());
        for key in keys {
            let hint = inventory.get(&key).map(|entry| entry.version.as_str());
            match pruner.prune(&key, hint).await? {
                PruneResult::Pruned => {}
                PruneResult::Retained(reason) => {
                    warn!(
                        resource = %key.canonical(),
                        reason = reason.as_str(),
                        "cascade cleanup kept a resource it may not delete"
                    );
                }
            }
        }
        Ok(CleanupOutcome::Completed)
    }
}

/// Builds the pre-sync policy gate a fresh pipeline starts with (`T20.2`).
///
/// A build **without** `opa-policy` gets the CEL-only gate, and a `Rego` rule is then a compile
/// error (fail closed). A build **with** `opa-policy` wires the audited embedded engine so a `Rego`
/// rule is reachable without any extra host wiring.
///
/// The feature is a property of the **build**, not of the command line: there is no
/// `ferriscd controller --features opa-policy`, because Cargo resolves features when the binary is
/// compiled. The shipped binary is built with `-p ferriscd-cli --features opa-policy` (forwarded
/// through `ferriscd-cli`'s and this crate's `opa-policy` features, or the image's
/// `FERRISCD_FEATURES` build arg); a build without it keeps a `Rego` rule a terminal compile error,
/// so a `Rego` policy can never be silently skipped.
fn default_policy_gate() -> PolicyGate {
    #[cfg(feature = "opa-policy")]
    {
        PolicyGate::new().with_rego(std::sync::Arc::new(
            ferriscd_engine::policy::RegorusEvaluator::new(),
        ))
    }
    #[cfg(not(feature = "opa-policy"))]
    {
        PolicyGate::new()
    }
}

/// The terminal message of a refused sync, built from the gate's blocking violations.
///
/// Bounded on purpose (the first few violations, then a count): the message reaches
/// `Application.status`, whose budget is shared by the whole object (trap T9).
fn policy_gate_message(outcome: &PolicyGateOutcome) -> String {
    const MAX_LISTED: usize = 5;
    let total = outcome.blocking_count();
    let mut listed: Vec<String> = outcome
        .blocking()
        .take(MAX_LISTED)
        .map(|violation| {
            format!(
                "{} on {}: {}",
                violation.rule, violation.resource_key, violation.message
            )
        })
        .collect();
    if total > listed.len() {
        listed.push(format!("and {} more", total - listed.len()));
    }
    format!("{}: {}", outcome.summary(), listed.join("; "))
}

/// The refusal for a rule set that will not fit in [`MAX_POLICY_RULES`] (`T20.2`, finding H1).
///
/// A synthesized **blocking** finding rather than a `ReconcileError`: the refusal then travels the
/// same path as every other policy refusal — `GET .../diff` shows it, `ferriscd app diff` exits `3`,
/// `/status` reports `PolicyGateViolation`, and nothing is applied or pruned. Silently evaluating
/// the first 32 rules of 40 would be the bypass this exists to prevent.
fn rule_budget_outcome(count: usize, project: &str) -> PolicyGateOutcome {
    let message = format!(
        "{count} policy rules are in force for project {project:?} (AppProject.spec.policyRules plus \
         ConfigMap/ferriscd-policies-cm), over the {MAX_POLICY_RULES}-rule limit; narrow the rule \
         set, or split the Application across projects"
    );
    PolicyGateOutcome {
        violations: vec![ferriscd_engine::policy::PolicyViolation {
            rule: "<rule-budget>".to_owned(),
            enforcement: ferriscd_engine::policy::PolicyEnforcement::Enforce,
            resource_key: "*".to_owned(),
            message,
        }],
        // No rule was evaluated: the whole pass is refused before the first expression runs.
        rules: 0,
        ..PolicyGateOutcome::default()
    }
}

/// The `PolicyAdvisory` condition for this pass (`T20.2`).
///
/// When rules *are* in force the condition is returned on every pass — `True` with the advisories,
/// `False`/`PolicyCompliant` without — so a stale advisory is always cleared.
///
/// With **no** rule in force the pass usually touches nothing (an `Application` without policies
/// must not gain a condition it did not have before `T20.2`) — but if a `PolicyAdvisory` is already
/// on `/status` (the rules were removed, or the project changed), it is cleared instead of lingering
/// forever: a stale warning trains operators to ignore warnings.
fn advisory_condition(outcome: &PolicyGateOutcome, app: &Application) -> Option<Condition> {
    if outcome.rules == 0 {
        let stale = app.status.as_ref().is_some_and(|status| {
            status
                .condition(ferriscd_engine::policy::CONDITION_POLICY_ADVISORY)
                .is_some()
        });
        if !stale {
            return None;
        }
    }
    Some(outcome.advisories_condition(app.metadata.generation, now()))
}

impl SyncPipeline for InventorySyncPipeline {
    fn apply<'a>(
        &'a self,
        app: &'a Application,
    ) -> BoxFuture<'a, Result<ApplyOutcome, ReconcileError>> {
        Box::pin(self.sync_apply(app))
    }

    fn cleanup<'a>(
        &'a self,
        app: &'a Application,
        mode: CleanupMode,
    ) -> BoxFuture<'a, Result<CleanupOutcome, ReconcileError>> {
        Box::pin(self.cleanup_inner(app, mode))
    }

    fn diff<'a>(
        &'a self,
        app: &'a Application,
    ) -> BoxFuture<'a, Result<DiffPreview, ReconcileError>> {
        Box::pin(self.diff_preview(app))
    }

    fn forget_app_ref(&self, namespace: Option<&str>, name: &str) {
        self.forget_refresh_token_ref(namespace, name);
    }
}

/// Implements the [`HookCluster`] seam for **one pass**, over that pass's cluster access.
///
/// Hooks are created with `Api::create` (see [`Applier::create`]) and are **not** stamped with a
/// `ferriscd.io/tracking-id`: their lifetime belongs to their delete policy, not to the pruner. The
/// health read deliberately goes through [`ClusterStateReader::get_object`] (no ownership
/// classification), because a hook object is neither `OwnedBySelf` nor foreign — it is simply not
/// part of Git.
///
/// It is a wrapper rather than an implementation on the pipeline because a hook must be created and
/// observed as the pass's identity (`T12.3`): a `PreSync` migration Job of a tenant `Application`
/// runs as that tenant's ServiceAccount, not as the controller.
struct PassHooks<'a> {
    pipeline: &'a InventorySyncPipeline,
    access: &'a ClusterAccess,
    /// The destination cluster's discovery cache (`T13.1`): a hook kind is resolved on the cluster
    /// the hook is created on.
    discovery: &'a DiscoveryCache,
}

impl HookCluster for PassHooks<'_> {
    fn create_hook<'a>(
        &'a self,
        resource: &'a DesiredResource,
    ) -> BoxFuture<'a, Result<DynamicObject, ReconcileError>> {
        Box::pin(async move {
            let gvk = kube::core::GroupVersionKind::gvk(
                &resource.gvk.group,
                &resource.gvk.version,
                &resource.gvk.kind,
            );
            let (api_resource, _) = self.discovery.resolve(&gvk).await?;
            self.access
                .applier()
                .create(CreateRequest {
                    resource,
                    api_resource: &api_resource,
                    namespace: resource.key.namespace.as_deref(),
                })
                .await
        })
    }

    fn delete_hook<'a>(
        &'a self,
        key: &'a ResourceKey,
        version_hint: &'a str,
    ) -> BoxFuture<'a, Result<DeleteOutcome, ReconcileError>> {
        Box::pin(async move {
            let api_resource = self
                .pipeline
                .resolve_hook_resource(self.discovery, key, version_hint)
                .await?;
            self.access
                .applier()
                .delete(DeleteRequest {
                    key,
                    api_resource: &api_resource,
                    namespace: key.namespace.as_deref(),
                })
                .await
        })
    }

    fn hook_health<'a>(
        &'a self,
        key: &'a ResourceKey,
        version_hint: &'a str,
    ) -> BoxFuture<'a, Result<Option<HealthStatus>, ReconcileError>> {
        Box::pin(async move {
            let api_resource = self
                .pipeline
                .resolve_hook_resource(self.discovery, key, version_hint)
                .await?;
            let object = self
                .access
                .reader()
                .get_object(&api_resource, key.namespace.as_deref(), &key.name)
                .await?;
            let Some(object) = object else {
                return Ok(None);
            };
            let inputs = [HealthInput::live(key, &object)];
            let summary =
                health::assess(&inputs, &self.pipeline.health, &self.pipeline.health_config);
            Ok(summary.resources.first().map(|entry| entry.health.status))
        })
    }
}

impl InventorySyncPipeline {
    /// Resolves the served [`ApiResource`] of a hook object.
    ///
    /// Resolved by `(group, kind)` — the same version-agnostic identity a [`ResourceKey`] carries
    /// (ADR-003), so a hook keeps working across an API version bump and the *served* version always
    /// comes from discovery rather than from the rendered manifest.
    async fn resolve_hook_resource(
        &self,
        discovery: &DiscoveryCache,
        key: &ResourceKey,
        version_hint: &str,
    ) -> Result<ApiResource, ReconcileError> {
        discovery
            .resolve_kind(&key.group, &key.kind)
            .await?
            .map(|(api_resource, _)| api_resource)
            .ok_or_else(|| {
                ReconcileError::Discovery(crate::discovery::DiscoveryError::NoMatchesForKind {
                    group: key.group.clone(),
                    version: version_hint.to_owned(),
                    kind: key.kind.clone(),
                })
            })
    }
}

/// The decision a resumed operation plans its waves with.
///
/// A running operation keeps applying its waves even when the diff gate would now `Skip` (say
/// `automated` was disabled mid-rollout, or the resource happens to be `Synced` already). This only
/// grants *permission*: the plan still refuses to touch a resource the dry-run classified as
/// `Synced` (`applyOutOfSyncOnly`), so the pass issues no mutating call it does not need.
fn forced_execute(decision: SyncDecision) -> SyncDecision {
    if decision.is_execute() {
        decision
    } else {
        SyncDecision::Execute(SyncTrigger::Manual)
    }
}

/// Whether this pass must **not** restart a terminally failed operation (finding M5).
///
/// `false` means "restart it": that is the case for every phase that is not a terminal failure, and
/// for a failed operation whose commit changed (a new revision is a new sync) or that the operator
/// explicitly asked for (`ferriscd.io/operation`). Anything else stays failed until one of those
/// happens, so a requeue can never re-run the hooks of a commit that already failed.
fn failed_operation_is_not_retried(request: &PassRequest<'_>, persisted: &OperationState) -> bool {
    if !matches!(
        persisted.phase,
        OperationPhase::Failed | OperationPhase::Error
    ) {
        return false;
    }
    let new_revision = persisted.revision.as_deref() != Some(request.revision);
    !(new_revision || manual_operation(request.app))
}

/// Turns a failure that happened *inside* a running operation into the error that still carries the
/// state the pass reached (finding H-NEW).
///
/// A hook created before the failure is tracked nowhere but in
/// `status.operationState.activeHooks`, and `apply_once` can only persist the state the error
/// carries. Returning the bare API error would therefore make the next pass see the created hook as
/// untracked and create a second `generateName` `Job` — a second database migration.
///
/// A terminal failure is not retried, so it is reported as the [`ReconcileError::SyncConflict`] the
/// rest of the pipeline uses for policy failures (it still carries the inventory that is true). It
/// carries the operation state too, **marked `Failed`** (finding H-A): dropping it made the next
/// requeue restart the operation with an empty `activeHooks` list and create a second
/// `generateName` `Job` — a second migration. Persisting the terminal phase is what makes
/// `failed_operation_is_not_retried` hold an unchanged commit on the terminal backoff instead; a new
/// revision or an explicit `ferriscd.io/operation` still restarts it.
fn mid_operation_error(
    request: &PassRequest<'_>,
    error: &ReconcileError,
    inventory: &Inventory,
    operation: Option<OperationState>,
) -> ReconcileError {
    let message = error.to_string();
    let revision = Some(request.revision.to_owned());
    // `T20.1` finding M1: the failed pass resolved its sources, so the identity and the per-source
    // list travel together to `/status`.
    let revisions = request.revisions.to_vec();
    match error.failure_class() {
        FailureClass::Retryable => ReconcileError::PartialSync {
            message,
            inventory: inventory.clone(),
            revision,
            revisions,
            operation: operation.map(Box::new),
        },
        FailureClass::Terminal => ReconcileError::SyncConflict {
            message: message.clone(),
            inventory: inventory.clone(),
            revision,
            revisions,
            operation: operation.map(|mut state| {
                state.phase = OperationPhase::Failed;
                state.finished_at = Some(request.now.clone());
                state.message = Some(message);
                Box::new(state)
            }),
        },
    }
}

/// The `Succeeded` operation state a **single-pass** sync records (`T10.5`).
///
/// A hook-less single-wave commit is applied in one pass and never enters the state machine, but its
/// deployment still has to be auditable and rollback-able: this synthesizes the terminal state the
/// machine would have produced, so `status.operationState.revision` is the commit that is live and
/// `record_operation_success` can append it to `status.history`.
fn succeeded_operation(revision: &str, now: &Time, last_wave: Option<i32>) -> OperationState {
    OperationState {
        phase: OperationPhase::Succeeded,
        sync_phase: Some(SyncPhase::Succeeded),
        current_wave: last_wave.unwrap_or(0),
        phase_started_at: Some(now.clone()),
        revision: Some(revision.to_owned()),
        active_hooks: Vec::new(),
        metric_gate: None,
        message: Some("sync completed: every resource is applied".to_owned()),
        started_at: now.clone(),
        finished_at: Some(now.clone()),
    }
}

/// Appends `operation` to `status.history` (idempotent), returning the new list when it changed.
///
/// `record_operation_success` refuses a non-`Succeeded` operation and is idempotent per
/// `(revision, finishedAt)`, so the caller gates the call on "this is a **new** deployment"
/// (`lastSyncedRevision != revision`): otherwise every drift-healing pass of the same commit would
/// append another identical entry and `history` would fill with duplicates of one deployment.
fn record_history(
    previous: &ApplicationStatus,
    app: &Application,
    operation: &OperationState,
    revisions: &[String],
) -> Option<Vec<RevisionHistoryEntry>> {
    let mut scratch = previous.clone();
    record_operation_success(
        &mut scratch,
        operation,
        app.spec.primary_source(),
        revisions,
        app.spec.revision_history_limit,
    )
    .is_first()
    .then_some(scratch.history)
}

/// The commit a still-standing rollback is pinned to (`T10.5`).
///
/// While the `AutomatedSyncDisabledByRollback` warning is on the application, the revision recorded
/// by the operation that performed it — not `HEAD` — is what the controller must keep resolving:
/// that is what makes a rollback **stable** across requeues. Re-enabling
/// `spec.syncPolicy.automated` clears the warning
/// ([`ferriscd_engine::sync::clear_rollback_warning_if_automation_reenabled`]), and from then on
/// `HEAD` wins again.
pub(crate) fn pinned_rollback_revision(status: &ApplicationStatus) -> Option<String> {
    let warned = status.conditions.iter().any(|condition| {
        condition.type_ == ferriscd_engine::sync::CONDITION_WARNING
            && condition.reason == ferriscd_engine::sync::REASON_AUTOMATED_SYNC_DISABLED_BY_ROLLBACK
    });
    if !warned {
        return None;
    }
    status
        .operation_state
        .as_ref()
        .and_then(|state| state.revision.clone())
}

/// Logs the plan one executed step produced.
fn log_plan(request: &PassRequest<'_>, plan: &SyncPlan) {
    let summary = plan.summary();
    tracing::debug!(
        app.namespace = %request.owner.namespace,
        app.name = %request.owner.name,
        decision = %request.decision,
        applies = summary.apply,
        replaces = summary.replace,
        prunes = summary.prune,
        skips = summary.skip,
        "executing a sync plan"
    );
}

/// Logs the hook lifecycle of one step.
fn log_hooks(request: &PassRequest<'_>, step: SyncStep, run: &HookRun) {
    if run.is_noop() {
        return;
    }
    tracing::debug!(
        app.namespace = %request.owner.namespace,
        app.name = %request.owner.name,
        step = %step,
        created = run.created,
        deleted = run.deleted.len(),
        pending_delete = run.pending_delete.as_deref().unwrap_or_default(),
        "ran lifecycle hooks"
    );
}

/// Stamps `ferriscd.io/tracking-id` (and, when opted in, the `T18.1` ownership labels) onto every
/// **permanent** desired resource.
///
/// Called with `HookPartition::permanent_mut()`, so a lifecycle hook is never stamped and nothing
/// that is created imperatively ends up looking prunable (`T10.3`).
fn stamp_ownership(
    resources: &mut [DesiredResource],
    owner: &TrackingOwner,
    options: ferriscd_engine::inventory::StampOptions,
) -> Result<(), ReconcileError> {
    for resource in resources.iter_mut() {
        let key = resource.key.canonical();
        inventory::stamp_tracking_id(resource, &owner.namespace, &owner.name, options).map_err(
            |err| ReconcileError::Invalid {
                message: format!("{key}: {err}"),
            },
        )?;
    }
    Ok(())
}

/// Reads `prev_inventory` from `status.inventory`.
///
/// A malformed key is terminal: silently skipping it would drop a live resource out of the
/// inventory and leak it forever (finding C1).
fn status_inventory(app: &Application) -> Result<Inventory, ReconcileError> {
    match app.status.as_ref() {
        Some(status) => inventory::from_status_entries(status.inventory.iter()).map_err(|err| {
            ReconcileError::Invalid {
                message: err.to_string(),
            }
        }),
        None => Ok(Inventory::new()),
    }
}

/// Returns whether `app` carries a **manual sync request** (T07.4 `SyncTrigger::Manual`).
///
/// `ferriscd.io/operation` is the annotation the CLI/API writes to ask for a sync
/// (`{"sync":{"revision":"..."}}`). Any non-blank value counts as a manual operation, which
/// bypasses `automated` and `selfHeal` entirely — that is the documented escape hatch for
/// `automated: None`, and the reason a blank value is *not* an operation (an empty annotation
/// is what a `kubectl annotate --overwrite` with an empty string leaves behind).
///
/// `ferriscd.io/refresh` is deliberately **not** a manual operation: it only asks for an
/// immediate reconcile (the composite watch predicate), and the diff gate must still decide
/// whether anything is applied.
///
/// A present operation used to mean "manual, forever": nothing consumed it, so one request kept
/// every later reconcile executing (and, through the API, made every later sync/rollback a
/// conflict). `Pipeline::consume_operation` now clears the annotation once a pass has settled, so
/// "present" really means "pending": the request is honoured **once**, by the pass
/// `honoured_operation` identifies.
#[must_use]
pub fn manual_operation(app: &Application) -> bool {
    honoured_operation(app).is_some()
}

/// The `ferriscd.io/operation` request a settled pass has honoured, if any.
///
/// This is the complement of [`manual_operation`]: the same non-blank annotation, so what one
/// function treats as a request the other consumes. It covers a manual sync (`{"sync":{...}}`) and,
/// conservatively, any other non-rollback value — a rollback request is consumed by the same code
/// path (`prepared.rollback` says which), so the caller only needs the raw value.
fn honoured_operation(app: &Application) -> Option<&str> {
    app.annotations()
        .get(annotations::OPERATION)
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
}

/// Indexes a diff pass by resource key.
fn status_by_key(diffs: &[ResourceDiff]) -> BTreeMap<ResourceKey, DiffStatus> {
    diffs
        .iter()
        .map(|diff| (diff.key().clone(), diff.status().clone()))
        .collect()
}

/// Returns whether `spec.syncPolicy.automated.prune` is enabled.
///
/// One helper, so the prune pass and the status mapping can never disagree about whether an
/// orphan may be deleted in this milestone.
#[must_use]
fn prune_enabled(app: &Application) -> bool {
    app.spec
        .sync_policy
        .as_ref()
        .is_some_and(|policy| policy.prune_enabled())
}

/// Warns about every `ignoreDifferences` pointer that is not valid RFC 6901 and returns the total
/// (finding H1).
///
/// [`IgnoreRule::with_json_pointer`](ferriscd_engine::diff::ignore::IgnoreRule) records such a
/// pointer instead of applying it, so a typo never fails a reconcile — but an ignored rule that
/// silently does nothing is worse than an error: the operator believes a field is ignored while
/// it keeps reporting drift. The warnings are bounded by
/// [`MAX_LOGGED_INVALID_POINTERS`]; the count that reaches `Application.status` is not.
fn report_invalid_pointers(rules: &IgnoreRuleSet, owner: &TrackingOwner) -> usize {
    let mut total = 0;
    for pointer in rules.invalid_pointers() {
        total += 1;
        if total <= MAX_LOGGED_INVALID_POINTERS {
            warn!(
                app.namespace = %owner.namespace,
                app.name = %owner.name,
                pointer = %pointer,
                "spec.ignoreDifferences contains a JSON pointer that is not valid RFC 6901: it is \
                 not applied, so the field it names is still compared"
            );
        }
    }
    if total > MAX_LOGGED_INVALID_POINTERS {
        warn!(
            app.namespace = %owner.namespace,
            app.name = %owner.name,
            omitted = total - MAX_LOGGED_INVALID_POINTERS,
            "further invalid spec.ignoreDifferences pointers are not logged individually"
        );
    }
    total
}

/// Maps a diff summary onto `status.sync.status` **without** counting orphans (finding H2).
///
/// [`DiffSummary::sync_status`] deliberately reports `OutOfSync` for an orphan — the operator
/// removed a resource from Git and must be told — and that engine semantic is unchanged. The
/// controller needs a narrower reading when pruning is **disabled**: FerrisCD will never delete
/// that object, so counting it makes the `Skip` pass that follows an executing one flip the
/// status to `OutOfSync` forever, for a resource the operator explicitly asked to keep (the T06
/// contract). Retained orphans are still reported, in the `Ready` message.
#[must_use]
fn sync_status_without_orphans(summary: &DiffSummary) -> SyncStatus {
    DiffSummary {
        orphaned: 0,
        ..*summary
    }
    .sync_status()
}

/// Classifies one orphan for the planner from the pass-level live read.
///
/// The planner is pure, so the ownership *verdict* is what it gets — never a live object (no
/// `Secret` document can reach it). A key the pass never classified, or one still deferred on a
/// CRD/namespace, is [`OrphanOwnership::NotFetched`]: FerrisCD never deletes what it did not look
/// at.
fn orphan_candidate(key: &ResourceKey, live: &BTreeMap<ResourceKey, LiveState>) -> OrphanCandidate {
    // The per-resource opt-out is the one rail the *planner* cannot infer from the key alone, so
    // it travels with the candidate; the CRD/namespace rails are key-derived and checked there.
    let opted_out = match live.get(key) {
        Some(LiveState::Present(object, _)) => crate::prune::prune_opted_out(object),
        _ => false,
    };
    OrphanCandidate::new(key.clone(), orphan_ownership(live, key), opted_out)
}

/// Maps a live-state verdict onto the planner's ownership enum.
fn orphan_ownership(live: &BTreeMap<ResourceKey, LiveState>, key: &ResourceKey) -> OrphanOwnership {
    match live.get(key) {
        Some(LiveState::Present(_, Ownership::OwnedBySelf)) => OrphanOwnership::SelfOwned,
        Some(LiveState::Present(_, Ownership::OwnedByForeign(owner))) => {
            OrphanOwnership::Foreign(owner.clone())
        }
        Some(LiveState::Present(_, Ownership::Unmanaged)) => OrphanOwnership::Unmanaged,
        // A confirmed absence is a confirmed prune (MASTER_PLAN §4.3).
        Some(LiveState::Missing | LiveState::OrphanGvkGone) => OrphanOwnership::Gone,
        // Deferred on a CRD/namespace this bundle creates, or never fetched at all: wait.
        Some(LiveState::DeferredPendingCrd | LiveState::DeferredPendingNamespace) | None => {
            OrphanOwnership::NotFetched
        }
    }
}

/// The decision gate's verdict for one pass, plus the instant it was decided (`T17.4`).
///
/// The three belong together: the window verdict was evaluated at `now`, and the outcome message and
/// requeue hint must quote that same instant. Bundling them also keeps [`build_outcome`] at the
/// argument count it already had.
struct GateVerdict<'a> {
    /// What the gate decided (`Execute`/`Skip`).
    decision: SyncDecision,
    /// The `AppProject` sync-window verdict that decision was taken with.
    window: &'a SyncWindowVerdict,
    /// The instant the pass started.
    now: &'a Time,
}

/// Builds the successful [`ApplyOutcome`], including the crash-safe inventory and sync state.
///
/// `status.sync.status` is derived from the diff summary, **not** from "did an apply succeed":
/// a pass that deliberately skipped over a drifting cluster must still report `OutOfSync` (the
/// operator has to see it), and only a pass that executed and finished every resource may claim
/// `Synced` and advance the `lastSynced*` markers.
///
/// Counts (retained orphans, ignored `ignoreDifferences` pointers) and the `prune` policy all
/// reach the `Ready` message: `Application.status` is the only place an operator looks, so a
/// warning that only exists in a log line is invisible (findings H1/H2).
fn build_outcome(
    app: &Application,
    gate: GateVerdict<'_>,
    summary: &DiffSummary,
    spec_hash: &str,
    counts: SyncCounts,
    revisions: &SourceRevisions,
    inventory: Inventory,
) -> ApplyOutcome {
    // `T20.1`: both revision facts come from the same pass-local list, so they cannot disagree:
    // `revision` is the deployment identity (`composite`) and `per_source` is what `/status`
    // publishes for an `Application` that declares `spec.sources` (empty for a `v1.0` `spec.source`
    // one). One rule decides both the publish and the API's `multi_source` badge.
    let revision = revisions.composite();
    let per_source = revisions.published(&app.spec);
    let GateVerdict {
        decision,
        window,
        now,
    } = gate;
    let SyncCounts {
        desired,
        applied,
        pruned,
        retained_orphans,
        pending,
        invalid_ignore_pointers,
        prune_enabled,
        health,
        settled,
        phase,
        requeue: requeue_hint,
    } = counts;
    // Only a pass that finished the whole operation may claim a full sync.
    //
    // `settled` is path-specific and already accounts for the gate: a single-pass sync is only
    // settled when it executed and nothing is pending, while an operation is settled when the state
    // machine reached `Succeeded`. The second case must **not** be re-gated on
    // `decision.is_execute()`: the pass that finishes a rollout routinely has nothing left to apply,
    // so the gate says `Skip` — and re-gating would leave `lastSynced*` unset (making `selfHeal:
    // false` re-execute forever) and report `SyncSkipped` for a sync that in fact completed.
    let synced = settled;
    let trigger = decision
        .trigger()
        .map_or("operation", ferriscd_engine::diff::SyncTrigger::as_str);
    let sync = SyncState {
        status: if synced {
            SyncStatus::Synced
        } else if prune_enabled {
            summary.sync_status()
        } else {
            // Finding H2: an orphan FerrisCD will never delete must not pin `OutOfSync` forever.
            sync_status_without_orphans(summary)
        },
        revision: Some(revision.clone()),
        // Finding H7: the (revision, spec hash) pair is what `selfHeal: false` compares, so both
        // markers are written together by the same successful pass. `merge_sync_state` keeps the
        // previous values when a pass reports `None` here.
        last_synced_revision: synced.then(|| revision.clone()),
        last_synced_spec_hash: synced.then(|| spec_hash.to_owned()),
        // `T20.1`: the per-source revisions, empty for a single-source `Application` so its
        // `/status` payload is unchanged.
        revisions: per_source,
        last_synced_at: synced.then(|| now.clone()),
    };

    // A stuck orphan is otherwise invisible: `prune: true` that deletes nothing looks exactly
    // like "there was nothing to prune", and `prune: false` would report nothing at all.
    let retained = if retained_orphans == 0 {
        String::new()
    } else {
        format!(
            "; {retained_orphans} orphan(s) retained (not owned, not prunable, or still pending)"
        )
    };
    // Finding H1: a pointer that is not valid RFC 6901 is never applied, so the operator must see
    // that the rule did nothing (the count is a number, so the message stays bounded).
    let invalid = match invalid_ignore_pointers {
        0 => String::new(),
        1 => "; 1 invalid ignoreDifferences pointer ignored".to_owned(),
        count => format!("; {count} invalid ignoreDifferences pointers ignored"),
    };
    let short = short_sha(&revision);

    let (reason, message) = if synced {
        (
            REASON_SYNC_SUCCEEDED,
            format!(
                "applied {applied} of {desired} resource(s) at revision {short}, \
                 pruned {pruned}{retained}{invalid} ({trigger})"
            ),
        )
    } else {
        match decision {
            // `T17.4`: a blocked window keeps `Ready=True` (it is governance, not a failure) but
            // says *why* — the blocking window, when it lifts, and the drift it deliberately leaves
            // untouched. `status.sync.status` still reports `OutOfSync` from the same summary.
            //
            // The two facts that must survive the `/status` message cap come **first** (finding
            // H3): the next-transition instant (a whole RFC 3339 timestamp, which the roadmap
            // requires, and which is what tells the operator when the pass will run) and the trap
            // guard ("nothing was applied or pruned, drift is reported"). The window explanation
            // alone is long enough to exhaust
            // [`MAX_STATUS_MESSAGE_CHARS`](ferriscd_crd::status::MAX_STATUS_MESSAGE_CHARS), so an
            // explanation-first order truncated exactly those two facts away.
            SyncDecision::Skip(SkipReason::SyncWindowDenied) => (
                REASON_SYNC_WINDOW_ACTIVE,
                format!(
                    "sync window blocked, next transition {}, nothing was applied or pruned, \
                     drift is reported: {}",
                    window
                        .next_transition()
                        .map_or_else(|| "never".to_owned(), |instant| instant.to_string()),
                    window.message(now.0)
                ),
            ),
            SyncDecision::Skip(skip) => (
                REASON_SYNC_SKIPPED,
                format!(
                    "no sync performed: {skip}; {desired} resource(s) at revision {short}, \
                     {} out of sync, {} missing, {} orphan(s){retained}{invalid}",
                    summary.out_of_sync, summary.missing, summary.orphaned
                ),
            ),
            SyncDecision::Execute(_) if pending > 0 => (
                REASON_PENDING,
                format!(
                    "applied {applied} of {desired} resource(s) at revision {short}; {pending} \
                     resource(s) pending on a CustomResourceDefinition or namespace{retained}\
                     {invalid}"
                ),
            ),
            SyncDecision::Execute(_) => (
                REASON_SYNC_IN_PROGRESS,
                format!(
                    "sync in progress ({}): applied {applied} of {desired} resource(s) at \
                     revision {short}, waiting for it to become Healthy{retained}{invalid}",
                    phase.as_deref().unwrap_or("running")
                ),
            ),
        }
    };

    let requeue = plan_requeue(
        decision.is_execute(),
        pending,
        health,
        app,
        requeue_hint,
        // `T17.4`: a blocked pass wakes at the window boundary instead of waiting for its next
        // periodic poll — no worker ever sleeps on the window.
        decision
            .is_skip()
            .then(|| {
                window.requeue_hint(
                    now.0,
                    Duration::from_secs(u64::from(app.spec.requeue_after_seconds)),
                )
            })
            .flatten(),
    );

    ApplyOutcome::ready(reason, message)
        .with_inventory(inventory)
        .with_sync(sync)
        .with_requeue(requeue)
}

/// Returns whether an empty desired set may prune the inventory.
///
/// Reads [`ALLOW_EMPTY_DESIRED_ENV`]; any value other than empty, `0` or `false` counts as
/// consent.
fn empty_desired_allowed() -> bool {
    std::env::var(ALLOW_EMPTY_DESIRED_ENV).is_ok_and(|value| {
        let value = value.trim();
        !value.is_empty()
            && !value.eq_ignore_ascii_case("0")
            && !value.eq_ignore_ascii_case("false")
    })
}

/// Builds the [`HealthInput`] list for a pass (`T09.5`).
///
/// Health is assessed **per desired resource**, fed by the live state the pass already fetched
/// (one scoped read, model 1 drift detection — no extra API calls, no cluster-wide informers):
///
/// | `LiveState` | Observation | Verdict source |
/// |---|---|---|
/// | `Present` | [`HealthInput::live`] | the object's `status` (the real evaluator) |
/// | `Missing`, applied this pass | [`HealthInput::applied`] | `Progressing`: the live read predates the write |
/// | `Missing`, scheduled for a later wave | [`HealthInput::pending`] | `Progressing`: the rollout has not reached it |
/// | `Missing`, not applied | [`HealthInput::missing`] | `Missing` |
/// | `DeferredPendingCrd` / `DeferredPendingNamespace` | [`HealthInput::pending`] | `Progressing` |
/// | `OrphanGvkGone` | skipped | a desired key can never be an orphan |
///
/// A `Present` object is used even when this pass re-applied it: its `status` is at worst one
/// reconcile stale, and the next pass corrects it, whereas reporting `Missing` for an object that
/// demonstrably exists would be a lie.
///
/// **Orphans are not assessed.** A resource that is tracked in `status.inventory` but no longer in
/// Git is on its way out (`prune`) or deliberately retained (`prune: false`); letting it pin
/// `status.health` could keep the `Application` `Degraded`/`Missing` forever for an object nobody
/// declares any more. Health describes what Git asks for — which is also exactly what Phase 10's
/// waves wait on.
///
/// **A scheduled wave is not `Missing` (finding M3).** Mid-rollout, the resources of a wave the
/// operation has not dispatched yet do not exist *by design*. Reporting them `Missing` makes
/// `status.health` (and the per-resource list) claim the Application is broken in the middle of a
/// perfectly healthy rollout; they are `Progressing` until their wave is dispatched.
fn health_inputs<'a>(
    resources: &'a [DesiredResource],
    live: &'a LiveStateMap,
    applied: &Inventory,
    scheduled: &BTreeSet<ResourceKey>,
) -> Vec<HealthInput<'a>> {
    resources
        .iter()
        .filter_map(|resource| {
            let key = &resource.key;
            let observation = match live.get(key)? {
                LiveState::Present(object, _) => HealthInput::live(key, object.as_ref()),
                LiveState::Missing if applied.contains_key(key) => HealthInput::applied(key),
                LiveState::Missing if scheduled.contains(key) => HealthInput::pending(
                    key,
                    "scheduled: waiting for a later sync wave of the running operation",
                ),
                LiveState::Missing => HealthInput::missing(key),
                LiveState::DeferredPendingCrd => HealthInput::pending(
                    key,
                    "waiting for the CustomResourceDefinition to be served",
                ),
                LiveState::DeferredPendingNamespace => {
                    HealthInput::pending(key, "waiting for the Namespace to exist")
                }
                // A desired key is never fetched as an orphan; if one shows up, its health is not
                // this pass's business (the prune path owns it).
                LiveState::OrphanGvkGone => return None,
            };
            Some(observation)
        })
        .collect()
}

/// Renders the per-resource `status.resources` summaries.
///
/// The version hint comes from `status.inventory`'s desired half (never from the key), so the
/// operator sees the same GKNN identity in `status.resources[].key` and `status.inventory[].key`
/// (ADR-003: identity is version-agnostic).
fn resource_statuses(health: &HealthSummary, desired: &Inventory) -> Vec<ResourceStatus> {
    health
        .resources
        .iter()
        .map(|assessment| {
            ResourceStatus::new(
                assessment.key.canonical(),
                desired
                    .get(&assessment.key)
                    .map(|entry| entry.version.clone())
                    .unwrap_or_default(),
                assessment.health.status,
                assessment.health.message.clone(),
            )
        })
        .collect()
}

/// Decides how long to wait before the next reconcile (`T09.5` adaptive requeue).
///
/// * a resource pending on a CRD/namespace → [`PENDING_REQUEUE`] (it is not an error, and the
///   deployment that follows it is blocked on it);
/// * `Progressing` → [`PROGRESSING_REQUEUE`], capped by `spec.requeueAfterSeconds` so an operator
///   who asked for a *faster* interval still gets it;
/// * settled (`Healthy`/`Degraded`/`Suspended`/`Missing`/`Unknown`) → the configured interval.
///
/// Only `Progressing` shortens the interval on purpose: `Degraded` and `Missing` are terminal-ish
/// observations that a faster poll cannot change, and hammering the API server while a workload is
/// broken helps nobody.
///
/// The settled interval is the one that repeats forever on an idle fleet, so it is spread by
/// ±[`crate::controller::REQUEUE_JITTER`] to keep applications that started together from polling in
/// lock-step. The pending, converging and window-boundary delays stay exact: those passes wait on an
/// event, not a timer, and a spread delay would move the instant they must fire.
#[must_use]
fn plan_requeue(
    execute: bool,
    pending: usize,
    health: HealthStatus,
    app: &Application,
    hint: Option<Duration>,
    window: Option<Duration>,
) -> Duration {
    plan_requeue_with(
        execute,
        pending,
        health,
        app,
        hint,
        window,
        crate::controller::jitter_unit(),
    )
}

/// `plan_requeue` at the neutral jitter draw (`0.5` ⇒ multiplier `1.0`), for tests that assert
/// the schedule itself rather than its spread.
#[cfg(test)]
fn plan_requeue_neutral(
    execute: bool,
    pending: usize,
    health: HealthStatus,
    app: &Application,
    hint: Option<Duration>,
    window: Option<Duration>,
) -> Duration {
    plan_requeue_with(execute, pending, health, app, hint, window, 0.5)
}

/// [`plan_requeue`] with an explicit jitter draw in `[0, 1)` (deterministic test seam).
#[must_use]
#[allow(clippy::too_many_arguments)]
fn plan_requeue_with(
    execute: bool,
    pending: usize,
    health: HealthStatus,
    app: &Application,
    hint: Option<Duration>,
    window: Option<Duration>,
    jitter: f64,
) -> Duration {
    let configured = Duration::from_secs(u64::from(app.spec.requeue_after_seconds));
    // A blocked window is the tightest bound there is: a pass blocked now must be re-evaluated at
    // the instant the window closes, and never later.
    let bound = |delay: Duration| match window {
        Some(window) => delay.min(window),
        None => delay,
    };
    // An in-flight wave/hook operation owns its own pacing (`T10.1`: `Action::requeue(5s)`): it is
    // waiting for a rollout, not for a timer, and `spec.requeueAfterSeconds` (default 180 s) would
    // make a three-wave sync take nine minutes for no reason.
    if let Some(hint) = hint {
        return bound(hint);
    }
    if execute && pending > 0 {
        return PENDING_REQUEUE;
    }
    if health == HealthStatus::Progressing {
        return bound(PROGRESSING_REQUEUE.min(configured));
    }
    // Only the steady-state interval is jittered: it is the one that repeats forever on an idle
    // fleet, so 250 applications that started together would otherwise poll in the same instant.
    // The pending, converging and window-boundary paths stay exact — a pass waiting on a CRD, a
    // rollout, or an about-to-close window must wake at the instant it computed, not a spread one.
    bound(jittered(configured, jitter))
}

/// Spreads `delay` by ±[`REQUEUE_JITTER`] around itself, clamped to never reach zero.
///
/// Deterministic in `jitter`, so a test can assert the exact bounds; production passes an OS draw.
fn jittered(delay: Duration, jitter: f64) -> Duration {
    let span = crate::controller::REQUEUE_JITTER;
    // Map the draw from `[0, 1)` onto the symmetric multiplier `[1 - span, 1 + span)`.
    let scale = 1.0 - span + 2.0 * span * jitter.clamp(0.0, 1.0);
    delay.mul_f64(scale)
}

/// The per-source pins a pass must honour for a multi-source `Application` (`T20.1`).
///
/// A rollback pins **one** revision string — the deployment identity recorded in
/// `status.history[].revision`. For a multi-source `Application` that identity is the composite
/// digest, which describes the whole deployment and no single source; the entry that identity came
/// from also carries every source's revision (`status.history[].revisions`), so a multi-source
/// rollback re-deploys exactly those revisions rather than "the pin for the first source, the tip
/// for the rest".
///
/// Three cases are acceptable:
///
/// 1. a single declared source: pin it with `pinned`, exactly like a `v1.0` `Application`;
/// 2. several sources, and the history entry records one revision per source: pin every source;
/// 3. several sources, and `pinned` is **not** a `sha256:<64-hex>` digest (a plain commit SHA, an
///    operator-supplied revision): pin the first source only and let every other source resolve its
///    declared revision. The fallback is documented rather than silent, and it can never *widen*
///    what a rollback deploys — the first source is the one the operator asked for.
///
/// Everything else is terminal ([`ReconcileError::Invalid`]): a `sha256:<64-hex>` digest has the same
/// spelling whether it is FerrisCD's composite or an OCI manifest digest, so what the refusal can
/// actually claim is the *fact* — no history entry decomposes this digest into one revision per
/// declared source (finding N3: naming a cause the shape cannot prove misled operators whose pin was
/// an OCI digest). Such a pin cannot be resolved as a single source's revision: handing it to a Git
/// or registry resolver fails opaquely ("no such revision `sha256:...`") and retries forever, so the
/// pass refuses with a message the operator can act on (finding H2).
fn per_source_pins(
    app: &Application,
    sources: &[DeclaredSource],
    pinned: Option<&str>,
) -> Result<Vec<Option<String>>, ReconcileError> {
    let mut pins = vec![None; sources.len()];
    let Some(pinned) = pinned.filter(|pinned| !pinned.is_empty()) else {
        return Ok(pins);
    };
    if sources.len() <= 1 {
        if let Some(first) = pins.first_mut() {
            *first = Some(pinned.to_owned());
        }
        return Ok(pins);
    }
    let recorded = app
        .status
        .as_ref()
        .and_then(|status| recorded_revisions(status, pinned));
    match recorded {
        Some(revisions) if revisions.len() == sources.len() => {
            Ok(revisions.into_iter().map(Some).collect())
        }
        Some(revisions) => Err(ReconcileError::Invalid {
            message: format!(
                "cannot roll back {} source(s) to {pinned}: the status.history entry that recorded \
                 that revision describes {} source(s), not {}. A multi-source rollback must record \
                 one revision per declared source; re-run the sync of that deployment (which \
                 rewrites the entry with every source's revision) and roll back again",
                sources.len(),
                revisions.len(),
                sources.len()
            ),
        }),
        None if SourceRevisions::is_composite(pinned) => Err(ReconcileError::Invalid {
            message: format!(
                "cannot roll back to {pinned}: no status.history entry decomposes that digest into \
                 one revision per declared source ({} declared). Pin a recorded multi-source \
                 deployment, not an opaque digest: nothing was fetched and nothing in the cluster \
                 was changed",
                sources.len()
            ),
        }),
        None => {
            if let Some(first) = pins.first_mut() {
                *first = Some(pinned.to_owned());
            }
            tracing::debug!(
                app.namespace = %app.namespace().unwrap_or_default(),
                app.name = %app.name_any(),
                declared = sources.len(),
                "the pinned revision is not a composite identity and no history entry records it; \
                 pinning the first source only"
            );
            Ok(pins)
        }
    }
}

/// Renders the declared sources of `app` for a `/status` message (`T20.1`).
///
/// Every URL goes through the shared redaction helper: this string reaches `Application.status`,
/// and a Git remote routinely embeds a token.
fn describe_sources(app: &Application) -> String {
    let sources = declared_sources(&app.spec);
    if sources.len() <= 1 {
        return sources.first().map_or_else(
            || "spec.source".to_owned(),
            |source| {
                format!(
                    "{} at path '{}'",
                    manifest::redact_repo_url(source.spec.repo_url()),
                    source.spec.source_path()
                )
            },
        );
    }
    let described: Vec<String> = sources
        .iter()
        .map(|source| {
            let alias = if source.alias.is_empty() {
                String::new()
            } else {
                format!("ref: {} ", source.alias)
            };
            format!(
                "{alias}{} at path '{}'",
                manifest::redact_repo_url(source.spec.repo_url()),
                source.spec.source_path()
            )
        })
        .collect();
    format!("spec.sources [{}]", described.join(", "))
}

/// Characters a revision is abbreviated to in a `/status` message.
const SHORT_SHA_CHARS: usize = 7;

/// Abbreviates a revision for a `/status` message (the full value stays in `status.sync.revision`).
///
/// A Git commit is shortened to its first 7 characters. A `sha256:<64-hex>` digest — the composite
/// identity of a multi-source deployment, or an OCI manifest digest — is shortened **after** the
/// algorithm prefix instead (`sha256:abc1234`): taking the first 7 characters of the whole string
/// would print the bare prefix `sha256:`, which names no deployment at all (`T20.1` finding N1).
fn short_sha(sha: &str) -> String {
    if let Some(hex) = sha.strip_prefix(COMPOSITE_PREFIX)
        && SourceRevisions::is_composite(sha)
    {
        let abbreviated: String = hex.chars().take(SHORT_SHA_CHARS).collect();
        return format!("{COMPOSITE_PREFIX}{abbreviated}");
    }
    sha.chars().take(SHORT_SHA_CHARS).collect()
}

/// Rejects every desired resource whose live object is owned by a different `Application`.
///
/// Runs before any mutation, so a foreign object is never adopted, patched or pruned (trap
/// T10: two `Application`s pointing at the same manifest must not fight).
fn reject_foreign_ownership(
    resources: &[DesiredResource],
    live: &BTreeMap<ResourceKey, LiveState>,
) -> Result<(), ReconcileError> {
    let mut foreign: Vec<String> = Vec::new();
    for resource in resources {
        // Every desired key is fetched by `plan_fetch`, so a missing entry means the caller
        // skipped the live read. Refuse rather than apply without an ownership check.
        let Some(state) = live.get(&resource.key) else {
            return Err(ReconcileError::Invalid {
                message: format!(
                    "internal error: no live state was read for {}; refusing to apply without an                      ownership check",
                    resource.key.canonical()
                ),
            });
        };
        if let LiveState::Present(_, Ownership::OwnedByForeign(owner)) = state {
            foreign.push(format!("{} (owned by {owner})", resource.key.canonical()));
        }
    }
    if foreign.is_empty() {
        return Ok(());
    }

    let shown = foreign.len().min(5);
    let mut listing = foreign[..shown].join(", ");
    if foreign.len() > shown {
        listing.push_str(&format!(", and {} more", foreign.len() - shown));
    }
    Err(ReconcileError::Invalid {
        message: format!(
            "refusing to sync {} resource(s) whose ferriscd.io/tracking-id belongs to another \
             Application: {listing}",
            foreign.len()
        ),
    })
}

/// Returns whether `resource` is a lifecycle hook (`ferriscd.io/hook` is present and non-blank).
///
/// A blank value is *not* a hook here: `graph::hooks::partition` rejects it as a malformed control
/// annotation (a typo must never silently mean "no hook"), which is a terminal manifest error.
fn is_hook(resource: &DesiredResource) -> bool {
    resource
        .object
        .metadata
        .annotations
        .as_ref()
        .and_then(|map| map.get(annotations::HOOK))
        .is_some_and(|phase| !phase.trim().is_empty())
}

/// Rejects manifests the controller cannot order or track correctly.
///
/// `metadata.generateName` stays unsupported for **permanent** resources: a planned resource is
/// identified by its GKNN, and a name the API server picks cannot be tracked, diffed or pruned. A
/// lifecycle hook is the one legitimate user of `generateName` (`T10.3`): it is created with
/// `Api::create` and tracked in `status.operationState.activeHooks` by its rendered id instead.
fn reject_unsupported(resource: &DesiredResource) -> Result<(), ReconcileError> {
    if resource.object.metadata.generate_name.is_some() && !is_hook(resource) {
        return Err(ReconcileError::Invalid {
            message: format!(
                "{}: metadata.generateName is only supported on lifecycle hooks \
                 ({}); a permanent resource must be named so it can be tracked and pruned",
                resource.key.canonical(),
                annotations::HOOK
            ),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Mutex as StdMutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use ferriscd_crd::application::{
        DEFAULT_REQUEUE_AFTER_SECONDS, DEFAULT_REVISION_HISTORY_LIMIT,
    };
    use ferriscd_crd::status::{
        ApplicationStatus, CONDITION_READY, Condition, ConditionStatus, HealthState, HealthStatus,
    };
    use ferriscd_crd::{
        AppProject, ApplicationSpec, AutomatedSyncPolicy, DestinationSpec, GitSourceSpec,
        RendererSpec, SourceSpec, SyncOptions, SyncPolicy,
    };
    use ferriscd_engine::health::Observation;
    use ferriscd_engine::manifest::GroupVersionKind;
    use ferriscd_engine::policy::ApplicationNamespaces;
    use ferriscd_engine::repo::{
        FakeGitClient, FakeGitClientConfig, FakeOciClient, FakeOciClientConfig, RepoCacheConfig,
    };
    use kube::api::GroupVersionKind as KubeGvk;
    use kube::discovery::{ApiCapabilities, Scope};
    use serde_json::json;

    use ferriscd_engine::policy::PolicyEnforcement;

    use super::*;
    use crate::cluster_manager::ClusterError;
    use crate::credentials::CredentialError;
    use crate::discovery::{DiscoveryError, DiscoveryFuture, DiscoverySnapshot, DiscoverySource};
    use crate::dry_run::{DryRunFuture, DryRunOutcome, DryRunTarget};
    use crate::live_state::{FetchTarget, LiveFuture};
    use crate::reconcile::{
        CleanupDisposition, REASON_OWNERSHIP_CONFLICT, StatusWriter, apply_once,
    };

    // ---------------------------------------------------------------------
    // Fixtures
    // ---------------------------------------------------------------------

    /// Asserts a settled requeue is `seconds` spread by the documented ±[`REQUEUE_JITTER`].
    ///
    /// The steady-state interval is intentionally jittered, so an end-to-end pass cannot predict
    /// the exact duration; it must still land inside the symmetric bound around the configured one.
    fn assert_settled_requeue(actual: Option<Duration>, seconds: u64) {
        let expected = Duration::from_secs(seconds);
        let low = expected.mul_f64(1.0 - crate::controller::REQUEUE_JITTER);
        let high = expected.mul_f64(1.0 + crate::controller::REQUEUE_JITTER);
        let actual = actual.expect("a settled pass requeues");
        assert!(
            actual >= low && actual <= high,
            "settled requeue {actual:?} must be within [{low:?}, {high:?}] for {seconds}s"
        );
    }

    /// Scripted API server: live objects keyed by canonical GKNN.
    #[derive(Default)]
    struct FakeCluster {
        objects: StdMutex<BTreeMap<String, DynamicObject>>,
        namespaces: StdMutex<Vec<String>>,
        /// Hook object names `Api::create` produced (a `generateName` hook gets a suffix appended).
        creates: StdMutex<Vec<String>>,
        /// Merge patches issued against the `Application` object itself (`T10.5`).
        app_patches: StdMutex<Vec<serde_json::Value>>,
        applies: StdMutex<Vec<String>>,
        apply_force: StdMutex<Vec<bool>>,
        applied_objects: StdMutex<Vec<DynamicObject>>,
        applied_tracking_ids: StdMutex<Vec<String>>,
        deletes: StdMutex<Vec<String>>,
        fail_apply: StdMutex<Vec<String>>,
        /// GKNNs the API server rejects with a retryable `500` (a `PartialSync`).
        retryable_apply: StdMutex<Vec<String>>,
        /// `generateName` prefixes whose *next* create the API server rejects with a retryable `500`
        /// (each entry is consumed by the failing call, so the retry succeeds).
        retryable_create: StdMutex<Vec<String>>,
        /// `generateName` prefixes whose *next* create the API server rejects with a terminal `422`
        /// (`field is immutable`), so the hook step ends in a `SyncConflict`.
        terminal_create: StdMutex<Vec<String>>,
        /// GKNNs the API server rejects with `422`/`field is immutable` (a terminal failure).
        immutable_apply: StdMutex<Vec<String>>,
        /// GKNNs whose `tracking-id` is replaced with a foreign one after their first `GET`
        /// (simulates a takeover between the pass-level fetch and the prune re-check).
        ownership_flip_after_get: StdMutex<Vec<String>>,
        deletes_confirmed: AtomicUsize,
        /// How the fake API server treats a `CustomResourceDefinition` it is handed.
        crd_mode: CrdMode,
    }

    /// What the fake API server does with an applied `CustomResourceDefinition`.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    enum CrdMode {
        /// Accepted, established, and its kind immediately served (a real cluster).
        #[default]
        Establish,
        /// Accepted but not established (yet): `Established=False`.
        Pending,
        /// Accepted, then rejected: `NamesAccepted=False` (never establishes, finding H5).
        Rejected,
    }

    impl FakeCluster {
        fn with_object(self, object: DynamicObject) -> Self {
            self.objects
                .lock()
                .unwrap()
                .insert(gknn_of_object(&object), object);
            self
        }

        fn with_namespace(self, namespace: &str) -> Self {
            self.namespaces.lock().unwrap().push(namespace.to_owned());
            self
        }

        /// Names of the hook objects this fake API server created.
        fn creates(&self) -> Vec<String> {
            self.creates.lock().unwrap().clone()
        }

        /// The merge patches this test issued against the `Application`'s own object.
        fn app_patches(&self) -> Vec<serde_json::Value> {
            self.app_patches.lock().unwrap().clone()
        }

        /// One field of a live object (`/data/version` -> `v1`), for asserting what really landed.
        fn live_pointer(&self, gknn: &str, pointer: &str) -> Option<String> {
            self.objects
                .lock()
                .unwrap()
                .get(gknn)
                .and_then(|object| object.data.pointer(pointer))
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        }

        /// Models a `Deployment` whose rollout converged (`T09.2`'s health contract).
        fn make_deployment_ready(&self, name: &str, replicas: i32) {
            self.drift(&format!("apps/Deployment/payments/{name}"), |object| {
                object.data["status"] = json!({
                    "observedGeneration": object.metadata.generation,
                    "replicas": replicas,
                    "updatedReplicas": replicas,
                    "availableReplicas": replicas,
                    "readyReplicas": replicas,
                    "conditions": [],
                });
            });
        }

        /// Models the API server finishing a hook `Job`: it reports `Complete`.
        fn complete_job(&self, name: &str) {
            self.drift(&format!("batch/Job/payments/{name}"), |object| {
                object.data["status"] = json!({
                    "conditions": [{ "type": "Complete", "status": "True" }],
                    "succeeded": 1,
                });
            });
        }

        /// Models a hook `Job` that gave up: the API server reports `Failed=True` (a `Degraded`
        /// hook, which is what makes the wave machine enter `SyncFail`).
        fn fail_job(&self, name: &str) {
            self.drift(&format!("batch/Job/payments/{name}"), |object| {
                object.data["status"] = json!({
                    "conditions": [{
                        "type": "Failed",
                        "status": "True",
                        "reason": "BackoffLimitExceeded",
                    }],
                    "failed": 1,
                });
            });
        }

        fn fail_apply_for(self, key: &str) -> Self {
            self.fail_apply.lock().unwrap().push(key.to_owned());
            self
        }

        /// The next apply of `key` is rejected with a *retryable* API error (`500`), so the pass
        /// ends in [`ReconcileError::PartialSync`] and the next reconcile converges from live state.
        fn fail_apply_retryably(self, key: &str) -> Self {
            self.retryable_apply.lock().unwrap().push(key.to_owned());
            self
        }

        /// The next `Api::create` of a hook whose `generateName` is `prefix` is rejected with a
        /// *retryable* API error (`500`), so a hook step fails *after* creating its first hook.
        fn fail_create_retryably(self, prefix: &str) -> Self {
            self.retryable_create
                .lock()
                .unwrap()
                .push(prefix.to_owned());
            self
        }

        /// The next `Api::create` of a hook whose `generateName` is `prefix` is rejected with the
        /// API server's terminal `422`, so the hook step fails *after* creating its first hook and
        /// the reconcile is classified terminal (finding H-A).
        fn fail_create_terminally(self, prefix: &str) -> Self {
            self.terminal_create.lock().unwrap().push(prefix.to_owned());
            self
        }

        /// The next apply of `key` is rejected with the API server's immutable-field `422`.
        fn fail_apply_as_immutable(self, key: &str) -> Self {
            self.immutable_apply.lock().unwrap().push(key.to_owned());
            self
        }

        /// The next applied CRD stays `Established=False` (and its kind is never served).
        fn with_unestablished_crds(mut self) -> Self {
            self.crd_mode = CrdMode::Pending;
            self
        }

        /// The next applied CRD is rejected by the API server (`NamesAccepted=False`).
        fn with_rejected_crds(mut self) -> Self {
            self.crd_mode = CrdMode::Rejected;
            self
        }

        fn with_ownership_flip_after_get(self, gknn: &str) -> Self {
            self.ownership_flip_after_get
                .lock()
                .unwrap()
                .push(gknn.to_owned());
            self
        }

        fn applies(&self) -> Vec<String> {
            self.applies.lock().unwrap().clone()
        }

        /// Models a `Namespace` the API server has accepted: the *next* pass sees it as existing.
        ///
        /// [`Self::seed_applied`] records the applied object itself; this records the namespace
        /// *existence* verdict the live read probes for, which is what ends a
        /// `DeferredPendingNamespace` wait.
        fn seed_namespace(&self, namespace: &str) {
            self.namespaces.lock().unwrap().push(namespace.to_owned());
        }

        /// Makes every object the applier has written live, modelling the API server write.
        ///
        /// Re-seeding the same key overwrites it with the newest body, exactly like a real apply.
        fn seed_applied(&self) {
            let applied = self.applied_objects.lock().unwrap().clone();
            let mut objects = self.objects.lock().unwrap();
            for object in applied {
                objects.insert(gknn_of_object(&object), object);
            }
        }

        /// Applies `mutate` to the live object at `gknn` (drift injection).
        fn drift(&self, gknn: &str, mutate: impl FnOnce(&mut DynamicObject)) {
            let mut objects = self.objects.lock().unwrap();
            let object = objects
                .get_mut(gknn)
                .unwrap_or_else(|| panic!("no live object at {gknn}"));
            mutate(object);
        }

        fn applied_tracking_ids(&self) -> Vec<String> {
            self.applied_tracking_ids.lock().unwrap().clone()
        }

        fn deletes(&self) -> Vec<String> {
            self.deletes.lock().unwrap().clone()
        }

        fn deletes_confirmed(&self) -> usize {
            self.deletes_confirmed.load(Ordering::SeqCst)
        }
    }

    /// Canonical GKNN string of a live object.
    fn gknn_of_object(object: &DynamicObject) -> String {
        let api_version = object
            .types
            .as_ref()
            .map(|types| types.api_version.clone())
            .unwrap_or_default();
        let kind = object
            .types
            .as_ref()
            .map(|types| types.kind.clone())
            .unwrap_or_default();
        let group = api_version
            .split_once('/')
            .map(|(group, _)| group)
            .unwrap_or("");
        gknn_of(
            group,
            &kind,
            object.metadata.namespace.as_deref(),
            object.metadata.name.as_deref().unwrap_or_default(),
        )
    }

    fn gknn_of(group: &str, kind: &str, namespace: Option<&str>, name: &str) -> String {
        format!("{group}/{kind}/{}/{}", namespace.unwrap_or_default(), name)
    }

    /// The API server's `422 Invalid` rejection of an in-place update of an immutable field.
    ///
    /// The message mirrors what Kubernetes actually returns for an `immutable: true`
    /// `ConfigMap`, which is what the executor's recovery layer classifies as terminal.
    fn immutable_field_error() -> kube::Error {
        kube::Error::Api(
            serde_json::from_value::<kube::core::Status>(json!({
                "status": "Failure",
                "message": "ConfigMap \"api\" is invalid: data: Invalid value: field is immutable \
                            when `immutable` is set",
                "reason": "Invalid",
                "code": 422,
            }))
            .expect("a valid kube Status")
            .boxed(),
        )
    }

    /// The API server's `500` (a transient failure the next reconcile retries).
    fn backend_error() -> kube::Error {
        kube::Error::Api(
            serde_json::from_value::<kube::core::Status>(json!({
                "status": "Failure",
                "message": "the server is currently unable to handle the request",
                "reason": "InternalError",
                "code": 500,
            }))
            .expect("a valid kube Status")
            .boxed(),
        )
    }

    impl LiveObjectSource for FakeCluster {
        fn get<'a>(&'a self, target: FetchTarget<'a>) -> LiveFuture<'a, Option<DynamicObject>> {
            let wanted = gknn_of(
                &target.api_resource.group,
                &target.api_resource.kind,
                target.namespace,
                target.name,
            );
            let flip = self
                .ownership_flip_after_get
                .lock()
                .unwrap()
                .contains(&wanted);
            Box::pin(async move {
                let mut objects = self.objects.lock().unwrap();
                let object = objects.get(&wanted).cloned();
                if flip && let Some(mut taken) = object.clone() {
                    // Another Application takes the object over between the pass-level GET
                    // and the delete's re-check.
                    taken
                        .metadata
                        .annotations
                        .get_or_insert_with(BTreeMap::new)
                        .insert(
                            annotations::TRACKING_ID.to_owned(),
                            "ferriscd-system/hijacker:/ConfigMap:payments/removed".to_owned(),
                        );
                    objects.insert(wanted, taken);
                }
                Ok(object)
            })
        }

        fn namespace_exists<'a>(&'a self, namespace: &'a str) -> LiveFuture<'a, bool> {
            Box::pin(async move {
                Ok(self
                    .namespaces
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|existing| existing == namespace))
            })
        }
    }

    /// Applier that records the calls and never touches a cluster.
    struct FakeApplier {
        cluster: Arc<FakeCluster>,
        /// Snapshot the fake API server publishes a newly applied CRD's kind into.
        discovery: Arc<FakeDiscovery>,
        /// How the fake API server treats an applied CRD (see [`CrdMode`]).
        crd_mode: CrdMode,
    }

    impl Applier for FakeApplier {
        fn apply<'a>(
            &'a self,
            request: ApplyRequest<'a>,
        ) -> BoxFuture<'a, Result<DynamicObject, ReconcileError>> {
            let key = request.resource.key.canonical();
            let body = apply_body(&request.resource.object);
            let tracking_id = body
                .metadata
                .annotations
                .as_ref()
                .and_then(|map| map.get(annotations::TRACKING_ID))
                .cloned()
                .unwrap_or_default();
            Box::pin(async move {
                self.cluster.apply_force.lock().unwrap().push(request.force);
                if self.cluster.fail_apply.lock().unwrap().contains(&key) {
                    return Err(ReconcileError::Invalid {
                        message: format!("applying {key} failed"),
                    });
                }
                if self.cluster.retryable_apply.lock().unwrap().contains(&key) {
                    // A transient API failure (the API server answered `500`): the pass must end in
                    // `PartialSync` so the next reconcile converges from live state.
                    return Err(ReconcileError::Apply {
                        resource: key,
                        source: backend_error(),
                    });
                }
                if self.cluster.immutable_apply.lock().unwrap().contains(&key) {
                    // The real API server rejects the SSA patch with `422 Invalid`; the executor's
                    // recovery layer (not this fake) turns it into the terminal, actionable
                    // message, which is exactly the path a terminal failure has to survive.
                    return Err(ReconcileError::Apply {
                        resource: key,
                        source: immutable_field_error(),
                    });
                }
                self.cluster.applies.lock().unwrap().push(key.clone());
                // A `CustomResourceDefinition` is established by the API server as soon as it is
                // accepted, and the aggregated discovery document then serves its kind. Modelling
                // both here is what lets the CRD+CR tests converge like a real cluster (T08.3).
                let is_crd = body.types.as_ref().is_some_and(|types| {
                    types.kind == scope::CRD_KIND
                        && types.api_version.starts_with(scope::APIEXTENSIONS_GROUP)
                });
                if is_crd {
                    let mut served = body.clone();
                    served.data["status"] = match self.crd_mode {
                        CrdMode::Establish => json!({
                            "conditions": [{ "type": "Established", "status": "True" }],
                        }),
                        CrdMode::Pending => json!({
                            "conditions": [
                                { "type": "NamesAccepted", "status": "True" },
                                { "type": "Established", "status": "False" },
                            ],
                        }),
                        CrdMode::Rejected => json!({
                            "conditions": [
                                { "type": "NamesAccepted", "status": "False" },
                                { "type": "Established", "status": "False" },
                            ],
                        }),
                    };
                    self.cluster
                        .objects
                        .lock()
                        .unwrap()
                        .insert(gknn_of_object(&served), served);
                    if self.crd_mode == CrdMode::Establish {
                        install_crd_kind(&self.discovery, &body);
                    }
                }
                self.cluster
                    .applied_objects
                    .lock()
                    .unwrap()
                    .push(body.clone());
                self.cluster
                    .applied_tracking_ids
                    .lock()
                    .unwrap()
                    .push(tracking_id);
                Ok(body)
            })
        }

        fn delete<'a>(
            &'a self,
            request: DeleteRequest<'a>,
        ) -> BoxFuture<'a, Result<DeleteOutcome, ReconcileError>> {
            let key = request.key.canonical();
            Box::pin(async move {
                self.cluster.deletes.lock().unwrap().push(key);
                self.cluster
                    .deletes_confirmed
                    .fetch_add(1, Ordering::SeqCst);
                Ok(DeleteOutcome::Deleted)
            })
        }

        /// `Api::create` semantics: a `generateName` hook gets a generated name, a named hook keeps
        /// the one it rendered, and the created object is then live (a real API server persists it).
        fn create<'a>(
            &'a self,
            request: CreateRequest<'a>,
        ) -> BoxFuture<'a, Result<DynamicObject, ReconcileError>> {
            Box::pin(async move {
                let mut body = apply_body(&request.resource.object);
                if let Some(prefix) = body.metadata.generate_name.as_deref() {
                    let mut failing = self.cluster.retryable_create.lock().unwrap();
                    if let Some(index) = failing.iter().position(|failed| failed == prefix) {
                        failing.remove(index);
                        // A transient API failure on the create: the hook step stops here, and the
                        // hooks it already created must survive the requeue (finding H-NEW).
                        return Err(ReconcileError::Api(backend_error()));
                    }
                    drop(failing);
                    let mut terminal = self.cluster.terminal_create.lock().unwrap();
                    if let Some(index) = terminal.iter().position(|failed| failed == prefix) {
                        terminal.remove(index);
                        // The API server rejects the create outright (`422`), so retrying the same
                        // commit cannot help: the pass ends in a terminal `SyncConflict` (H-A).
                        return Err(ReconcileError::Apply {
                            resource: request.resource.key.canonical(),
                            source: immutable_field_error(),
                        });
                    }
                }
                let name = match body.metadata.generate_name.as_deref() {
                    Some(prefix) => format!("{prefix}abcde"),
                    None => body.metadata.name.clone().unwrap_or_default(),
                };
                if name.is_empty() {
                    return Err(ReconcileError::Invalid {
                        message: "the fake API server rejects an unnamed object".to_owned(),
                    });
                }
                body.metadata.name = Some(name.clone());
                self.cluster.creates.lock().unwrap().push(name);
                self.cluster
                    .objects
                    .lock()
                    .unwrap()
                    .insert(gknn_of_object(&body), body.clone());
                Ok(body)
            })
        }

        fn patch_application<'a>(
            &'a self,
            request: ApplicationPatch<'a>,
        ) -> BoxFuture<'a, Result<(), ReconcileError>> {
            Box::pin(async move {
                assert_eq!(
                    request.namespace, "ferriscd-system",
                    "an Application patch must target the Application's own namespace"
                );
                self.cluster.app_patches.lock().unwrap().push(request.patch);
                Ok(())
            })
        }
    }

    /// Scripted discovery source whose snapshot the test can mutate between reconciles.
    #[derive(Default)]
    struct FakeDiscovery {
        snapshot: StdMutex<DiscoverySnapshot>,
        fetches: AtomicUsize,
        /// Discovery-outage seam (finding H-A): how many further round trips are still served
        /// before every refresh fails (`Some(0)` = failing now, `None` = never fails).
        ///
        /// A single pass polls discovery several times (render, `prepare`, the executor's post-CRD
        /// refresh, the wave-boundary refresh of `T10.2`), so "the API server goes down at *this*
        /// point of the pass" cannot be scripted as a blanket failure — that would land on the
        /// render refresh and prove nothing about the boundary.
        fail_refresh_after: StdMutex<Option<usize>>,
    }

    impl FakeDiscovery {
        fn with_cluster_kinds() -> Self {
            let mut snapshot = DiscoverySnapshot::new("v1.35.0");
            for (group, kind, scope) in [
                ("", "ConfigMap", Scope::Namespaced),
                ("", "Namespace", Scope::Cluster),
                ("", "Service", Scope::Namespaced),
                // `T20.2`: the policy gate evaluates rendered `Secret`s (with redacted payloads),
                // so scope normalization has to resolve the kind.
                ("", "Secret", Scope::Namespaced),
                ("apps", "Deployment", Scope::Namespaced),
                // Lifecycle hooks (T10.3) are `Job`s: scope normalization has to resolve them.
                ("batch", "Job", Scope::Namespaced),
                // `T12.1` trap guard: an unauthorized cluster-scoped kind must be resolvable (so the
                // policy, not a scope lookup, is what rejects it).
                ("rbac.authorization.k8s.io", "ClusterRole", Scope::Cluster),
                (scope::APIEXTENSIONS_GROUP, scope::CRD_KIND, Scope::Cluster),
            ] {
                snapshot = with_resource(snapshot, group, kind, scope);
            }
            Self {
                snapshot: StdMutex::new(snapshot),
                fetches: AtomicUsize::new(0),
                fail_refresh_after: StdMutex::new(None),
            }
        }

        /// Simulates a `CustomResourceDefinition` becoming established.
        fn install(&self, group: &str, kind: &str, scope: Scope) {
            let mut snapshot = self.snapshot.lock().unwrap();
            *snapshot = with_resource(snapshot.clone(), group, kind, scope);
        }

        /// Arms the discovery outage: the next `successes` round trips are served as before, and
        /// every refresh after them fails (`DiscoveryError::Refresh`).
        fn fail_refresh_after(&self, successes: usize) {
            *self.fail_refresh_after.lock().unwrap() = Some(successes);
        }

        fn fetches(&self) -> usize {
            self.fetches.load(Ordering::SeqCst)
        }
    }

    /// Publishes the kind a just-applied `CustomResourceDefinition` defines.
    ///
    /// Reads the same fields the API server does (`spec.group`, `spec.names.kind`,
    /// `spec.scope`), so the fixture cannot drift from the manifest under test.
    fn install_crd_kind(discovery: &FakeDiscovery, crd: &DynamicObject) {
        let group = crd
            .data
            .pointer("/spec/group")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        let kind = crd
            .data
            .pointer("/spec/names/kind")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        let scope = match crd
            .data
            .pointer("/spec/scope")
            .and_then(serde_json::Value::as_str)
        {
            Some("Cluster") => Scope::Cluster,
            _ => Scope::Namespaced,
        };
        if !group.is_empty() && !kind.is_empty() {
            discovery.install(group, kind, scope);
        }
    }

    fn with_resource(
        snapshot: DiscoverySnapshot,
        group: &str,
        kind: &str,
        scope: Scope,
    ) -> DiscoverySnapshot {
        let mut resource = ApiResource::from_gvk(&KubeGvk::gvk(group, "v1", kind));
        resource.plural = format!("{}s", kind.to_ascii_lowercase());
        snapshot.with_resource(resource, capabilities(scope))
    }

    impl DiscoverySource for FakeDiscovery {
        fn fetch(&self) -> DiscoveryFuture<'_> {
            Box::pin(async move {
                self.fetches.fetch_add(1, Ordering::SeqCst);
                // Discovery outage (finding H-A): serve the scripted number of round trips, then
                // fail every refresh the way an unavailable API server does.
                let served = {
                    let mut remaining = self.fail_refresh_after.lock().unwrap();
                    match *remaining {
                        Some(0) => false,
                        Some(left) => {
                            *remaining = Some(left - 1);
                            true
                        }
                        None => true,
                    }
                };
                if !served {
                    return Err(DiscoveryError::Refresh {
                        message: "apiserver unavailable".to_owned(),
                    });
                }
                Ok(self.snapshot.lock().unwrap().clone())
            })
        }
    }

    fn capabilities(scope: Scope) -> ApiCapabilities {
        ApiCapabilities {
            scope,
            subresources: Vec::new(),
            operations: vec!["get".to_owned(), "patch".to_owned(), "delete".to_owned()],
        }
    }

    /// A discovery cache with a one-hour TTL over a scripted snapshot.
    fn cache(discovery: Arc<FakeDiscovery>) -> DiscoveryCache {
        DiscoveryCache::with_source(discovery, std::time::Duration::from_secs(3600))
    }

    fn discovery() -> DiscoveryCache {
        cache(Arc::new(FakeDiscovery::with_cluster_kinds()))
    }

    fn application(repo_url: &str, path: &str, destination_namespace: &str) -> Application {
        let spec = ApplicationSpec {
            project: ferriscd_crd::DEFAULT_PROJECT_NAME.to_owned(),
            service_account_name: None,
            source: Some(SourceSpec {
                git: Some(GitSourceSpec {
                    repo_url: repo_url.to_owned(),
                    target_revision: "main".to_owned(),
                    path: path.to_owned(),
                }),
                oci: None,
                renderer: RendererSpec::default(),
            }),
            sources: Vec::new(),
            destination: DestinationSpec {
                cluster: IN_CLUSTER.to_owned(),
                namespace: destination_namespace.to_owned(),
            },
            // Automated self-healing is the fixture default: a first pass has no
            // `lastSyncedRevision`, so it always executes (`SourceChanged`) and applies the
            // whole desired set. Tests that care about the gate override this.
            sync_policy: Some(self_heal_policy()),
            ignore_differences: Vec::new(),
            requeue_after_seconds: DEFAULT_REQUEUE_AFTER_SECONDS,
            revision_history_limit: DEFAULT_REVISION_HISTORY_LIMIT,
        };
        let mut app = Application::new("payments", spec);
        app.metadata.namespace = Some("ferriscd-system".to_owned());
        app.metadata.generation = Some(4);
        app
    }

    /// `automated: { prune: false, selfHeal: true }`: the "drift is corrected, nothing is
    /// deleted automatically" default of the fixtures.
    fn self_heal_policy() -> SyncPolicy {
        SyncPolicy {
            automated: Some(AutomatedSyncPolicy {
                prune: false,
                self_heal: true,
            }),
            sync_options: None,
            retry: None,
            metric_gates: Vec::new(),
        }
    }

    /// The same policy with `selfHeal: false` (source-change-only sync).
    fn source_only_policy() -> SyncPolicy {
        SyncPolicy {
            automated: Some(AutomatedSyncPolicy {
                prune: false,
                self_heal: false,
            }),
            sync_options: None,
            retry: None,
            metric_gates: Vec::new(),
        }
    }

    fn auto_prune(app: &mut Application) {
        app.spec.sync_policy = Some(SyncPolicy {
            automated: Some(AutomatedSyncPolicy {
                prune: true,
                self_heal: true,
            }),
            sync_options: None,
            retry: None,
            metric_gates: Vec::new(),
        });
    }

    fn config_map(name: &str, tracking_id: Option<&str>) -> DynamicObject {
        let mut annotation_map = serde_json::Map::new();
        if let Some(tracking_id) = tracking_id {
            annotation_map.insert(annotations::TRACKING_ID.to_owned(), json!(tracking_id));
        }
        serde_json::from_value(json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {
                "name": name,
                "namespace": "payments",
                "annotations": annotation_map,
            },
            "data": { "key": "value" },
        }))
        .unwrap()
    }

    fn status_with_inventory(keys: &[&str]) -> ApplicationStatus {
        ApplicationStatus {
            inventory: keys
                .iter()
                .map(|key| ferriscd_crd::InventoryEntry::new(*key, "v1"))
                .collect(),
            ..ApplicationStatus::default()
        }
    }

    /// Scripted `dryRun=All` source.
    ///
    /// An unscripted dry-run echoes the apply body it was handed, which is exactly "the API
    /// server accepted the body and defaulted nothing" — the case an in-sync object diffs
    /// `Synced` against. Tests script a different prediction to model API-defaulted or
    /// webhook-mutated fields.
    #[derive(Default)]
    struct FakeDryRun {
        calls: StdMutex<Vec<String>>,
        force: StdMutex<Vec<bool>>,
        predictions: StdMutex<BTreeMap<String, DynamicObject>>,
    }

    impl FakeDryRun {
        /// Canonical keys of every dry-run this pipeline issued (prediction PATCHes are *not*
        /// mutations, so they must keep happening even when zero applies are allowed).
        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl DryRunApi for FakeDryRun {
        fn dry_run<'a>(&'a self, target: DryRunTarget<'a>) -> DryRunFuture<'a> {
            let key = target.key.canonical();
            self.calls.lock().unwrap().push(key.clone());
            self.force.lock().unwrap().push(target.force);
            let echoed = apply_body(target.object);
            let predicted = self
                .predictions
                .lock()
                .unwrap()
                .get(&key)
                .cloned()
                .unwrap_or(echoed);
            Box::pin(async move { Ok(DryRunOutcome::Predicted(Box::new(predicted))) })
        }
    }

    /// A hermetic pipeline: fake Git, fake discovery, fake live cluster, fake applier.
    /// `T17.4`: pre-window tests build an outcome with the gate's window dimension neutral, which
    /// is exactly `SyncWindowVerdict::allowed()` (and the pass instant is irrelevant to them).
    fn build_outcome(
        app: &Application,
        decision: SyncDecision,
        summary: &DiffSummary,
        spec_hash: &str,
        counts: SyncCounts,
        revision: String,
        inventory: Inventory,
    ) -> ApplyOutcome {
        let window = SyncWindowVerdict::allowed();
        let now = crate::reconcile::now();
        let revisions = SourceRevisions::single(revision);
        super::build_outcome(
            app,
            super::GateVerdict {
                decision,
                window: &window,
                now: &now,
            },
            summary,
            spec_hash,
            counts,
            &revisions,
            inventory,
        )
    }

    struct Fixture {
        git: Arc<FakeGitClient>,
        cluster: Arc<FakeCluster>,
        discovery: Arc<FakeDiscovery>,
        dry_run: Arc<FakeDryRun>,
        /// Scripted `AppProject` store wired into the pipeline (`T12.1`).
        projects: Arc<FakeProjectSource>,
        /// Scripted `T12.3` identity seam (the pipeline may be wired without one).
        impersonation: Option<Arc<FakeImpersonationSource>>,
        pipeline: InventorySyncPipeline,
        repo_url: String,
        _temp: tempfile::TempDir,
    }

    /// The shipped `default` `AppProject` (`deploy/manifests/default-project.yaml`).
    ///
    /// Using the real manifest keeps the fixtures honest: every pre-existing sync test now runs
    /// through the *actual* single-tenant default project, so the manifest cannot drift away from
    /// what the policy enforcer accepts.
    const DEFAULT_PROJECT_MANIFEST: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../deploy/manifests/default-project.yaml"
    ));

    /// A project that permits any repository and only the `payments` destination, with a narrow
    /// cluster-scoped allow-list (no `ClusterRole`, no `ClusterRoleBinding`).
    fn payments_only_project(name: &str) -> AppProject {
        serde_saphyr::from_str(&format!(
            r#"
apiVersion: ferriscd.io/v1alpha1
kind: AppProject
metadata:
  name: {name}
  namespace: ferriscd-system
spec:
  sourceRepos:
    - "*"
  sourceNamespaces:
    - ferriscd-system
    - team-a
  destinations:
    - cluster: in-cluster
      namespace: payments
  clusterResourceWhitelist:
    - group: apiextensions.k8s.io
      kind: CustomResourceDefinition
    - group: ""
      kind: Namespace
  namespaceResourceWhitelist:
    - group: "*"
      kind: "*"
"#
        ))
        .expect("test project must parse")
    }

    /// Scripted `AppProject` store: the `T12.1` fetch seam, without an API server.
    #[derive(Default)]
    struct FakeProjectSource {
        projects: StdMutex<BTreeMap<String, AppProject>>,
        /// Project names the pipeline looked up, in order.
        reads: StdMutex<Vec<String>>,
    }

    impl FakeProjectSource {
        fn with_project(self, project: AppProject) -> Self {
            let name = project.name_any();
            self.projects.lock().unwrap().insert(name, project);
            self
        }

        /// Replaces a stored project (`T17.4`): what a live `kubectl apply` of an `AppProject` does
        /// between two passes, and what a test uses to open a change freeze *mid-rollout*.
        fn set_project(&self, project: AppProject) {
            let name = project.name_any();
            self.projects.lock().unwrap().insert(name, project);
        }

        fn reads(&self) -> Vec<String> {
            self.reads.lock().unwrap().clone()
        }
    }

    impl ProjectSource for FakeProjectSource {
        fn get<'a>(
            &'a self,
            name: &'a str,
        ) -> BoxFuture<'a, Result<Option<AppProject>, ReconcileError>> {
            self.reads.lock().unwrap().push(name.to_owned());
            let project = self.projects.lock().unwrap().get(name).cloned();
            Box::pin(async move { Ok(project) })
        }
    }

    /// Scripted `AppProject` `/status` writer (`T17.4`): records what the pipeline reported.
    ///
    /// A report of `None` is the *clearing* write (finding H2) and is recorded as such, so a test
    /// can tell "the pipeline asked for the condition to be removed" from "the pipeline said
    /// nothing at all".
    #[derive(Default)]
    struct FakeProjectStatusSink {
        reports: StdMutex<Vec<(String, Option<ferriscd_crd::Condition>)>>,
        /// When set, every report fails with this message.
        failure: Option<&'static str>,
    }

    impl FakeProjectStatusSink {
        fn failing(reason: &'static str) -> Self {
            Self {
                failure: Some(reason),
                ..Self::default()
            }
        }

        fn reports(&self) -> Vec<(String, Option<ferriscd_crd::Condition>)> {
            self.reports.lock().unwrap().clone()
        }

        /// The conditions that were written (the clearing writes are skipped).
        fn conditions(&self) -> Vec<(String, ferriscd_crd::Condition)> {
            self.reports()
                .into_iter()
                .filter_map(|(name, condition)| condition.map(|condition| (name, condition)))
                .collect()
        }

        /// How many clearing writes (`report(name, None)`) were requested.
        fn clears(&self) -> usize {
            self.reports()
                .iter()
                .filter(|(_, condition)| condition.is_none())
                .count()
        }
    }

    impl ProjectStatusSink for FakeProjectStatusSink {
        fn report<'a>(
            &'a self,
            name: &'a str,
            condition: Option<ferriscd_crd::Condition>,
        ) -> BoxFuture<'a, Result<(), ReconcileError>> {
            self.reports
                .lock()
                .unwrap()
                .push((name.to_owned(), condition));
            let failure = self.failure;
            Box::pin(async move {
                match failure {
                    Some(reason) => Err(ReconcileError::Invalid {
                        message: reason.to_owned(),
                    }),
                    None => Ok(()),
                }
            })
        }
    }

    /// Scripted `T12.3` seam: resolves an impersonated identity onto the **same** fake cluster.
    ///
    /// The pass therefore behaves exactly as it would with the real pool — same live objects, same
    /// applies, same dry-runs — while the identity it resolved is observable, which is what the
    /// tests assert (and what proves the resolution order: policy first, identity second).
    struct FakeImpersonationSource {
        applier: Arc<dyn Applier>,
        live: Arc<dyn LiveObjectSource>,
        /// The impersonated identity's own dry-run recorder (see `build_fixture`).
        dry_run: Arc<FakeDryRun>,
        /// Impersonated users the pipeline resolved, in order.
        identities: StdMutex<Vec<String>>,
    }

    impl FakeImpersonationSource {
        fn identities(&self) -> Vec<String> {
            self.identities.lock().unwrap().clone()
        }

        fn dry_runs(&self) -> usize {
            self.dry_run.calls().len()
        }
    }

    impl ImpersonationSource for FakeImpersonationSource {
        fn access_for(
            &self,
            impersonation: &Impersonation,
        ) -> Result<ClusterAccess, ReconcileError> {
            self.identities
                .lock()
                .unwrap()
                .push(impersonation.user().to_owned());
            Ok(ClusterAccess::new(
                ClusterIdentity::ServiceAccount(impersonation.clone()),
                self.applier.clone(),
                self.live.clone(),
                self.dry_run.clone() as Arc<dyn DryRunApi>,
            ))
        }
    }

    /// Scripted [`CredentialSource`] (`T12.4`): answers per repository URL, records every lookup.
    ///
    /// The real store reads Kubernetes `Secret`s, which a hermetic test cannot do; this double
    /// proves the *seam* — that `fetch_desired` asks it for the `Application`'s URL, hands the
    /// answer to the Git client, and turns an unusable `Secret` into a terminal error instead of a
    /// silent anonymous clone.
    struct FakeCredentialSource {
        /// Credentials returned for a matching URL key.
        entries: BTreeMap<String, RepoCredentials>,
        /// Credentials returned when no key matches (default: anonymous).
        fallback: RepoCredentials,
        /// When set, every lookup fails with this malformed-`Secret` reason.
        malformed: Option<&'static str>,
        /// Repository URLs looked up, in call order.
        lookups: StdMutex<Vec<String>>,
    }

    impl Default for FakeCredentialSource {
        fn default() -> Self {
            Self {
                entries: BTreeMap::new(),
                fallback: RepoCredentials::Anonymous,
                malformed: None,
                lookups: StdMutex::new(Vec::new()),
            }
        }
    }

    impl FakeCredentialSource {
        /// A source answering `credentials` for every URL.
        fn returning(credentials: RepoCredentials) -> Self {
            Self {
                fallback: credentials,
                ..Self::default()
            }
        }

        /// A source whose every lookup fails like an unusable `Secret` does.
        fn malformed(reason: &'static str) -> Self {
            Self {
                malformed: Some(reason),
                ..Self::default()
            }
        }

        /// Repository URLs this source was asked about, in call order.
        fn lookups(&self) -> Vec<String> {
            self.lookups.lock().unwrap().clone()
        }
    }

    impl CredentialSource for FakeCredentialSource {
        fn credentials_for<'a>(
            &'a self,
            repo_url: &'a str,
        ) -> BoxFuture<'a, Result<RepoCredentials, ReconcileError>> {
            Box::pin(async move {
                self.lookups.lock().unwrap().push(repo_url.to_owned());
                if let Some(reason) = self.malformed {
                    return Err(ReconcileError::Credentials(CredentialError::Malformed {
                        secret: "repo-creds".to_owned(),
                        namespace: "ferriscd-system".to_owned(),
                        reason: reason.to_owned(),
                    }));
                }
                Ok(self
                    .entries
                    .get(repo_url)
                    .cloned()
                    .unwrap_or_else(|| self.fallback.clone()))
            })
        }
    }

    /// Scripted `T13.1` registry: answers registered targets and records every lookup.
    ///
    /// The lookup recorder is what proves the **order** of the pass: the `AppProject` policy is
    /// enforced before the registry is consulted, so a tenant can never probe cluster names its
    /// project does not list.
    #[derive(Default)]
    struct FakeClusterSource {
        targets: StdMutex<BTreeMap<String, ClusterTarget>>,
        lookups: StdMutex<Vec<String>>,
    }

    impl FakeClusterSource {
        fn with_target(self, name: &str, target: ClusterTarget) -> Self {
            self.targets.lock().unwrap().insert(name.to_owned(), target);
            self
        }

        fn lookups(&self) -> Vec<String> {
            self.lookups.lock().unwrap().clone()
        }
    }

    impl ClusterSource for FakeClusterSource {
        fn target(&self, name: &str) -> Result<ClusterTarget, ReconcileError> {
            self.lookups.lock().unwrap().push(name.to_owned());
            self.targets
                .lock()
                .unwrap()
                .get(name)
                .cloned()
                .ok_or_else(|| {
                    ReconcileError::Cluster(ClusterError::NotFound {
                        cluster: name.to_owned(),
                        namespace: "ferriscd-system".to_owned(),
                    })
                })
        }
    }

    /// The seams a registered remote cluster contributes, over a scripted cluster.
    ///
    /// Deliberately a **different** [`FakeCluster`] (and a different [`FakeDiscovery`]) from the
    /// control plane's, so "the pass really used the remote client" is observable instead of being
    /// indistinguishable from `in-cluster`.
    fn remote_target(
        name: &str,
        cluster: Arc<FakeCluster>,
        discovery: Arc<FakeDiscovery>,
    ) -> ClusterTarget {
        remote_target_with_impersonation(name, cluster, discovery, None)
    }

    /// The same seams, with the remote cluster's own impersonation pool (`T13.1` + `T12.3`).
    fn remote_target_with_impersonation(
        name: &str,
        cluster: Arc<FakeCluster>,
        discovery: Arc<FakeDiscovery>,
        impersonation: Option<Arc<dyn ImpersonationSource>>,
    ) -> ClusterTarget {
        let applier: Arc<dyn Applier> = Arc::new(FakeApplier {
            cluster: cluster.clone(),
            discovery: discovery.clone(),
            crd_mode: CrdMode::Establish,
        });
        let live: Arc<dyn LiveObjectSource> = cluster;
        ClusterTarget::new(
            name,
            cache(discovery),
            ClusterAccess::new(
                ClusterIdentity::Controller,
                applier,
                live,
                Arc::new(FakeDryRun::default()),
            ),
            impersonation,
        )
    }

    /// A project that authorizes the remote `prod` cluster and nothing else.
    fn remote_project() -> AppProject {
        serde_saphyr::from_str(
            r#"
apiVersion: ferriscd.io/v1alpha1
kind: AppProject
metadata:
  name: default
  namespace: ferriscd-system
spec:
  sourceRepos:
    - "*"
  sourceNamespaces:
    - ferriscd-system
  destinations:
    - cluster: prod
      namespace: payments
  clusterResourceWhitelist:
    - group: ""
      kind: Namespace
  namespaceResourceWhitelist:
    - group: "*"
      kind: "*"
"#,
        )
        .expect("the remote project must parse")
    }

    /// [`remote_project`] plus the ServiceAccount a remote tenant `Application` impersonates.
    fn remote_project_with_service_account() -> AppProject {
        serde_saphyr::from_str(
            r#"
apiVersion: ferriscd.io/v1alpha1
kind: AppProject
metadata:
  name: default
  namespace: ferriscd-system
spec:
  sourceRepos:
    - "*"
  sourceNamespaces:
    - ferriscd-system
  destinations:
    - cluster: prod
      namespace: payments
  clusterResourceWhitelist:
    - group: ""
      kind: Namespace
  namespaceResourceWhitelist:
    - group: "*"
      kind: "*"
  allowedServiceAccounts:
    - payments/deployer
"#,
        )
        .expect("the remote project with a ServiceAccount must parse")
    }

    /// Whether a fixture wires the `T12.3` impersonation seam.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum ImpersonationWiring {
        /// Production wiring: an `Application` that names a ServiceAccount is impersonated.
        Wired,
        /// A pipeline with no pool: an `Application` that asks for impersonation must be refused.
        NotWired,
    }

    fn default_project_source() -> FakeProjectSource {
        FakeProjectSource::default().with_project(default_project())
    }

    /// The shipped `default` project as a value (`T17.4`: lets a test swap a project — and so its
    /// `spec.syncWindows` — between two passes of the same `Application`).
    fn default_project() -> AppProject {
        serde_saphyr::from_str(DEFAULT_PROJECT_MANIFEST).expect("default project must parse")
    }

    /// A parseable `metav1.Time` fixture.
    fn at(rfc3339: &str) -> k8s_openapi::apimachinery::pkg::apis::meta::v1::Time {
        k8s_openapi::apimachinery::pkg::apis::meta::v1::Time(
            rfc3339.parse().expect("valid RFC 3339 timestamp"),
        )
    }

    fn fixture(cluster: FakeCluster) -> Fixture {
        fixture_with(cluster, FakeDryRun::default())
    }

    fn fixture_with(cluster: FakeCluster, dry_run: FakeDryRun) -> Fixture {
        build_fixture(
            cluster,
            dry_run,
            RendererBinaries::default(),
            default_project_source(),
            None,
            ImpersonationWiring::Wired,
            None,
            None,
        )
    }

    /// A fixture whose render pipeline executes `binaries` instead of the real tools.
    fn fixture_with_renderers(cluster: FakeCluster, binaries: RendererBinaries) -> Fixture {
        build_fixture(
            cluster,
            FakeDryRun::default(),
            binaries,
            default_project_source(),
            None,
            ImpersonationWiring::Wired,
            None,
            None,
        )
    }

    /// A fixture whose pipeline enforces `projects` and `scope` (`T12.1`/`T12.2`) and wires the
    /// impersonation seam (`T12.3`), like the production controller does.
    fn fixture_with_policy(
        cluster: FakeCluster,
        projects: FakeProjectSource,
        scope: ApplicationScope,
    ) -> Fixture {
        fixture_with_policy_and_impersonation(cluster, projects, scope, ImpersonationWiring::Wired)
    }

    /// The same fixture with an explicit impersonation wiring.
    fn fixture_with_policy_and_impersonation(
        cluster: FakeCluster,
        projects: FakeProjectSource,
        scope: ApplicationScope,
        wiring: ImpersonationWiring,
    ) -> Fixture {
        build_fixture(
            cluster,
            FakeDryRun::default(),
            RendererBinaries::default(),
            projects,
            Some(scope),
            wiring,
            None,
            None,
        )
    }

    /// A fixture whose pipeline resolves Git credentials through `source` (`T12.4`).
    fn fixture_with_credentials(
        cluster: FakeCluster,
        source: Arc<FakeCredentialSource>,
    ) -> Fixture {
        build_fixture(
            cluster,
            FakeDryRun::default(),
            RendererBinaries::default(),
            default_project_source(),
            None,
            ImpersonationWiring::Wired,
            Some(source as Arc<dyn CredentialSource>),
            None,
        )
    }

    /// A fixture whose pipeline resolves remote clusters through `source` (`T13.1`).
    fn fixture_with_clusters(
        cluster: FakeCluster,
        projects: FakeProjectSource,
        source: Arc<FakeClusterSource>,
    ) -> Fixture {
        build_fixture(
            cluster,
            FakeDryRun::default(),
            RendererBinaries::default(),
            projects,
            None,
            ImpersonationWiring::Wired,
            None,
            Some(source as Arc<dyn ClusterSource>),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_fixture(
        cluster: FakeCluster,
        dry_run: FakeDryRun,
        binaries: RendererBinaries,
        projects: FakeProjectSource,
        scope: Option<ApplicationScope>,
        wiring: ImpersonationWiring,
        credentials: Option<Arc<dyn CredentialSource>>,
        clusters: Option<Arc<dyn ClusterSource>>,
    ) -> Fixture {
        let temp = tempfile::tempdir().unwrap();
        let git = Arc::new(FakeGitClient::with_config(FakeGitClientConfig {
            url_policy: RepoUrlPolicy::AllowLocal,
            work_root: Some(temp.path().join("work")),
        }));
        let cluster = Arc::new(cluster);
        let discovery = Arc::new(FakeDiscovery::with_cluster_kinds());
        let dry_run = Arc::new(dry_run);
        let projects = Arc::new(projects);
        let repos = Arc::new(RepoCache::new(
            git.clone(),
            // Hermetic tests script commit resolutions per call; a TTL cache would mask a
            // scripted change, so disable it here (production keeps the default).
            RepoCacheConfig::new(temp.path().join("cache"))
                .with_resolve_ttl(std::time::Duration::ZERO),
        ));
        let applier: Arc<dyn Applier> = Arc::new(FakeApplier {
            cluster: cluster.clone(),
            discovery: discovery.clone(),
            crd_mode: cluster.crd_mode,
        });
        let live: Arc<dyn LiveObjectSource> = cluster.clone();
        let impersonation = (wiring == ImpersonationWiring::Wired).then(|| {
            Arc::new(FakeImpersonationSource {
                applier: applier.clone(),
                live: live.clone(),
                // A *separate* recorder, so "the `dryRun=All` diff ran as the impersonated
                // identity" is observable instead of indistinguishable from the controller's.
                dry_run: Arc::new(FakeDryRun::default()),
                identities: StdMutex::new(Vec::new()),
            })
        });
        let pipeline = InventorySyncPipeline::new(
            repos,
            cache(discovery.clone()),
            live,
            applier,
            dry_run.clone(),
        )
        .with_url_policy(RepoUrlPolicy::AllowLocal)
        .with_renderer_binaries(binaries)
        // `T12.1`: policy is enforced on every pass, so the fixture wires the real `default`
        // project. Tests that need a narrower or missing project replace the store.
        .with_project_source(projects.clone())
        // Hermetic: a scripted cluster never needs a bounded wait, and `without_waits` keeps the
        // suite free of timing sleeps.
        .with_execution_policy(ExecutionPolicy::without_waits());
        let pipeline = match scope {
            Some(scope) => pipeline.with_application_scope(scope),
            None => pipeline,
        };
        // `T12.3`: the production controller always wires a pool, so the fixtures do too unless a
        // test is specifically about a pipeline that cannot impersonate.
        let pipeline = match &impersonation {
            Some(source) => pipeline.with_impersonation_source(source.clone()),
            None => pipeline,
        };
        // `T12.4`: the production controller always wires a credential store, so a fixture that
        // cares about credentials does too; the rest keep the anonymous default on purpose.
        let pipeline = match &credentials {
            Some(source) => pipeline.with_credential_source(source.clone()),
            None => pipeline,
        };
        // `T13.1`: the production controller always wires the registry, so a fixture that cares
        // about remote clusters does too; the rest keep `in-cluster` only.
        let pipeline = match &clusters {
            Some(source) => pipeline.with_cluster_source(source.clone()),
            None => pipeline,
        };
        let repo_url = temp.path().join("repo.git").display().to_string();
        Fixture {
            git,
            cluster,
            discovery,
            dry_run,
            projects,
            impersonation,
            pipeline,
            repo_url,
            _temp: temp,
        }
    }

    /// Returns `fixture` with the `T15.1` recorder wired into its pipeline.
    ///
    /// `InventorySyncPipeline::with_metrics` consumes the pipeline (it owns the render cache and the
    /// applier, so it is deliberately not `Clone`), so the fixture is taken apart and put back
    /// together instead of being mutated in place.
    fn with_metrics(fixture: Fixture, metrics: &crate::metrics::Metrics) -> Fixture {
        Fixture {
            pipeline: fixture.pipeline.with_metrics(metrics.clone()),
            git: fixture.git,
            cluster: fixture.cluster,
            discovery: fixture.discovery,
            dry_run: fixture.dry_run,
            projects: fixture.projects,
            impersonation: fixture.impersonation,
            repo_url: fixture.repo_url,
            _temp: fixture._temp,
        }
    }

    /// Returns `fixture` with the `T18.1` ownership-stamp option wired into its pipeline.
    ///
    /// `InventorySyncPipeline::with_stamp_options` consumes the pipeline, so the fixture is taken
    /// apart and put back together (same reason as [`with_metrics`]).
    fn with_stamp_options(
        fixture: Fixture,
        stamp: ferriscd_engine::inventory::StampOptions,
    ) -> Fixture {
        Fixture {
            pipeline: fixture.pipeline.with_stamp_options(stamp),
            git: fixture.git,
            cluster: fixture.cluster,
            discovery: fixture.discovery,
            dry_run: fixture.dry_run,
            projects: fixture.projects,
            impersonation: fixture.impersonation,
            repo_url: fixture.repo_url,
            _temp: fixture._temp,
        }
    }

    /// An `Application` whose source is an OCI artifact (`T18.4`).
    fn oci_app(url: &str, tag: Option<&str>, digest: Option<&str>, path: &str) -> Application {
        let mut app = application("", path, "payments");
        let source = app.spec.source.as_mut().expect("spec.source");
        source.git = None;
        source.oci = Some(ferriscd_crd::OciSourceSpec {
            url: url.to_owned(),
            tag: tag.map(str::to_owned),
            digest: digest.map(str::to_owned),
            path: path.to_owned(),
        });
        app
    }

    /// A `FakeOciClient` serving one generic-layer artifact, plus that artifact's manifest digest.
    ///
    /// The client runs the **real** extraction pipeline, so a test that drives it exercises digest
    /// verification, the budgets, and the post-extraction sanitizer — not a stub.
    fn oci_client_with(
        url: &str,
        reference: &str,
        files: &[(&str, &str)],
    ) -> (Arc<FakeOciClient>, String) {
        let layer = ferriscd_engine::repo::tar_gzip_layer(files).expect("fixture layer");
        let manifest = ferriscd_engine::repo::artifact_manifest(
            ferriscd_engine::repo::OCI_IMAGE_LAYER_MEDIA_TYPE,
            &layer,
        );
        let digest = ferriscd_engine::repo::sha256_digest(&manifest);
        let mut client = FakeOciClient::with_config(FakeOciClientConfig {
            limits: ferriscd_engine::repo::WorktreeLimits::default(),
            // The reference is plaintext in these fixtures (`oci://` is HTTPS, but the fake never
            // dials): `AllowLocal` is the policy the production controller selects with
            // `--allow-local-repos`, and it is what a `kind`-hosted registry needs.
            url_policy: OciUrlPolicy::AllowLocal,
        });
        // A registry serves a manifest under its tag **and** under its digest; registering both
        // makes a digest-pinned (and a rolled-back) source resolvable without a resolution call.
        client.register(url, reference, manifest.clone(), layer.clone());
        client.register(url, &digest, manifest, layer);
        (Arc::new(client), digest)
    }

    /// An `AppProject` that lists one `oci://` repository glob (`T18.4`).
    fn oci_only_project() -> AppProject {
        serde_saphyr::from_str(
            r#"
apiVersion: ferriscd.io/v1alpha1
kind: AppProject
metadata:
  name: oci
  namespace: ferriscd-system
spec:
  sourceRepos:
    - "oci://ghcr.io/example/*"
  sourceNamespaces:
    - ferriscd-system
  destinations:
    - cluster: in-cluster
      namespace: "*"
  clusterResourceWhitelist:
    - group: ""
      kind: Namespace
  namespaceResourceWhitelist:
    - group: "*"
      kind: "*"
"#,
        )
        .expect("the OCI project must parse")
    }

    /// Returns `fixture` with the `T18.4` OCI client and policy wired into its pipeline.
    fn with_oci(fixture: Fixture, client: Arc<FakeOciClient>) -> Fixture {
        Fixture {
            pipeline: fixture
                .pipeline
                .with_oci_client(client as Arc<dyn OciClient>)
                .with_oci_url_policy(OciUrlPolicy::AllowLocal),
            git: fixture.git,
            cluster: fixture.cluster,
            discovery: fixture.discovery,
            dry_run: fixture.dry_run,
            projects: fixture.projects,
            impersonation: fixture.impersonation,
            repo_url: fixture.repo_url,
            _temp: fixture._temp,
        }
    }

    impl Fixture {
        /// Impersonated users the pipeline resolved, in order (`T12.3`).
        fn identities(&self) -> Vec<String> {
            self.impersonation
                .as_ref()
                .map(|source| source.identities())
                .unwrap_or_default()
        }

        /// `dryRun=All` predictions the impersonated identity issued.
        fn impersonated_dry_runs(&self) -> usize {
            self.impersonation
                .as_ref()
                .map(|source| source.dry_runs())
                .unwrap_or_default()
        }

        fn commit(&self, files: &[(&str, &str)]) -> String {
            self.git.add_commit("main", files.iter().copied())
        }

        fn app(&self, path: &str) -> Application {
            application(&self.repo_url, path, "payments")
        }

        /// An `Application` bound to the `payments` project the window tests wire (`T17.4`).
        fn governed_app(&self, path: &str) -> Application {
            let mut app = self.app(path);
            app.spec.project = "payments".to_owned();
            app
        }

        /// Returns `fixture` with the `T17.4` `AppProject` `/status` writer wired in.
        fn with_project_status(mut self, sink: Arc<FakeProjectStatusSink>) -> Self {
            self.pipeline = self
                .pipeline
                .with_project_status(sink as Arc<dyn ProjectStatusSink>);
            self
        }
    }

    /// A project with the given `spec.syncWindows` YAML block (already indented for `spec:`).
    fn project_with_windows(name: &str, windows: &str) -> AppProject {
        serde_saphyr::from_str(&format!(
            r#"
apiVersion: ferriscd.io/v1alpha1
kind: AppProject
metadata:
  name: {name}
  namespace: ferriscd-system
spec:
  sourceRepos:
    - "*"
  sourceNamespaces:
    - ferriscd-system
  destinations:
    - cluster: in-cluster
      namespace: payments
  namespaceResourceWhitelist:
    - group: "*"
      kind: "*"
  syncWindows:{windows}
"#
        ))
        .expect("test project with sync windows must parse")
    }

    /// The same project with **no** windows at all — what an operator leaves behind when they delete
    /// `spec.syncWindows` instead of fixing the typo (`T17.4`, finding H-A).
    fn project_without_windows(name: &str) -> AppProject {
        let mut project = project_with_windows(
            name,
            r#"
    - kind: deny
      schedule: "0 9 * * MON-FRI"
      duration: 2h
"#,
        );
        project.spec.sync_windows.clear();
        project
    }

    /// [`project_without_windows`] **plus** the `Ready=False/SyncWindowInvalid` condition a previous
    /// pass wrote to its `/status` (finding H-A).
    ///
    /// The fake `ProjectSource` and the fake `ProjectStatusSink` are separate seams, so a test has to
    /// put the condition on the project itself to model the API server's next read.
    fn with_recorded_invalid_window(name: &str) -> AppProject {
        let mut project = project_without_windows(name);
        project.status = Some(ferriscd_crd::AppProjectStatus {
            observed_generation: Some(2),
            conditions: vec![
                crate::project::sync_window_condition(
                    &[ferriscd_engine::policy::InvalidSyncWindow {
                        index: 0,
                        schedule: "every weekday at nine".to_owned(),
                        message: "not a cron expression".to_owned(),
                    }],
                    at("2026-01-07T12:00:00Z"),
                )
                .expect("a recorded condition implies a broken window"),
            ],
        });
        project
    }

    /// A fake `kustomize`/`helm` binary: a POSIX shell script that records its invocations and
    /// prints `stdout`.
    ///
    /// `make gate` must stay hermetic (no `kustomize`/`helm` on `PATH` required), so the controller
    /// tests that render through the CR point the pipeline at one of these.
    #[cfg(unix)]
    struct FakeRenderer {
        dir: tempfile::TempDir,
        path: std::path::PathBuf,
    }

    impl FakeRenderer {
        fn new(name: &str, stdout: &str) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join(name);
            let script = format!(
                "#!/bin/sh\n\
                 printf 'x\\n' >> \"$(dirname \"$0\")/invocations\"\n\
                 {{ printf '%s\\n' \"$@\"; printf -- '---\\n'; }} >> \"$(dirname \"$0\")/args\"\n\
                 cat <<'FERRISCD_FAKE_STDOUT'\n{stdout}\nFERRISCD_FAKE_STDOUT\n"
            );
            std::fs::write(&path, script).unwrap();
            make_executable(&path);
            Self { dir, path }
        }

        fn path(&self) -> &std::path::Path {
            &self.path
        }

        fn invocations(&self) -> usize {
            match std::fs::read_to_string(self.dir.path().join("invocations")) {
                Ok(contents) => contents.lines().filter(|line| !line.is_empty()).count(),
                Err(_) => 0,
            }
        }

        fn recorded_args(&self) -> Vec<String> {
            match std::fs::read_to_string(self.dir.path().join("args")) {
                Ok(contents) => contents
                    .lines()
                    .filter(|line| !line.is_empty() && *line != "---")
                    .map(str::to_owned)
                    .collect(),
                Err(_) => Vec::new(),
            }
        }
    }

    #[cfg(unix)]
    fn make_executable(path: &std::path::Path) {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    const CONFIGMAP: &str = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: settings\n";
    /// A `generateName` `PreSync` hook — the one legitimate `generateName` user (`T10.3`).
    const PRE_SYNC_HOOK: &str = "apiVersion: batch/v1\nkind: Job\nmetadata:\n  generateName: migrate-\n  annotations:\n    ferriscd.io/hook: PreSync\n";
    /// A second `generateName` `PreSync` hook that runs *before* [`PRE_SYNC_HOOK`] (wave `-1`), so a
    /// failure on the second create still has a hook object that already exists.
    const SEED_PRE_SYNC_HOOK: &str = "apiVersion: batch/v1\nkind: Job\nmetadata:\n  generateName: seed-\n  annotations:\n    ferriscd.io/hook: PreSync\n    ferriscd.io/sync-wave: \"-1\"\n";
    /// The same ConfigMap with a `data` field, for the `ignoreDifferences` tests.
    const CONFIGMAP_WITH_DATA: &str =
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: settings\ndata:\n  key: value\n";
    const DEPLOYMENT: &str =
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\nspec:\n  replicas: 1\n";

    /// Stand-in for `status.sync.lastSyncedSpecHash` in outcomes built by hand: only its
    /// presence and round-trip matter, never the digest itself (the real value comes from
    /// `source_spec_hash`, which is pinned by its own engine tests).
    const HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    /// Canonical GKNN keys of the two fixture resources.
    const CONFIGMAP_KEY: &str = "/ConfigMap/payments/settings";
    const DEPLOYMENT_KEY: &str = "apps/Deployment/payments/api";

    // ---------------------------------------------------------------------
    // Happy path
    // ---------------------------------------------------------------------

    #[tokio::test]
    async fn applies_the_desired_set_and_records_the_inventory_and_revision() {
        let fixture = fixture(FakeCluster::default().with_namespace("payments"));
        let sha = fixture.commit(&[
            ("configmap.yaml", CONFIGMAP),
            ("deployment.yaml", DEPLOYMENT),
        ]);
        let app = fixture.app(".");

        let outcome = fixture
            .pipeline
            .apply(&app)
            .await
            .expect("apply must succeed");

        assert_eq!(
            fixture.cluster.applies(),
            vec![
                "/ConfigMap/payments/settings".to_owned(),
                "apps/Deployment/payments/api".to_owned(),
            ],
            "resources must be applied in tier order, deterministically"
        );
        let inventory = outcome
            .inventory
            .as_ref()
            .expect("inventory must be reported");
        assert_eq!(inventory.len(), 2);
        assert_eq!(
            inventory
                .get(&ResourceKey::new(
                    "",
                    "ConfigMap",
                    Some("payments".to_owned()),
                    "settings"
                ))
                .map(|entry| entry.version.as_str()),
            Some("v1"),
            "the version hint is stored but never part of the key"
        );

        let sync = outcome.sync.as_ref().expect("sync state must be reported");
        assert_eq!(sync.status, SyncStatus::Synced);
        assert_eq!(sync.revision.as_deref(), Some(sha.as_str()));
        assert_eq!(sync.last_synced_revision.as_deref(), Some(sha.as_str()));
        assert!(sync.last_synced_at.is_some());
        assert_eq!(
            sync.last_synced_spec_hash.as_deref(),
            Some(source_spec_hash(&app.spec).expect("spec hash").as_str()),
            "finding H7: a successful sync persists the spec hash alongside the revision"
        );
        assert_eq!(outcome.reason, REASON_SYNC_SUCCEEDED);
        // T09.5: the pass applied both resources, so the live read that predates the write saw
        // nothing: the `Application` is `Synced` (Git matches) but not yet `Healthy` (the API
        // server has not reported the new objects), and the controller polls fast until it is.
        assert_eq!(
            outcome.health.as_ref().map(|health| health.status),
            Some(HealthStatus::Progressing),
            "a just-applied resource has not been observed yet"
        );
        assert_eq!(outcome.requeue, Some(PROGRESSING_REQUEUE));
    }

    #[tokio::test]
    async fn every_applied_object_is_stamped_with_the_tracking_id() {
        let fixture = fixture(FakeCluster::default().with_namespace("payments"));
        fixture.commit(&[("configmap.yaml", CONFIGMAP)]);
        let app = fixture.app(".");

        fixture
            .pipeline
            .apply(&app)
            .await
            .expect("apply must succeed");

        assert_eq!(
            fixture.cluster.applied_tracking_ids(),
            vec!["ferriscd-system/payments:/ConfigMap:payments/settings".to_owned()],
            "the applied body must carry the ownership marker"
        );
    }

    /// **`T18.1`:** the opt-in ownership labels reach the applied body, and the default never
    /// changes it (`--enable-drift-watcher` is off by default, so `v1.0` behaviour is untouched).
    #[tokio::test]
    async fn the_drift_label_option_reaches_the_applied_body() {
        let plain = fixture(FakeCluster::default().with_namespace("payments"));
        plain.commit(&[("configmap.yaml", CONFIGMAP)]);
        assert_eq!(
            plain.pipeline.stamp_options(),
            ferriscd_engine::inventory::StampOptions::tracking_id_only(),
            "the default pipeline must stamp the annotation only: `--enable-drift-watcher` is off"
        );
        plain
            .pipeline
            .apply(&plain.app("."))
            .await
            .expect("apply must succeed");
        let applied = plain
            .cluster
            .applied_objects
            .lock()
            .expect("applied objects")
            .first()
            .cloned()
            .expect("the ConfigMap was applied");
        assert!(
            applied
                .metadata
                .labels
                .as_ref()
                .is_none_or(|labels| labels.is_empty()),
            "without the opt-in the applied body must carry no FerrisCD label: {:?}",
            applied.metadata.labels
        );

        // With `--enable-drift-watcher` the same pass stamps the pair a `DriftWatcher` selects on.
        let opted_in = with_stamp_options(
            fixture(FakeCluster::default().with_namespace("payments")),
            ferriscd_engine::inventory::StampOptions::with_drift_labels(),
        );
        assert_eq!(
            opted_in.pipeline.stamp_options(),
            ferriscd_engine::inventory::StampOptions::with_drift_labels(),
            "the opt-in must reach the pipeline's stamp, not only the flag"
        );
        opted_in.commit(&[("configmap.yaml", CONFIGMAP)]);
        opted_in
            .pipeline
            .apply(&opted_in.app("."))
            .await
            .expect("apply must succeed");
        let applied = opted_in
            .cluster
            .applied_objects
            .lock()
            .expect("applied objects")
            .first()
            .cloned()
            .expect("the ConfigMap was applied");
        let labels = applied.metadata.labels.expect("the label set exists");
        assert_eq!(
            labels
                .get(annotations::LABEL_MANAGED_BY)
                .map(String::as_str),
            Some(annotations::MANAGED_BY_FERRISCD),
            "the watch selector value must be on every managed object"
        );
        assert_eq!(
            labels.get(annotations::LABEL_APP_HASH).map(String::as_str),
            Some(ferriscd_engine::inventory::app_hash("ferriscd-system", "payments").as_str()),
            "the hash must identify the owning Application"
        );
        assert!(
            applied
                .metadata
                .annotations
                .as_ref()
                .is_some_and(|anns| anns.contains_key(annotations::TRACKING_ID)),
            "the ownership annotation is still stamped: the labels are additive"
        );
    }

    #[tokio::test]
    async fn a_new_commit_triggers_a_new_revision_and_a_wider_inventory() {
        let fixture = fixture(FakeCluster::default().with_namespace("payments"));
        let first = fixture.commit(&[("configmap.yaml", CONFIGMAP)]);
        let app = fixture.app(".");
        let outcome = fixture.pipeline.apply(&app).await.expect("first apply");
        assert_eq!(
            outcome.sync.as_ref().unwrap().revision.as_deref(),
            Some(first.as_str())
        );

        let second = fixture.commit(&[
            ("configmap.yaml", CONFIGMAP),
            (
                "extra.yaml",
                "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: extra\n",
            ),
        ]);
        assert_ne!(first, second, "the fixture commits must differ");

        let outcome = fixture.pipeline.apply(&app).await.expect("second apply");
        assert_eq!(
            outcome.sync.as_ref().unwrap().revision.as_deref(),
            Some(second.as_str())
        );
        assert_eq!(outcome.inventory.unwrap().len(), 2);
    }

    // ---------------------------------------------------------------------
    // Trap guards
    // ---------------------------------------------------------------------

    #[tokio::test]
    async fn a_foreign_tracking_id_is_rejected_before_any_mutation() {
        let foreign = config_map(
            "settings",
            Some("ferriscd-system/other:/ConfigMap:payments/settings"),
        );
        let fixture = fixture(
            FakeCluster::default()
                .with_namespace("payments")
                .with_object(foreign),
        );
        fixture.commit(&[("configmap.yaml", CONFIGMAP)]);
        let app = fixture.app(".");

        let err = fixture
            .pipeline
            .apply(&app)
            .await
            .expect_err("a foreign resource must be rejected");

        assert!(
            fixture.cluster.applies().is_empty(),
            "nothing may be applied once a foreign owner is detected"
        );
        assert!(fixture.cluster.deletes().is_empty());
        let message = err.to_string();
        assert!(
            message.contains("/ConfigMap/payments/settings"),
            "{message}"
        );
        assert!(message.contains("ferriscd-system/other"), "{message}");
        assert!(message.contains("another Application"), "{message}");
    }

    #[tokio::test]
    async fn an_unmanaged_resource_is_applied_and_keeps_ssa_conflict_semantics() {
        let fixture = fixture(
            FakeCluster::default()
                .with_namespace("payments")
                .with_object(config_map("settings", None)),
        );
        fixture.commit(&[("configmap.yaml", CONFIGMAP)]);
        let app = fixture.app(".");

        let outcome = fixture
            .pipeline
            .apply(&app)
            .await
            .expect("an unmanaged object is applied; SSA reports real field conflicts");
        assert_eq!(
            fixture.cluster.applies(),
            vec!["/ConfigMap/payments/settings".to_owned()]
        );
        assert_eq!(outcome.inventory.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_failed_apply_persists_the_partial_inventory() {
        let fixture = fixture(
            FakeCluster::default()
                .with_namespace("payments")
                .fail_apply_for("apps/Deployment/payments/api"),
        );
        fixture.commit(&[
            ("configmap.yaml", CONFIGMAP),
            ("deployment.yaml", DEPLOYMENT),
        ]);
        let app = fixture.app(".");

        let err = fixture.pipeline.apply(&app).await.expect_err("apply fails");
        let (inventory, revision) = err
            .partial_status()
            .expect("a partial sync must report the inventory it already owns");
        assert_eq!(
            inventory.len(),
            1,
            "the ConfigMap applied before the failure must stay tracked (C1)"
        );
        assert_eq!(inventory.keys().next().unwrap().kind, "ConfigMap");
        assert!(
            revision.is_some(),
            "the attempted revision must be recorded"
        );
    }

    /// **Finding M2:** a *terminal* apply failure — the API server's `422` for an immutable field
    /// without `ferriscd.io/sync-options: Replace=true` — must surface as
    /// [`ReconcileError::SyncConflict`], never [`ReconcileError::PartialSync`]. The two carry a
    /// different [`crate::FailureClass`] downstream (terminal backoff vs retry), so a silent
    /// downgrade would turn a permanent policy failure into a livelock, and the inventory that is
    /// already true must still travel with it (finding C1).
    #[tokio::test]
    async fn an_immutable_field_failure_is_a_sync_conflict_not_a_partial_sync() {
        let fixture = fixture(
            FakeCluster::default()
                .with_namespace("payments")
                .fail_apply_as_immutable("apps/Deployment/payments/api"),
        );
        fixture.commit(&[
            ("configmap.yaml", CONFIGMAP),
            ("deployment.yaml", DEPLOYMENT),
        ]);
        let app = fixture.app(".");

        let err = fixture.pipeline.apply(&app).await.expect_err("apply fails");

        assert!(
            matches!(err, ReconcileError::SyncConflict { .. }),
            "an immutable field without Replace=true is terminal, so it must be a \
             SyncConflict and not a PartialSync: {err:?}"
        );
        assert_eq!(err.failure_class(), crate::FailureClass::Terminal);
        let message = err.to_string();
        assert!(message.contains("immutable"), "{message}");
        assert!(
            message.contains("Replace=true"),
            "the failure must name the opt-in: {message}"
        );
        let (inventory, revision) = err
            .partial_status()
            .expect("a SyncConflict still reports the inventory it already owns");
        assert_eq!(
            inventory.len(),
            1,
            "the ConfigMap applied before the failure must stay tracked (C1)"
        );
        assert_eq!(inventory.keys().next().unwrap().kind, "ConfigMap");
        assert!(revision.is_some());
    }

    // ---------------------------------------------------------------------
    // Deferred states
    // ---------------------------------------------------------------------

    const CRD_MANIFEST: &str = "apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\nmetadata:\n  name: widgets.example.com\nspec:\n  group: example.com\n  names:\n    kind: Widget\n    plural: widgets\n  scope: Namespaced\n  versions:\n    - name: v1\n      served: true\n      storage: true\n      schema:\n        openAPIV3Schema:\n          type: object\n";
    const WIDGET_MANIFEST: &str =
        "apiVersion: example.com/v1\nkind: Widget\nmetadata:\n  name: one\n";

    /// **Verification (T08.3, trap T6):** a brand-new CRD and its CR in one commit land on the
    /// **first** sync: the CRD is applied, polled for `Established`, discovery is refreshed, and
    /// only then is the custom resource resolved and applied.
    #[tokio::test]
    async fn a_crd_and_its_custom_resource_are_applied_in_one_pass() {
        let fixture = fixture(FakeCluster::default().with_namespace("payments"));
        fixture.commit(&[("crd.yaml", CRD_MANIFEST), ("widget.yaml", WIDGET_MANIFEST)]);
        let app = fixture.app(".");
        let fetches_before = fixture.discovery.fetches();

        let outcome = fixture
            .pipeline
            .apply(&app)
            .await
            .expect("a brand-new CRD plus its CR must sync on the first pass");

        assert_eq!(
            fixture.cluster.applies(),
            vec![
                "apiextensions.k8s.io/CustomResourceDefinition//widgets.example.com".to_owned(),
                "example.com/Widget/payments/one".to_owned(),
            ],
            "the CRD must be applied before its custom resource (trap T6)"
        );
        assert!(
            fixture.discovery.fetches() > fetches_before,
            "the executor must refresh discovery after the CRD is established"
        );
        assert_eq!(outcome.reason, REASON_SYNC_SUCCEEDED, "{}", outcome.message);
        let inventory = outcome.inventory.expect("inventory is always reported");
        assert!(
            inventory.keys().any(|key| key.kind == "Widget"),
            "the custom resource that applied must be tracked"
        );
    }

    /// **Trap guard (T08.3):** when the CRD never establishes, the pass requeues and the custom
    /// resource is never applied against a kind the API server does not serve.
    #[tokio::test]
    async fn an_unestablished_crd_defers_the_custom_resource_and_requeues() {
        let fixture = fixture(
            FakeCluster::default()
                .with_namespace("payments")
                .with_unestablished_crds(),
        );
        fixture.commit(&[("crd.yaml", CRD_MANIFEST), ("widget.yaml", WIDGET_MANIFEST)]);
        let app = fixture.app(".");

        let outcome = fixture
            .pipeline
            .apply(&app)
            .await
            .expect("a pending CRD is not an error");
        assert_eq!(outcome.reason, REASON_PENDING);
        assert_eq!(outcome.requeue, Some(PENDING_REQUEUE));
        let sync = outcome.sync.unwrap();
        assert_eq!(sync.status, SyncStatus::OutOfSync);
        assert!(
            sync.last_synced_revision.is_none(),
            "a deferred resource means the revision is not fully synced"
        );
        assert_eq!(
            fixture.cluster.applies(),
            vec!["apiextensions.k8s.io/CustomResourceDefinition//widgets.example.com".to_owned()],
            "the CRD applies now; the CR waits for the follow-up reconcile"
        );
        let inventory = outcome.inventory.expect("inventory is always reported");
        assert!(
            !inventory.keys().any(|key| key.kind == "Widget"),
            "the deferred CR must not be recorded as applied"
        );
    }

    /// **Trap guard (H5):** a CRD the API server rejects (`NamesAccepted=False`) fails with an
    /// actionable message instead of requeueing forever.
    #[tokio::test]
    async fn a_rejected_crd_fails_instead_of_requeueing() {
        let fixture = fixture(
            FakeCluster::default()
                .with_namespace("payments")
                .with_rejected_crds(),
        );
        fixture.commit(&[("crd.yaml", CRD_MANIFEST), ("widget.yaml", WIDGET_MANIFEST)]);
        let app = fixture.app(".");

        let err = fixture
            .pipeline
            .apply(&app)
            .await
            .expect_err("a rejected CRD must not be reported as pending");
        assert_eq!(
            err.failure_class(),
            crate::FailureClass::Terminal,
            "a rejected definition can never be fixed by retrying: {err}"
        );
        let message = err.to_string();
        assert!(message.contains("NamesAccepted"), "{message}");
        assert!(
            message.contains("widgets.example.com"),
            "the message must name the CRD: {message}"
        );
        assert!(
            !fixture
                .cluster
                .applies()
                .iter()
                .any(|applied| applied.contains("Widget")),
            "the custom resource must never be applied"
        );
    }

    /// A bundle that defines CRDs forces a discovery refresh instead of trusting the TTL, and the
    /// second pass is a no-op (nothing is re-applied).
    #[tokio::test]
    async fn a_crd_bundle_forces_a_discovery_refresh_and_settles() {
        let fixture = fixture(FakeCluster::default().with_namespace("payments"));
        fixture.commit(&[("crd.yaml", CRD_MANIFEST), ("widget.yaml", WIDGET_MANIFEST)]);
        let app = fixture.app(".");
        let fetches_before = fixture.discovery.fetches();
        fixture.pipeline.apply(&app).await.expect("first pass");
        assert!(
            fixture.discovery.fetches() > fetches_before,
            "a bundle that defines CRDs must force a discovery refresh"
        );

        // The second pass sees both objects live and synced: zero mutating applies.
        fixture.cluster.seed_applied();
        let applies_before = fixture.cluster.applies().len();
        let second = fixture.pipeline.apply(&app).await.expect("second pass");
        assert_eq!(
            fixture.cluster.applies().len(),
            applies_before,
            "an already-synced CRD + CR must not be re-applied: {:?}",
            fixture.cluster.applies()
        );
        assert_eq!(second.reason, REASON_SYNC_SUCCEEDED, "{}", second.message);
        assert!(
            second.message.contains("applied 0 of 2"),
            "both the CRD and its CR are already synced: {}",
            second.message
        );
    }

    #[tokio::test]
    async fn a_pending_namespace_defers_the_namespaced_resource() {
        // The bundle declares the `Namespace` but it is not live yet: nothing may be applied
        // into a namespace that does not exist, and `DeferredPendingNamespace` is the only
        // state that expresses "wait for the next pass".
        let fixture = fixture(FakeCluster::default());
        fixture.commit(&[
            (
                "namespace.yaml",
                "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: payments\n",
            ),
            ("configmap.yaml", CONFIGMAP),
        ]);
        let app = fixture.app(".");

        let outcome = fixture
            .pipeline
            .apply(&app)
            .await
            .expect("apply must not fail");
        assert_eq!(outcome.reason, REASON_PENDING);
        assert_eq!(outcome.requeue, Some(PENDING_REQUEUE));
        assert_eq!(
            fixture.cluster.applies(),
            vec!["/Namespace//payments".to_owned()],
            "the Namespace applies now; the ConfigMap waits for the follow-up reconcile"
        );
    }

    /// The `DeferredPendingNamespace` wait costs exactly **one** extra pass, unconditionally.
    ///
    /// The executor never resolves a `Skip(Deferred)` step in-pass, whatever else the pass did: a
    /// deferred key is always reported pending and left for the next reconcile. Only a
    /// `Namespace` this bundle declares can defer a key (the plan is handed exactly the
    /// `DeferredPendingNamespace` keys), and that namespace exists only after the pass that
    /// applies it, so pass 1 applies the `Namespace`, the requeue brings the `ConfigMap`, and
    /// nothing is ever applied into a namespace that does not exist yet.
    #[tokio::test]
    async fn a_namespace_deferral_costs_exactly_one_extra_pass() {
        let fixture = fixture(FakeCluster::default());
        fixture.commit(&[
            (
                "namespace.yaml",
                "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: payments\n",
            ),
            ("configmap.yaml", CONFIGMAP),
        ]);
        let mut app = fixture.app(".");

        let (err, status) = reconcile_pass(&fixture, &mut app).await;
        assert!(
            err.is_none(),
            "a pending namespace is not an error: {err:?}"
        );
        assert_eq!(ready(&status).reason, REASON_PENDING);
        assert_eq!(
            fixture.cluster.applies(),
            vec!["/Namespace//payments".to_owned()],
            "nothing may be applied into a namespace that does not exist yet"
        );

        // The namespace the first pass applied exists now: the requeued pass completes the sync.
        fixture.cluster.seed_namespace("payments");
        let (err, status) = reconcile_pass(&fixture, &mut app).await;
        assert!(err.is_none(), "{err:?}");
        assert_eq!(
            fixture.cluster.applies(),
            vec!["/Namespace//payments".to_owned(), CONFIGMAP_KEY.to_owned()],
            "the extra pass applies the deferred ConfigMap and nothing else"
        );
        assert_eq!(ready(&status).reason, REASON_SYNC_SUCCEEDED);
    }

    /// **Verification (T08.3):** `createNamespace: true` creates the destination namespace in the
    /// same pass and then applies into it — no livelock, and the namespace is never stamped with a
    /// `tracking-id` (so it is never prunable).
    #[tokio::test]
    async fn create_namespace_creates_the_namespace_then_syncs_into_it() {
        let fixture = fixture(FakeCluster::default());
        fixture.commit(&[("configmap.yaml", CONFIGMAP)]);
        let mut app = fixture.app(".");
        app.spec.sync_policy = Some(SyncPolicy {
            automated: Some(AutomatedSyncPolicy {
                prune: true,
                self_heal: true,
            }),
            sync_options: Some(SyncOptions {
                create_namespace: true,
                server_side_force: true,
                ..SyncOptions::default()
            }),
            retry: None,
            metric_gates: Vec::new(),
        });

        let outcome = fixture
            .pipeline
            .apply(&app)
            .await
            .expect("createNamespace must be honoured, not rejected");

        assert_eq!(
            fixture.cluster.applies(),
            vec!["/Namespace//payments".to_owned(), CONFIGMAP_KEY.to_owned()],
            "the Namespace is applied first, then the ConfigMap in the same pass"
        );
        assert_eq!(*fixture.cluster.apply_force.lock().unwrap(), [false, true]);
        assert_eq!(
            fixture.cluster.applied_tracking_ids(),
            vec![
                String::new(),
                "ferriscd-system/payments:/ConfigMap:payments/settings".to_owned()
            ],
            "a namespace FerrisCD only created must never look owned (and so is never prunable)"
        );
        assert_eq!(outcome.reason, REASON_SYNC_SUCCEEDED);
        let inventory = outcome.inventory.expect("inventory is always reported");
        assert!(
            !inventory
                .keys()
                .any(|key| key.kind == "Namespace" && key.name == "payments"),
            "the pre-created namespace must never be tracked in status.inventory"
        );
        assert!(inventory.contains_key(&ResourceKey::new(
            "",
            "ConfigMap",
            Some("payments".to_owned()),
            "settings"
        )));
    }

    #[tokio::test]
    async fn server_side_force_reaches_preview_and_live_apply_only_when_enabled() {
        for force in [false, true] {
            let mut live = config_map(
                "settings",
                Some("ferriscd-system/payments:/ConfigMap:payments/settings"),
            );
            live.data["data"]["key"] = json!("drifted");
            let fixture = fixture(
                FakeCluster::default()
                    .with_namespace("payments")
                    .with_object(live),
            );
            fixture.commit(&[("configmap.yaml", CONFIGMAP)]);
            let mut app = fixture.app(".");
            app.spec
                .sync_policy
                .as_mut()
                .expect("automated fixture")
                .sync_options = Some(SyncOptions {
                server_side_force: force,
                ..SyncOptions::default()
            });
            fixture.pipeline.apply(&app).await.expect("sync succeeds");
            assert_eq!(*fixture.dry_run.force.lock().unwrap(), [force]);
            assert_eq!(*fixture.cluster.apply_force.lock().unwrap(), [force]);
        }
    }

    #[tokio::test]
    async fn an_empty_desired_set_over_a_non_empty_inventory_is_refused() {
        // A wrong `spec.source.git.path` renders nothing; that must never silently prune the
        // whole inventory.
        let owned = config_map(
            "settings",
            Some("ferriscd-system/payments:/ConfigMap:payments/settings"),
        );
        let fixture = fixture(
            FakeCluster::default()
                .with_namespace("payments")
                .with_object(owned),
        );
        fixture.commit(&[]);
        let mut app = fixture.app(".");
        app.status = Some(status_with_inventory(&["/ConfigMap/payments/settings"]));

        let err = fixture
            .pipeline
            .apply(&app)
            .await
            .expect_err("an empty desired set must be refused");

        assert!(
            matches!(err, ReconcileError::Invalid { .. }),
            "the refusal must be terminal: {err}"
        );
        assert_eq!(err.failure_class(), crate::FailureClass::Terminal);
        let message = err.to_string();
        assert!(message.contains("status.inventory"), "{message}");
        assert!(
            message.contains(ALLOW_EMPTY_DESIRED_ENV),
            "the message must name the opt-in: {message}"
        );
        assert!(fixture.cluster.applies().is_empty());
        assert!(
            fixture.cluster.deletes().is_empty(),
            "no delete may be issued by a refused pass"
        );

        // A first pass (empty inventory) with an empty desired set is not an error: there is
        // nothing to lose.
        let mut fresh = fixture.app(".");
        fresh.status = None;
        let outcome = fixture
            .pipeline
            .apply(&fresh)
            .await
            .expect("an empty application is not a failure");
        assert_eq!(outcome.reason, REASON_SYNC_SUCCEEDED);
    }

    #[tokio::test]
    async fn prune_skips_an_orphan_whose_ownership_flipped_between_fetch_and_delete() {
        // TOCTOU: the pass-level fetch sees our tracking-id, another Application takes the
        // object over before the delete. The re-check must refuse (and count) it.
        let orphan = config_map(
            "removed",
            Some("ferriscd-system/payments:/ConfigMap:payments/removed"),
        );
        let fixture = fixture(
            FakeCluster::default()
                .with_namespace("payments")
                .with_object(orphan)
                .with_ownership_flip_after_get("/ConfigMap/payments/removed"),
        );
        fixture.commit(&[("configmap.yaml", CONFIGMAP)]);
        let mut app = fixture.app(".");
        app.status = Some(status_with_inventory(&["/ConfigMap/payments/removed"]));
        auto_prune(&mut app);

        let outcome = fixture
            .pipeline
            .apply(&app)
            .await
            .expect("apply must succeed");

        assert!(
            fixture.cluster.deletes().is_empty(),
            "a takeover between the live read and the delete must abort the delete"
        );
        assert!(
            outcome.inventory.unwrap().contains_key(&ResourceKey::new(
                "",
                "ConfigMap",
                Some("payments".to_owned()),
                "removed"
            )),
            "the retained orphan must stay tracked so the conflict stays visible"
        );
        assert!(
            outcome.message.contains("1 orphan(s) retained"),
            "the retained orphan must be visible in the outcome: {}",
            outcome.message
        );
    }

    // ---------------------------------------------------------------------
    // Prune
    // ---------------------------------------------------------------------

    #[tokio::test]
    async fn prune_deletes_an_owned_orphan_only_when_enabled() {
        let orphan = config_map(
            "removed",
            Some("ferriscd-system/payments:/ConfigMap:payments/removed"),
        );
        let fixture = fixture(
            FakeCluster::default()
                .with_namespace("payments")
                .with_object(orphan),
        );
        fixture.commit(&[("configmap.yaml", CONFIGMAP)]);
        let mut app = fixture.app(".");
        app.status = Some(status_with_inventory(&["/ConfigMap/payments/removed"]));

        // Prune disabled (the default): the orphan is fetched but never deleted.
        let outcome = fixture
            .pipeline
            .apply(&app)
            .await
            .expect("apply must succeed");
        assert!(fixture.cluster.deletes().is_empty());
        assert_eq!(
            outcome.inventory.unwrap().len(),
            2,
            "a non-pruned orphan stays in the inventory"
        );

        // Prune enabled: the orphan is deleted and leaves the inventory atomically.
        auto_prune(&mut app);
        let outcome = fixture
            .pipeline
            .apply(&app)
            .await
            .expect("apply must succeed");
        assert_eq!(
            fixture.cluster.deletes(),
            vec!["/ConfigMap/payments/removed".to_owned()]
        );
        assert_eq!(fixture.cluster.deletes_confirmed(), 1);
        assert!(
            !outcome.inventory.unwrap().contains_key(&ResourceKey::new(
                "",
                "ConfigMap",
                Some("payments".to_owned()),
                "removed"
            )),
            "a confirmed prune must leave the inventory"
        );
    }

    #[tokio::test]
    async fn prune_never_deletes_a_foreign_orphan() {
        let foreign = config_map(
            "removed",
            Some("ferriscd-system/other:/ConfigMap:payments/removed"),
        );
        let fixture = fixture(
            FakeCluster::default()
                .with_namespace("payments")
                .with_object(foreign),
        );
        fixture.commit(&[("configmap.yaml", CONFIGMAP)]);
        let mut app = fixture.app(".");
        app.status = Some(status_with_inventory(&["/ConfigMap/payments/removed"]));
        auto_prune(&mut app);

        let outcome = fixture
            .pipeline
            .apply(&app)
            .await
            .expect("apply must succeed");
        assert!(
            fixture.cluster.deletes().is_empty(),
            "a resource owned by another Application must never be pruned"
        );
        assert_eq!(
            outcome.inventory.unwrap().len(),
            2,
            "the untouchable orphan stays tracked so the conflict stays visible"
        );
        assert!(
            outcome.message.contains("1 orphan(s) retained"),
            "a stuck orphan must be visible in /status: {}",
            outcome.message
        );
    }

    #[tokio::test]
    async fn prune_skips_a_resource_that_opted_out() {
        let mut orphan = config_map(
            "removed",
            Some("ferriscd-system/payments:/ConfigMap:payments/removed"),
        );
        orphan
            .metadata
            .annotations
            .get_or_insert_with(BTreeMap::new)
            .insert(annotations::PRUNE.to_owned(), "false".to_owned());
        let fixture = fixture(
            FakeCluster::default()
                .with_namespace("payments")
                .with_object(orphan),
        );
        fixture.commit(&[("configmap.yaml", CONFIGMAP)]);
        let mut app = fixture.app(".");
        app.status = Some(status_with_inventory(&["/ConfigMap/payments/removed"]));
        auto_prune(&mut app);

        fixture
            .pipeline
            .apply(&app)
            .await
            .expect("apply must succeed");
        assert!(fixture.cluster.deletes().is_empty());
    }

    // ---------------------------------------------------------------------
    // Sync windows & deployment governance (`T17.4`)
    // ---------------------------------------------------------------------

    /// A window that is open at *every* instant: it fires every minute and lasts an hour.
    ///
    /// The controller evaluates windows at its own injected `now()` (the engine takes the instant as
    /// an argument, so it needs no clock), which means a test cannot pick a fixed calendar instant.
    /// "Every minute for an hour" is therefore the only deterministic way to say *always active*
    /// without touching the system clock.
    const ALWAYS_OPEN_DENY: &str = r#"
    - kind: deny
      schedule: "* * * * *"
      duration: 1h
"#;

    /// An `allow` window that never fires (`31 February`), so a project that lists it is always
    /// outside its allow window.
    const NEVER_OPEN_ALLOW: &str = r#"
    - kind: allow
      schedule: "0 0 31 2 *"
      duration: 1h
"#;

    /// A deny window with `manualSync: true`: a manual sync may break the glass.
    const ALWAYS_OPEN_OVERRIDABLE_DENY: &str = r#"
    - kind: deny
      schedule: "* * * * *"
      duration: 1h
      manualSync: true
"#;

    fn manifest_window_project(windows: &str) -> FakeProjectSource {
        FakeProjectSource::default().with_project(project_with_windows("payments", windows))
    }

    /// An `Application` that has a previous successful sync recorded (so "the pass cleared
    /// `lastSyncedRevision`" is observable) plus drift in the cluster.
    fn drifted_app(fixture: &Fixture) -> Application {
        let mut app = fixture.governed_app(".");
        app.spec.sync_policy = Some(self_heal_policy());
        app.status = Some(ApplicationStatus {
            inventory: vec![ferriscd_crd::InventoryEntry::new(CONFIGMAP_KEY, "v1")],
            sync: Some({
                let mut sync = SyncState::new(
                    ferriscd_crd::status::SyncStatus::OutOfSync,
                    Some("0000000000000000000000000000000000000000".to_owned()),
                );
                sync.last_synced_revision =
                    Some("1111111111111111111111111111111111111111".to_owned());
                sync.last_synced_spec_hash = Some(HASH.to_owned());
                sync
            }),
            ..ApplicationStatus::default()
        });
        app
    }

    /// **`T17.4` trap guard:** a blocked pass reports drift but applies nothing, prunes nothing,
    /// keeps `Ready=True` (`reason=SyncWindowActive`), and never clears `lastSyncedRevision`.
    #[tokio::test]
    async fn an_active_deny_window_blocks_automated_sync_while_drift_stays_reported() {
        // The live object carries `data: {key: value}` that Git does not declare: an out-of-band
        // mutation the pass must report as drift even while it is blocked.
        let live = config_map(
            "settings",
            Some("ferriscd-system/payments:/ConfigMap:payments/settings"),
        );
        let orphan = config_map(
            "removed",
            Some("ferriscd-system/payments:/ConfigMap:payments/removed"),
        );
        let fixture = fixture_with_policy(
            FakeCluster::default()
                .with_namespace("payments")
                .with_object(live)
                .with_object(orphan),
            manifest_window_project(ALWAYS_OPEN_DENY),
            ApplicationScope::default(),
        );
        fixture.commit(&[("configmap.yaml", CONFIGMAP)]);
        let app = drifted_app(&fixture);

        let outcome = fixture
            .pipeline
            .apply(&app)
            .await
            .expect("a blocked window is not an error");

        // 1. Nothing was applied and nothing was pruned, even though `prune: true`.
        assert!(
            fixture.cluster.applies().is_empty(),
            "a blocked pass must not apply: {:?}",
            fixture.cluster.applies()
        );
        assert!(
            fixture.cluster.deletes().is_empty(),
            "a blocked pass must never prune"
        );

        // 2. Drift is still reported, and the sync markers are untouched.
        let sync = outcome.sync.clone().expect("sync state");
        assert_eq!(
            sync.status,
            ferriscd_crd::status::SyncStatus::OutOfSync,
            "drift must stay visible while the window blocks"
        );
        // The outcome reports `None` for both markers, which is what `merge_sync_state` preserves
        // instead of overwriting: applying the outcome to the previous status must leave them.
        assert_eq!(
            sync.last_synced_revision, None,
            "a blocked pass must not advance lastSyncedRevision"
        );
        assert_eq!(
            sync.last_synced_spec_hash, None,
            "a blocked pass must not advance lastSyncedSpecHash"
        );
        let mut merged = app.status.clone().expect("previous status");
        crate::reconcile::apply_outcome_status(&mut merged, &app.spec, &outcome);
        let merged_sync = merged.sync.clone().expect("sync state");
        assert_eq!(
            merged_sync.last_synced_revision.as_deref(),
            Some("1111111111111111111111111111111111111111"),
            "a blocked pass must never clear lastSyncedRevision"
        );
        assert_eq!(merged_sync.last_synced_spec_hash.as_deref(), Some(HASH));
        assert_eq!(
            merged_sync.status,
            ferriscd_crd::status::SyncStatus::OutOfSync,
            "the persisted status keeps reporting drift"
        );

        // 3. `Ready=True` with the governance reason, naming the window and the next transition.
        assert_eq!(outcome.reason, REASON_SYNC_WINDOW_ACTIVE);
        assert!(
            outcome.message.contains("deny sync window is active"),
            "{}",
            outcome.message
        );
        assert!(
            outcome.message.contains("the next window transition is"),
            "the message must say when the window lifts: {}",
            outcome.message
        );
        assert!(
            outcome.message.contains("nothing was applied or pruned"),
            "{}",
            outcome.message
        );

        // 4. The pass requeues for the boundary (never sleeps): the window fires every minute, so
        // the requeue is at most a minute even though `requeueAfterSeconds` is 180.
        let requeue = outcome
            .requeue
            .expect("a blocked pass must requeue for the window boundary");
        assert!(
            requeue <= Duration::from_secs(60) && requeue >= Duration::from_secs(1),
            "unexpected requeue {requeue:?}"
        );

        // 5. And the diff preview still computes live drift (`T17.4` verification: `GET .../diff`
        // is unaffected by a window).
        let preview = fixture.pipeline.diff(&app).await.expect("diff preview");
        assert!(
            preview.summary.out_of_sync + preview.summary.missing > 0,
            "the read-only diff must still report drift: {:?}",
            preview.summary
        );
    }

    /// An `allow`-only project blocks everything outside its window, and a source change does not
    /// get through either (this is a *time* gate, not a `selfHeal` gate).
    #[tokio::test]
    async fn an_allow_only_project_blocks_outside_its_window() {
        let fixture = fixture_with_policy(
            FakeCluster::default().with_namespace("payments"),
            manifest_window_project(NEVER_OPEN_ALLOW),
            ApplicationScope::default(),
        );
        fixture.commit(&[("configmap.yaml", CONFIGMAP)]);
        let app = fixture.governed_app(".");

        let outcome = fixture
            .pipeline
            .apply(&app)
            .await
            .expect("outside an allow window is not an error");
        assert_eq!(outcome.reason, REASON_SYNC_WINDOW_ACTIVE);
        assert!(
            outcome.message.contains("outside every allow sync window"),
            "{}",
            outcome.message
        );
        assert!(
            fixture.cluster.applies().is_empty(),
            "the first sync of a project outside its allow window must not run"
        );
        // There is no next transition (the schedule can never fire), so the pass falls back to its
        // configured interval instead of inventing a boundary.
        assert_settled_requeue(outcome.requeue, 180);

        // The same pass with a project that has no windows applies normally: the gate is the only
        // difference.
        let open = fixture_with_policy(
            FakeCluster::default().with_namespace("payments"),
            default_project_source(),
            ApplicationScope::default(),
        );
        open.commit(&[("configmap.yaml", CONFIGMAP)]);
        let applied = open
            .pipeline
            .apply(&open.app("."))
            .await
            .expect("an ungoverned project syncs");
        assert_eq!(applied.reason, ferriscd_crd::status::REASON_SYNC_SUCCEEDED);
        assert_eq!(open.cluster.applies().len(), 1);
    }

    /// **`T17.4` trap guard, mid-rollout:** a freeze that opens while an operation is `Running`
    /// *pauses* it instead of stepping the state machine — no wave is applied, nothing is pruned,
    /// the persisted `(phase, step, activeHooks)` survives, and both operation clocks move to `now`
    /// so a change freeze never accrues against the ten-minute wave timeout. Removing the freeze
    /// resumes the very same operation.
    #[tokio::test]
    async fn a_window_opening_mid_rollout_pauses_the_running_operation() {
        // A `PreSync` hook makes the bundle an operation (single-pass syncs cannot be paused).
        let fixture = fixture_with_policy(
            FakeCluster::default().with_namespace("payments"),
            default_project_source(),
            ApplicationScope::default(),
        );
        fixture.commit(&[("hook.yaml", PRE_SYNC_HOOK), ("configmap.yaml", CONFIGMAP)]);
        let app = fixture.app(".");

        // Pass 1 (no window): the hook is created and tracked, the operation is `Running`.
        let first = fixture.pipeline.apply(&app).await.expect("the hook pass");
        let mut state = first.operation_state.clone().expect("operation state");
        assert_eq!(state.phase, OperationPhase::Running);
        assert!(
            fixture.cluster.applies().is_empty(),
            "a `Progressing` PreSync hook keeps the waves closed: {:?}",
            fixture.cluster.applies()
        );

        // A freeze that opened ten minutes ago would already be counting against the wave timeout,
        // so seed a clock that is obviously stale: the pause has to move it to `now`.
        let stale = at("2020-01-01T00:00:00Z");
        state.started_at = stale.clone();
        state.phase_started_at = Some(stale.clone());

        // The operator applies a change freeze *mid-migration*, and the hook then finishes: without
        // the window, this pass would dispatch wave 0.
        fixture
            .projects
            .set_project(project_with_windows("default", ALWAYS_OPEN_DENY));
        fixture.cluster.complete_job("migrate-abcde");

        let mut blocked = app.clone();
        blocked.status = Some(ApplicationStatus {
            operation_state: Some(state.clone()),
            ..ApplicationStatus::default()
        });
        let paused = fixture
            .pipeline
            .apply(&blocked)
            .await
            .expect("a paused operation is not an error");

        assert_eq!(paused.reason, REASON_SYNC_WINDOW_ACTIVE);
        assert!(
            fixture.cluster.applies().is_empty(),
            "a paused operation applies no wave: {:?}",
            fixture.cluster.applies()
        );
        assert!(
            fixture.cluster.deletes().is_empty(),
            "a paused operation never reaches the prune step"
        );
        let paused_state = paused
            .operation_state
            .clone()
            .expect("the paused pass must carry the operation state");
        assert_eq!(
            paused_state.phase,
            OperationPhase::Running,
            "the state machine was not stepped"
        );
        assert_eq!(paused_state.sync_phase, state.sync_phase);
        assert_eq!(paused_state.current_wave, state.current_wave);
        assert_eq!(
            paused_state.active_hooks, state.active_hooks,
            "the hook records are the crash-safe progress: a pause must not drop them"
        );
        assert!(
            paused_state.started_at.0 > stale.0,
            "a change freeze must not accrue against the operation timeout (startedAt was {})",
            paused_state.started_at.0
        );
        assert!(
            paused_state
                .phase_started_at
                .as_ref()
                .is_some_and(|started| started.0 > stale.0),
            "a change freeze must not accrue against the wave timeout"
        );
        assert!(
            paused
                .requeue
                .is_some_and(|requeue| requeue <= Duration::from_secs(60)),
            "a paused operation wakes at the window boundary: {:?}",
            paused.requeue
        );

        // The freeze is lifted: the *same* operation resumes and wave 0 is applied.
        fixture.projects.set_project(default_project());
        let mut resumed = app.clone();
        resumed.status = Some(ApplicationStatus {
            operation_state: Some(paused_state),
            ..ApplicationStatus::default()
        });
        let outcome = fixture
            .pipeline
            .apply(&resumed)
            .await
            .expect("the resumed pass");
        assert_ne!(outcome.reason, REASON_SYNC_WINDOW_ACTIVE);
        assert!(
            fixture
                .cluster
                .applies()
                .iter()
                .any(|key| key.contains(CONFIGMAP_KEY)),
            "removing the window must resume the operation: {:?}",
            fixture.cluster.applies()
        );
    }

    /// `manualSync: true` lets a **manual** sync through a deny window; the automated trigger stays
    /// blocked (`T17.4`: manual override applies only to the Manual trigger).
    #[tokio::test]
    async fn a_manual_sync_override_breaks_the_glass_but_automation_stays_blocked() {
        let fixture = fixture_with_policy(
            FakeCluster::default().with_namespace("payments"),
            manifest_window_project(ALWAYS_OPEN_OVERRIDABLE_DENY),
            ApplicationScope::default(),
        );
        fixture.commit(&[("configmap.yaml", CONFIGMAP)]);

        // Automated: blocked, and the message says the override exists but is human-only.
        let automated = {
            let mut app = fixture.governed_app(".");
            app.spec.sync_policy = Some(self_heal_policy());
            app
        };
        let blocked = fixture
            .pipeline
            .apply(&automated)
            .await
            .expect("blocked is not an error");
        assert_eq!(blocked.reason, REASON_SYNC_WINDOW_ACTIVE);
        assert!(
            blocked.message.contains("a manual sync may override"),
            "{}",
            blocked.message
        );
        assert!(fixture.cluster.applies().is_empty());

        // Manual: honoured, because the window opted in.
        let mut manual = automated.clone();
        manual.annotations_mut().insert(
            ferriscd_crd::annotations::OPERATION.to_owned(),
            r#"{"sync":{}}"#.to_owned(),
        );
        let executed = fixture
            .pipeline
            .apply(&manual)
            .await
            .expect("a manual override syncs");
        assert_eq!(executed.reason, ferriscd_crd::status::REASON_SYNC_SUCCEEDED);
        assert_eq!(
            fixture.cluster.applies().len(),
            1,
            "the manual override must actually apply"
        );

        // And a strict deny window refuses the manual sync too.
        let strict = fixture_with_policy(
            FakeCluster::default().with_namespace("payments"),
            manifest_window_project(ALWAYS_OPEN_DENY),
            ApplicationScope::default(),
        );
        strict.commit(&[("configmap.yaml", CONFIGMAP)]);
        let mut manual = strict.governed_app(".");
        manual.annotations_mut().insert(
            ferriscd_crd::annotations::OPERATION.to_owned(),
            r#"{"sync":{}}"#.to_owned(),
        );
        let refused = strict
            .pipeline
            .apply(&manual)
            .await
            .expect("a refused manual sync is not an error");
        assert_eq!(refused.reason, REASON_SYNC_WINDOW_ACTIVE);
        assert!(
            refused.message.contains("manual sync does not override"),
            "{}",
            refused.message
        );
        assert!(strict.cluster.applies().is_empty());
    }

    /// **Fail closed:** an unparseable window denies every sync *and* records the reason on the
    /// `AppProject` `/status` — the operator must not have to correlate logs.
    #[tokio::test]
    async fn an_unparseable_window_denies_everything_and_reports_the_project_condition() {
        let project = project_with_windows(
            "payments",
            r#"
    - kind: deny
      schedule: "every weekday at nine"
      duration: 2h
"#,
        );
        let sink = Arc::new(FakeProjectStatusSink::default());
        let fixture = fixture_with_policy(
            FakeCluster::default().with_namespace("payments"),
            FakeProjectSource::default().with_project(project),
            ApplicationScope::default(),
        )
        .with_project_status(sink.clone());
        fixture.commit(&[("configmap.yaml", CONFIGMAP)]);
        let mut app = fixture.governed_app(".");
        app.spec.sync_policy = Some(self_heal_policy());

        let outcome = fixture
            .pipeline
            .apply(&app)
            .await
            .expect("a broken window is a denial, not an error");
        assert_eq!(outcome.reason, REASON_SYNC_WINDOW_ACTIVE);
        assert!(
            outcome.message.contains("unusable sync window"),
            "{}",
            outcome.message
        );
        assert!(
            outcome.message.contains("spec.syncWindows[0]"),
            "{}",
            outcome.message
        );
        assert!(
            fixture.cluster.applies().is_empty(),
            "a typo must never silently disable a change freeze"
        );

        // The condition lands on the *project*, not the Application.
        let reports = sink.conditions();
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].0, "payments");
        let condition = &reports[0].1;
        assert_eq!(condition.type_, "Ready");
        assert_eq!(condition.status, ferriscd_crd::ConditionStatus::False);
        assert_eq!(condition.reason, crate::project::REASON_SYNC_WINDOW_INVALID);
        assert!(
            condition.message.contains("spec.syncWindows[0]"),
            "{}",
            condition.message
        );
        // **Finding H1:** the pipeline no longer supplies a generation. The one recorded on the
        // project belongs to the *project* object, so only `ApiProjectStatusSink::report` (which
        // reads that object) may stamp it.
        assert_eq!(
            condition.observed_generation, None,
            "a caller must not claim a generation for an object it does not own"
        );
        assert_eq!(sink.clears(), 0, "a broken project has nothing to clear");

        // A failing reporter does not turn the denial into a retryable error.
        let failing = fixture_with_policy(
            FakeCluster::default().with_namespace("payments"),
            FakeProjectSource::default().with_project(project_with_windows(
                "payments",
                r#"
    - kind: deny
      schedule: "every weekday at nine"
      duration: 2h
"#,
            )),
            ApplicationScope::default(),
        )
        .with_project_status(Arc::new(FakeProjectStatusSink::failing(
            "status write boom",
        )));
        failing.commit(&[("configmap.yaml", CONFIGMAP)]);
        let outcome = failing
            .pipeline
            .apply(&failing.governed_app("."))
            .await
            .expect("a failed status report must not fail the sync");
        assert_eq!(outcome.reason, REASON_SYNC_WINDOW_ACTIVE);
    }

    /// **`T17.4` trap guard, at the `/status` cap.** The blocked message reaches the `Ready`
    /// condition through `bounded()`, which truncates to `MAX_STATUS_MESSAGE_CHARS` (200). The
    /// window explanation alone is long enough to exhaust that budget, so the two facts an operator
    /// needs — "nothing was applied or pruned" and *when the window lifts* — are written **first**.
    /// Without that ordering they are silently truncated away and a change freeze looks like a
    /// controller that quietly did nothing.
    #[test]
    fn the_blocked_ready_message_survives_the_status_cap() {
        // A change freeze that is open at `now`: every weekday 09:00-17:00 UTC for eight hours.
        // 2026-01-07 is a Wednesday, so the message quotes the 17:00 transition.
        let now = at("2026-01-07T12:00:00Z");
        let window = ferriscd_crd::SyncWindow {
            kind: ferriscd_crd::SyncWindowKind::Deny,
            schedule: "0 9 * * MON-FRI".to_owned(),
            duration: "8h".to_owned(),
            time_zone: None,
            applications: Vec::new(),
            namespaces: Vec::new(),
            clusters: Vec::new(),
            manual_sync: false,
        };
        let verdict = SyncWindowSet::compile(std::slice::from_ref(&window)).evaluate(
            now.0,
            &SyncWindowTarget::new("payments-api", "ferriscd-system", "in-cluster"),
        );
        let denial = verdict.denial().expect("the freeze is open at 12:00");
        assert_eq!(
            denial.reason,
            ferriscd_engine::policy::SyncWindowDenialReason::DenyWindowActive
        );

        let summary = DiffSummary {
            total: 2,
            out_of_sync: 1,
            orphaned: 1,
            ..DiffSummary::default()
        };
        let outcome = super::build_outcome(
            &application("https://example.com/repo.git", ".", "payments"),
            super::GateVerdict {
                decision: SyncDecision::Skip(SkipReason::SyncWindowDenied),
                window: &verdict,
                now: &now,
            },
            &summary,
            HASH,
            SyncCounts::default(),
            // Only the *shape* of the revision matters here (`short_sha` is what the old message
            // quoted); the message under test never mentions it any more.
            &SourceRevisions::single("1111111111111111111111111111111111111111"),
            Inventory::new(),
        );
        assert_eq!(outcome.reason, REASON_SYNC_WINDOW_ACTIVE);
        // What actually lands on the cluster is the bounded form (`+1` for the `…` marker the
        // truncation appends).
        let written = crate::reconcile::bounded(&outcome.message);
        assert!(
            written.chars().count() <= ferriscd_crd::status::MAX_STATUS_MESSAGE_CHARS + 1,
            "the message must stay inside the status cap: {} chars",
            written.chars().count()
        );
        assert!(
            written.contains("nothing was applied or pruned"),
            "the blocked pass must say it mutated nothing, even after truncation: {written}"
        );
        assert!(
            written.contains("drift is reported"),
            "the blocked pass must say drift is still visible: {written}"
        );
        assert!(
            written.contains("next transition 2026-01-07T17:00:00Z"),
            "the next window transition instant must survive truncation: {written}"
        );
        // The explanation itself is still on the full message (only the *status* copy is capped):
        // the log line and the API keep the reason the operator needs.
        assert!(
            outcome.message.contains("deny sync window is active"),
            "the operator must see which window blocks: {}",
            outcome.message
        );
    }

    /// **`T20.1` finding N1.** A composite identity is abbreviated **after** its algorithm prefix.
    ///
    /// `short_sha` took the first 7 characters of the whole string, so every multi-source `/status`
    /// message quoted the bare prefix `sha256:` — a "revision" that names no deployment, printed
    /// next to the resource counts the operator is trying to correlate with a commit.
    #[test]
    fn a_composite_revision_is_abbreviated_after_its_prefix() {
        let now = at("2026-01-07T12:00:00Z");
        let verdict = SyncWindowSet::compile(&[]).evaluate(
            now.0,
            &SyncWindowTarget::new("payments-api", "ferriscd-system", "in-cluster"),
        );
        let revisions = SourceRevisions::new(vec![
            "1111111111111111111111111111111111111111".to_owned(),
            "sha256:2222222222222222222222222222222222222222222222222222222222222222".to_owned(),
        ]);
        let composite = revisions.composite();
        let hex = composite
            .strip_prefix(COMPOSITE_PREFIX)
            .expect("a two-source identity is a digest");
        let expected = format!("{COMPOSITE_PREFIX}{}", &hex[..SHORT_SHA_CHARS]);

        let outcome = super::build_outcome(
            &application("https://example.com/repo.git", ".", "payments"),
            super::GateVerdict {
                decision: SyncDecision::Skip(SkipReason::AlreadySynced),
                window: &verdict,
                now: &now,
            },
            &DiffSummary::default(),
            HASH,
            SyncCounts::default(),
            &revisions,
            Inventory::new(),
        );

        assert!(
            outcome
                .message
                .contains(&format!("at revision {expected},")),
            "the message must quote the abbreviated digest, not its prefix: {}",
            outcome.message
        );
        assert!(
            !outcome.message.contains("revision sha256:,"),
            "a bare `sha256:` prefix names no deployment: {}",
            outcome.message
        );
        // The full identity is never dropped — it is what `/status.sync.revision` stores.
        assert_eq!(
            outcome.sync.as_ref().and_then(|sync| sync.revision.clone()),
            Some(composite)
        );
        // A plain commit SHA keeps the `v1.0` presentation.
        assert_eq!(super::short_sha("8f3a1c2b9d"), "8f3a1c2");
    }

    /// **Finding H3:** the transition instant survives the cap even when the explanation is at its
    /// longest — two blocking `allow` windows in a DST-observing zone, which is the case the
    /// explanation-first ordering truncated away entirely.
    #[test]
    fn the_blocked_ready_message_keeps_the_transition_with_two_allow_windows() {
        // 2026-01-07 12:00Z is 04:00 PST: both Pacific-time allow windows are closed, and the next
        // one to open is 09:00 PST = 17:00Z.
        let now = at("2026-01-07T12:00:00Z");
        let window = |schedule: &str, duration: &str| ferriscd_crd::SyncWindow {
            kind: ferriscd_crd::SyncWindowKind::Allow,
            schedule: schedule.to_owned(),
            duration: duration.to_owned(),
            time_zone: Some("America/Los_Angeles".to_owned()),
            applications: Vec::new(),
            namespaces: Vec::new(),
            clusters: Vec::new(),
            manual_sync: false,
        };
        let windows = [
            window("0 9 * * MON-FRI", "8h"),
            window("0 18 * * MON-FRI", "2h"),
        ];
        let verdict = SyncWindowSet::compile(&windows).evaluate(
            now.0,
            &SyncWindowTarget::new("payments-api", "ferriscd-system", "in-cluster"),
        );
        assert_eq!(
            verdict
                .denial()
                .expect("both allow windows are closed")
                .reason,
            ferriscd_engine::policy::SyncWindowDenialReason::OutsideAllowWindow
        );
        assert_eq!(
            verdict.next_transition().map(|instant| instant.to_string()),
            Some("2026-01-07T17:00:00Z".to_owned()),
            "09:00 PST is 17:00Z"
        );

        let outcome = super::build_outcome(
            &application("https://example.com/repo.git", ".", "payments"),
            super::GateVerdict {
                decision: SyncDecision::Skip(SkipReason::SyncWindowDenied),
                window: &verdict,
                now: &now,
            },
            &DiffSummary::default(),
            HASH,
            SyncCounts::default(),
            &SourceRevisions::single("1111111111111111111111111111111111111111"),
            Inventory::new(),
        );
        assert_eq!(outcome.reason, REASON_SYNC_WINDOW_ACTIVE);
        let written = crate::reconcile::bounded(&outcome.message);
        assert!(
            written.contains("next transition 2026-01-07T17:00:00Z,"),
            "the whole timestamp must survive, untruncated: {written}"
        );
        assert!(
            written.contains("nothing was applied or pruned"),
            "the trap guard must survive: {written}"
        );
        assert!(
            written.contains("drift is reported"),
            "the drift note must survive: {written}"
        );
        assert!(
            written.chars().count() <= ferriscd_crd::status::MAX_STATUS_MESSAGE_CHARS + 1,
            "the message must stay inside the status cap: {} chars",
            written.chars().count()
        );
        // Both windows are named in the full message, so the operator knows which policy to edit.
        assert!(
            outcome.message.contains("0 18 * * MON-FRI"),
            "{}",
            outcome.message
        );
    }

    /// **Finding H2:** the project condition is *cleared* once the windows evaluate again.
    ///
    /// Fail-closed means a broken project is denied on every pass. Without the clearing write the
    /// `Ready=False/SyncWindowInvalid` condition would stay on the project forever, so the operator
    /// who fixed the typo would still read "every sync of this project is denied" in
    /// `kubectl describe appproject`.
    #[tokio::test]
    async fn the_project_condition_is_cleared_when_the_windows_evaluate_again() {
        let sink = Arc::new(FakeProjectStatusSink::default());
        let fixture = fixture_with_policy(
            FakeCluster::default().with_namespace("payments"),
            FakeProjectSource::default().with_project(project_with_windows(
                "payments",
                r#"
    - kind: deny
      schedule: "every weekday at nine"
      duration: 2h
"#,
            )),
            ApplicationScope::default(),
        )
        .with_project_status(sink.clone());
        fixture.commit(&[("configmap.yaml", CONFIGMAP)]);
        let app = fixture.governed_app(".");

        // Pass 1: broken schedule -> the condition is written.
        let blocked = fixture
            .pipeline
            .apply(&app)
            .await
            .expect("a broken window is a denial, not an error");
        assert_eq!(blocked.reason, REASON_SYNC_WINDOW_ACTIVE);
        let conditions = sink.conditions();
        assert_eq!(conditions.len(), 1);
        assert_eq!(conditions[0].0, "payments");
        assert_eq!(
            conditions[0].1.reason,
            crate::project::REASON_SYNC_WINDOW_INVALID
        );
        assert_eq!(sink.clears(), 0);
        // The same pass also recorded the "cannot be evaluated" warning dedupe, so the clearing
        // assertion after pass 2 below is about the *clear*, not about a dedupe never written.
        assert!(
            !fixture.pipeline.note_invalid_window_report("payments"),
            "pass 1 reports the broken project (its dedupe entry now exists)"
        );

        // The operator fixes the cron expression: the same project now evaluates, so pass 2 asks
        // for the condition to be removed instead of writing it again.
        fixture.projects.set_project(project_with_windows(
            "payments",
            r#"
    - kind: deny
      schedule: "0 9 * * MON-FRI"
      duration: 2h
"#,
        ));
        let allowed = fixture
            .pipeline
            .apply(&app)
            .await
            .expect("a valid window is a governance verdict, not an error");
        assert_ne!(
            allowed.reason, REASON_SYNC_WINDOW_ACTIVE,
            "a window that is not open blocks nothing: {}",
            allowed.message
        );
        assert_eq!(
            sink.conditions().len(),
            1,
            "no second condition is appended for the fixed project"
        );
        assert_eq!(
            sink.clears(),
            1,
            "the stale SyncWindowInvalid condition must be cleared"
        );
        // Finding M-2: the clear is *wired*, not incidental. Clearing the condition also forgets the
        // "cannot be evaluated" warning dedupe, so the next report of this project warns again — the
        // dedupe was removed by pass 2, which is only true if pass 2 took the clearing path.
        assert!(
            fixture.pipeline.note_invalid_window_report("payments"),
            "pass 2 must have cleared the warning dedupe along with the condition"
        );

        // A project that never declared windows is never written to at all: clearing costs a GET,
        // and the gate keeps a healthy v1.0 project off the `/status` path entirely.
        let plain_sink = Arc::new(FakeProjectStatusSink::default());
        let plain = fixture_with_policy(
            FakeCluster::default().with_namespace("payments"),
            default_project_source(),
            ApplicationScope::default(),
        )
        .with_project_status(plain_sink.clone());
        plain.commit(&[("configmap.yaml", CONFIGMAP)]);
        plain
            .pipeline
            .apply(&plain.app("."))
            .await
            .expect("an ungoverned project syncs");
        assert!(
            plain_sink.reports().is_empty(),
            "a project without syncWindows must not cost a /status read or write: {:?}",
            plain_sink.reports().len()
        );
    }

    /// **Finding H-A:** the clearing write is *not* skipped when the operator deletes every window.
    ///
    /// The gate used to be `has_sync_windows()` alone, so the one edit that most obviously fixes a
    /// broken change freeze — removing `spec.syncWindows` altogether — was the one edit that never
    /// cleared the `Ready=False/SyncWindowInvalid` condition: nothing in the spec asked for a report
    /// any more, so the pipeline never reached the sink and `kubectl describe appproject` kept
    /// announcing a freeze that no longer existed. The project's own `/status` is therefore part of
    /// the decision, and it is cleared exactly once.
    #[tokio::test]
    async fn the_project_condition_is_cleared_when_every_window_is_deleted() {
        let sink = Arc::new(FakeProjectStatusSink::default());
        let fixture = fixture_with_policy(
            FakeCluster::default().with_namespace("payments"),
            FakeProjectSource::default().with_project(project_with_windows(
                "payments",
                r#"
    - kind: deny
      schedule: "every weekday at nine"
      duration: 2h
"#,
            )),
            ApplicationScope::default(),
        )
        .with_project_status(sink.clone());
        fixture.commit(&[("configmap.yaml", CONFIGMAP)]);
        let app = fixture.governed_app(".");

        // Pass 1: the unparseable window is reported, so the project now carries the condition.
        fixture
            .pipeline
            .apply(&app)
            .await
            .expect("a broken window is a denial, not an error");
        assert_eq!(sink.conditions().len(), 1);
        assert_eq!(sink.clears(), 0);

        // The operator does not fix the typo, they delete the list: the spec now declares no windows
        // at all, and `spec.syncWindows` is the only thing the old gate looked at.
        fixture
            .projects
            .set_project(with_recorded_invalid_window("payments"));

        // Pass 2: `has_sync_windows()` is false, but the recorded condition is what keeps the sink in
        // the loop — and the verdict is now "no window, so nothing blocks".
        let allowed = fixture
            .pipeline
            .apply(&app)
            .await
            .expect("a project with no windows is not an error");
        assert_ne!(
            allowed.reason, REASON_SYNC_WINDOW_ACTIVE,
            "no window is open, so nothing blocks: {}",
            allowed.message
        );
        assert_eq!(
            sink.clears(),
            1,
            "the stale condition must be cleared even though the project declares no windows"
        );

        // Pass 3: the clearing write landed, so the project records nothing and costs no write. This
        // is the "exactly once" half: the sink stays silent from now on.
        fixture
            .projects
            .set_project(project_without_windows("payments"));
        fixture
            .pipeline
            .apply(&app)
            .await
            .expect("a project without windows syncs");
        assert_eq!(sink.clears(), 1, "the condition is cleared exactly once");
        assert_eq!(
            sink.reports().len(),
            2,
            "one write and one clear: {:?}",
            sink.reports().len()
        );
    }

    /// **Finding M2:** a preview never writes to the `AppProject` `/status`.
    ///
    /// `GET /api/v1/applications/{ns}/{name}/diff` runs this very code through
    /// [`PassMode::Preview`]. A read-only request must not patch a *different* object's `/status`
    /// — and there is nothing to gain from it: the verdict it needs is returned to the caller.
    #[tokio::test]
    async fn a_preview_never_writes_the_project_condition() {
        let sink = Arc::new(FakeProjectStatusSink::default());
        let fixture = fixture_with_policy(
            FakeCluster::default().with_namespace("payments"),
            FakeProjectSource::default().with_project(project_with_windows(
                "payments",
                r#"
    - kind: deny
      schedule: "every weekday at nine"
      duration: 2h
"#,
            )),
            ApplicationScope::default(),
        )
        .with_project_status(sink.clone());
        fixture.commit(&[("configmap.yaml", CONFIGMAP)]);
        let app = fixture.governed_app(".");

        // The preview still evaluates the windows (the drift it reports is the same the reconcile
        // would see) …
        fixture
            .pipeline
            .diff(&app)
            .await
            .expect("a broken window is a denial, not a preview error");
        // … but it writes nothing at all.
        assert!(
            sink.reports().is_empty(),
            "a preview must not write the project /status: {:?}",
            sink.reports().len()
        );

        // The same fixture through `apply` does report, so the gate — not a broken sink — is what
        // kept the preview quiet.
        fixture
            .pipeline
            .apply(&app)
            .await
            .expect("the apply pass denies without erroring");
        assert_eq!(sink.conditions().len(), 1);
    }

    /// **Finding M-B:** the "cannot be evaluated" warning is deduplicated per project, and the
    /// dedupe is *forgotten* once the project evaluates again.
    ///
    /// Without the third assertion a project that breaks, is fixed, and breaks again would only ever
    /// log its first warning, so the second incident would be invisible.
    #[test]
    fn the_invalid_window_warning_is_deduplicated_and_reset_by_a_clear() {
        let fixture = fixture(FakeCluster::default());
        assert!(
            fixture.pipeline.note_invalid_window_report("payments"),
            "the first pass of a broken project reports"
        );
        assert!(
            !fixture.pipeline.note_invalid_window_report("payments"),
            "every repeat is debug-only"
        );
        fixture.pipeline.clear_invalid_window_report("payments");
        assert!(
            fixture.pipeline.note_invalid_window_report("payments"),
            "a project that breaks again must warn again"
        );
    }

    /// **Finding M-C:** a `metadata.generation` bump rewrites the condition even when the message
    /// reads identically.
    ///
    /// `observedGeneration` is what says *which revision* of the project the condition describes; a
    /// project edited twice into the same failure would otherwise keep the generation of the first
    /// edit forever, and `kubectl get appproject -o yaml` would claim the operator's last change was
    /// already accounted for.
    #[test]
    fn a_generation_bump_rewrites_the_project_condition() {
        let invalid = [ferriscd_engine::policy::InvalidSyncWindow {
            index: 0,
            schedule: "nope".to_owned(),
            message: "not a cron expression".to_owned(),
        }];
        let condition = crate::project::sync_window_condition(&invalid, at("2026-01-07T12:00:00Z"))
            .expect("a broken window reports");
        let recorded = ferriscd_crd::AppProjectStatus {
            observed_generation: Some(7),
            conditions: vec![condition.clone().with_observed_generation(Some(7))],
        };
        assert_eq!(
            crate::project::status_patch(
                &recorded,
                Some(&condition.clone().with_observed_generation(Some(7)))
            ),
            None,
            "the same condition at the same generation must not cost a write"
        );
        assert!(
            crate::project::status_patch(
                &recorded,
                Some(&condition.with_observed_generation(Some(8)))
            )
            .is_some(),
            "a generation bump must rewrite the condition"
        );
    }

    /// A malformed window is reported **once**, not on every reconcile: the sink is only asked when
    /// the verdict is a denial, and `status_patch` skips an unchanged condition.
    #[test]
    fn the_project_condition_is_reported_only_when_it_changes() {
        let now = at("2026-01-07T12:00:00Z");
        let invalid = [ferriscd_engine::policy::InvalidSyncWindow {
            index: 0,
            schedule: "nope".to_owned(),
            message: "not a cron expression".to_owned(),
        }];
        let condition = crate::project::sync_window_condition(&invalid, now.clone())
            .expect("a broken window reports");
        assert_eq!(condition.status, ferriscd_crd::ConditionStatus::False);
        assert_eq!(
            condition.observed_generation, None,
            "the generation belongs to the project object, so only the sink stamps it (finding H1)"
        );

        // Nothing recorded yet -> patch. The same condition again -> no write at all.
        let empty = ferriscd_crd::AppProjectStatus::default();
        let conditions =
            crate::project::status_patch(&empty, Some(&condition)).expect("first report writes");
        assert_eq!(conditions.len(), 1);
        let recorded = ferriscd_crd::AppProjectStatus {
            conditions: conditions.clone(),
            observed_generation: Some(7),
        };
        assert_eq!(
            crate::project::status_patch(&recorded, Some(&condition)),
            None,
            "an unchanged condition must not cost an API write"
        );

        // A different failure replaces the `Ready` entry instead of appending a second one.
        let other = [ferriscd_engine::policy::InvalidSyncWindow {
            index: 1,
            schedule: "0 0 * * *".to_owned(),
            message: "duration \"8 days\": unsupported unit".to_owned(),
        }];
        let changed =
            crate::project::sync_window_condition(&other, now).expect("a broken window reports");
        assert!(changed.message.contains("spec.syncWindows[1]"));
        let conditions =
            crate::project::status_patch(&recorded, Some(&changed)).expect("a change writes");
        assert_eq!(conditions.len(), 1, "the list is a set keyed on `type`");
        assert!(conditions[0].message.contains("spec.syncWindows[1]"));

        // Several broken entries: the first is named in full and the rest is counted (bounded).
        let several = [
            ferriscd_engine::policy::InvalidSyncWindow {
                index: 0,
                schedule: "a".to_owned(),
                message: "b".to_owned(),
            },
            ferriscd_engine::policy::InvalidSyncWindow {
                index: 1,
                schedule: "c".to_owned(),
                message: "d".to_owned(),
            },
        ];
        let message = crate::project::sync_window_condition(&several, at("2026-01-07T12:00:00Z"))
            .expect("a broken window reports")
            .message;
        assert!(message.contains("(and 1 more)"), "{message}");
    }

    // ---------------------------------------------------------------------
    // Repository credentials (`T12.4`)
    // ---------------------------------------------------------------------

    /// **`T12.4`:** the credentials the pipeline resolved actually reach the Git client.
    ///
    /// Before this task `fetch_desired` hardcoded `RepoCredentials::Anonymous`, so a private
    /// repository could never be cloned no matter what the operator put in a `Secret`. The fake
    /// records the credential *kind* (never a value) of every resolve/checkout call, so this
    /// asserts the seam rather than a log line.
    #[tokio::test]
    async fn resolved_repository_credentials_reach_the_git_client() {
        let source = Arc::new(FakeCredentialSource::returning(
            RepoCredentials::HttpToken {
                token: "ghp_super_secret_token_987654".to_owned(),
            },
        ));
        let fixture = fixture_with_credentials(
            FakeCluster::default().with_namespace("payments"),
            source.clone(),
        );
        fixture.commit(&[("configmap.yaml", CONFIGMAP)]);

        fixture
            .pipeline
            .apply(&fixture.app("."))
            .await
            .expect("the fixture apply must succeed");

        assert_eq!(
            source.lookups(),
            vec![fixture.repo_url.clone()],
            "the lookup must ask for the Application's own spec.source.git.repoUrl"
        );
        assert_eq!(
            fixture.git.credential_log(),
            vec!["http-token".to_owned(), "http-token".to_owned()],
            "both the revision resolve and the checkout must authenticate"
        );
        assert!(
            !fixture
                .git
                .credential_log()
                .iter()
                .any(|kind| kind == "anonymous"),
            "a configured credential must never be dropped for an anonymous clone"
        );
    }

    /// A repository no `Secret` matches keeps working: `T12.4` must not break public repositories.
    #[tokio::test]
    async fn a_repository_no_secret_matches_is_cloned_anonymously() {
        let source = Arc::new(FakeCredentialSource::default());
        let fixture = fixture_with_credentials(
            FakeCluster::default().with_namespace("payments"),
            source.clone(),
        );
        fixture.commit(&[("configmap.yaml", CONFIGMAP)]);

        fixture
            .pipeline
            .apply(&fixture.app("."))
            .await
            .expect("an unmatched repository must sync");

        assert_eq!(source.lookups().len(), 1);
        assert_eq!(
            fixture.git.credential_log(),
            vec!["anonymous".to_owned(), "anonymous".to_owned()],
            "no match is anonymous, exactly as before T12.4"
        );
    }

    /// The default pipeline (no store wired) still clones anonymously.
    #[tokio::test]
    async fn a_pipeline_without_a_credential_store_still_clones_anonymously() {
        let fixture = fixture(FakeCluster::default().with_namespace("payments"));
        fixture.commit(&[("configmap.yaml", CONFIGMAP)]);

        fixture
            .pipeline
            .apply(&fixture.app("."))
            .await
            .expect("the fixture apply must succeed");

        assert_eq!(
            fixture.git.credential_log(),
            vec!["anonymous".to_owned(), "anonymous".to_owned()]
        );
    }

    /// **Trap guard:** an unusable credential `Secret` is a *terminal* error raised **before** the
    /// clone starts. Falling back to an anonymous clone would turn "the operator's credential is
    /// broken" into an unexplained `RepositoryNotFound`, and retrying it would churn the queue.
    #[tokio::test]
    async fn an_unusable_credential_secret_is_terminal_and_clones_nothing() {
        let source = Arc::new(FakeCredentialSource::malformed(
            "the \"url\" key is missing or empty",
        ));
        let fixture = fixture_with_credentials(
            FakeCluster::default().with_namespace("payments"),
            source.clone(),
        );
        fixture.commit(&[("configmap.yaml", CONFIGMAP)]);

        let err = fixture
            .pipeline
            .apply(&fixture.app("."))
            .await
            .expect_err("an unusable credential Secret must stop the pass");

        assert!(
            matches!(&err, ReconcileError::Credentials(_)),
            "expected a Credentials error, got {err:?}"
        );
        assert_eq!(err.failure_class(), FailureClass::Terminal);
        let message = err.to_string();
        assert!(message.contains("repo-creds"), "{message}");
        assert!(message.contains("ferriscd-system"), "{message}");
        assert_eq!(source.lookups().len(), 1);
        assert_eq!(
            fixture.git.resolve_calls(),
            0,
            "nothing may be cloned with a credential the operator did not finish configuring"
        );
        assert!(fixture.cluster.applies().is_empty());
    }

    /// The pipeline's `Debug` says whether a credential store is wired — and nothing else about
    /// it, since everything it holds is secret material.
    #[test]
    fn the_pipeline_debug_only_reports_whether_a_credential_store_is_wired() {
        let plain = fixture(FakeCluster::default().with_namespace("payments"));
        assert!(
            format!("{:?}", plain.pipeline).contains("credentials: false"),
            "the anonymous default must be visible in Debug"
        );

        let wired = fixture_with_credentials(
            FakeCluster::default().with_namespace("payments"),
            Arc::new(FakeCredentialSource::returning(
                RepoCredentials::HttpBasic {
                    username: "ci-user-secret".to_owned(),
                    password: "ci-pass-secret".to_owned(),
                },
            )),
        );
        let debug = format!("{:?}", wired.pipeline);
        assert!(debug.contains("credentials: true"), "{debug}");
        for secret in ["ci-user-secret", "ci-pass-secret"] {
            assert!(!debug.contains(secret), "{secret} leaked into {debug}");
        }
    }

    // ---------------------------------------------------------------------
    // Rejections
    // ---------------------------------------------------------------------

    #[tokio::test]
    async fn a_local_repository_is_rejected_by_the_production_url_policy() {
        let temp = tempfile::tempdir().unwrap();
        let cluster = Arc::new(FakeCluster::default().with_namespace("payments"));
        let pipeline = InventorySyncPipeline::new(
            Arc::new(RepoCache::new(
                Arc::new(FakeGitClient::default()),
                // Hermetic tests script commit resolutions per call; a TTL cache would mask a
                // scripted change, so disable it here (production keeps the default).
                RepoCacheConfig::new(temp.path().join("cache"))
                    .with_resolve_ttl(std::time::Duration::ZERO),
            )),
            discovery(),
            cluster.clone(),
            Arc::new(FakeApplier {
                cluster: cluster.clone(),
                discovery: Arc::new(FakeDiscovery::with_cluster_kinds()),
                crd_mode: CrdMode::Establish,
            }),
            Arc::new(FakeDryRun::default()),
        )
        // Policy is enforced before the repository is resolved (`T12.1`), so the wiring has to be
        // complete for this test to reach the URL classification at all.
        .with_project_source(Arc::new(default_project_source()));
        assert_eq!(pipeline.url_policy(), RepoUrlPolicy::Production);

        let app = application(
            &temp.path().join("repo").display().to_string(),
            ".",
            "payments",
        );
        let err = pipeline
            .apply(&app)
            .await
            .expect_err("a local path must be rejected in production");
        assert!(
            matches!(err, ReconcileError::Repo(_)),
            "the repo classification must be preserved: {err}"
        );
        assert_eq!(err.failure_class(), crate::FailureClass::Terminal);
        assert!(cluster.applies().is_empty());
    }

    /// A remote destination that nothing registers is a **terminal** error naming the cluster: it
    /// must never fall back to the control plane, which would apply the manifests into the wrong
    /// cluster (`T13.1`).
    ///
    /// The fixture wires an **empty** registry rather than none — the same answer both paths give,
    /// and the shape a control plane whose cluster `Secret`s are all absent has.
    #[tokio::test]
    async fn an_unregistered_remote_destination_cluster_is_terminal() {
        // The project authorizes `prod`, so the refusal can only come from the registry.
        let projects = FakeProjectSource::default().with_project(remote_project());
        let fixture = fixture_with_clusters(
            FakeCluster::default().with_namespace("payments"),
            projects,
            Arc::default(),
        );
        fixture.commit(&[("configmap.yaml", CONFIGMAP)]);
        let mut app = fixture.app(".");
        app.spec.destination.cluster = "prod".to_owned();

        let err = fixture.pipeline.apply(&app).await.expect_err("rejected");
        assert!(matches!(err, ReconcileError::Cluster(_)), "{err:?}");
        assert_eq!(err.failure_class(), crate::FailureClass::Terminal);
        assert!(err.to_string().contains("\"prod\""), "{err}");
        assert!(
            err.to_string().contains("not registered"),
            "the operator must be told what to create: {err}"
        );
        assert!(
            fixture.cluster.applies().is_empty(),
            "nothing may be applied to the control plane for a remote destination"
        );
        assert!(
            fixture.cluster.app_patches().is_empty(),
            "nothing may be written to the control plane's objects either"
        );
    }

    /// **Finding M11:** `destination.cluster` is normalized one way everywhere — trimmed for the
    /// comparison, and a **blank** value is a terminal refusal rather than a silent `in-cluster`.
    #[tokio::test]
    async fn the_destination_cluster_is_normalized_consistently() {
        // A blank name is a typo. `serde(default)` only covers the omitted field, so accepting
        // `"  "` would make the meaning depend on which call path read it first.
        let strict = fixture(FakeCluster::default().with_namespace("payments"));
        strict.commit(&[("configmap.yaml", CONFIGMAP)]);
        let mut blank = strict.app(".");
        blank.spec.destination.cluster = "   ".to_owned();
        let err = strict
            .pipeline
            .apply(&blank)
            .await
            .expect_err("a blank destination cluster must be refused");
        assert_eq!(err.failure_class(), crate::FailureClass::Terminal);
        assert!(
            err.to_string().contains("destination.cluster"),
            "the operator must be told which field: {err}"
        );
        assert!(strict.cluster.applies().is_empty());
        assert_eq!(
            strict.git.resolve_calls(),
            0,
            "nothing may be read from Git"
        );

        // A *padded* name is the same cluster: the policy trims it and so does the registry
        // lookup, so `"  in-cluster  "` syncs exactly like `in-cluster`.
        let padded_fixture = fixture(FakeCluster::default().with_namespace("payments"));
        padded_fixture.commit(&[("configmap.yaml", CONFIGMAP)]);
        let mut padded = padded_fixture.app(".");
        padded.spec.destination.cluster = "  in-cluster  ".to_owned();
        padded_fixture
            .pipeline
            .apply(&padded)
            .await
            .expect("a padded in-cluster name must still resolve");
        assert_eq!(
            padded_fixture.cluster.applies(),
            vec![CONFIGMAP_KEY.to_owned()],
            "the trimmed name addresses the control plane"
        );
    }

    /// **Finding M10:** a remote `Application` that names a `serviceAccountName` is impersonated
    /// with the **remote cluster's** pool, never with the control plane's connector.
    ///
    /// The remote cluster's credential may not even be allowed to impersonate: silently using the
    /// control-plane pool would deploy as an identity the remote API server never authorized, or —
    /// worse — inherit a connector with the control plane's trust.
    #[tokio::test]
    async fn a_remote_application_is_impersonated_through_the_remote_cluster() {
        let local = FakeCluster::default().with_namespace("payments");
        let remote = Arc::new(FakeCluster::default().with_namespace("payments"));
        let remote_discovery = Arc::new(FakeDiscovery::with_cluster_kinds());
        // The remote cluster's own pool: a separate recorder, so "which connector resolved the
        // identity" is observable instead of implied.
        let remote_pool = Arc::new(FakeImpersonationSource {
            applier: Arc::new(FakeApplier {
                cluster: remote.clone(),
                discovery: remote_discovery.clone(),
                crd_mode: CrdMode::Establish,
            }),
            live: remote.clone(),
            dry_run: Arc::new(FakeDryRun::default()),
            identities: StdMutex::new(Vec::new()),
        });
        let source = Arc::new(FakeClusterSource::default().with_target(
            "prod",
            remote_target_with_impersonation(
                "prod",
                remote.clone(),
                remote_discovery,
                Some(remote_pool.clone()),
            ),
        ));
        let projects =
            FakeProjectSource::default().with_project(remote_project_with_service_account());
        let fixture = fixture_with_clusters(local, projects, source);
        fixture.commit(&[("configmap.yaml", CONFIGMAP)]);

        let mut app = fixture.app(".");
        app.spec.destination.cluster = "prod".to_owned();
        app.spec.service_account_name = Some("deployer".to_owned());

        fixture
            .pipeline
            .apply(&app)
            .await
            .expect("a remote Application with a ServiceAccount must sync");
        assert_eq!(
            remote_pool.identities(),
            vec!["system:serviceaccount:payments:deployer".to_owned(),],
            "the identity must be resolved on the remote cluster"
        );
        assert!(
            fixture.identities().is_empty(),
            "the control plane's pool must never resolve a remote identity: {:?}",
            fixture.identities()
        );
        assert_eq!(
            remote.applies(),
            vec![CONFIGMAP_KEY.to_owned()],
            "the workload must land on the remote cluster, as the impersonated identity"
        );
        assert!(fixture.cluster.applies().is_empty());
    }

    /// **The remote apply path:** live reads, the `dryRun=All` diff, the applies and the discovery
    /// snapshot all come from the registered cluster, and the control plane's own seams stay
    /// untouched.
    #[tokio::test]
    async fn a_remote_application_applies_through_the_remote_cluster() {
        let local = FakeCluster::default().with_namespace("payments");
        let remote = Arc::new(FakeCluster::default().with_namespace("payments"));
        let remote_discovery = Arc::new(FakeDiscovery::with_cluster_kinds());
        let source = Arc::new(FakeClusterSource::default().with_target(
            "prod",
            remote_target("prod", remote.clone(), remote_discovery.clone()),
        ));
        let projects = FakeProjectSource::default().with_project(remote_project());
        let fixture = fixture_with_clusters(local, projects, source.clone());
        fixture.commit(&[("configmap.yaml", CONFIGMAP)]);

        let mut app = fixture.app(".");
        app.spec.destination.cluster = "prod".to_owned();

        let outcome = fixture
            .pipeline
            .apply(&app)
            .await
            .expect("a registered remote cluster must sync");
        assert_eq!(
            remote.applies(),
            vec![CONFIGMAP_KEY.to_owned()],
            "the apply must go to the remote cluster"
        );
        assert!(
            fixture.cluster.applies().is_empty(),
            "the control plane must never receive the workload: {:?}",
            fixture.cluster.applies()
        );
        assert!(
            remote_discovery.fetches() > 0,
            "the pass must have discovered the *remote* API surface"
        );
        assert_eq!(
            fixture.discovery.fetches(),
            0,
            "not one discovery round trip may hit the control plane for a remote pass: live reads, \
             the diff and the applies all resolve against the remote cluster's snapshot"
        );
        assert_eq!(source.lookups(), vec!["prod".to_owned()]);
        assert_eq!(
            outcome
                .sync
                .as_ref()
                .map(|sync| sync.status)
                .expect("sync state"),
            SyncStatus::Synced
        );
        let inventory = outcome.inventory.expect("inventory");
        assert!(inventory.keys().any(|key| key.canonical() == CONFIGMAP_KEY));
    }

    /// **The `AppProject` stays the boundary:** a project that does not list the remote cluster
    /// refuses the `Application` *before* the registry is consulted, so a tenant cannot use a
    /// denied `Application` to probe which clusters exist (`T13.1` + `T12.1`).
    #[tokio::test]
    async fn the_project_must_list_the_remote_cluster_before_the_registry_is_consulted() {
        let local = FakeCluster::default().with_namespace("payments");
        let remote = Arc::new(FakeCluster::default().with_namespace("payments"));
        let source = Arc::new(FakeClusterSource::default().with_target(
            "prod",
            remote_target(
                "prod",
                remote.clone(),
                Arc::new(FakeDiscovery::with_cluster_kinds()),
            ),
        ));
        // The shipped `default` project authorizes `in-cluster` only.
        let fixture = fixture_with_clusters(local, default_project_source(), source.clone());
        fixture.commit(&[("configmap.yaml", CONFIGMAP)]);

        let mut app = fixture.app(".");
        app.spec.destination.cluster = "prod".to_owned();

        let err = fixture
            .pipeline
            .apply(&app)
            .await
            .expect_err("the project does not authorize the prod destination");
        assert!(matches!(err, ReconcileError::Policy(_)), "{err:?}");
        assert_eq!(err.failure_class(), crate::FailureClass::Terminal);
        assert!(
            source.lookups().is_empty(),
            "the cluster registry must not be probed for a destination the project denies: {:?}",
            source.lookups()
        );
        assert!(remote.applies().is_empty());
    }

    /// The `/status` subresource (and every spec patch) stays on the **control plane**, even when
    /// the pass deployed into a remote cluster (`T13.1`): the remote credential may not even serve
    /// the FerrisCD CRs.
    #[tokio::test]
    async fn a_remote_sync_keeps_status_and_spec_patches_on_the_control_plane() {
        #[derive(Default)]
        struct RecordingStatusWriter {
            statuses: StdMutex<Vec<ApplicationStatus>>,
        }

        impl StatusWriter for RecordingStatusWriter {
            fn patch<'a>(
                &'a self,
                _app: &'a Application,
                status: ApplicationStatus,
            ) -> futures::future::BoxFuture<'a, Result<(), ReconcileError>> {
                self.statuses.lock().unwrap().push(status);
                Box::pin(async { Ok(()) })
            }
        }

        let local = FakeCluster::default().with_namespace("payments");
        let remote = Arc::new(FakeCluster::default().with_namespace("payments"));
        let source = Arc::new(FakeClusterSource::default().with_target(
            "prod",
            remote_target(
                "prod",
                remote.clone(),
                Arc::new(FakeDiscovery::with_cluster_kinds()),
            ),
        ));
        let projects = FakeProjectSource::default().with_project(remote_project());
        let fixture = fixture_with_clusters(local, projects, source);
        fixture.commit(&[("configmap.yaml", CONFIGMAP)]);

        let mut app = fixture.app(".");
        app.spec.destination.cluster = "prod".to_owned();
        let writer = RecordingStatusWriter::default();

        apply_once(&app, &fixture.pipeline, &writer)
            .await
            .expect("the remote reconcile must succeed");

        let statuses = writer.statuses.lock().unwrap().clone();
        assert_eq!(statuses.len(), 1, "exactly one /status patch");
        assert_eq!(
            statuses[0].sync.as_ref().map(|sync| sync.status),
            Some(SyncStatus::Synced),
            "the status records the remote sync"
        );
        assert_eq!(
            remote.applies(),
            vec![CONFIGMAP_KEY.to_owned()],
            "the workload landed remotely"
        );
        assert!(
            remote.app_patches().is_empty(),
            "the remote cluster must never receive an Application patch: {:?}",
            remote.app_patches()
        );
    }

    /// **Finding C5:** deleting an `Application` whose destination cluster `Secret` is gone releases
    /// the finalizer with a warning instead of wedging the object in `Terminating` forever.
    #[tokio::test]
    async fn deleting_an_application_whose_cluster_disappeared_releases_the_finalizer() {
        let local = FakeCluster::default().with_namespace("payments");
        // The registry knows no `prod` (its Secret was deleted).
        let fixture = fixture_with_clusters(
            local,
            FakeProjectSource::default().with_project(remote_project()),
            Arc::default(),
        );
        let mut app = fixture.app(".");
        app.spec.destination.cluster = "prod".to_owned();
        auto_prune(&mut app);
        app.status = Some(status_with_inventory(&[CONFIGMAP_KEY]));

        let outcome = fixture
            .pipeline
            .cleanup(&app, CleanupMode::Cascade)
            .await
            .expect("a vanished destination is not a cleanup failure");
        match &outcome {
            CleanupOutcome::TargetUnavailable { message } => {
                assert!(message.contains("prod"), "{message}");
                assert!(
                    message.contains("not registered"),
                    "the operator must be told the cluster is not registered: {message}"
                );
            }
            other => panic!("expected TargetUnavailable, got {other:?}"),
        }

        let disposition = crate::reconcile::cleanup_disposition(&app, Ok(outcome));
        match disposition {
            CleanupDisposition::Release { warning } => {
                let warning = warning.expect("releasing without pruning must warn");
                assert!(warning.contains("unavailable"), "{warning}");
                assert!(warning.contains("prod"), "{warning}");
            }
            CleanupDisposition::Retain { error } => {
                panic!("the finalizer must be released, not retained: {error}");
            }
        }
        assert!(
            fixture.cluster.deletes().is_empty(),
            "nothing may be deleted from the control plane for a remote destination"
        );
    }

    /// **Finding M-new-1:** a blank `spec.destination.cluster` is a spec typo, not a registration.
    /// Cleanup must treat it like a missing cluster — finalizer released with a warning — instead of
    /// wedging the deleted `Application` in `Terminating` on an `InvalidName` (which is not
    /// `is_not_found`).
    #[tokio::test]
    async fn deleting_an_application_with_a_blank_destination_cluster_releases_the_finalizer() {
        let fixture = fixture_with_clusters(
            FakeCluster::default().with_namespace("payments"),
            default_project_source(),
            // A registry that registers nothing: a blank name is never registered anywhere.
            Arc::default(),
        );
        let mut app = fixture.app(".");
        app.spec.destination.cluster = "   ".to_owned();
        auto_prune(&mut app);
        app.status = Some(status_with_inventory(&[CONFIGMAP_KEY]));

        let outcome = fixture
            .pipeline
            .cleanup(&app, CleanupMode::Cascade)
            .await
            .expect("a blank destination is a spec typo, not a cleanup failure");
        match &outcome {
            CleanupOutcome::TargetUnavailable { message } => {
                assert!(message.contains("destination cluster"), "{message}");
                assert!(message.contains("must not be blank"), "{message}");
            }
            other => panic!("expected TargetUnavailable, got {other:?}"),
        }

        match crate::reconcile::cleanup_disposition(&app, Ok(outcome)) {
            CleanupDisposition::Release { warning } => {
                let warning = warning.expect("releasing without pruning must warn");
                assert!(warning.contains("unavailable"), "{warning}");
            }
            CleanupDisposition::Retain { error } => {
                panic!("the finalizer must be released, not retained: {error}");
            }
        }
        assert!(
            fixture.cluster.deletes().is_empty(),
            "a blank destination names no cluster, so nothing may be deleted"
        );
    }

    /// `T10.3`: a lifecycle hook is created **once** with `Api::create`, tracked in
    /// `status.operationState.activeHooks` by its generated name, and never becomes prunable
    /// inventory (finding H2).
    #[tokio::test]
    async fn a_generate_name_hook_is_created_once_and_never_becomes_inventory() {
        let fixture = fixture(FakeCluster::default().with_namespace("payments"));
        fixture.commit(&[
            (
                "hook.yaml",
                "apiVersion: batch/v1\nkind: Job\nmetadata:\n  generateName: migrate-\n  annotations:\n    ferriscd.io/hook: PreSync\n",
            ),
            ("configmap.yaml", CONFIGMAP),
        ]);
        let app = fixture.app(".");

        // Pass 1: the PreSync hook is created, the wave is not touched yet.
        let first = fixture
            .pipeline
            .apply(&app)
            .await
            .expect("hooks are supported");
        assert_eq!(
            fixture.cluster.creates(),
            vec!["migrate-abcde".to_owned()],
            "exactly one hook object, named by the API server"
        );
        assert!(
            fixture.cluster.applies().is_empty(),
            "wave 0 must wait for PreSync (only the hook is created): {:?}",
            fixture.cluster.applies()
        );
        let operation = first
            .operation_state
            .clone()
            .expect("a hook operation persists its state");
        assert_eq!(operation.sync_phase, Some(SyncPhase::PreSync));
        assert_eq!(operation.active_hooks.len(), 1);
        assert_eq!(operation.active_hooks[0].generated_name, "migrate-abcde");
        assert_eq!(operation.active_hooks[0].phase, SyncPhase::PreSync);
        assert_eq!(first.reason, REASON_SYNC_IN_PROGRESS);
        assert_eq!(first.requeue, Some(DEFAULT_REQUEUE_AFTER));
        let inventory = first.inventory.clone().expect("inventory");
        assert!(
            inventory.keys().all(|key| key.kind != "Job"),
            "a hook must never enter status.inventory: {inventory:?}"
        );

        // Pass 2: the hook is still running -> observed, never created again.
        let mut second_app = app.clone();
        second_app.status = Some(ApplicationStatus {
            operation_state: Some(operation),
            ..app.status.clone().unwrap_or_default()
        });
        let second = fixture
            .pipeline
            .apply(&second_app)
            .await
            .expect("the hook is observed, not recreated");
        assert_eq!(
            fixture.cluster.creates(),
            vec!["migrate-abcde".to_owned()],
            "a requeue must never run the migration twice"
        );
        assert_eq!(second.reason, REASON_SYNC_IN_PROGRESS);

        // Pass 3: the Job completed -> PreSync advances to wave 0 and the ConfigMap is applied.
        fixture.cluster.complete_job("migrate-abcde");
        let mut third_app = second_app.clone();
        third_app.status = Some(ApplicationStatus {
            operation_state: second.operation_state.clone(),
            ..second_app.status.clone().unwrap_or_default()
        });
        let third = fixture.pipeline.apply(&third_app).await.expect("wave 0");
        assert_eq!(
            fixture.cluster.applies(),
            vec![CONFIGMAP_KEY.to_owned()],
            "the wave applies only its own resources"
        );
        let operation = third.operation_state.clone().expect("state");
        assert_eq!(operation.sync_phase, Some(SyncPhase::Sync));
        assert_eq!(operation.current_wave, 0);
    }

    /// `metadata.generateName` stays unsupported for a **permanent** resource: its name is its
    /// identity, and a name the API server picks cannot be tracked, diffed or pruned.
    #[tokio::test]
    async fn a_permanent_generate_name_resource_is_still_rejected() {
        let fixture = fixture(FakeCluster::default().with_namespace("payments"));
        fixture.commit(&[(
            "job.yaml",
            "apiVersion: batch/v1\nkind: Job\nmetadata:\n  generateName: migrate-\n",
        )]);
        let app = fixture.app(".");

        let err = fixture
            .pipeline
            .apply(&app)
            .await
            .expect_err("generateName is unsupported for a permanent resource");
        assert!(err.to_string().contains("generateName"), "{err}");
        assert!(
            err.to_string().contains("ferriscd.io/hook"),
            "the error must name the one legitimate use: {err}"
        );
        assert_eq!(err.failure_class(), crate::FailureClass::Terminal);
        assert!(fixture.cluster.creates().is_empty());
        assert!(fixture.cluster.applies().is_empty());
    }

    // ---------------------------------------------------------------------
    // `T20.3`: metric-gated rollout
    // ---------------------------------------------------------------------

    /// A wave-`-1` migration plus the wave-0 pair: the smallest bundle with a gateable boundary.
    const GATED_WAVES: [(&str, &str); 3] = [
        (
            "migration.yaml",
            "apiVersion: batch/v1\nkind: Job\nmetadata:\n  name: smoke\n  annotations:\n    ferriscd.io/sync-wave: \"-1\"\n",
        ),
        ("configmap.yaml", CONFIGMAP),
        ("deployment.yaml", DEPLOYMENT),
    ];

    /// The provider source every metric-gate test wires: one `prod` provider.
    #[derive(Clone)]
    struct FakeProviderSource {
        result: Result<crate::metric_gate::MetricProviderSet, String>,
        calls: Arc<StdMutex<usize>>,
    }

    impl FakeProviderSource {
        fn with_prod() -> Self {
            Self {
                result: Ok(crate::metric_gate::MetricProviderSet::from_configmap_data(
                    crate::metric_gate::METRICS_PROVIDERS_CONFIGMAP_NAME,
                    &std::collections::BTreeMap::from([(
                        "prod".to_owned(),
                        "url: http://prometheus.monitoring.svc:9090".to_owned(),
                    )]),
                )
                .expect("the fixture allowlist parses")),
                calls: Arc::new(StdMutex::new(0)),
            }
        }

        fn empty() -> Self {
            Self {
                result: Ok(crate::metric_gate::MetricProviderSet::empty()),
                calls: Arc::new(StdMutex::new(0)),
            }
        }

        /// How many times the allowlist was read (one scoped `GET` per gated pass, at most).
        fn reads(&self) -> usize {
            *self.calls.lock().expect("the counter is never poisoned")
        }
    }

    impl crate::metric_gate::MetricProviderSource for FakeProviderSource {
        fn providers(
            &self,
        ) -> BoxFuture<'_, Result<crate::metric_gate::MetricProviderSet, ReconcileError>> {
            *self.calls.lock().expect("the counter is never poisoned") += 1;
            let result = self.result.clone();
            Box::pin(async move { result.map_err(|message| ReconcileError::Invalid { message }) })
        }
    }

    /// Collects the formatted `tracing` lines one test produces.
    ///
    /// Thread-local (`tracing::subscriber::set_default`) rather than global: the suite runs in
    /// parallel, and a global subscriber would both race other tests and capture their lines. The
    /// tests that use it are `#[tokio::test]` (current-thread), so every poll produces its logs on
    /// this thread.
    #[derive(Clone, Default)]
    struct CapturedLogs(Arc<StdMutex<Vec<u8>>>);

    impl CapturedLogs {
        fn contents(&self) -> String {
            let bytes = self.0.lock().expect("the log buffer is never poisoned");
            String::from_utf8_lossy(&bytes).into_owned()
        }
    }

    impl std::io::Write for CapturedLogs {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .expect("the log buffer is never poisoned")
                .extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CapturedLogs {
        type Writer = Self;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    /// Installs a thread-local log capture and returns it with the guard that uninstalls it.
    fn log_capture() -> (CapturedLogs, tracing::subscriber::DefaultGuard) {
        let logs = CapturedLogs::default();
        let subscriber = tracing_subscriber::fmt::Subscriber::builder()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(logs.clone())
            .finish();
        let guard = tracing::subscriber::set_default(subscriber);
        (logs, guard)
    }

    /// A transport that replays a fixed list of sample values and records every query it saw.
    #[derive(Clone)]
    struct FakeTransport {
        samples: Arc<StdMutex<Vec<f64>>>,
        /// When set, every query fails with this error instead of returning a sample.
        error: Option<crate::metric_gate::MetricQueryError>,
        queries: Arc<StdMutex<Vec<String>>>,
    }

    impl FakeTransport {
        fn returning(values: &[f64]) -> Self {
            Self {
                samples: Arc::new(StdMutex::new(values.to_vec())),
                error: None,
                queries: Arc::new(StdMutex::new(Vec::new())),
            }
        }

        /// A transport whose every query fails with `error` (`T20.3` finding M4).
        fn failing(error: crate::metric_gate::MetricQueryError) -> Self {
            Self {
                samples: Arc::new(StdMutex::new(Vec::new())),
                error: Some(error),
                queries: Arc::new(StdMutex::new(Vec::new())),
            }
        }

        fn queries(&self) -> Vec<String> {
            self.queries
                .lock()
                .expect("the recorder is never poisoned")
                .clone()
        }
    }

    impl crate::metric_gate::MetricQueryTransport for FakeTransport {
        fn query<'a>(
            &'a self,
            request: crate::metric_gate::MetricQueryRequest<'a>,
        ) -> BoxFuture<
            'a,
            Result<
                crate::metric_gate::PrometheusQueryResponse,
                crate::metric_gate::MetricQueryError,
            >,
        > {
            self.queries
                .lock()
                .expect("the recorder is never poisoned")
                .push(request.query.to_owned());
            let error = self.error.clone();
            let mut samples = self.samples.lock().expect("the samples are never poisoned");
            let value = if samples.len() > 1 {
                samples.remove(0)
            } else {
                samples.first().copied().unwrap_or(f64::NAN)
            };
            Box::pin(async move {
                // The gate must always issue the bounded timeout, never an unbounded query.
                assert_eq!(
                    request.timeout,
                    crate::metric_gate::METRIC_GATE_QUERY_TIMEOUT
                );
                assert_eq!(request.url, "http://prometheus.monitoring.svc:9090");
                if let Some(error) = error {
                    return Err(error);
                }
                Ok(crate::metric_gate::PrometheusQueryResponse::new(vec![
                    value,
                ]))
            })
        }
    }

    /// Wires the `T20.3` provider source and transport into a fixture pipeline.
    fn with_metric_gates(
        mut fixture: Fixture,
        source: FakeProviderSource,
        transport: FakeTransport,
    ) -> Fixture {
        fixture.pipeline = fixture
            .pipeline
            .with_metric_providers(Arc::new(source))
            .with_metric_transport(Arc::new(transport));
        fixture
    }

    /// An `Application` carrying exactly `gates`.
    fn app_with_gates(fixture: &Fixture, gates: Vec<ferriscd_crd::MetricGate>) -> Application {
        let mut app = fixture.app(".");
        app.spec
            .sync_policy
            .as_mut()
            .expect("fixture policy")
            .metric_gates = gates;
        app
    }

    /// The gate the fixtures use: two samples after wave `-1`, sampled every second.
    fn sample_gate(action: ferriscd_crd::MetricGateFailureAction) -> ferriscd_crd::MetricGate {
        ferriscd_crd::MetricGate {
            after_wave: -1,
            provider: "prod".to_owned(),
            query: "sum(rate(http_requests_total{code=~\"5..\"}[5m]))".to_owned(),
            success_condition: "result[0] < 0.01".to_owned(),
            interval_seconds: 1,
            count: 2,
            failure_action: action,
        }
    }

    /// An `Application` with one gate after wave `-1`.
    fn gated_app(fixture: &Fixture, action: ferriscd_crd::MetricGateFailureAction) -> Application {
        app_with_gates(fixture, vec![sample_gate(action)])
    }

    /// Rebuilds the `Application` the way the API server would hand it to the next pass: only
    /// `/status` survives, and the gate's own clock is rewound past the sample interval (a test
    /// injects the elapsed time instead of sleeping).
    fn next_pass(app: &Application, status: &ApplicationStatus) -> Application {
        let mut next = app.clone();
        let mut status = status.clone();
        if let Some(operation) = status.operation_state.as_mut()
            && let Some(gate) = operation.metric_gate.as_mut()
            && let Some(last) = gate.last_checked_at.take()
        {
            gate.last_checked_at = Some(k8s_openapi::apimachinery::pkg::apis::meta::v1::Time(
                last.0 - k8s_openapi::jiff::SignedDuration::from_secs(5),
            ));
        }
        next.status = Some(status);
        next
    }

    /// `T20.3` acceptance (1)+(2): a `count: 2` gate holds promotion for one extra reconcile,
    /// requeues instead of sleeping, and resumes from the persisted state after a simulated restart.
    #[tokio::test]
    async fn a_metric_gate_holds_promotion_across_requeues_and_resumes_after_a_restart() {
        let transport = FakeTransport::returning(&[0.001, 0.0005]);
        let source = FakeProviderSource::with_prod();
        let fixture = with_metric_gates(
            fixture(FakeCluster::default().with_namespace("payments")),
            source.clone(),
            transport.clone(),
        );
        fixture.commit(&GATED_WAVES);
        let app = gated_app(&fixture, ferriscd_crd::MetricGateFailureAction::Pause);

        // Pass 1: wave -1 is dispatched; no gate is evaluated (nothing converged off it yet).
        let first = fixture.pipeline.apply(&app).await.expect("wave -1");
        let mut status = ApplicationStatus {
            operation_state: first.operation_state.clone(),
            ..ApplicationStatus::default()
        };
        assert_eq!(
            fixture.cluster.applies(),
            vec!["batch/Job/payments/smoke".to_owned()]
        );
        assert!(
            transport.queries().is_empty(),
            "a pass that dispatches a wave must not sample the gate"
        );
        assert_eq!(
            source.reads(),
            0,
            "the allowlist is read only when a gate actually needs it (one scoped GET)"
        );

        // Pass 2: wave -1 converged, so the machine wants wave 0 — the gate samples 1/2 and holds.
        fixture.cluster.seed_applied();
        fixture.cluster.complete_job("smoke");
        let second_app = next_pass(&app, &status);
        let second = fixture
            .pipeline
            .apply(&second_app)
            .await
            .expect("the gate must hold, not fail");
        assert_eq!(
            transport.queries().len(),
            1,
            "exactly one bounded query per pass"
        );
        assert_eq!(
            source.reads(),
            1,
            "one scoped allowlist read for that sample"
        );
        assert_eq!(
            fixture.cluster.applies().len(),
            1,
            "no wave-0 resource may be applied while the gate holds"
        );
        let held = second.operation_state.clone().expect("state");
        assert_eq!(
            held.phase,
            OperationPhase::Running,
            "a bake is not a failure"
        );
        assert_eq!(held.sync_phase, Some(SyncPhase::Sync));
        assert_eq!(
            held.current_wave, -1,
            "the operation stays on the gated wave"
        );
        let gate = held
            .metric_gate
            .clone()
            .expect("gate progress is persisted");
        assert_eq!(gate.gate_phase, ferriscd_crd::MetricGatePhase::Sampling);
        assert_eq!(gate.consecutive_successes, 1);
        assert_eq!(gate.required_successes, 2);
        assert_eq!(
            second.requeue,
            Some(Duration::from_secs(1)),
            "the sample interval is a requeue hint, never a sleep"
        );
        assert!(
            second.message.contains("metric gate after wave -1 1/2"),
            "the Ready message must say the gate is what is holding promotion: {}",
            second.message
        );
        assert!(
            held.message
                .as_deref()
                .is_some_and(|message| message.contains("1/2")),
            "the persisted operation message must say the progress: {:?}",
            held.message
        );

        // Pass 3 (a restart: the state is rebuilt from `/status` only): 2/2 passes, wave 0 applies.
        status = ApplicationStatus {
            operation_state: Some(held),
            ..status
        };
        let third_app = next_pass(&app, &status);
        let third = fixture.pipeline.apply(&third_app).await.expect("promoted");
        assert_eq!(transport.queries().len(), 2);
        let applies = fixture.cluster.applies();
        assert!(
            applies.contains(&CONFIGMAP_KEY.to_owned())
                && applies.contains(&DEPLOYMENT_KEY.to_owned()),
            "the passed gate must promote to wave 0: {applies:?}"
        );
        let promoted = third.operation_state.clone().expect("state");
        assert_eq!(promoted.current_wave, 0);
        assert_eq!(
            promoted.metric_gate.as_ref().map(|gate| gate.gate_phase),
            Some(ferriscd_crd::MetricGatePhase::Passed),
            "the passed gate is recorded with the operation"
        );

        // A gate is sampled at most once per boundary: the promoted operation never re-queries.
        let before = transport.queries().len();
        let after_app = next_pass(
            &app,
            &ApplicationStatus {
                operation_state: Some(promoted),
                ..status
            },
        );
        fixture.pipeline.apply(&after_app).await.expect("pass");
        assert_eq!(
            transport.queries().len(),
            before,
            "a passed gate must not be sampled again"
        );
    }

    /// `T20.3` acceptance (3): a breaching sample with `failureAction: Pause` aborts the rollout
    /// deterministically, applies nothing, never touches `spec` or the annotation, and records one
    /// secret-free audit event.
    #[tokio::test]
    async fn a_metric_gate_breach_pauses_the_rollout() {
        let transport = FakeTransport::returning(&[0.42]);
        let mut fixture = with_metric_gates(
            fixture(FakeCluster::default().with_namespace("payments")),
            FakeProviderSource::with_prod(),
            transport.clone(),
        );
        let sink = Arc::new(crate::audit::RecordingAuditSink::new());
        fixture.pipeline = fixture
            .pipeline
            .with_audit(crate::audit::AuditLogger::with_sinks(
                vec![sink.clone()],
                crate::metrics::Metrics::new(),
            ));
        fixture.commit(&GATED_WAVES);
        let app = gated_app(&fixture, ferriscd_crd::MetricGateFailureAction::Pause);

        let first = fixture.pipeline.apply(&app).await.expect("wave -1");
        fixture.cluster.seed_applied();
        fixture.cluster.complete_job("smoke");
        let second_app = next_pass(
            &app,
            &ApplicationStatus {
                operation_state: first.operation_state,
                ..ApplicationStatus::default()
            },
        );

        let error = fixture
            .pipeline
            .apply(&second_app)
            .await
            .expect_err("a breach must fail the pass");
        assert_eq!(
            error.failure_class(),
            crate::FailureClass::Terminal,
            "a breached gate is terminal for this revision (no requeue storm)"
        );
        assert!(error.to_string().contains("breached"), "{error}");
        assert!(
            error.to_string().contains("paused for an operator"),
            "{error}"
        );
        assert_eq!(transport.queries().len(), 1);
        assert_eq!(
            fixture.cluster.applies().len(),
            1,
            "a breached gate applies nothing"
        );
        let operation = error
            .partial_operation()
            .expect("the failed state is carried");
        assert_eq!(operation.phase, OperationPhase::Failed);
        assert_eq!(operation.sync_phase, Some(SyncPhase::Failed));
        assert_eq!(
            operation.metric_gate.as_ref().map(|gate| gate.gate_phase),
            Some(ferriscd_crd::MetricGatePhase::Failed)
        );
        assert!(
            fixture.cluster.app_patches().is_empty(),
            "Pause must not write the Application spec or annotation"
        );

        // `T17.2`: one compliance audit record, naming the gate and the action, never the provider
        // URL (the gate message carries only the provider *name* and the measurement).
        let events = sink.events();
        assert_eq!(events.len(), 1, "one audit event per breach: {events:?}");
        assert_eq!(
            events[0].category,
            crate::audit::AuditCategory::ApiOperation
        );
        assert_eq!(events[0].action, "metric-gate-breach");
        assert_eq!(events[0].outcome, crate::audit::AuditOutcome::Failed);
        assert_eq!(events[0].target.name.as_deref(), Some("payments"));
        let reason = events[0].reason.as_deref().unwrap_or_default();
        assert!(reason.contains("Pause"), "{reason}");
        assert!(reason.contains("prod"), "{reason}");
        assert!(
            !reason.contains("http"),
            "no endpoint may be audited: {reason}"
        );

        // The recorded failure keeps the operation from restarting on the next periodic requeue.
        let retry_app = next_pass(
            &app,
            &ApplicationStatus {
                operation_state: Some(operation.clone()),
                ..ApplicationStatus::default()
            },
        );
        let retry = fixture.pipeline.apply(&retry_app).await.expect("held");
        assert_eq!(
            transport.queries().len(),
            1,
            "a failed gate is never re-sampled on an unchanged revision"
        );
        assert_eq!(
            retry.operation_state.as_ref().map(|state| state.phase),
            Some(OperationPhase::Failed)
        );
    }

    /// `T20.3` acceptance (3): `failureAction: Rollback` re-enters the existing safe rollback path
    /// by writing the `ferriscd.io/operation` request — it never re-implements the rollback.
    #[tokio::test]
    async fn a_metric_gate_breach_requests_the_safe_rollback_path() {
        let transport = FakeTransport::returning(&[0.9]);
        let fixture = with_metric_gates(
            fixture(FakeCluster::default().with_namespace("payments")),
            FakeProviderSource::with_prod(),
            transport,
        );
        let sha = fixture.commit(&GATED_WAVES);
        let app = gated_app(&fixture, ferriscd_crd::MetricGateFailureAction::Rollback);

        let first = fixture.pipeline.apply(&app).await.expect("wave -1");

        // A previously deployed revision is what a rollback can go back to.
        let previous_revision = "1111111111111111111111111111111111111111";
        assert_ne!(previous_revision, sha);
        let status = ApplicationStatus {
            operation_state: first.operation_state.clone(),
            history: vec![ferriscd_crd::status::RevisionHistoryEntry::new(
                7,
                Some(previous_revision.to_owned()),
                first
                    .operation_state
                    .as_ref()
                    .map(|state| state.started_at.clone())
                    .unwrap_or_else(now),
            )],
            ..ApplicationStatus::default()
        };

        fixture.cluster.seed_applied();
        fixture.cluster.complete_job("smoke");
        let error = fixture
            .pipeline
            .apply(&next_pass(&app, &status))
            .await
            .expect_err("a breach must fail the pass");
        assert_eq!(error.failure_class(), crate::FailureClass::Terminal);
        let message = error.to_string();
        assert!(
            message.contains("requested a rollback to history id 7"),
            "{message}"
        );
        assert_eq!(
            fixture.cluster.applies().len(),
            1,
            "the breaching pass applies nothing"
        );

        // The one write is the rollback request the next reconcile consumes (`T10.5`).
        let patches = fixture.cluster.app_patches();
        assert_eq!(
            patches.len(),
            1,
            "exactly one Application patch: {patches:?}"
        );
        assert_eq!(
            patches[0]["metadata"]["annotations"][annotations::OPERATION],
            serde_json::json!("{\"rollback\":{\"id\":7}}".to_string()),
            "the request is the documented annotation shape: {patches:?}"
        );
        assert!(
            patches[0].get("spec").is_none(),
            "the spec is patched by the rollback path, not by the gate: {patches:?}"
        );
    }

    /// `T20.3` finding C1: the pass that **redeploys the pinned revision** a failed gate asked for
    /// must never be gated again.
    ///
    /// The bug this pins: `failureAction: Rollback` writes the rollback request, the next pass
    /// re-renders the *pinned* revision, that pass is gated, the same dashboard fails again, the
    /// request is rewritten — an unbounded oscillation in which the remediation never lands. The fix
    /// is `PassRequest::gate_suppressed`, so the remediation pass samples **zero** times, applies the
    /// pinned wave 0, and settles.
    #[tokio::test]
    async fn a_gate_rollback_pass_is_never_gated_and_the_remediation_settles() {
        // 0.001 passes the gate (the first deployment), 0.9 breaches it (the second).
        let transport = FakeTransport::returning(&[0.001, 0.9]);
        let fixture = with_metric_gates(
            fixture(FakeCluster::default().with_namespace("payments")),
            FakeProviderSource::with_prod(),
            transport.clone(),
        );
        // A single-wave bundle: the gate guards the promotion out of its only wave (to PostSync).
        let v1 = fixture.commit(&[(
            "configmap.yaml",
            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: settings\ndata:\n  version: v1\n",
        )]);
        let app = app_with_gates(
            &fixture,
            vec![ferriscd_crd::MetricGate {
                after_wave: 0,
                count: 1,
                ..sample_gate(ferriscd_crd::MetricGateFailureAction::Rollback)
            }],
        );

        // Deploy `v1` normally: apply, pass the gate, settle, and record history entry 1.
        let mut status = ApplicationStatus::default();
        let mut current = app.clone();
        let mut settled = None;
        for pass in 0..5 {
            // Model the API server: every object the previous pass applied is live again.
            fixture.cluster.seed_applied();
            let outcome = fixture
                .pipeline
                .apply(&next_pass(&current, &status))
                .await
                .unwrap_or_else(|error| panic!("pass {pass} of the v1 rollout failed: {error}"));
            status.operation_state = outcome.operation_state.clone();
            status.history = outcome.history.clone().unwrap_or(status.history);
            if let Some(sync) = outcome.sync.clone() {
                status.sync = Some(sync);
            }
            status.inventory = outcome
                .inventory
                .clone()
                .map(|inventory| ferriscd_engine::inventory::to_status_entries(&inventory))
                .unwrap_or(status.inventory);
            current.status = Some(status.clone());
            if outcome.operation_state.as_ref().map(|state| state.phase)
                == Some(OperationPhase::Succeeded)
            {
                settled = Some(pass);
                break;
            }
        }
        assert!(settled.is_some(), "the v1 rollout must settle");
        assert_eq!(
            transport.queries().len(),
            1,
            "the first deployment samples the gate once (`count: 1`)"
        );
        let history = status.history.clone();
        assert_eq!(history.len(), 1, "one settled deployment: {history:?}");
        assert_eq!(history[0].id, 1);
        assert_eq!(history[0].revision.as_deref(), Some(v1.as_str()));
        assert_eq!(
            status
                .sync
                .as_ref()
                .and_then(|sync| sync.revision.as_deref()),
            Some(v1.as_str())
        );

        // Now `HEAD` moves to `v2`. The gate samples, breaches, and asks for a rollback to entry 1.
        let v2 = fixture.commit(&[(
            "configmap.yaml",
            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: settings\ndata:\n  version: v2\n",
        )]);
        assert_ne!(v1, v2);
        let mut v2_status = status.clone();
        let mut v2_app = app.clone();
        v2_app.status = Some(v2_status.clone());
        for pass in 0..3 {
            fixture.cluster.seed_applied();
            let outcome = fixture
                .pipeline
                .apply(&next_pass(&v2_app, &v2_status))
                .await;
            match outcome {
                Ok(outcome) => {
                    // The wave-0 apply of v2 is the last thing that may happen before the breach.
                    v2_status.operation_state = outcome.operation_state.clone();
                    v2_app.status = Some(v2_status.clone());
                    assert!(
                        pass < 2,
                        "the gate must breach within three passes of the v2 rollout"
                    );
                }
                Err(error) => {
                    assert_eq!(
                        error.failure_class(),
                        crate::FailureClass::Terminal,
                        "{error}"
                    );
                    assert!(
                        error
                            .to_string()
                            .contains("requested a rollback to history id 1"),
                        "{error}"
                    );
                    v2_status.operation_state = error.partial_operation().cloned();
                    break;
                }
            }
        }
        assert_eq!(
            transport.queries().len(),
            2,
            "the breach is one sample: {:?}",
            transport.queries()
        );
        assert_eq!(
            fixture
                .cluster
                .live_pointer(CONFIGMAP_KEY, "/data/version")
                .as_deref(),
            Some("v2"),
            "the breaching revision is what was applied"
        );

        // The rollback request the gate wrote — the *existing* `T10.5` path consumes it.
        let patches = fixture.cluster.app_patches();
        let request = patches
            .iter()
            .find_map(|patch| patch["metadata"]["annotations"][annotations::OPERATION].as_str())
            .expect("the gate wrote the rollback request");
        assert_eq!(request, "{\"rollback\":{\"id\":1}}");

        // The remediation pass: the pinned `v1` is rendered, and the gate is **not** sampled.
        let queries_after_breach = transport.queries().len();
        let mut remediation = app.clone();
        remediation.annotations_mut().insert(
            annotations::OPERATION.to_owned(),
            "{\"rollback\":{\"id\":1}}".to_owned(),
        );
        let mut remediation_status = v2_status.clone();
        remediation_status.operation_state = None;
        remediation.status = Some(remediation_status.clone());

        let mut settled_again = None;
        for pass in 0..4 {
            fixture.cluster.seed_applied();
            let outcome = fixture
                .pipeline
                .apply(&next_pass(&remediation, &remediation_status))
                .await
                .unwrap_or_else(|error| panic!("remediation pass {pass} failed: {error}"));
            remediation_status.operation_state = outcome.operation_state.clone();
            remediation_status.history = outcome
                .history
                .clone()
                .unwrap_or(remediation_status.history);
            remediation_status.conditions = outcome
                .warnings
                .clone()
                .into_iter()
                .chain(remediation_status.conditions.clone())
                .collect();
            if let Some(sync) = outcome.sync.clone() {
                remediation_status.sync = Some(sync);
            }
            remediation_status.inventory = outcome
                .inventory
                .clone()
                .map(|inventory| ferriscd_engine::inventory::to_status_entries(&inventory))
                .unwrap_or(remediation_status.inventory);
            // Model the passes' own writes, so the next reconcile sees what the cluster holds: the
            // rollback path clears `spec.syncPolicy.automated` (and nothing else — `metricGates`
            // survive, which is exactly why the gate has to be suppressed rather than deleted), and
            // it consumes the request once the pinned revision has settled.
            let settled_op = outcome.operation_state.as_ref().map(|state| state.phase);
            if outcome.warnings.iter().any(|warning| {
                warning.reason == ferriscd_engine::sync::REASON_AUTOMATED_SYNC_DISABLED_BY_ROLLBACK
            }) && let Some(policy) = remediation.spec.sync_policy.as_mut()
            {
                policy.automated = None;
            }
            if settled_op == Some(OperationPhase::Succeeded) {
                settled_again = Some(pass);
                break;
            }
            remediation.status = Some(remediation_status.clone());
        }
        assert!(
            settled_again.is_some(),
            "the remediation must settle instead of oscillating"
        );
        assert_eq!(
            transport.queries().len(),
            queries_after_breach,
            "a remediation pass must sample ZERO times: {:?}",
            transport.queries()
        );
        assert_eq!(
            fixture
                .cluster
                .live_pointer(CONFIGMAP_KEY, "/data/version")
                .as_deref(),
            Some("v1"),
            "the pinned revision is what reached the cluster: {:?}",
            fixture.cluster.applies()
        );
        assert_eq!(
            remediation_status
                .operation_state
                .as_ref()
                .and_then(|state| state.revision.clone())
                .as_deref(),
            Some(v1.as_str()),
            "the operation that settled is the pinned revision"
        );
        assert!(
            remediation_status.conditions.iter().any(|condition| {
                condition.reason
                    == ferriscd_engine::sync::REASON_AUTOMATED_SYNC_DISABLED_BY_ROLLBACK
            }),
            "the rollback warning is what pins the revision: {:?}",
            remediation_status.conditions
        );
        // Exactly the two writes the `T10.5` path owes: pin automation off, consume the request. The
        // gate never rewrote the request on top of them (that is the oscillation this test exists
        // for).
        let rollback_requests = fixture
            .cluster
            .app_patches()
            .iter()
            .filter(|patch| {
                patch["metadata"]["annotations"][annotations::OPERATION]
                    .as_str()
                    .is_some_and(|value| value.contains("rollback"))
            })
            .count();
        assert_eq!(
            rollback_requests,
            1,
            "the request is written once and never overwritten: {:?}",
            fixture.cluster.app_patches()
        );

        // And the pin keeps suppressing gates on every later pass (the warning, not the annotation,
        // is what holds the revision): the request has been consumed and automation is off, so
        // nothing is applied — and, crucially, nothing is sampled.
        remediation.annotations_mut().remove(annotations::OPERATION);
        fixture.cluster.seed_applied();
        let parked = fixture
            .pipeline
            .apply(&next_pass(&remediation, &remediation_status))
            .await
            .expect("a parked rollback is not an error");
        assert_eq!(
            transport.queries().len(),
            queries_after_breach,
            "a pass pinned by the rollback warning must not sample the gate either"
        );
        assert_eq!(
            parked.reason, REASON_SYNC_SKIPPED,
            "automation is off, so the pin is not re-applied"
        );
        assert_eq!(
            parked
                .sync
                .as_ref()
                .and_then(|sync| sync.revision.as_deref()),
            Some(v1.as_str()),
            "the warning pin keeps resolving the historical revision, never HEAD"
        );
    }

    /// `T20.3` finding M6: a declared gate that matches no wave of the rendered bundle can never
    /// fire, and the pass must **say so** — silently ignoring a `metricGates` entry looks exactly
    /// like a bake that ran and passed.
    #[tokio::test]
    async fn a_gate_that_matches_no_wave_is_warned_about() {
        let transport = FakeTransport::returning(&[0.001]);
        let fixture = with_metric_gates(
            fixture(FakeCluster::default().with_namespace("payments")),
            FakeProviderSource::with_prod(),
            transport.clone(),
        );
        // Waves -1 and 0 only; the gate guards wave 42, which this bundle never renders.
        fixture.commit(&GATED_WAVES);
        let app = app_with_gates(
            &fixture,
            vec![ferriscd_crd::MetricGate {
                after_wave: 42,
                ..sample_gate(ferriscd_crd::MetricGateFailureAction::Pause)
            }],
        );

        let (logs, guard) = log_capture();
        let outcome = fixture
            .pipeline
            .apply(&app)
            .await
            .expect("an inert gate must not refuse or hold the pass");
        drop(guard);

        let text = logs.contents();
        assert!(
            text.contains("will never be sampled"),
            "the pass must warn about the inert gate: {text}"
        );
        assert!(
            text.contains("after_wave=42"),
            "the warning must name the wave the gate asked for: {text}"
        );
        assert!(
            text.contains("payments"),
            "the warning must name the Application: {text}"
        );
        // ...and the pass itself is ungated: nothing was sampled, and the first wave was applied.
        assert!(
            transport.queries().is_empty(),
            "a gate matching no wave is never sampled"
        );
        assert_eq!(
            fixture.cluster.applies(),
            vec!["batch/Job/payments/smoke".to_owned()]
        );
        assert_eq!(
            outcome.reason, REASON_SYNC_IN_PROGRESS,
            "the rollout still runs, it is just not gated"
        );
    }

    /// `T20.3` finding M4: a provider/query failure pauses, and **never** writes a rollback request,
    /// even when the gate's `failureAction` is `Rollback`.
    #[tokio::test]
    async fn a_query_failure_pauses_instead_of_rolling_back() {
        let transport =
            FakeTransport::failing(crate::metric_gate::MetricQueryError::Status { code: 400 });
        let fixture = with_metric_gates(
            fixture(FakeCluster::default().with_namespace("payments")),
            FakeProviderSource::with_prod(),
            transport.clone(),
        );
        fixture.commit(&GATED_WAVES);
        let app = gated_app(&fixture, ferriscd_crd::MetricGateFailureAction::Rollback);

        let first = fixture.pipeline.apply(&app).await.expect("wave -1");
        fixture.cluster.seed_applied();
        fixture.cluster.complete_job("smoke");

        // A prior deployment exists, so a *breach* would have rolled back: the point is that this is
        // not a breach.
        let status = ApplicationStatus {
            operation_state: first.operation_state.clone(),
            history: vec![ferriscd_crd::status::RevisionHistoryEntry::new(
                1,
                Some("1111111111111111111111111111111111111111".to_owned()),
                first
                    .operation_state
                    .as_ref()
                    .map(|state| state.started_at.clone())
                    .unwrap_or_else(now),
            )],
            ..ApplicationStatus::default()
        };

        let error = fixture
            .pipeline
            .apply(&next_pass(&app, &status))
            .await
            .expect_err("an unusable gate must stop the rollout");
        assert_eq!(error.failure_class(), crate::FailureClass::Terminal);
        let message = error.to_string();
        assert!(
            message.contains("could not be evaluated"),
            "a provider failure must not read as a breach: {message}"
        );
        assert!(
            message.contains("paused for an operator"),
            "the gate must degrade to a pause: {message}"
        );
        assert!(
            fixture.cluster.app_patches().is_empty(),
            "a configuration/provider failure must never write a rollback request: {:?}",
            fixture.cluster.app_patches()
        );
        let operation = error
            .partial_operation()
            .expect("the failed state is carried");
        assert_eq!(
            operation
                .metric_gate
                .as_ref()
                .map(|gate| gate.failure_action),
            Some(ferriscd_crd::MetricGateFailureAction::Pause),
            "the persisted decision is a pause, not the spec's Rollback"
        );
    }

    /// `T20.3`: `failureAction: Rollback` on a first rollout (no earlier `status.history` entry)
    /// degrades to a pause instead of inventing a rollback target.
    #[tokio::test]
    async fn a_rollback_gate_with_no_prior_deployment_pauses_instead() {
        let transport = FakeTransport::returning(&[0.9]);
        let fixture = with_metric_gates(
            fixture(FakeCluster::default().with_namespace("payments")),
            FakeProviderSource::with_prod(),
            transport,
        );
        fixture.commit(&GATED_WAVES);
        let app = gated_app(&fixture, ferriscd_crd::MetricGateFailureAction::Rollback);

        let first = fixture.pipeline.apply(&app).await.expect("wave -1");
        fixture.cluster.seed_applied();
        fixture.cluster.complete_job("smoke");
        let error = fixture
            .pipeline
            .apply(&next_pass(
                &app,
                &ApplicationStatus {
                    operation_state: first.operation_state,
                    ..ApplicationStatus::default()
                },
            ))
            .await
            .expect_err("a breach must fail the pass");
        assert!(
            error.to_string().contains("paused for an operator"),
            "there is nothing to roll back to: {error}"
        );
        assert!(
            fixture.cluster.app_patches().is_empty(),
            "no rollback annotation may be written without a target"
        );
    }

    /// `T20.3`: a gate on a **single-wave** bundle is not silently ignored — the operation state
    /// machine runs it (Sync(0) -> gate -> PostSync) instead of one-shotting the apply.
    #[tokio::test]
    async fn a_gate_forces_the_operation_state_machine_on_a_single_wave_bundle() {
        let transport = FakeTransport::returning(&[0.001, 0.002]);
        let fixture = with_metric_gates(
            fixture(FakeCluster::default().with_namespace("payments")),
            FakeProviderSource::with_prod(),
            transport.clone(),
        );
        fixture.commit(&[
            ("configmap.yaml", CONFIGMAP),
            ("deployment.yaml", DEPLOYMENT),
        ]);
        // One wave only: the gate guards the promotion off it (here: to PostSync).
        let app = app_with_gates(
            &fixture,
            vec![ferriscd_crd::MetricGate {
                after_wave: 0,
                count: 2,
                ..sample_gate(ferriscd_crd::MetricGateFailureAction::Pause)
            }],
        );

        // Pass 1: the operation applies wave 0 (the only wave) and stays on it.
        let first = fixture.pipeline.apply(&app).await.expect("wave 0");
        assert_eq!(
            fixture.cluster.applies(),
            vec![CONFIGMAP_KEY.to_owned(), DEPLOYMENT_KEY.to_owned()]
        );
        let state = first
            .operation_state
            .clone()
            .expect("an operation was started");
        assert_eq!(state.sync_phase, Some(SyncPhase::Sync));
        assert_eq!(state.current_wave, 0);
        assert!(transport.queries().is_empty(), "nothing to promote off yet");

        // Pass 2: wave 0 converged, so the gate holds the promotion to PostSync (1/2).
        fixture.cluster.seed_applied();
        fixture.cluster.make_deployment_ready("api", 1);
        let second = fixture
            .pipeline
            .apply(&next_pass(
                &app,
                &ApplicationStatus {
                    operation_state: Some(state),
                    ..ApplicationStatus::default()
                },
            ))
            .await
            .expect("held by the gate");
        assert_eq!(transport.queries().len(), 1);
        let held = second.operation_state.clone().expect("state");
        assert_eq!(held.sync_phase, Some(SyncPhase::Sync));
        assert_eq!(held.current_wave, 0);
        assert_eq!(
            held.metric_gate
                .as_ref()
                .map(|gate| gate.consecutive_successes),
            Some(1)
        );
        assert_eq!(
            second.requeue,
            Some(Duration::from_secs(1)),
            "the hold is a requeue, never a sleep"
        );

        // Pass 3 (restart + the interval elapsed): 2/2 promotes to PostSync.
        let third = fixture
            .pipeline
            .apply(&next_pass(
                &app,
                &ApplicationStatus {
                    operation_state: Some(held),
                    ..ApplicationStatus::default()
                },
            ))
            .await
            .expect("promoted");
        assert_eq!(transport.queries().len(), 2);
        let promoted = third.operation_state.expect("state");
        assert_eq!(
            promoted.sync_phase,
            Some(SyncPhase::PostSync),
            "the passed gate promotes to the next step"
        );
        assert_eq!(
            promoted.metric_gate.as_ref().map(|gate| gate.gate_phase),
            Some(ferriscd_crd::MetricGatePhase::Passed)
        );
    }

    /// `T20.3` trap guard: a **failing** wave must reach `SyncFail` with its own reason. The gate
    /// only guards promotion, so it must not be consulted (and certainly must not hold or replace
    /// the wave's failure).
    #[tokio::test]
    async fn a_failing_wave_is_never_gated() {
        let transport = FakeTransport::returning(&[0.0]);
        let fixture = with_metric_gates(
            fixture(FakeCluster::default().with_namespace("payments")),
            FakeProviderSource::with_prod(),
            transport.clone(),
        );
        fixture.commit(&GATED_WAVES);
        let app = gated_app(&fixture, ferriscd_crd::MetricGateFailureAction::Rollback);

        let first = fixture.pipeline.apply(&app).await.expect("wave -1");
        fixture.cluster.seed_applied();
        fixture.cluster.fail_job("smoke");

        let second = fixture
            .pipeline
            .apply(&next_pass(
                &app,
                &ApplicationStatus {
                    operation_state: first.operation_state,
                    ..ApplicationStatus::default()
                },
            ))
            .await
            .expect("a failing wave dispatches SyncFail, it does not fail the pass");
        assert!(
            transport.queries().is_empty(),
            "a failing wave must not be sampled by a metric gate"
        );
        let state = second.operation_state.clone().expect("state");
        assert_eq!(
            state.sync_phase,
            Some(SyncPhase::SyncFail),
            "the failure path keeps its own reason: {:?}",
            state.message
        );
        assert!(
            state.metric_gate.is_none(),
            "no gate verdict may be recorded"
        );
        assert!(fixture.cluster.app_patches().is_empty());
    }

    /// `T20.3` acceptance (4): a gate naming a provider the admin allowlist does not carry refuses
    /// the pass terminally — before anything is applied.
    #[tokio::test]
    async fn a_gate_naming_an_unallowlisted_provider_refuses_the_pass() {
        let fixture = with_metric_gates(
            fixture(FakeCluster::default().with_namespace("payments")),
            FakeProviderSource::empty(),
            FakeTransport::returning(&[0.0]),
        );
        fixture.commit(&GATED_WAVES);
        let app = gated_app(&fixture, ferriscd_crd::MetricGateFailureAction::Pause);

        // The first pass dispatches wave -1; the gate is only consulted at its boundary.
        let first = fixture.pipeline.apply(&app).await.expect("wave -1");
        let applied = fixture.cluster.applies().len();
        fixture.cluster.seed_applied();
        fixture.cluster.complete_job("smoke");

        let error = fixture
            .pipeline
            .apply(&next_pass(
                &app,
                &ApplicationStatus {
                    operation_state: first.operation_state,
                    ..ApplicationStatus::default()
                },
            ))
            .await
            .expect_err("an unallowlisted provider must refuse");
        assert_eq!(error.failure_class(), crate::FailureClass::Terminal);
        let message = error.to_string();
        assert!(
            message.contains(crate::metric_gate::METRICS_PROVIDERS_CONFIGMAP_NAME),
            "{message}"
        );
        assert!(message.contains("<none>"), "{message}");
        assert_eq!(
            fixture.cluster.applies().len(),
            applied,
            "the refused pass applies nothing beyond wave -1"
        );
    }

    /// `T20.3`: a pipeline with no metric wiring refuses a gated `Application` instead of promoting
    /// it without a sample (fail closed), and leaves an ungated one completely unaffected.
    #[tokio::test]
    async fn a_gated_application_needs_a_wired_metric_gate() {
        let fixture = fixture(FakeCluster::default().with_namespace("payments"));
        fixture.commit(&GATED_WAVES);
        let app = gated_app(&fixture, ferriscd_crd::MetricGateFailureAction::Pause);

        let error = fixture
            .pipeline
            .apply(&app)
            .await
            .expect_err("a gate that cannot be sampled must refuse");
        assert_eq!(error.failure_class(), crate::FailureClass::Terminal);
        assert!(
            error.to_string().contains("no metrics provider source"),
            "{error}"
        );
        assert!(fixture.cluster.applies().is_empty());

        // An Application without gates is untouched by the new seam.
        let plain = fixture.app(".");
        let outcome = fixture
            .pipeline
            .apply(&plain)
            .await
            .expect("an ungated application syncs as before");
        assert!(outcome.operation_state.is_some());
        assert!(
            outcome
                .operation_state
                .as_ref()
                .is_some_and(|state| state.metric_gate.is_none()),
            "an ungated operation records no gate"
        );
    }

    /// `T10.2`: a two-wave bundle is applied one wave at a time, gated on health, and the whole
    /// rollout is recorded as an operation.
    #[tokio::test]
    async fn a_two_wave_bundle_is_applied_wave_by_wave() {
        let fixture = fixture(FakeCluster::default().with_namespace("payments"));
        let sha = fixture.commit(&[
            (
                "migration.yaml",
                "apiVersion: batch/v1\nkind: Job\nmetadata:\n  name: smoke\n  annotations:\n    ferriscd.io/sync-wave: \"-1\"\n",
            ),
            ("configmap.yaml", CONFIGMAP),
            ("deployment.yaml", DEPLOYMENT),
        ]);
        let app = fixture.app(".");

        // Pass 1: wave -1 only.
        let first = fixture.pipeline.apply(&app).await.expect("wave -1");
        assert_eq!(
            fixture.cluster.applies(),
            vec!["batch/Job/payments/smoke".to_owned()],
            "wave 0 must not be applied before wave -1 is Healthy"
        );
        let state = first.operation_state.clone().expect("operation state");
        assert_eq!(state.sync_phase, Some(SyncPhase::Sync));
        assert_eq!(state.current_wave, -1);
        assert_eq!(state.revision.as_deref(), Some(sha.as_str()));

        // Pass 2: wave -1 converged -> wave 0. The fake API server persists the writes, and the
        // migration Job reports `Complete` (a `Progressing` Job keeps its wave open on purpose).
        fixture.cluster.seed_applied();
        fixture.cluster.complete_job("smoke");
        let mut second_app = app.clone();
        second_app.status = Some(ApplicationStatus {
            operation_state: Some(state),
            ..app.status.clone().unwrap_or_default()
        });
        let second = fixture.pipeline.apply(&second_app).await.expect("wave 0");
        let mut applies = fixture.cluster.applies();
        applies.drain(0..1);
        assert_eq!(
            applies,
            vec![CONFIGMAP_KEY.to_owned(), DEPLOYMENT_KEY.to_owned()],
            "wave 0 applies its own resources in tier order"
        );
        let state = second.operation_state.clone().expect("state");
        assert_eq!(state.current_wave, 0);
        assert!(second.reason == REASON_SYNC_IN_PROGRESS);

        // Pass 3: the rollout converged -> PostSync (one step per pass; the machine never skips a
        // phase, so `Succeeded` is reached on the following pass).
        fixture.cluster.seed_applied();
        fixture.cluster.complete_job("smoke");
        fixture.cluster.make_deployment_ready("api", 1);
        let mut third_app = app.clone();
        third_app.status = Some(ApplicationStatus {
            operation_state: Some(state),
            ..app.status.clone().unwrap_or_default()
        });
        let third = fixture.pipeline.apply(&third_app).await.expect("post sync");
        assert_eq!(
            third.operation_state.as_ref().map(|state| state.sync_phase),
            Some(Some(SyncPhase::PostSync)),
            "every wave is Healthy, so the operation moved to its cleanup phase"
        );
        assert_eq!(third.reason, REASON_SYNC_IN_PROGRESS);
        let state = third.operation_state.clone().expect("state");

        // Pass 4: PostSync has nothing to run -> Succeeded, and the deployment is recorded.
        let mut fourth_app = app.clone();
        fourth_app.status = Some(ApplicationStatus {
            operation_state: Some(state),
            ..app.status.clone().unwrap_or_default()
        });
        let fourth = fixture
            .pipeline
            .apply(&fourth_app)
            .await
            .expect("succeeded");
        let state = fourth.operation_state.clone().expect("state");
        assert_eq!(state.phase, OperationPhase::Succeeded);
        assert_eq!(state.sync_phase, Some(SyncPhase::Succeeded));
        // A finished operation falls back to the drift-detection interval, not the 5 s wave one.
        assert_settled_requeue(fourth.requeue, u64::from(DEFAULT_REQUEUE_AFTER_SECONDS));
        assert_eq!(
            fourth.reason, REASON_SYNC_SUCCEEDED,
            "the last wave completes the sync: {}",
            fourth.message
        );
        let history = fourth.history.clone().expect("history");
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].id, 1);
        assert_eq!(history[0].revision, state.revision);

        // Pass 5: the operation is terminal and the cluster converged -> zero mutation.
        let mut fifth_app = app.clone();
        fifth_app.status = Some(ApplicationStatus {
            operation_state: Some(state),
            history,
            // The `lastSynced*` markers the succeeded pass wrote: without them the gate would see a
            // commit it has "never synced" and start a new operation on every pass.
            sync: fourth.sync.clone(),
            ..app.status.clone().unwrap_or_default()
        });
        let before = fixture.cluster.applies().len();
        let fifth = fixture.pipeline.apply(&fifth_app).await.expect("settled");

        assert_eq!(
            fixture.cluster.applies().len(),
            before,
            "a settled application issues no mutating apply"
        );
        assert!(
            fifth.history.is_none(),
            "re-running does not duplicate history"
        );
    }

    /// **Finding M3:** mid-rollout, the resources of a wave the operation has not dispatched yet do
    /// not exist *by design*, so they are reported `Progressing` (scheduled) — never `Missing`,
    /// which would describe a perfectly healthy rollout as broken between every pair of waves.
    #[tokio::test]
    async fn resources_of_a_wave_the_operation_has_not_reached_are_progressing_not_missing() {
        let fixture = fixture(FakeCluster::default().with_namespace("payments"));
        fixture.commit(&[
            (
                "migration.yaml",
                "apiVersion: batch/v1\nkind: Job\nmetadata:\n  name: smoke\n  annotations:\n    ferriscd.io/sync-wave: \"-1\"\n",
            ),
            ("configmap.yaml", CONFIGMAP),
            ("deployment.yaml", DEPLOYMENT),
        ]);
        let app = fixture.app(".");

        // Pass 1 dispatches wave -1 only, so wave 0 has deliberately not been created.
        let outcome = fixture.pipeline.apply(&app).await.expect("wave -1");
        assert_eq!(
            fixture.cluster.applies(),
            vec!["batch/Job/payments/smoke".to_owned()],
            "wave 0 must not be applied before wave -1 is Healthy"
        );
        assert_eq!(
            outcome.health.as_ref().map(|health| health.status),
            Some(HealthStatus::Progressing),
            "a rollout in flight is Progressing, never Missing: {:?}",
            outcome
                .health
                .as_ref()
                .and_then(|health| health.message.clone())
        );
        let resources = outcome.resources.expect("per-resource health");
        assert_eq!(resources.len(), 3);
        for resource in &resources {
            assert_eq!(
                resource.health,
                HealthStatus::Progressing,
                "{} must be scheduled, not Missing: {}",
                resource.key,
                resource.message
            );
        }
        let wave_zero = resources
            .iter()
            .find(|resource| resource.key == CONFIGMAP_KEY)
            .expect("the wave 0 ConfigMap is part of this pass's assessment");
        assert!(
            wave_zero.message.contains("scheduled"),
            "a scheduled resource must say why it is not here yet: {}",
            wave_zero.message
        );

        // Once wave 0 has been dispatched, nothing is scheduled any more: a resource that is still
        // absent then is genuinely `Missing`.
        fixture.cluster.seed_applied();
        fixture.cluster.complete_job("smoke");
        let mut second_app = app.clone();
        second_app.status = Some(ApplicationStatus {
            operation_state: outcome.operation_state,
            ..ApplicationStatus::default()
        });
        let second = fixture.pipeline.apply(&second_app).await.expect("wave 0");
        let second_resources = second.resources.expect("per-resource health");
        assert!(
            second_resources
                .iter()
                .all(|resource| !resource.message.contains("scheduled")),
            "no resource of the last dispatched wave is scheduled: {second_resources:?}"
        );
    }

    /// **Finding H1:** the persisted operation is on a wave the new commit no longer has. The pass
    /// must not trip `StepHealth::wave`'s debug assertion; it restarts the operation at `PreSync`
    /// for the new revision.
    #[tokio::test]
    async fn a_commit_that_removes_the_current_wave_restarts_at_pre_sync() {
        let fixture = fixture(FakeCluster::default().with_namespace("payments"));
        fixture.commit(&[
            (
                "migration.yaml",
                "apiVersion: batch/v1\nkind: Job\nmetadata:\n  name: smoke\n  annotations:\n    ferriscd.io/sync-wave: \"-1\"\n",
            ),
            ("configmap.yaml", CONFIGMAP),
        ]);
        let app = fixture.app(".");
        let first = fixture.pipeline.apply(&app).await.expect("wave -1");
        let state = first.operation_state.clone().expect("operation state");
        assert_eq!(state.current_wave, -1);
        assert_eq!(state.sync_phase, Some(SyncPhase::Sync));

        // The next commit deletes wave -1 entirely: `FakeGitClient` commits replace the tree.
        let new_sha = fixture.commit(&[("configmap.yaml", CONFIGMAP_WITH_DATA)]);
        let mut second_app = app.clone();
        second_app.status = Some(ApplicationStatus {
            operation_state: Some(state),
            ..ApplicationStatus::default()
        });

        let second = fixture
            .pipeline
            .apply(&second_app)
            .await
            .expect("a vanished wave is not an error");
        let state = second.operation_state.expect("state");
        assert_eq!(
            state.sync_phase,
            Some(SyncPhase::PreSync),
            "the operation restarts for the new revision instead of judging a wave that is gone"
        );
        assert_eq!(state.current_wave, 0);
        assert_eq!(state.revision.as_deref(), Some(new_sha.as_str()));
        assert!(
            state
                .message
                .as_deref()
                .is_some_and(|message| message.contains("revision changed")),
            "{:?}",
            state.message
        );
        assert!(
            fixture.cluster.applies().len() == 1,
            "the restart pass applies nothing new: {:?}",
            fixture.cluster.applies()
        );
    }

    /// **Finding M4:** a wave pass that fails with a *retryable* API error must persist the hook
    /// records it created, or the retry creates a second `generateName` `Job` — a second migration.
    #[tokio::test]
    async fn a_retryable_wave_failure_persists_the_hook_records_it_created() {
        let fixture = fixture(
            FakeCluster::default()
                .with_namespace("payments")
                .fail_apply_retryably(DEPLOYMENT_KEY),
        );
        fixture.commit(&[
            ("hook.yaml", PRE_SYNC_HOOK),
            ("configmap.yaml", CONFIGMAP),
            ("deployment.yaml", DEPLOYMENT),
        ]);
        let app = fixture.app(".");

        // Pass 1: the PreSync hook is created and tracked.
        let first = fixture.pipeline.apply(&app).await.expect("the hook pass");
        assert_eq!(fixture.cluster.creates(), vec!["migrate-abcde".to_owned()]);
        let state = first.operation_state.clone().expect("operation state");
        assert_eq!(state.active_hooks.len(), 1);

        // Pass 2: the hook completed, wave 0 is dispatched, the Deployment fails with a `500`.
        fixture.cluster.complete_job("migrate-abcde");
        let mut second_app = app.clone();
        second_app.status = Some(ApplicationStatus {
            operation_state: Some(state),
            ..ApplicationStatus::default()
        });
        let err = fixture
            .pipeline
            .apply(&second_app)
            .await
            .expect_err("the wave apply fails");
        assert_eq!(
            err.failure_class(),
            crate::FailureClass::Retryable,
            "a 500 is retryable, so the failure must be a PartialSync: {err:?}"
        );
        assert!(matches!(err, ReconcileError::PartialSync { .. }), "{err:?}");

        // The failure carries the operation state, hook record included.
        let operation = err
            .partial_operation()
            .expect("a retryable wave failure must carry its operation state")
            .clone();
        assert_eq!(operation.sync_phase, Some(SyncPhase::Sync));
        assert_eq!(operation.current_wave, 0);
        assert_eq!(operation.active_hooks.len(), 1);
        assert_eq!(operation.active_hooks[0].generated_name, "migrate-abcde");
        assert_eq!(
            operation.active_hooks[0].health,
            HealthStatus::Healthy,
            "the record is refreshed to what the pass observed"
        );

        // Pass 3: the retry resumes from that persisted state and never re-runs the migration.
        let mut third_app = app.clone();
        third_app.status = Some(ApplicationStatus {
            operation_state: Some(operation),
            ..ApplicationStatus::default()
        });
        let _ = fixture.pipeline.apply(&third_app).await;
        assert_eq!(
            fixture.cluster.creates(),
            vec!["migrate-abcde".to_owned()],
            "a retry must observe the created hook, never create a second Job"
        );
    }

    /// **Finding H-NEW:** a hook step that fails on the *second* hook must still hand the hooks it
    /// already created to `apply_once` (`PartialSync.operation`), or the retry sees them untracked
    /// and creates a second `generateName` `Job` — a second database migration.
    #[tokio::test]
    async fn a_failing_hook_create_persists_the_hooks_created_before_it() {
        let fixture = fixture(
            FakeCluster::default()
                .with_namespace("payments")
                .fail_create_retryably("migrate-"),
        );
        fixture.commit(&[
            ("seed-hook.yaml", SEED_PRE_SYNC_HOOK),
            ("hook.yaml", PRE_SYNC_HOOK),
            ("configmap.yaml", CONFIGMAP),
        ]);
        let app = fixture.app(".");

        // Pass 1: `seed-` (wave -1) is created, the create of `migrate-` (wave 0) answers `500`.
        let err = fixture
            .pipeline
            .apply(&app)
            .await
            .expect_err("the second hook create fails");
        assert_eq!(
            err.failure_class(),
            crate::FailureClass::Retryable,
            "a 500 is retryable, so the failure must be a PartialSync: {err:?}"
        );
        assert!(matches!(err, ReconcileError::PartialSync { .. }), "{err:?}");
        assert_eq!(
            fixture.cluster.creates(),
            vec!["seed-abcde".to_owned()],
            "the first hook really was created before the failure"
        );

        // The failure carries the record of the hook that already exists.
        let operation = err
            .partial_operation()
            .expect("a failing hook step must carry the state it reached")
            .clone();
        assert_eq!(operation.sync_phase, Some(SyncPhase::PreSync));
        assert_eq!(operation.active_hooks.len(), 1);
        assert_eq!(operation.active_hooks[0].generated_name, "seed-abcde");
        assert_eq!(
            operation.active_hooks[0].phase,
            SyncPhase::PreSync,
            "the record is what keeps the retry from creating a duplicate"
        );

        // Pass 2: the retry resumes from that state, observes `seed-abcde` and creates only
        // `migrate-abcde`, so the operation performs exactly one create per hook.
        fixture.cluster.complete_job("seed-abcde");
        let mut retry = app.clone();
        retry.status = Some(ApplicationStatus {
            operation_state: Some(operation),
            ..ApplicationStatus::default()
        });
        fixture
            .pipeline
            .apply(&retry)
            .await
            .expect("the retry resumes the operation and succeeds");
        assert_eq!(
            fixture.cluster.creates(),
            vec!["seed-abcde".to_owned(), "migrate-abcde".to_owned()],
            "the retry creates the missing hook once, never a second copy of a tracked one"
        );
    }

    /// **Finding H-A:** a *terminal* hook-create failure (`422`) is a `SyncConflict`, and it must
    /// carry the operation state it reached — marked `Failed`. Dropping it made the next requeue
    /// restart the operation with an empty `activeHooks` list and create a second `seed-*` `Job`
    /// (a second migration). Persisting the `Failed` phase makes
    /// `failed_operation_is_not_retried` hold an unchanged revision instead.
    #[tokio::test]
    async fn a_terminal_hook_create_failure_persists_a_failed_operation_and_is_not_retried() {
        let fixture = fixture(
            FakeCluster::default()
                .with_namespace("payments")
                .fail_create_terminally("migrate-"),
        );
        fixture.commit(&[
            ("seed-hook.yaml", SEED_PRE_SYNC_HOOK),
            ("hook.yaml", PRE_SYNC_HOOK),
            ("configmap.yaml", CONFIGMAP),
        ]);
        let mut app = fixture.app(".");

        // Pass 1 (through the real `apply_once`): `seed-` is created, the create of `migrate-`
        // answers `422`, which is terminal.
        let (err, status) = reconcile_pass(&fixture, &mut app).await;
        let err = err.expect("the second hook create fails");
        assert_eq!(
            err.failure_class(),
            crate::FailureClass::Terminal,
            "a 422 cannot be fixed by retrying: {err:?}"
        );
        assert!(
            matches!(err, ReconcileError::SyncConflict { .. }),
            "{err:?}"
        );
        assert_eq!(
            fixture.cluster.creates(),
            vec!["seed-abcde".to_owned()],
            "the first hook really was created before the failure"
        );

        // The failure carries the state, `Failed`, with the record of the hook that exists.
        let operation = err
            .partial_operation()
            .expect("a terminal hook failure must carry the state it reached")
            .clone();
        assert_eq!(operation.phase, OperationPhase::Failed);
        assert_eq!(operation.sync_phase, Some(SyncPhase::PreSync));
        assert_eq!(operation.active_hooks.len(), 1);
        assert_eq!(operation.active_hooks[0].generated_name, "seed-abcde");
        assert!(
            operation.finished_at.is_some(),
            "a terminal failure stamps the end of the operation"
        );
        assert!(
            operation
                .message
                .as_deref()
                .is_some_and(|message| message.contains("immutable")),
            "the failure reason reaches status.operationState.message: {:?}",
            operation.message
        );

        // `apply_once` persisted it, so the next pass sees the terminal operation.
        let status = status.expect("the failure path must still patch /status");
        assert!(!status.is_ready());
        let persisted = status
            .operation_state
            .clone()
            .expect("a terminal wave failure must persist its operation state");
        assert_eq!(persisted.phase, OperationPhase::Failed);
        assert_eq!(persisted.active_hooks.len(), 1);

        // Pass 2: the same revision does not restart the failed operation, so nothing is created
        // again — in particular no second `seed-*` migration `Job`.
        let outcome = fixture
            .pipeline
            .apply(&app)
            .await
            .expect("a terminally failed operation is reported, not retried as an error");
        assert_eq!(
            fixture.cluster.creates(),
            vec!["seed-abcde".to_owned()],
            "a failed operation must never re-run a generateName hook: {:?}",
            fixture.cluster.creates()
        );
        assert_eq!(
            outcome.operation_state.as_ref().map(|state| state.phase),
            Some(OperationPhase::Failed),
            "the operation stays terminally failed"
        );
    }

    /// **Finding H-A:** a discovery-refresh failure *after* a CRD wave (`T10.2`'s boundary guard)
    /// must not drop what the pass reached: the wave that was just applied stays in the carried
    /// inventory and the hook records stay in the carried operation state.
    #[tokio::test]
    async fn a_wave_boundary_discovery_failure_keeps_the_inventory_and_the_hook_records() {
        // A CRD plus a `PreSync` hook in one commit: the hook has to be created and tracked before
        // the CRD wave is dispatched.
        let crd_wave = "apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\nmetadata:\n  name: widgets.example.com\n  annotations:\n    ferriscd.io/sync-wave: \"-1\"\nspec:\n  group: example.com\n  scope: Namespaced\n  names:\n    kind: Widget\n    plural: widgets\n  versions:\n    - name: v1\n      served: true\n      storage: true\n";
        let fixture = fixture(FakeCluster::default().with_namespace("payments"));
        fixture.commit(&[
            ("hook.yaml", PRE_SYNC_HOOK),
            ("crd.yaml", crd_wave),
            ("configmap.yaml", CONFIGMAP),
        ]);
        let app = fixture.app(".");

        // Pass 1: the PreSync hook is created and tracked; no wave is dispatched yet.
        let first = fixture.pipeline.apply(&app).await.expect("the hook pass");
        let state = first.operation_state.clone().expect("operation state");
        assert_eq!(state.active_hooks.len(), 1);
        assert!(
            fixture.cluster.applies().is_empty(),
            "a `Progressing` PreSync hook keeps the waves closed: {:?}",
            fixture.cluster.applies()
        );

        // Pass 2 dispatches the CRD wave. Discovery is served for the two refreshes of the pass
        // itself (`prepare`'s and the executor's post-CRD one) and fails at the wave boundary.
        fixture.discovery.fail_refresh_after(2);
        fixture.cluster.complete_job("migrate-abcde");
        let mut second_app = app.clone();
        second_app.status = Some(ApplicationStatus {
            operation_state: Some(state),
            ..ApplicationStatus::default()
        });

        let err = fixture
            .pipeline
            .apply(&second_app)
            .await
            .expect_err("the wave-boundary refresh fails");
        assert_eq!(
            err.failure_class(),
            crate::FailureClass::Retryable,
            "an unavailable API server is retryable, so the pass must be a PartialSync: {err:?}"
        );
        assert!(matches!(err, ReconcileError::PartialSync { .. }), "{err:?}");

        // The wave that was applied stays confirmed: a create that succeeded must never become an
        // untracked orphan (finding C1) just because the refresh after it failed.
        let (inventory, revision) = err
            .partial_status()
            .expect("a partial sync must report the inventory it already owns");
        assert!(
            inventory
                .keys()
                .any(|key| key.kind == scope::CRD_KIND && key.name == "widgets.example.com"),
            "the CRD of the wave that was just applied must stay tracked: {:?}",
            inventory.keys().collect::<Vec<_>>()
        );
        assert!(revision.is_some());

        // ...and so does the operation state, hook record included.
        let operation = err
            .partial_operation()
            .expect("a wave-boundary failure must carry the state it reached");
        assert_eq!(operation.sync_phase, Some(SyncPhase::Sync));
        assert_eq!(operation.current_wave, -1);
        assert_eq!(operation.active_hooks.len(), 1);
        assert_eq!(operation.active_hooks[0].generated_name, "migrate-abcde");
        assert_eq!(
            operation.active_hooks[0].health,
            HealthStatus::Healthy,
            "the record is refreshed to what the pass observed"
        );
    }

    /// **Finding M5:** a `Failed` operation is not restarted by a plain requeue — that would
    /// re-run `PreSync`/`SyncFail` hooks (and, for a `generateName` hook, start a second migration).
    /// Only a new revision or an explicit manual operation starts a new operation.
    #[tokio::test]
    async fn a_failed_operation_is_not_restarted_without_a_new_revision_or_a_manual_operation() {
        let fixture = fixture(FakeCluster::default().with_namespace("payments"));
        fixture.commit(&[("hook.yaml", PRE_SYNC_HOOK), ("configmap.yaml", CONFIGMAP)]);
        let app = fixture.app(".");

        // Pass 1: the PreSync hook is created.
        let first = fixture.pipeline.apply(&app).await.expect("the hook pass");
        assert_eq!(fixture.cluster.creates().len(), 1);
        let mut state = first.operation_state.clone().expect("state");

        // Pass 2: the migration failed -> `SyncFail`.
        fixture.cluster.fail_job("migrate-abcde");
        let mut second_app = app.clone();
        second_app.status = Some(ApplicationStatus {
            operation_state: Some(state),
            ..ApplicationStatus::default()
        });
        let second = fixture
            .pipeline
            .apply(&second_app)
            .await
            .expect("sync fail");
        assert_eq!(
            second
                .operation_state
                .as_ref()
                .map(|state| state.sync_phase),
            Some(Some(SyncPhase::SyncFail))
        );
        state = second.operation_state.clone().expect("state");

        // Pass 3: a `SyncFail` phase without hooks is over -> terminal `Failed`.
        let mut third_app = app.clone();
        third_app.status = Some(ApplicationStatus {
            operation_state: Some(state),
            ..ApplicationStatus::default()
        });
        let third = fixture.pipeline.apply(&third_app).await.expect("failed");
        let failed = third.operation_state.clone().expect("state");
        assert_eq!(failed.phase, OperationPhase::Failed);
        assert_eq!(
            fixture.cluster.creates().len(),
            1,
            "the failed PreSync hook is never created again by the failure path itself"
        );

        // Passes 4 and 5: repeated requeues of the same, unchanged commit change nothing.
        for pass in 0..2 {
            let mut requeue = app.clone();
            requeue.status = Some(ApplicationStatus {
                operation_state: Some(failed.clone()),
                ..ApplicationStatus::default()
            });
            let outcome = fixture
                .pipeline
                .apply(&requeue)
                .await
                .unwrap_or_else(|err| panic!("pass {pass} must not fail: {err}"));
            assert_eq!(
                outcome.operation_state.as_ref().map(|state| state.phase),
                Some(OperationPhase::Failed),
                "pass {pass}: the operation stays terminally failed"
            );
            assert_eq!(
                fixture.cluster.creates().len(),
                1,
                "pass {pass}: a requeue must not re-run PreSync/SyncFail hooks"
            );
        }

        // A new revision is a new sync: it starts a fresh operation at PreSync.
        fixture.commit(&[
            ("hook.yaml", PRE_SYNC_HOOK),
            ("configmap.yaml", CONFIGMAP_WITH_DATA),
        ]);
        let mut new_revision = app.clone();
        new_revision.status = Some(ApplicationStatus {
            operation_state: Some(failed.clone()),
            ..ApplicationStatus::default()
        });
        let restarted = fixture
            .pipeline
            .apply(&new_revision)
            .await
            .expect("a new revision restarts the operation");
        assert_eq!(
            restarted
                .operation_state
                .as_ref()
                .map(|state| state.sync_phase),
            Some(Some(SyncPhase::PreSync))
        );
        assert_eq!(
            fixture.cluster.creates().len(),
            2,
            "the new commit runs its own PreSync hook"
        );

        // ...and so is an explicit manual operation on the same commit.
        let mut manual = app.clone();
        manual.metadata.annotations = Some(BTreeMap::from([(
            annotations::OPERATION.to_owned(),
            r#"{"sync":{}}"#.to_owned(),
        )]));
        manual.status = Some(ApplicationStatus {
            operation_state: Some(failed),
            ..ApplicationStatus::default()
        });
        let manual_outcome = fixture
            .pipeline
            .apply(&manual)
            .await
            .expect("a manual operation restarts the operation");
        assert_eq!(
            manual_outcome
                .operation_state
                .as_ref()
                .map(|state| state.sync_phase),
            Some(Some(SyncPhase::PreSync)),
            "an explicit ferriscd.io/operation is the escape hatch from a failed operation"
        );
        assert_eq!(fixture.cluster.creates().len(), 3);
    }

    /// A pass that *finishes* an operation must claim `Synced` even when the diff gate would now
    /// skip: the rollout has nothing left to apply, so the gate says `Skip`, but the sync is over.
    /// Re-gating on `decision.is_execute()` would leave `lastSynced*` unset (making `selfHeal:
    /// false` re-execute forever) and report `SyncSkipped` for a completed sync.
    #[tokio::test]
    async fn a_finished_operation_claims_synced_even_when_the_gate_would_skip() {
        use ferriscd_crd::status::OperationState;

        let fixture = fixture(FakeCluster::default().with_namespace("payments"));
        let sha = fixture.commit(&[
            (
                "migration.yaml",
                "apiVersion: batch/v1\nkind: Job\nmetadata:\n  name: smoke\n  annotations:\n    ferriscd.io/sync-wave: \"-1\"\n",
            ),
            ("configmap.yaml", CONFIGMAP),
        ]);
        let mut app = fixture.app(".");
        // Manual-only: `should_sync` returns `Skip(AutomatedDisabled)` no matter what drifts, which
        // is exactly the "the gate would skip" case.
        app.spec.sync_policy = None;
        // ... and an operation that is one step away from finishing.
        app.status = Some(ApplicationStatus {
            operation_state: Some(OperationState {
                phase: OperationPhase::Running,
                sync_phase: Some(SyncPhase::PostSync),
                current_wave: 0,
                // `now`, not a fixture timestamp: the operation timeout is measured from
                // `startedAt`, so a hard-coded date would put this operation a day past its
                // deadline.
                phase_started_at: Some(now()),
                revision: Some(sha.clone()),
                active_hooks: Vec::new(),
                metric_gate: None,
                message: None,
                started_at: now(),
                finished_at: None,
            }),
            ..ApplicationStatus::default()
        });

        let outcome = fixture.pipeline.apply(&app).await.expect("the last step");
        assert_eq!(
            outcome.operation_state.as_ref().map(|state| state.phase),
            Some(OperationPhase::Succeeded)
        );
        assert_eq!(
            outcome.reason, REASON_SYNC_SUCCEEDED,
            "a completed operation is a sync, even on a pass the gate would skip: {}",
            outcome.message
        );
        let sync = outcome.sync.clone().expect("sync state");
        assert_eq!(sync.status, SyncStatus::Synced);
        assert_eq!(
            sync.last_synced_revision.as_deref(),
            Some(sha.as_str()),
            "the sync markers prove the commit was deployed"
        );
        assert!(sync.last_synced_spec_hash.is_some());
        assert_eq!(outcome.history.map(|history| history.len()), Some(1));
        assert!(
            fixture.cluster.applies().is_empty(),
            "nothing was left to apply"
        );
    }

    /// `T10.2` trap guard: a wave that carries a `CustomResourceDefinition` refreshes discovery
    /// before the next wave, so the custom resource of wave 0 resolves in the same operation.
    #[tokio::test]
    async fn a_crd_in_a_wave_refreshes_discovery_before_the_next_wave() {
        let fixture = fixture(FakeCluster::default().with_namespace("payments"));
        let crd = "apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\nmetadata:\n  name: widgets.example.com\n  annotations:\n    ferriscd.io/sync-wave: \"-1\"\nspec:\n  group: example.com\n  scope: Namespaced\n  names:\n    kind: Widget\n    plural: widgets\n  versions:\n    - name: v1\n      served: true\n      storage: true\n";
        let widget = "apiVersion: example.com/v1\nkind: Widget\nmetadata:\n  name: one\n";
        fixture.commit(&[("crd.yaml", crd), ("widget.yaml", widget)]);
        let app = fixture.app(".");

        let fetches_before = fixture.discovery.fetches();
        let first = fixture.pipeline.apply(&app).await.expect("the CRD wave");
        assert_eq!(
            fixture.cluster.applies(),
            vec!["apiextensions.k8s.io/CustomResourceDefinition//widgets.example.com".to_owned()]
        );
        let fetches_after_first = fixture.discovery.fetches();
        let state = first.operation_state.clone().expect("state");
        assert_eq!(state.current_wave, -1);
        // Four refreshes in the pass that applies the CRD wave, each with a different job:
        //   1. rendering      — the Phase 11 pipeline needs a fresh `kube_version` before it
        //                       renders (T11.1/T11.4);
        //   2. `prepare`      — the bundle declares a CRD, so the snapshot is refreshed up front;
        //   3. the executor   — a CRD applied *inside* a wave must serve its kind immediately
        //                       (`T08.3`, trap T6), so the CR of the same wave can be resolved;
        //   4. the wave runner — the boundary guard (`T10.2`), which is what makes the *next* wave
        //                       resolvable and is the one this test names.
        // Removing (4) makes this number 3.
        assert_eq!(
            fetches_after_first - fetches_before,
            4,
            "the CRD wave must refresh discovery on top of the render, per-pass and executor refreshes"
        );

        // The fake API server persists an applied CRD *with* its `Established` status, so the wave is
        // healthy on the next pass without `seed_applied` (which would re-insert the status-less
        // desired body).
        let mut second_app = app.clone();
        second_app.status = Some(ApplicationStatus {
            operation_state: Some(state),
            ..app.status.clone().unwrap_or_default()
        });
        let _ = fixture
            .pipeline
            .apply(&second_app)
            .await
            .expect("the CR wave");
        assert!(
            fixture
                .cluster
                .applies()
                .contains(&"example.com/Widget/payments/one".to_owned()),
            "the CR of wave 0 must be applied, got {:?}",
            fixture.cluster.applies()
        );
        assert_eq!(
            fixture.discovery.fetches() - fetches_after_first,
            1,
            "a wave without a CRD needs only the per-pass refresh"
        );
    }

    // ---------------------------------------------------------------------
    // T10.5 — bounded history and GitOps-safe rollback
    // ---------------------------------------------------------------------

    /// Runs `count` successful single-pass syncs, each on a fresh commit, and returns
    /// `(application, sha)` pairs so a test can thread `/status` forward by hand.
    async fn synced_commits(fixture: &Fixture, contents: &[&str]) -> (Application, Vec<String>) {
        let mut app = fixture.app(".");
        let mut shas = Vec::new();
        for (index, content) in contents.iter().enumerate() {
            let sha = fixture.commit(&[(format!("configmap-{index}.yaml").as_str(), content)]);
            let outcome = fixture.pipeline.apply(&app).await.expect("a clean sync");
            let mut status = app.status.clone().unwrap_or_default();
            status.operation_state = outcome.operation_state.clone();
            status.history = outcome.history.clone().unwrap_or(status.history);
            if let Some(sync) = outcome.sync.clone() {
                status.sync = Some(sync);
            }
            status.inventory = outcome
                .inventory
                .clone()
                .map(|inventory| ferriscd_engine::inventory::to_status_entries(&inventory))
                .unwrap_or(status.inventory);
            app.status = Some(status);
            shas.push(sha);
        }
        (app, shas)
    }

    /// `T10.5`: a rollback re-deploys the historical commit, disables automation, warns the
    /// operator, consumes the request, and then **stays** on the pinned commit across requeues.
    #[tokio::test]
    async fn a_rollback_pins_the_historical_commit_and_disables_automation() {
        let fixture = fixture(FakeCluster::default().with_namespace("payments"));
        let (mut app, shas) = synced_commits(
            &fixture,
            &[
                "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: settings\ndata:\n  version: v1\n",
                "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: settings\ndata:\n  version: v2\n",
            ],
        )
        .await;
        assert_eq!(shas.len(), 2);
        let history = app.status.as_ref().expect("status").history.clone();
        assert_eq!(history.len(), 2, "each commit is recorded once");
        assert_eq!(history[0].revision.as_deref(), Some(shas[1].as_str()));
        assert_eq!(history[1].id, 1);
        assert_eq!(history[1].revision.as_deref(), Some(shas[0].as_str()));

        // The operator asks for history id 1 (commit v1).
        app.annotations_mut().insert(
            annotations::OPERATION.to_owned(),
            "{\"rollback\":{\"id\":1}}".to_owned(),
        );
        let before = fixture.cluster.applies().len();
        let outcome = fixture
            .pipeline
            .apply(&app)
            .await
            .expect("the rollback pass");

        // 1. The pass rendered the *pinned* commit, not HEAD.
        let sync = outcome.sync.clone().expect("sync state");
        assert_eq!(
            sync.revision.as_deref(),
            Some(shas[0].as_str()),
            "a rollback applies history entry 1, never HEAD"
        );
        fixture.cluster.seed_applied();
        assert_eq!(
            fixture
                .cluster
                .live_pointer(CONFIGMAP_KEY, "/data/version")
                .as_deref(),
            Some("v1"),
            "the historical manifest is what reached the cluster: {:?}",
            fixture.cluster.applies()
        );
        assert!(fixture.cluster.applies().len() > before);

        // 2. Automation was disabled through a narrow spec patch, and the request consumed.
        let patches = fixture.cluster.app_patches();
        assert_eq!(
            patches.len(),
            2,
            "one spec patch, one consume patch: {patches:?}"
        );
        assert_eq!(
            patches[0],
            serde_json::json!({"spec": {"syncPolicy": {"automated": null}}}),
            "only spec.syncPolicy.automated is removed (prune/syncOptions survive)"
        );
        assert_eq!(
            patches[1],
            serde_json::json!({"metadata": {"annotations": {annotations::OPERATION: null}}}),
            "the honoured request is consumed so it cannot re-trigger forever"
        );

        // 3. The operator is told why the app is no longer following Git.
        assert_eq!(outcome.warnings.len(), 1);
        let warning = &outcome.warnings[0];
        assert_eq!(warning.type_, ferriscd_engine::sync::CONDITION_WARNING);
        assert_eq!(
            warning.reason,
            ferriscd_engine::sync::REASON_AUTOMATED_SYNC_DISABLED_BY_ROLLBACK
        );
        assert!(warning.message.contains("re-enable"), "{}", warning.message);
        assert_eq!(warning.status, ferriscd_crd::status::ConditionStatus::True);

        // 4. History records the rollback as a new deployment, idempotently.
        let history = outcome.history.clone().expect("history");
        assert_eq!(history.len(), 3);
        assert_eq!(history[0].id, 3);
        assert_eq!(history[0].revision.as_deref(), Some(shas[0].as_str()));

        // 5. Stability across requeues: the next passes keep resolving the pinned commit even though
        //    the annotation is gone and `HEAD` moved on.
        let mut parked = app.clone();
        parked.annotations_mut().remove(annotations::OPERATION);
        // Exactly what the rollback patched: automation is gone, nothing else changed.
        parked.spec.sync_policy = None;
        let mut status = parked.status.clone().unwrap_or_default();
        status.operation_state = outcome.operation_state.clone();
        status.history = history;
        status.conditions = outcome.warnings.clone();
        parked.status = Some(status);

        let applies_before = fixture.cluster.applies().len();
        for pass in 0..3 {
            let outcome = fixture
                .pipeline
                .apply(&parked)
                .await
                .expect("a parked rollback is not an error");
            assert_eq!(
                outcome.sync.as_ref().and_then(|sync| sync.revision.clone()),
                Some(shas[0].to_owned()),
                "pass {pass}: the pinned revision must not flip back to HEAD"
            );
            assert_eq!(
                outcome.reason, REASON_SYNC_SKIPPED,
                "pass {pass}: automation is off, so nothing is applied"
            );
            assert!(outcome.history.is_none(), "no new deployment to record");
            // Mirror `apply_outcome_status`: a field the pass did not report is left untouched, so
            // the terminal operation (and therefore the pinned revision) survives a skipped pass.
            let previous = parked.status.clone().unwrap_or_default();
            parked.status = Some(ApplicationStatus {
                operation_state: outcome
                    .operation_state
                    .clone()
                    .or(previous.operation_state.clone()),
                sync: outcome.sync.clone().or(previous.sync.clone()),
                ..previous
            });
        }
        assert_eq!(
            fixture.cluster.applies().len(),
            applies_before,
            "a parked rollback issues no mutating apply"
        );
        assert!(
            fixture.cluster.app_patches().len() == 2,
            "the spec is not patched again once it is manual-only"
        );
    }

    /// Re-enabling automation clears the warning and lets `HEAD` win again (finding M-4).
    #[tokio::test]
    async fn re_enabling_automation_clears_the_rollback_warning() {
        let mut status = ApplicationStatus::default();
        status.set_condition(ferriscd_crd::status::Condition::new(
            ferriscd_engine::sync::CONDITION_WARNING,
            ferriscd_crd::status::ConditionStatus::True,
            ferriscd_engine::sync::REASON_AUTOMATED_SYNC_DISABLED_BY_ROLLBACK,
            "rollback disabled automation",
            at("2026-11-24T12:00:00Z"),
        ));
        status.set_condition(ferriscd_crd::status::Condition::ready(
            ferriscd_crd::status::ConditionStatus::True,
            ferriscd_crd::status::CONDITION_READY,
            "ready",
            at("2026-11-24T12:00:00Z"),
        ));
        assert_eq!(status.conditions.len(), 2);

        let mut app = application("https://example.com/repo.git", ".", "payments");
        // Manual-only, exactly as a rollback leaves it: the warning stands, because the rollback is
        // still what pins the revision to the historical commit.
        app.spec.sync_policy = None;
        assert!(
            !ferriscd_engine::sync::clear_rollback_warning_if_automation_reenabled(
                &app.spec,
                &mut status
            )
        );
        assert_eq!(status.conditions.len(), 2);

        app.spec.sync_policy = Some(self_heal_policy());
        assert!(
            ferriscd_engine::sync::clear_rollback_warning_if_automation_reenabled(
                &app.spec,
                &mut status
            )
        );
        assert_eq!(status.conditions.len(), 1);
        assert!(
            status
                .condition(ferriscd_engine::sync::CONDITION_WARNING)
                .is_none(),
            "the stale warning is gone"
        );
        assert!(
            status
                .condition(ferriscd_crd::status::CONDITION_READY)
                .is_some(),
            "the Ready condition is untouched"
        );

        // The same clearing happens on a real pass (`apply_once` drives it), so an operator who
        // re-enables automation never has to delete the warning by hand.
        let fixture = fixture(FakeCluster::default().with_namespace("payments"));
        fixture.commit(&[("configmap.yaml", CONFIGMAP)]);
        let app_with_warning = {
            let mut app = fixture.app(".");
            app.status = Some(status);
            app
        };
        let writer = RecordingStatus::default();
        let _ = apply_once(&app_with_warning, &fixture.pipeline, &writer).await;
        let written = writer.last().expect("the pass writes the status");
        assert!(
            written.conditions.iter().all(|condition| condition.reason
                != ferriscd_engine::sync::REASON_AUTOMATED_SYNC_DISABLED_BY_ROLLBACK),
            "automation is on, so the rollback warning must not survive the pass: {:?}",
            written.conditions
        );
    }

    /// A rollback to a history id that does not exist is terminal: guessing would redeploy the
    /// wrong commit, and retrying can never succeed.
    #[tokio::test]
    async fn an_unknown_rollback_id_is_terminal_and_mutates_nothing() {
        let fixture = fixture(FakeCluster::default().with_namespace("payments"));
        fixture.commit(&[("configmap.yaml", CONFIGMAP)]);
        let mut app = fixture.app(".");
        app.annotations_mut().insert(
            annotations::OPERATION.to_owned(),
            "{\"rollback\":{\"id\":7}}".to_owned(),
        );

        let err = fixture
            .pipeline
            .apply(&app)
            .await
            .expect_err("an unknown history id cannot be rolled back to");
        assert_eq!(err.failure_class(), crate::FailureClass::Terminal);
        assert!(
            err.to_string()
                .contains("no status.history entry with id 7"),
            "{err}"
        );
        assert!(fixture.cluster.applies().is_empty());
        assert!(fixture.cluster.app_patches().is_empty());
    }

    /// `{"sync":{...}}` (and any other non-rollback operation) stays a manual sync request — and a
    /// settled one consumes its own annotation, never touching `spec` (finding `P14-C1`).
    #[tokio::test]
    async fn a_non_rollback_operation_annotation_is_a_manual_sync() {
        let fixture = fixture(FakeCluster::default().with_namespace("payments"));
        fixture.commit(&[("configmap.yaml", CONFIGMAP)]);
        let mut app = fixture.app(".");
        // A manual-only application: without the annotation the gate would skip.
        app.spec.sync_policy = None;
        app.annotations_mut().insert(
            annotations::OPERATION.to_owned(),
            "{\"sync\":{}}".to_owned(),
        );

        let outcome = fixture.pipeline.apply(&app).await.expect("a manual sync");
        assert_eq!(
            fixture.cluster.applies(),
            vec![CONFIGMAP_KEY.to_owned()],
            "a manual operation applies the desired set"
        );
        assert!(outcome.warnings.is_empty());
        assert_eq!(
            fixture.cluster.app_patches(),
            vec![serde_json::json!({"metadata": {"annotations": {annotations::OPERATION: null}}})],
            "a manual sync consumes its annotation and never patches the spec"
        );
    }

    /// **Finding `P14-C1`:** a settled manual sync clears its own `ferriscd.io/operation`, so the
    /// manual escape hatch cannot stay switched on. The next pass therefore obeys `automated: None`
    /// again — `Skip(AutomatedDisabled)` — and a later sync/rollback request is not a conflict.
    ///
    /// Non-vacuous: the same application *with* the annotation is asserted to apply (the pass
    /// above), and the second pass is asserted to write no annotation patch of its own.
    #[tokio::test]
    async fn a_settled_manual_sync_consumes_its_annotation_and_the_next_pass_skips() {
        let fixture = fixture(FakeCluster::default().with_namespace("payments"));
        fixture.commit(&[("configmap.yaml", CONFIGMAP)]);
        let mut app = fixture.app(".");
        app.spec.sync_policy = None;
        app.metadata.annotations = Some(operation_annotation());
        assert!(
            manual_operation(&app),
            "the fixture must really carry a pending request"
        );

        let (err, status) = reconcile_pass(&fixture, &mut app).await;
        assert!(err.is_none(), "{err:?}");
        assert_eq!(
            fixture.cluster.applies(),
            vec![CONFIGMAP_KEY.to_owned()],
            "the pending request is honoured once"
        );
        assert_eq!(
            fixture.cluster.app_patches(),
            vec![serde_json::json!({"metadata": {"annotations": {annotations::OPERATION: null}}})],
            "a settled manual sync consumes the annotation: {:#?}",
            fixture.cluster.app_patches()
        );
        assert_eq!(ready(&status).reason, REASON_SYNC_SUCCEEDED);

        // Exactly what the consume patch left behind: no annotation, automation still off.
        app.metadata.annotations = None;
        assert!(!manual_operation(&app));
        let applies_before = fixture.cluster.applies().len();
        let patches_before = fixture.cluster.app_patches().len();
        let (err, status) = reconcile_pass(&fixture, &mut app).await;
        assert!(err.is_none(), "{err:?}");
        let condition = ready(&status);
        assert_eq!(
            condition.reason, REASON_SYNC_SKIPPED,
            "with the request consumed, automated: None decides again: {condition:?}"
        );
        assert!(
            condition.message.contains("automated sync is disabled"),
            "the skip reason must be `AutomatedDisabled`, not a drift-free pass: {}",
            condition.message
        );
        assert_eq!(
            fixture.cluster.applies().len(),
            applies_before,
            "a skipped pass applies nothing"
        );
        assert_eq!(
            fixture.cluster.app_patches().len(),
            patches_before,
            "and it has no annotation left to consume"
        );
    }

    /// The consume is a **settled**-pass event: a pass that fails (here: the destination cluster
    /// refuses the apply) must leave the request in place, or the retried reconcile would silently
    /// turn into a skipped one.
    #[tokio::test]
    async fn an_unsettled_manual_sync_keeps_its_annotation() {
        let fixture = fixture(
            FakeCluster::default()
                .with_namespace("payments")
                .fail_apply_retryably(CONFIGMAP_KEY),
        );
        fixture.commit(&[("configmap.yaml", CONFIGMAP)]);
        let mut app = fixture.app(".");
        app.spec.sync_policy = None;
        app.metadata.annotations = Some(operation_annotation());

        let (err, _) = reconcile_pass(&fixture, &mut app).await;
        assert!(
            matches!(err, Some(ReconcileError::PartialSync { .. })),
            "the retryable failure must surface: {err:?}"
        );
        assert!(
            fixture.cluster.app_patches().is_empty(),
            "a failed pass must not consume the request: {:?}",
            fixture.cluster.app_patches()
        );
        assert!(
            manual_operation(&app),
            "the request is still pending after the failure"
        );
    }

    #[tokio::test]
    async fn a_kind_the_cluster_does_not_serve_fails_terminally() {
        let fixture = fixture(FakeCluster::default().with_namespace("payments"));
        fixture.commit(&[(
            "ingress.yaml",
            "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: web\n",
        )]);
        let app = fixture.app(".");

        let err = fixture
            .pipeline
            .apply(&app)
            .await
            .expect_err("unserved kind");
        assert!(
            matches!(err, ReconcileError::Scope(_)),
            "an unknown scope must fail before any apply: {err}"
        );
        assert!(fixture.cluster.applies().is_empty());
    }

    // ---------------------------------------------------------------------
    // Cleanup
    // ---------------------------------------------------------------------

    #[tokio::test]
    async fn orphan_cleanup_deletes_nothing() {
        let fixture = fixture(FakeCluster::default().with_namespace("payments"));
        let mut app = fixture.app(".");
        app.status = Some(status_with_inventory(&["/ConfigMap/payments/settings"]));

        let outcome = fixture
            .pipeline
            .cleanup(&app, CleanupMode::Orphan)
            .await
            .expect("orphan cleanup");
        assert_eq!(outcome, CleanupOutcome::Completed);
        assert!(fixture.cluster.deletes().is_empty());
    }

    #[tokio::test]
    async fn cascade_cleanup_deletes_only_owned_inventory_entries() {
        let owned = config_map(
            "settings",
            Some("ferriscd-system/payments:/ConfigMap:payments/settings"),
        );
        let foreign = config_map(
            "other",
            Some("ferriscd-system/other:/ConfigMap:payments/other"),
        );
        let fixture = fixture(
            FakeCluster::default()
                .with_namespace("payments")
                .with_object(owned)
                .with_object(foreign),
        );
        let mut app = fixture.app(".");
        app.status = Some(status_with_inventory(&[
            "/ConfigMap/payments/settings",
            "/ConfigMap/payments/other",
        ]));

        let outcome = fixture
            .pipeline
            .cleanup(&app, CleanupMode::Cascade)
            .await
            .expect("cascade cleanup");
        assert_eq!(outcome, CleanupOutcome::Completed);
        assert_eq!(
            fixture.cluster.deletes(),
            vec!["/ConfigMap/payments/settings".to_owned()],
            "only OwnedBySelf entries may be deleted"
        );
    }

    /// **Finding H2(a):** the cascade deletes as the `Application`'s own ServiceAccount, not as
    /// the controller. Reverting the cleanup path to the controller identity empties
    /// [`Fixture::identities`] and fails the last assertion.
    #[tokio::test]
    async fn a_cascade_deletes_as_the_impersonated_service_account() {
        let owned = config_map(
            "settings",
            Some("team-a/payments:/ConfigMap:payments/settings"),
        );
        let fixture = fixture_with_policy(
            FakeCluster::default()
                .with_namespace("payments")
                .with_object(owned),
            FakeProjectSource::default().with_project(tenant_project()),
            tenant_scope(&["team-a"]),
        );
        let mut app = tenant_application(&fixture, "team-a", Some("deployer"));
        app.status = Some(status_with_inventory(&["/ConfigMap/payments/settings"]));

        let outcome = fixture
            .pipeline
            .cleanup(&app, CleanupMode::Cascade)
            .await
            .expect("an authorized tenant cascade");
        assert_eq!(outcome, CleanupOutcome::Completed);
        assert_eq!(
            fixture.cluster.deletes(),
            vec!["/ConfigMap/payments/settings".to_owned()],
            "the tracked object must be pruned through the pass's own applier"
        );
        assert_eq!(
            fixture.identities(),
            vec!["system:serviceaccount:payments:deployer".to_owned()],
            "the cascade must resolve the tenant's ServiceAccount: deleting with the controller's \
             identity is exactly the privilege escalation finding H1/H2(a) is about"
        );
    }

    #[tokio::test]
    async fn a_tenant_cascade_requires_a_service_account_and_an_allowed_destination() {
        let owned = config_map(
            "settings",
            Some("team-a/payments:/ConfigMap:payments/settings"),
        );
        let fixture = fixture_with_policy(
            FakeCluster::default()
                .with_namespace("payments")
                .with_object(owned),
            FakeProjectSource::default().with_project(tenant_project()),
            tenant_scope(&["team-a"]),
        );
        for name in [None, Some(""), Some("  ")] {
            let mut app = tenant_application(&fixture, "team-a", name);
            app.status = Some(status_with_inventory(&[CONFIGMAP_KEY]));
            assert!(matches!(
                fixture.pipeline.cleanup(&app, CleanupMode::Cascade).await,
                Err(ReconcileError::Policy(
                    PolicyError::TenantServiceAccountRequired { .. }
                ))
            ));
        }

        let mut app = tenant_application(&fixture, "team-a", Some("deployer"));
        app.status = Some(status_with_inventory(&[CONFIGMAP_KEY]));
        app.spec.destination.namespace = "forbidden".to_owned();
        assert!(matches!(
            fixture.pipeline.cleanup(&app, CleanupMode::Cascade).await,
            Err(ReconcileError::Policy(
                PolicyError::DestinationNotAllowed { .. }
            ))
        ));
        app.spec.destination.namespace = "payments".to_owned();
        app.status = Some(status_with_inventory(&["/ConfigMap/forbidden/settings"]));
        assert!(matches!(
            fixture.pipeline.cleanup(&app, CleanupMode::Cascade).await,
            Err(ReconcileError::Policy(
                PolicyError::ResourceNamespaceNotAllowed { .. }
            ))
        ));
        assert!(fixture.identities().is_empty());
        assert!(fixture.cluster.deletes().is_empty());
    }

    /// **Finding H1 + H2(b):** a tenant can retarget `spec.serviceAccountName` and then delete the
    /// `Application`. The cascade must refuse an identity the project does not allow — *before*
    /// resolving (and therefore before building) that impersonated client — and retain the
    /// finalizer, with `ferriscd.io/force-delete` as the documented escape hatch.
    #[tokio::test]
    async fn a_cascade_with_an_unauthorized_service_account_retains_the_finalizer() {
        let owned = config_map(
            "settings",
            Some("team-a/payments:/ConfigMap:payments/settings"),
        );
        let fixture = fixture_with_policy(
            FakeCluster::default()
                .with_namespace("payments")
                .with_object(owned),
            FakeProjectSource::default().with_project(tenant_project()),
            tenant_scope(&["team-a"]),
        );
        // The project lists `payments/deployer` only; this is the retargeted identity.
        let mut app = tenant_application(&fixture, "team-a", Some("root-sa"));
        app.status = Some(status_with_inventory(&["/ConfigMap/payments/settings"]));

        let err = fixture
            .pipeline
            .cleanup(&app, CleanupMode::Cascade)
            .await
            .expect_err("an unauthorized ServiceAccount must never be used for a cascade");
        assert!(
            err.to_string().contains("root-sa"),
            "the denial must name the refused ServiceAccount: {err}"
        );
        assert!(
            err.to_string().contains("allowedServiceAccounts"),
            "the denial must name the field to fix: {err}"
        );
        assert_eq!(
            err.failure_class(),
            crate::FailureClass::Terminal,
            "no retry can authorize the identity"
        );
        assert_eq!(
            crate::reconcile::failure_reason(&err),
            crate::reconcile::REASON_POLICY_VIOLATION
        );
        // Ordering is policy → identity (finding H2b): no access bundle, no client, no delete.
        assert!(
            fixture.identities().is_empty(),
            "an unauthorized ServiceAccount must be rejected before any impersonated access is \
             resolved: {:?}",
            fixture.identities()
        );
        assert!(
            fixture.cluster.deletes().is_empty(),
            "nothing may be deleted by an unauthorized identity: {:?}",
            fixture.cluster.deletes()
        );
        assert!(matches!(
            err,
            ReconcileError::Policy(PolicyError::ServiceAccountNotAllowed { .. })
        ));

        // The finalizer is retained unless the operator forces the deletion.
        let denied = || {
            ReconcileError::Policy(PolicyError::ServiceAccountNotAllowed {
                application: "team-a/payments".to_owned(),
                project: "payments".to_owned(),
                namespace: "payments".to_owned(),
                service_account: "root-sa".to_owned(),
            })
        };
        match crate::reconcile::cleanup_disposition(&app, Err(denied())) {
            crate::CleanupDisposition::Retain { error } => assert!(matches!(
                error,
                ReconcileError::Policy(PolicyError::ServiceAccountNotAllowed { .. })
            )),
            other => panic!("a denied identity must retain the finalizer, got {other:?}"),
        }
        let mut forced = app.clone();
        forced
            .annotations_mut()
            .insert(annotations::FORCE_DELETE.to_owned(), "true".to_owned());
        match crate::reconcile::cleanup_disposition(&forced, Err(denied())) {
            crate::CleanupDisposition::Release { warning } => {
                let warning = warning.expect("a forced release must be warned about");
                assert!(warning.contains(annotations::FORCE_DELETE), "{warning}");
                assert!(warning.contains("root-sa"), "{warning}");
            }
            other => panic!("force-delete must release the finalizer, got {other:?}"),
        }
    }

    // ---------------------------------------------------------------------
    // `T20.2`: the pre-sync policy gate
    // ---------------------------------------------------------------------

    #[test]
    fn a_stale_policy_advisory_is_cleared_when_no_rule_is_left_in_force() {
        // An `Application` that never had a policy must not gain a condition...
        let mut app = application("https://example.com/repo.git", ".", "payments");
        app.status = None;
        assert!(
            advisory_condition(&PolicyGateOutcome::default(), &app).is_none(),
            "no rule and no condition means nothing to write"
        );

        // ...but one that still carries an advisory does, even when the rules are gone: a stale
        // warning teaches operators to ignore warnings.
        let mut status = ApplicationStatus::default();
        status.set_condition(Condition::new(
            ferriscd_engine::policy::CONDITION_POLICY_ADVISORY,
            ConditionStatus::True,
            ferriscd_engine::policy::REASON_POLICY_ADVISORY,
            "no-privileged: privileged containers are forbidden",
            now(),
        ));
        app.status = Some(status);
        let cleared = advisory_condition(&PolicyGateOutcome::default(), &app)
            .expect("the stale advisory must be cleared");
        assert_eq!(cleared.status, ConditionStatus::False);
        assert_eq!(
            cleared.reason,
            ferriscd_engine::policy::REASON_POLICY_COMPLIANT
        );
    }

    // ---------------------------------------------------------------------

    /// A `payments` project with the `policyRules` entries `rules` inserted verbatim.
    fn project_with_policy_rules(name: &str, rules: &str) -> AppProject {
        serde_saphyr::from_str(&format!(
            r#"
apiVersion: ferriscd.io/v1alpha1
kind: AppProject
metadata:
  name: {name}
  namespace: ferriscd-system
spec:
  sourceRepos:
    - "*"
  sourceNamespaces:
    - ferriscd-system
  destinations:
    - cluster: in-cluster
      namespace: payments
  namespaceResourceWhitelist:
    - group: apps
      kind: Deployment
    - group: ""
      kind: ConfigMap
    - group: ""
      kind: Secret
  policyRules:
{rules}
"#
        ))
        .expect("test project with policy rules must parse")
    }

    /// A rule that forbids `privileged: true`, exactly as the roadmap writes it.
    const NO_PRIVILEGED_EXPRESSION: &str = "!object.spec.template.spec.containers.exists(c, \
                                            has(c.securityContext) && \
                                            c.securityContext.privileged == true)";

    /// A `Deployment` whose single container is `privileged` (the roadmap's own example).
    const PRIVILEGED_DEPLOYMENT: &str = r#"apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
spec:
  replicas: 1
  template:
    spec:
      containers:
        - name: app
          image: docker.io/library/nginx:1.27
          securityContext:
            privileged: true
"#;

    /// The same `Deployment` with the violation removed.
    const COMPLIANT_DEPLOYMENT: &str = r#"apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
spec:
  replicas: 1
  template:
    spec:
      containers:
        - name: app
          image: ghcr.io/example/app:1.2.3
          securityContext:
            privileged: false
"#;

    /// A `policyRules` entry for [`NO_PRIVILEGED_EXPRESSION`].
    fn no_privileged_rule_yaml(enforcement: &str) -> String {
        format!(
            "    - name: no-privileged\n      enforcement: {enforcement}\n      matchKinds: \
             [\"apps/Deployment\"]\n      expression: \"{NO_PRIVILEGED_EXPRESSION}\"\n      \
             message: privileged containers are forbidden\n"
        )
    }

    /// Scripted `ConfigMap/ferriscd-policies-cm` store (the `T20.2` cluster-wide rule seam).
    #[derive(Default)]
    struct FakePolicyRuleSource {
        rules: StdMutex<Vec<PolicyRule>>,
        reads: StdMutex<usize>,
    }

    impl FakePolicyRuleSource {
        fn with_rules(self, rules: Vec<PolicyRule>) -> Self {
            *self.rules.lock().unwrap() = rules;
            self
        }

        fn reads(&self) -> usize {
            *self.reads.lock().unwrap()
        }
    }

    impl crate::policy_rules::PolicyRuleSource for FakePolicyRuleSource {
        fn rules(&self) -> BoxFuture<'_, Result<Vec<PolicyRule>, ReconcileError>> {
            *self.reads.lock().unwrap() += 1;
            let rules = self.rules.lock().unwrap().clone();
            Box::pin(async move { Ok(rules) })
        }
    }

    /// Returns `fixture` with the cluster-wide policy rule seam wired in (`T20.2`).
    fn with_policy_rules(fixture: Fixture, source: Arc<FakePolicyRuleSource>) -> Fixture {
        Fixture {
            pipeline: fixture.pipeline.with_policy_rule_source(source),
            git: fixture.git,
            cluster: fixture.cluster,
            discovery: fixture.discovery,
            dry_run: fixture.dry_run,
            projects: fixture.projects,
            impersonation: fixture.impersonation,
            repo_url: fixture.repo_url,
            _temp: fixture._temp,
        }
    }

    /// A rule that forbids `privileged: true` on a `Deployment`.
    fn no_privileged_rule(enforcement: PolicyEnforcement) -> PolicyRule {
        PolicyRule::new("no-privileged", enforcement, NO_PRIVILEGED_EXPRESSION)
            .with_match_kinds(vec!["apps/Deployment".to_owned()])
            .with_message("privileged containers are forbidden")
    }

    /// A fixture whose project (`payments`) carries one policy rule with `enforcement`.
    fn fixture_with_policy_rules(enforcement: &str) -> Fixture {
        fixture_with_policy(
            FakeCluster::default().with_namespace("payments"),
            FakeProjectSource::default().with_project(project_with_policy_rules(
                "payments",
                &no_privileged_rule_yaml(enforcement),
            )),
            ApplicationScope::default(),
        )
    }

    #[tokio::test]
    async fn an_enforce_policy_violation_refuses_the_sync_with_zero_mutations() {
        // An `Enforce` rule rejects the Deployment. The pass must stop before the live read, the
        // `dryRun=All` diff, the apply and the prune: the cluster is never touched, and the error
        // carries the unchanged inventory so `/status` can report `OutOfSync`.
        let owned_orphan = config_map(
            "removed",
            Some("ferriscd-system/payments:/ConfigMap:payments/removed"),
        );
        let fixture = fixture_with_policy(
            FakeCluster::default()
                .with_namespace("payments")
                .with_object(owned_orphan),
            FakeProjectSource::default().with_project(project_with_policy_rules(
                "payments",
                &no_privileged_rule_yaml("Enforce"),
            )),
            ApplicationScope::default(),
        );
        fixture.commit(&[("deployment.yaml", PRIVILEGED_DEPLOYMENT)]);
        let mut app = fixture.app(".");
        app.spec.project = "payments".to_owned();
        app.status = Some(status_with_inventory(&["/ConfigMap/payments/removed"]));

        let err = fixture
            .pipeline
            .apply(&app)
            .await
            .expect_err("an Enforce violation must refuse the sync");

        let ReconcileError::PolicyGate(refusal) = &err else {
            panic!("expected a PolicyGate refusal, got {err:?}");
        };
        assert_eq!(refusal.violations.len(), 1, "{:?}", refusal.violations);
        assert_eq!(refusal.violations[0].rule, "no-privileged");
        assert!(
            refusal
                .message
                .contains("privileged containers are forbidden"),
            "{}",
            refusal.message
        );
        assert!(
            refusal.message.contains("Deployment/payments/api"),
            "the refusal must name the resource: {}",
            refusal.message
        );
        assert_eq!(
            refusal.inventory.len(),
            1,
            "the inventory is the unchanged one"
        );
        assert!(
            refusal.revision.is_some(),
            "the refused revision must be reported"
        );

        // Terminal: retrying cannot change a manifest, so the backoff must stop churning.
        assert_eq!(err.failure_class(), crate::FailureClass::Terminal);
        assert_eq!(
            crate::reconcile::failure_reason(&err),
            crate::reconcile::REASON_POLICY_GATE_VIOLATION
        );

        // No side effects of any kind: no apply, no prune, and not even a `dryRun=All` PATCH.
        assert_eq!(
            fixture.pipeline.mutating_applies(),
            0,
            "a refused pass issues zero mutating applies"
        );
        assert!(
            fixture.cluster.applies().is_empty(),
            "{:?}",
            fixture.cluster.applies()
        );
        assert!(
            fixture.cluster.deletes().is_empty(),
            "a refused pass issues zero prunes"
        );
        assert!(
            fixture.dry_run.calls().is_empty(),
            "the gate runs before the diff: {:?}",
            fixture.dry_run.calls()
        );
    }

    #[tokio::test]
    async fn a_warn_violation_permits_the_apply_and_surfaces_an_advisory_condition() {
        let fixture = fixture_with_policy_rules("Warn");
        fixture.commit(&[("deployment.yaml", PRIVILEGED_DEPLOYMENT)]);
        let mut app = fixture.app(".");
        app.spec.project = "payments".to_owned();

        let outcome = fixture
            .pipeline
            .apply(&app)
            .await
            .expect("a Warn violation must not block");

        assert_eq!(outcome.reason, REASON_SYNC_SUCCEEDED);
        assert_eq!(
            fixture.cluster.applies(),
            vec![DEPLOYMENT_KEY.to_owned()],
            "a Warn violation still applies the bundle"
        );
        let advisory = outcome
            .policy_advisories
            .expect("the advisory condition must be reported");
        assert_eq!(
            advisory.type_,
            ferriscd_engine::policy::CONDITION_POLICY_ADVISORY
        );
        assert_eq!(advisory.status, ferriscd_crd::status::ConditionStatus::True);
        assert_eq!(
            advisory.reason,
            ferriscd_engine::policy::REASON_POLICY_ADVISORY
        );
        assert!(
            advisory
                .message
                .contains("privileged containers are forbidden"),
            "{advisory:?}"
        );
        // The advisory is *not* a rollback warning: the two lifecycles stay independent.
        assert!(outcome.warnings.is_empty());

        // The next pass over compliant manifests clears the advisory instead of leaving it behind.
        fixture.commit(&[("deployment.yaml", COMPLIANT_DEPLOYMENT)]);
        let cleared = fixture
            .pipeline
            .apply(&app)
            .await
            .expect("the compliant bundle applies");
        let advisory = cleared
            .policy_advisories
            .expect("the condition is refreshed on every pass");
        assert_eq!(
            advisory.status,
            ferriscd_crd::status::ConditionStatus::False
        );
        assert_eq!(
            advisory.reason,
            ferriscd_engine::policy::REASON_POLICY_COMPLIANT
        );
    }

    #[tokio::test]
    async fn a_manual_sync_cannot_bypass_the_policy_gate() {
        // A human pressing "sync" must never be able to apply a bundle the policy refuses: the gate
        // runs before the diff gate, which is the only place `manual_operation` is consulted.
        let fixture = fixture_with_policy_rules("Enforce");
        fixture.commit(&[("deployment.yaml", PRIVILEGED_DEPLOYMENT)]);
        let mut app = fixture.app(".");
        app.spec.project = "payments".to_owned();
        // `automated: None` would normally let a manual operation sync anyway.
        app.spec.sync_policy = None;
        app.metadata
            .annotations
            .get_or_insert_with(BTreeMap::new)
            .insert(
                annotations::OPERATION.to_owned(),
                "{\"sync\":{}}".to_owned(),
            );

        let err = fixture
            .pipeline
            .apply(&app)
            .await
            .expect_err("a manual sync is still a policy-gated sync");
        assert!(matches!(err, ReconcileError::PolicyGate(_)), "{err:?}");
        assert!(fixture.cluster.applies().is_empty());
        assert_eq!(fixture.pipeline.mutating_applies(), 0);
    }

    #[tokio::test]
    async fn the_diff_preview_reports_violations_as_data_instead_of_refusing() {
        // `GET .../diff` (and therefore `ferriscd app diff`, exit code 3) has to *show* a refused
        // bundle: the preview reports the violations and `wouldSync: false`, and still writes
        // nothing.
        let fixture = fixture_with_policy_rules("Enforce");
        fixture.commit(&[("deployment.yaml", PRIVILEGED_DEPLOYMENT)]);
        let mut app = fixture.app(".");
        app.spec.project = "payments".to_owned();

        let preview = fixture
            .pipeline
            .diff(&app)
            .await
            .expect("a preview must never be refused for a policy violation");
        assert_eq!(preview.policy_violations.len(), 1);
        assert_eq!(preview.policy_violations[0].rule, "no-privileged");
        assert!(
            !preview.would_sync,
            "a blocking violation means the next reconcile would not sync"
        );
        assert!(fixture.cluster.applies().is_empty());
        assert!(fixture.cluster.deletes().is_empty());
        assert_eq!(fixture.pipeline.mutating_applies(), 0);
    }

    #[tokio::test]
    async fn cluster_wide_configmap_rules_apply_without_any_project_rules() {
        // The second rule source: a security team's `ConfigMap/ferriscd-policies-cm` is enforced
        // alongside (or instead of) `AppProject.spec.policyRules[]`.
        let rules = Arc::new(
            FakePolicyRuleSource::default()
                .with_rules(vec![no_privileged_rule(PolicyEnforcement::Enforce)]),
        );
        let fixture = with_policy_rules(
            fixture(FakeCluster::default().with_namespace("payments")),
            rules.clone(),
        );
        fixture.commit(&[("deployment.yaml", PRIVILEGED_DEPLOYMENT)]);
        let app = fixture.app(".");

        let err = fixture
            .pipeline
            .apply(&app)
            .await
            .expect_err("the cluster-wide rule must refuse the bundle");
        assert!(err.to_string().contains("no-privileged"), "{err}");
        assert_eq!(rules.reads(), 1, "one scoped read per pass");
        assert!(fixture.cluster.applies().is_empty());
    }

    #[tokio::test]
    async fn a_policy_message_never_carries_a_secret_payload() {
        // Trap guard: raw `Secret` data never reaches the evaluator, so a violation message cannot
        // quote it — neither the plaintext nor its base64 form.
        let encoded = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, "hunter2");
        let secret_manifest = format!(
            "apiVersion: v1\nkind: Secret\nmetadata:\n  name: creds\ntype: Opaque\n\
             data:\n  password: {encoded}\nstringData:\n  token: hunter2\n"
        );
        let rules = Arc::new(FakePolicyRuleSource::default().with_rules(vec![
                PolicyRule::new(
                    "secrets-must-not-leak",
                    PolicyEnforcement::Enforce,
                    // The policy reads the *redacted* view, so this invariant cannot hold and the
                    // rule rejects the Secret — with a message that must still be scrubbed.
                    "object.data.password != \"<redacted>\"",
                )
                .with_message(format!(
                    "secret payloads ({encoded} / hunter2) must never appear in a message"
                )),
            ]));
        let fixture = with_policy_rules(
            fixture(FakeCluster::default().with_namespace("payments")),
            rules,
        );
        fixture.commit(&[("secret.yaml", secret_manifest.as_str())]);
        let app = fixture.app(".");

        let err = fixture
            .pipeline
            .apply(&app)
            .await
            .expect_err("the rule rejects the Secret");
        let message = err.to_string();
        assert!(!message.contains("hunter2"), "plaintext leaked: {message}");
        assert!(
            !message.contains(&encoded),
            "base64 payload leaked: {message}"
        );
        assert!(message.contains("<redacted>"), "{message}");
    }

    /// A `payments` project with `count` no-op `Enforce` rules, plus the privileged-container rule
    /// as the last one, so a truncated rule list would visibly lose the rule that matters.
    fn project_with_many_policy_rules(count: usize) -> AppProject {
        let mut rules = String::new();
        for index in 0..count {
            rules.push_str(&format!(
                "    - name: filler-{index}\n      expression: \"true\"\n"
            ));
        }
        rules.push_str(&no_privileged_rule_yaml("Enforce"));
        project_with_policy_rules("payments", &rules)
    }

    /// **`T20.2` finding H1:** the rule budget is one limit over the **union** of
    /// `AppProject.spec.policyRules[]` and `ConfigMap/ferriscd-policies-cm`. 33 rules must refuse
    /// the pass — with a synthesized blocking `<rule-budget>` finding, zero mutating calls and zero
    /// prunes — instead of silently evaluating the first 32 and dropping the rest.
    #[tokio::test]
    async fn a_rule_set_over_the_budget_refuses_the_pass_instead_of_truncating_it() {
        // 32 filler rules + the privileged-container rule = 33.
        let fixture = fixture_with_policy(
            FakeCluster::default().with_namespace("payments"),
            FakeProjectSource::default()
                .with_project(project_with_many_policy_rules(MAX_POLICY_RULES)),
            ApplicationScope::default(),
        );
        fixture.commit(&[("deployment.yaml", PRIVILEGED_DEPLOYMENT)]);
        let mut app = fixture.app(".");
        app.spec.project = "payments".to_owned();

        let err = fixture
            .pipeline
            .apply(&app)
            .await
            .expect_err("a rule set over the budget must refuse the pass");
        let ReconcileError::PolicyGate(refusal) = &err else {
            panic!("expected a PolicyGate refusal, got {err:?}");
        };
        assert!(
            refusal
                .violations
                .iter()
                .any(|violation| violation.rule == "<rule-budget>"),
            "the refusal must be the rule budget, not a truncated rule list: {:?}",
            refusal.violations
        );
        assert!(
            err.to_string().contains("over the 32-rule limit"),
            "the message must name the budget: {err}"
        );
        assert!(
            fixture.cluster.applies().is_empty(),
            "a refused pass issues zero applies: {:?}",
            fixture.cluster.applies()
        );
        assert!(fixture.cluster.deletes().is_empty(), "and zero prunes");
        assert!(
            fixture.dry_run.calls().is_empty(),
            "the gate runs before the diff: {:?}",
            fixture.dry_run.calls()
        );

        // Exactly at the budget it passes: the limit is not off by one.
        let fixture = fixture_with_policy(
            FakeCluster::default().with_namespace("payments"),
            FakeProjectSource::default()
                .with_project(project_with_many_policy_rules(MAX_POLICY_RULES - 1)),
            ApplicationScope::default(),
        );
        fixture.commit(&[("deployment.yaml", COMPLIANT_DEPLOYMENT)]);
        let mut app = fixture.app(".");
        app.spec.project = "payments".to_owned();
        fixture
            .pipeline
            .apply(&app)
            .await
            .expect("32 rules are inside the budget");
    }

    /// The second half of `H1`: the project rules and the cluster-wide rules share the budget, so
    /// "30 project rules + 3 cluster-wide rules" is a refusal too. Silently dropping the cluster
    /// rule the security team relies on would be a policy bypass.
    #[tokio::test]
    async fn the_project_and_configmap_rule_totals_share_one_budget() {
        let rules = Arc::new(FakePolicyRuleSource::default().with_rules(vec![
            no_privileged_rule(PolicyEnforcement::Enforce),
            PolicyRule::new("a", PolicyEnforcement::Enforce, "true"),
            PolicyRule::new("b", PolicyEnforcement::Enforce, "true"),
        ]));
        let fixture = with_policy_rules(
            fixture_with_policy(
                FakeCluster::default().with_namespace("payments"),
                FakeProjectSource::default()
                    .with_project(project_with_many_policy_rules(MAX_POLICY_RULES - 2)),
                ApplicationScope::default(),
            ),
            rules,
        );
        fixture.commit(&[("deployment.yaml", PRIVILEGED_DEPLOYMENT)]);
        let mut app = fixture.app(".");
        app.spec.project = "payments".to_owned();

        let err = fixture
            .pipeline
            .apply(&app)
            .await
            .expect_err("project + cluster-wide rules must fit one budget");
        assert!(
            err.to_string().contains("<rule-budget>") || err.to_string().contains("rule-budget"),
            "{err}"
        );
        assert!(fixture.cluster.applies().is_empty());

        // The preview reports the same refusal as data (`ferriscd app diff` exits 3).
        let preview = fixture
            .pipeline
            .diff(&app)
            .await
            .expect("a preview is never refused");
        assert!(
            preview
                .policy_violations
                .iter()
                .any(|violation| violation.rule == "<rule-budget>"),
            "{:?}",
            preview.policy_violations
        );
        assert!(!preview.would_sync);
    }

    /// **`T20.2` finding M6:** a rollback whose historical manifests violate a policy must leave
    /// `spec` exactly as the operator wrote it. The `spec.syncPolicy.automated` patch is deferred
    /// until after the gate, so a refused rollback applies nothing *and* changes nothing.
    #[tokio::test]
    async fn a_policy_refused_rollback_leaves_the_spec_unchanged() {
        // Two commits: `v1` (compliant) then a *privileged* one. The policy is added afterwards, so
        // the rollback to `v1` is fine but `HEAD` is not — and we roll back to `HEAD`'s predecessor
        // to model the real case: an operator rolling back into a policy violation.
        let fixture = fixture_with_policy(
            FakeCluster::default().with_namespace("payments"),
            FakeProjectSource::default().with_project(project_with_policy_rules(
                "payments",
                &no_privileged_rule_yaml("Enforce"),
            )),
            ApplicationScope::default(),
        );
        let mut app = fixture.app(".");
        app.spec.project = "payments".to_owned();
        // A history of two deployments, the second of which is privileged and therefore refused.
        let compliant = fixture.commit(&[("deployment.yaml", COMPLIANT_DEPLOYMENT)]);
        let mut history = Vec::new();
        history.push(ferriscd_crd::status::RevisionHistoryEntry::new(
            1,
            Some(compliant.clone()),
            now(),
        ));
        let refused = fixture.commit(&[("deployment.yaml", PRIVILEGED_DEPLOYMENT)]);
        history.insert(
            0,
            ferriscd_crd::status::RevisionHistoryEntry::new(2, Some(refused.clone()), now()),
        );
        let status = ApplicationStatus {
            history,
            ..ApplicationStatus::default()
        };
        app.status = Some(status);
        app.spec.sync_policy = Some(self_heal_policy());
        app.annotations_mut().insert(
            annotations::OPERATION.to_owned(),
            r#"{"rollback":{"id":2}}"#.to_owned(),
        );

        let err = fixture
            .pipeline
            .apply(&app)
            .await
            .expect_err("rolling back to a privileged manifest must be refused");
        assert!(matches!(err, ReconcileError::PolicyGate(_)), "{err:?}");

        assert!(
            fixture.cluster.app_patches().is_empty(),
            "a refused rollback must not patch spec.syncPolicy.automated: {:?}",
            fixture.cluster.app_patches()
        );
        assert!(fixture.cluster.applies().is_empty(), "and applies nothing");
        assert!(fixture.cluster.deletes().is_empty(), "and prunes nothing");
    }

    /// **`T20.2` finding M7:** the refusal path writes the `PolicyAdvisory` condition too, so a
    /// stale one cannot survive a refusal and the advisories of the refused bundle are visible.
    #[tokio::test]
    async fn a_policy_refusal_refreshes_and_clears_the_advisory_condition() {
        // A `Warn` rule that rejects the privileged Deployment *and* an `Enforce` rule that does
        // the same: the pass is refused, and the advisory of the same pass is reported with it.
        let rules = Arc::new(FakePolicyRuleSource::default().with_rules(vec![
            no_privileged_rule(PolicyEnforcement::Warn),
            PolicyRule::new(
                "require-cost-center",
                PolicyEnforcement::Enforce,
                "has(object.metadata.labels) && object.metadata.labels.contains(\"cost-center\")",
            )
            .with_match_kinds(vec!["apps/Deployment".to_owned()])
            .with_message("every Deployment must carry a cost-center label"),
        ]));
        let advised = with_policy_rules(
            fixture(FakeCluster::default().with_namespace("payments")),
            rules,
        );
        advised.commit(&[("deployment.yaml", PRIVILEGED_DEPLOYMENT)]);
        let mut app = advised.app(".");
        // A stale advisory from an earlier pass.
        let mut status = ApplicationStatus::default();
        status.set_condition(Condition::new(
            ferriscd_engine::policy::CONDITION_POLICY_ADVISORY,
            ConditionStatus::True,
            ferriscd_engine::policy::REASON_POLICY_ADVISORY,
            "stale advisory from an earlier pass",
            now(),
        ));
        app.status = Some(status);

        let (err, persisted) = reconcile_pass(&advised, &mut app).await;
        let err = err.expect("the Enforce rule refuses the bundle");
        assert!(matches!(err, ReconcileError::PolicyGate(_)), "{err:?}");

        let advisory = persisted
            .as_ref()
            .expect("the failed pass still patches /status")
            .condition(ferriscd_engine::policy::CONDITION_POLICY_ADVISORY)
            .expect("the advisory must be refreshed on the refusal path");
        assert_eq!(advisory.status, ConditionStatus::True);
        assert!(
            advisory.message.contains("privileged"),
            "the refusal's own advisories must be shown: {advisory:?}"
        );
        assert!(
            !advisory.message.contains("stale advisory"),
            "the stale advisory must be replaced: {advisory:?}"
        );

        // And a refusal with no advisory clears one that is still on `/status`.
        let rules = Arc::new(
            FakePolicyRuleSource::default()
                .with_rules(vec![no_privileged_rule(PolicyEnforcement::Enforce)]),
        );
        let narrowed = with_policy_rules(
            fixture(FakeCluster::default().with_namespace("payments")),
            rules.clone(),
        );
        narrowed.commit(&[("deployment.yaml", PRIVILEGED_DEPLOYMENT)]);
        let mut app = narrowed.app(".");
        let mut status = ApplicationStatus::default();
        status.set_condition(Condition::new(
            ferriscd_engine::policy::CONDITION_POLICY_ADVISORY,
            ConditionStatus::True,
            ferriscd_engine::policy::REASON_POLICY_ADVISORY,
            "stale advisory from an earlier pass",
            now(),
        ));
        app.status = Some(status);

        let (err, persisted) = reconcile_pass(&narrowed, &mut app).await;
        assert!(
            matches!(err, Some(ReconcileError::PolicyGate(_))),
            "{err:?}"
        );
        let advisory = persisted
            .as_ref()
            .expect("status")
            .condition(ferriscd_engine::policy::CONDITION_POLICY_ADVISORY)
            .expect("the stale advisory must be cleared, not left behind");
        assert_eq!(advisory.status, ConditionStatus::False);
        assert_eq!(
            advisory.reason,
            ferriscd_engine::policy::REASON_POLICY_COMPLIANT
        );
    }

    /// A build with `opa-policy` wires the embedded Rego engine, so a `Rego` rule is *reachable*
    /// from the controller rather than a compile error.
    #[cfg(feature = "opa-policy")]
    #[tokio::test]
    async fn a_rego_rule_is_evaluated_by_the_default_pipeline_under_the_feature() {
        let policy = "package ferriscd\n\nno_privileged if {\n  not \
                      input.object.spec.template.spec.containers[_]\
                      .securityContext.privileged\n}\n";
        let rules = Arc::new(FakePolicyRuleSource::default().with_rules(vec![
            PolicyRule::new("no-privileged", PolicyEnforcement::Enforce, policy)
                .with_match_kinds(vec!["apps/Deployment".to_owned()])
                .with_engine(ferriscd_crd::project::PolicyRuleEngine::Rego),
        ]));
        let fixture = with_policy_rules(
            fixture(FakeCluster::default().with_namespace("payments")),
            rules,
        );
        fixture.commit(&[("deployment.yaml", PRIVILEGED_DEPLOYMENT)]);
        let app = fixture.app(".");

        let err = fixture
            .pipeline
            .apply(&app)
            .await
            .expect_err("the Rego rule must refuse the privileged Deployment");
        assert!(err.to_string().contains("no-privileged"), "{err}");
        assert!(fixture.cluster.applies().is_empty());

        fixture.commit(&[("deployment.yaml", COMPLIANT_DEPLOYMENT)]);
        fixture
            .pipeline
            .apply(&app)
            .await
            .expect("the compliant bundle passes the same Rego rule");
    }

    // ---------------------------------------------------------------------
    // Phase 07 diff gate (T07.5)
    // ---------------------------------------------------------------------

    /// `/status` writer that records patches instead of calling the API server.
    #[derive(Default)]
    struct RecordingStatus {
        patches: StdMutex<Vec<ApplicationStatus>>,
    }

    impl RecordingStatus {
        fn last(&self) -> Option<ApplicationStatus> {
            self.patches.lock().unwrap().last().cloned()
        }
    }

    impl StatusWriter for RecordingStatus {
        fn patch<'a>(
            &'a self,
            _app: &'a Application,
            status: ApplicationStatus,
        ) -> BoxFuture<'a, Result<(), ReconcileError>> {
            Box::pin(async move {
                self.patches.lock().unwrap().push(status);
                Ok(())
            })
        }
    }

    /// Runs one full reconcile the way the controller does.
    ///
    /// The real [`apply_once`] wrapper is used (so the always-update-status contract, the
    /// `lastSynced*` merge and the failure-path inventory persistence are all exercised), the
    /// just-applied objects become live (modelling the API server write), and the persisted
    /// `/status` becomes `app.status` for the next pass.
    async fn reconcile_pass(
        fixture: &Fixture,
        app: &mut Application,
    ) -> (Option<ReconcileError>, Option<ApplicationStatus>) {
        let writer = RecordingStatus::default();
        let result = apply_once(app, &fixture.pipeline, &writer).await;
        fixture.cluster.seed_applied();
        let status = writer.last();
        app.status = status.clone();
        (result.err(), status)
    }

    /// The `Ready` condition of a persisted status.
    fn ready(status: &Option<ApplicationStatus>) -> Condition {
        status
            .as_ref()
            .expect("the pass must persist /status")
            .condition(CONDITION_READY)
            .expect("every reconcile sets Ready")
            .clone()
    }

    /// The `sync` block of a persisted status.
    fn sync_state(status: &Option<ApplicationStatus>) -> SyncState {
        status
            .as_ref()
            .expect("the pass must persist /status")
            .sync
            .clone()
            .expect("the pass must persist status.sync")
    }

    fn operation_annotation() -> BTreeMap<String, String> {
        BTreeMap::from([(
            annotations::OPERATION.to_owned(),
            r#"{"sync":{"revision":"main"}}"#.to_owned(),
        )])
    }

    /// Manual-operation detection is one pure helper (T07.4's `manual_op` input).
    #[test]
    fn manual_operations_are_detected_from_the_operation_annotation() {
        let mut app = application("https://example.com/repo.git", ".", "payments");
        assert!(
            !manual_operation(&app),
            "no annotation, no manual operation"
        );

        app.metadata.annotations = Some(BTreeMap::from([(
            annotations::REFRESH.to_owned(),
            "1712345678".to_owned(),
        )]));
        assert!(
            !manual_operation(&app),
            "a refresh only asks for a reconcile; the diff gate still decides"
        );

        app.metadata
            .annotations
            .as_mut()
            .unwrap()
            .insert(annotations::OPERATION.to_owned(), "   ".to_owned());
        assert!(
            !manual_operation(&app),
            "a blank operation is not a request"
        );

        app.metadata.annotations.as_mut().unwrap().insert(
            annotations::OPERATION.to_owned(),
            r#"{"sync":{}}"#.to_owned(),
        );
        assert!(manual_operation(&app));
    }

    /// The headline T07.5 invariant: an already-synced `Application` performs **zero** mutating
    /// `Patch` calls, while the diff still dry-runs every present resource.
    #[tokio::test]
    async fn a_second_reconcile_of_a_synced_application_performs_zero_applies() {
        let fixture = fixture(FakeCluster::default().with_namespace("payments"));
        let sha = fixture.commit(&[
            ("configmap.yaml", CONFIGMAP),
            ("deployment.yaml", DEPLOYMENT),
        ]);
        let mut app = fixture.app(".");

        let (err, status) = reconcile_pass(&fixture, &mut app).await;
        assert!(err.is_none(), "first pass must sync: {err:?}");
        assert_eq!(
            fixture.cluster.applies(),
            vec![CONFIGMAP_KEY.to_owned(), DEPLOYMENT_KEY.to_owned()],
            "a first pass creates the whole desired set in tier order"
        );
        let sync = sync_state(&status);
        assert_eq!(sync.status, SyncStatus::Synced);
        assert_eq!(sync.last_synced_revision.as_deref(), Some(sha.as_str()));
        let spec_hash = source_spec_hash(&app.spec).expect("spec hash");
        assert_eq!(
            sync.last_synced_spec_hash.as_deref(),
            Some(spec_hash.as_str())
        );
        assert!(sync.last_synced_at.is_some());
        assert_eq!(ready(&status).reason, REASON_SYNC_SUCCEEDED);

        // Second reconcile: the cluster already matches Git, so nothing may be patched.
        let applies_before = fixture.cluster.applies().len();
        let mutating_before = fixture.pipeline.mutating_applies();
        let dry_runs_before = fixture.dry_run.calls().len();

        let (err, status) = reconcile_pass(&fixture, &mut app).await;
        assert!(err.is_none(), "the second pass must succeed: {err:?}");

        assert_eq!(
            fixture.cluster.applies().len(),
            applies_before,
            "an already-synced Application must issue zero mutating Patch calls"
        );
        assert_eq!(
            fixture.pipeline.mutating_applies(),
            mutating_before,
            "the pipeline must not count (or issue) a mutating apply"
        );
        assert!(
            fixture.dry_run.calls().len() > dry_runs_before,
            "the diff still dry-runs every present resource (dryRun PATCHes are expected)"
        );
        assert!(
            fixture
                .dry_run
                .calls()
                .iter()
                .any(|key| key == CONFIGMAP_KEY),
            "the ConfigMap must have been classified: {:?}",
            fixture.dry_run.calls()
        );

        let condition = ready(&status);
        assert_eq!(condition.reason, REASON_SYNC_SKIPPED);
        assert!(
            condition.message.contains("already matches Git"),
            "{}",
            condition.message
        );
        let sync = sync_state(&status);
        assert_eq!(sync.status, SyncStatus::Synced);
        assert_eq!(
            sync.last_synced_revision.as_deref(),
            Some(sha.as_str()),
            "a skipped pass must not move the last successful sync markers"
        );
        assert_eq!(
            sync.last_synced_spec_hash.as_deref(),
            Some(spec_hash.as_str())
        );
    }

    /// Drift is healed, and only the drifted resource is re-applied (`applyOutOfSyncOnly`).
    #[tokio::test]
    async fn drift_heals_only_the_drifted_resource() {
        let fixture = fixture(FakeCluster::default().with_namespace("payments"));
        fixture.commit(&[
            ("configmap.yaml", CONFIGMAP),
            ("deployment.yaml", DEPLOYMENT),
        ]);
        let mut app = fixture.app(".");
        let (err, _) = reconcile_pass(&fixture, &mut app).await;
        assert!(err.is_none(), "{err:?}");

        // Somebody edits the live ConfigMap: live state no longer matches Git.
        fixture.cluster.drift(CONFIGMAP_KEY, |object| {
            object.data["data"]["key"] = json!("tampered");
        });
        let applies_before = fixture.cluster.applies().len();

        let (err, status) = reconcile_pass(&fixture, &mut app).await;
        assert!(err.is_none(), "{err:?}");
        assert_eq!(
            fixture.cluster.applies()[applies_before..],
            [CONFIGMAP_KEY.to_owned()],
            "only the drifted ConfigMap may be re-applied, never the synced Deployment"
        );
        let condition = ready(&status);
        assert_eq!(condition.reason, REASON_SYNC_SUCCEEDED);
        assert!(
            condition.message.contains("driftDetected"),
            "the trigger must be reported: {}",
            condition.message
        );
        assert!(
            condition.message.contains("applied 1 of 2"),
            "{}",
            condition.message
        );
        assert_eq!(sync_state(&status).status, SyncStatus::Synced);
    }

    /// `selfHeal: false` + unchanged `(revision, spec hash)` ⇒ `Skip(SelfHealDisabled)`, zero
    /// applies, and the drift is still reported as `OutOfSync`.
    #[tokio::test]
    async fn self_heal_disabled_skips_drift_without_applying() {
        let fixture = fixture(FakeCluster::default().with_namespace("payments"));
        let sha = fixture.commit(&[
            ("configmap.yaml", CONFIGMAP),
            ("deployment.yaml", DEPLOYMENT),
        ]);
        let mut app = fixture.app(".");
        app.spec.sync_policy = Some(source_only_policy());

        // The first pass has no `lastSyncedRevision`, so it syncs (source "changed").
        let (err, status) = reconcile_pass(&fixture, &mut app).await;
        assert!(err.is_none(), "{err:?}");
        assert_eq!(
            sync_state(&status).last_synced_revision.as_deref(),
            Some(sha.as_str())
        );

        fixture.cluster.drift(CONFIGMAP_KEY, |object| {
            object.data["data"]["key"] = json!("tampered");
        });
        let applies_before = fixture.cluster.applies().len();

        let (err, status) = reconcile_pass(&fixture, &mut app).await;
        assert!(err.is_none(), "{err:?}");
        assert_eq!(
            fixture.cluster.applies().len(),
            applies_before,
            "selfHeal: false must never apply drift"
        );
        let condition = ready(&status);
        assert_eq!(condition.reason, REASON_SYNC_SKIPPED);
        assert!(
            condition.message.contains("self-heal is disabled"),
            "{}",
            condition.message
        );
        let sync = sync_state(&status);
        assert_eq!(
            sync.status,
            SyncStatus::OutOfSync,
            "a skipped-but-drifting application must be reported OutOfSync"
        );
        assert_eq!(
            sync.revision.as_deref(),
            Some(sha.as_str()),
            "the observed revision is still recorded"
        );
        assert_eq!(
            sync.last_synced_revision.as_deref(),
            Some(sha.as_str()),
            "a skip must not move the last successful sync"
        );
    }

    // ---------------------------------------------------------------------
    // Findings H1/H2: what `/status` says about ignored pointers and orphans
    // ---------------------------------------------------------------------

    /// Finding H1: an `ignoreDifferences` pointer that is not valid RFC 6901 is never applied
    /// (a typo must not fail a reconcile), so it must be *visible* in `Application.status` —
    /// otherwise the operator believes a field is ignored while it keeps reporting drift.
    #[tokio::test]
    async fn an_invalid_ignore_pointer_is_reported_in_the_ready_message() {
        let fixture = fixture(FakeCluster::default().with_namespace("payments"));
        fixture.commit(&[("configmap.yaml", CONFIGMAP_WITH_DATA)]);
        let mut app = fixture.app(".");
        let (err, _) = reconcile_pass(&fixture, &mut app).await;
        assert!(err.is_none(), "{err:?}");

        // `spec/replicaz` has no leading `/`, so it is not an RFC 6901 pointer at all. The second
        // entry *is* valid and simply names a field this object does not have: that is the
        // documented no-op, so it must not be counted as invalid.
        app.spec.ignore_differences = vec![ferriscd_crd::IgnoreDifference {
            kind: "ConfigMap".to_owned(),
            json_pointers: vec!["spec/replicaz".to_owned(), "/spec/replicaz".to_owned()],
            ..ferriscd_crd::IgnoreDifference::default()
        }];
        fixture.cluster.drift(CONFIGMAP_KEY, |object| {
            object.data["data"]["key"] = json!("tampered");
        });
        let applies_before = fixture.cluster.applies().len();

        let (err, status) = reconcile_pass(&fixture, &mut app).await;
        assert!(err.is_none(), "{err:?}");

        let condition = ready(&status);
        assert!(
            condition
                .message
                .contains("1 invalid ignoreDifferences pointer ignored"),
            "the ignored typo must be visible on the CR: {}",
            condition.message
        );
        assert_eq!(
            fixture.cluster.applies()[applies_before..],
            [CONFIGMAP_KEY.to_owned()],
            "the typo must not suppress the drift it names (it is not applied)"
        );

        // A valid pointer really is honoured, so the count is about validity, not about the
        // pointer happening not to resolve.
        app.spec.ignore_differences = vec![ferriscd_crd::IgnoreDifference {
            kind: "ConfigMap".to_owned(),
            json_pointers: vec!["/data/key".to_owned()],
            ..ferriscd_crd::IgnoreDifference::default()
        }];
        fixture.cluster.drift(CONFIGMAP_KEY, |object| {
            object.data["data"]["key"] = json!("tampered-again");
        });
        let applies_before = fixture.cluster.applies().len();
        let (err, status) = reconcile_pass(&fixture, &mut app).await;
        assert!(err.is_none(), "{err:?}");
        assert_eq!(
            fixture.cluster.applies().len(),
            applies_before,
            "the ignored field must not be re-applied"
        );
        assert!(
            !ready(&status).message.contains("invalid ignoreDifferences"),
            "a valid pointer must not be reported as invalid: {}",
            ready(&status).message
        );
    }

    /// Finding H2 (a): a `Skip` pass with `prune: false` must reach the same verdict as the
    /// executing pass before it — `Synced` — while still naming the retained orphan. Otherwise
    /// removing a resource from Git with pruning disabled pins `OutOfSync` forever (T06 contract).
    #[tokio::test]
    async fn a_skip_pass_with_prune_disabled_reports_retained_orphans_as_synced() {
        let orphan = config_map(
            "removed",
            Some("ferriscd-system/payments:/ConfigMap:payments/removed"),
        );
        let fixture = fixture(
            FakeCluster::default()
                .with_namespace("payments")
                .with_object(orphan),
        );
        let sha = fixture.commit(&[("configmap.yaml", CONFIGMAP)]);
        let mut app = fixture.app(".");
        app.spec.sync_policy = Some(source_only_policy());

        let (err, status) = reconcile_pass(&fixture, &mut app).await;
        assert!(err.is_none(), "{err:?}");
        assert_eq!(sync_state(&status).status, SyncStatus::Synced);

        // Git no longer declares a tracked resource; `prune: false` means it stays.
        app.status
            .as_mut()
            .expect("the first pass persists /status")
            .inventory
            .push(ferriscd_crd::InventoryEntry::new(
                "/ConfigMap/payments/removed",
                "v1",
            ));

        let (err, status) = reconcile_pass(&fixture, &mut app).await;
        assert!(err.is_none(), "{err:?}");

        let sync = sync_state(&status);
        assert_eq!(
            sync.status,
            SyncStatus::Synced,
            "a retained orphan must never pin OutOfSync when pruning is disabled"
        );
        assert_eq!(
            sync.last_synced_revision.as_deref(),
            Some(sha.as_str()),
            "a skipped pass must not move the markers"
        );
        let condition = ready(&status);
        assert_eq!(condition.reason, REASON_SYNC_SKIPPED);
        assert!(
            condition.message.contains("1 orphan(s) retained"),
            "the retained orphan must be visible: {}",
            condition.message
        );
        assert!(
            fixture.cluster.deletes().is_empty(),
            "a skipped pass issues no deletes"
        );
    }

    /// Finding H2 (b): with pruning **enabled** the engine reading stands — the orphan is a prune
    /// that is still due, so the skip pass reports `OutOfSync`. It still deletes nothing: only an
    /// executing pass prunes (M1).
    #[tokio::test]
    async fn a_skip_pass_with_prune_enabled_reports_an_orphan_out_of_sync_without_deleting() {
        let orphan = config_map(
            "removed",
            Some("ferriscd-system/payments:/ConfigMap:payments/removed"),
        );
        let fixture = fixture(
            FakeCluster::default()
                .with_namespace("payments")
                .with_object(orphan),
        );
        fixture.commit(&[("configmap.yaml", CONFIGMAP)]);
        let mut app = fixture.app(".");
        app.spec.sync_policy = Some(SyncPolicy {
            automated: Some(AutomatedSyncPolicy {
                prune: true,
                self_heal: false,
            }),
            sync_options: None,
            retry: None,
            metric_gates: Vec::new(),
        });

        let (err, status) = reconcile_pass(&fixture, &mut app).await;
        assert!(err.is_none(), "{err:?}");
        assert_eq!(sync_state(&status).status, SyncStatus::Synced);

        app.status
            .as_mut()
            .expect("the first pass persists /status")
            .inventory
            .push(ferriscd_crd::InventoryEntry::new(
                "/ConfigMap/payments/removed",
                "v1",
            ));

        let (err, status) = reconcile_pass(&fixture, &mut app).await;
        assert!(err.is_none(), "{err:?}");

        assert_eq!(
            sync_state(&status).status,
            SyncStatus::OutOfSync,
            "with pruning enabled an orphan is a prune that is still due"
        );
        assert_eq!(ready(&status).reason, REASON_SYNC_SKIPPED);
        assert!(
            fixture.cluster.deletes().is_empty(),
            "a skip decision must never issue a delete, even with prune enabled"
        );
    }

    /// Finding H2 (c): the existing T06 contract on an executing pass — `prune: false` plus a
    /// live orphan reports `Synced` *and* names the retained orphan.
    #[tokio::test]
    async fn an_executing_pass_with_prune_disabled_reports_retained_orphans_as_synced() {
        let orphan = config_map(
            "removed",
            Some("ferriscd-system/payments:/ConfigMap:payments/removed"),
        );
        let fixture = fixture(
            FakeCluster::default()
                .with_namespace("payments")
                .with_object(orphan),
        );
        fixture.commit(&[("configmap.yaml", CONFIGMAP)]);
        let mut app = fixture.app(".");
        assert!(app.spec.sync_policy.as_ref().is_some_and(|policy| {
            policy
                .automated
                .as_ref()
                .is_some_and(|automated| !automated.prune)
        }));

        let (err, _) = reconcile_pass(&fixture, &mut app).await;
        assert!(err.is_none(), "{err:?}");

        app.status
            .as_mut()
            .expect("the first pass persists /status")
            .inventory
            .push(ferriscd_crd::InventoryEntry::new(
                "/ConfigMap/payments/removed",
                "v1",
            ));
        // Something must still need applying, otherwise the gate would skip (H2 a).
        fixture.cluster.drift(CONFIGMAP_KEY, |object| {
            object.data["data"]["key"] = json!("tampered");
        });

        let (err, status) = reconcile_pass(&fixture, &mut app).await;
        assert!(err.is_none(), "{err:?}");
        assert_eq!(
            sync_state(&status).status,
            SyncStatus::Synced,
            "an executing pass that finished every resource reports Synced"
        );
        assert!(
            ready(&status).message.contains("1 orphan(s) retained"),
            "the retained orphan must be reported: {}",
            ready(&status).message
        );
        assert!(fixture.cluster.deletes().is_empty());
    }

    /// A pass the gate **skipped** still reports the orphans it may never delete: a foreign or
    /// unmanaged orphan used to count as zero on a skipped pass, which made a permanent conflict
    /// look like "nothing to retain".
    #[tokio::test]
    async fn a_skipped_pass_still_reports_foreign_and_unmanaged_orphans() {
        let foreign = config_map(
            "foreign",
            Some("ferriscd-system/other:/ConfigMap:payments/foreign"),
        );
        let unmanaged = config_map("unmanaged", None);
        let fixture = fixture(
            FakeCluster::default()
                .with_namespace("payments")
                .with_object(foreign)
                .with_object(unmanaged),
        );
        fixture.commit(&[("configmap.yaml", CONFIGMAP)]);
        let mut app = fixture.app(".");
        // `automated: None`: the gate never executes, so nothing is applied and nothing is pruned.
        // The two orphans are still *retained*, and that must be visible in `/status`.
        app.spec.sync_policy = None;
        app.status = Some(ApplicationStatus {
            inventory: vec![
                ferriscd_crd::InventoryEntry::new("/ConfigMap/payments/foreign", "v1"),
                ferriscd_crd::InventoryEntry::new("/ConfigMap/payments/unmanaged", "v1"),
            ],
            ..ApplicationStatus::default()
        });

        let outcome = fixture
            .pipeline
            .apply(&app)
            .await
            .expect("a skipped pass is not an error");

        assert_eq!(outcome.reason, REASON_SYNC_SKIPPED, "{}", outcome.message);
        assert!(
            outcome.message.contains("2 orphan(s) retained"),
            "both orphans must be reported on a skipped pass: {}",
            outcome.message
        );
        assert!(
            fixture.cluster.deletes().is_empty(),
            "a skipped pass deletes nothing"
        );
        assert!(
            outcome
                .inventory
                .expect("inventory is always reported")
                .len()
                == 2,
            "the retained orphans stay tracked"
        );
    }

    /// Finding H7: a `spec.source.git.path` edit produces no new commit, so `selfHeal: false`
    /// must key off `lastSyncedSpecHash` and sync anyway.
    #[tokio::test]
    async fn a_spec_path_edit_with_an_unchanged_revision_executes_a_sync() {
        let fixture = fixture(FakeCluster::default().with_namespace("payments"));
        let sha = fixture.commit(&[
            ("deploy/deployment.yaml", DEPLOYMENT),
            ("config/configmap.yaml", CONFIGMAP),
        ]);
        let mut app = fixture.app("deploy");
        app.spec.sync_policy = Some(source_only_policy());

        let (err, status) = reconcile_pass(&fixture, &mut app).await;
        assert!(err.is_none(), "{err:?}");
        assert_eq!(
            fixture.cluster.applies(),
            vec![DEPLOYMENT_KEY.to_owned()],
            "only the deploy/ directory is desired by the first pass"
        );
        let old_hash = sync_state(&status)
            .last_synced_spec_hash
            .expect("the first pass persists the spec hash");

        // The operator points the Application at a different directory in the *same* commit.
        app.spec
            .source
            .as_mut()
            .expect("spec.source")
            .git
            .as_mut()
            .expect("git source")
            .path = "config".to_owned();
        let new_hash = source_spec_hash(&app.spec).expect("spec hash");
        assert_ne!(old_hash, new_hash, "a path edit must change the hash");

        let applies_before = fixture.cluster.applies().len();
        let (err, status) = reconcile_pass(&fixture, &mut app).await;
        assert!(err.is_none(), "{err:?}");
        assert_eq!(
            fixture.cluster.applies()[applies_before..],
            [CONFIGMAP_KEY.to_owned()],
            "the newly desired ConfigMap must be applied"
        );
        let condition = ready(&status);
        assert_eq!(condition.reason, REASON_SYNC_SUCCEEDED);
        assert!(
            condition.message.contains("sourceChanged"),
            "the spec hash change is the trigger: {}",
            condition.message
        );
        let sync = sync_state(&status);
        assert_eq!(
            sync.revision.as_deref(),
            Some(sha.as_str()),
            "the commit SHA did not change; only the spec did"
        );
        assert_eq!(
            sync.last_synced_spec_hash.as_deref(),
            Some(new_hash.as_str())
        );
        assert_eq!(sync.status, SyncStatus::Synced);
    }

    /// `automated: None` reports drift but never applies it; a manual operation overrides it.
    #[tokio::test]
    async fn a_manual_operation_annotation_executes_a_manual_sync() {
        let fixture = fixture(FakeCluster::default().with_namespace("payments"));
        fixture.commit(&[("configmap.yaml", CONFIGMAP)]);
        let mut app = fixture.app(".");
        app.spec.sync_policy = None;

        let (err, status) = reconcile_pass(&fixture, &mut app).await;
        assert!(err.is_none(), "{err:?}");
        assert!(
            fixture.cluster.applies().is_empty(),
            "automated: None must never apply automatically"
        );
        let condition = ready(&status);
        assert_eq!(condition.reason, REASON_SYNC_SKIPPED);
        assert!(
            condition.message.contains("automated sync is disabled"),
            "{}",
            condition.message
        );
        let sync = sync_state(&status);
        assert_eq!(sync.status, SyncStatus::OutOfSync);
        assert!(
            sync.last_synced_revision.is_none(),
            "nothing was deployed, so no sync marker may be written"
        );

        // The CLI/API requests a sync through the operation annotation.
        app.metadata.annotations = Some(operation_annotation());
        let (err, status) = reconcile_pass(&fixture, &mut app).await;
        assert!(err.is_none(), "{err:?}");
        assert_eq!(
            fixture.cluster.applies(),
            vec![CONFIGMAP_KEY.to_owned()],
            "a manual operation bypasses `automated: None`"
        );
        let condition = ready(&status);
        assert_eq!(condition.reason, REASON_SYNC_SUCCEEDED);
        assert!(
            condition.message.contains("manual"),
            "the trigger must be reported: {}",
            condition.message
        );
        let sync = sync_state(&status);
        assert_eq!(sync.status, SyncStatus::Synced);
        assert!(sync.last_synced_revision.is_some());
        assert!(sync.last_synced_spec_hash.is_some());
    }

    /// `applyOutOfSyncOnly: false` re-applies resources the diff already considers synced.
    #[tokio::test]
    async fn apply_out_of_sync_only_false_applies_synced_resources_too() {
        let fixture = fixture(FakeCluster::default().with_namespace("payments"));
        fixture.commit(&[
            ("configmap.yaml", CONFIGMAP),
            ("deployment.yaml", DEPLOYMENT),
        ]);
        let mut app = fixture.app(".");
        let (err, _) = reconcile_pass(&fixture, &mut app).await;
        assert!(err.is_none(), "{err:?}");

        // Default (`applyOutOfSyncOnly: true`) + a manual operation: nothing needs an apply.
        app.metadata.annotations = Some(operation_annotation());
        let applies_before = fixture.cluster.applies().len();
        let (err, _) = reconcile_pass(&fixture, &mut app).await;
        assert!(err.is_none(), "{err:?}");
        assert_eq!(
            fixture.cluster.applies().len(),
            applies_before,
            "an executed pass still skips synced resources by default"
        );

        // Opting out re-applies the whole desired set, in tier order.
        app.spec.sync_policy = Some(SyncPolicy {
            automated: Some(AutomatedSyncPolicy {
                prune: false,
                self_heal: true,
            }),
            sync_options: Some(SyncOptions {
                apply_out_of_sync_only: false,
                ..SyncOptions::default()
            }),
            retry: None,
            metric_gates: Vec::new(),
        });
        let applies_before = fixture.cluster.applies().len();
        let (err, status) = reconcile_pass(&fixture, &mut app).await;
        assert!(err.is_none(), "{err:?}");
        assert_eq!(
            fixture.cluster.applies()[applies_before..],
            [CONFIGMAP_KEY.to_owned(), DEPLOYMENT_KEY.to_owned()],
            "applyOutOfSyncOnly: false must patch every desired resource"
        );
        assert_eq!(sync_state(&status).status, SyncStatus::Synced);
    }

    /// Trap T10 / finding M4: an ownership conflict applies nothing, reports `OutOfSync`, and is
    /// terminal so it can never become a self-heal loop.
    #[tokio::test]
    async fn an_ownership_conflict_applies_nothing_and_reports_out_of_sync() {
        let foreign = config_map(
            "settings",
            Some("ferriscd-system/other:/ConfigMap:payments/settings"),
        );
        let fixture = fixture(
            FakeCluster::default()
                .with_namespace("payments")
                .with_object(foreign),
        );
        fixture.commit(&[("configmap.yaml", CONFIGMAP)]);
        let mut app = fixture.app(".");

        let (err, status) = reconcile_pass(&fixture, &mut app).await;
        let err = err.expect("a foreign owner must fail the reconcile");
        assert!(
            matches!(err, ReconcileError::OwnershipConflict { .. }),
            "the conflict must be classified: {err}"
        );
        assert_eq!(
            err.failure_class(),
            crate::FailureClass::Terminal,
            "no apply can fix a foreign owner, so retrying must not loop"
        );
        assert!(
            fixture.cluster.applies().is_empty(),
            "nothing may be applied when a foreign owner is detected"
        );
        assert!(
            fixture.dry_run.calls().is_empty(),
            "a doomed pass must not even dry-run the bundle"
        );
        assert_eq!(fixture.pipeline.mutating_applies(), 0);

        let persisted = status
            .as_ref()
            .expect("the failure path must patch /status");
        assert_eq!(
            persisted.sync.as_ref().map(|sync| sync.status),
            Some(SyncStatus::OutOfSync),
            "an ownership conflict must surface as OutOfSync"
        );
        let condition = ready(&status);
        assert_eq!(condition.status, ConditionStatus::False);
        assert_eq!(condition.reason, REASON_OWNERSHIP_CONFLICT);
        assert!(
            condition.message.contains("another Application"),
            "{}",
            condition.message
        );

        // A second pass is not a loop: still terminal, still zero applies.
        app.status = status;
        let (err, _) = reconcile_pass(&fixture, &mut app).await;
        assert!(err.is_some_and(|err| err.failure_class() == crate::FailureClass::Terminal));
        assert!(fixture.cluster.applies().is_empty());
    }

    // ---------------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------------

    #[test]
    fn the_sent_body_never_contains_a_status_field() {
        let mut object = config_map("settings", None);
        object
            .data
            .as_object_mut()
            .unwrap()
            .insert("status".to_owned(), json!({ "phase": "Injected" }));

        let body = apply_body(&object);
        assert!(body.data.get("status").is_none());
        assert_eq!(body.data.get("data"), Some(&json!({ "key": "value" })));
        assert!(
            object.data.get("status").is_some(),
            "the caller's object must not be mutated"
        );
    }

    #[test]
    fn a_pending_outcome_is_not_synced_and_requeues_fast() {
        let mut app = application("https://example.com/repo.git", ".", "payments");
        app.spec.requeue_after_seconds = 600;
        let execute = SyncDecision::Execute(ferriscd_engine::diff::SyncTrigger::SourceChanged);
        // A first pass: nothing exists yet, so everything is `Missing`.
        let summary = DiffSummary {
            total: 3,
            missing: 3,
            ..DiffSummary::default()
        };

        let pending = build_outcome(
            &app,
            execute,
            &summary,
            HASH,
            SyncCounts {
                health: HealthStatus::Healthy,
                desired: 3,
                applied: 1,
                pruned: 0,
                retained_orphans: 0,
                pending: 2,
                invalid_ignore_pointers: 0,
                prune_enabled: false,
                settled: false,
                ..SyncCounts::default()
            },
            "0123456789abcdef0123456789abcdef01234567".to_owned(),
            Inventory::new(),
        );
        assert_eq!(pending.reason, REASON_PENDING);
        assert_eq!(pending.requeue, Some(PENDING_REQUEUE));
        let sync = pending.sync.unwrap();
        assert_eq!(sync.status, SyncStatus::OutOfSync);
        assert!(sync.last_synced_revision.is_none());
        assert!(
            sync.last_synced_spec_hash.is_none(),
            "a pending resource means the spec hash is not yet synced"
        );
        assert!(sync.last_synced_at.is_none());

        let complete = build_outcome(
            &app,
            execute,
            &summary,
            HASH,
            SyncCounts {
                health: HealthStatus::Healthy,
                desired: 3,
                applied: 3,
                pruned: 1,
                retained_orphans: 0,
                pending: 0,
                invalid_ignore_pointers: 0,
                prune_enabled: false,
                settled: true,
                ..SyncCounts::default()
            },
            "0123456789abcdef0123456789abcdef01234567".to_owned(),
            Inventory::new(),
        );
        assert_eq!(complete.reason, REASON_SYNC_SUCCEEDED);
        assert_settled_requeue(complete.requeue, 600);
        let sync = complete.sync.as_ref().unwrap();
        assert_eq!(sync.status, SyncStatus::Synced);
        assert_eq!(
            sync.last_synced_revision.as_deref(),
            Some("0123456789abcdef0123456789abcdef01234567")
        );
        assert_eq!(
            sync.last_synced_spec_hash.as_deref(),
            Some(HASH),
            "finding H7: a successful sync persists the spec hash with the revision"
        );
        assert!(sync.last_synced_at.is_some());
        assert!(complete.message.contains("0123456"), "{}", complete.message);
        assert!(
            complete.message.contains("pruned 1"),
            "{}",
            complete.message
        );
        assert!(
            complete.message.contains("sourceChanged"),
            "the trigger must be visible: {}",
            complete.message
        );
        assert!(
            !complete.message.contains("retained"),
            "no orphan was retained: {}",
            complete.message
        );

        // A stuck orphan must be visible in `/status`, not only in a log line.
        let retained = build_outcome(
            &app,
            execute,
            &summary,
            HASH,
            SyncCounts {
                health: HealthStatus::Healthy,
                desired: 1,
                applied: 1,
                pruned: 0,
                retained_orphans: 1,
                pending: 0,
                invalid_ignore_pointers: 0,
                prune_enabled: false,
                settled: true,
                ..SyncCounts::default()
            },
            "0123456789abcdef0123456789abcdef01234567".to_owned(),
            Inventory::new(),
        );
        assert!(
            retained.message.contains("1 orphan(s) retained"),
            "{}",
            retained.message
        );
        assert_eq!(retained.reason, REASON_SYNC_SUCCEEDED);
    }

    /// A skipped pass never claims `Synced` for a drifting cluster and never advances the
    /// `lastSynced*` markers (that is what `selfHeal: false` relies on).
    #[test]
    fn a_skipped_outcome_reports_the_diff_status_and_keeps_the_markers_unset() {
        let app = application("https://example.com/repo.git", ".", "payments");
        let drifting = DiffSummary {
            total: 2,
            synced: 1,
            out_of_sync: 1,
            ..DiffSummary::default()
        };
        let outcome = build_outcome(
            &app,
            SyncDecision::Skip(ferriscd_engine::diff::SkipReason::SelfHealDisabled),
            &drifting,
            HASH,
            SyncCounts {
                health: HealthStatus::Healthy,
                desired: 2,
                applied: 0,
                pruned: 0,
                retained_orphans: 0,
                pending: 0,
                invalid_ignore_pointers: 0,
                prune_enabled: false,
                settled: false,
                ..SyncCounts::default()
            },
            "0123456789abcdef0123456789abcdef01234567".to_owned(),
            Inventory::new(),
        );

        assert_eq!(outcome.reason, REASON_SYNC_SKIPPED);
        assert!(
            outcome.message.contains("self-heal is disabled"),
            "the skip reason must be explained: {}",
            outcome.message
        );
        assert_settled_requeue(outcome.requeue, u64::from(DEFAULT_REQUEUE_AFTER_SECONDS));
        let sync = outcome.sync.expect("sync state");
        assert_eq!(
            sync.status,
            SyncStatus::OutOfSync,
            "a skipped-but-drifting application is still out of sync"
        );
        assert!(sync.last_synced_revision.is_none());
        assert!(sync.last_synced_spec_hash.is_none());
        assert!(sync.last_synced_at.is_none());

        // An already-synced cluster that the gate skipped reports `Synced` without pretending a
        // sync happened (`lastSynced*` stays `None`, so `merge_sync_state` keeps the previous
        // values instead of moving them).
        let settled = build_outcome(
            &app,
            SyncDecision::Skip(ferriscd_engine::diff::SkipReason::AlreadySynced),
            &DiffSummary {
                total: 2,
                synced: 2,
                ..DiffSummary::default()
            },
            HASH,
            SyncCounts {
                health: HealthStatus::Healthy,
                desired: 2,
                applied: 0,
                pruned: 0,
                retained_orphans: 0,
                pending: 0,
                invalid_ignore_pointers: 0,
                prune_enabled: false,
                settled: false,
                ..SyncCounts::default()
            },
            "0123456789abcdef0123456789abcdef01234567".to_owned(),
            Inventory::new(),
        );
        let sync = settled.sync.expect("sync state");
        assert_eq!(sync.status, SyncStatus::Synced);
        assert!(sync.last_synced_revision.is_none());
    }

    /// Finding H2: the controller's orphan-free status mapping, with the engine semantic intact.
    #[test]
    fn the_orphan_free_status_mapping_only_drops_orphans() {
        let orphan_only = DiffSummary {
            total: 1,
            orphaned: 1,
            ..DiffSummary::default()
        };
        // The engine keeps reporting an orphan as `OutOfSync` (pinned in `types.rs`, unchanged:
        // with pruning enabled that verdict is exactly right).
        assert_eq!(orphan_only.sync_status(), SyncStatus::OutOfSync);
        assert_eq!(
            sync_status_without_orphans(&orphan_only),
            SyncStatus::Synced
        );
        assert_eq!(
            sync_status_without_orphans(&DiffSummary::default()),
            SyncStatus::Synced,
            "an empty pass is trivially in sync"
        );

        // Drift and ownership conflicts still count: only orphans are filtered.
        for summary in [
            DiffSummary {
                total: 2,
                orphaned: 1,
                out_of_sync: 1,
                ..DiffSummary::default()
            },
            DiffSummary {
                total: 2,
                orphaned: 1,
                missing: 1,
                ..DiffSummary::default()
            },
            DiffSummary {
                total: 2,
                orphaned: 1,
                ownership_conflicts: 1,
                ..DiffSummary::default()
            },
        ] {
            assert_eq!(
                sync_status_without_orphans(&summary),
                SyncStatus::OutOfSync,
                "{summary:?}"
            );
        }
    }

    /// Findings H1/H2: the `Ready` message carries the counts a log line cannot.
    #[test]
    fn retained_orphans_and_invalid_pointers_reach_the_ready_message() {
        let mut app = application("https://example.com/repo.git", ".", "payments");
        app.spec.sync_policy = Some(source_only_policy());
        let revision = "0123456789abcdef0123456789abcdef01234567".to_owned();
        let orphan_summary = DiffSummary {
            total: 1,
            orphaned: 1,
            ..DiffSummary::default()
        };
        let counts = SyncCounts {
            health: HealthStatus::Healthy,
            desired: 0,
            applied: 0,
            pruned: 0,
            retained_orphans: 1,
            pending: 0,
            invalid_ignore_pointers: 1,
            prune_enabled: false,
            ..SyncCounts::default()
        };

        let skipped = build_outcome(
            &app,
            SyncDecision::Skip(ferriscd_engine::diff::SkipReason::SelfHealDisabled),
            &orphan_summary,
            HASH,
            counts.clone(),
            revision.clone(),
            Inventory::new(),
        );
        assert_eq!(skipped.reason, REASON_SYNC_SKIPPED);
        assert_eq!(
            skipped.sync.as_ref().map(|sync| sync.status),
            Some(SyncStatus::Synced),
            "prune: false means the retained orphan cannot pin OutOfSync"
        );
        assert!(
            skipped.message.contains("1 orphan(s) retained"),
            "{}",
            skipped.message
        );
        assert!(
            skipped
                .message
                .contains("1 invalid ignoreDifferences pointer ignored"),
            "{}",
            skipped.message
        );

        // The same message renders a plural count, and stays empty when there is nothing to say.
        let plural = build_outcome(
            &app,
            SyncDecision::Skip(ferriscd_engine::diff::SkipReason::SelfHealDisabled),
            &orphan_summary,
            HASH,
            SyncCounts {
                invalid_ignore_pointers: 3,
                ..counts
            },
            revision.clone(),
            Inventory::new(),
        );
        assert!(
            plural
                .message
                .contains("3 invalid ignoreDifferences pointers ignored"),
            "{}",
            plural.message
        );

        let clean = build_outcome(
            &app,
            SyncDecision::Skip(ferriscd_engine::diff::SkipReason::AlreadySynced),
            &DiffSummary::default(),
            HASH,
            SyncCounts::default(),
            revision,
            Inventory::new(),
        );
        assert!(
            !clean.message.contains("retained") && !clean.message.contains("ignoreDifferences"),
            "{}",
            clean.message
        );
    }

    #[test]
    fn ssa_patch_params_are_force_false_with_the_ferriscd_field_manager() {
        // The field manager must be the engine's documented default, not a drifting literal.
        let field_manager = DynamicApiApplier::field_manager();
        assert_eq!(field_manager, ferriscd_engine::default_field_manager());

        let params = apply_patch_params(&field_manager, false);
        assert!(!params.force, "unforced SSA must omit force");
        assert!(!params.dry_run);
        assert_eq!(
            params.field_manager.as_deref(),
            Some(ferriscd_engine::default_field_manager())
        );
    }

    #[test]
    fn foreign_ownership_reports_every_offending_key() {
        let resources: Vec<DesiredResource> = ["one", "two"]
            .iter()
            .map(|name| DesiredResource {
                key: ResourceKey::new("", "ConfigMap", Some("payments".to_owned()), *name),
                gvk: GroupVersionKind::parse("v1", "ConfigMap").unwrap(),
                object: config_map(name, None),
                source_file: "configmap.yaml".to_owned(),
            })
            .collect();

        let mut live: BTreeMap<ResourceKey, LiveState> = BTreeMap::new();
        for resource in &resources {
            live.insert(
                resource.key.clone(),
                LiveState::Present(
                    Box::new(resource.object.clone()),
                    Ownership::OwnedByForeign("ferriscd-system/other".to_owned()),
                ),
            );
        }
        let err = reject_foreign_ownership(&resources, &live).expect_err("foreign owners");
        let message = err.to_string();
        assert!(message.contains("2 resource(s)"), "{message}");
        assert!(message.contains("/ConfigMap/payments/one"), "{message}");
        assert!(message.contains("/ConfigMap/payments/two"), "{message}");
        assert_eq!(err.failure_class(), crate::FailureClass::Terminal);

        // No live state at all would bypass the ownership check, so it is refused instead.
        let err = reject_foreign_ownership(&resources, &BTreeMap::new())
            .expect_err("applying without a live read must be refused");
        assert!(err.to_string().contains("ownership check"), "{err}");
    }

    // ---------------------------------------------------------------------
    // Phase 09: health assessment (T09.5)
    // ---------------------------------------------------------------------

    /// A live `Deployment` that diffs `Synced` against `DEPLOYMENT` and carries a chosen status.
    fn deployment_live(generation: i64, status: serde_json::Value) -> DynamicObject {
        let mut annotation_map = serde_json::Map::new();
        annotation_map.insert(
            annotations::TRACKING_ID.to_owned(),
            json!("ferriscd-system/payments:apps/Deployment:payments/api"),
        );
        serde_json::from_value(json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {
                "name": "api",
                "namespace": "payments",
                "generation": generation,
                "annotations": annotation_map,
            },
            "spec": { "replicas": 1 },
            "status": status,
        }))
        .unwrap()
    }

    /// A `status.sync` that claims the revision in `sha` is already deployed.
    fn synced_status(sha: &str, spec_hash: &str) -> ApplicationStatus {
        ApplicationStatus {
            inventory: vec![ferriscd_crd::InventoryEntry::new(DEPLOYMENT_KEY, "v1")],
            sync: Some(SyncState {
                status: SyncStatus::Synced,
                revision: Some(sha.to_owned()),
                last_synced_revision: Some(sha.to_owned()),
                last_synced_spec_hash: Some(spec_hash.to_owned()),
                revisions: Vec::new(),
                last_synced_at: Some(now()),
            }),
            ..ApplicationStatus::default()
        }
    }

    /// `T09.5` trap guard: `Synced` and `Healthy` are different questions.
    ///
    /// The Deployment's `spec` is exactly what Git says (`Synced`, the gate skips, zero applies)
    /// while the rollout it describes is still in flight (`Progressing`).
    #[tokio::test]
    async fn a_skipped_pass_still_reports_health_and_never_claims_healthy() {
        let fixture = fixture(
            FakeCluster::default()
                .with_namespace("payments")
                // The previous rollout's counters: `observedGeneration` 1 vs `generation` 2.
                .with_object(deployment_live(
                    2,
                    json!({
                        "observedGeneration": 1,
                        "replicas": 1,
                        "updatedReplicas": 1,
                        "availableReplicas": 1,
                        "readyReplicas": 1,
                    }),
                )),
        );
        let sha = fixture.commit(&[("deployment.yaml", DEPLOYMENT)]);
        let mut app = fixture.app(".");
        let spec_hash = source_spec_hash(&app.spec).expect("spec hash");
        app.status = Some(synced_status(&sha, &spec_hash));

        let outcome = fixture
            .pipeline
            .apply(&app)
            .await
            .expect("apply must succeed");

        assert!(
            fixture.cluster.applies().is_empty(),
            "nothing drifted, so the gate must issue zero applies: {:?}",
            fixture.cluster.applies()
        );
        assert_eq!(
            outcome.sync.as_ref().map(|sync| sync.status),
            Some(SyncStatus::Synced),
            "the spec matches Git, so the sync status is Synced"
        );
        assert_eq!(outcome.reason, REASON_SYNC_SKIPPED);

        let health = outcome.health.as_ref().expect("health must be reported");
        assert_eq!(
            health.status,
            HealthStatus::Progressing,
            "a stale observedGeneration is not healthy: {:?}",
            health.message
        );
        assert!(
            health
                .message
                .as_deref()
                .is_some_and(|message| message.contains("Deployment")),
            "the message must name the resource: {:?}",
            health.message
        );

        let resources = outcome.resources.as_ref().expect("per-resource health");
        assert_eq!(resources.len(), 1);
        assert_eq!(resources[0].key, DEPLOYMENT_KEY);
        assert_eq!(
            resources[0].version, "v1",
            "the version hint comes from the inventory"
        );
        assert_eq!(resources[0].health, HealthStatus::Progressing);
        assert!(
            resources[0].message.contains("observe generation"),
            "{}",
            resources[0].message
        );

        // A converging Application is polled fast so the next verdict is seconds old, not minutes.
        assert_eq!(outcome.requeue, Some(PROGRESSING_REQUEUE));
    }

    /// The bad-image case, hermetically: `Synced`, `Degraded`, and a *settled* requeue interval.
    #[tokio::test]
    async fn a_synced_but_degraded_workload_is_degraded_and_requeues_at_the_configured_interval() {
        let fixture = fixture(
            FakeCluster::default()
                .with_namespace("payments")
                .with_object(deployment_live(
                    2,
                    json!({
                        "observedGeneration": 2,
                        "replicas": 1,
                        "updatedReplicas": 1,
                        "availableReplicas": 0,
                        "readyReplicas": 0,
                        "conditions": [{
                            "type": "Progressing",
                            "status": "False",
                            "reason": "ProgressDeadlineExceeded",
                            "message": "ReplicaSet \"api-6f9\" has timed out progressing.",
                        }],
                    }),
                )),
        );
        fixture.commit(&[("deployment.yaml", DEPLOYMENT)]);
        let app = fixture.app(".");

        let outcome = fixture
            .pipeline
            .apply(&app)
            .await
            .expect("apply must succeed");

        assert_eq!(
            outcome.sync.as_ref().map(|sync| sync.status),
            Some(SyncStatus::Synced)
        );
        let health = outcome.health.as_ref().expect("health must be reported");
        assert_eq!(health.status, HealthStatus::Degraded);
        assert!(
            health
                .message
                .as_deref()
                .is_some_and(|message| message.contains("progress deadline")),
            "{:?}",
            health.message
        );
        // Degraded is settled: a faster poll cannot change it, so the full interval is used.
        assert_settled_requeue(outcome.requeue, u64::from(DEFAULT_REQUEUE_AFTER_SECONDS));
    }

    #[tokio::test]
    async fn a_healthy_application_reports_healthy_and_requeues_slowly() {
        let fixture = fixture(
            FakeCluster::default()
                .with_namespace("payments")
                .with_object(deployment_live(
                    2,
                    json!({
                        "observedGeneration": 2,
                        "replicas": 1,
                        "updatedReplicas": 1,
                        "availableReplicas": 1,
                        "readyReplicas": 1,
                    }),
                )),
        );
        fixture.commit(&[("deployment.yaml", DEPLOYMENT)]);
        let mut app = fixture.app(".");
        app.spec.requeue_after_seconds = 300;

        let outcome = fixture
            .pipeline
            .apply(&app)
            .await
            .expect("apply must succeed");

        assert_eq!(
            outcome.health.as_ref().map(|health| health.status),
            Some(HealthStatus::Healthy)
        );
        assert_eq!(
            outcome
                .health
                .as_ref()
                .and_then(|health| health.message.clone()),
            Some("all 1 resource(s) are healthy".to_owned())
        );
        let requeue = outcome.requeue.expect("a settled pass requeues");
        assert!(
            requeue >= Duration::from_secs(270) && requeue <= Duration::from_secs(330),
            "a settled Application uses spec.requeueAfterSeconds spread by bounded jitter, got {requeue:?}"
        );
    }

    /// The adaptive requeue table (`T09.5`).
    #[test]
    fn plan_requeue_polls_fast_only_while_converging() {
        let mut app = application("https://example.com/repo.git", ".", "payments");
        app.spec.requeue_after_seconds = 180;
        assert_eq!(
            plan_requeue_neutral(true, 2, HealthStatus::Healthy, &app, None, None),
            PENDING_REQUEUE,
            "a deferred CRD/namespace is retried quickly regardless of health"
        );
        assert_eq!(
            plan_requeue_neutral(true, 0, HealthStatus::Progressing, &app, None, None),
            PROGRESSING_REQUEUE
        );
        assert_eq!(
            plan_requeue_neutral(false, 0, HealthStatus::Progressing, &app, None, None),
            PROGRESSING_REQUEUE,
            "a skipped pass still polls fast while a rollout converges"
        );
        for settled in [
            HealthStatus::Healthy,
            HealthStatus::Degraded,
            HealthStatus::Suspended,
            HealthStatus::Missing,
            HealthStatus::Unknown,
        ] {
            assert_eq!(
                plan_requeue_neutral(true, 0, settled, &app, None, None),
                Duration::from_secs(180),
                "{settled:?} is settled"
            );
        }

        // The progressing interval never *lengthens* an operator's explicit faster interval.
        app.spec.requeue_after_seconds = 3;
        assert_eq!(
            plan_requeue_neutral(true, 0, HealthStatus::Progressing, &app, None, None),
            Duration::from_secs(3)
        );
        assert_eq!(
            plan_requeue_neutral(true, 1, HealthStatus::Progressing, &app, None, None),
            PENDING_REQUEUE,
            "a pending dependency outranks the health interval"
        );

        // `T17.4`: a blocking sync window is the tightest bound, whatever the other inputs say.
        app.spec.requeue_after_seconds = 180;
        let boundary = Some(Duration::from_secs(45));
        assert_eq!(
            plan_requeue_neutral(false, 0, HealthStatus::Healthy, &app, None, boundary),
            Duration::from_secs(45),
            "a blocked pass wakes at the window boundary, not on its periodic interval"
        );
        // While converging, the shorter of the two wins: a 10 s health poll is still a 10 s poll
        // when the window closes in 45 s, and a 10 s window boundary shortens the health poll.
        assert_eq!(
            plan_requeue_neutral(false, 0, HealthStatus::Progressing, &app, None, boundary),
            PROGRESSING_REQUEUE,
            "the boundary never lengthens the converging interval"
        );
        assert_eq!(
            plan_requeue_neutral(
                false,
                0,
                HealthStatus::Progressing,
                &app,
                None,
                Some(Duration::from_secs(4))
            ),
            Duration::from_secs(4),
            "a boundary inside the converging interval shortens it"
        );
        assert_eq!(
            plan_requeue_neutral(true, 0, HealthStatus::Healthy, &app, None, boundary),
            Duration::from_secs(45),
            "the next window transition is also a wake-up point: automation must re-evaluate a \
             settled pass exactly when a deny window is about to open"
        );
        assert_eq!(
            plan_requeue_neutral(
                false,
                0,
                HealthStatus::Healthy,
                &app,
                Some(Duration::from_secs(90)),
                boundary
            ),
            Duration::from_secs(45),
            "an operation hint never sleeps past the boundary either"
        );
        assert_eq!(
            plan_requeue_neutral(
                false,
                0,
                HealthStatus::Healthy,
                &app,
                Some(Duration::from_secs(5)),
                boundary
            ),
            Duration::from_secs(5),
            "a shorter hint still wins (min, not override)"
        );
        app.spec.requeue_after_seconds = 3;
    }

    /// The steady-state interval is the only path that spreads its delay (`AUD-020`).
    #[test]
    fn plan_requeue_jitters_only_the_steady_state_interval() {
        use crate::controller::REQUEUE_JITTER;
        let mut app = application("https://example.com/repo.git", ".", "payments");
        app.spec.requeue_after_seconds = 180;
        let configured = Duration::from_secs(180);
        let low = configured.mul_f64(1.0 - REQUEUE_JITTER);
        let high = configured.mul_f64(1.0 + REQUEUE_JITTER);

        // Every draw lands inside the symmetric bound, and the extremes are the bound itself.
        for draw in [0.0, 0.13, 0.5, 0.87, 0.999_999] {
            let delay = plan_requeue_with(false, 0, HealthStatus::Healthy, &app, None, None, draw);
            assert!(
                delay >= low && delay <= high,
                "{draw} -> {delay:?} out of bounds"
            );
        }
        assert_eq!(
            plan_requeue_with(false, 0, HealthStatus::Healthy, &app, None, None, 0.0),
            low
        );
        assert_eq!(
            plan_requeue_with(false, 0, HealthStatus::Healthy, &app, None, None, 1.0),
            high
        );

        // Two applications drawn independently no longer agree to the millisecond.
        let a = plan_requeue_with(false, 0, HealthStatus::Healthy, &app, None, None, 0.1);
        let b = plan_requeue_with(false, 0, HealthStatus::Healthy, &app, None, None, 0.9);
        assert_ne!(a, b, "the point of the jitter is that they differ");

        // A pending dependency, a converging rollout, and a window boundary stay exact: those passes
        // are waiting on an event, not on a timer, so a spread delay would hide the instant it fires.
        for draw in [0.0, 0.5, 1.0] {
            assert_eq!(
                plan_requeue_with(true, 2, HealthStatus::Healthy, &app, None, None, draw),
                PENDING_REQUEUE
            );
            assert_eq!(
                plan_requeue_with(false, 0, HealthStatus::Progressing, &app, None, None, draw),
                PROGRESSING_REQUEUE
            );
            assert_eq!(
                plan_requeue_with(
                    false,
                    0,
                    HealthStatus::Healthy,
                    &app,
                    None,
                    Some(Duration::from_secs(45)),
                    draw
                ),
                Duration::from_secs(45)
            );
        }
    }

    #[test]
    fn health_inputs_cover_every_live_state() {
        let missing = ResourceKey::new(
            "".to_owned(),
            "ConfigMap".to_owned(),
            Some("payments".to_owned()),
            "settings".to_owned(),
        );
        let deferred = ResourceKey::new(
            "example.com".to_owned(),
            "Widget".to_owned(),
            Some("payments".to_owned()),
            "one".to_owned(),
        );
        let desired: Vec<DesiredResource> = [&missing, &deferred]
            .iter()
            .map(|key| DesiredResource {
                key: (*key).clone(),
                gvk: ferriscd_engine::manifest::GroupVersionKind::parse("v1", &key.kind)
                    .expect("gvk"),
                object: config_map(&key.name, None),
                source_file: "fixture.yaml".to_owned(),
            })
            .collect();

        let mut live: LiveStateMap = BTreeMap::new();
        live.insert(missing.clone(), LiveState::Missing);
        live.insert(deferred.clone(), LiveState::DeferredPendingCrd);

        let planned: BTreeSet<ResourceKey> = BTreeSet::new();
        let inputs = health_inputs(&desired, &live, &Inventory::new(), &planned);
        assert_eq!(inputs.len(), 2);
        assert!(matches!(inputs[0].observation, Observation::Missing));
        assert!(matches!(inputs[1].observation, Observation::Pending(_)));

        // A resource this pass applied is not `Missing`: the live read simply predates the write.
        let applied = inventory::inventory_from_desired(&desired);
        let inputs = health_inputs(&desired, &live, &applied, &planned);
        assert!(
            matches!(
                inputs[0].observation,
                Observation::AppliedAwaitingObservation
            ),
            "an applied resource must not be reported Missing"
        );

        // Finding M3: a resource a *later* wave of the running operation owns has deliberately not
        // been created yet, so it is scheduled (`Progressing`), never `Missing` — and the explicit
        // "applied this pass" observation still wins over it.
        let scheduled: BTreeSet<ResourceKey> = BTreeSet::from([missing.clone()]);
        let inputs = health_inputs(&desired, &live, &Inventory::new(), &scheduled);
        assert!(
            matches!(inputs[0].observation, Observation::Pending(_)),
            "a scheduled wave must be Progressing, not Missing: {:?}",
            inputs[0].observation
        );
        assert!(matches!(inputs[1].observation, Observation::Pending(_)));
        let inputs = health_inputs(&desired, &live, &applied, &scheduled);
        assert!(matches!(
            inputs[0].observation,
            Observation::AppliedAwaitingObservation
        ));

        // A kind whose CRD disappeared is not this pass's health business.
        let mut gone: LiveStateMap = BTreeMap::new();
        gone.insert(missing.clone(), LiveState::OrphanGvkGone);
        assert!(health_inputs(&desired, &gone, &Inventory::new(), &scheduled).is_empty());
    }

    #[test]
    fn empty_outcome_fields_leave_other_status_fields_untouched() {
        // `apply_once` only writes what the pipeline reports; unrelated status fields owned
        // by other phases must survive (health, history, operationState, conditions).
        let mut status = ApplicationStatus {
            health: Some(HealthState::new(HealthStatus::Healthy)),
            ..ApplicationStatus::default()
        };
        let before = status.clone();
        let outcome = ApplyOutcome::ready(REASON_SYNC_SUCCEEDED, "done");
        // A `v1.0` single-source spec: the only predicate `apply_outcome_status` forwards to
        // `merge_sync_state` is whether `spec.sources` is declared, and this test reports no sync
        // state at all, so either shape proves the untouched-field rule.
        let spec: ApplicationSpec = serde_json::from_value(json!({
            "source": {"git": {"repoURL": "https://example.com/repo.git"}},
            "destination": {"namespace": "payments"},
        }))
        .expect("a valid v1.0 spec");
        crate::reconcile::apply_outcome_status(&mut status, &spec, &outcome);
        assert_eq!(status.health, before.health);
        assert!(status.inventory.is_empty());
        assert!(status.sync.is_none());
        assert!(status.conditions.is_empty());
    }

    // ---------------------------------------------------------------------
    // Phase 11: rendering through the Application CR (`T11.1`)
    // ---------------------------------------------------------------------

    /// A committed kustomization is *not* a raw manifest: the pre-Phase-11 controller tried to
    /// parse `kustomization.yaml` as a Kubernetes object and failed with a missing-`kind`
    /// validation error. Rendering through the CR must instead run the renderer, parse its output,
    /// and apply the rendered resource.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_kustomize_application_renders_through_the_cr() {
        let fake = FakeRenderer::new(
            "kustomize",
            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: settings\ndata:\n  key: rendered\n",
        );
        let fixture = fixture_with_renderers(
            FakeCluster::default().with_namespace("payments"),
            RendererBinaries {
                kustomize: Some(fake.path().to_path_buf()),
                ..RendererBinaries::default()
            },
        );
        fixture.commit(&[
            (
                "kustomization.yaml",
                "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources:\n  - configmap.yaml\n",
            ),
            ("configmap.yaml", CONFIGMAP),
        ]);

        let mut app = fixture.app(".");
        app.spec.source.as_mut().expect("spec.source").renderer =
            RendererSpec::Kustomize(ferriscd_crd::KustomizeRenderer {
                kustomization_path: None,
                images: Vec::new(),
            });

        let outcome = fixture
            .pipeline
            .apply(&app)
            .await
            .expect("a kustomize Application must render through the CR");

        assert_eq!(
            fixture.cluster.applies(),
            vec![CONFIGMAP_KEY.to_owned()],
            "the rendered resource must be applied"
        );
        assert_eq!(
            outcome.inventory.as_ref().expect("inventory").len(),
            1,
            "the rendered resource — not `kustomization.yaml` — is what enters the inventory"
        );
        assert_eq!(fake.invocations(), 1, "the renderer must have been invoked");

        // The render cache is wired into the controller: an unchanged commit renders once.
        fixture.pipeline.apply(&app).await.expect("second pass");
        assert_eq!(
            fake.invocations(),
            1,
            "a repeated pass at the same commit must hit the render cache"
        );
        let stats = fixture.pipeline.render_cache_stats();
        assert_eq!(stats.misses, 1, "{stats:?}");
        assert!(stats.hits >= 1, "{stats:?}");
    }

    /// **`T15.1` verification:** a real pass records the Git fetch duration and bridges the render
    /// cache's own `hits`/`misses` into `ferriscd_render_cache_total{outcome=...}` — the metric is
    /// the engine's counter, not a second bookkeeping copy.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_pass_records_git_fetch_and_render_cache_metrics() {
        let fake = FakeRenderer::new(
            "kustomize",
            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: settings\ndata:\n  key: rendered\n",
        );
        let metrics = crate::metrics::Metrics::with_fixed_series();
        // The fixture owns the pipeline, and `with_metrics` consumes it: rebuild the fixture with
        // the recorder attached rather than mutating a shared pipeline.
        let fixture = with_metrics(
            fixture_with_renderers(
                FakeCluster::default().with_namespace("payments"),
                RendererBinaries {
                    kustomize: Some(fake.path().to_path_buf()),
                    ..RendererBinaries::default()
                },
            ),
            &metrics,
        );
        fixture.commit(&[
            (
                "kustomization.yaml",
                "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources:\n  - configmap.yaml\n",
            ),
            ("configmap.yaml", CONFIGMAP),
        ]);
        let mut app = fixture.app(".");
        app.spec.source.as_mut().expect("spec.source").renderer =
            RendererSpec::Kustomize(ferriscd_crd::KustomizeRenderer {
                kustomization_path: None,
                images: Vec::new(),
            });

        // Two passes at the same commit: one render (a miss) and one cache hit.
        fixture.pipeline.apply(&app).await.expect("first pass");
        fixture.pipeline.apply(&app).await.expect("second pass");
        assert_eq!(
            fake.invocations(),
            1,
            "the second pass must be served from the render cache"
        );

        let body = metrics.encode().expect("the registry encodes");
        let samples = crate::metrics::exposition::parse(&body);
        for (outcome, expected) in [("miss", "1"), ("hit", "1")] {
            assert_eq!(
                crate::metrics::exposition::value_of(
                    &samples,
                    crate::metrics::RENDER_CACHE_TOTAL,
                    &[("outcome", outcome)],
                    &body
                ),
                expected,
                "the bridge must report the engine's own cache counters:\n{body}"
            );
        }
        assert_eq!(
            crate::metrics::exposition::value_of(
                &samples,
                &format!("{}_count", crate::metrics::GIT_FETCH_DURATION_SECONDS),
                &[],
                &body
            ),
            "2",
            "one Git resolve/checkout per pass:\n{body}"
        );
        // Finding H1, at the call site: `record_git_fetch` already forwards to the labelled family,
        // so a pass must advance `source_kind="git"` exactly once. Recording both here read `4`.
        assert_eq!(
            crate::metrics::exposition::value_of(
                &samples,
                &format!("{}_count", crate::metrics::SOURCE_FETCH_DURATION_SECONDS),
                &[("source_kind", "git")],
                &body
            ),
            "2",
            "one `source_kind=\"git\"` observation per pass, not two:\n{body}"
        );
        // The histogram carries no label at all, so neither the repository URL nor an error can
        // widen it.
        for sample in crate::metrics::exposition::samples_of(
            &samples,
            crate::metrics::GIT_FETCH_DURATION_SECONDS,
        ) {
            let labels: Vec<&str> = sample.labels.keys().map(String::as_str).collect();
            assert!(
                labels.is_empty() || labels == vec!["le"],
                "the Git fetch histogram must stay label-free: {labels:?}\n{body}"
            );
        }
    }

    /// The Helm path renders offline with the **discovered** cluster version, so
    /// `.Capabilities.KubeVersion` matches the destination instead of helm's built-in default.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_helm_application_renders_with_the_discovered_kube_version() {
        let fake = FakeRenderer::new(
            "helm",
            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: render-settings\n  namespace: payments\n",
        );
        let fixture = fixture_with_renderers(
            FakeCluster::default().with_namespace("payments"),
            RendererBinaries {
                helm: Some(fake.path().to_path_buf()),
                ..RendererBinaries::default()
            },
        );
        fixture.commit(&[
            ("Chart.yaml", "apiVersion: v2\nname: demo\nversion: 0.1.0\n"),
            ("values.yaml", "replicaCount: 1\n"),
        ]);

        let mut app = fixture.app(".");
        app.spec.source.as_mut().expect("spec.source").renderer =
            RendererSpec::Helm(ferriscd_crd::HelmRenderer {
                release_name: None,
                value_files: Vec::new(),
                include_crds: false,
            });

        fixture
            .pipeline
            .apply(&app)
            .await
            .expect("a helm Application must render through the CR");

        assert_eq!(
            fixture.cluster.applies(),
            vec!["/ConfigMap/payments/render-settings".to_owned()],
            "the rendered object must reach the applier"
        );

        // Finding H2/M3: the render argv carries the *discovered* cluster version, so
        // `.Capabilities.KubeVersion` reflects the destination cluster instead of helm's default.
        let args = fake.recorded_args();
        assert!(
            args.windows(2)
                .any(|window| window[0] == "--kube-version" && window[1] == "v1.35.0"),
            "the discovered kube version must reach helm template: {args:?}"
        );
        assert!(
            args.windows(2)
                .any(|window| window[0] == "--namespace" && window[1] == "payments"),
            "the destination namespace must reach helm template: {args:?}"
        );
    }

    // ---------------------------------------------------------------------
    // Phase 12: `AppProject` policy (`T12.1`) and the namespace scope (`T12.2`)
    // ---------------------------------------------------------------------

    /// A manifest set that the permissive `default` project accepts.
    const POLICY_CONFIGMAP: &str = r#"
apiVersion: v1
kind: ConfigMap
metadata:
  name: settings
data:
  key: value
"#;

    /// The same manifest, but hardcoding a namespace the project does not own: the classic
    /// `AppProject` bypass (`spec.destination.namespace` is `payments`, the manifest says
    /// `kube-system`).
    const CONFIGMAP_IN_KUBE_SYSTEM: &str = r#"
apiVersion: v1
kind: ConfigMap
metadata:
  name: settings
  namespace: kube-system
data:
  key: value
"#;

    /// A cluster-scoped resource no project whitelists by default.
    const CLUSTER_ROLE: &str = r#"
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: escalation
rules:
  - apiGroups: ["*"]
    resources: ["*"]
    verbs: ["*"]
"#;

    /// An `Application` in a tenant namespace, with an optional ServiceAccount (`T12.2`).
    fn tenant_application(
        fixture: &Fixture,
        namespace: &str,
        service_account: Option<&str>,
    ) -> Application {
        let mut app = fixture.app(".");
        app.metadata.namespace = Some(namespace.to_owned());
        app.spec.project = "payments".to_owned();
        app.spec.service_account_name = service_account.map(str::to_owned);
        app
    }

    fn tenant_scope(namespaces: &[&str]) -> ApplicationScope {
        ApplicationScope::new(
            "ferriscd-system",
            ApplicationNamespaces::Listed(namespaces.iter().map(|ns| (*ns).to_owned()).collect()),
        )
    }

    /// A `payments` project that additionally authorizes `team-a` and one ServiceAccount.
    fn tenant_project() -> AppProject {
        serde_saphyr::from_str(
            r#"
apiVersion: ferriscd.io/v1alpha1
kind: AppProject
metadata:
  name: payments
  namespace: ferriscd-system
spec:
  sourceRepos:
    - "*"
  sourceNamespaces:
    - ferriscd-system
    - team-a
  destinations:
    - cluster: in-cluster
      namespace: payments
  clusterResourceWhitelist:
    - group: ""
      kind: Namespace
  namespaceResourceWhitelist:
    - group: "*"
      kind: "*"
  allowedServiceAccounts:
    # A ServiceAccount always resolves in the *destination* namespace, never in the tenant's own
    # namespace (ADR-007 / MASTER_PLAN §5).
    - payments/deployer
"#,
        )
        .expect("tenant project must parse")
    }

    #[tokio::test]
    async fn a_missing_project_is_a_terminal_denial_before_any_work() {
        let fixture = fixture_with_policy(
            FakeCluster::default().with_namespace("payments"),
            FakeProjectSource::default(),
            ApplicationScope::default(),
        );
        fixture.commit(&[("configmap.yaml", POLICY_CONFIGMAP)]);
        let app = fixture.app(".");

        let err = fixture
            .pipeline
            .apply(&app)
            .await
            .expect_err("a missing AppProject must never be treated as permissive");
        assert!(
            matches!(
                err,
                ReconcileError::Policy(PolicyError::ProjectNotFound { .. })
            ),
            "expected ProjectNotFound, got {err:?}"
        );
        assert_eq!(
            err.failure_class(),
            crate::FailureClass::Terminal,
            "a policy violation is deterministic"
        );
        assert!(err.to_string().contains("default"), "{err}");
        assert_eq!(fixture.projects.reads(), vec!["default".to_owned()]);
        // Nothing was read from Git, diffed, or applied.
        assert_eq!(fixture.git.resolve_calls(), 0);
        assert!(fixture.dry_run.calls().is_empty());
        assert!(fixture.cluster.applies().is_empty());
    }

    /// **`T18.4`.** A pipeline with no registry client must refuse an OCI source *terminally and
    /// before any fetch*: never fall through to a Git clone of an empty URL, never render an empty
    /// bundle. (The production controller always wires one; this is the honest failure of a build or
    /// a wiring that does not.)
    #[tokio::test]
    async fn an_oci_source_without_a_registry_client_is_refused_terminally() {
        let fixture = fixture(FakeCluster::default().with_namespace("payments"));
        let app = oci_app("oci://ghcr.io/example/payments", Some("1.4.2"), None, "");
        assert!(
            app.spec.validate().is_ok(),
            "the spec itself must be valid: the refusal is about this build's pipeline"
        );

        let err = fixture
            .pipeline
            .apply(&app)
            .await
            .expect_err("an OCI source must be refused, not silently rendered");
        assert!(matches!(err, ReconcileError::Invalid { .. }), "{err:?}");
        assert_eq!(err.failure_class(), crate::FailureClass::Terminal);
        let message = err.to_string();
        assert!(message.contains("spec.source.oci"), "{message}");
        assert!(message.contains("No artifact was fetched"), "{message}");
        // Nothing was read from Git, diffed, or applied.
        assert_eq!(fixture.git.resolve_calls(), 0);
        assert!(fixture.dry_run.calls().is_empty());
        assert!(fixture.cluster.applies().is_empty());
    }

    /// **`T18.4` end-to-end, offline.** An OCI artifact renders through the *same* pipeline as a
    /// Git checkout, records its `sha256:<64-hex>` digest as the revision, and lands in
    /// `status.history` with a redacted `oci://` source summary — with no registry, no Git and no
    /// renderer subprocess.
    #[tokio::test]
    async fn an_oci_artifact_renders_offline_and_records_its_digest() {
        let (client, digest) = oci_client_with(
            "oci://ghcr.io/example/payments",
            "1.4.2",
            &[("configmap.yaml", POLICY_CONFIGMAP)],
        );
        let fixture = with_oci(
            fixture(FakeCluster::default().with_namespace("payments")),
            client,
        );
        let app = oci_app("oci://ghcr.io/example/payments", Some("1.4.2"), None, "");

        let outcome = fixture
            .pipeline
            .apply(&app)
            .await
            .expect("the artifact renders");
        assert_eq!(
            outcome.sync.as_ref().and_then(|sync| sync.revision.clone()),
            Some(digest.clone()),
            "status.sync.revision carries the manifest digest, exactly like a commit SHA"
        );
        let history = outcome.history.clone().expect("history");
        let entry = history.first().expect("one history entry");
        assert_eq!(entry.revision.as_deref(), Some(digest.as_str()));
        let summary = entry.source_summary.clone().expect("a source summary");
        assert_eq!(summary.repo_url, "oci://ghcr.io/example/payments");
        assert_eq!(summary.target_revision, "1.4.2");

        // `generateName`-free fixture: the rendered ConfigMap really reached the applier.
        fixture.cluster.seed_applied();
        assert_eq!(
            fixture
                .cluster
                .live_pointer(CONFIGMAP_KEY, "/data/key")
                .as_deref(),
            Some("value"),
            "the artifact's manifest is what reached the cluster: {:?}",
            fixture.cluster.applies()
        );
        // No Git work at all, and the digest is a digests-shaped revision.
        assert_eq!(fixture.git.resolve_calls(), 0);
        assert!(digest.starts_with("sha256:"), "{digest}");
        assert_eq!(digest.len(), "sha256:".len() + 64);
    }

    /// **Trap guard (`T18.4`).** `AppProjectPolicy::check_application` runs *before* the registry
    /// client is consulted, so an unauthorized `oci://` URL cannot become an SSRF probe against an
    /// internal registry — and no credential is resolved for it either.
    #[tokio::test]
    async fn an_unauthorized_oci_url_never_reaches_the_registry_client() {
        let (client, _digest) = oci_client_with(
            "oci://ghcr.io/evil/payments",
            "1.4.2",
            &[("configmap.yaml", POLICY_CONFIGMAP)],
        );
        let projects = FakeProjectSource::default().with_project(oci_only_project());
        let credentials = Arc::new(FakeCredentialSource::returning(
            RepoCredentials::HttpBasic {
                username: "robot".to_owned(),
                password: "s3cr3t".to_owned(),
            },
        ));
        let fixture = with_oci(
            fixture_with_policy(
                FakeCluster::default().with_namespace("payments"),
                projects,
                ApplicationScope::default(),
            ),
            client.clone(),
        );
        // The credential seam has to be wired too, to prove it is not asked either.
        let fixture = Fixture {
            pipeline: fixture
                .pipeline
                .with_credential_source(credentials.clone() as Arc<dyn CredentialSource>),
            git: fixture.git,
            cluster: fixture.cluster,
            discovery: fixture.discovery,
            dry_run: fixture.dry_run,
            projects: fixture.projects,
            impersonation: fixture.impersonation,
            repo_url: fixture.repo_url,
            _temp: fixture._temp,
        };

        let mut app = oci_app("oci://ghcr.io/evil/payments", Some("1.4.2"), None, "");
        app.spec.project = "oci".to_owned();
        let err = fixture
            .pipeline
            .apply(&app)
            .await
            .expect_err("the project does not list this registry");
        assert!(
            matches!(
                err,
                ReconcileError::Policy(PolicyError::SourceRepoNotAllowed { .. })
            ),
            "expected SourceRepoNotAllowed, got {err:?}"
        );
        assert_eq!(err.failure_class(), crate::FailureClass::Terminal);
        assert!(
            client.resolves().is_empty(),
            "no registry probe may happen before the project authorizes the URL: {:?}",
            client.resolves()
        );
        assert!(client.fetches().is_empty(), "{:?}", client.fetches());
        assert!(
            credentials.lookups().is_empty(),
            "no credential may be resolved for a denied registry: {:?}",
            credentials.lookups()
        );
        assert!(fixture.cluster.applies().is_empty());

        // Non-vacuity: the very same client, credential seam and project *do* reach the registry
        // for a URL the project lists, so the assertions above are about the policy — not about a
        // fixture that could never have fetched anything.
        let mut permitted = app.clone();
        permitted.spec.source.as_mut().expect("spec.source").oci =
            Some(ferriscd_crd::OciSourceSpec {
                url: "oci://ghcr.io/evil/payments".to_owned(),
                tag: Some("1.4.2".to_owned()),
                digest: None,
                path: String::new(),
            });
        // `oci_only_project` lists `oci://ghcr.io/example/*`, so this is still denied…
        assert!(fixture.pipeline.apply(&permitted).await.is_err());
        // …while the same wiring allows a listed reference. (The fake has no artifact registered
        // for it, so the pass fails *after* the policy — which is exactly the point: it reached the
        // client.)
        let mut allowed = permitted.clone();
        allowed.spec.source.as_mut().expect("spec.source").oci =
            Some(ferriscd_crd::OciSourceSpec {
                url: "oci://ghcr.io/example/payments".to_owned(),
                tag: Some("1.4.2".to_owned()),
                digest: None,
                path: String::new(),
            });
        let reached = fixture
            .pipeline
            .apply(&allowed)
            .await
            .expect_err("no artifact");
        assert!(
            !matches!(reached, ReconcileError::Policy(_)),
            "a listed reference must get past the policy: {reached:?}"
        );
        assert_eq!(
            client.resolves().len(),
            1,
            "the allowed URL did reach the registry"
        );
    }

    /// **`T18.4` non-functional criterion.** A digest that is already rendered costs **zero**
    /// registry requests and **zero** renderer runs on the next pass.
    #[tokio::test]
    async fn a_cached_oci_digest_costs_no_registry_fetch_and_no_render() {
        let (client, digest) = oci_client_with(
            "oci://ghcr.io/example/payments",
            "1.4.2",
            &[("configmap.yaml", POLICY_CONFIGMAP)],
        );
        let fixture = with_oci(
            fixture(FakeCluster::default().with_namespace("payments")),
            client.clone(),
        );
        // Pin the digest: with a digest in hand there is nothing left to resolve.
        let mut app = oci_app(
            "oci://ghcr.io/example/payments",
            None,
            Some(digest.as_str()),
            "",
        );

        let first = fixture.pipeline.apply(&app).await.expect("first pass");
        assert_eq!(
            first
                .sync
                .as_ref()
                .and_then(|sync| sync.revision.clone())
                .as_deref(),
            Some(digest.as_str())
        );
        assert_eq!(client.fetches().len(), 1, "the first pass downloads once");
        let after_first = fixture.pipeline.render.cache().stats();
        assert_eq!(after_first.misses, 1, "the first pass renders once");

        // The second pass re-runs `fetch_desired` (a periodic requeue does exactly this).
        app.status = Some(ApplicationStatus {
            sync: first.sync.clone(),
            operation_state: first.operation_state.clone(),
            history: first.history.clone().unwrap_or_default(),
            ..ApplicationStatus::default()
        });
        let second = fixture.pipeline.apply(&app).await.expect("second pass");
        assert_eq!(
            second
                .sync
                .as_ref()
                .and_then(|sync| sync.revision.clone())
                .as_deref(),
            Some(digest.as_str())
        );
        assert_eq!(
            client.fetches().len(),
            1,
            "a cached digest must not download the layer again: {:?}",
            client.fetches()
        );
        assert!(
            client.resolves().is_empty(),
            "a pinned digest needs no registry round trip at all: {:?}",
            client.resolves()
        );
        let after_second = fixture.pipeline.render.cache().stats();
        assert_eq!(
            after_second.misses, after_first.misses,
            "a cached digest must not start a renderer"
        );
        assert!(
            after_second.hits > after_first.hits,
            "the probe is served from the cache: {after_second:?}"
        );
    }

    /// **Finding M2.** A tag *and* a digest on a cold cache: the tag is resolved first, so a moved
    /// tag is the terminal `OciDigestMismatch` the CRD documents — and the artifact is never
    /// downloaded against a pin the registry has already contradicted.
    #[tokio::test]
    async fn a_moved_tag_beside_a_pinned_digest_fails_terminally_before_the_download() {
        let (client, digest) = oci_client_with(
            "oci://ghcr.io/example/payments",
            "1.4.2",
            &[("configmap.yaml", POLICY_CONFIGMAP)],
        );
        let fixture = with_oci(
            fixture(FakeCluster::default().with_namespace("payments")),
            client.clone(),
        );
        // A syntactically valid digest that is not what the tag resolves to.
        let stale = format!("sha256:{}", "0".repeat(64));
        assert_ne!(stale, digest);
        let app = oci_app(
            "oci://ghcr.io/example/payments",
            Some("1.4.2"),
            Some(stale.as_str()),
            "",
        );

        let err = fixture
            .pipeline
            .apply(&app)
            .await
            .expect_err("a moved tag must not be silently ignored");
        match &err {
            ReconcileError::Repo(ferriscd_engine::repo::RepoError::OciDigestMismatch {
                expected,
                actual,
            }) => {
                assert_eq!(expected, &stale);
                assert_eq!(actual, &digest);
            }
            other => panic!("expected a terminal OciDigestMismatch, got {other:?}"),
        }
        assert_eq!(err.failure_class(), crate::FailureClass::Terminal);
        assert_eq!(
            client.resolves().len(),
            1,
            "the tag is resolved exactly once before the download: {:?}",
            client.resolves()
        );
        assert!(
            client.fetches().is_empty(),
            "nothing may be downloaded against a pin the tag contradicts: {:?}",
            client.fetches()
        );
        assert!(fixture.cluster.applies().is_empty());
    }

    /// **Finding M2 (the warm half).** A matching tag + digest costs **one** resolution on the cold
    /// cache, and the requeue after that is served from the render cache with no registry round trip
    /// at all — so the added confirmation does not make an unchanged digest cost anything.
    #[tokio::test]
    async fn a_matching_tag_and_digest_resolves_once_and_then_costs_nothing() {
        let (client, digest) = oci_client_with(
            "oci://ghcr.io/example/payments",
            "1.4.2",
            &[("configmap.yaml", POLICY_CONFIGMAP)],
        );
        let fixture = with_oci(
            fixture(FakeCluster::default().with_namespace("payments")),
            client.clone(),
        );
        let mut app = oci_app(
            "oci://ghcr.io/example/payments",
            Some("1.4.2"),
            Some(digest.as_str()),
            "",
        );

        let first = fixture.pipeline.apply(&app).await.expect("first pass");
        assert_eq!(
            first
                .sync
                .as_ref()
                .and_then(|sync| sync.revision.clone())
                .as_deref(),
            Some(digest.as_str())
        );
        assert_eq!(
            client.resolves().len(),
            1,
            "the cold cache confirms the tag once: {:?}",
            client.resolves()
        );
        assert_eq!(client.fetches().len(), 1, "and downloads once");

        // The next periodic pass: the digest is pinned *and* rendered, so the probe returns before
        // any registry call.
        app.status = Some(ApplicationStatus {
            sync: first.sync.clone(),
            operation_state: first.operation_state.clone(),
            history: first.history.clone().unwrap_or_default(),
            ..ApplicationStatus::default()
        });
        fixture.pipeline.apply(&app).await.expect("second pass");
        assert_eq!(
            client.resolves().len(),
            1,
            "a cached digest is not re-resolved: {:?}",
            client.resolves()
        );
        assert_eq!(client.fetches().len(), 1, "and not re-downloaded");
    }

    /// A *mutable tag* needs one digest resolution per pass, but a resolution that lands on the
    /// cached digest still must not download the layer or re-render.
    #[tokio::test]
    async fn a_tag_that_resolves_to_a_cached_digest_downloads_nothing() {
        let (client, digest) = oci_client_with(
            "oci://ghcr.io/example/payments",
            "1.4.2",
            &[("configmap.yaml", POLICY_CONFIGMAP)],
        );
        let fixture = with_oci(
            fixture(FakeCluster::default().with_namespace("payments")),
            client.clone(),
        );
        let app = oci_app("oci://ghcr.io/example/payments", Some("1.4.2"), None, "");

        let first = fixture.pipeline.apply(&app).await.expect("first pass");
        assert_eq!(client.fetches().len(), 1);
        let misses_after_first = fixture.pipeline.render.cache().stats().misses;

        let mut requeued = app.clone();
        requeued.status = Some(ApplicationStatus {
            sync: first.sync.clone(),
            operation_state: first.operation_state.clone(),
            history: first.history.clone().unwrap_or_default(),
            ..ApplicationStatus::default()
        });
        let second = fixture
            .pipeline
            .apply(&requeued)
            .await
            .expect("second pass");
        assert_eq!(
            second
                .sync
                .as_ref()
                .and_then(|sync| sync.revision.clone())
                .as_deref(),
            Some(digest.as_str())
        );
        assert_eq!(client.resolves().len(), 2, "one resolution per pass");
        assert_eq!(
            client.fetches().len(),
            1,
            "the second resolution hit the cache, so nothing was downloaded"
        );
        assert_eq!(
            fixture.pipeline.render.cache().stats().misses,
            misses_after_first,
            "a cached digest must not start a renderer"
        );
    }

    /// **`T18.4` acceptance criterion.** Rolling back to a prior history entry redeploys that
    /// entry's **digest**, not the current tag — and the pass is pinned, so it does not re-resolve
    /// the moved tag.
    #[tokio::test]
    async fn a_rollback_to_a_prior_oci_history_entry_redeploys_that_digest() {
        let url = "oci://ghcr.io/example/payments";
        let mut client = FakeOciClient::with_config(FakeOciClientConfig {
            limits: ferriscd_engine::repo::WorktreeLimits::default(),
            url_policy: OciUrlPolicy::AllowLocal,
        });
        let v1 = client
            .with_chart(
                url,
                "1.0.0",
                &[(
                    "configmap.yaml",
                    "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: settings\ndata:\n  enabled: \"1.0.0\"\n",
                )],
            )
            .expect("1.0.0 chart layer");
        let v2 = client
            .with_chart(
                url,
                "2.0.0",
                &[(
                    "configmap.yaml",
                    "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: settings\ndata:\n  enabled: \"2.0.0\"\n",
                )],
            )
            .expect("2.0.0 chart layer");
        let client = Arc::new(client);
        let fixture = with_oci(
            fixture(FakeCluster::default().with_namespace("payments")),
            client.clone(),
        );

        // Two deployments: tag 1.0.0, then tag 2.0.0.
        let mut app = oci_app(url, Some("1.0.0"), None, "");
        let first = fixture.pipeline.apply(&app).await.expect("v1");
        app.status = Some(ApplicationStatus {
            sync: first.sync.clone(),
            operation_state: first.operation_state.clone(),
            history: first.history.clone().unwrap_or_default(),
            ..ApplicationStatus::default()
        });
        fixture.cluster.seed_applied();

        app.spec.source.as_mut().expect("spec.source").oci = Some(ferriscd_crd::OciSourceSpec {
            url: url.to_owned(),
            tag: Some("2.0.0".to_owned()),
            digest: None,
            path: String::new(),
        });
        app.metadata.generation = Some(5);
        let second = fixture.pipeline.apply(&app).await.expect("v2");
        assert_eq!(
            second
                .sync
                .as_ref()
                .and_then(|sync| sync.revision.clone())
                .as_deref(),
            Some(v2.as_str())
        );
        fixture.cluster.seed_applied();
        let history = second.history.clone().expect("history");
        assert_eq!(history.len(), 2, "both deployments are recorded");
        assert_eq!(history[1].revision.as_deref(), Some(v1.as_str()));

        // The operator rolls back to history id 1 (`1.0.0`), while the tag says `2.0.0`.
        let mut rolled_back = app.clone();
        rolled_back.status = Some(ApplicationStatus {
            sync: second.sync.clone(),
            operation_state: second.operation_state.clone(),
            history: history.clone(),
            ..ApplicationStatus::default()
        });
        rolled_back.annotations_mut().insert(
            annotations::OPERATION.to_owned(),
            r#"{"rollback":{"id":1}}"#.to_owned(),
        );
        let resolves_before = client.resolves().len();
        let outcome = fixture
            .pipeline
            .apply(&rolled_back)
            .await
            .expect("rollback");

        assert_eq!(
            outcome.sync.as_ref().and_then(|sync| sync.revision.clone()),
            Some(v1.clone()),
            "a rollback renders the historical digest, never the tag"
        );
        // The proof that the *prior artifact* was redeployed: the live object holds the 1.0.0 data
        // again, and the pass did not need the moved tag to find it.
        fixture.cluster.seed_applied();
        assert_eq!(
            fixture
                .cluster
                .live_pointer(CONFIGMAP_KEY, "/data/enabled")
                .as_deref(),
            Some("1.0.0"),
            "the rollback must redeploy the historical digest's contents: {:?}",
            fixture.cluster.applies()
        );
        assert_eq!(
            client.resolves().len(),
            resolves_before,
            "a pinned rollback needs no digest resolution: {:?}",
            client.resolves()
        );
        // The rollback contract is unchanged: automation is disabled so self-heal cannot undo it.
        assert!(outcome.warnings.iter().any(|warning| {
            warning.reason == ferriscd_engine::sync::REASON_AUTOMATED_SYNC_DISABLED_BY_ROLLBACK
        }));
    }

    #[tokio::test]
    async fn a_pipeline_without_a_project_source_refuses_to_sync() {
        let temp = tempfile::tempdir().unwrap();
        let cluster = Arc::new(FakeCluster::default().with_namespace("payments"));
        let pipeline = InventorySyncPipeline::new(
            Arc::new(RepoCache::new(
                Arc::new(FakeGitClient::default()),
                // Hermetic tests script commit resolutions per call; a TTL cache would mask a
                // scripted change, so disable it here (production keeps the default).
                RepoCacheConfig::new(temp.path().join("cache"))
                    .with_resolve_ttl(std::time::Duration::ZERO),
            )),
            discovery(),
            cluster.clone(),
            Arc::new(FakeApplier {
                cluster: cluster.clone(),
                discovery: Arc::new(FakeDiscovery::with_cluster_kinds()),
                crd_mode: CrdMode::Establish,
            }),
            Arc::new(FakeDryRun::default()),
        )
        .with_url_policy(RepoUrlPolicy::AllowLocal);

        let app = application(
            &temp.path().join("repo").display().to_string(),
            ".",
            "payments",
        );
        let err = pipeline
            .apply(&app)
            .await
            .expect_err("a pipeline that cannot enforce policy must not sync");
        assert!(matches!(err, ReconcileError::Invalid { .. }), "{err:?}");
        assert!(err.to_string().contains("AppProject"), "{err}");
        assert_eq!(err.failure_class(), crate::FailureClass::Terminal);
        assert!(cluster.applies().is_empty());
    }

    #[tokio::test]
    async fn a_repository_outside_source_repos_never_reaches_git() {
        let project: AppProject = serde_saphyr::from_str(
            r#"
apiVersion: ferriscd.io/v1alpha1
kind: AppProject
metadata:
  name: default
  namespace: ferriscd-system
spec:
  sourceRepos:
    - https://github.com/example/payments.git
  destinations:
    - cluster: in-cluster
      namespace: payments
  clusterResourceWhitelist:
    - group: "*"
      kind: "*"
"#,
        )
        .expect("project must parse");
        let fixture = fixture_with_policy(
            FakeCluster::default().with_namespace("payments"),
            FakeProjectSource::default().with_project(project),
            ApplicationScope::default(),
        );
        fixture.commit(&[("configmap.yaml", POLICY_CONFIGMAP)]);
        let app = fixture.app(".");

        let err = fixture
            .pipeline
            .apply(&app)
            .await
            .expect_err("an unlisted repository must be rejected");
        assert!(
            matches!(
                err,
                ReconcileError::Policy(PolicyError::SourceRepoNotAllowed { .. })
            ),
            "expected SourceRepoNotAllowed, got {err:?}"
        );
        assert!(
            err.to_string().contains("spec.source.git.repoURL"),
            "the message must name the field: {err}"
        );
        assert_eq!(
            fixture.git.resolve_calls(),
            0,
            "an unauthorized repository must never be cloned"
        );
        assert!(fixture.dry_run.calls().is_empty());
        assert!(fixture.cluster.applies().is_empty());
    }

    #[tokio::test]
    async fn a_manifest_hardcoding_an_unlisted_namespace_is_rejected_before_the_dry_run() {
        let fixture = fixture_with_policy(
            FakeCluster::default().with_namespace("payments"),
            FakeProjectSource::default().with_project(payments_only_project("default")),
            ApplicationScope::default(),
        );
        fixture.commit(&[("configmap.yaml", CONFIGMAP_IN_KUBE_SYSTEM)]);
        let app = fixture.app(".");

        let err = fixture
            .pipeline
            .apply(&app)
            .await
            .expect_err("`metadata.namespace: kube-system` must be rejected");
        assert!(
            matches!(
                err,
                ReconcileError::Policy(PolicyError::ResourceNamespaceNotAllowed { .. })
            ),
            "expected ResourceNamespaceNotAllowed, got {err:?}"
        );
        let message = err.to_string();
        assert!(message.contains("kube-system"), "{message}");
        assert!(message.contains("spec.destinations"), "{message}");
        assert_eq!(err.failure_class(), crate::FailureClass::Terminal);
        assert!(
            fixture.dry_run.calls().is_empty(),
            "the denied resource must never receive a dryRun=All PATCH"
        );
        assert!(fixture.cluster.applies().is_empty());
    }

    #[tokio::test]
    async fn an_unauthorized_cluster_scoped_kind_is_rejected_before_any_mutation() {
        let fixture = fixture_with_policy(
            FakeCluster::default().with_namespace("payments"),
            FakeProjectSource::default().with_project(payments_only_project("default")),
            ApplicationScope::default(),
        );
        fixture.commit(&[("clusterrole.yaml", CLUSTER_ROLE)]);
        let app = fixture.app(".");

        let err = fixture
            .pipeline
            .apply(&app)
            .await
            .expect_err("an unlisted ClusterRole must be rejected");
        assert!(
            matches!(
                err,
                ReconcileError::Policy(PolicyError::ClusterResourceNotAllowed { .. })
            ),
            "expected ClusterResourceNotAllowed, got {err:?}"
        );
        assert!(err.to_string().contains("ClusterRole"), "{err}");
        assert!(fixture.cluster.applies().is_empty());
        assert!(fixture.cluster.deletes().is_empty());
        assert_eq!(fixture.pipeline.mutating_applies(), 0);
    }

    #[tokio::test]
    async fn a_service_account_outside_allowed_service_accounts_is_rejected() {
        let fixture = fixture_with_policy(
            FakeCluster::default().with_namespace("payments"),
            FakeProjectSource::default().with_project(tenant_project()),
            ApplicationScope::default(),
        );
        fixture.commit(&[("configmap.yaml", POLICY_CONFIGMAP)]);
        let mut app = tenant_application(&fixture, "ferriscd-system", Some("cluster-admin"));
        app.spec.service_account_name = Some("root-sa".to_owned());

        let err = fixture
            .pipeline
            .apply(&app)
            .await
            .expect_err("an unlisted ServiceAccount must be rejected");
        assert!(
            matches!(
                err,
                ReconcileError::Policy(PolicyError::ServiceAccountNotAllowed { .. })
            ),
            "expected ServiceAccountNotAllowed, got {err:?}"
        );
        assert!(fixture.cluster.applies().is_empty());
        // Finding H2(b): the ordering is policy → identity. An unauthorized ServiceAccount is
        // rejected before any impersonated client is built.
        assert!(
            fixture.identities().is_empty(),
            "an unauthorized ServiceAccount must be refused before an impersonated client is \
             built: {:?}",
            fixture.identities()
        );
    }

    #[tokio::test]
    async fn a_tenant_application_without_a_service_account_is_rejected() {
        let fixture = fixture_with_policy(
            FakeCluster::default().with_namespace("payments"),
            FakeProjectSource::default().with_project(tenant_project()),
            tenant_scope(&["team-a"]),
        );
        fixture.commit(&[("configmap.yaml", POLICY_CONFIGMAP)]);
        let app = tenant_application(&fixture, "team-a", None);

        let err = fixture
            .pipeline
            .apply(&app)
            .await
            .expect_err("a tenant Application must name its own ServiceAccount");
        assert!(
            matches!(
                err,
                ReconcileError::Policy(PolicyError::TenantServiceAccountRequired { .. })
            ),
            "expected TenantServiceAccountRequired, got {err:?}"
        );
        assert!(err.to_string().contains("serviceAccountName"), "{err}");
        assert_eq!(err.failure_class(), crate::FailureClass::Terminal);
        assert_eq!(fixture.git.resolve_calls(), 0);
        assert!(fixture.cluster.applies().is_empty());
    }

    #[tokio::test]
    async fn an_authorized_tenant_application_reconciles() {
        let fixture = fixture_with_policy(
            FakeCluster::default().with_namespace("payments"),
            FakeProjectSource::default().with_project(tenant_project()),
            tenant_scope(&["team-a"]),
        );
        fixture.commit(&[("configmap.yaml", POLICY_CONFIGMAP)]);
        let app = tenant_application(&fixture, "team-a", Some("deployer"));

        fixture
            .pipeline
            .apply(&app)
            .await
            .expect("an authorized tenant Application must reconcile");
        assert_eq!(
            fixture.cluster.applies(),
            vec!["/ConfigMap/payments/settings".to_owned()],
            "the rendered resource must reach the destination namespace"
        );
        assert_eq!(
            fixture.identities(),
            vec!["system:serviceaccount:payments:deployer".to_owned()],
            "the pass must be resolved as the ServiceAccount, in the *destination* namespace"
        );
    }

    // ---------------------------------------------------------------------
    // Phase 12: `T12.3` pooled ServiceAccount impersonation
    // ---------------------------------------------------------------------

    /// No `serviceAccountName` ⇒ the controller's own identity, and the impersonation seam is
    /// never consulted (the pre-`T12.3` behaviour, bit for bit).
    #[tokio::test]
    async fn an_application_without_a_service_account_keeps_the_controller_identity() {
        let fixture = fixture(FakeCluster::default().with_namespace("payments"));
        fixture.commit(&[("configmap.yaml", POLICY_CONFIGMAP)]);
        let app = fixture.app(".");

        fixture
            .pipeline
            .apply(&app)
            .await
            .expect("controller identity");
        assert_eq!(
            fixture.identities(),
            Vec::<String>::new(),
            "a non-impersonated Application must not touch the impersonation pool at all"
        );
        assert_eq!(
            fixture.cluster.applies(),
            vec!["/ConfigMap/payments/settings".to_owned()]
        );
        // Its dry-runs went through the pipeline's own seam.
        assert_eq!(
            fixture.impersonated_dry_runs(),
            0,
            "no diff may run as a ServiceAccount for a non-impersonated Application"
        );
    }

    /// The whole pass — live read, `dryRun=All` diff, apply, prune — runs as the identity the
    /// policy authorized, never as the controller.
    #[tokio::test]
    async fn a_tenant_pass_diffs_and_applies_as_its_service_account() {
        let fixture = fixture_with_policy(
            FakeCluster::default().with_namespace("payments"),
            FakeProjectSource::default().with_project(tenant_project()),
            tenant_scope(&["team-a"]),
        );
        fixture.commit(&[("configmap.yaml", POLICY_CONFIGMAP)]);
        let app = tenant_application(&fixture, "team-a", Some("deployer"));

        // Pass 1 creates the ConfigMap; nothing exists yet, so nothing is dry-run.
        let first = fixture.pipeline.apply(&app).await.expect("first pass");
        assert_eq!(fixture.impersonated_dry_runs(), 0);
        assert_eq!(first.reason, REASON_SYNC_SUCCEEDED, "{}", first.message);
        fixture.cluster.seed_applied();

        // Pass 2 sees the live object, so the diff runs — as the impersonated identity.
        let mut second_app = app.clone();
        second_app.status = Some(ApplicationStatus {
            sync: first.sync.clone(),
            ..ApplicationStatus::default()
        });
        fixture
            .pipeline
            .apply(&second_app)
            .await
            .expect("second pass");
        assert_eq!(
            fixture.impersonated_dry_runs(),
            1,
            "the `dryRun=All` prediction must run as the ServiceAccount"
        );
        assert!(
            fixture.dry_run.calls().is_empty(),
            "no workload diff may be issued with the controller's identity: {:?}",
            fixture.dry_run.calls()
        );
        assert_eq!(
            fixture.identities(),
            vec![
                "system:serviceaccount:payments:deployer".to_owned(),
                "system:serviceaccount:payments:deployer".to_owned(),
            ],
            "one resolution per pass, always in the destination namespace"
        );
    }

    /// **Trap T12:** an `Application` that asks for a `ServiceAccount` when the pipeline has no pool
    /// is refused. Falling back to the controller's identity would hand the tenant the
    /// controller's privileges.
    #[tokio::test]
    async fn an_impersonating_application_is_refused_when_no_pool_is_wired() {
        let fixture = fixture_with_policy_and_impersonation(
            FakeCluster::default().with_namespace("payments"),
            FakeProjectSource::default().with_project(tenant_project()),
            tenant_scope(&["team-a"]),
            ImpersonationWiring::NotWired,
        );
        fixture.commit(&[("configmap.yaml", POLICY_CONFIGMAP)]);
        let app = tenant_application(&fixture, "team-a", Some("deployer"));

        let err = fixture
            .pipeline
            .apply(&app)
            .await
            .expect_err("a ServiceAccount identity must never silently degrade");
        assert!(
            matches!(err, ReconcileError::Impersonation(_)),
            "expected an Impersonation error, got {err:?}"
        );
        assert!(
            err.to_string()
                .contains("system:serviceaccount:payments:deployer"),
            "the message must name the identity that was requested: {err}"
        );
        assert_eq!(
            err.failure_class(),
            crate::FailureClass::Terminal,
            "a missing pool is a wiring bug, not a transient failure"
        );
        // Nothing was cloned, rendered, diffed or applied.
        assert_eq!(fixture.git.resolve_calls(), 0);
        assert!(fixture.dry_run.calls().is_empty());
        assert!(fixture.cluster.applies().is_empty());

        // The very same pipeline still reconciles a controller-identity Application: the refusal
        // is about the ServiceAccount, not about the controller.
        let mut control_plane = fixture.app(".");
        control_plane.spec.project = "payments".to_owned();
        fixture
            .pipeline
            .apply(&control_plane)
            .await
            .expect("a control-plane Application needs no impersonation");
        assert_eq!(
            fixture.cluster.applies(),
            vec!["/ConfigMap/payments/settings".to_owned()]
        );
    }

    #[tokio::test]
    async fn create_namespace_runs_before_a_presync_hook() {
        // Destination namespace does NOT exist yet; `createNamespace: true` must create it before
        // the `PreSync` hook Job is submitted so live clusters do not reject the Job with 404.
        let fixture = fixture(FakeCluster::default());
        fixture.commit(&[
            (
                "hook.yaml",
                "apiVersion: batch/v1\nkind: Job\nmetadata:\n  generateName: migrate-\n  annotations:\n    ferriscd.io/hook: PreSync\n",
            ),
            ("configmap.yaml", CONFIGMAP),
        ]);
        let mut app = fixture.app(".");
        app.spec.sync_policy = Some(SyncPolicy {
            automated: Some(AutomatedSyncPolicy {
                prune: false,
                self_heal: true,
            }),
            sync_options: Some(SyncOptions {
                create_namespace: true,
                ..SyncOptions::default()
            }),
            ..SyncPolicy::default()
        });

        let first = fixture
            .pipeline
            .apply(&app)
            .await
            .expect("createNamespace must pre-create the namespace before PreSync");
        assert_eq!(
            fixture.cluster.applies(),
            vec!["/Namespace//payments".to_owned()],
            "destination Namespace must be pre-created before wave 0 runs"
        );
        assert_eq!(
            fixture.cluster.creates(),
            vec!["migrate-abcde".to_owned()],
            "PreSync hook must be created in the same pass after ensuring the Namespace"
        );
        assert_eq!(
            first.operation_state.as_ref().and_then(|s| s.sync_phase),
            Some(SyncPhase::PreSync)
        );
        assert_eq!(
            fixture.pipeline.mutating_applies(),
            1,
            "the PreSync createNamespace apply must be counted in mutating_applies"
        );
    }

    #[tokio::test]
    async fn hookless_multi_wave_with_git_namespace_does_not_pre_create_bare_namespace() {
        // Multi-wave bundle with NO PreSync hooks and a Git-declared Namespace in wave -1:
        // `createNamespace: true` must not pre-create a bare unstamped Namespace during PreSync,
        // letting wave -1 apply the Git-declared Namespace directly (preserving labels & tracking-id).
        let fixture = fixture(FakeCluster::default());
        fixture.commit(&[
            (
                "namespace.yaml",
                "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: payments\n  labels:\n    pod-security.kubernetes.io/enforce: restricted\n  annotations:\n    ferriscd.io/sync-wave: \"-1\"\n",
            ),
            (
                "configmap.yaml",
                "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: settings\n  annotations:\n    ferriscd.io/sync-wave: \"0\"\ndata:\n  key: val\n",
            ),
        ]);
        let mut app = fixture.app(".");
        app.spec.sync_policy = Some(SyncPolicy {
            automated: Some(AutomatedSyncPolicy {
                prune: false,
                self_heal: true,
            }),
            sync_options: Some(SyncOptions {
                create_namespace: true,
                ..SyncOptions::default()
            }),
            ..SyncPolicy::default()
        });

        let first = fixture
            .pipeline
            .apply(&app)
            .await
            .expect("hookless multi-wave must dispatch wave -1 directly");
        assert_eq!(
            fixture.cluster.applies(),
            vec!["/Namespace//payments".to_owned()],
            "only the Git-declared Namespace in wave -1 must be applied (no bare pre-create)"
        );
        assert_eq!(
            fixture.pipeline.mutating_applies(),
            1,
            "exactly one apply for the Git-declared Namespace"
        );
        let ns_applied = fixture
            .cluster
            .applied_objects
            .lock()
            .unwrap()
            .first()
            .cloned()
            .expect("Namespace was applied");
        assert_eq!(
            ns_applied
                .metadata
                .labels
                .as_ref()
                .and_then(|labels| labels.get("pod-security.kubernetes.io/enforce"))
                .map(String::as_str),
            Some("restricted"),
            "Git-declared Namespace labels must be applied directly, never bypassed by a bare pre-create"
        );
        assert!(
            ns_applied
                .metadata
                .annotations
                .as_ref()
                .is_some_and(|anns| anns.contains_key(annotations::TRACKING_ID)),
            "Git-declared Namespace must carry ferriscd.io/tracking-id"
        );
        assert_eq!(
            first.operation_state.as_ref().and_then(|s| s.sync_phase),
            Some(SyncPhase::Sync)
        );
    }

    /// A `ServiceAccount` name that Kubernetes could never have accepted is refused **before** any
    /// cluster access — even when the project's allow-list (deliberately) uses a wildcard.
    #[tokio::test]
    async fn an_invalid_service_account_name_is_refused_before_any_work() {
        let wildcard_service_accounts: AppProject = serde_saphyr::from_str(
            r#"
apiVersion: ferriscd.io/v1alpha1
kind: AppProject
metadata:
  name: payments
  namespace: ferriscd-system
spec:
  sourceRepos:
    - "*"
  sourceNamespaces:
    - ferriscd-system
    - team-a
  destinations:
    - cluster: in-cluster
      namespace: payments
  namespaceResourceWhitelist:
    - group: "*"
      kind: "*"
  allowedServiceAccounts:
    - payments/*
"#,
        )
        .expect("project must parse");
        let fixture = fixture_with_policy(
            FakeCluster::default().with_namespace("payments"),
            FakeProjectSource::default().with_project(wildcard_service_accounts),
            tenant_scope(&["team-a"]),
        );
        fixture.commit(&[("configmap.yaml", POLICY_CONFIGMAP)]);
        // The project's `payments/*` entry matches, so only the name validation can reject this.
        let app = tenant_application(&fixture, "team-a", Some("Deployer"));

        let err = fixture
            .pipeline
            .apply(&app)
            .await
            .expect_err("an invalid ServiceAccount name must be refused");
        assert!(
            matches!(
                err,
                ReconcileError::Impersonation(ImpersonationError::InvalidServiceAccountName { .. })
            ),
            "expected InvalidServiceAccountName, got {err:?}"
        );
        assert_eq!(err.failure_class(), crate::FailureClass::Terminal);
        assert_eq!(fixture.git.resolve_calls(), 0);
        assert!(fixture.cluster.applies().is_empty());
        assert_eq!(
            fixture.identities(),
            Vec::<String>::new(),
            "an unusable name never reaches the pool"
        );
    }

    /// **Phase preservation:** impersonation is a transport identity, not a different sync. A
    /// tenant `Application` still walks the wave/hook state machine — and its `PreSync` hook is
    /// created as the tenant's ServiceAccount.
    #[tokio::test]
    async fn impersonation_preserves_the_wave_and_hook_phases() {
        let fixture = fixture_with_policy(
            FakeCluster::default().with_namespace("payments"),
            FakeProjectSource::default().with_project(tenant_project()),
            tenant_scope(&["team-a"]),
        );
        fixture.commit(&[
            ("hook.yaml", PRE_SYNC_HOOK),
            ("configmap.yaml", POLICY_CONFIGMAP),
        ]);
        let app = tenant_application(&fixture, "team-a", Some("deployer"));

        // Pass 1: the `PreSync` hook is created (as the tenant) and the wave stays closed.
        let first = fixture.pipeline.apply(&app).await.expect("the hook pass");
        assert_eq!(fixture.cluster.creates(), vec!["migrate-abcde".to_owned()]);
        assert!(
            fixture.cluster.applies().is_empty(),
            "wave 0 must wait for PreSync: {:?}",
            fixture.cluster.applies()
        );
        let state = first.operation_state.clone().expect("operation state");
        assert_eq!(state.sync_phase, Some(SyncPhase::PreSync));
        assert_eq!(first.reason, REASON_SYNC_IN_PROGRESS);
        assert_eq!(
            fixture.identities(),
            vec!["system:serviceaccount:payments:deployer".to_owned()]
        );

        // Pass 2: the hook completed, so the wave applies — still as the tenant.
        fixture.cluster.complete_job("migrate-abcde");
        let mut second_app = app.clone();
        second_app.status = Some(ApplicationStatus {
            operation_state: Some(state),
            ..ApplicationStatus::default()
        });
        let second = fixture.pipeline.apply(&second_app).await.expect("wave 0");
        assert_eq!(
            fixture.cluster.applies(),
            vec!["/ConfigMap/payments/settings".to_owned()],
            "the wave applies its own resources"
        );
        assert_eq!(
            second
                .operation_state
                .as_ref()
                .map(|state| state.sync_phase),
            Some(Some(SyncPhase::Sync))
        );
        assert_eq!(
            fixture.identities().len(),
            2,
            "each pass resolves its own identity"
        );
        assert!(
            fixture
                .identities()
                .iter()
                .all(|identity| identity == "system:serviceaccount:payments:deployer"),
            "{:?}",
            fixture.identities()
        );
    }

    #[tokio::test]
    async fn the_default_scope_refuses_an_application_outside_the_control_plane_namespace() {
        let fixture = fixture_with_policy(
            FakeCluster::default().with_namespace("payments"),
            FakeProjectSource::default().with_project(tenant_project()),
            ApplicationScope::default(),
        );
        fixture.commit(&[("configmap.yaml", POLICY_CONFIGMAP)]);
        // The project *does* authorize `team-a`; only the watch scope does not, which proves the
        // two layers are independent (finding C8).
        let app = tenant_application(&fixture, "team-a", Some("deployer"));

        let err = fixture
            .pipeline
            .apply(&app)
            .await
            .expect_err("the default scope watches only the control-plane namespace");
        assert!(
            matches!(
                err,
                ReconcileError::Policy(PolicyError::ApplicationNamespaceNotAllowed { .. })
            ),
            "expected ApplicationNamespaceNotAllowed, got {err:?}"
        );
        assert!(err.to_string().contains("ferriscd-system"), "{err}");
        assert_eq!(fixture.git.resolve_calls(), 0);
    }

    #[tokio::test]
    async fn wildcard_scope_still_requires_a_tenant_service_account() {
        let wildcard = ApplicationScope::new("ferriscd-system", ApplicationNamespaces::All);
        let fixture = fixture_with_policy(
            FakeCluster::default().with_namespace("payments"),
            FakeProjectSource::default().with_project(tenant_project()),
            wildcard.clone(),
        );
        fixture.commit(&[("configmap.yaml", POLICY_CONFIGMAP)]);

        // `*` widens the *watch*, never the tenancy guard.
        let err = fixture
            .pipeline
            .apply(&tenant_application(&fixture, "team-a", None))
            .await
            .expect_err("`*` must not authorize an Application without a ServiceAccount");
        assert!(
            matches!(
                err,
                ReconcileError::Policy(PolicyError::TenantServiceAccountRequired { .. })
            ),
            "expected TenantServiceAccountRequired, got {err:?}"
        );

        // With its own (authorized) ServiceAccount the same Application reconciles.
        fixture
            .pipeline
            .apply(&tenant_application(&fixture, "team-a", Some("deployer")))
            .await
            .expect("an authorized tenant Application must reconcile under `*`");
        assert_eq!(
            fixture.cluster.applies(),
            vec!["/ConfigMap/payments/settings".to_owned()]
        );

        // A namespace the project does not list in `spec.sourceNamespaces` is refused even under
        // `*`: the scope is not the authorization.
        let err = fixture
            .pipeline
            .apply(&tenant_application(&fixture, "team-b", Some("deployer")))
            .await
            .expect_err("`team-b` is not a project source namespace");
        assert!(
            matches!(
                err,
                ReconcileError::Policy(PolicyError::SourceNamespaceNotAllowed { .. })
            ),
            "expected SourceNamespaceNotAllowed, got {err:?}"
        );
    }

    // -----------------------------------------------------------------
    // `T14.1`: the read-only diff preview the control-plane API serves
    // -----------------------------------------------------------------

    /// **`T14.1` trap guard:** a preview renders, reads live state and classifies the diff — and
    /// writes **nothing**. No apply, no prune, no `Application` patch, and the zero-mutation counter
    /// (T07.5) stays at zero, so `GET .../diff` can never change the cluster it reports on.
    #[tokio::test]
    async fn a_diff_preview_is_read_only_and_reports_what_a_pass_would_see() {
        let fixture = fixture(FakeCluster::default().with_namespace("payments"));
        let sha = fixture.commit(&[
            ("configmap.yaml", CONFIGMAP),
            ("deployment.yaml", DEPLOYMENT),
        ]);
        let app = fixture.app(".");

        let preview = fixture
            .pipeline
            .diff(&app)
            .await
            .expect("the preview must succeed");
        assert_eq!(
            preview.revision, sha,
            "the preview renders the resolved commit"
        );
        assert_eq!(preview.desired, 2);
        assert_eq!(preview.diffs.len(), 2);
        assert_eq!(
            preview
                .diffs
                .iter()
                .map(|diff| diff.key().canonical())
                .collect::<Vec<_>>(),
            vec![
                "/ConfigMap/payments/settings".to_owned(),
                "apps/Deployment/payments/api".to_owned(),
            ],
            "the same GKNN set a pass would apply, in tier order"
        );
        assert!(
            preview.diffs.iter().all(|diff| diff.status().is_missing()),
            "nothing exists yet, so everything is Missing: {:?}",
            preview.diffs
        );
        assert_eq!(preview.summary.missing, 2);
        assert!(
            preview.would_sync,
            "spec.syncPolicy.automated.selfHeal executes a first pass, and the preview must say so"
        );

        // Read-only: nothing was written, in any form.
        assert!(
            fixture.cluster.applies().is_empty(),
            "a preview must never apply: {:?}",
            fixture.cluster.applies()
        );
        assert!(
            fixture.cluster.deletes().is_empty(),
            "a preview must never prune"
        );
        assert!(
            fixture.cluster.app_patches().is_empty(),
            "a preview must never patch the Application: {:?}",
            fixture.cluster.app_patches()
        );
        assert!(
            fixture.cluster.creates().is_empty(),
            "a preview creates no hook"
        );
        assert_eq!(fixture.pipeline.mutating_applies(), 0);
    }

    /// A preview of an **existing** object runs the real `dryRun=All` classification against live
    /// state: it is a prediction, never a guess, and it still writes nothing.
    #[tokio::test]
    async fn a_preview_of_a_live_application_uses_the_dry_run() {
        // The live object is exactly what Git renders (plus the tracking id an apply would add), so
        // the prediction echoes it and the ConfigMap is `Synced`.
        let fixture = fixture(
            FakeCluster::default()
                .with_namespace("payments")
                .with_object(config_map(
                    "settings",
                    Some("ferriscd-system/payments:/ConfigMap:payments/settings"),
                )),
        );
        fixture.commit(&[("configmap.yaml", CONFIGMAP_WITH_DATA)]);
        let mut app = fixture.app(".");
        app.status = Some(status_with_inventory(&[CONFIGMAP_KEY]));

        let preview = fixture
            .pipeline
            .diff(&app)
            .await
            .expect("the preview succeeds");
        assert_eq!(preview.diffs.len(), 1);
        assert_eq!(preview.diffs[0].key().canonical(), CONFIGMAP_KEY);
        assert!(
            preview.diffs[0].status().is_synced(),
            "a live object that matches the rendered body previews as Synced: {:?}",
            preview.diffs[0]
        );
        assert_eq!(preview.summary.synced, 1);
        assert!(
            !fixture.dry_run.calls().is_empty(),
            "a preview of an existing object must issue the `dryRun=All` prediction"
        );
        assert!(
            fixture.cluster.applies().is_empty(),
            "the preview applied nothing"
        );
        assert_eq!(fixture.pipeline.mutating_applies(), 0);
    }

    /// A preview refuses exactly what a sync refuses, so the API cannot report a diff for an
    /// application the controller would reject (finding C9's other half).
    #[tokio::test]
    async fn a_preview_refuses_the_same_applications_a_sync_refuses() {
        let fixture = fixture(FakeCluster::default().with_namespace("payments"));
        fixture.commit(&[("configmap.yaml", CONFIGMAP)]);
        let mut app = fixture.app(".");
        app.spec.project = "nope".to_owned();

        let preview_error = fixture
            .pipeline
            .diff(&app)
            .await
            .expect_err("an unknown AppProject is a terminal denial");
        let sync_error = fixture
            .pipeline
            .apply(&app)
            .await
            .expect_err("the same application must be refused by a sync");
        assert!(
            matches!(
                preview_error,
                ReconcileError::Policy(PolicyError::ProjectNotFound { .. })
            ),
            "expected ProjectNotFound, got {preview_error:?}"
        );
        assert_eq!(
            preview_error.to_string(),
            sync_error.to_string(),
            "the API must report the same refusal a reconcile would"
        );
        assert!(fixture.cluster.applies().is_empty());
    }

    /// **`T15.2` end-to-end:** wired `InventorySyncPipeline` + `apply_once_with_events` emits
    /// `Normal SyncSucceeded`, `Normal ResourcePruned`, and rate-limited `Warning SyncFailed`
    /// without spamming on no-op `SyncSkipped` passes or failing when event publishing fails.
    #[tokio::test]
    async fn wired_pipeline_emits_sync_succeeded_resource_pruned_and_rate_limited_sync_failed() {
        use crate::events::test_support::ManualClock;
        use crate::events::{
            AppEventType, EVENT_REASON_RESOURCE_PRUNED, EVENT_REASON_SYNC_FAILED,
            EVENT_REASON_SYNC_SUCCEEDED, EventRecorder, RecordingEventPublisher,
        };
        use crate::reconcile::apply_once_with_events;

        const SECOND_CONFIGMAP: &str = "\
apiVersion: v1
kind: ConfigMap
metadata:
  name: extra
data:
  key: value
";

        let fixture = fixture(FakeCluster::default().with_namespace("payments"));
        fixture.commit(&[
            ("configmap.yaml", CONFIGMAP_WITH_DATA),
            ("extra.yaml", SECOND_CONFIGMAP),
        ]);

        let clock = Arc::new(ManualClock::new());
        let publisher = Arc::new(RecordingEventPublisher::new());
        let events = EventRecorder::new(publisher.clone()).with_clock(clock.clone());
        let writer = RecordingStatus::default();

        // Pass 1: initial sync of 2 ConfigMaps -> emits 1 Normal SyncSucceeded.
        let mut app = fixture.app(".");
        app.spec.sync_policy = Some(ferriscd_crd::SyncPolicy {
            automated: Some(ferriscd_crd::AutomatedSyncPolicy {
                prune: true,
                self_heal: true,
            }),
            ..Default::default()
        });
        apply_once_with_events(&app, &fixture.pipeline, &writer, &events)
            .await
            .expect("initial sync succeeds");

        let pass1_events = publisher.events();
        assert_eq!(pass1_events.len(), 1, "{pass1_events:?}");
        assert_eq!(pass1_events[0].type_, AppEventType::Normal);
        assert_eq!(pass1_events[0].reason, EVENT_REASON_SYNC_SUCCEEDED);

        // Pass 2: already synced (`Skip`) -> emits zero new events (no spam).
        fixture.cluster.seed_applied();
        publisher.clear();
        app.status = writer.last();
        apply_once_with_events(&app, &fixture.pipeline, &writer, &events)
            .await
            .expect("already-synced pass succeeds");
        assert!(
            publisher.events().is_empty(),
            "already-synced Skip pass must not spam Normal SyncSucceeded: {:?}",
            publisher.events()
        );

        // Pass 3: remove `extra.yaml` so prune deletes `/ConfigMap/payments/extra` -> emits
        // `Normal ResourcePruned` (naming the GKNN key) AND `Normal SyncSucceeded`.
        publisher.clear();
        fixture.commit(&[("configmap.yaml", CONFIGMAP_WITH_DATA)]);
        app.status = writer.last();
        apply_once_with_events(&app, &fixture.pipeline, &writer, &events)
            .await
            .expect("prune pass succeeds");

        let pass3_events = publisher.events();
        assert_eq!(pass3_events.len(), 2, "{pass3_events:?}");
        assert_eq!(pass3_events[0].type_, AppEventType::Normal);
        assert_eq!(pass3_events[0].reason, EVENT_REASON_RESOURCE_PRUNED);
        assert!(
            pass3_events[0].note.contains("/ConfigMap/payments/extra"),
            "ResourcePruned note must list the pruned GKNN key: {}",
            pass3_events[0].note
        );
        assert_eq!(pass3_events[1].type_, AppEventType::Normal);
        assert_eq!(pass3_events[1].reason, EVENT_REASON_SYNC_SUCCEEDED);

        // Pass 4 & 5: repeated failure within 5 minutes -> only 1 Warning SyncFailed; after 5 min
        // emits again.
        publisher.clear();
        let mut broken = app.clone();
        broken.spec.project = "does-not-exist".to_owned();
        assert!(
            apply_once_with_events(&broken, &fixture.pipeline, &writer, &events)
                .await
                .is_err()
        );
        clock.advance(Duration::from_secs(120));
        assert!(
            apply_once_with_events(&broken, &fixture.pipeline, &writer, &events)
                .await
                .is_err()
        );
        assert_eq!(
            publisher.events().len(),
            1,
            "second failure inside 5-minute window must be deduplicated"
        );
        assert_eq!(publisher.events()[0].type_, AppEventType::Warning);
        assert_eq!(publisher.events()[0].reason, EVENT_REASON_SYNC_FAILED);

        clock.advance(Duration::from_secs(180));
        assert!(
            apply_once_with_events(&broken, &fixture.pipeline, &writer, &events)
                .await
                .is_err()
        );
        assert_eq!(
            publisher.events().len(),
            2,
            "failure after 5-minute window must emit again"
        );

        // Pass 6: publisher failure must never fail a real sync pass.
        let failing_events = EventRecorder::new(Arc::new(RecordingEventPublisher::failing(
            "events API unavailable",
        )));
        fixture.commit(&[
            ("configmap.yaml", CONFIGMAP_WITH_DATA),
            ("extra.yaml", SECOND_CONFIGMAP),
        ]);
        app.status = writer.last();
        apply_once_with_events(&app, &fixture.pipeline, &writer, &failing_events)
            .await
            .expect("sync must succeed even when event publishing fails");
    }

    /// **`T17.2`:** `InventorySyncPipeline::with_audit` emits `controller.impersonation` audit
    /// events across `Allowed` (valid ServiceAccount), `Denied` (invalid ServiceAccount name),
    /// `Failed` (`NotWired`), and `Failed` (`ImpersonationSource` error).
    #[tokio::test]
    async fn impersonation_resolutions_emit_compliance_audit_events() {
        struct FailingImpersonationSource;
        impl ImpersonationSource for FailingImpersonationSource {
            fn access_for(
                &self,
                _impersonation: &Impersonation,
            ) -> Result<ClusterAccess, ReconcileError> {
                Err(ReconcileError::Impersonation(
                    ImpersonationError::UnsupportedConfig {
                        reason: "synthetic pool failure at \
                                 https://user:tok3n@git.example.com/r.git?token=qsecret"
                            .to_owned(),
                    },
                ))
            }
        }

        // 1. Allowed impersonation
        let recorder = Arc::new(crate::audit::RecordingAuditSink::new());
        let audit = crate::audit::AuditLogger::with_sinks(
            vec![recorder.clone()],
            crate::metrics::Metrics::with_fixed_series(),
        );
        let mut fixture = fixture_with_policy_and_impersonation(
            FakeCluster::default().with_namespace("payments"),
            FakeProjectSource::default().with_project(tenant_project()),
            tenant_scope(&["team-a"]),
            ImpersonationWiring::Wired,
        );
        fixture.pipeline = fixture.pipeline.with_audit(audit.clone());
        fixture.commit(&[("configmap.yaml", POLICY_CONFIGMAP)]);
        let valid_app = tenant_application(&fixture, "team-a", Some("deployer"));
        fixture
            .pipeline
            .apply(&valid_app)
            .await
            .expect("valid impersonated apply must succeed");

        // 2. Denied impersonation (invalid ServiceAccount name)
        let wildcard_project: AppProject = serde_saphyr::from_str(
            r#"
apiVersion: ferriscd.io/v1alpha1
kind: AppProject
metadata:
  name: payments
  namespace: ferriscd-system
spec:
  sourceRepos: ["*"]
  sourceNamespaces: ["ferriscd-system", "team-a"]
  destinations:
    - cluster: in-cluster
      namespace: payments
  namespaceResourceWhitelist:
    - group: "*"
      kind: "*"
  allowedServiceAccounts: ["payments/*"]
"#,
        )
        .expect("project");
        let mut invalid_fixture = fixture_with_policy(
            FakeCluster::default().with_namespace("payments"),
            FakeProjectSource::default().with_project(wildcard_project),
            tenant_scope(&["team-a"]),
        );
        invalid_fixture.pipeline = invalid_fixture.pipeline.with_audit(audit.clone());
        invalid_fixture.commit(&[("configmap.yaml", POLICY_CONFIGMAP)]);
        let invalid_app = tenant_application(&invalid_fixture, "team-a", Some("Deployer"));
        assert!(invalid_fixture.pipeline.apply(&invalid_app).await.is_err());

        // 3. Failed impersonation (NotWired)
        let mut unwired_fixture = fixture_with_policy_and_impersonation(
            FakeCluster::default().with_namespace("payments"),
            FakeProjectSource::default().with_project(tenant_project()),
            tenant_scope(&["team-a"]),
            ImpersonationWiring::NotWired,
        );
        unwired_fixture.pipeline = unwired_fixture.pipeline.with_audit(audit.clone());
        unwired_fixture.commit(&[("configmap.yaml", POLICY_CONFIGMAP)]);
        let unwired_app = tenant_application(&unwired_fixture, "team-a", Some("deployer"));
        assert!(unwired_fixture.pipeline.apply(&unwired_app).await.is_err());

        // 4. Failed impersonation (ImpersonationSource returns error)
        let mut err_fixture = fixture_with_policy_and_impersonation(
            FakeCluster::default().with_namespace("payments"),
            FakeProjectSource::default().with_project(tenant_project()),
            tenant_scope(&["team-a"]),
            ImpersonationWiring::NotWired,
        );
        err_fixture.pipeline = err_fixture
            .pipeline
            .with_impersonation_source(Arc::new(FailingImpersonationSource))
            .with_audit(audit);
        err_fixture.commit(&[("configmap.yaml", POLICY_CONFIGMAP)]);
        let err_app = tenant_application(&err_fixture, "team-a", Some("deployer"));
        assert!(err_fixture.pipeline.apply(&err_app).await.is_err());

        let events = recorder.events();
        assert_eq!(events.len(), 4);
        assert!(events.iter().all(|ev| ev.category
            == crate::audit::AuditCategory::ControllerImpersonation
            && ev.action == "impersonate"));
        assert_eq!(events[0].outcome, crate::audit::AuditOutcome::Allowed);
        assert_eq!(
            events[0].actor.username.as_deref(),
            Some("system:serviceaccount:payments:deployer")
        );
        assert_eq!(events[0].target.project.as_deref(), Some("payments"));
        assert_eq!(events[0].target.cluster.as_deref(), Some("in-cluster"));

        assert_eq!(events[1].outcome, crate::audit::AuditOutcome::Denied);
        assert_eq!(events[2].outcome, crate::audit::AuditOutcome::Failed);
        assert_eq!(events[3].outcome, crate::audit::AuditOutcome::Failed);

        // The fifth category must redact embedded URL credentials/queries too: the failing
        // impersonation reason carries `user:tok3n@...?...=qsecret`, and neither secret may be
        // serialized into the audit trail.
        let serialized = serde_json::to_string(&events).expect("events serialize");
        assert!(!serialized.contains("tok3n"), "{serialized}");
        assert!(!serialized.contains("qsecret"), "{serialized}");
    }
    // ---------------------------------------------------------------------
    // `T20.1`: multi-source (`spec.sources`) composition
    // ---------------------------------------------------------------------

    /// A chart/values fixture: the chart lives on its own `charts` branch, the values live on a
    /// `values` branch of a **second** repository, so each source resolves an independent revision
    /// (which is what makes "the values repo moved" observable at all).
    struct MultiSourceFixture {
        fixture: Fixture,
        chart_url: String,
        values_url: String,
        /// The fake `helm` that names the rendered `ConfigMap` after the values it received.
        helm: FakeRenderer,
        chart_sha: String,
        values_sha: String,
    }

    /// A `helm` stand-in whose output depends on the values file it was handed.
    ///
    /// The rendered `ConfigMap` is named `scaled` when the first `--values` file contains
    /// `replicaCount: 3` and `default` otherwise. That makes "the values from the *other*
    /// repository reached the renderer" a fact in the applied object, not an assumption about argv.
    #[cfg(unix)]
    fn values_aware_helm() -> FakeRenderer {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("helm");
        let script = r#"#!/bin/sh
printf 'x\n' >> "$(dirname "$0")/invocations"
{ printf '%s\n' "$@"; printf -- '---\n'; } >> "$(dirname "$0")/args"
values=""
previous=""
for argument in "$@"; do
  if [ "$previous" = "--values" ]; then values="$argument"; fi
  previous="$argument"
done
name=default
if [ -n "$values" ] && grep -q 'replicaCount: 3' "$values"; then name=scaled; fi
printf 'apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: %s\n  namespace: payments\n' "$name"
"#;
        std::fs::write(&path, script).unwrap();
        make_executable(&path);
        FakeRenderer { dir, path }
    }

    #[cfg(unix)]
    fn multi_source_fixture() -> MultiSourceFixture {
        let helm = values_aware_helm();
        let fixture = fixture_with_renderers(
            FakeCluster::default().with_namespace("payments"),
            RendererBinaries {
                helm: Some(helm.path().to_path_buf()),
                ..RendererBinaries::default()
            },
        );
        let chart_url = "https://example.com/charts.git".to_owned();
        let values_url = "https://example.com/values.git".to_owned();
        let chart_sha = fixture.git.add_commit(
            "charts",
            [(
                "charts/api/Chart.yaml",
                "apiVersion: v2\nname: api\nversion: 0.1.0\n",
            )],
        );
        let values_sha = fixture
            .git
            .add_commit("values", [("envs/prod/values.yaml", "replicaCount: 1\n")]);
        MultiSourceFixture {
            fixture,
            chart_url,
            values_url,
            helm,
            chart_sha,
            values_sha,
        }
    }

    /// The split chart + values `Application` the roadmap describes.
    #[cfg(unix)]
    fn multi_source_app(fixture: &MultiSourceFixture, policy: Option<SyncPolicy>) -> Application {
        let spec = ApplicationSpec {
            project: ferriscd_crd::DEFAULT_PROJECT_NAME.to_owned(),
            service_account_name: None,
            source: None,
            sources: vec![
                ferriscd_crd::MultiSourceEntry {
                    ref_name: Some("chart".to_owned()),
                    git: Some(GitSourceSpec {
                        repo_url: fixture.chart_url.clone(),
                        target_revision: "charts".to_owned(),
                        path: "charts/api".to_owned(),
                    }),
                    oci: None,
                    renderer: Some(RendererSpec::Helm(ferriscd_crd::HelmRenderer {
                        release_name: Some("api".to_owned()),
                        value_files: vec!["$values/envs/prod/values.yaml".to_owned()],
                        include_crds: false,
                    })),
                },
                ferriscd_crd::MultiSourceEntry {
                    ref_name: Some("values".to_owned()),
                    git: Some(GitSourceSpec {
                        repo_url: fixture.values_url.clone(),
                        target_revision: "values".to_owned(),
                        path: String::new(),
                    }),
                    oci: None,
                    renderer: None,
                },
            ],
            destination: DestinationSpec {
                cluster: IN_CLUSTER.to_owned(),
                namespace: "payments".to_owned(),
            },
            sync_policy: policy,
            ignore_differences: Vec::new(),
            requeue_after_seconds: DEFAULT_REQUEUE_AFTER_SECONDS,
            revision_history_limit: DEFAULT_REVISION_HISTORY_LIMIT,
        };
        let mut app = Application::new("payments", spec);
        app.metadata.namespace = Some("ferriscd-system".to_owned());
        app.metadata.generation = Some(4);
        app
    }

    /// **Acceptance criterion.** A chart and its values in two different repositories render, and
    /// the values file the chart asked for through `$values/...` is the one the renderer received.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_multi_source_chart_renders_with_values_from_the_other_repository() {
        let multi = multi_source_fixture();
        let app = multi_source_app(&multi, Some(self_heal_policy()));
        assert!(app.spec.validate().is_ok(), "{:?}", app.spec.validate());

        let outcome = multi
            .fixture
            .pipeline
            .apply(&app)
            .await
            .expect("the multi-source pass must succeed");

        assert_eq!(
            multi.fixture.cluster.applies(),
            vec!["/ConfigMap/payments/default".to_owned()],
            "the chart renders, the values-only source contributes no manifests"
        );
        // The referenced values file was resolved inside the *values* worktree and handed to helm.
        let args = multi.helm.recorded_args();
        let values: Vec<&String> = args
            .iter()
            .enumerate()
            .filter(|(index, _)| {
                index
                    .checked_sub(1)
                    .and_then(|index| args.get(index))
                    .map(String::as_str)
                    == Some("--values")
            })
            .map(|(_, value)| value)
            .collect();
        assert_eq!(values.len(), 1, "exactly one value file: {args:?}");
        assert!(
            values[0].ends_with("envs/prod/values.yaml"),
            "the referenced values file must be passed to helm: {}",
            values[0]
        );

        // Deterministic per-source revisions, in declaration order, published in `/status`.
        let sync = outcome.sync.as_ref().expect("sync state");
        assert_eq!(
            sync.revisions,
            vec![multi.chart_sha.clone(), multi.values_sha.clone()]
        );
        let composite = sync.revision.clone().expect("composite revision");
        assert!(
            composite.starts_with("sha256:") && composite.len() == "sha256:".len() + 64,
            "a multi-source revision is a composite digest, got {composite}"
        );
        // The history entry records the same per-source revisions, which a rollback re-pins.
        let entry = outcome
            .history
            .as_ref()
            .and_then(|history| history.first())
            .expect("the settled pass appends a history entry");
        assert_eq!(entry.revisions, sync.revisions);
        assert_eq!(entry.revision.as_deref(), Some(composite.as_str()));
    }

    /// **Trap guard.** A single-source `Application` must not gain a `status.sync.revisions` field,
    /// and its `status.sync.revision` stays the plain commit SHA it always was.
    #[tokio::test]
    async fn a_single_source_application_keeps_its_plain_revision() {
        let fixture = fixture(FakeCluster::default().with_namespace("payments"));
        let sha = fixture.commit(&[("configmap.yaml", CONFIGMAP)]);
        let app = fixture.app(".");
        let outcome = fixture
            .pipeline
            .apply(&app)
            .await
            .expect("a single-source pass must succeed");
        let sync = outcome.sync.as_ref().expect("sync state");
        assert_eq!(sync.revision.as_deref(), Some(sha.as_str()));
        assert!(
            sync.revisions.is_empty(),
            "a v1.0 Application must not gain a revision list: {:?}",
            sync.revisions
        );
        let entry = outcome
            .history
            .as_ref()
            .and_then(|history| history.first())
            .expect("history entry");
        assert!(entry.revisions.is_empty());
        // The serialized `/status` carries no `revisions` key at all, which is what keeps a stored
        // `v1.0` object byte-identical.
        let serialized = serde_json::to_value(sync).expect("sync state serializes");
        assert!(serialized.get("revisions").is_none(), "{serialized}");
    }

    /// **Acceptance criterion.** Editing a value file in the secondary repository moves
    /// `status.sync.revisions` and re-syncs under `selfHeal: false`, even though the chart commit is
    /// untouched.
    #[cfg(unix)]
    #[tokio::test]
    async fn editing_the_values_repository_resyncs_under_self_heal_false() {
        let multi = multi_source_fixture();
        let app = multi_source_app(&multi, Some(source_only_policy()));
        let first = multi
            .fixture
            .pipeline
            .apply(&app)
            .await
            .expect("first pass");
        let first_sync = first.sync.clone().expect("sync state");
        assert_eq!(
            first_sync.revisions,
            vec![multi.chart_sha.clone(), multi.values_sha.clone()]
        );
        assert_eq!(
            multi.fixture.cluster.applies(),
            vec!["/ConfigMap/payments/default".to_owned()]
        );
        // The fake cluster now holds what the first pass applied, so the next pass diffs against a
        // converged cluster instead of a missing object.
        multi.fixture.cluster.seed_applied();

        // A second pass at unchanged revisions must not re-apply (`selfHeal: false`).
        let mut settled = app.clone();
        settled.status = Some(ApplicationStatus {
            sync: Some(first_sync.clone()),
            history: first.history.clone().unwrap_or_default(),
            ..ApplicationStatus::default()
        });
        let skipped = multi
            .fixture
            .pipeline
            .apply(&settled)
            .await
            .expect("second pass");
        assert_eq!(
            multi.fixture.cluster.applies().len(),
            1,
            "an unchanged multi-source revision must not re-apply"
        );
        assert_eq!(
            skipped.sync.as_ref().map(|sync| sync.status),
            Some(SyncStatus::Synced)
        );

        // Now move **only** the values branch: the chart revision stays put.
        let new_values_sha = multi
            .fixture
            .git
            .add_commit("values", [("envs/prod/values.yaml", "replicaCount: 3\n")]);
        assert_ne!(new_values_sha, multi.values_sha);
        assert_eq!(
            multi.fixture.git.branch_tip("charts").as_deref(),
            Some(multi.chart_sha.as_str()),
            "the chart branch must not have moved"
        );

        let mut drifted = app.clone();
        drifted.status = Some(ApplicationStatus {
            sync: skipped.sync.clone(),
            history: skipped.history.clone().unwrap_or_default(),
            ..ApplicationStatus::default()
        });
        let second = multi
            .fixture
            .pipeline
            .apply(&drifted)
            .await
            .expect("third pass");
        assert_eq!(
            multi.fixture.cluster.applies(),
            vec![
                "/ConfigMap/payments/default".to_owned(),
                // The new values file reaches the renderer: the rendered name changes.
                "/ConfigMap/payments/scaled".to_owned(),
            ],
            "the moved values revision must re-render and re-apply"
        );
        let second_sync = second.sync.as_ref().expect("sync state");
        assert_eq!(
            second_sync.revisions,
            vec![multi.chart_sha.clone(), new_values_sha],
            "the chart revision is unchanged and the values revision moved"
        );
        assert_ne!(
            second_sync.revision, first_sync.revision,
            "the composite revision must move when any source moves"
        );
    }

    /// **Risk guard.** A failure on the *second* source fails the whole pass: nothing is applied and
    /// nothing is pruned, so a half-fetched bundle can never reach the cluster.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_failed_second_source_applies_and_prunes_nothing() {
        let multi = multi_source_fixture();
        let mut app = multi_source_app(&multi, Some(self_heal_policy()));
        app.status = Some(status_with_inventory(&["/ConfigMap/payments/previous"]));

        // The chart source resolves (its branch exists); the values source names a branch that
        // does not, so the *second* resolution fails after the first one already succeeded.
        let mut broken = app.clone();
        broken.spec.sources[1]
            .git
            .as_mut()
            .expect("values source")
            .target_revision = "does-not-exist".to_owned();
        let fixture = &multi.fixture;
        let resolves_before = fixture.git.resolve_calls();

        let error = fixture
            .pipeline
            .apply(&broken)
            .await
            .expect_err("a failed second source must fail the pass");
        assert!(
            error.to_string().contains("does-not-exist"),
            "the failure must name the revision that could not be resolved: {error}"
        );
        assert!(
            fixture.cluster.applies().is_empty(),
            "no half-rendered manifests may be applied: {:?}",
            fixture.cluster.applies()
        );
        assert!(
            fixture.cluster.deletes().is_empty(),
            "an atomic fetch failure must never prune: {:?}",
            fixture.cluster.deletes()
        );
        assert_eq!(
            fixture.pipeline.mutating_applies(),
            0,
            "not a single mutating apply may be issued"
        );
        // `app` itself is untouched: the caller owns `/status`, and this pass never wrote to it.
        assert_eq!(
            app.status.as_ref().map(|status| status.inventory.len()),
            Some(1)
        );
        assert!(
            fixture.git.resolve_calls() > resolves_before,
            "the second source really was attempted (non-vacuity)"
        );
    }

    /// **`T20.1` finding H2 (acceptance).** A rollback of a two-source `Application` re-pins **both**
    /// revisions from the history entry, re-renders the pinned values, and settles `Synced` — and the
    /// composite identity is never handed to a Git resolver as if it were a commit.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_multi_source_rollback_re_pins_every_recorded_revision() {
        let multi = multi_source_fixture();
        // Pruning is on, so the deployment that follows a moved values file really removes the
        // previous `ConfigMap` — which is what makes "the rollback re-applied the pinned content" an
        // observable apply rather than "the old object was still live".
        let mut app = multi_source_app(&multi, Some(self_heal_policy()));
        auto_prune(&mut app);

        // Threads `/status` forward exactly like `apply_outcome_status` does, so the next pass reads
        // the markers, history and inventory the previous one wrote.
        let advance = |app: &mut Application, outcome: &ApplyOutcome| {
            let mut status = app.status.clone().unwrap_or_default();
            status.operation_state = outcome.operation_state.clone();
            status.history = outcome.history.clone().unwrap_or(status.history);
            if let Some(sync) = outcome.sync.clone() {
                status.sync = Some(sync);
            }
            status.inventory = outcome
                .inventory
                .clone()
                .map(|inventory| ferriscd_engine::inventory::to_status_entries(&inventory))
                .unwrap_or(status.inventory);
            app.status = Some(status);
        };

        // Pass 1: (chart-v1, values-v1) is deployed and recorded with both revisions.
        let mut current = app.clone();
        let first = multi
            .fixture
            .pipeline
            .apply(&current)
            .await
            .expect("the first pass must succeed");
        let first_sync = first.sync.clone().expect("sync state");
        let composite_v1 = first_sync.revision.clone().expect("the composite revision");
        let history_v1 = first.history.clone().expect("history entry");
        assert_eq!(
            first_sync.revisions,
            vec![multi.chart_sha.clone(), multi.values_sha.clone()]
        );
        assert_eq!(
            history_v1[0].revisions, first_sync.revisions,
            "the entry must describe every source, which is what the rollback re-pins"
        );
        multi.fixture.cluster.seed_applied();
        assert_eq!(
            multi.fixture.cluster.applies(),
            vec!["/ConfigMap/payments/default".to_owned()]
        );
        advance(&mut current, &first);

        // **Both** repositories move, so a rollback that pinned only one of them would be visible.
        let chart_sha_v2 = multi.fixture.git.add_commit(
            "charts",
            [(
                "charts/api/Chart.yaml",
                "apiVersion: v2\nname: api\nversion: 0.2.0\n",
            )],
        );
        let values_sha_v2 = multi
            .fixture
            .git
            .add_commit("values", [("envs/prod/values.yaml", "replicaCount: 3\n")]);
        let second = multi
            .fixture
            .pipeline
            .apply(&current)
            .await
            .expect("the second pass must succeed");
        let second_sync = second.sync.clone().expect("sync state");
        assert_eq!(
            second_sync.revisions,
            vec![chart_sha_v2.clone(), values_sha_v2.clone()]
        );
        assert_ne!(second_sync.revision, first_sync.revision);
        multi.fixture.cluster.seed_applied();
        assert_eq!(
            multi.fixture.cluster.applies(),
            vec![
                "/ConfigMap/payments/default".to_owned(),
                "/ConfigMap/payments/scaled".to_owned(),
            ],
            "the moved values revision really re-rendered"
        );
        assert!(
            multi
                .fixture
                .cluster
                .deletes()
                .contains(&"/ConfigMap/payments/default".to_owned()),
            "the previous ConfigMap is gone, so re-applying it is a real mutation: {:?}",
            multi.fixture.cluster.deletes()
        );
        // The fake API server records a delete but keeps the object addressable; dropping it here
        // models the completed prune, so the rollback's re-apply is a real mutation rather than
        // "the object it wants was still live".
        multi
            .fixture
            .cluster
            .objects
            .lock()
            .unwrap()
            .remove("/ConfigMap/payments/default");
        advance(&mut current, &second);

        // The operator asks for history id 1 — the (chart-v1, values-v1) deployment. The render cache
        // is dropped first: a cache hit would serve the pinned bundle without proving that the pins
        // were applied at all.
        multi.fixture.pipeline.render.cache().clear();
        multi.fixture.git.reset_call_log();
        let mut rolling_back = current.clone();
        rolling_back.annotations_mut().insert(
            annotations::OPERATION.to_owned(),
            r#"{"rollback":{"id":1}}"#.to_owned(),
        );
        let rollback = multi
            .fixture
            .pipeline
            .apply(&rolling_back)
            .await
            .expect("the rollback pass must succeed");

        let rollback_sync = rollback.sync.clone().expect("sync state");
        assert_eq!(
            rollback_sync.status,
            SyncStatus::Synced,
            "a multi-source rollback settles: {}",
            rollback.message
        );
        assert_eq!(
            rollback_sync.revisions,
            vec![multi.chart_sha.clone(), multi.values_sha.clone()],
            "every source is re-pinned from the history entry, not just the first"
        );
        assert_eq!(
            rollback_sync.revision.as_deref(),
            Some(composite_v1.as_str()),
            "the rollback re-deploys the recorded composite identity"
        );
        // The resolver was asked for the two recorded commits — never for the composite digest.
        let resolved = multi.fixture.git.resolve_log();
        assert!(
            resolved.contains(&multi.chart_sha) && resolved.contains(&multi.values_sha),
            "both pinned revisions must be resolved: {resolved:?}"
        );
        assert!(
            !resolved
                .iter()
                .any(|revision| SourceRevisions::is_composite(revision)),
            "a composite digest must never reach a Git resolver: {resolved:?}"
        );
        // The pinned values content reached the renderer: the v1 ConfigMap is applied again.
        assert_eq!(
            multi.fixture.cluster.applies(),
            vec![
                "/ConfigMap/payments/default".to_owned(),
                "/ConfigMap/payments/scaled".to_owned(),
                "/ConfigMap/payments/default".to_owned(),
            ],
            "the pinned values revision is what re-rendered"
        );
        // The rollback is recorded like any other deployment, with both per-source revisions, so a
        // second rollback (or a rollback of this one) still has a decomposable entry.
        let recorded = rollback.history.clone().expect("history entry");
        assert_eq!(recorded[0].revision.as_deref(), Some(composite_v1.as_str()));
        assert_eq!(recorded[0].revisions, rollback_sync.revisions);
        assert!(
            rollback.warnings.iter().any(|warning| warning.reason
                == ferriscd_engine::sync::REASON_AUTOMATED_SYNC_DISABLED_BY_ROLLBACK),
            "the operator must be told automation was disabled: {:?}",
            rollback.warnings
        );
    }

    /// **`T20.1` finding H2.** A pin that no history entry decomposes into per-source revisions is a
    /// **terminal** refusal: nothing is resolved, rendered, applied or pruned — instead of pinning the
    /// composite digest as a Git revision and failing opaquely on every retry.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_composite_rollback_pin_without_recorded_revisions_is_refused_before_any_fetch() {
        let multi = multi_source_fixture();
        // A history entry carrying the composite identity but **no** per-source list: the shape a
        // pre-`T20.1` entry (or a hand-written `/status`) has.
        let composite =
            SourceRevisions::new(vec!["chart-sha".to_owned(), "values-sha".to_owned()]).composite();
        let mut app = multi_source_app(&multi, Some(self_heal_policy()));
        app.status = Some(ApplicationStatus {
            history: vec![RevisionHistoryEntry::new(
                1,
                Some(composite.clone()),
                at("2026-11-24T12:00:00Z"),
            )],
            ..ApplicationStatus::default()
        });
        app.annotations_mut().insert(
            annotations::OPERATION.to_owned(),
            r#"{"rollback":{"id":1}}"#.to_owned(),
        );

        let error = multi
            .fixture
            .pipeline
            .apply(&app)
            .await
            .expect_err("a composite pin with no per-source list must be refused");
        assert!(matches!(error, ReconcileError::Invalid { .. }), "{error:?}");
        assert_eq!(
            error.failure_class(),
            crate::FailureClass::Terminal,
            "the history entry is deterministic input, so a retry can never succeed"
        );
        let message = error.to_string();
        assert!(message.contains(&composite), "{message}");
        assert!(
            message.contains("history") || message.contains("source"),
            "the message must name the missing per-source record: {message}"
        );
        // `T20.1` finding N3: the refusal states the *fact* — no history entry decomposes this
        // digest. It must not diagnose the cause, because an OCI manifest digest has exactly the
        // same `sha256:<64-hex>` spelling as a FerrisCD composite, so "that is a composite
        // multi-source deployment identity" is a claim the shape cannot support.
        assert!(
            message.contains("decomposes"),
            "the message must name the fact that makes the pin unusable: {message}"
        );
        assert!(
            !message.contains("composite"),
            "a `sha256:` pin may be an OCI manifest digest, so the refusal must not call it a \
             composite: {message}"
        );
        assert_eq!(
            multi.fixture.git.resolve_calls(),
            0,
            "the refusal happens before the first resolve"
        );
        assert_eq!(multi.fixture.git.checkout_calls(), 0);
        assert!(multi.fixture.cluster.applies().is_empty());
        assert!(multi.fixture.cluster.deletes().is_empty());
    }

    /// **`T20.1` acceptance (trap guard, mirroring the OCI test).** An unauthorized **second** source
    /// is refused by `AppProject` before any clone: the values repository is never dialled, so a
    /// tenant cannot use the values-only source to probe a repository its project does not grant.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_unauthorized_second_source_is_refused_before_any_clone() {
        let multi = multi_source_fixture();
        let app = multi_source_app(&multi, Some(self_heal_policy()));
        let MultiSourceFixture {
            fixture, chart_url, ..
        } = multi;
        // The project grants the chart repository only — the values repository is not listed.
        let project: AppProject = serde_saphyr::from_str(&format!(
            r#"
apiVersion: ferriscd.io/v1alpha1
kind: AppProject
metadata:
  name: default
  namespace: ferriscd-system
spec:
  sourceRepos:
    - {chart_url}
  sourceNamespaces:
    - ferriscd-system
  destinations:
    - cluster: in-cluster
      namespace: payments
  namespaceResourceWhitelist:
    - group: "*"
      kind: "*"
"#
        ))
        .expect("project must parse");
        let mut fixture = fixture;
        fixture.pipeline = fixture
            .pipeline
            .with_project_source(Arc::new(FakeProjectSource::default().with_project(project)));
        assert!(
            app.spec.validate().is_ok(),
            "the spec is valid: the refusal is the project's"
        );

        let error = fixture
            .pipeline
            .apply(&app)
            .await
            .expect_err("an unauthorized second source must be refused");
        assert!(
            matches!(
                error,
                ReconcileError::Policy(PolicyError::SourceRepoNotAllowed { .. })
            ),
            "expected SourceRepoNotAllowed, got {error:?}"
        );
        assert_eq!(error.failure_class(), crate::FailureClass::Terminal);
        assert_eq!(
            fixture.git.resolve_calls(),
            0,
            "no source may be resolved before the project authorized every one of them"
        );
        assert_eq!(fixture.git.checkout_calls(), 0);
        assert!(fixture.cluster.applies().is_empty());
        assert!(fixture.cluster.deletes().is_empty());
    }

    /// `ferriscd.io/refresh` stays on `metadata.annotations` after a manual refresh or webhook, so
    /// the pipeline must bypass the revision TTL cache **once** per distinct token — never
    /// permanently disable caching on subsequent periodic reconciles, and never consume a pending
    /// token from a read-only `diff` preview.
    #[tokio::test]
    async fn refresh_annotation_bypasses_resolve_cache_once_per_token() {
        let mut fixture = fixture(FakeCluster::default());
        // Enable the real 30s resolve TTL on a fresh RepoCache over the same FakeGitClient.
        fixture.pipeline.repos = Arc::new(RepoCache::new(
            fixture.git.clone(),
            RepoCacheConfig::new(fixture._temp.path().join("ttl-cache"))
                .with_resolve_ttl(Duration::from_secs(30)),
        ));
        fixture.commit(&[(
            "cm.yaml",
            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cfg\n  namespace: payments\ndata:\n  v: \"1\"\n",
        )]);
        let mut app = fixture.app(".");

        // 1. Initial pass populates the TTL cache (1 Git resolve).
        fixture.pipeline.apply(&app).await.expect("initial apply");
        assert_eq!(fixture.git.resolve_calls(), 1);

        // 2. Periodic pass inside TTL hits the cache (still 1 Git resolve).
        fixture.pipeline.apply(&app).await.expect("cached apply");
        assert_eq!(fixture.git.resolve_calls(), 1);

        // 3. New `ferriscd.io/refresh` token bypasses the cache once (2 Git resolves).
        app.metadata
            .annotations
            .get_or_insert_with(BTreeMap::new)
            .insert(annotations::REFRESH.to_owned(), "tok-1".to_owned());
        fixture
            .pipeline
            .apply(&app)
            .await
            .expect("first refresh apply");
        assert_eq!(
            fixture.git.resolve_calls(),
            2,
            "a new refresh token must bypass the TTL cache"
        );

        // 4. Subsequent periodic pass still carrying `tok-1` must reuse the TTL cache (still 2).
        fixture
            .pipeline
            .apply(&app)
            .await
            .expect("repeat apply with same token");
        assert_eq!(
            fixture.git.resolve_calls(),
            2,
            "a previously honoured refresh token must not keep bypassing the TTL cache"
        );

        // 5. A read-only `diff` preview with a new token `tok-2` bypasses for the preview but must
        //    not consume `tok-2` for the subsequent `apply`.
        app.metadata
            .annotations
            .get_or_insert_with(BTreeMap::new)
            .insert(annotations::REFRESH.to_owned(), "tok-2".to_owned());
        fixture.pipeline.diff(&app).await.expect("diff preview");
        assert_eq!(fixture.git.resolve_calls(), 3);
        fixture
            .pipeline
            .apply(&app)
            .await
            .expect("apply after preview");
        assert_eq!(
            fixture.git.resolve_calls(),
            4,
            "diff preview must not consume the refresh token before apply runs"
        );

        // 6. Another pass with `tok-2` now hits the cache (still 4).
        fixture
            .pipeline
            .apply(&app)
            .await
            .expect("cached apply after tok-2");
        assert_eq!(fixture.git.resolve_calls(), 4);

        // 7. Cleanup forgets the token, so a re-created Application with `tok-2` refreshes again.
        fixture
            .pipeline
            .cleanup(&app, CleanupMode::Orphan)
            .await
            .expect("cleanup");
        fixture
            .pipeline
            .apply(&app)
            .await
            .expect("recreated apply with tok-2");
        assert_eq!(
            fixture.git.resolve_calls(),
            5,
            "cleanup must drop the remembered refresh token"
        );

        // 8. A re-created Application with a new UID (even without cleanup) must also refresh.
        app.metadata.uid = Some("uid-recreated".to_owned());
        fixture
            .pipeline
            .apply(&app)
            .await
            .expect("new UID apply with tok-2");
        assert_eq!(
            fixture.git.resolve_calls(),
            6,
            "a new UID must not inherit the old object's honoured refresh token"
        );

        // 9. `forget_app_ref` (called on ObjectNotFound) also clears the remembered entry.
        fixture
            .pipeline
            .forget_app_ref(app.namespace().as_deref(), &app.name_any());
        fixture
            .pipeline
            .apply(&app)
            .await
            .expect("apply after forget_app_ref");
        assert_eq!(
            fixture.git.resolve_calls(),
            7,
            "forget_app_ref must drop the remembered refresh token"
        );
    }

    /// A manual sync (`POST /sync` writes `ferriscd.io/operation`, not `ferriscd.io/refresh`) must
    /// bypass the 30s revision TTL cache when unpinned so a newly pushed commit is deployed
    /// immediately rather than silently syncing the cached SHA and consuming the operation.
    #[tokio::test]
    async fn manual_sync_bypasses_resolve_cache_when_unpinned() {
        let mut fixture = fixture(FakeCluster::default());
        fixture.pipeline.repos = Arc::new(RepoCache::new(
            fixture.git.clone(),
            RepoCacheConfig::new(fixture._temp.path().join("manual-sync-ttl"))
                .with_resolve_ttl(Duration::from_secs(30)),
        ));
        let sha1 = fixture.commit(&[(
            "cm.yaml",
            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cfg\n  namespace: payments\ndata:\n  v: \"1\"\n",
        )]);
        let mut app = fixture.app(".");

        // Initial reconcile populates the 30s TTL cache with `sha1`.
        let first = fixture.pipeline.apply(&app).await.expect("initial apply");
        assert_eq!(
            first.sync.as_ref().and_then(|s| s.revision.as_deref()),
            Some(sha1.as_str())
        );
        assert_eq!(fixture.git.resolve_calls(), 1);

        // Branch advances to `sha2` within the 30s TTL.
        let sha2 = fixture.commit(&[(
            "cm.yaml",
            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cfg\n  namespace: payments\ndata:\n  v: \"2\"\n",
        )]);
        assert_ne!(sha1, sha2);

        // Manual sync (`ferriscd.io/operation` only, no `ferriscd.io/refresh`) must resolve fresh
        // and deploy `sha2`.
        app.metadata
            .annotations
            .get_or_insert_with(BTreeMap::new)
            .insert(
                annotations::OPERATION.to_owned(),
                r#"{"sync":{}}"#.to_owned(),
            );
        let manual = fixture.pipeline.apply(&app).await.expect("manual sync");
        assert_eq!(
            fixture.git.resolve_calls(),
            2,
            "an unpinned manual sync must bypass the revision TTL cache"
        );
        assert_eq!(
            manual.sync.as_ref().and_then(|s| s.revision.as_deref()),
            Some(sha2.as_str()),
            "manual sync must deploy the newly pushed SHA, not the cached SHA"
        );
    }
}
