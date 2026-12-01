// Copyright 2026 FerrisCD Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! `Application` status subresource: sync/health observability, compact GKNN inventory,
//! and re-entrant operation state.
//!
//! The status is written through the `/status` subresource on every reconcile (both on
//! success and on error), so it must stay small: an `etcd` object is capped at 1.5 MiB
//! and `Application` must remain a few tens of KiB even with 500 managed resources
//! . Consequently this module never stores rendered YAML or diffs, inventory
//! entries are version-agnostic GKNN keys, history is hard-capped, and per-resource
//! summaries are both count- and length-bounded.

use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::application::{
    DEFAULT_TARGET_REVISION, MAX_REVISION_HISTORY_LIMIT, MetricGateFailureAction, RendererSpec,
    SourceSpec,
};

/// Hard cap on `status.history` entries.
///
/// Must stay equal to [`MAX_REVISION_HISTORY_LIMIT`]; a test enforces the invariant.
pub const MAX_HISTORY_ENTRIES: usize = 20;

/// Hard cap on `status.resources` summaries; overflow is counted in `resourcesOmitted`.
pub const MAX_RESOURCE_STATUSES: usize = 100;

/// Maximum length (in `char`s) of a per-resource status message.
pub const MAX_STATUS_MESSAGE_CHARS: usize = 200;

/// Hard cap on `status.operationState.activeHooks` entries.
///
/// An operation tracks at most a handful of hooks; the cap only exists so a runaway controller can
/// never grow `/status` past the `etcd` budget.
pub const MAX_ACTIVE_HOOKS: usize = 100;

/// `Ready` condition type, set on every reconcile.
pub const CONDITION_READY: &str = "Ready";

/// Reason recorded when a reconcile finished successfully.
pub const REASON_SYNC_SUCCEEDED: &str = "SyncSucceeded";

/// Reason recorded when a reconcile failed (condition `Ready=False`).
pub const REASON_SYNC_ERROR: &str = "SyncError";

/// Wire-compatible mirror of `metav1.ConditionStatus`.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, Hash, JsonSchema, Default)]
pub enum ConditionStatus {
    /// The condition is satisfied.
    True,
    /// The condition is not satisfied.
    False,
    /// The condition could not be evaluated.
    #[default]
    Unknown,
}

/// Wire-compatible mirror of `metav1.Condition`.
///
/// Field names and values match the Kubernetes API so `kubectl wait --for=condition=Ready`
/// and `kubectl describe` behave exactly as for built-in resources.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct Condition {
    /// Condition type (e.g. [`CONDITION_READY`]).
    #[serde(rename = "type")]
    pub type_: String,

    /// Whether the condition currently holds.
    pub status: ConditionStatus,

    /// CamelCase machine-readable reason for the current status.
    pub reason: String,

    /// Human-readable message; always present on the wire for `metav1.Condition` parity.
    #[serde(default)]
    pub message: String,

    /// When `status` last changed. Preserved while `status` is unchanged.
    pub last_transition_time: Time,

    /// `metadata.generation` observed when the condition was computed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_generation: Option<i64>,
}

impl Condition {
    /// Builds a condition.
    #[must_use]
    pub fn new(
        type_: impl Into<String>,
        status: ConditionStatus,
        reason: impl Into<String>,
        message: impl Into<String>,
        last_transition_time: Time,
    ) -> Self {
        Self {
            type_: type_.into(),
            status,
            reason: reason.into(),
            message: message.into(),
            last_transition_time,
            observed_generation: None,
        }
    }

    /// Builds a `Ready` condition with `status` and the given reason/message.
    #[must_use]
    pub fn ready(
        status: ConditionStatus,
        reason: impl Into<String>,
        message: impl Into<String>,
        last_transition_time: Time,
    ) -> Self {
        Self::new(
            CONDITION_READY,
            status,
            reason,
            message,
            last_transition_time,
        )
    }

    /// Records `metadata.generation` on the condition (builder style).
    #[must_use]
    pub fn with_observed_generation(mut self, generation: Option<i64>) -> Self {
        self.observed_generation = generation;
        self
    }

    /// Returns whether this condition is `Ready=True`.
    #[must_use]
    pub fn is_true(&self) -> bool {
        self.status == ConditionStatus::True
    }
}

/// Sync status lattice (`Synced` | `OutOfSync` | `Unknown`).
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, Hash, JsonSchema, Default)]
pub enum SyncStatus {
    /// Live state matches the desired state.
    Synced,
    /// Live state differs from the desired state.
    OutOfSync,
    /// Sync status could not be determined.
    #[default]
    Unknown,
}

/// Health status values.
///
/// The aggregation precedence (`Degraded > Missing > Progressing > Suspended > Unknown >
/// Healthy`) is implemented by the health evaluator; this type fixes the wire values so
/// `Application.status.health` stays stable.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, Hash, JsonSchema, Default)]
pub enum HealthStatus {
    /// Every managed resource is healthy.
    Healthy,
    /// At least one resource is still converging.
    Progressing,
    /// At least one resource reports a failure.
    Degraded,
    /// At least one resource is intentionally paused/suspended.
    Suspended,
    /// At least one expected resource does not exist.
    Missing,
    /// Health could not be determined.
    #[default]
    Unknown,
}

/// Phase of the current/last operation.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, Hash, JsonSchema)]
pub enum OperationPhase {
    /// The operation is still running (persisted across requeues).
    Running,
    /// The operation completed successfully.
    Succeeded,
    /// The operation completed and at least one resource failed.
    Failed,
    /// The operation aborted with a terminal error.
    Error,
}

/// Phase of a multi-wave sync operation.
///
/// `PreSync` -> `Sync(wave)` -> `PostSync` -> `Succeeded`, with any wave (or the whole operation)
/// able to enter `SyncFail` -> `Failed`. The wave being applied is `currentWave`; this enum names
/// only the phase, so the wire form stays a flat string (no tagged-union schema) and
/// `kubectl get -o yaml` stays readable. The transition rules live in
/// `ferriscd_engine::sync::state_machine`; this type only fixes the wire values.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, Hash, JsonSchema)]
pub enum SyncPhase {
    /// Running `PreSync` hooks (migrations, credential seeding).
    PreSync,
    /// Applying the resources of `currentWave`.
    Sync,
    /// Running `PostSync` hooks (smoke tests, notifications).
    PostSync,
    /// Every wave and hook completed successfully.
    Succeeded,
    /// A wave/hook failed or timed out; running the `SyncFail` hooks.
    SyncFail,
    /// The `SyncFail` hooks finished (or there were none): the operation is terminal.
    Failed,
}

/// Sync observability for the last reconcile.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct SyncState {
    /// Current sync status.
    pub status: SyncStatus,

    /// Revision (commit SHA) currently deployed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,

    /// Last revision that was successfully synced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_synced_revision: Option<String>,

    /// Hash of `spec.source` at the last successful sync.
    ///
    /// Guards `selfHeal: false` against spec edits that do not produce a new commit
    /// .
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_synced_spec_hash: Option<String>,

    /// Resolved revision of **every** declared source, in `spec.sources` declaration order
    /// .
    ///
    /// A single-source `Application` leaves this empty and keeps reporting its one revision through
    /// [`Self::revision`] exactly as `v1.0` did. A multi-source `Application`
    /// reports one entry per source, which is what makes "the values repo moved, the chart did not"
    /// visible: [`Self::revision`] is then the composite digest over this list.
    ///
    /// Additive on the wire: absent (never `[]`) for a single-source `Application`, so stored
    /// objects round-trip byte-identically.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revisions: Vec<String>,

    /// When the last successful sync finished.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_synced_at: Option<Time>,
}

impl SyncState {
    /// Builds sync state with the given status and revision.
    #[must_use]
    pub fn new(status: SyncStatus, revision: Option<String>) -> Self {
        Self {
            status,
            revision,
            last_synced_revision: None,
            last_synced_spec_hash: None,
            revisions: Vec::new(),
            last_synced_at: None,
        }
    }
}

/// Aggregated health of the managed resources.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct HealthState {
    /// Aggregated health status.
    pub status: HealthStatus,

    /// Short human-readable explanation (never contains secret values).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl HealthState {
    /// Builds health state without a message.
    #[must_use]
    pub fn new(status: HealthStatus) -> Self {
        Self {
            status,
            message: None,
        }
    }
}

/// Version-agnostic inventory entry keyed by GKNN (`<group>/<kind>/<namespace>/<name>`),
/// with the API version stored separately as a non-key hint.
///
/// Keying on Group/Kind/Namespace/Name only is what prevents an API version upgrade
/// (`v1beta1` -> `v1`) from turning the live object into an orphan and self-pruning it
/// (ADR-003).
#[derive(
    Serialize, Deserialize, Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, JsonSchema,
)]
#[serde(rename_all = "camelCase")]
pub struct InventoryEntry {
    /// Canonical GKNN string: `<group>/<kind>/<namespace>/<name>` (empty namespace for
    /// cluster-scoped resources, empty group for the core group). Never contains a version.
    pub key: String,

    /// API version hint (`v1`, `apps/v1`, ...). Not part of resource identity.
    #[serde(default)]
    pub version: String,
}

impl InventoryEntry {
    /// Builds an inventory entry from a GKNN key and a version hint.
    #[must_use]
    pub fn new(key: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            version: version.into(),
        }
    }

    /// Returns whether `key` has the canonical four-segment GKNN shape.
    #[must_use]
    pub fn is_gknn_shaped(&self) -> bool {
        let mut segments = self.key.split('/');
        let (Some(_group), Some(kind), Some(_namespace), Some(name), None) = (
            segments.next(),
            segments.next(),
            segments.next(),
            segments.next(),
            segments.next(),
        ) else {
            return false;
        };
        !kind.is_empty() && !name.is_empty()
    }
}

/// Bounded per-resource status summary.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ResourceStatus {
    /// GKNN key of the resource (same shape as [`InventoryEntry::key`]).
    pub key: String,

    /// API version hint of the resource.
    #[serde(default)]
    pub version: String,

    /// Health of this single resource.
    pub health: HealthStatus,

    /// Bounded human-readable message (truncated to [`MAX_STATUS_MESSAGE_CHARS`]).
    #[serde(default)]
    pub message: String,
}

impl ResourceStatus {
    /// Builds a per-resource summary.
    #[must_use]
    pub fn new(
        key: impl Into<String>,
        version: impl Into<String>,
        health: HealthStatus,
        message: impl Into<String>,
    ) -> Self {
        Self {
            key: key.into(),
            version: version.into(),
            health,
            message: message.into(),
        }
    }
}

/// A lifecycle hook created by the running operation.
///
/// A hook carrying `metadata.generateName` only learns its name from the API server, and
/// `generateName` hooks are **not** unique by Group/Kind/Namespace/Name (two `migrate-` Jobs of the
/// same kind in the same namespace are different objects). The hook is therefore identified by a
/// stable `hookId` derived from the rendered source (`<source file>#<ordinal>`, see
/// `ferriscd_engine::graph::hooks`), and the created object's `generatedName` is recorded next to
/// it: that is what lets the next requeue observe the exact `Job` instead of creating a second one.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ActiveHook {
    /// Phase the hook runs in.
    pub phase: SyncPhase,

    /// Wave the hook is ordered in (`0` when it carries no `ferriscd.io/sync-wave`).
    #[serde(default)]
    pub wave: i32,

    /// Stable identity of the rendered hook resource (`<source file>#<ordinal>`).
    pub hook_id: String,

    /// Name of the created object (for a `generateName` hook: the name the API server generated).
    #[serde(default)]
    pub generated_name: String,

    /// Health last observed for the created hook object.
    #[serde(default)]
    pub health: HealthStatus,
}

impl ActiveHook {
    /// Builds an active-hook record.
    #[must_use]
    pub fn new(
        phase: SyncPhase,
        wave: i32,
        hook_id: impl Into<String>,
        generated_name: impl Into<String>,
        health: HealthStatus,
    ) -> Self {
        Self {
            phase,
            wave,
            hook_id: hook_id.into(),
            generated_name: generated_name.into(),
            health,
        }
    }

    /// Returns whether the hook object is `Healthy` (the hook has completed).
    #[must_use]
    pub fn is_healthy(&self) -> bool {
        self.health == HealthStatus::Healthy
    }
}

/// Phase of a metric gate.
///
/// The gate is a separate axis from [`OperationPhase`]: an operation is `Running` while its gate is
/// `Sampling`, and a gate that never passed is what turned a `Running` operation into a `Failed`
/// one. Keeping the phase in `/status` is what makes a metric-gated rollout resumable: a controller
/// restart mid-bake reads `consecutiveSuccesses` back instead of starting the bake over.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, Hash, JsonSchema, Default)]
pub enum MetricGatePhase {
    /// The gate has not sampled yet.
    #[default]
    Pending,
    /// At least one sample was taken; more are required before promotion.
    Sampling,
    /// The required number of consecutive samples succeeded: promotion may continue.
    Passed,
    /// The gate refused promotion (a failing sample, or a provider that could not be sampled).
    Failed,
}

/// Persisted progress of one metric gate.
///
/// Written into [`OperationState::metric_gate`] on every pass that touches the gate, so the state
/// machine is re-entrant: nothing is held in a worker, and nothing ever sleeps. Every string is
/// bounded by [`MAX_STATUS_MESSAGE_CHARS`], so the record cannot grow `/status` towards the `etcd`
/// budget. Every field is `#[serde(default)]`, so a status that omits one (an older build,
/// a hand patch, a newer controller) still decodes instead of wedging the operation.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct MetricGateState {
    /// Stable identity of the gate that produced this state.
    ///
    /// A truncated SHA-256 over the gate's decision inputs (wave, provider, query, condition, count),
    /// computed by the controller. A spec edit that changes any of them makes the persisted progress
    /// unusable, and the controller restarts the bake instead of crediting samples taken under
    /// different rules.
    pub fingerprint: String,

    /// The wave this gate guards promotion off.
    #[serde(default)]
    pub after_wave: i32,

    /// Where the gate is in its lifecycle.
    ///
    /// `default` is load-bearing on the wire: a `/status` that omits the field
    /// — hand-patched by an operator, written by an older build, or produced by a tool that only
    /// touches the documented top-level phase — would otherwise fail to deserialize the *whole*
    /// `operationState`, and an operation state this controller cannot read is a rollout it cannot
    /// resume. An absent phase reads as [`MetricGatePhase::Pending`], which is exactly "no sample
    /// has been taken yet".
    #[serde(default)]
    pub gate_phase: MetricGatePhase,

    /// The action this gate decided on when it failed.
    ///
    /// Recorded instead of re-derived from `spec`, because the two are deliberately **not** the same
    /// value: a measurement breach honours `failureAction`, while a gate that could not be *evaluated*
    /// (an unparsable `successCondition`, a `4xx`, a non-JSON body, an unsupported result type)
    /// always pauses — a broken query is not evidence that the rollout regressed, so it must never
    /// trigger an automatic rollback. Persisting the decision is what keeps a resumed `Failed`
    /// verdict (a controller restart, or a re-plan of the same operating state) honest.
    ///
    /// Additive on the wire: absent reads as `Pause`, the safe direction.
    #[serde(default)]
    pub failure_action: MetricGateFailureAction,

    /// How many consecutive passing samples have been recorded.
    #[serde(default)]
    pub consecutive_successes: u32,

    /// How many consecutive passing samples are required (the spec's `count`, captured at the first
    /// sample so an operator can see the progress as `1/3`).
    #[serde(default)]
    pub required_successes: u32,

    /// How many consecutive **query** failures have been recorded since the last usable sample.
    ///
    /// A provider that cannot be queried must not hold a rollout open forever, so the controller
    /// fails the gate closed after a bounded number of these.
    #[serde(default)]
    pub consecutive_errors: u32,

    /// When the last sample (or sample attempt) was taken.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_checked_at: Option<Time>,

    /// Bounded, secret-free explanation (the failing measurement, the provider error class).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl MetricGatePhase {
    /// Whether the gate has finished deciding (either way).
    ///
    /// A terminal phase is never re-sampled: re-querying a `Failed` gate would let a flapping
    /// provider promote the rollout it just aborted, and re-querying a `Passed` one is pure load.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Passed | Self::Failed)
    }
}

impl MetricGateState {
    /// Whether the gate has finished deciding (either way).
    #[must_use]
    pub fn is_terminal(&self) -> bool {
        self.gate_phase.is_terminal()
    }

    /// How many samples are still required before the gate passes.
    #[must_use]
    pub fn remaining_successes(&self) -> u32 {
        self.required_successes
            .saturating_sub(self.consecutive_successes)
    }
}

/// Re-entrant operation state, persisted so requeues never restart a multi-wave sync.
///
/// `v1alpha1` persists cross-requeue progress (phase, wave, hooks, metric gate, revision,
/// timestamps) using additive wire fields so older status snapshots deserialize cleanly.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct OperationState {
    /// Current phase.
    pub phase: OperationPhase,

    /// Sync phase of a running operation; `None` on legacy states that predate `syncPhase`.
    ///
    /// [`OperationPhase::Running`] covers three distinct sync phases (`PreSync`, `Sync`, `PostSync`)
    /// plus the failure path (`SyncFail`), so the phase a reconcile must resume at is persisted
    /// separately instead of being re-derived from a health read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_phase: Option<SyncPhase>,

    /// Sync wave currently being applied (default `0`).
    #[serde(default)]
    pub current_wave: i32,

    /// When the current sync phase/wave was dispatched.
    ///
    /// This is the base of the per-wave timeout: a slow wave must be measured from the moment it
    /// started, not from the start of the whole operation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase_started_at: Option<Time>,

    /// Revision being operated on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,

    /// Hooks this operation has created and must keep tracking.
    ///
    /// Hooks are **never** part of `status.inventory`; this list is the operation-scoped tracking
    /// record that lets a requeue observe a `generateName` hook instead of creating a duplicate.
    /// It is bounded by [`MAX_ACTIVE_HOOKS`] and additive on the wire (`[]`/absent in older states).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub active_hooks: Vec<ActiveHook>,

    /// Progress of the metric gate holding this operation between waves.
    ///
    /// Additive on the wire: `None` for every operation that does not use
    /// `spec.syncPolicy.metricGates`, so a `v1.0`-shaped `operationState` round-trips byte-identically
    /// and legacy states without `metricGate` still deserialize.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metric_gate: Option<MetricGateState>,

    /// Bounded human-readable progress/error message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,

    /// When the operation started.
    ///
    /// This clock is paused by a blocked sync window. A pass that `spec.syncWindows`
    /// denies leaves the operation `Running` but moves `startedAt` (and `phaseStartedAt`) to that
    /// pass's own `now`, so a change freeze never counts against the operation/wave timeouts: the
    /// resumed operation gets its full budget measured from the moment the window lifted.
    pub started_at: Time,

    /// When the operation finished (`None` while `phase` is `Running`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<Time>,
}

impl OperationState {
    /// The tracked hook with `hook_id`, if this operation created it.
    #[must_use]
    pub fn active_hook(&self, hook_id: &str) -> Option<&ActiveHook> {
        self.active_hooks
            .iter()
            .find(|hook| hook.hook_id == hook_id)
    }

    /// The generated/created object name of a tracked hook, if it is known.
    #[must_use]
    pub fn generated_hook_name(&self, hook_id: &str) -> Option<&str> {
        self.active_hook(hook_id)
            .map(|hook| hook.generated_name.as_str())
            .filter(|name| !name.is_empty())
    }

    /// Records (or refreshes) the tracking entry of one hook, keyed by `hook_id`.
    ///
    /// Idempotent by construction: re-recording the same `hook_id` replaces the entry instead of
    /// appending, so a requeue never duplicates a hook in `/status` and the created name recorded
    /// by the first pass survives. Returns `false` when the entry had to be dropped because
    /// [`MAX_ACTIVE_HOOKS`] was reached (only reachable for a pathological bundle).
    pub fn record_active_hook(&mut self, hook: ActiveHook) -> bool {
        if let Some(existing) = self
            .active_hooks
            .iter_mut()
            .find(|existing| existing.hook_id == hook.hook_id)
        {
            *existing = hook;
            return true;
        }
        if self.active_hooks.len() >= MAX_ACTIVE_HOOKS {
            return false;
        }
        self.active_hooks.push(hook);
        true
    }

    /// Forgets a hook (its deletion policy deleted it, or it left the operation).
    ///
    /// Returns whether an entry was removed.
    pub fn forget_active_hook(&mut self, hook_id: &str) -> bool {
        let before = self.active_hooks.len();
        self.active_hooks.retain(|hook| hook.hook_id != hook_id);
        self.active_hooks.len() != before
    }
}

/// Metadata-only deployment history entry (never stores manifest content).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct RevisionHistoryEntry {
    /// Monotonic deployment id.
    pub id: i64,

    /// Revision (commit SHA) that was deployed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,

    /// When the revision was deployed.
    pub deployed_at: Time,

    /// Which source (repository, path, renderer, requested revision) produced that commit.
    ///
    /// Metadata only: it never carries rendered manifests. Recording it makes a history entry
    /// self-describing, so "what was deployed" survives an `Application` spec edit that has since
    /// moved to another path or renderer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_summary: Option<SourceSummary>,

    /// Resolved revision of every declared source for a multi-source `Application`.
    ///
    /// `revision` stays the (composite) deployment identity the rollback path pins — this list is
    /// what a rollback needs to re-deploy *the same* per-source revisions, and what an operator
    /// reads to see which values repository produced a deployment. Absent for a single-source
    /// entry, so `v1.0` history entries are unchanged.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revisions: Vec<String>,
}

impl RevisionHistoryEntry {
    /// Builds a history entry without a source summary.
    #[must_use]
    pub fn new(id: i64, revision: Option<String>, deployed_at: Time) -> Self {
        Self {
            id,
            revision,
            deployed_at,
            source_summary: None,
            revisions: Vec::new(),
        }
    }

    /// Records which source produced the deployed revision (builder style).
    #[must_use]
    pub fn with_source_summary(mut self, source_summary: Option<SourceSummary>) -> Self {
        self.source_summary = source_summary;
        self
    }

    /// Records the per-source revisions of a multi-source deployment (builder style).
    #[must_use]
    pub fn with_revisions(mut self, revisions: Vec<String>) -> Self {
        self.revisions = revisions;
        self
    }
}

/// Metadata-only description of the source that produced a deployed revision.
///
/// Field-for-field mirror of the parts of `spec.source` that change what a revision renders
/// (`repoURL`, `path`, `renderer`, `targetRevision`), so a history entry can explain *why* two
/// deployments of the same repository differ. It never contains rendered manifests or bulky data.
///
/// An OCI source reports `oci.url` as `repoURL`, `oci.path` as `path`, and its tag (else
/// the pinned digest) as `targetRevision`, so the schema is unchanged across the two source kinds
/// and an operator can still tell the two deployments apart.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct SourceSummary {
    /// Repository/registry URL, as recorded by the controller (credential-free).
    #[serde(rename = "repoURL", default, skip_serializing_if = "String::is_empty")]
    pub repo_url: String,

    /// Manifest sub-path inside the repository (`""` means the repository root).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,

    /// Renderer that turned the path into manifests (`spec.source.renderer`).
    #[serde(default)]
    pub renderer: RendererSpec,

    /// Branch, tag, `HEAD`, or commit SHA the sync was requested for.
    #[serde(default = "default_target_revision")]
    pub target_revision: String,
}

fn default_target_revision() -> String {
    DEFAULT_TARGET_REVISION.to_owned()
}

impl SourceSummary {
    /// Summarizes an [`ApplicationSpec`](crate::application::ApplicationSpec) source.
    ///
    /// The summary reports the *effective* source: a Git application keeps reporting
    /// `git.repoURL`/`git.path`/`git.targetRevision` exactly as before, and an OCI application
    /// reports `oci.url`/`oci.path`/`oci.tag` (else the pinned digest) through the same three
    /// fields, so `status.history` stays metadata-only and its schema stays unchanged.
    ///
    /// **This constructor does not redact.** It lives in the CRD crate, which has no Git URL
    /// grammar (the SCP-style `git@host:org/repo.git` login must survive, while a registry
    /// reference's every `@` is userinfo), and it is a pure mapping that tests and callers use to
    /// compare summaries. The one production site that builds a history entry —
    /// `ferriscd_engine::sync::history::record_sync_success` — redacts the effective URL per source
    /// kind before persisting it.
    #[must_use]
    pub fn from_source(source: &SourceSpec) -> Self {
        Self {
            repo_url: source.repo_url().to_owned(),
            path: source.source_path().to_owned(),
            renderer: source.renderer.clone(),
            target_revision: source.requested_revision().to_owned(),
        }
    }
}

impl From<&SourceSpec> for SourceSummary {
    fn from(source: &SourceSpec) -> Self {
        Self::from_source(source)
    }
}

/// `Application` `/status` subresource.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ApplicationStatus {
    /// `metadata.generation` observed by the last reconcile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_generation: Option<i64>,

    /// Standard conditions (`Ready`, ...).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conditions: Vec<Condition>,

    /// Sync observability.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync: Option<SyncState>,

    /// Aggregated health.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health: Option<HealthState>,

    /// Crash-safe, version-agnostic inventory of every resource owned by this application.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inventory: Vec<InventoryEntry>,

    /// Persisted operation state (multi-wave / hook / rollback progress).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_state: Option<OperationState>,

    /// Bounded deployment history (newest first, at most [`MAX_HISTORY_ENTRIES`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub history: Vec<RevisionHistoryEntry>,

    /// Bounded per-resource health summaries (at most [`MAX_RESOURCE_STATUSES`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resources: Vec<ResourceStatus>,

    /// Number of per-resource summaries dropped because of [`MAX_RESOURCE_STATUSES`].
    #[serde(default, skip_serializing_if = "is_zero")]
    pub resources_omitted: u32,
}

fn is_zero(value: &u32) -> bool {
    *value == 0
}

impl ApplicationStatus {
    /// Returns the condition of the given type, if present.
    #[must_use]
    pub fn condition(&self, type_: &str) -> Option<&Condition> {
        self.conditions
            .iter()
            .find(|condition| condition.type_ == type_)
    }

    /// Returns whether the `Ready` condition is `True`.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.condition(CONDITION_READY)
            .is_some_and(Condition::is_true)
    }

    /// Inserts or updates a condition.
    ///
    /// `lastTransitionTime` is preserved whenever the condition `status` is unchanged, so
    /// repeated reconciles that keep reporting the same state never churn the field (and
    /// never trigger watch storms). `reason`/`message`/`observedGeneration` are always
    /// refreshed.
    pub fn set_condition(&mut self, condition: Condition) {
        match self
            .conditions
            .iter_mut()
            .find(|existing| existing.type_ == condition.type_)
        {
            Some(existing) if existing.status == condition.status => {
                existing.reason = condition.reason;
                existing.message = condition.message;
                existing.observed_generation = condition.observed_generation;
            }
            Some(existing) => *existing = condition,
            None => self.conditions.push(condition),
        }
    }

    /// Records `Ready=True` with the given reason/message/transition time.
    pub fn mark_ready(
        &mut self,
        reason: impl Into<String>,
        message: impl Into<String>,
        last_transition_time: Time,
    ) {
        self.set_condition(Condition::ready(
            ConditionStatus::True,
            reason,
            message,
            last_transition_time,
        ));
    }

    /// Records `Ready=False` (terminal or retryable failure) with the given reason.
    pub fn mark_not_ready(
        &mut self,
        reason: impl Into<String>,
        message: impl Into<String>,
        last_transition_time: Time,
    ) {
        self.set_condition(Condition::ready(
            ConditionStatus::False,
            reason,
            message,
            last_transition_time,
        ));
    }

    /// Records `Ready=False` with reason [`REASON_SYNC_ERROR`].
    pub fn mark_sync_error(&mut self, message: impl Into<String>, last_transition_time: Time) {
        self.mark_not_ready(REASON_SYNC_ERROR, message, last_transition_time);
    }

    /// Replaces the inventory with `entries`, sorted by key and de-duplicated by GKNN.
    ///
    /// Sorting keeps `/status` patches byte-stable so an unchanged inventory never
    /// produces a spurious diff. A later duplicate key wins, and its `version` hint is
    /// refreshed without ever changing the key.
    pub fn set_inventory(&mut self, entries: impl IntoIterator<Item = InventoryEntry>) {
        let mut sorted: Vec<InventoryEntry> = entries.into_iter().collect();
        sorted.sort_by(|left, right| left.key.cmp(&right.key));
        sorted.dedup_by(|later, earlier| {
            if later.key == earlier.key {
                earlier.version = std::mem::take(&mut later.version);
                true
            } else {
                false
            }
        });
        self.inventory = sorted;
    }

    /// Pushes a history entry (newest first) and truncates to the application's
    /// `revisionHistoryLimit`, clamped to `1..=MAX_HISTORY_ENTRIES`.
    pub fn push_history(&mut self, entry: RevisionHistoryEntry, revision_history_limit: i32) {
        self.history.insert(0, entry);
        let cap = revision_history_limit.clamp(1, MAX_REVISION_HISTORY_LIMIT) as usize;
        self.history.truncate(cap.min(MAX_HISTORY_ENTRIES));
    }

    /// Inserts or replaces a per-resource summary, enforcing the count bound and
    /// truncating the message to [`MAX_STATUS_MESSAGE_CHARS`].
    pub fn record_resource_status(&mut self, mut status: ResourceStatus) {
        truncate_chars(&mut status.message, MAX_STATUS_MESSAGE_CHARS);

        if let Some(existing) = self
            .resources
            .iter_mut()
            .find(|existing| existing.key == status.key)
        {
            *existing = status;
            return;
        }

        if self.resources.len() >= MAX_RESOURCE_STATUSES {
            self.resources_omitted = self.resources_omitted.saturating_add(1);
            return;
        }

        self.resources.push(status);
    }
}

/// Truncates `value` in place to at most `max_chars` characters, respecting UTF-8
/// boundaries (never panics on multi-byte input).
fn truncate_chars(value: &mut String, max_chars: usize) {
    if value.chars().count() <= max_chars {
        return;
    }
    let truncated: String = value.chars().take(max_chars).collect();
    *value = truncated;
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use serde_json::json;

    use crate::application::{
        AutoRenderer, GitSourceSpec, KustomizeRenderer, OciSourceSpec, RendererSpec,
    };

    use super::*;

    fn ts(rfc3339: &str) -> Time {
        Time(
            rfc3339
                .parse()
                .expect("test timestamps must be valid RFC 3339"),
        )
    }

    fn gknn(index: usize) -> String {
        format!("apps/Deployment/payments/payment-api-{index}")
    }

    /// 500 inventory entries + 20 history entries must stay far below the 1.5 MiB `etcd`
    /// limit and below the 100 KB status budget.
    #[test]
    fn large_status_stays_under_etcd_budget() {
        let mut status = ApplicationStatus {
            observed_generation: Some(42),
            ..ApplicationStatus::default()
        };

        let entries = (0..500).map(|index| InventoryEntry::new(gknn(index), "apps/v1"));
        status.set_inventory(entries);

        for index in 0..25 {
            status.push_history(
                RevisionHistoryEntry::new(
                    index,
                    Some("8f3a1c2e9d4b5a60718293a4b5c6d7e8f9012345".to_owned()),
                    ts("2026-11-24T12:00:00Z"),
                ),
                MAX_REVISION_HISTORY_LIMIT,
            );
        }

        for index in 0..(MAX_RESOURCE_STATUSES + 10) {
            status.record_resource_status(ResourceStatus::new(
                gknn(index),
                "apps/v1",
                HealthStatus::Healthy,
                "deployment is available",
            ));
        }

        status.mark_ready(
            REASON_SYNC_SUCCEEDED,
            "Reconciled revision 8f3a1c2",
            ts("2026-11-24T12:00:00Z"),
        );
        status.sync = Some(SyncState {
            status: SyncStatus::Synced,
            revision: Some("8f3a1c2e9d4b5a60718293a4b5c6d7e8f9012345".to_owned()),
            last_synced_revision: Some("8f3a1c2e9d4b5a60718293a4b5c6d7e8f9012345".to_owned()),
            last_synced_spec_hash: Some("a1b2c3d4e5f6".to_owned()),
            revisions: Vec::new(),
            last_synced_at: Some(ts("2026-11-24T12:00:00Z")),
        });
        status.health = Some(HealthState {
            status: HealthStatus::Healthy,
            message: Some("All 4 resources are healthy".to_owned()),
        });

        assert_eq!(status.inventory.len(), 500);
        assert_eq!(status.history.len(), MAX_HISTORY_ENTRIES);
        assert_eq!(status.resources.len(), MAX_RESOURCE_STATUSES);
        assert_eq!(status.resources_omitted, 10);

        let json = serde_json::to_string(&status).expect("status must serialize");
        assert!(
            json.len() < 100_000,
            "status JSON is {} bytes, expected < 100000",
            json.len()
        );
    }

    #[test]
    fn condition_transitions_preserve_last_transition_time() {
        let first_seen = ts("2026-11-24T12:00:00Z");
        let later = ts("2026-11-24T12:10:00Z");
        let much_later = ts("2026-11-24T13:00:00Z");

        let mut status = ApplicationStatus::default();
        assert!(!status.is_ready());
        assert!(status.condition(CONDITION_READY).is_none());

        status.mark_ready(REASON_SYNC_SUCCEEDED, "first sync", first_seen.clone());
        assert!(status.is_ready());
        let condition = status
            .condition(CONDITION_READY)
            .expect("Ready condition must exist");
        assert_eq!(condition.status, ConditionStatus::True);
        assert_eq!(condition.last_transition_time, first_seen);
        assert_eq!(condition.reason, REASON_SYNC_SUCCEEDED);

        // Same status, refreshed message: transition time must not move.
        status.mark_ready(REASON_SYNC_SUCCEEDED, "re-synced", later.clone());
        let condition = status
            .condition(CONDITION_READY)
            .expect("Ready condition must exist");
        assert_eq!(condition.message, "re-synced");
        assert_eq!(
            condition.last_transition_time, first_seen,
            "unchanged status must preserve lastTransitionTime"
        );

        // Status change: transition time must move to the new observation.
        status.mark_sync_error("repo unreachable", later.clone());
        let condition = status
            .condition(CONDITION_READY)
            .expect("Ready condition must exist");
        assert_eq!(condition.status, ConditionStatus::False);
        assert_eq!(condition.reason, REASON_SYNC_ERROR);
        assert_eq!(condition.last_transition_time, later);
        assert!(!status.is_ready());

        // Repeated failure keeps the failure transition time.
        status.mark_sync_error("repo still unreachable", much_later);
        let condition = status
            .condition(CONDITION_READY)
            .expect("Ready condition must exist");
        assert_eq!(condition.message, "repo still unreachable");
        assert_eq!(condition.last_transition_time, later);
        assert_eq!(status.conditions.len(), 1);
    }

    #[test]
    fn conditions_serialize_with_metav1_field_names() {
        let mut status = ApplicationStatus::default();
        status.mark_ready(
            REASON_SYNC_SUCCEEDED,
            "Reconciled revision 8f3a1c2",
            ts("2026-11-24T12:00:00Z"),
        );

        let json = serde_json::to_value(&status).expect("status must serialize");
        let condition = &json["conditions"][0];
        assert_eq!(condition["type"], "Ready");
        assert_eq!(condition["status"], "True");
        assert_eq!(condition["reason"], "SyncSucceeded");
        assert_eq!(condition["lastTransitionTime"], "2026-11-24T12:00:00Z");
        assert!(condition.get("last_transition_time").is_none());
    }

    #[test]
    fn inventory_keys_are_version_agnostic_gknn() {
        let entry = InventoryEntry::new("/Service/payments/payment-api", "v1");
        assert!(entry.is_gknn_shaped());

        // Simulated API upgrade: only the version hint changes, never the key.
        let upgraded = InventoryEntry::new(entry.key.clone(), "v1beta1");
        assert_eq!(upgraded.key, entry.key);
        assert_ne!(upgraded.version, entry.version);
        assert_eq!(
            entry.key.split('/').count(),
            4,
            "GKNN must be group/kind/namespace/name with no version segment"
        );

        let mut status = ApplicationStatus::default();
        status.set_inventory(vec![
            InventoryEntry::new(gknn(2), "apps/v1"),
            InventoryEntry::new(gknn(0), "apps/v1beta1"),
            InventoryEntry::new(gknn(1), "apps/v1"),
            InventoryEntry::new(gknn(1), "apps/v1"),
        ]);
        let keys: Vec<&str> = status
            .inventory
            .iter()
            .map(|entry| entry.key.as_str())
            .collect();
        let unique: BTreeSet<&str> = keys.iter().copied().collect();
        assert_eq!(keys, vec![gknn(0), gknn(1), gknn(2)]);
        assert_eq!(
            unique.len(),
            status.inventory.len(),
            "duplicates must collapse"
        );

        // Version upgrade through set_inventory keeps the key set identical.
        let before: Vec<String> = status.inventory.iter().map(|e| e.key.clone()).collect();
        status.set_inventory(
            before
                .iter()
                .map(|key| InventoryEntry::new(key.clone(), "v1")),
        );
        let after: Vec<String> = status.inventory.iter().map(|e| e.key.clone()).collect();
        assert_eq!(before, after);

        let serialized = serde_json::to_value(&status.inventory[0]).expect("entry must serialize");
        assert_eq!(serialized["key"], gknn(0));
        assert_eq!(serialized["version"], "v1");
    }

    #[test]
    fn gknn_shape_rejects_versioned_or_truncated_keys() {
        for bad in [
            "apps/v1/Deployment/payments/api",
            "Deployment/payments/api",
            "apps//payments/api",
            "apps/Deployment//",
            "",
        ] {
            assert!(
                !InventoryEntry::new(bad, "v1").is_gknn_shaped(),
                "expected {bad:?} to be rejected"
            );
        }
        for good in [
            "apps/Deployment/payments/api",
            "/Service/payments/api",
            "rbac.authorization.k8s.io/ClusterRole//admin",
        ] {
            assert!(
                InventoryEntry::new(good, "v1").is_gknn_shaped(),
                "expected {good:?} to be accepted"
            );
        }
    }

    #[test]
    fn history_is_capped_by_limit_and_request_floor() {
        assert_eq!(MAX_HISTORY_ENTRIES, MAX_REVISION_HISTORY_LIMIT as usize);

        let mut status = ApplicationStatus::default();
        for id in 0..5 {
            status.push_history(
                RevisionHistoryEntry::new(
                    id,
                    Some(format!("rev-{id}")),
                    ts("2026-11-24T12:00:00Z"),
                ),
                3,
            );
        }
        assert_eq!(status.history.len(), 3);
        let ids: Vec<i64> = status.history.iter().map(|entry| entry.id).collect();
        assert_eq!(ids, vec![4, 3, 2], "newest entries must be kept first");

        // A nonsensical limit still leaves at least one entry.
        status.push_history(
            RevisionHistoryEntry::new(99, None, ts("2026-11-24T12:00:00Z")),
            0,
        );
        assert_eq!(status.history.len(), 1);
    }

    #[test]
    fn resource_status_messages_are_truncated_and_bounded() {
        let mut status = ApplicationStatus::default();
        let long_message = "é".repeat(MAX_STATUS_MESSAGE_CHARS * 2);
        status.record_resource_status(ResourceStatus::new(
            gknn(0),
            "apps/v1",
            HealthStatus::Degraded,
            long_message,
        ));
        let message = &status.resources[0].message;
        assert_eq!(message.chars().count(), MAX_STATUS_MESSAGE_CHARS);
        assert!(message.chars().all(|c| c == 'é'), "UTF-8 must not be split");

        // Re-recording the same key replaces rather than appends.
        status.record_resource_status(ResourceStatus::new(
            gknn(0),
            "apps/v1",
            HealthStatus::Healthy,
            "ok",
        ));
        assert_eq!(status.resources.len(), 1);
        assert_eq!(status.resources[0].health, HealthStatus::Healthy);

        // Overflow beyond the bound is counted, never appended.
        let mut overflow = ApplicationStatus::default();
        for index in 0..(MAX_RESOURCE_STATUSES + 3) {
            overflow.record_resource_status(ResourceStatus::new(
                gknn(index),
                "apps/v1",
                HealthStatus::Healthy,
                "ok",
            ));
        }
        assert_eq!(overflow.resources.len(), MAX_RESOURCE_STATUSES);
        assert_eq!(overflow.resources_omitted, 3);
    }

    #[test]
    fn empty_status_serializes_without_noise() {
        let status = ApplicationStatus::default();
        let json = serde_json::to_value(&status).expect("status must serialize");
        assert_eq!(json, serde_json::json!({}));
        assert_eq!(status.conditions.len(), 0);
        assert!(!status.is_ready());
    }

    #[test]
    fn sync_phases_are_stable_wire_words() {
        let mut seen = BTreeSet::new();
        for (phase, wire) in [
            (SyncPhase::PreSync, "PreSync"),
            (SyncPhase::Sync, "Sync"),
            (SyncPhase::PostSync, "PostSync"),
            (SyncPhase::Succeeded, "Succeeded"),
            (SyncPhase::SyncFail, "SyncFail"),
            (SyncPhase::Failed, "Failed"),
        ] {
            let value = serde_json::to_value(phase).expect("phase must serialize");
            assert_eq!(value, serde_json::json!(wire));
            assert_eq!(
                serde_json::from_value::<SyncPhase>(value).expect("phase must deserialize"),
                phase
            );
            assert!(seen.insert(wire), "duplicate sync phase {wire}");
        }
        assert_eq!(seen.len(), 6, "every SyncPhase must be pinned above");
    }

    /// A legacy status carries no `syncPhase`/`phaseStartedAt`; it must still
    /// deserialize (the fields are additive) and must not emit them when untouched.
    #[test]
    fn operation_state_is_backward_compatible_and_omits_empty_phase_fields() {
        let legacy = serde_json::json!({
            "phase": "Running",
            "currentWave": -1,
            "revision": "8f3a1c2e9d4b5a60718293a4b5c6d7e8f9012345",
            "startedAt": "2026-11-24T12:00:00Z",
        });
        let state: OperationState =
            serde_json::from_value(legacy).expect("legacy operationState must deserialize");
        assert_eq!(state.sync_phase, None);
        assert_eq!(state.phase_started_at, None);
        assert_eq!(state.current_wave, -1);
        assert_eq!(state.finished_at, None);

        let serialized = serde_json::to_value(&state).expect("state must serialize");
        assert!(
            serialized.get("syncPhase").is_none(),
            "unset syncPhase must not churn /status: {serialized}"
        );
        assert!(serialized.get("phaseStartedAt").is_none());
        assert_eq!(serialized["currentWave"], serde_json::json!(-1));
        assert!(
            serialized.get("activeHooks").is_none(),
            "an operation without hooks must not emit activeHooks: {serialized}"
        );

        // A full wave/hook state round-trips through /status byte-identically.
        let mut phase_state = state.clone();
        phase_state.sync_phase = Some(SyncPhase::Sync);
        phase_state.phase_started_at = Some(ts("2026-11-24T12:05:00Z"));
        phase_state.message = Some("applying wave -1".to_owned());
        let value = serde_json::to_value(&phase_state).expect("state must serialize");
        assert_eq!(value["syncPhase"], serde_json::json!("Sync"));
        assert_eq!(
            value["phaseStartedAt"],
            serde_json::json!("2026-11-24T12:05:00Z")
        );
        assert_eq!(
            serde_json::from_value::<OperationState>(value).expect("state must deserialize"),
            phase_state
        );
    }

    fn operation_state() -> OperationState {
        OperationState {
            phase: OperationPhase::Running,
            sync_phase: Some(SyncPhase::PreSync),
            current_wave: -1,
            phase_started_at: Some(ts("2026-11-24T12:00:00Z")),
            revision: Some("8f3a1c2e9d4b5a60718293a4b5c6d7e8f9012345".to_owned()),
            active_hooks: Vec::new(),
            metric_gate: None,
            message: None,
            started_at: ts("2026-11-24T12:00:00Z"),
            finished_at: None,
        }
    }

    /// `activeHooks` is the only place a `generateName` hook can be tracked: the
    /// generated name must survive a `/status` round-trip, because that is the only way the next
    /// requeue can observe the object instead of creating a second `Job`.
    #[test]
    fn active_hooks_round_trip_through_the_status_subresource() {
        let mut state = operation_state();
        assert_eq!(state.generated_hook_name("migrate-0.yaml#0"), None);

        assert!(state.record_active_hook(ActiveHook::new(
            SyncPhase::PreSync,
            -1,
            "migrations/migrate.yaml#0",
            "migrate-7f9c2",
            HealthStatus::Progressing,
        )));
        let json = serde_json::to_value(&state).expect("state must serialize");
        let hook = &json["activeHooks"][0];
        assert_eq!(hook["phase"], serde_json::json!("PreSync"));
        assert_eq!(hook["wave"], serde_json::json!(-1));
        assert_eq!(
            hook["hookId"],
            serde_json::json!("migrations/migrate.yaml#0")
        );
        assert_eq!(hook["generatedName"], serde_json::json!("migrate-7f9c2"));
        assert_eq!(hook["health"], serde_json::json!("Progressing"));

        let rehydrated: OperationState =
            serde_json::from_value(json).expect("state must deserialize");
        assert_eq!(rehydrated, state);
        assert_eq!(
            rehydrated.generated_hook_name("migrations/migrate.yaml#0"),
            Some("migrate-7f9c2"),
            "the generated name must survive the round-trip"
        );

        // Re-recording the same hook refreshes health but never appends a duplicate.
        let before = rehydrated.clone();
        let mut refreshed = before.clone();
        assert!(refreshed.record_active_hook(ActiveHook::new(
            SyncPhase::PreSync,
            -1,
            "migrations/migrate.yaml#0",
            "migrate-7f9c2",
            HealthStatus::Healthy,
        )));
        assert_eq!(refreshed.active_hooks.len(), 1);
        assert!(refreshed.active_hooks[0].is_healthy());

        // A second `generateName` hook of the same kind/ns is a distinct `hookId`.
        assert!(refreshed.record_active_hook(ActiveHook::new(
            SyncPhase::PreSync,
            -1,
            "migrations/migrate.yaml#1",
            "migrate-8ab31",
            HealthStatus::Progressing,
        )));
        assert_eq!(refreshed.active_hooks.len(), 2);

        // Forgetting one leaves the other.
        assert!(refreshed.forget_active_hook("migrations/migrate.yaml#0"));
        assert!(!refreshed.forget_active_hook("migrations/migrate.yaml#0"));
        assert_eq!(
            refreshed
                .active_hooks
                .iter()
                .map(|hook| hook.hook_id.as_str())
                .collect::<Vec<_>>(),
            vec!["migrations/migrate.yaml#1"]
        );

        // The list is bounded, so a runaway controller cannot bloat `/status`.
        let mut bounded = operation_state();
        for index in 0..(MAX_ACTIVE_HOOKS + 3) {
            let kept = bounded.record_active_hook(ActiveHook::new(
                SyncPhase::PostSync,
                0,
                format!("hooks.yaml#{index}"),
                format!("smoke-{index}"),
                HealthStatus::Progressing,
            ));
            assert_eq!(kept, index < MAX_ACTIVE_HOOKS, "index {index}");
        }
        assert_eq!(bounded.active_hooks.len(), MAX_ACTIVE_HOOKS);
    }

    /// A `generateName` hook has no `metadata.name`, so its GKNN key is not an identity; the
    /// `hookId` is what the operation tracks. Pinned here because the engine derives it.
    #[test]
    fn a_generate_name_hook_is_identified_by_its_hook_id_not_its_key() {
        let state = operation_state();
        assert_eq!(state.generated_hook_name("not-tracked"), None);
        assert!(state.active_hooks.is_empty());

        let hook = ActiveHook::new(
            SyncPhase::Sync,
            0,
            "hooks/inline.yaml#0",
            "",
            HealthStatus::Unknown,
        );
        assert_eq!(hook.health, HealthStatus::Unknown);
        assert!(!hook.is_healthy());
        assert_eq!(
            state.generated_hook_name(&hook.hook_id),
            None,
            "an empty generated name is not a usable tracked name"
        );
    }

    /// A history entry gained `sourceSummary`; older entries (and older controllers)
    /// must keep working, and an entry without a summary must not emit the key.
    #[test]
    fn revision_history_entries_carry_an_optional_source_summary() {
        let legacy = serde_json::json!({
            "id": 3,
            "revision": "8f3a1c2e9d4b5a60718293a4b5c6d7e8f9012345",
            "deployedAt": "2026-11-24T12:00:00Z",
        });
        let entry: RevisionHistoryEntry =
            serde_json::from_value(legacy).expect("legacy history entry must deserialize");
        assert_eq!(entry.source_summary, None);
        let serialized = serde_json::to_value(&entry).expect("entry must serialize");
        assert!(
            serialized.get("sourceSummary").is_none(),
            "an entry without a source summary must not emit the key: {serialized}"
        );
        assert_eq!(
            RevisionHistoryEntry::new(
                3,
                Some("8f3a1c2e9d4b5a60718293a4b5c6d7e8f9012345".to_owned()),
                ts("2026-11-24T12:00:00Z")
            ),
            entry
        );

        // A partial summary falls back to the documented defaults instead of failing.
        let partial = serde_json::json!({ "repoURL": "https://example.com/repo.git" });
        let summary: SourceSummary =
            serde_json::from_value(partial).expect("partial summary must deserialize");
        assert_eq!(summary.repo_url, "https://example.com/repo.git");
        assert_eq!(summary.path, "");
        assert_eq!(summary.renderer, RendererSpec::default());
        assert_eq!(summary.target_revision, DEFAULT_TARGET_REVISION);

        let entry =
            RevisionHistoryEntry::new(4, Some("sha".to_owned()), ts("2026-11-24T12:00:00Z"))
                .with_source_summary(Some(summary));
        let value = serde_json::to_value(&entry).expect("entry must serialize");
        assert_eq!(
            value["sourceSummary"]["repoURL"],
            "https://example.com/repo.git"
        );
        assert_eq!(
            value["sourceSummary"]["targetRevision"],
            json!(DEFAULT_TARGET_REVISION)
        );
        assert_eq!(
            serde_json::from_value::<RevisionHistoryEntry>(value).expect("entry must deserialize"),
            entry
        );
    }

    #[test]
    fn source_summaries_mirror_the_spec_source_shape() {
        let source = SourceSpec {
            git: Some(GitSourceSpec {
                repo_url: "https://example.com/repo.git".to_owned(),
                target_revision: "release-1.4".to_owned(),
                path: "deploy/production".to_owned(),
            }),
            oci: None,
            renderer: RendererSpec::Kustomize(KustomizeRenderer {
                kustomization_path: Some("overlays/prod".to_owned()),
                images: vec!["api=ghcr.io/example/api:v2".to_owned()],
            }),
        };

        let summary = SourceSummary::from_source(&source);
        assert_eq!(summary, SourceSummary::from(&source));
        let git = source.git.as_ref().expect("git source");
        assert_eq!(summary.repo_url, git.repo_url);
        assert_eq!(summary.path, git.path);
        assert_eq!(summary.target_revision, git.target_revision);
        assert_eq!(summary.renderer, source.renderer);

        // The wire form reuses the spec's spellings, so a summary can be copy-pasted into a spec.
        let value = serde_json::to_value(&summary).expect("summary must serialize");
        assert_eq!(value["repoURL"], json!(git.repo_url));
        assert_eq!(value["targetRevision"], json!("release-1.4"));
        assert_eq!(
            value["renderer"]["kustomize"]["kustomizationPath"],
            json!("overlays/prod")
        );

        // Nothing secret or bulky is copied: a summary of a full spec stays tiny.
        assert!(value.to_string().len() < 512, "{value}");

        // An OCI source is summarized through the same metadata-only fields, so the
        // history schema stays unchanged and no artifact bytes reach `status`.
        let oci_source = SourceSpec {
            git: None,
            oci: Some(OciSourceSpec {
                url: "oci://ghcr.io/example/payments".to_owned(),
                tag: Some("1.4.2".to_owned()),
                digest: None,
                path: "charts".to_owned(),
            }),
            renderer: RendererSpec::Auto(AutoRenderer {}),
        };
        let oci_summary = SourceSummary::from_source(&oci_source);
        assert_eq!(oci_summary.repo_url, "oci://ghcr.io/example/payments");
        assert_eq!(oci_summary.path, "charts");
        assert_eq!(oci_summary.target_revision, "1.4.2");
        assert!(serde_json::to_value(&oci_summary).is_ok());
    }

    /// The metric-gate record is additive on the wire. A `v1.0`-era state without `metricGate`
    /// still deserializes, an operation without a gate emits no `metricGate` key, and a gate state
    /// round-trips (that round-trip is what makes a controller restart mid-bake resumable).
    #[test]
    fn metric_gate_state_is_additive_and_round_trips() {
        let legacy = serde_json::json!({
            "phase": "Running",
            "syncPhase": "Sync",
            "currentWave": 1,
            "revision": "8f3a1c2e9d4b5a60718293a4b5c6d7e8f9012345",
            "startedAt": "2026-11-24T12:00:00Z",
        });
        let mut state: OperationState =
            serde_json::from_value(legacy.clone()).expect("a pre-Phase-20 state must deserialize");
        assert_eq!(state.metric_gate, None);
        let serialized = serde_json::to_value(&state).expect("state must serialize");
        assert!(
            serialized.get("metricGate").is_none(),
            "an operation without a gate must not emit metricGate: {serialized}"
        );
        assert_eq!(
            serde_json::from_value::<OperationState>(serialized).expect("must deserialize"),
            state,
            "an untouched state round-trips byte-identically"
        );

        // A gated operation records where the bake is, which is what a restart resumes from.
        let gate = MetricGateState {
            fingerprint: "0123456789abcdef".to_owned(),
            after_wave: -1,
            gate_phase: MetricGatePhase::Sampling,
            failure_action: MetricGateFailureAction::Rollback,
            consecutive_successes: 2,
            required_successes: 3,
            consecutive_errors: 1,
            last_checked_at: Some(ts("2026-11-24T12:01:00Z")),
            message: Some("metric gate after wave -1: 2/3 sample(s) satisfied".to_owned()),
        };
        state.metric_gate = Some(gate.clone());
        let value = serde_json::to_value(&state).expect("state must serialize");
        let record = &value["metricGate"];
        assert_eq!(record["afterWave"], json!(-1));
        assert_eq!(record["gatePhase"], json!("Sampling"));
        assert_eq!(record["failureAction"], json!("Rollback"));
        assert_eq!(record["consecutiveSuccesses"], json!(2));
        assert_eq!(record["requiredSuccesses"], json!(3));
        assert_eq!(record["consecutiveErrors"], json!(1));
        assert_eq!(record["lastCheckedAt"], json!("2026-11-24T12:01:00Z"));
        assert_eq!(record["fingerprint"], json!("0123456789abcdef"));
        assert_eq!(
            serde_json::from_value::<OperationState>(value.clone()).expect("must deserialize"),
            state
        );

        // The record stays small: `/status` is a budgeted object.
        assert!(
            value.to_string().len() < 1024,
            "a gate record must stay tiny: {} bytes",
            value.to_string().len()
        );

        // Every phase is a stable wire word.
        for (phase, wire) in [
            (MetricGatePhase::Pending, "Pending"),
            (MetricGatePhase::Sampling, "Sampling"),
            (MetricGatePhase::Passed, "Passed"),
            (MetricGatePhase::Failed, "Failed"),
        ] {
            assert_eq!(serde_json::to_value(phase).expect("phase"), json!(wire));
            assert_eq!(
                serde_json::from_value::<MetricGatePhase>(json!(wire)).expect("phase"),
                phase
            );
        }
        assert_eq!(MetricGatePhase::default(), MetricGatePhase::Pending);

        // Accessors the controller's gate fold relies on.
        assert!(MetricGatePhase::Passed.is_terminal());
        assert!(MetricGatePhase::Failed.is_terminal());
        assert!(!MetricGatePhase::Sampling.is_terminal());
        assert_eq!(gate.remaining_successes(), 1);
        assert_eq!(
            MetricGateState {
                consecutive_successes: 5,
                ..gate
            }
            .remaining_successes(),
            0
        );
    }

    /// A persisted gate record that omits `gatePhase` (or `failureAction`) must
    /// still decode, so a hand-patched `/status` or an older build cannot wedge the operation.
    #[test]
    fn a_gate_record_without_a_phase_or_action_still_decodes() {
        let record = serde_json::json!({
            "fingerprint": "0123456789abcdef",
            "afterWave": 2,
            "consecutiveSuccesses": 1,
            "requiredSuccesses": 3,
        });
        let gate: MetricGateState =
            serde_json::from_value(record).expect("an absent gatePhase must default, not fail");
        assert_eq!(gate.gate_phase, MetricGatePhase::Pending);
        assert_eq!(
            gate.failure_action,
            MetricGateFailureAction::Pause,
            "an absent failureAction must read as the safe (non-rollback) direction"
        );
        assert_eq!(gate.after_wave, 2);
        assert_eq!(gate.consecutive_successes, 1);
        assert_eq!(gate.required_successes, 3);
        assert_eq!(gate.consecutive_errors, 0);
        assert!(gate.last_checked_at.is_none());
        assert!(gate.message.is_none());
        assert!(!gate.is_terminal(), "a defaulted phase is not terminal");

        // The same, one level up: the whole `operationState` decodes and is resumable.
        let operation: OperationState = serde_json::from_value(serde_json::json!({
            "phase": "Running",
            "currentWave": 2,
            "startedAt": "2026-11-24T12:00:00Z",
            "metricGate": { "fingerprint": "0123456789abcdef" },
        }))
        .expect("an operation with a partial gate record must deserialize");
        let gate = operation.metric_gate.expect("the gate record survives");
        assert_eq!(gate.gate_phase, MetricGatePhase::Pending);
        assert_eq!(gate.fingerprint, "0123456789abcdef");
    }
}
