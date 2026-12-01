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

//! FerrisCD Custom Resource Definitions (`Application`, `AppProject`, `ApplicationSet`),
//! status subresource models, and version-agnostic GKNN inventory types.

pub mod annotations;
pub mod application;
pub mod applicationset;
pub mod generate;
pub mod project;
pub mod status;
pub mod sync_window;

pub use application::{
    Application, ApplicationSpec, AutoRenderer, AutomatedSyncPolicy, DEFAULT_METRIC_GATE_COUNT,
    DEFAULT_METRIC_GATE_INTERVAL_SECONDS, DestinationSpec, GitSourceSpec, HelmRenderer,
    IgnoreDifference, KustomizeRenderer, MAX_METRIC_CONDITION_CHARS,
    MAX_METRIC_GATE_INTERVAL_SECONDS, MAX_METRIC_GATE_SAMPLES, MAX_METRIC_GATES,
    MAX_METRIC_PROVIDER_CHARS, MAX_METRIC_QUERY_CHARS, MAX_OCI_TAG_LEN, MAX_SOURCE_REF_LEN,
    MAX_SOURCES, MetricGate, MetricGateFailureAction, MultiSourceEntry, OCI_DIGEST_HEX_LEN,
    OCI_DIGEST_PREFIX, OciSourceSpec, PlainYamlRenderer, RendererSpec, RetryBackoff, RetryPolicy,
    SourceSpec, SpecValidationError, SyncOptions, SyncPolicy,
};
pub use applicationset::{
    APPLICATIONSET_FINALIZER, APPLICATIONSET_LABEL, ApplicationSet, ApplicationSetGenerator,
    ApplicationSetSpec, ApplicationSetSpecError, ApplicationSetStatus, ApplicationSetSyncPolicy,
    ApplicationSetTemplate, ApplicationSetTemplateMetadata, ClusterGenerator, ClusterSelector,
    GitDirectoryPattern, GitFilePattern, GitGenerator, ListGenerator, MAX_GENERATED_APPLICATIONS,
    MatrixChildGenerator, MatrixGenerator,
};
pub use project::{
    AppProject, AppProjectSpec, AppProjectStatus, GroupKind, ProjectDestination,
    ProjectValidationError, REASON_SYNC_WINDOW_INVALID, SyncWindowSpecError,
};
pub use status::{
    ActiveHook, ApplicationStatus, Condition, ConditionStatus, HealthState, HealthStatus,
    InventoryEntry, MetricGatePhase, MetricGateState, OperationPhase, OperationState,
    ResourceStatus, RevisionHistoryEntry, SourceSummary, SyncPhase, SyncState, SyncStatus,
};
pub use sync_window::{
    CompiledSchedule, CronSchedule, MAX_SEARCH_DAYS, MAX_SYNC_WINDOW_SECONDS, SyncWindow,
    SyncWindowKind, SyncWindowParseError,
};

/// Canonical API group of every FerrisCD custom resource.
pub const API_GROUP: &str = "ferriscd.io";

/// Control-plane namespace that owns `Application` and `AppProject` objects.
pub const CONTROL_PLANE_NAMESPACE: &str = "ferriscd-system";

/// Name of the canonical `AppProject` every `Application` references by default.
pub const DEFAULT_PROJECT_NAME: &str = "default";

/// Returns the API group name for FerrisCD custom resources.
#[must_use]
pub const fn api_group() -> &'static str {
    API_GROUP
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_group_matches_domain() {
        assert_eq!(api_group(), "ferriscd.io");
        assert_eq!(API_GROUP, "ferriscd.io");
        assert_eq!(CONTROL_PLANE_NAMESPACE, "ferriscd-system");
        assert_eq!(DEFAULT_PROJECT_NAME, "default");
    }
}
