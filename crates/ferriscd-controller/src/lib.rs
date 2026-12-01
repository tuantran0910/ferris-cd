//! FerrisCD Kubernetes controller runtime: reconciliation loop, watch predicates,
//! dynamic discovery cache, finalizer lifecycle, and graceful shutdown.

use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::Duration;

use ferriscd_crd::Application;
use kube::{Api, Client, ResourceExt};

pub mod applicationset_controller;
pub mod audit;
pub mod cluster_manager;
pub mod controller;
pub mod credentials;
pub mod discovery;
pub mod drift_watcher;
pub mod dry_run;
pub mod events;
pub mod hooks;
pub mod impersonation;
pub mod leader_election;
pub mod live_state;
pub mod metric_gate;
pub mod metrics;
pub mod notifications;
pub mod policy_rules;
pub mod predicate;
pub mod project;
pub mod prune;
pub mod readiness;
pub mod reconcile;
pub mod scope;
pub mod sharding;
pub mod sync;
pub mod sync_executor;
pub mod sync_recovery;
pub mod telemetry;
pub mod waves;

pub use applicationset_controller::{
    ApplicationAuthorizer, ApplicationSetController, ApplicationSetControllerError,
    ApplicationSetEvent, ApplicationSetReconciler, ApplicationSetSource, ApplicationSetStore,
    ApplicationSetTrigger, ApplicationSetWatchError, ClusterApplicationSetTrigger,
    ClusterManagerParamSource, DEFAULT_APPLICATIONSET_INTERVAL, KubeApplicationSetSource,
    KubeApplicationSetStore, NoTrigger, ProjectPolicyAuthorizer, ReconcileReport,
    RepoCacheParamSource, TriggerEvent,
};
pub use audit::{
    AUDIT_CATEGORIES, AUDIT_OUTCOMES, AUDIT_SCHEMA_VERSION, AUDIT_TRACING_TARGET, AuditActor,
    AuditCategory, AuditEmitResult, AuditEvent, AuditLogger, AuditOutcome, AuditSink,
    AuditSinkError, AuditTarget, DEFAULT_AUDIT_CHANNEL_CAPACITY, JsonlFileAuditSink,
    MAX_AUDIT_REASON_CHARS, RecordingAuditSink, TracingAuditSink, ValidatedAuditWebhookUrl,
    WebhookAuditSink,
};
pub use cluster_manager::{
    CLUSTER_EVENT_CAPACITY, ClusterAuth, ClusterChange, ClusterError, ClusterHandle,
    ClusterHandleBuilder, ClusterLifecycleEvent, ClusterManager, ClusterName, ClusterOptions,
    ClusterRegistrationInfo, ClusterSecret, ClusterSecretEvent, ClusterSecretSource, ClusterSource,
    ClusterTarget, ClusterWatchError, IN_CLUSTER, KEY_BEARER_TOKEN, KEY_CA_CRT,
    KEY_INSECURE_SKIP_TLS_VERIFY, KEY_KUBECONFIG, KEY_SERVER, KEY_TLS_CRT, KEY_TLS_KEY,
    KubeClusterBuilder, SECRET_TYPE_CLUSTER, SecretClusterSource,
};
pub use controller::{
    APPLICATION_NAMESPACES_ENV, ApplicationControllers, BackoffTracker, ConfigError,
    ControllerConfig, DEFAULT_CONCURRENCY, DEFAULT_DRAIN_TIMEOUT, FailureClass,
    NamespacedController, RETRY_BASE_DELAY, RETRY_MAX_DELAY, ReadinessError, TERMINAL_DELAY,
    build_controllers,
};
pub use credentials::{
    CredentialError, CredentialSource, CredentialTemplate, KEY_KNOWN_HOSTS, KEY_PASSWORD,
    KEY_SSH_PRIVATE_KEY, KEY_TOKEN, KEY_URL, KEY_USERNAME, SECRET_TYPE_LABEL,
    SECRET_TYPE_REPOSITORY, SecretCredentialStore, match_credentials, normalize_repo_url,
    templates_from_secrets,
};
pub use discovery::{CachedDiscovery, DiscoveryCache, DiscoveryError, ScopeLookup};
pub use drift_watcher::{
    AppHashIndex, DRIFT_DEBOUNCE, DRIFT_MAX_DEBOUNCE, DRIFT_TRIGGER_CAPACITY,
    DRIFT_WATCHER_KINDS_ENV, DriftClock, DriftConfigError, DriftDebouncer, DriftDecision,
    DriftKindFilter, DriftRouter, DriftRuntime, DriftStreamOutcome, DriftTriggerChannels,
    DriftWatcher, DriftWatcherConfig, FALLBACK_COOLDOWN, GroupKind, MAX_DRIFT_WATCHES,
    ObservedResource, SELF_ECHO_CAPACITY, SELF_ECHO_TTL, SWEEP_INTERVAL, SelfEcho, SelfEchoCache,
    SystemDriftClock, TriggerDelivery, WATCH_REFRESH_INTERVAL, WatchPlan, WatchRequest,
    WatchTarget, label_selector, plan_watch_requests, resolve_watch_targets,
};
pub use dry_run::{
    DRY_RUN_CONCURRENCY, DryRunApi, DryRunError, DryRunEvaluator, DryRunFuture, DryRunOutcome,
    DryRunTarget, DynamicDryRunApi, MAX_FIELD_CONFLICTS, parse_conflict_status,
};
pub use events::{
    AppEvent, AppEventType, DEFAULT_MAX_TRACKED_APPS, DEFAULT_WARNING_DEDUP_WINDOW,
    EVENT_ACTION_PRUNE, EVENT_ACTION_SYNC, EVENT_REASON_RESOURCE_PRUNED, EVENT_REASON_SYNC_FAILED,
    EVENT_REASON_SYNC_SUCCEEDED, EmitOutcome, EventClock, EventError, EventPublisher,
    EventRecorder, KubeEventPublisher, MAX_EVENT_ACTION_CHARS, MAX_EVENT_NOTE_BYTES,
    MAX_EVENT_REASON_CHARS, NoopEventPublisher, RecordingEventPublisher, SystemClock,
};
pub use ferriscd_engine::policy::{
    ALL_NAMESPACES, AppProjectPolicy, ApplicationNamespaces, ApplicationScope,
    ApplicationScopeError, PolicyError,
};
pub use hooks::{HookCluster, HookRun, hooks_for_step, run_step};
pub use impersonation::{
    ClusterAccess, ClusterIdentity, FORBIDDEN_GROUP, GROUP_AUTHENTICATED, GROUP_SERVICE_ACCOUNTS,
    IMPERSONATE_EXTRA_PREFIX, IMPERSONATE_GROUP_HEADER, IMPERSONATE_UID_HEADER,
    IMPERSONATE_USER_HEADER, ImpersonatingAccess, Impersonation, ImpersonationError,
    ImpersonationLayer, ImpersonationPool, ImpersonationService, ImpersonationSource,
    MAX_CACHED_IDENTITIES,
};
pub use leader_election::{
    AcquireOutcome, DEFAULT_LEASE_DURATION, DEFAULT_LEASE_NAME, DEFAULT_RENEW_INTERVAL,
    DEFAULT_RETRY_INTERVAL, HoldOutcome, KubeLeaseApi, LeaderElection, LeaderElectionConfig,
    LeaderElectionConfigError, LeaderElectionError, Leadership, LeaseApi, LeaseElector,
    MAX_RETRY_INTERVAL, MIN_LEASE_DURATION,
};
pub use live_state::{
    ClusterStateReader, DynamicApiSource, FetchRequest, LiveObjectSource, LiveState,
    LiveStateError, TrackingOwner,
};
pub use metric_gate::{
    ApiMetricProviderSource, GateStep, MAX_GATE_QUERY_ERRORS, MAX_METRIC_GATE_RESPONSE_BYTES,
    METRIC_GATE_QUERY_TIMEOUT, METRICS_PROVIDERS_CONFIGMAP_NAME, MetricCondition, MetricProvider,
    MetricProviderError, MetricProviderSet, MetricProviderSource, MetricQueryError,
    MetricQueryRequest, MetricQueryTransport, PrometheusQueryResponse, ReqwestMetricTransport,
    gate_after_wave, parse_prometheus_response, resolve_provider,
};
pub use metrics::{
    ACTIVE_RECONCILES, APP_HEALTH_STATUS, APP_SYNC_STATUS, AUDIT_DROPPED_COUNTER,
    AUDIT_DROPPED_TOTAL, AUDIT_EVENTS_COUNTER, AUDIT_EVENTS_TOTAL, CACHE_OUTCOMES,
    DEFAULT_METRICS_ADDR, DRIFT_ACTIVE_WATCHES, DRIFT_EVENT_OUTCOMES, DRIFT_EVENTS_TOTAL,
    DRIFT_FALLBACK_REASONS, DRIFT_FALLBACK_TOTAL, DRIFT_TRIGGERS_TOTAL, DriftFallbackReason,
    DriftWatchOutcome, GIT_FETCH_DURATION_SECONDS, METRICS_ADDR_ENV, METRICS_PATH, Metrics,
    MetricsEncodeError, MetricsServeError, MetricsStatusWriter, RBAC_RELOAD_COUNTER,
    RBAC_RELOAD_OUTCOMES, RBAC_RELOAD_TOTAL, RECONCILE_DURATION_SECONDS, RECONCILE_RESULTS,
    RECONCILE_TOTAL, RENDER_CACHE_TOTAL, RbacReloadOutcome, ReconcileGuard, ReconcileResult,
    SYNC_STATUS_VALUES,
};
pub use notifications::{
    BlockReason, EgressConfigError, EgressPolicy, NotificationObserver, NotificationService,
    NotificationWorkerHandle, OpenTenantAllowlist, SsrfError,
};
pub use policy_rules::{ApiPolicyRuleSource, PolicyRuleSource};
pub use predicate::{ApplicationPredicate, PredicateTracker, composite_hash};
pub use project::{
    ApiProjectSource, ApiProjectStatusSink, ProjectSource, ProjectStatusSink,
    REASON_SYNC_WINDOW_INVALID, sync_window_condition,
};
pub use prune::{
    OwnershipVerifiedPruner, PruneResult, ResourcePruner, RetainReason, prune_opted_out, prune_rail,
};
pub use readiness::ControlPlaneReadiness;
pub use reconcile::{
    ApiStatusWriter, ApplyOutcome, CleanupDisposition, CleanupMode, CleanupOutcome,
    ControllerError, DiffPreview, FINALIZER, PolicyGateRefusal, ReconcileContext, ReconcileError,
    StatusWriter, SyncPipeline, apply_once_with_events, cleanup_once_with_events,
};
pub use scope::{ClusterNamespacePolicy, InBundleCrd, ScopeError, normalize_scopes};
pub use sharding::{
    SHARD_ID_ENV, SHARD_LEASE_PREFIX, ShardOptions, ShardPredicate, Sharding, ShardingConfigError,
    TOTAL_SHARDS_ENV, from_env_values, from_values, shard_lease_name, shard_of, shard_predicate,
};
pub use sync::{
    ApplicationPatch, Applier, ApplyRequest, CreateRequest, DeleteOutcome, DeleteRequest,
    DynamicApiApplier, InventorySyncPipeline, PENDING_REQUEUE, PROGRESSING_REQUEUE,
    REASON_SYNC_IN_PROGRESS,
};
pub use sync_executor::{
    ActionFailure, CrdReadiness, CrdStatusReader, DEFAULT_CRD_ESTABLISH_TIMEOUT,
    DEFAULT_CRD_POLL_INTERVAL, ESTABLISHED_CONDITION, ExecutionPolicy, ExecutionReport,
    LiveCrdStatusReader, NAMES_ACCEPTED_CONDITION, SyncExecutor, crd_readiness, is_established,
    namespace_resource, resolve_desired_target, resolve_key_target,
};
pub use sync_recovery::{
    DEFAULT_REPLACE_INTERVAL, DEFAULT_REPLACE_TIMEOUT, IMMUTABLE_MESSAGE_MARKERS,
    REPLACE_ANNOTATION, REPLACE_HINT, Recovery, ReplacePolicy, ReplaceRecovery, TAKEOVER_FIELD,
    classify_apply_failure, conflicting_managers, is_immutable_field_error, log_takeover,
};
pub use telemetry::{
    DEFAULT_SERVICE_NAME, OTEL_EXPORTER_OTLP_ENDPOINT_ENV, OTEL_SERVICE_NAME_ENV, OtlpConfig,
    TelemetryError, TelemetryGuard, build_tracer_provider, init_telemetry, init_telemetry_with,
    redact_endpoint_url,
};
pub use waves::{BundleWaves, merge_hook_records, step_health};

/// Environment variable selecting the log format (`json` or `pretty`).
pub const LOG_FORMAT_ENV: &str = "FERRISCD_LOG_FORMAT";

/// Environment variable enabling the opt-in drift watcher and its ownership labels (`T18.1`).
///
/// The `--enable-drift-watcher` flag defaults to it, so a Deployment can opt in without changing
/// argv (a flag is world-readable in `ps`, an environment variable is at least scoped to the pod
/// spec). Default `false`: nothing about the `v1.0` apply body changes until an operator opts in.
pub const DRIFT_WATCHER_ENV: &str = "FERRISCD_ENABLE_DRIFT_WATCHER";

/// Environment variable enabling the opt-in `ApplicationSet` controller (`T19.3`).
///
/// Default `false`: without it no `ApplicationSet` is read, generated from, or written back, so an
/// upgrade never starts creating `Application`s an operator did not ask for. The env fallback
/// mirrors the flag (a pod spec is at least scoped; argv is world-readable).
pub const APPLICATIONSET_ENV: &str = "FERRISCD_ENABLE_APPLICATIONSETS";

/// Returns the controller identifier string.
#[must_use]
pub fn controller_name() -> &'static str {
    ferriscd_engine::default_field_manager()
}

/// Runtime options for [`run_with`].
///
/// `Debug` is implemented manually so `audit_webhook_url` never prints embedded credentials or
/// query-string tokens into logs or panic messages (`T17.2`).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct RunOptions {
    /// Namespace whose `Application` objects this controller owns.
    ///
    /// `None` falls back to `FERRISCD_NAMESPACE`, then `ferriscd-system`.
    pub namespace: Option<String>,

    /// Namespaces allowed to host `Application` objects (`T12.2`).
    ///
    /// `None` falls back to `FERRISCD_APPLICATION_NAMESPACES`, then to the control-plane
    /// namespace only (the safe default). Accepts a comma-separated list or `*` for every
    /// namespace; the control-plane namespace is always watched.
    pub application_namespaces: Option<String>,

    /// Accept `file://` URLs and local filesystem paths as Git sources, **and** plaintext `http://`
    /// OCI registries.
    ///
    /// Off by default: production only allows `https://`/`ssh://`/SCP-style Git remotes and
    /// HTTPS-only registry transports (`oci://`/`https://`), so an `Application` can never read the
    /// controller pod's filesystem or dial a registry in the clear. One flag relaxes both source
    /// kinds because both exist for the same local-development reason (a `kind` demo with
    /// `file://` fixtures and an in-cluster `registry:2`), and each relaxation is logged at
    /// `warn!` on startup. Tests and local demos must opt in explicitly (see
    /// `docs/lessons/06-inventory-tracking-and-live-state.md` and
    /// `docs/lessons/18-drift-watchers-and-oci-gitops-sources.md`).
    pub allow_local_repos: bool,

    /// Comma-separated private CIDRs allowed for OCI and OIDC HTTP traffic.
    pub outbound_allow_private_cidrs: Option<String>,

    /// Directory holding the Git mirror cache and materialized worktrees.
    ///
    /// `None` uses `<system temp dir>/ferriscd-repos`. In a cluster this should be an
    /// `emptyDir` mounted by the Deployment.
    pub work_root: Option<std::path::PathBuf>,

    /// Accept `insecureSkipTLSVerify` / plaintext `http://` cluster registrations (`T13.1`).
    ///
    /// Off by default: a remote cluster's manifests and credentials would otherwise cross an
    /// unverified connection, where anything on the path can read and rewrite them.
    pub allow_insecure_clusters: bool,

    /// Extra hosts (as `host` or `host:port`) allowed to act as an OCI registry's **token service**
    /// (`T18.4`, finding M5).
    ///
    /// Empty by default, which means "the registry's own authority only". A `401` challenge names
    /// the token endpoint (`WWW-Authenticate: Bearer realm=…`), and answering it is the one place a
    /// `Secret`'s registry credential is sent to a host the registry chose — so a realm on another
    /// authority is refused unless it is listed here. Docker Hub (`auth.docker.io`) is allowed
    /// out of the box; anything else (a corporate proxy in front of ECR/GAR, a Harbor deployment
    /// with an external token service) has to be named by the operator.
    pub oci_token_service_hosts: Vec<String>,

    /// Stamp the `ferriscd.io/managed-by` / `ferriscd.io/app-hash` ownership labels (`T18.1`).
    ///
    /// Off by default. Enabling it (`--enable-drift-watcher`, `FERRISCD_ENABLE_DRIFT_WATCHER`) is
    /// what makes every managed resource selectable by a Kubernetes **watch label selector**, which
    /// the opt-in `DriftWatcher` (`T18.2`) needs in order to watch metadata only. The label pair is
    /// additive and idempotent: turning the flag off removes nothing from the desired body, and the
    /// next sync's Server-Side Apply converges the two labels away (they are fields FerrisCD owns),
    /// so toggling the flag costs exactly one no-op diff per resource — never a drift loop.
    pub enable_drift_watcher: bool,

    /// Restrict the drift watcher to these kinds (`--drift-watcher-kinds`, `T18.2`).
    ///
    /// A comma-separated list of `Kind` or `group/Kind`; `None` (the default) watches every kind the
    /// fleet reports in `status.inventory`. Only meaningful with [`Self::enable_drift_watcher`]: an
    /// allow-list without the watcher is ignored (and warned about), never an error.
    pub drift_watcher_kinds: Option<String>,

    /// Run `coordination.k8s.io/v1` `Lease` leader election (`T13.2`).
    ///
    /// `None` (the default) keeps the pre-Phase-13 single-replica behaviour: exactly one controller
    /// replica may run. Setting it makes this replica an active/standby candidate, which is what
    /// allows `replicas: 2` without two reconcilers fighting over the same objects.
    pub leader_election: Option<LeaderElectionOptions>,

    /// Run the opt-in `ApplicationSet` controller (`T19.3`).
    ///
    /// Off by default. When enabled, the controller watches `ApplicationSet` objects in the
    /// control-plane namespace, evaluates their generator (list / Git / clusters / matrix), and
    /// creates or converges the generated `Application`s **in that namespace**, authorized by the
    /// same `AppProject` policy as a hand-authored `Application`. Deleting an `ApplicationSet`
    /// orphans its generated `Application`s unless `spec.syncPolicy.preserveResourcesOnDeletion` is
    /// explicitly `false`.
    pub enable_applicationsets: bool,

    /// Deterministic `Application` sharding (`T13.3`).
    ///
    /// Both halves unset (the default) means "no sharding": this replica reconciles every
    /// `Application` in its watched namespaces, exactly as before Phase 13. When both are set the
    /// replica reconciles only its shard, and it **must** also enable leader election — see
    /// [`RunOptions::shard_config`].
    pub shard: ShardOptions,

    /// Address the dedicated internal `/metrics` listener binds to (`T15.1`).
    ///
    /// `None` (the library default, and what the hermetic and live tests use) opens **no socket**,
    /// so nothing can be scraped. The registry itself is still built and still records (the
    /// reconcile counter/histogram, the in-flight gauge and the per-`Application` status gauges):
    /// the recorder is wired into the reconcile context and the pipeline regardless, because the
    /// metrics-free case is a *library/test* default, not a mode the shipped binaries use.
    /// `ferriscd controller` and `ferriscd server` always set it from `--metrics-addr` /
    /// [`metrics::METRICS_ADDR_ENV`], defaulting to [`metrics::DEFAULT_METRICS_ADDR`]. The listener
    /// is never the API/webhook port.
    pub metrics_addr: Option<String>,

    /// Optional append-only JSONL audit log file path (`--audit-log-path`, `T17.2`).
    pub audit_log_path: Option<std::path::PathBuf>,

    /// Optional async batched HTTPS audit webhook URL (`--audit-webhook-url`, `T17.2`).
    pub audit_webhook_url: Option<String>,

    /// Opt-in event-driven notifications (`--enable-notifications`, `T19.4`).
    ///
    /// Off by default: with it off, nothing in the process opens a socket to a notification
    /// destination and the `/status` writer chain is exactly the pre-Phase-19 one.
    pub notifications: NotificationOptions,
}

impl std::fmt::Debug for RunOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunOptions")
            .field("namespace", &self.namespace)
            .field("application_namespaces", &self.application_namespaces)
            .field("allow_local_repos", &self.allow_local_repos)
            .field("work_root", &self.work_root)
            .field("allow_insecure_clusters", &self.allow_insecure_clusters)
            .field("enable_drift_watcher", &self.enable_drift_watcher)
            .field("enable_applicationsets", &self.enable_applicationsets)
            .field("drift_watcher_kinds", &self.drift_watcher_kinds)
            .field("leader_election", &self.leader_election)
            .field("shard", &self.shard)
            .field("metrics_addr", &self.metrics_addr)
            .field("audit_log_path", &self.audit_log_path)
            .field(
                "audit_webhook_url",
                &self
                    .audit_webhook_url
                    .as_deref()
                    .map(audit::redact_audit_url),
            )
            .field("notifications", &self.notifications)
            .finish()
    }
}

/// The `T19.4` knobs [`RunOptions::notifications`] carries.
///
/// `Debug` is derived: neither field is a credential (the destinations live in `Secret`s that this
/// struct never sees).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NotificationOptions {
    /// Attach the notification observer and start the delivery worker.
    pub enabled: bool,

    /// CIDRs whose **private** destinations the SSRF egress guard may reach
    /// (`--notifications-allow-private-cidrs 10.20.0.0/16,...`).
    ///
    /// Loopback, link-local/cloud metadata, multicast and unspecified addresses stay blocked even
    /// when they fall inside an allowlisted CIDR.
    pub allow_private_cidrs: Option<String>,

    /// Namespaces whose `Application`s may opt in at all
    /// (`--notifications-allowed-namespaces team-a,team-b`).
    ///
    /// `None` (the default) keeps the historical behaviour: any namespace may subscribe through its
    /// annotations. An explicit list is the tenancy boundary (finding **R1-M6**): a tenant outside it
    /// cannot page another team's channel in the control-plane namespace, nor spend the controller's
    /// delivery budget and rate-limit tokens.
    pub allowed_namespaces: Option<String>,

    /// PEM CA bundle whose certificates are **added** to the trust roots of the notification client
    /// (`--notifications-ca-file`).
    ///
    /// The supported way to deliver to an internal HTTPS receiver signed by a private CA. It adds
    /// roots; it never disables verification and never enables plaintext, so the SSRF guard and TLS
    /// are unchanged.
    pub ca_file: Option<std::path::PathBuf>,
}

impl NotificationOptions {
    /// Resolves the egress policy from [`Self::allow_private_cidrs`].
    ///
    /// # Errors
    ///
    /// [`notifications::EgressConfigError`] for a malformed or over-broad CIDR.
    pub fn egress_policy(
        &self,
    ) -> Result<notifications::EgressPolicy, notifications::EgressConfigError> {
        notifications::EgressPolicy::from_allowlist_spec(self.allow_private_cidrs.as_deref())
    }

    /// Resolves the tenant allowlist from [`Self::allowed_namespaces`].
    ///
    /// # Errors
    ///
    /// [`notifications::TenantScopeError`] for a blank entry or a list above
    /// [`notifications::MAX_ALLOWED_NAMESPACES`].
    pub fn allowed_namespaces(
        &self,
    ) -> Result<Option<Vec<String>>, notifications::TenantScopeError> {
        notifications::parse_allowed_namespaces(self.allowed_namespaces.as_deref())
    }

    /// The startup warning this configuration deserves, if any (finding **P19-M2**).
    ///
    /// Notifications are on, no tenant allowlist was given, and the controller watches
    /// `Application`s beyond the control-plane namespace: every one of those tenants may page any
    /// channel `Secret` in the control plane through an annotation. That combination is announced
    /// once at startup rather than left to be discovered, because the default-open allowlist is a
    /// compatibility decision, not a recommendation.
    ///
    /// `allowed_namespaces` is the **parsed** list ([`Self::allowed_namespaces`]) so that a malformed
    /// flag is a startup error on its own path and this predicate stays infallible. `None` (or an
    /// empty list) means "no allowlist configured".
    #[must_use]
    pub fn open_tenant_allowlist_warning(
        &self,
        application_scope: &ApplicationScope,
        allowed_namespaces: Option<&[String]>,
    ) -> Option<notifications::OpenTenantAllowlist> {
        if !self.enabled {
            return None;
        }
        notifications::open_tenant_allowlist_warning(application_scope, allowed_namespaces)
    }

    /// Loads [`Self::ca_file`] into the root certificates the notification client adds.
    ///
    /// `Ok(None)` when no file is configured (the platform trust store alone). The read is async and
    /// fails closed: a missing or unusable CA file is a startup error, because the alternative — a
    /// controller that starts and then fails TLS on every alert — is strictly worse.
    ///
    /// # Errors
    ///
    /// [`notifications::TransportError`] when the file cannot be read or holds no PEM certificate.
    pub async fn root_certificates(
        &self,
    ) -> Result<Option<Vec<reqwest::Certificate>>, notifications::TransportError> {
        let Some(path) = self.ca_file.as_deref() else {
            return Ok(None);
        };
        notifications::load_root_certificates(path).await.map(Some)
    }
}

/// The `T13.2` knobs [`RunOptions::leader_election`] carries.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LeaderElectionOptions {
    /// `Lease` name (`ferriscd-controller-leader` by default).
    pub lease_name: Option<String>,
    /// Lease duration; `None` keeps [`leader_election::DEFAULT_LEASE_DURATION`].
    pub lease_duration: Option<Duration>,
    /// Renewal interval; `None` keeps [`leader_election::DEFAULT_RENEW_INTERVAL`].
    pub renew_interval: Option<Duration>,
    /// This replica's identity (`HOSTNAME`, then the pid, by default).
    pub identity: Option<String>,
}

/// The validated `T13.2`/`T13.3` startup plan for this replica.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaPlan {
    /// The leader-election configuration, or `None` when election is disabled.
    pub leader_election: Option<LeaderElectionConfig>,
    /// This replica's shard, or `None` when sharding is off.
    pub shard: Option<Sharding>,
}

/// Errors raised while resolving a [`RunOptions::ha_plan`].
///
/// Both halves are terminal: a controller that switched on with an unusable lease/shard
/// configuration would either oscillate between leaders or reconcile the wrong slice of the fleet.
#[derive(Debug, thiserror::Error)]
pub enum RunConfigError {
    /// The leader-election timings or `Lease` name are unusable.
    #[error(transparent)]
    LeaderElection(#[from] LeaderElectionConfigError),

    /// The sharding flags are unusable, or contradict the election mode (`T13.3`).
    #[error(transparent)]
    Sharding(#[from] ShardingConfigError),
}

impl RunOptions {
    /// Validates and resolves leader election **and** sharding together.
    ///
    /// They are resolved in one place because they constrain each other (`T13.3`): sharding requires
    /// election and *derives* the `Lease` name, so a plan that owns one without the other must be
    /// impossible to construct.
    ///
    /// # Errors
    ///
    /// [`RunConfigError::Sharding`] for a half-specified or out-of-range shard, sharding without
    /// leader election, or sharding combined with a `Lease` name other than the per-shard one;
    /// [`RunConfigError::LeaderElection`] for timings that would make a healthy leader lose its
    /// lease (see [`LeaderElectionConfig::validate`]).
    pub fn ha_plan(&self, namespace: &str) -> Result<HaPlan, RunConfigError> {
        // Sharding first: it decides the lease name, and a half-configured shard fleet must fail
        // before anything is built from the lease configuration.
        let shard = self.shard_config()?;
        let Some(options) = self.leader_election.as_ref() else {
            return Ok(HaPlan {
                leader_election: None,
                shard,
            });
        };
        let identity = options
            .identity
            .clone()
            .or_else(|| std::env::var("HOSTNAME").ok())
            .filter(|identity| !identity.trim().is_empty())
            .unwrap_or_else(|| format!("ferriscd-controller-{}", std::process::id()));
        let mut config = LeaderElectionConfig::new(namespace, identity);
        if let Some(lease_name) = &options.lease_name {
            config = config.with_lease_name(lease_name.clone());
        }
        if let Some(lease_duration) = options.lease_duration {
            config = config.with_lease_duration(lease_duration);
        }
        if let Some(renew_interval) = options.renew_interval {
            config = config.with_renew_interval(renew_interval);
        }
        if let Some(shard) = shard {
            // The per-shard name always wins: `shard_config` already refused every other name, and
            // re-applying it here means the lease the elector writes is the one the shard named,
            // never the single-leader default (`ferriscd-controller-leader`).
            config = config.with_lease_name(shard.lease_name());
        }
        config.validate()?;
        Ok(HaPlan {
            leader_election: Some(config),
            shard,
        })
    }

    /// Resolves this replica's shard (`T13.3`), or `None` when sharding is off.
    ///
    /// Also refuses the two combinations that cannot be deployed safely:
    ///
    /// * sharding without leader election — two replicas given the same `--shard-id` would both
    ///   reconcile that shard (double applies, racing prunes), and
    /// * sharding with any `Lease` other than its own `ferriscd-leader-shard-<id>` — one shared
    ///   `Lease` makes exactly one replica a leader, so the other shards would never be reconciled
    ///   while their replicas stand by.
    ///
    /// # Errors
    ///
    /// [`ShardingConfigError`] for an incomplete/out-of-range configuration (see
    /// [`sharding::from_values`]) or either refused combination above.
    pub fn shard_config(&self) -> Result<Option<Sharding>, ShardingConfigError> {
        let Some(shard) = sharding::resolve(self.shard.shard_id, self.shard.total_shards)? else {
            return Ok(None);
        };
        let Some(options) = self.leader_election.as_ref() else {
            return Err(ShardingConfigError::RequiresLeaderElection {
                shard_id: shard.shard_id(),
                total_shards: shard.total_shards(),
                prefix: SHARD_LEASE_PREFIX,
            });
        };
        if let Some(configured) = options.lease_name.as_deref() {
            let configured = configured.trim();
            if configured != shard.lease_name() {
                return Err(ShardingConfigError::LeaseNameConflict {
                    expected: shard.lease_name(),
                    configured: configured.to_owned(),
                });
            }
        }
        Ok(Some(shard))
    }

    /// Builds the validated leader-election configuration, or `None` when it is disabled.
    ///
    /// A thin view over [`Self::ha_plan`]: the sharding validation runs either way, so a sharded
    /// replica can never be started with an election configuration that ignores its shard.
    ///
    /// # Errors
    ///
    /// See [`Self::ha_plan`].
    pub fn leader_election_config(
        &self,
        namespace: &str,
    ) -> Result<Option<LeaderElectionConfig>, RunConfigError> {
        Ok(self.ha_plan(namespace)?.leader_election)
    }
}

/// Runs the controller loop entrypoint with default [`RunOptions`].
///
/// # Errors
///
/// See [`run_with`].
pub async fn run() -> anyhow::Result<()> {
    run_with(RunOptions::default()).await
}

/// Runs the `v0.2` controller: watch `Application` objects, resolve Git, render manifests,
/// normalize scopes, read live state, apply with SSA and persist a crash-safe inventory.
///
/// # Errors
///
/// Fails when the log format is invalid, the namespace configuration is invalid, the
/// Kubernetes client cannot be configured, or in-flight reconciles outlive the drain timeout.
pub async fn run_with(options: RunOptions) -> anyhow::Result<()> {
    let plane = prepare(options).await?;
    let audit = plane.audit_sink_handles();
    let result = plane.run().await;
    // `T17.2`: the standalone controller has no API drain to wait for; close the external audit
    // sinks only once the reconcile loop has stopped.
    audit.flush().await;
    result
}

/// Everything one `ferriscd` process builds **once**, shared by the controller loop and the
/// in-process API server (`T14.1`, ADR-002).
///
/// This is the answer to finding C9: `GET .../diff` renders, diffs and reads live state through
/// the *same* [`crate::sync::InventorySyncPipeline`] — and therefore the
/// same `RepoCache`, renderer cache, `ClusterManager`, `DiscoveryCache` and `DryRunEvaluator` — that
/// the next reconcile will use. Nothing is duplicated and nothing is persisted: a preview is
/// computed on demand and thrown away, which is why `Application.status` never has to hold rendered
/// YAML or a diff (ADR-001).
///
/// Building is deliberately separate from running: `ferriscd server` needs the collaborators, while
/// `ferriscd controller` only needs [`ControlPlane::run`]. Both share the one cluster registry watch
/// this value owns.
pub struct ControlPlane {
    client: Client,
    config: ControllerConfig,
    ctx: Arc<ReconcileContext>,
    pipeline: Arc<dyn SyncPipeline>,
    clusters: Arc<ClusterManager>,
    leader_election: Option<LeaderElectionConfig>,
    /// `T15.1`: the process's metric registry (shared with the pipeline and the `/status` writer).
    metrics: metrics::Metrics,
    /// The already-bound metrics listener (`None` when `RunOptions::metrics_addr` is unset).
    ///
    /// Bound in [`prepare`] so an unusable `--metrics-addr` is a startup failure rather than a
    /// controller that reconciles while nothing can be scraped.
    metrics_listener: Option<tokio::net::TcpListener>,
    /// The address the metrics listener actually bound (`:0` resolves to the real port).
    metrics_addr: Option<std::net::SocketAddr>,
    /// `T15.2`: owns the optional OpenTelemetry `SdkTracerProvider` so spans flush on shutdown.
    telemetry: telemetry::TelemetryGuard,
    /// `T17.1`: lock-free startup readiness barrier shared with `/readyz`.
    readiness: ControlPlaneReadiness,
    /// `T19.3`: the opt-in `ApplicationSet` controller (`--enable-applicationsets`).
    ///
    /// `None` (the default) means no `ApplicationSet` object is watched or generated from.
    applicationsets: Option<Arc<applicationset_controller::ApplicationSetController>>,
    /// `T17.2`: external audit sinks whose queued records are flushed on shutdown.
    audit_file: Option<Arc<audit::JsonlFileAuditSink>>,
    audit_webhook: Option<Arc<audit::WebhookAuditSink>>,
    /// `T18.2`: the opt-in drift watcher's collaborators, or `None` when it is disabled.
    drift: Option<drift_watcher::DriftRuntime>,
    cluster_stop: tokio_util::sync::CancellationToken,
    cluster_watch: tokio::task::JoinHandle<()>,
    audit: audit::AuditLogger,
    /// `T19.4`: the notification delivery worker (`None` when notifications are disabled).
    notifications: Option<notifications::NotificationWorkerHandle>,
}

impl std::fmt::Debug for ControlPlane {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControlPlane")
            .field("namespace", &self.config.namespace)
            .field(
                "application_scope",
                &self.config.application_scope().describe(),
            )
            .field("clusters", &self.clusters.names())
            .field("leader_election", &self.leader_election.is_some())
            .field("metrics_addr", &self.metrics_addr)
            .field("otlp_enabled", &self.telemetry.otlp_enabled())
            .field("notifications", &self.notifications.is_some())
            .finish_non_exhaustive()
    }
}

impl ControlPlane {
    /// The control plane's own `kube::Client` (the API server reads `Application`s with it).
    #[must_use]
    pub fn client(&self) -> &Client {
        &self.client
    }

    /// The controller configuration (namespace, application scope, shard, concurrency).
    #[must_use]
    pub fn config(&self) -> &ControllerConfig {
        &self.config
    }

    /// The control-plane namespace (`--namespace`, `ferriscd-system` by default).
    #[must_use]
    pub fn namespace(&self) -> &str {
        &self.config.namespace
    }

    /// Which namespaces may host `Application` objects (`T12.2`).
    #[must_use]
    pub fn application_scope(&self) -> ferriscd_engine::policy::ApplicationScope {
        self.config.application_scope()
    }

    /// The diff/sync pipeline: the controller's, not a copy of it (`T14.1`).
    #[must_use]
    pub fn sync_pipeline(&self) -> Arc<dyn SyncPipeline> {
        self.pipeline.clone()
    }

    /// The cluster registry (`T13.1`), including the control plane's own `in-cluster` handle.
    #[must_use]
    pub fn clusters(&self) -> Arc<ClusterManager> {
        self.clusters.clone()
    }

    /// The Prometheus registry (`T15.1`).
    ///
    /// Exposed so a caller can encode it directly (a test, or a diagnostics command); the shipped
    /// listener is already wired into [`Self::run_until`].
    #[must_use]
    pub fn metrics(&self) -> &metrics::Metrics {
        &self.metrics
    }

    /// The address the internal `/metrics` listener bound, or `None` when it is disabled.
    #[must_use]
    pub fn metrics_addr(&self) -> Option<std::net::SocketAddr> {
        self.metrics_addr
    }

    /// The process-lifetime telemetry guard (`T15.2`: logging format + optional OTLP provider).
    #[must_use]
    pub fn telemetry(&self) -> &telemetry::TelemetryGuard {
        &self.telemetry
    }

    /// Lock-free startup readiness barrier (`T17.1`) for `/readyz`.
    #[must_use]
    pub fn readiness(&self) -> ControlPlaneReadiness {
        self.readiness.clone()
    }

    /// Shared compliance audit logger (`T17.2`) wired to stdout structured JSON (`ferriscd::audit`)
    /// plus any configured optional JSONL file or HTTPS webhook sinks.
    #[must_use]
    pub fn audit(&self) -> audit::AuditLogger {
        self.audit.clone()
    }

    /// Runs the controller loop until `SIGINT`/`SIGTERM`, then stops the cluster registry watch.
    ///
    /// # Errors
    ///
    /// See [`run_with`].
    pub async fn run(self) -> anyhow::Result<()> {
        let stop = tokio_util::sync::CancellationToken::new();
        let listener = stop.clone();
        // The listener only cancels the token: everything that reacts to a stop (lease release,
        // drain) is `run_until`'s job, so `SIGTERM` and an external stop are the same code path.
        let signal = tokio::spawn(async move {
            let reason = shutdown_signal().await;
            tracing::info!(
                signal = reason.as_str(),
                "graceful shutdown requested; draining in-flight reconciles"
            );
            listener.cancel();
        });
        let result = self.run_until(stop).await;
        signal.abort();
        result
    }

    /// Runs the controller loop until `stop` is cancelled (`T14.1`).
    ///
    /// This is what makes `ferriscd server` a **single** process with **one** shutdown: the CLI owns
    /// one signal listener, cancels this token, and both the reconcile loops and the API server drain
    /// from that one decision. A lost leader lease ends the term through the same token, exactly as
    /// before.
    ///
    /// # Shutdown
    ///
    /// **Caller obligation (`T17.2`):** this method does not close the external audit sinks.
    /// After every producer (including an in-process API server sharing the plane) has drained,
    /// call [`Self::audit_sink_handles`]`().flush().await`, or queued JSONL/webhook audit records
    /// are lost at exit.
    ///
    /// # Errors
    ///
    /// See [`run_with`].
    pub async fn run_until(
        mut self,
        stop: tokio_util::sync::CancellationToken,
    ) -> anyhow::Result<()> {
        use anyhow::Context as _;

        // `T15.1`: the dedicated metrics listener joins the process's ONE shutdown decision. It is
        // an independent task on its own port, so a slow or hung scrape can never delay a reconcile
        // (and a reconcile can never delay a scrape).
        let metrics_task = self.spawn_metrics_listener(stop.clone());
        let result: anyhow::Result<()> = match self.leader_election.clone() {
            // The non-leader path reuses the public per-term driver: it treats the token as its only
            // shutdown input, which is precisely the contract this method promises.
            None => {
                // `T19.3`: the opt-in `ApplicationSet` loop runs beside the `Application` loop and
                // shares the one shutdown token, so a stop drains both.
                let applicationsets = self
                    .applicationsets
                    .clone()
                    .map(|controller| tokio::spawn(controller.run(stop.clone())));
                // `T18.2`: the drift watcher, when configured, rides the same term and the same
                // token — so a lost lease or a `SIGTERM` stops the metadata watches with the pumps.
                let result = controller::run_as_leader_with_readiness_and_drift(
                    self.client.clone(),
                    self.config.clone(),
                    self.ctx.clone(),
                    stop.clone(),
                    self.readiness.clone(),
                    self.drift.clone(),
                )
                .await
                .map_err(anyhow::Error::from);
                if let Some(task) = applicationsets {
                    stop.cancel();
                    await_terminated(task, "ApplicationSet controller").await;
                }
                result
            }
            Some(leader) => {
                run_as_leader(
                    self.client.clone(),
                    self.config.clone(),
                    self.ctx.clone(),
                    leader,
                    TermHooks {
                        readiness: self.readiness.clone(),
                        applicationsets: self.applicationsets.clone(),
                    },
                    self.cluster_stop.clone(),
                    stop.clone(),
                    self.drift.clone(),
                )
                .await
            }
        };
        // The registry is a background watcher: stopping it is enough, nothing is buffered.
        self.cluster_stop.cancel();
        // Give the registry watcher a bounded chance to observe cancellation before the sinks close.
        match tokio::time::timeout(std::time::Duration::from_secs(1), self.cluster_watch).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                tracing::warn!(error = %err, "cluster registry watcher panicked during shutdown")
            }
            Err(_) => tracing::warn!("cluster registry watcher did not stop before the deadline"),
        }
        // `T19.4`: stop the notification worker once the reconcile loops have drained. Shutdown
        // cancels *before* it drains, so notifications still **queued** are dropped (and logged);
        // only a delivery already in flight gets the bounded grace period, which is what keeps a
        // hung receiver from holding shutdown open.
        if let Some(notifications) = self.notifications.take() {
            notifications.shutdown().await;
        }
        // The controller has drained: stop the listener too (idempotent — a `SIGTERM` already
        // cancelled the token) and report its outcome, so a dead `/metrics` endpoint can never be
        // mistaken for a healthy process.
        stop.cancel();
        let served = match metrics_task {
            None => Ok(()),
            Some(task) => task.await.context("the metrics listener task panicked")?,
        };
        // `T15.2`: flush buffered OpenTelemetry spans off the async worker pool before returning.
        if let Err(err) = self.telemetry.shutdown_async().await {
            tracing::warn!(
                error = %err,
                "failed to flush OpenTelemetry traces on shutdown"
            );
        }
        result?;
        served.map_err(anyhow::Error::from)
    }

    /// Clones the external audit-sink handles so a caller that also runs the API server can flush
    /// them **after** both the controller and the API have drained (`T17.2`).
    #[must_use]
    pub fn audit_sink_handles(&self) -> AuditSinkHandles {
        AuditSinkHandles {
            file: self.audit_file.clone(),
            webhook: self.audit_webhook.clone(),
            metrics: self.metrics.clone(),
        }
    }

    /// Spawns the internal `/metrics` listener, if one was bound at startup.
    ///
    /// The task cancels the shared token if serving fails: a metrics endpoint that died must stop
    /// the process, not leave a reconciling controller that nobody can observe.
    fn spawn_metrics_listener(
        &mut self,
        stop: tokio_util::sync::CancellationToken,
    ) -> Option<tokio::task::JoinHandle<Result<(), metrics::MetricsServeError>>> {
        let listener = self.metrics_listener.take()?;
        let metrics = self.metrics.clone();
        Some(tokio::spawn(async move {
            let cancel = stop.clone();
            let outcome = metrics::serve_listener(listener, metrics, stop.cancelled_owned()).await;
            if let Err(err) = &outcome {
                tracing::error!(
                    error = %err,
                    "the internal metrics listener failed; stopping the controller"
                );
                cancel.cancel();
            }
            outcome
        }))
    }
}

/// Builds the [`ControlPlane`] a controller loop *or* an API server runs on.
///
/// # Errors
///
/// See [`run_with`].
pub async fn prepare(options: RunOptions) -> anyhow::Result<ControlPlane> {
    use anyhow::Context as _;

    // `T12.3` prerequisite: two `rustls` providers are linked into this binary (`ring` via `kube`,
    // `aws-lc-rs` via `gix`'s `reqwest`), and `rustls` refuses to pick one. Pin it before the first
    // HTTPS client — the controller's own included — is built.
    impersonation::ensure_crypto_provider();

    // `T15.2`: install structured logging plus optional OpenTelemetry OTLP export (disabled with
    // zero exporter overhead unless `OTEL_EXPORTER_OTLP_ENDPOINT` is configured).
    let telemetry = telemetry::init_telemetry()?;
    let log_format = telemetry.log_format();
    // `T15.1`: the metrics registry is built (and its listener bound) before any client, so an
    // unusable `--metrics-addr` fails the startup instead of leaving a reconciling process that
    // cannot be scraped. `None` keeps the process metrics-free (hermetic/live tests, library use).
    let metrics = metrics::Metrics::with_fixed_series();
    // `T17.2`: build the shared compliance audit logger (lossless stdout JSON on `ferriscd::audit`,
    // plus optional non-blocking JSONL file and HTTPS webhook sinks).
    let mut audit_sinks: Vec<Arc<dyn audit::AuditSink>> = vec![Arc::new(audit::TracingAuditSink)];
    let mut audit_file: Option<Arc<audit::JsonlFileAuditSink>> = None;
    if let Some(path) = options.audit_log_path.clone() {
        let file_sink = Arc::new(
            audit::JsonlFileAuditSink::open(
                path.clone(),
                audit::DEFAULT_AUDIT_CHANNEL_CAPACITY,
                metrics.clone(),
            )
            .await
            .with_context(|| format!("failed to initialize --audit-log-path {}", path.display()))?,
        );
        audit_sinks.push(file_sink.clone());
        audit_file = Some(file_sink);
    }
    let mut audit_webhook: Option<Arc<audit::WebhookAuditSink>> = None;
    if let Some(url) = options.audit_webhook_url.as_deref() {
        let webhook_sink = Arc::new(
            audit::WebhookAuditSink::spawn(
                url,
                audit::DEFAULT_AUDIT_CHANNEL_CAPACITY,
                metrics.clone(),
            )
            .context("failed to initialize --audit-webhook-url")?,
        );
        audit_sinks.push(webhook_sink.clone());
        audit_webhook = Some(webhook_sink);
    }
    let audit = audit::AuditLogger::with_sinks(audit_sinks, metrics.clone());
    let (metrics_listener, metrics_addr) = match options.metrics_addr.as_deref() {
        None => (None, None),
        Some(addr) => {
            let requested: std::net::SocketAddr = addr.parse().with_context(|| {
                format!(
                    "--metrics-addr {addr:?} is not a socket address (expected e.g. {})",
                    metrics::DEFAULT_METRICS_ADDR
                )
            })?;
            let listener = metrics::bind(requested).await?;
            let bound = listener
                .local_addr()
                .context("the metrics listener has no local address")?;
            (Some(listener), Some(bound))
        }
    };
    tracing::info!(
        controller = controller_name(),
        api_group = ferriscd_crd::api_group(),
        log_format = log_format.as_str(),
        allow_local_repos = options.allow_local_repos,
        leader_election = options.leader_election.is_some(),
        metrics_addr = ?metrics_addr.map(|addr| addr.to_string()),
        otlp_enabled = telemetry.otlp_enabled(),
        otlp_endpoint = ?telemetry.redacted_endpoint(),
        "ferriscd-controller starting"
    );
    if options.leader_election.is_none() {
        tracing::warn!(
            "leader election is disabled: run exactly ONE controller replica. Two replicas without \
             it both reconcile, which can double-apply and race on the same objects \
             (--leader-election turns on the coordination.k8s.io/v1 Lease)"
        );
    }

    let namespace_value = match options.namespace.as_deref() {
        Some(namespace) => Some(namespace.to_owned()),
        None => std::env::var(controller::NAMESPACE_ENV).ok(),
    };
    // `T12.2`: the flag wins, then `FERRISCD_APPLICATION_NAMESPACES`, then the safe default
    // (`--namespace` only).
    let application_namespaces = match options.application_namespaces.as_deref() {
        Some(value) => ApplicationNamespaces::parse(Some(value))?,
        None => ControllerConfig::application_namespaces_from_env()?,
    };
    let namespace = controller::namespace_from_env_value(namespace_value.as_deref())?;
    // `T13.2` finding M8 and `T13.3`: the lease/renewal combination **and** the shard assignment are
    // validated together, before any client, pool or registry is built. A renewal interval that
    // cannot keep a healthy leader alive, or a shard that contradicts the election mode, must be a
    // startup failure — not a controller that acquires a lease and then oscillates, or one that
    // quietly reconciles a slice nobody asked for.
    let plan = options.ha_plan(&namespace)?;
    let leader_election = plan.leader_election;
    let shard = plan.shard;
    // `T18.2`: the opt-in drift watcher. A malformed `--drift-watcher-kinds` value is a startup
    // error, exactly like a malformed `--application-namespaces`: a typo must never silently watch
    // a different set of kinds than the operator asked for.
    let drift_kinds = drift_watcher::DriftKindFilter::parse(options.drift_watcher_kinds.as_deref())
        .context("--drift-watcher-kinds is malformed")?;
    if !options.enable_drift_watcher && drift_kinds.kinds().is_some() {
        tracing::warn!(
            kinds = ?drift_kinds.kinds(),
            "`--drift-watcher-kinds` is set but `--enable-drift-watcher` is off; the allow-list is \
             ignored and only Model 1 periodic polling runs"
        );
    }
    let drift_watcher = drift_watcher::DriftWatcherConfig::from_flag(options.enable_drift_watcher)
        .with_kinds(drift_kinds);
    let config = ControllerConfig {
        namespace,
        application_namespaces,
        shard,
        drift_watcher,
        ..ControllerConfig::default()
    };
    if let Some(shard) = shard {
        tracing::info!(
            shard_id = shard.shard_id(),
            total_shards = shard.total_shards(),
            shard = %shard,
            lease = %shard.lease_name(),
            "deterministic sharding enabled: this replica reconciles only the Applications whose \
             sha256(namespace, name) falls in its shard, and holds the per-shard leader lease \
             `ferriscd-leader-shard-<id>`; every --total-shards value must match across replicas and \
             every --shard-id must be unique"
        );
    }
    // The `Config` is inferred once and shared: the controller's own client and the `T12.3`
    // impersonation pool are both built from it, so a tenant request authenticates with the same
    // credential material as the controller's.
    let kube_config = kube::Config::infer().await.context(
        "failed to infer the Kubernetes configuration from kubeconfig/in-cluster config",
    )?;
    let client = Client::try_from(kube_config.clone())
        .context("failed to initialize the Kubernetes client from kubeconfig/in-cluster config")?;

    if config
        .application_scope()
        .watches_more_than_the_control_plane()
    {
        tracing::warn!(
            control_plane_namespace = %config.namespace,
            application_namespaces = %config.application_scope().describe(),
            "Apps-in-any-namespace is enabled: an Application outside the control-plane namespace \
             is refused unless it sets spec.serviceAccountName (it is deployed as that \
             ServiceAccount, never as the controller's) and its AppProject lists its namespace, \
             destination, Kubernetes kinds, and that ServiceAccount (spec.sourceNamespaces, \
             spec.destinations, *ResourceWhitelist, spec.allowedServiceAccounts). The project \
             allow-lists stay the boundary: impersonation narrows what a tenant can do, it does \
             not authorize an Application the project does not permit."
        );
    }

    let apps_api = Api::<Application>::namespaced(client.clone(), &config.namespace);
    // Status patches and finalizer writes follow the object's own namespace, so a tenant
    // `Application` is patched where it lives (`T12.2`).
    let status = Arc::new(ApiStatusWriter::new(apps_api.clone()).with_client(client.clone()));

    // Git: one scratch root backs both the gix worktrees and the repo cache, so publishing a
    // checkout is a same-filesystem atomic rename.
    let work_root = options
        .work_root
        .clone()
        .unwrap_or_else(std::env::temp_dir)
        .join("ferriscd-repos");
    let url_policy = if options.allow_local_repos {
        tracing::warn!(
            "allowing local and file:// Git repositories (--allow-local-repos); never use this \
             in production"
        );
        ferriscd_engine::repo::RepoUrlPolicy::AllowLocal
    } else {
        ferriscd_engine::repo::RepoUrlPolicy::Production
    };
    // `T18.4`: one policy governs both source kinds. The flag is a *local-development* opt-in —
    // plaintext Git remotes and plaintext OCI registries — because that is what a `kind` demo needs
    // (`file://` fixtures and an in-cluster `registry:2`); in production both stay HTTPS-only, so
    // an `Application` can never make the controller dial a plaintext endpoint it does not own.
    let oci_url_policy = if options.allow_local_repos {
        tracing::warn!(
            "allowing plaintext http:// OCI registries (--allow-local-repos) for OCI artifact \
             sources (spec.source.oci); never use this in production"
        );
        ferriscd_engine::repo::OciUrlPolicy::AllowLocal
    } else {
        ferriscd_engine::repo::OciUrlPolicy::Production
    };
    let git = ferriscd_engine::repo::GixGitClient::new(
        ferriscd_engine::repo::GixGitClientConfig::new()
            .with_url_policy(url_policy)
            .with_work_root(&work_root),
    );
    // One `RepoCacheConfig` for both sources: the OCI client extracts into the same work root and
    // charges the same `WorktreeLimits`, so a deployment that sized its `emptyDir` (and any future
    // `--worktree-*` flag) covers Git worktrees and OCI extractions with one number.
    let repo_config = ferriscd_engine::repo::RepoCacheConfig::new(&work_root);
    let repos = Arc::new(ferriscd_engine::repo::RepoCache::new(
        Arc::new(git),
        repo_config.clone(),
    ));
    // `T18.4`: the live registry transport. Built eagerly so a broken TLS configuration is a
    // startup failure instead of an `Application` that fails forever, and bounded by the same work
    // root and budgets as the Git cache.
    let mut registry_config = ferriscd_engine::repo::RegistryOciClientConfig::new(&work_root)
        .with_url_policy(oci_url_policy)
        .with_worktree_limits(repo_config.worktree_limits)
        .with_token_service_hosts(options.oci_token_service_hosts.iter().cloned());
    registry_config.egress =
        if options.allow_local_repos && options.outbound_allow_private_cidrs.is_none() {
            ferriscd_engine::egress::EgressPolicy::operator()
        } else {
            ferriscd_engine::egress::EgressPolicy::from_allowlist_spec(
                options.outbound_allow_private_cidrs.as_deref(),
            )
            .context("invalid outbound private CIDR allowlist")?
        };
    let oci = Arc::new(
        ferriscd_engine::repo::RegistryOciClient::new(registry_config)
            .context("failed to build the OCI registry client for spec.source.oci")?,
    );
    if !options.oci_token_service_hosts.is_empty() {
        tracing::warn!(
            token_service_hosts = ?options.oci_token_service_hosts,
            "accepting OCI token services on additional hosts (--oci-token-service-hosts): \
             registry credentials may be sent to them when a registry advertises them"
        );
    }
    tracing::info!(
        work_root = %work_root.display(),
        max_files = repo_config.worktree_limits.max_files,
        max_bytes = repo_config.worktree_limits.max_bytes,
        allow_local = oci_url_policy == ferriscd_engine::repo::OciUrlPolicy::AllowLocal,
        token_service_hosts = options.oci_token_service_hosts.len(),
        "OCI artifact sources (spec.source.oci): digest-pinned, HTTPS-only registry transport"
    );

    // `T12.3`: ONE shared HTTP/TLS connector for every impersonated identity, built once from the
    // controller's own `kube::Config` (see `impersonation::ImpersonationPool`). It is created
    // eagerly — not lazily on the first tenant `Application` — so a broken TLS configuration is a
    // startup failure instead of a reconcile that fails forever.
    let pool_config = kube_config.clone();
    let pool = Arc::new(
        tokio::task::spawn_blocking(move || impersonation::ImpersonationPool::new(&pool_config))
            .await
            .context("the impersonation connector task panicked")?
            .context(
                "failed to build the ServiceAccount impersonation connector; tenant Applications \
             need it, and deploying them with the controller's own identity is never an option",
            )?,
    );
    tracing::info!(
        connectors = pool.connectors(),
        "ServiceAccount impersonation pool ready (one shared HTTP/TLS connector)"
    );
    tracing::info!(
        namespace = %config.namespace,
        label = %credentials::SecretCredentialStore::label_selector(),
        "repository credentials: reading labeled Secrets from the control-plane namespace only \
         (namespaced list, never cluster-wide; no match clones anonymously)"
    );
    // `T13.1`: the cluster registry. The in-cluster handle reuses the controller's own client, its
    // own discovery cache and the pool built above — sharing the ONE connector — so answering
    // `in-cluster` allocates nothing new. Remote clusters come from
    // `ferriscd.io/secret-type=cluster` Secrets in the control-plane namespace, watched (never read
    // per reconcile) by a namespaced `Api<Secret>`.
    let cluster_options = if options.allow_insecure_clusters {
        tracing::warn!(
            "accepting insecure cluster registrations (--allow-insecure-cluster-tls): TLS \
             verification of remote API servers can be disabled by a Secret. Never use this in \
             production"
        );
        ClusterOptions::allowing_insecure()
    } else {
        ClusterOptions::strict()
    };
    let discovery = DiscoveryCache::new(client.clone());
    let in_cluster = Arc::new(ClusterHandle::new(
        ClusterName::in_cluster(),
        client.clone(),
        discovery.clone(),
        pool.clone(),
    ));
    let clusters = Arc::new(
        ClusterManager::new(
            in_cluster,
            config.namespace.clone(),
            cluster_options,
            Arc::new(KubeClusterBuilder::new(cluster_options)),
        )
        .with_audit(audit.clone()),
    );
    let readiness = ControlPlaneReadiness::new();
    // Seed from one initial list before the watch starts: an `Application` that already references
    // a remote cluster must not fail terminally in the window between the watch being spawned and
    // its first event arriving. The watch then owns every subsequent add/change/delete.
    if seed_registry(&clusters, client.clone(), &config.namespace).await {
        readiness.mark_clusters_seeded();
    }
    let cluster_stop = tokio_util::sync::CancellationToken::new();
    let cluster_watch = tokio::spawn(clusters.clone().run_with_readiness(
        Arc::new(SecretClusterSource::new(
            client.clone(),
            config.namespace.clone(),
        )),
        cluster_stop.clone(),
        Some(readiness.clone()),
    ));
    tracing::info!(
        namespace = %config.namespace,
        label = %SecretClusterSource::label_selector(),
        allow_insecure = cluster_options.allow_insecure,
        "remote clusters: watching labeled Secrets in the control-plane namespace only \
         (namespaced watch, never cluster-wide); `in-cluster` is always available"
    );
    let impersonation_source: Arc<dyn impersonation::ImpersonationSource> =
        Arc::new(impersonation::ImpersonatingAccess::new(pool.clone()));

    // `T19.3`: the opt-in `ApplicationSet` controller shares the ONE `RepoCache` (so a generator
    // checkout and a sync checkout of the same commit cost one fetch), the ONE `ClusterManager`
    // (so the `clusters` generator reads the lifecycle-tracked registry, never a `Secret`), the same
    // namespaced credential store, and the same `AppProject` policy/scope.
    let applicationsets = if options.enable_applicationsets && owns_applicationsets(shard) {
        tracing::warn!(
            namespace = %config.namespace,
            "ApplicationSet controller enabled (--enable-applicationsets): ApplicationSets in the \
             control-plane namespace generate Applications in that same namespace. Generated \
             Applications pass the same AppProject policy, and deleting an ApplicationSet orphans \
             them unless spec.syncPolicy.preserveResourcesOnDeletion is false"
        );
        let reconciler = applicationset_controller::ApplicationSetReconciler::new(
            config.namespace.clone(),
            Arc::new(applicationset_controller::ClusterManagerParamSource::new(
                clusters.clone(),
            )),
            Arc::new(applicationset_controller::RepoCacheParamSource::new(
                repos.clone(),
                Arc::new(credentials::SecretCredentialStore::new(
                    client.clone(),
                    &config.namespace,
                )),
                url_policy,
            )),
            Arc::new(applicationset_controller::KubeApplicationSetStore::new(
                client.clone(),
                config.namespace.clone(),
            )),
            Arc::new(applicationset_controller::ProjectPolicyAuthorizer::new(
                Arc::new(ApiProjectSource::new(client.clone(), &config.namespace)),
                config.application_scope(),
                config.namespace.clone(),
            )),
        );
        Some(Arc::new(
            applicationset_controller::ApplicationSetController::new(
                Arc::new(reconciler),
                Arc::new(applicationset_controller::KubeApplicationSetSource::new(
                    client.clone(),
                    config.namespace.clone(),
                )),
                config.namespace.clone(),
            )
            // `T19.3` (finding M3): react to cluster-registry changes and to generated
            // `Application` drift instead of only to the periodic requeue. Both sources are the ones
            // the rest of the loop already trusts: the `T18.1` lifecycle broadcast and a plain
            // `ferriscd.io/applicationset`-labelled watch.
            .with_triggers(Arc::new(
                applicationset_controller::ClusterApplicationSetTrigger::new(
                    clusters.clone(),
                    client.clone(),
                    config.namespace.clone(),
                ),
            )),
        ))
    } else {
        if options.enable_applicationsets {
            tracing::info!(?shard, "ApplicationSet controller is owned by shard zero");
        }
        None
    };

    // `T18.2`: the self-echo cache is created only when the drift watcher is enabled, and shared
    // between the pipeline (which records every confirmed write) and the watcher (which suppresses
    // the resulting metadata event). Disabled means no cache and no recording at all.
    let self_echo = options
        .enable_drift_watcher
        .then(|| Arc::new(config.drift_watcher.echo_cache()));
    // `T14.1`: the pipeline is held as `Arc<dyn SyncPipeline>` so the API server can compute a live
    // diff through the *same* object the controller reconciles with (`SyncPipeline::diff`).
    // Shared by the project source and the project status sink (see the wiring below).
    let project_cache;
    let mut pipeline = sync::InventorySyncPipeline::new(
        repos,
        discovery,
        Arc::new(DynamicApiSource::new(client.clone())),
        Arc::new(DynamicApiApplier::new(client.clone())),
        // The dry-run half of drift detection (T07.1): `dryRun=All` PATCHes per resource.
        Arc::new(DynamicDryRunApi::new(client.clone())),
    )
    .with_url_policy(url_policy)
    // `T12.1`: every `Application` is validated against its `AppProject`, which is read from
    // the control-plane namespace (never from the `Application`'s own namespace).
    .with_project_source({
        let source = ApiProjectSource::new(client.clone(), &config.namespace);
        // One shared cache: the source reads through it, the status sink invalidates it after a
        // write, so a pass reads its project once and never reads back a stale copy.
        project_cache = source.cache();
        Arc::new(source)
    })
    // `T17.4`: an unusable `spec.syncWindows` entry is deny-all at runtime; this is the one
    // `AppProject` `/status` write that explains it (skipped unless the condition changed).
    .with_project_status(Arc::new(
        ApiProjectStatusSink::new(client.clone(), &config.namespace).with_cache(project_cache),
    ))
    // `T20.2`: cluster-wide pre-sync policy rules, read per reconcile from
    // `ConfigMap/ferriscd-policies-cm` in the control-plane namespace (a scoped `GET`, never a
    // cluster-wide informer). `AppProject.spec.policyRules[]` is enforced either way, and a
    // rule that cannot be compiled refuses the sync instead of being skipped.
    .with_policy_rule_source(Arc::new(policy_rules::ApiPolicyRuleSource::new(
        client.clone(),
        &config.namespace,
    )))
    // `T20.3`: metric-gated wave promotion. The Prometheus provider allowlist is read per reconcile
    // from `ConfigMap/ferriscd-metrics-providers-cm` in the control-plane namespace (a scoped `GET`,
    // and only for an `Application` that declares a gate), and every query is bounded to 5 s. A gate
    // names a *provider*, never a URL, so a tenant `Application` cannot make the controller dial an
    // arbitrary endpoint (SSRF trap guard).
    .with_metric_providers(Arc::new(metric_gate::ApiMetricProviderSource::new(
        client.clone(),
        &config.namespace,
    )))
    .with_metric_transport(Arc::new(
        metric_gate::ReqwestMetricTransport::build()
            .context("failed to build the bounded Prometheus query client")?,
    ))
    // `T12.2`: the same scope the watcher uses, so a tenant `Application` is refused here even
    // if it somehow reaches a reconcile.
    .with_application_scope(config.application_scope())
    // `T12.3`: one pooled connector for every impersonated ServiceAccount. Building it reads
    // the CA bundle, so it is moved off the async workers; it happens exactly once.
    .with_impersonation_source(impersonation_source)
    // `T12.4`: Git credentials come from `ferriscd.io/secret-type=repository` Secrets in the
    // control-plane namespace only. The store holds a *namespaced* `Api<Secret>`, so no code
    // path can ask for a cluster-wide `Secret` read (trap guard for `T12.4`); no match means
    // anonymous, which keeps public repositories working unchanged.
    .with_credential_source(Arc::new(credentials::SecretCredentialStore::new(
        client.clone(),
        &config.namespace,
    )))
    // `T13.1`: `spec.destination.cluster` is resolved through the registry. Without this every
    // non-`in-cluster` destination is a terminal error, which is the pre-Phase-13 behaviour.
    .with_cluster_source(clusters.clone())
    // `T18.4`: `spec.source.oci` is materialized through the bounded registry transport, under the
    // same local-development opt-in that governs the Git remote policy.
    .with_oci_client(oci)
    .with_oci_url_policy(oci_url_policy)
    // `T15.1`: Git fetch latency and the render-cache hit/miss bridge.
    .with_metrics(metrics.clone())
    // `T17.2`: compliance audit emission for ServiceAccount impersonation resolutions.
    .with_audit(audit.clone())
    // `T18.1`: the opt-in ownership label pair (`--enable-drift-watcher`). Default off keeps the
    // `v1.0` body byte-for-byte identical (annotation only).
    .with_stamp_options(ferriscd_engine::inventory::StampOptions::from_flag(
        options.enable_drift_watcher,
    ));
    // `T18.2`: record every confirmed apply/prune so the watcher can drop its own echo. Wired only
    // when the flag is on, so the disabled path stays exactly as it was.
    if let Some(echo) = self_echo.clone() {
        pipeline = pipeline.with_self_echo(echo);
    }
    let pipeline: Arc<dyn SyncPipeline> = Arc::new(pipeline);
    // `T19.4`: opt-in event-driven notifications. The observer decorates the `/status` writer (so it
    // sees exactly the status a pass persisted, with zero extra API reads), and the delivery worker
    // runs on its own task behind a bounded queue: a hung receiver can delay alerts, never a
    // reconcile. Both the templates (`ConfigMap`) and the destinations (labelled `Secret`s) are
    // read once at startup; a missing/`unusable` ConfigMap falls back to the built-in templates
    // rather than failing the controller.
    let status_before_notifications: Arc<dyn StatusWriter> = status;
    // Validated whether or not notifications are enabled: a typo in the allowlist must fail startup
    // now, not silently become "no allowlist" on the day somebody flips the feature on.
    let notification_policy = options
        .notifications
        .egress_policy()
        .context("failed to parse --notifications-allow-private-cidrs")?;
    // Same for the tenancy boundary (finding R1-M6): a typo must fail startup, not silently widen
    // (or narrow) which tenants may page.
    let notification_namespaces = options
        .notifications
        .allowed_namespaces()
        .context("failed to parse --notifications-allowed-namespaces")?;
    // `--notifications-ca-file` is read (async, once) before the branch for the same reason: a
    // missing or non-PEM file is a startup error, never a controller that comes up and then fails
    // TLS on the first real alert. Only a *configured* file is read.
    let notification_roots = options
        .notifications
        .root_certificates()
        .await
        .context("failed to load --notifications-ca-file")?
        .unwrap_or_default();
    let (status, notifications) = if options.notifications.enabled {
        let policy = notification_policy;
        // Finding P19-M2: the tenant allowlist is default-open for compatibility, so the one combination
        // that makes it dangerous — tenants outside the control plane, no allowlist — is announced
        // before the first alert rather than discovered by the first tenant that pages another team.
        let application_scope = config.application_scope();
        if let Some(open) = options
            .notifications
            .open_tenant_allowlist_warning(&application_scope, notification_namespaces.as_deref())
        {
            tracing::warn!(
                control_plane_namespace = %open.control_plane,
                application_namespaces = %open.application_scope,
                "--notifications-allowed-namespaces is unset, so every namespace whose Application is \
                 reconciled may subscribe to notifications and name any channel Secret in the \
                 control-plane namespace: set it to the tenants you actually trust, or keep \
                 --application-namespaces at the control-plane default"
            );
        }
        tracing::info!(
            namespace = %config.namespace,
            config_map = notifications::CONFIG_MAP_NAME,
            selector = %notifications::channel_label_selector(),
            allowed_namespaces = ?notification_namespaces,
            allowlisted_networks = ?policy
                .allowlisted_networks()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ca_file = ?options.notifications.ca_file,
            custom_root_certificates = notification_roots.len(),
            queue_capacity = notifications::DEFAULT_QUEUE_CAPACITY,
            request_timeout_seconds = notifications::DEFAULT_REQUEST_TIMEOUT.as_secs(),
            max_attempts = notifications::DEFAULT_MAX_ATTEMPTS,
            "event-driven notifications enabled: destinations are read from labelled Secrets in the \
             control-plane namespace only, every delivery is SSRF-checked (HTTPS only, no redirects), \
             and a full bounded queue drops the notification instead of delaying a reconcile"
        );
        let config_document = notifications::load_config(client.clone(), &config.namespace).await;
        let channels: Arc<dyn notifications::ChannelSource> = Arc::new(
            notifications::SecretChannelSource::new(client.clone(), &config.namespace),
        );
        let transport: Arc<dyn notifications::NotificationTransport> = Arc::new(
            notifications::ReqwestTransport::build_with_root_certificates(
                policy.clone(),
                notification_roots,
            )
            .context("failed to build the SSRF-guarded notification HTTPS client")?,
        );
        let (notifier, worker) = notifications::observer::spawn_worker(
            config_document,
            channels,
            transport,
            policy,
            metrics.clone(),
            notification_namespaces,
        );
        let decorated: Arc<dyn StatusWriter> = Arc::new(notifications::NotificationObserver::new(
            status_before_notifications,
            notifier,
        ));
        (decorated, Some(worker))
    } else {
        (status_before_notifications, None)
    };

    // `T15.2`: rate-limited Kubernetes Events on `Application` CRs (deduplicates identical
    // consecutive `Warning` reasons within 5 minutes before calling `Recorder::publish`).
    let events = events::EventRecorder::for_client(client.clone());
    let ctx = Arc::new(
        ReconcileContext::new(apps_api, pipeline.clone(), status)
            .with_client(client.clone())
            // `T15.1`: reconcile start/end/result plus the per-`Application` sync/health gauges,
            // recorded from the `/status` the pass actually persisted.
            .with_metrics(metrics.clone())
            // `T15.2`: `Normal SyncSucceeded`, `Normal ResourcePruned`, and rate-limited
            // `Warning SyncFailed` events on `Application` CRs.
            .with_events(events),
    );

    // `T18.2`: only a replica that opted in carries the supervisor's collaborators; the `T18.1`
    // labels and this runtime are turned on by the same flag, so a watched label can never exist
    // without the watcher that selects on it.
    let drift = self_echo.map(|echo| drift_watcher::DriftRuntime {
        clusters: clusters.clone(),
        echo,
        metrics: Some(metrics.clone()),
    });
    Ok(ControlPlane {
        client,
        config,
        ctx,
        pipeline,
        clusters,
        leader_election,
        metrics,
        metrics_listener,
        metrics_addr,
        telemetry,
        readiness,
        applicationsets,
        cluster_stop,
        cluster_watch,
        audit_file,
        audit_webhook,
        // `T18.2`: only a replica that opted in carries the supervisor's collaborators; the
        // `T18.1` labels and this runtime are turned on by the same flag, so a watched label can
        // never exist without the watcher that selects on it.
        drift,
        audit,
        notifications,
    })
}

fn owns_applicationsets(shard: Option<Sharding>) -> bool {
    shard.is_none_or(|shard| shard.shard_id() == 0)
}

/// Seeds the cluster registry from one label-filtered list of the control-plane namespace.
///
/// Returns `true` when the initial list succeeded (so `/readyz` can mark cluster seeding complete)
/// and `false` on error (leaving the background watch's `InitDone` to mark readiness once recovery
/// succeeds).
async fn seed_registry(clusters: &ClusterManager, client: Client, namespace: &str) -> bool {
    let secrets: Api<k8s_openapi::api::core::v1::Secret> = Api::namespaced(client, namespace);
    let params = kube::api::ListParams::default().labels(&SecretClusterSource::label_selector());
    let listed = match secrets.list(&params).await {
        Ok(listed) => listed,
        Err(err) => {
            tracing::warn!(
                error = %err,
                namespace = %namespace,
                "could not list the cluster registration Secrets at startup; the watch will retry"
            );
            return false;
        }
    };
    let mut registered = 0_usize;
    for secret in &listed.items {
        match clusters.seed(secret).await {
            Ok(_) => registered = registered.saturating_add(1),
            Err(err) => tracing::warn!(
                cluster = %secret.name_any(),
                error = %err,
                "a cluster registration Secret cannot be used; skipping it"
            ),
        }
    }
    tracing::info!(
        namespace = %namespace,
        registered,
        clusters = ?clusters.names(),
        "cluster registry seeded"
    );
    true
}

/// Which half of a leader term ended first.
#[derive(Debug)]
enum TermEnd<C> {
    /// The controller set ended on its own; the term token was cancelled by [`race_term`].
    Controllers(C),
    /// Shutdown was requested; keep renewing until all writers drain.
    Drain,
    /// The lease holder ended: leadership was lost, or a graceful stop released the lease.
    Hold(Result<HoldOutcome, LeaderElectionError>),
}

/// Races the controller set against the lease holder for one leader term.
///
/// The two must **not** be joined (finding: `run_as_leader` join semantics). If the controller set
/// ends while the term token is still live, `join!` would keep renewing the lease forever: this
/// replica would hold leadership while reconciling nothing, and no standby could ever take over — a
/// black hole. Racing them means "the controller set finished" ends the term, and cancelling the
/// token here is what stops anything from scheduling more work under it.
///
/// Leaves the other future available for a graceful drain. A lost Lease instead ends the term
/// immediately: the old replica must not start any further Kubernetes writes.
async fn race_term<C>(
    controllers: &mut C,
    hold: &mut (impl Future<Output = Result<HoldOutcome, LeaderElectionError>> + Unpin),
    token: &tokio_util::sync::CancellationToken,
    stop: &tokio_util::sync::CancellationToken,
) -> TermEnd<C::Output>
where
    C: Future + Unpin,
{
    tokio::select! {
        biased;
        result = hold => TermEnd::Hold(result),
        result = controllers => {
            token.cancel();
            TermEnd::Controllers(result)
        }
        () = stop.cancelled() => {
            token.cancel();
            TermEnd::Drain
        }
        () = token.cancelled() => TermEnd::Drain,
    }
}

/// Drives one elected term. A clean drain may release; a timeout leaves the Lease to expire.
/// A confirmed loss drops the term-owned writers instead of letting them drain into a new term.
async fn drive_leader_term(
    writers: impl Future<Output = Result<(), ShutdownError>>,
    hold: impl Future<Output = Result<HoldOutcome, LeaderElectionError>>,
    release: impl Future<Output = ()>,
    token: &tokio_util::sync::CancellationToken,
    stop: &tokio_util::sync::CancellationToken,
    drain_timeout: std::time::Duration,
) -> anyhow::Result<bool> {
    use anyhow::Context as _;

    let lease_end = {
        let mut writers = std::pin::pin!(writers);
        let mut hold = std::pin::pin!(hold);
        let timeout = || ShutdownError::DrainTimeout {
            timeout: drain_timeout,
        };
        match race_term(&mut writers, &mut hold, token, stop).await {
            TermEnd::Controllers(result) => {
                result?;
                None
            }
            TermEnd::Hold(outcome) => {
                token.cancel();
                Some(outcome.context("holding the leader lease failed")?)
            }
            TermEnd::Drain => {
                tokio::select! {
                    biased;
                    outcome = &mut hold => {
                        Some(outcome.context("holding the leader lease failed")?)
                    }
                    result = tokio::time::timeout(drain_timeout, &mut writers) => {
                        result.map_err(|_| timeout())??;
                        None
                    }
                }
            }
        }
    };
    if lease_end.is_none() {
        release.await;
    }
    Ok(lease_end == Some(HoldOutcome::Lost))
}

/// External audit sinks cloned out of a [`ControlPlane`] so shutdown can flush them after every
/// producer (controller and API) has drained (`T17.2`).
#[derive(Clone)]
pub struct AuditSinkHandles {
    file: Option<Arc<audit::JsonlFileAuditSink>>,
    webhook: Option<Arc<audit::WebhookAuditSink>>,
    metrics: metrics::Metrics,
}

impl AuditSinkHandles {
    /// Closes and drains both external sinks within a bounded deadline (`T17.2`).
    ///
    /// Records a dropped-event increment when a sink cannot finish in time instead of stalling
    /// process shutdown; stdout audit records are unaffected.
    pub async fn flush(self) {
        const AUDIT_FLUSH_DEADLINE: std::time::Duration = std::time::Duration::from_secs(1);
        if let Some(file) = &self.file
            && tokio::time::timeout(AUDIT_FLUSH_DEADLINE, file.wait_drained())
                .await
                .is_err()
        {
            self.metrics.record_audit_dropped();
            tracing::warn!(
                dropped = "up to the channel capacity",
                "audit JSONL sink did not drain before the shutdown deadline"
            );
        }
        if let Some(webhook) = &self.webhook
            && tokio::time::timeout(AUDIT_FLUSH_DEADLINE, webhook.wait_drained())
                .await
                .is_err()
        {
            self.metrics.record_audit_dropped();
            tracing::warn!(
                dropped = "up to the channel capacity",
                "audit webhook sink did not drain before the shutdown deadline"
            );
        }
    }
}

/// The optional per-term collaborators [`run_as_leader`] starts beside the `Application` loops.
struct TermHooks {
    /// `T17.1`: the startup readiness barrier the leader clears.
    readiness: ControlPlaneReadiness,
    /// `T19.3`: the opt-in `ApplicationSet` controller, spawned per leadership term.
    applicationsets: Option<Arc<applicationset_controller::ApplicationSetController>>,
}

/// Runs the active/standby loop (`T13.2`).
///
/// The standby waits for the `Lease`; the leader runs the controller set until the lease is lost
/// (then it becomes a standby again) or the process is asked to stop (then it releases the lease
/// voluntarily, so the standby takes over at once).
#[allow(clippy::too_many_arguments)]
async fn run_as_leader(
    client: Client,
    config: ControllerConfig,
    ctx: Arc<ReconcileContext>,
    leader: LeaderElectionConfig,
    hooks: TermHooks,
    cluster_stop: tokio_util::sync::CancellationToken,
    stop: tokio_util::sync::CancellationToken,
    drift: Option<drift_watcher::DriftRuntime>,
) -> anyhow::Result<()> {
    // Eight arguments, one over clippy's soft limit: every one of them is an independent process
    // collaborator (client, config, context, lease, readiness, two tokens, drift). Bundling them
    // into a struct would only move the list to the call site.
    let TermHooks {
        readiness,
        applicationsets,
    } = hooks;
    use anyhow::Context as _;
    let _cluster_stop = cluster_stop.drop_guard();

    let election = LeaderElection::from_client(client.clone(), leader)?;
    // Leader-election config validated: in active/standby HA mode, standby replicas serve
    // stateless API requests behind the shared Service while campaigning on the Lease, so gating
    // `/readyz` on winning the Lease would deadlock `helm upgrade --wait` for `replicaCount > 1`.
    // The standby gate is marked only after a live foreign leader is observed; the leader clears
    // it and must then complete its own controller watches before it reports ready.
    let standby_readiness = readiness.clone();
    // Process shutdown cancels writers first. A separate stop token keeps the renewal loop live
    // while they drain; only the coordinator may release a cleanly drained term.
    tracing::info!(
        lease = %election.elector().config().lease_name(),
        namespace = %election.elector().config().namespace(),
        identity = %election.elector().config().identity(),
        lease_duration = ?election.elector().config().lease_duration(),
        renew_interval = ?election.elector().config().renew_interval(),
        "leader election enabled: this replica is an active/standby candidate"
    );

    loop {
        let Some(term) = election
            .campaign_with(&stop, || standby_readiness.mark_standby_serving())
            .await
            .context("leader election failed")?
        else {
            break;
        };
        readiness.clear_standby_serving();
        let token = term.token();
        let application_sets = async {
            if let Some(controller) = applicationsets.clone() {
                controller.run(token.clone()).await;
            }
        };
        let controllers = async {
            let result = controller::run_as_leader_with_readiness_and_drift(
                client.clone(),
                config.clone(),
                ctx.clone(),
                token.clone(),
                readiness.clone(),
                drift.clone(),
            )
            .await;
            token.cancel();
            result
        };
        let writers = async {
            let (result, ()) = tokio::join!(controllers, application_sets);
            result
        };
        let renewing = tokio_util::sync::CancellationToken::new();
        let release = async {
            let release = tokio::time::timeout(
                term.elector().config().renew_interval(),
                term.elector().release(),
            )
            .await;
            if !matches!(release, Ok(Ok(()))) {
                tracing::warn!(?release, "leader lease release failed; it will expire");
            }
        };
        if drive_leader_term(
            writers,
            term.hold(&renewing),
            release,
            &token,
            &stop,
            config.drain_timeout,
        )
        .await?
        {
            tracing::warn!("standing by: another replica will take the leader lease");
            continue;
        }
        break;
    }
    Ok(())
}

/// Waits for a stopped background loop and reports a panic instead of swallowing it.
async fn await_terminated(task: tokio::task::JoinHandle<()>, name: &str) {
    match task.await {
        Ok(()) => {}
        Err(error) if error.is_cancelled() => {}
        Err(error) => tracing::warn!(error = %error, "{name} task ended abnormally"),
    }
}

/// Creates the `reconcile` span carrying the application identity.
#[must_use]
pub fn reconcile_span(app: &Application) -> tracing::Span {
    tracing::info_span!(
        "reconcile",
        "app.namespace" = %app.namespace().unwrap_or_default(),
        "app.name" = %app.name_any(),
        "app.generation" = app.metadata.generation.unwrap_or_default(),
    )
}

/// Locks `mutex`, recovering from poisoning instead of panicking.
///
/// A panicking test or a poisoned status buffer must never take the controller down: the
/// guarded data here is bookkeeping (counters, indices) that stays usable.
pub(crate) fn lock_recover<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Reads `lock`, recovering from poisoning instead of panicking.
pub(crate) fn read_recover<T>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(PoisonError::into_inner)
}

/// Writes `lock`, recovering from poisoning instead of panicking.
pub(crate) fn write_recover<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(PoisonError::into_inner)
}

// ---------------------------------------------------------------------------
// Shutdown
// ---------------------------------------------------------------------------

/// How the controller was asked to stop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShutdownReason {
    /// `SIGINT` / Ctrl+C.
    Interrupt,
    /// `SIGTERM` (Kubernetes pod termination).
    Terminate,
}

impl ShutdownReason {
    /// Stable label for logs.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Interrupt => "SIGINT",
            Self::Terminate => "SIGTERM",
        }
    }
}

/// Errors raised while shutting the controller down.
#[derive(Debug, thiserror::Error)]
pub enum ShutdownError {
    /// In-flight reconciles did not finish inside the drain window.
    ///
    /// Reported as a failure on purpose: a status patch or an apply that was abandoned
    /// mid-flight must not look like a clean shutdown.
    #[error("controller drain timed out after {timeout:?}; in-flight reconciles were abandoned")]
    DrainTimeout {
        /// The configured drain window.
        timeout: Duration,
    },
}

/// Resolves when the process receives `SIGINT` (Ctrl+C) or `SIGTERM`.
///
/// Feed this into `Controller::graceful_shutdown_on`.
pub async fn shutdown_signal() -> ShutdownReason {
    first_of(interrupt_signal(), terminate_signal()).await
}

async fn interrupt_signal() -> ShutdownReason {
    if tokio::signal::ctrl_c().await.is_err() {
        tracing::warn!("failed to listen for SIGINT; only SIGTERM will trigger shutdown");
        std::future::pending::<()>().await;
    }
    ShutdownReason::Interrupt
}

#[cfg(unix)]
async fn terminate_signal() -> ShutdownReason {
    match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        Ok(mut signal) => {
            signal.recv().await;
            ShutdownReason::Terminate
        }
        Err(err) => {
            tracing::warn!(error = %err, "failed to listen for SIGTERM");
            std::future::pending::<()>().await;
            ShutdownReason::Terminate
        }
    }
}

#[cfg(not(unix))]
async fn terminate_signal() -> ShutdownReason {
    std::future::pending::<()>().await;
    ShutdownReason::Terminate
}

/// Awaits whichever signal future completes first.
async fn first_of<A, B>(interrupt: A, terminate: B) -> ShutdownReason
where
    A: Future<Output = ShutdownReason>,
    B: Future<Output = ShutdownReason>,
{
    tokio::select! {
        reason = interrupt => reason,
        reason = terminate => reason,
    }
}

/// Runs `run` to completion, allowing at most `drain_timeout` once `shutdown` resolves.
///
/// # Errors
///
/// [`ShutdownError::DrainTimeout`] when `run` is still pending after the drain window —
/// the caller must exit non-zero so the abandoned work is visible.
pub async fn await_drained<F, S, R>(
    run: F,
    shutdown: S,
    drain_timeout: Duration,
) -> Result<R, ShutdownError>
where
    F: Future<Output = R>,
    S: Future<Output = ()>,
{
    let mut run = std::pin::pin!(run);
    let mut shutdown = std::pin::pin!(shutdown);
    tokio::select! {
        result = &mut run => Ok(result),
        () = &mut shutdown => {
            tracing::info!(
                drain_timeout_seconds = drain_timeout.as_secs(),
                "shutdown signal observed; draining in-flight reconciles"
            );
            match tokio::time::timeout(drain_timeout, run).await {
                Ok(result) => Ok(result),
                Err(_) => Err(ShutdownError::DrainTimeout {
                    timeout: drain_timeout,
                }),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Log format
// ---------------------------------------------------------------------------

/// Structured log format selected by [`LOG_FORMAT_ENV`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum LogFormat {
    /// Human-readable, multi-line output (default).
    #[default]
    Pretty,
    /// One JSON object per line, for log aggregation.
    Json,
}

impl LogFormat {
    /// Parses an explicit `FERRISCD_LOG_FORMAT` value.
    ///
    /// `json` selects [`LogFormat::Json`]; `pretty`, `text`, and `plain` select
    /// [`LogFormat::Pretty`]. Matching is case-insensitive and surrounding whitespace is
    /// ignored.
    ///
    /// # Errors
    ///
    /// [`LogFormatError::Unknown`] for any other value: a typo must not silently fall back
    /// to the wrong format.
    pub fn parse(value: &str) -> Result<Self, LogFormatError> {
        match value.trim().to_ascii_lowercase().as_str() {
            "json" => Ok(Self::Json),
            "pretty" | "text" | "plain" => Ok(Self::Pretty),
            other => Err(LogFormatError::Unknown {
                value: other.to_owned(),
            }),
        }
    }

    /// Stable label used in logs and configuration errors.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pretty => "pretty",
            Self::Json => "json",
        }
    }

    /// Returns whether JSON output was requested.
    #[must_use]
    pub fn is_json(self) -> bool {
        matches!(self, Self::Json)
    }
}

/// Log-format parsing errors.
#[derive(Debug, thiserror::Error)]
pub enum LogFormatError {
    /// The value is not a known format.
    #[error("unknown {LOG_FORMAT_ENV} value {value:?}: expected one of json, pretty, text")]
    Unknown {
        /// The rejected value.
        value: String,
    },
}

/// Resolves [`LOG_FORMAT_ENV`] without touching the environment (testable).
///
/// An unset or blank variable means [`LogFormat::Pretty`].
///
/// # Errors
///
/// [`LogFormatError::Unknown`] for an unrecognized value.
pub fn log_format_from_env_value(value: Option<&str>) -> Result<LogFormat, LogFormatError> {
    match value.map(str::trim).filter(|value| !value.is_empty()) {
        None => Ok(LogFormat::Pretty),
        Some(value) => LogFormat::parse(value),
    }
}

/// Reads [`LOG_FORMAT_ENV`] from the process environment.
///
/// # Errors
///
/// [`LogFormatError::Unknown`] for an unrecognized value.
pub fn log_format_from_env() -> Result<LogFormat, LogFormatError> {
    let value = std::env::var(LOG_FORMAT_ENV).ok();
    log_format_from_env_value(value.as_deref())
}

/// Installs the global tracing subscriber using [`LOG_FORMAT_ENV`] and `RUST_LOG` (logging only,
/// without OpenTelemetry OTLP export).
///
/// Kept for backward compatibility; prefer [`telemetry::init_telemetry`], which also wires optional
/// OTLP export and returns a [`TelemetryGuard`] to flush spans on shutdown.
///
/// # Errors
///
/// Fails for an unknown format or when a global subscriber is already installed.
pub fn init_logging() -> anyhow::Result<LogFormat> {
    let format = log_format_from_env()?;
    let guard = telemetry::init_telemetry_with(format, None)?;
    Ok(guard.log_format())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    /// **`T19.4`:** notifications are opt-in, and the private-CIDR allowlist fails closed — a
    /// malformed or over-broad entry is an error, never a silently disabled guard.
    #[test]
    fn notifications_are_opt_in_and_the_egress_allowlist_fails_closed() {
        let default = RunOptions::default();
        assert!(
            !default.notifications.enabled,
            "notifications must stay opt-in: with them off nothing opens a socket to a receiver"
        );
        assert_eq!(default.notifications.allow_private_cidrs, None);
        assert!(
            default
                .notifications
                .egress_policy()
                .expect("the default policy is valid")
                .is_strict(),
            "the default egress policy refuses every private destination"
        );

        let allowlisted = NotificationOptions {
            enabled: true,
            allow_private_cidrs: Some("10.20.0.0/16".to_owned()),
            allowed_namespaces: None,
            ca_file: None,
        };
        assert_eq!(
            allowlisted
                .egress_policy()
                .expect("a valid allowlist")
                .allowlisted_networks()
                .len(),
            1
        );
        // Finding R1-M6: an unset tenant list means "no restriction", and the explicit list is parsed
        // and bounded (see `notifications::parse_allowed_namespaces`).
        assert_eq!(
            allowlisted
                .allowed_namespaces()
                .expect("no tenant allowlist is fine"),
            None
        );

        // A malformed allowlist fails even with notifications **off**: `prepare` validates it before
        // the enablement branch, so a typo cannot sit dormant until the feature is switched on.
        for malformed in [
            "10.0.0.0",
            "0.0.0.0/0",
            "::/0",
            "10.0.0.0/33",
            "10.0.0.0/8,",
        ] {
            assert!(
                NotificationOptions {
                    enabled: true,
                    allow_private_cidrs: Some(malformed.to_owned()),
                    allowed_namespaces: None,
                    ca_file: None,
                }
                .egress_policy()
                .is_err(),
                "{malformed:?} must be refused at startup"
            );
        }

        // The options never carry a credential, so their `Debug` is safe to log.
        let printed = format!("{allowlisted:?}");
        assert!(printed.contains("10.20.0.0/16"), "{printed}");
    }

    /// **`T19.4` finding P19-M2:** the tenant allowlist is default-open, so the option wiring announces
    /// the combination that makes it dangerous — notifications on, no allowlist, `Application`s
    /// outside the control-plane namespace — and stays silent in every other shape.
    #[test]
    fn an_open_tenant_allowlist_is_warned_about_through_the_options() {
        let wider = ApplicationScope::new(
            ferriscd_crd::CONTROL_PLANE_NAMESPACE,
            ApplicationNamespaces::All,
        );
        let control_plane_only = ApplicationScope::default();
        let tenant_only = ApplicationScope::new(
            ferriscd_crd::CONTROL_PLANE_NAMESPACE,
            ApplicationNamespaces::Listed(vec!["team-a".to_owned()]),
        );

        let enabled = NotificationOptions {
            enabled: true,
            ..NotificationOptions::default()
        };
        let warning = enabled
            .open_tenant_allowlist_warning(&wider, None)
            .expect("an open allowlist over a wider scope must be warned about");
        assert_eq!(warning.control_plane, ferriscd_crd::CONTROL_PLANE_NAMESPACE);
        assert_eq!(warning.application_scope, "*");
        assert!(
            enabled
                .open_tenant_allowlist_warning(&tenant_only, None)
                .is_some(),
            "a listed tenant namespace is already wider than the control plane"
        );

        // Notifications off: nothing opens a socket, so nothing is warned about.
        assert_eq!(
            NotificationOptions::default().open_tenant_allowlist_warning(&wider, None),
            None
        );
        // The safe scope: every subscriber lives in the control-plane namespace.
        assert_eq!(
            enabled.open_tenant_allowlist_warning(&control_plane_only, None),
            None
        );
        // An explicit allowlist: the operator chose the boundary.
        let allowlist = vec!["team-a".to_owned()];
        assert_eq!(
            enabled.open_tenant_allowlist_warning(&wider, Some(&allowlist)),
            None
        );
    }

    #[test]
    fn controller_name_matches_field_manager() {
        assert_eq!(controller_name(), "ferriscd");
    }

    #[test]
    fn log_format_parsing_accepts_known_values_and_rejects_typos() {
        assert_eq!(LogFormat::parse(" JSON ").expect("json"), LogFormat::Json);
        assert_eq!(LogFormat::parse("text").expect("text"), LogFormat::Pretty);
        assert_eq!(LogFormat::parse("plain").expect("plain"), LogFormat::Pretty);
        assert!(LogFormat::parse("jsonl").is_err());
        assert_eq!(
            log_format_from_env_value(Some("   ")).expect("blank defaults"),
            LogFormat::Pretty
        );
        assert_eq!(
            log_format_from_env_value(None).expect("unset defaults"),
            LogFormat::Pretty
        );
    }

    // ---------------------------------------------------------------------
    // `T13.3`: sharding is per-shard leader election
    // ---------------------------------------------------------------------

    /// The pre-Phase-13 default: no election, no shard, no `leases` RBAC required.
    #[test]
    fn the_default_ha_plan_is_unchanged() {
        let plan = RunOptions::default()
            .ha_plan(ferriscd_crd::CONTROL_PLANE_NAMESPACE)
            .expect("the defaults must be valid");
        assert!(plan.leader_election.is_none(), "election stays opt-in");
        assert!(plan.shard.is_none(), "sharding stays opt-in");
        assert!(
            RunOptions::default()
                .shard_config()
                .expect("no shard flags is valid")
                .is_none()
        );
    }

    #[test]
    fn applicationsets_have_only_one_owner_across_shards() {
        assert!(owns_applicationsets(None));
        for id in 0..3 {
            let shard = Sharding::new(id, 3).expect("valid shard");
            assert_eq!(owns_applicationsets(Some(shard)), id == 0);
        }
    }

    /// **`T13.3` wiring:** a sharded replica's `Lease` is `ferriscd-leader-shard-<id>` — never the
    /// single-leader default, which would leave every other shard unreconciled.
    #[test]
    fn sharding_derives_the_per_shard_lease() {
        let options = RunOptions {
            leader_election: Some(LeaderElectionOptions {
                identity: Some("pod-1".to_owned()),
                ..Default::default()
            }),
            shard: ShardOptions::new(Some(1), Some(3)),
            ..Default::default()
        };
        let plan = options
            .ha_plan(ferriscd_crd::CONTROL_PLANE_NAMESPACE)
            .expect("a sharded replica with election is valid");
        let shard = plan.shard.expect("sharding is on");
        assert_eq!(shard.shard_id(), 1);
        assert_eq!(shard.total_shards(), 3);
        let lease = plan.leader_election.expect("election is on");
        assert_eq!(lease.lease_name(), "ferriscd-leader-shard-1");
        assert_ne!(lease.lease_name(), DEFAULT_LEASE_NAME);
        assert_eq!(lease.identity(), "pod-1");
        assert_eq!(lease.lease_duration(), DEFAULT_LEASE_DURATION);

        // `--total-shards 1` is legal: one shard holds everything, and still has its own lease.
        let single = RunOptions {
            leader_election: Some(LeaderElectionOptions::default()),
            shard: ShardOptions::new(Some(0), Some(1)),
            ..Default::default()
        }
        .ha_plan(ferriscd_crd::CONTROL_PLANE_NAMESPACE)
        .expect("one shard is valid");
        assert_eq!(
            single.leader_election.expect("election is on").lease_name(),
            "ferriscd-leader-shard-0"
        );
        assert!(
            single
                .shard
                .expect("sharding is on")
                .owns("ferriscd-system", "any-application"),
            "with one shard, this replica owns every Application"
        );

        // The "explicitly paired" mode: the shard's own name may be stated by hand.
        let paired = RunOptions {
            leader_election: Some(LeaderElectionOptions {
                lease_name: Some(" ferriscd-leader-shard-1 ".to_owned()),
                ..Default::default()
            }),
            shard: ShardOptions::new(Some(1), Some(3)),
            ..Default::default()
        };
        assert_eq!(
            paired
                .ha_plan(ferriscd_crd::CONTROL_PLANE_NAMESPACE)
                .expect("the per-shard name is correct, padding aside")
                .leader_election
                .expect("election is on")
                .lease_name(),
            "ferriscd-leader-shard-1"
        );
    }

    /// **`T13.3` trap guard:** the two unsafe combinations are refused, and a half-specified pair is
    /// never defaulted.
    #[test]
    fn sharding_cannot_be_combined_with_single_leader_election() {
        // No election at all: two replicas with the same shard id would double-apply.
        let err = RunOptions {
            shard: ShardOptions::new(Some(0), Some(2)),
            ..Default::default()
        }
        .ha_plan(ferriscd_crd::CONTROL_PLANE_NAMESPACE)
        .expect_err("sharding without election must be refused");
        assert!(
            matches!(
                err,
                RunConfigError::Sharding(ShardingConfigError::RequiresLeaderElection { .. })
            ),
            "{err:?}"
        );
        assert!(err.to_string().contains("--leader-election"), "{err}");

        // One shared lease: only one replica would ever lead, leaving the other shards unreconciled.
        for lease_name in [DEFAULT_LEASE_NAME, "ferriscd-controller-leader", "custom"] {
            let err = RunOptions {
                leader_election: Some(LeaderElectionOptions {
                    lease_name: Some(lease_name.to_owned()),
                    ..Default::default()
                }),
                shard: ShardOptions::new(Some(1), Some(3)),
                ..Default::default()
            }
            .ha_plan(ferriscd_crd::CONTROL_PLANE_NAMESPACE)
            .expect_err("only the per-shard lease name is allowed");
            assert!(
                matches!(
                    err,
                    RunConfigError::Sharding(ShardingConfigError::LeaseNameConflict { .. })
                ),
                "{lease_name}: {err:?}"
            );
            assert!(
                err.to_string().contains("ferriscd-leader-shard-1"),
                "the refusal names the lease the shard needs: {err}"
            );
        }

        // A half-specified pair, and an index that cannot exist.
        for (shard_id, total_shards) in [
            (Some(0), None),
            (None, Some(4)),
            (Some(4), Some(4)),
            (Some(0), Some(0)),
        ] {
            let err = RunOptions {
                leader_election: Some(LeaderElectionOptions::default()),
                shard: ShardOptions::new(shard_id, total_shards),
                ..Default::default()
            }
            .ha_plan(ferriscd_crd::CONTROL_PLANE_NAMESPACE)
            .expect_err("an unusable shard must be refused");
            assert!(
                matches!(err, RunConfigError::Sharding(_)),
                "{shard_id:?}/{total_shards:?}: {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn audit_sink_handles_flush_writes_queued_external_records() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.jsonl");
        let metrics = metrics::Metrics::with_fixed_series();
        let sink = Arc::new(
            audit::JsonlFileAuditSink::open(path.clone(), 8, metrics.clone())
                .await
                .expect("jsonl sink"),
        );
        let logger = audit::AuditLogger::with_sinks(vec![sink.clone()], metrics.clone());
        logger.emit(audit::AuditEvent::new(
            audit::AuditCategory::ApiOperation,
            audit::AuditActor {
                username: Some("tester".to_owned()),
                groups: Vec::new(),
                token_fingerprint: None,
            },
            audit::AuditTarget::default(),
            "flush-test",
            audit::AuditOutcome::Accepted,
        ));

        let handles = AuditSinkHandles {
            file: Some(sink),
            webhook: None,
            metrics,
        };
        handles.flush().await;

        let contents = std::fs::read_to_string(&path).expect("audit file");
        assert!(contents.contains("flush-test"), "{contents}");
    }

    #[tokio::test]
    async fn await_drained_returns_work_completed_before_shutdown() {
        let result = await_drained(
            async { 7_u8 },
            std::future::pending::<()>(),
            Duration::from_millis(10),
        )
        .await;
        assert!(matches!(result, Ok(7)));
    }

    #[tokio::test]
    async fn await_drained_times_out_on_stuck_work() {
        let result = await_drained(
            std::future::pending::<()>(),
            async {},
            Duration::from_millis(10),
        )
        .await;
        assert!(matches!(result, Err(ShutdownError::DrainTimeout { .. })));
    }

    #[tokio::test]
    async fn await_drained_finishes_work_that_completes_during_the_window() {
        let result = await_drained(
            async {
                tokio::time::sleep(Duration::from_millis(5)).await;
                9_u8
            },
            async {},
            Duration::from_millis(100),
        )
        .await;
        assert!(matches!(result, Ok(9)));
    }

    /// **`run_as_leader` join semantics:** a controller set that ends on its own must end the leader
    /// term (and the term token with it). Joining both halves instead would keep renewing a lease
    /// this replica no longer exercises — leadership with no reconcilers, and no takeover.
    #[tokio::test]
    async fn a_controller_set_that_ends_first_ends_the_leader_term() {
        let token = tokio_util::sync::CancellationToken::new();
        let mut controllers = Box::pin(async { Ok::<(), anyhow::Error>(()) });
        let mut hold = Box::pin(std::future::pending::<
            Result<HoldOutcome, LeaderElectionError>,
        >());

        let stop = tokio_util::sync::CancellationToken::new();
        match race_term(&mut controllers, &mut hold, &token, &stop).await {
            TermEnd::Controllers(result) => assert!(result.is_ok()),
            other => {
                panic!("the controller set ended first: {other:?}");
            }
        }
        assert!(
            token.is_cancelled(),
            "the term token must be cancelled when the controller set ends, so nothing keeps \
             scheduling work under a lease the replica is about to release"
        );
    }

    /// The other half of the race: a lost (or released) lease ends the term immediately, and the
    /// controller set is left for the caller to drain — the cancellation is `hold`'s own job.
    #[tokio::test]
    async fn a_lost_lease_ends_the_term_before_the_controller_set_drains() {
        let token = tokio_util::sync::CancellationToken::new();
        let mut controllers = Box::pin(std::future::pending::<anyhow::Result<()>>());
        let mut hold =
            Box::pin(async { Ok::<HoldOutcome, LeaderElectionError>(HoldOutcome::Lost) });

        let stop = tokio_util::sync::CancellationToken::new();
        match race_term(&mut controllers, &mut hold, &token, &stop).await {
            TermEnd::Hold(Ok(HoldOutcome::Lost)) => {}
            other => panic!("expected a lost lease, got {other:?}"),
        }
        assert!(
            !token.is_cancelled(),
            "a lost lease ends the term without this helper cancelling the token"
        );
    }

    #[tokio::test]
    async fn graceful_term_releases_only_after_its_last_writer_drains() {
        use std::cell::Cell;
        use tokio_util::sync::CancellationToken;

        let token = CancellationToken::new();
        let stop = CancellationToken::new();
        let released = Cell::new(false);
        let (unblock, blocked) = tokio::sync::oneshot::channel();
        let writers = async {
            blocked.await.expect("writer unblocked");
            Ok(())
        };
        let release = async { released.set(true) };
        let test = async {
            stop.cancel();
            token.cancelled().await;
            assert!(!released.get());
            unblock.send(()).expect("writers are draining");
        };
        let (result, ()) = tokio::join!(
            drive_leader_term(
                writers,
                std::future::pending(),
                release,
                &token,
                &stop,
                Duration::from_secs(5),
            ),
            test
        );
        assert!(!result.expect("the term drained"));
        assert!(released.get());
    }

    #[tokio::test]
    async fn a_stuck_writer_cannot_release_the_lease() {
        let token = tokio_util::sync::CancellationToken::new();
        let stop = tokio_util::sync::CancellationToken::new();
        stop.cancel();
        let result = drive_leader_term(
            std::future::pending(),
            std::future::pending(),
            async { panic!("the lease was released before the writer drained") },
            &token,
            &stop,
            Duration::from_millis(5),
        )
        .await;
        assert!(matches!(
            result
                .expect_err("must time out")
                .downcast_ref::<ShutdownError>(),
            Some(ShutdownError::DrainTimeout { .. })
        ));
    }
}
