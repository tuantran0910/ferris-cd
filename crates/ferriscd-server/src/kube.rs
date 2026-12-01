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

//! Production wiring: one thin adapter per [`crate::state`] seam.
//!
//! Everything here is built from the [`ControlPlane`] the binary already constructed, so the API
//! shares the controller's `kube::Client`, connector pool, `ClusterManager`, `DiscoveryCache`,
//! `RepoCache` and renderer cache. There is no second client, no second cache, and no background
//! informer: `GET .../resources` performs one scoped read per inventory key, plus **one**
//! namespace-scoped `ReplicaSet`/`Pod` list per `(cluster, namespace)` for the whole request.
//!
//! The adapters are intentionally dumb: they translate a seam call into one `kube` call and map
//! failures onto [`ApiError`]. All policy, rendering, diffing and redaction stay in the engine and
//! the controller — duplicating any of it here is exactly the flaw removed.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use ferriscd_controller::{
    ApiProjectSource, ClusterManager, ClusterStateReader, ControlPlane, ControlPlaneReadiness,
    DiffPreview, DynamicApiSource, Impersonation, Metrics, ProjectSource, RbacReloadOutcome,
    TrackingOwner,
};
use ferriscd_crd::annotations;
use ferriscd_crd::{AppProject, Application};
use ferriscd_engine::inventory::{self, Inventory};
use ferriscd_engine::manifest::ResourceKey;
use ferriscd_engine::policy::{AppProjectPolicy, ApplicationScope};
use futures::StreamExt as _;
use futures::stream::BoxStream;
use k8s_openapi::api::apps::v1::ReplicaSet;
use k8s_openapi::api::authentication::v1::{TokenReview, TokenReviewSpec};
use k8s_openapi::api::core::v1::{ConfigMap, Pod, Secret};
use k8s_openapi::api::events::v1::Event;
use kube::api::{Api, ListParams, Patch, PatchParams, PostParams};
use kube::runtime::WatchStreamExt as _;
use kube::runtime::watcher::{self, Event as WatcherEvent};
use kube::{Client, ResourceExt};
use tokio_util::sync::CancellationToken;

use crate::auth::{
    AuthenticatedIdentity, IdentityCache, MAX_BEARER_TOKEN_CHARS, TokenAuthenticator,
};
use crate::error::ApiError;
use crate::rbac::{
    RBAC_CONFIGMAP_KEY, RBAC_CONFIGMAP_NAME, RbacConfigMapEvent, RbacPolicy, RbacPolicyError,
    RbacPolicyStore,
};
use crate::state::{
    AppState, ApplicationEvent, ApplicationSetCatalog, ApplicationSnapshotSource,
    ApplicationSource, ChildNode, ClusterCatalog, ClusterEntry, DiffSource, EventSource,
    GRAPH_LIST_LIMIT, GraphRequest, GraphTraversal, InventoryReader, ListKey, ListedNode,
    LiveResourceState, OperationRequest, OperationWriter, ProjectCatalog, Readiness, SeamFuture,
    WorkloadGraphSource,
};
use crate::webhooks::{RefreshSink, RefreshTarget, WebhookConfig};

/// Adapter connecting [`ControlPlaneReadiness`] (`ferriscd-controller`) to [`Readiness`] (`GET /readyz`).
///
/// Allocates zero heap memory on the steady-state ready path.
#[derive(Debug, Clone)]
pub struct KubeControlPlaneReadiness {
    inner: ControlPlaneReadiness,
}

impl KubeControlPlaneReadiness {
    /// Wraps the control plane's startup readiness barrier.
    #[must_use]
    pub fn new(inner: ControlPlaneReadiness) -> Self {
        Self { inner }
    }
}

impl Readiness for KubeControlPlaneReadiness {
    fn is_ready(&self) -> bool {
        self.inner.is_ready()
    }

    fn reason(&self) -> Option<String> {
        self.inner.reason()
    }
}

/// Builds the whole [`AppState`] from the shared control plane.
///
/// This is the **only** place the API meets the cluster, and every collaborator it takes is one the
/// controller is already using.
#[must_use]
pub fn app_state(plane: &ControlPlane, webhooks: WebhookConfig) -> AppState {
    let client = plane.client().clone();
    let clusters = plane.clusters();
    let refreshes: Arc<dyn RefreshSink> = Arc::new(ApiRefreshSink::new(client.clone()));
    AppState::new(
        Arc::new(KubeApplicationSource::new(
            client.clone(),
            plane.application_scope(),
        )),
        Arc::new(KubeProjectCatalog::new(client.clone(), plane.namespace())),
        Arc::new(RegistryClusterCatalog::new(clusters.clone())),
        Arc::new(KubeOperationWriter::new(client.clone())),
        Arc::new(KubeInventoryReader::new(
            clusters,
            Arc::new(ApiProjectSource::new(client.clone(), plane.namespace())),
            plane.application_scope(),
        )),
        Arc::new(KubeWorkloadGraphSource::with_lister(Arc::new(
            KubeNodeLister,
        ))),
        Arc::new(PipelineDiff::new(plane.sync_pipeline())),
        Arc::new(KubeControlPlaneReadiness::new(plane.readiness())),
    )
    .with_refresh_sink(refreshes)
    // The production bearer-token validator. `AppState` defaults to a validator that
    // refuses everything, so forgetting this line fails closed rather than open.
    .with_token_authenticator(Arc::new(KubeTokenAuthenticator::new(
        plane.client().clone(),
    )))
    .with_identity_cache(Arc::new(IdentityCache::default()))
    // Deny everything until `load_rbac_policy` / `watch_rbac_policy` loads
    // `ferriscd-rbac-cm`.
    .with_rbac_store(RbacPolicyStore::empty())
    // Share the control plane's compliance audit logger and Prometheus audit counters.
    .with_audit(plane.audit())
    // The read-only `events.k8s.io/v1` timeline and the RBAC-filtered SSE snapshot feed,
    // both over the controller's own client (no second connector pool, no informer).
    .with_event_source(Arc::new(KubeEventSource::new(client.clone())))
    // The read-only `ApplicationSet` view (generation is the opt-in controller loop's job).
    .with_applicationset_catalog(Arc::new(KubeApplicationSetCatalog::new(
        client.clone(),
        plane.namespace(),
    )))
    .with_snapshot_source(Arc::new(PollingApplicationSnapshot::new(
        Arc::new(KubeApplicationSource::new(
            client.clone(),
            plane.application_scope(),
        )),
        SSE_SNAPSHOT_INTERVAL,
    )))
    .with_webhooks(webhooks)
}

/// Reads `Application`s the control plane is allowed to own.
///
/// The namespace selection is the controller's own [`ferriscd_engine::policy::ApplicationScope`]:
/// with the default (control-plane namespace only) a tenant `Application` written into another
/// namespace is **invisible** here, which is what keeps the API from reporting objects the
/// controller would refuse to reconcile.
pub struct KubeApplicationSource {
    client: Client,
    scope: ferriscd_engine::policy::ApplicationScope,
}

impl std::fmt::Debug for KubeApplicationSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KubeApplicationSource")
            .field("scope", &self.scope.describe())
            .finish_non_exhaustive()
    }
}

impl KubeApplicationSource {
    /// Builds a source over `scope`.
    #[must_use]
    pub fn new(client: Client, scope: ferriscd_engine::policy::ApplicationScope) -> Self {
        Self { client, scope }
    }
}

impl ApplicationSource for KubeApplicationSource {
    fn list(&self) -> SeamFuture<'_, Vec<Application>> {
        Box::pin(async move {
            let mut items = Vec::new();
            match self.scope.watch_namespaces() {
                // Apps-in-any-namespace: a cluster-wide list is the only correct answer.
                None => {
                    let api: Api<Application> = Api::all(self.client.clone());
                    items = api
                        .list(&ListParams::default())
                        .await
                        .map_err(|err| ApiError::backend(&err))?
                        .items;
                }
                Some(namespaces) => {
                    for namespace in namespaces {
                        let api: Api<Application> =
                            Api::namespaced(self.client.clone(), &namespace);
                        let mut listed = api
                            .list(&ListParams::default())
                            .await
                            .map_err(|err| ApiError::backend(&err))?
                            .items;
                        items.append(&mut listed);
                    }
                }
            }
            items.sort_by_key(|app| (app.namespace().unwrap_or_default(), app.name_any()));
            Ok(items)
        })
    }

    fn get(&self, namespace: &str, name: &str) -> SeamFuture<'_, Option<Application>> {
        // A namespace the controller does not watch answers "not found", never "forbidden": the API
        // must not become a way to discover `Application`s the control plane does not own.
        if !self.scope.allows(namespace) {
            return Box::pin(async { Ok(None) });
        }
        let api: Api<Application> = Api::namespaced(self.client.clone(), namespace);
        let name = name.to_owned();
        Box::pin(async move {
            api.get_opt(&name)
                .await
                .map_err(|err| ApiError::backend(&err))
        })
    }
}

/// Reads `AppProject`s from the control-plane namespace (never cluster-wide).
pub struct KubeProjectCatalog {
    api: Api<AppProject>,
}

impl std::fmt::Debug for KubeProjectCatalog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KubeProjectCatalog").finish_non_exhaustive()
    }
}

impl KubeProjectCatalog {
    /// Builds a catalog reading `namespace` (the control-plane namespace).
    #[must_use]
    pub fn new(client: Client, namespace: &str) -> Self {
        Self {
            api: Api::namespaced(client, namespace),
        }
    }
}

impl ProjectCatalog for KubeProjectCatalog {
    fn list(&self) -> SeamFuture<'_, Vec<AppProject>> {
        Box::pin(async move {
            let mut items = self
                .api
                .list(&ListParams::default())
                .await
                .map_err(|err| ApiError::backend(&err))?
                .items;
            items.sort_by_key(|project| project.name_any());
            Ok(items)
        })
    }

    /// One scoped `get`, not a catalogue listing.
    ///
    /// The application-detail handler resolves a single project by name; listing the control-plane
    /// namespace to find it turned one object read into a list of every project (and every window on
    /// each of them) on a page the UI opens constantly.
    fn get(&self, name: &str) -> SeamFuture<'_, Option<AppProject>> {
        let name = name.to_owned();
        Box::pin(async move {
            self.api
                .get_opt(&name)
                .await
                .map_err(|err| ApiError::backend(&err))
        })
    }
}

/// Reads `ApplicationSet`s from the control-plane namespace (never cluster-wide).
pub struct KubeApplicationSetCatalog {
    api: Api<ferriscd_crd::ApplicationSet>,
}

impl std::fmt::Debug for KubeApplicationSetCatalog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KubeApplicationSetCatalog")
            .finish_non_exhaustive()
    }
}

impl KubeApplicationSetCatalog {
    /// Builds a catalog reading `namespace` (the control-plane namespace).
    #[must_use]
    pub fn new(client: Client, namespace: &str) -> Self {
        Self {
            api: Api::namespaced(client, namespace),
        }
    }
}

impl ApplicationSetCatalog for KubeApplicationSetCatalog {
    fn list(&self) -> SeamFuture<'_, Vec<ferriscd_crd::ApplicationSet>> {
        Box::pin(async move {
            let mut items = self
                .api
                .list(&ListParams::default())
                .await
                .map_err(|err| ApiError::backend(&err))?
                .items;
            items.sort_by_key(|appset| appset.name_any());
            Ok(items)
        })
    }
}

/// Reads the Kubernetes `Event`s that regard one `Application` (`GET .../events`).
///
/// # Scope is the whole security story here
///
/// Two narrowings, both server-side, and **no fallback of any kind**:
///
/// 1. `Api::<events.k8s.io/v1 Event>::namespaced(client, app.metadata.namespace)` — never
///    `Api::all`, so a mismatched selector can only ever reach events of one namespace.
/// 2. `ListParams::fields("regarding.uid=<app uid>")` — the API server, not `ferriscd`, decides which
///    events regard this object, so events about a *different* `Application` in the same namespace
///    (or a tenant workload) never cross the wire.
///
/// An `Application` without a `metadata.uid` (an unpersisted object, or a fake) answers an **empty
/// timeline**: falling back to a namespace-wide list there would turn "we cannot scope this" into
/// "show every event in the namespace", which would leak cross-application events.
pub struct KubeEventSource {
    client: Client,
}

impl std::fmt::Debug for KubeEventSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KubeEventSource").finish_non_exhaustive()
    }
}

impl KubeEventSource {
    /// Builds the reader over the control-plane client (the `Application`'s own cluster: that is
    /// where the controller's `EventRecorder` publishes them).
    #[must_use]
    pub fn new(client: Client) -> Self {
        Self { client }
    }
}

impl EventSource for KubeEventSource {
    fn list<'a>(&'a self, app: &'a Application) -> SeamFuture<'a, Vec<ApplicationEvent>> {
        let (Some(selector), Some(namespace)) = (regarding_uid_selector(app), app.namespace())
        else {
            // Unscopable: answer "no events" instead of widening the query.
            return Box::pin(async { Ok(Vec::new()) });
        };
        let api = event_api(self.client.clone(), &namespace);
        Box::pin(async move {
            let api = api;
            let selector = selector;
            collect_event_pages(|token| {
                let api = api.clone();
                let selector = selector.clone();
                async move {
                    // Follow `metadata.continue` for a bounded number of pages so >limit stale
                    // events cannot push the newest ones out of the window.
                    let mut params = ListParams::default()
                        .fields(&selector)
                        .limit(EVENT_LIST_LIMIT);
                    if let Some(token) = token.as_deref() {
                        params = params.continue_token(token);
                    }
                    api.list(&params)
                        .await
                        .map_err(|err| ApiError::backend(&err))
                }
            })
            .await
        })
    }
}

/// Builds the **strictly namespaced** `events.k8s.io/v1` API used by the timeline reader.
///
/// Kept separate so a unit test can assert `Api::namespace()`: switching this to `Api::all` would
/// otherwise leave the whole suite green while listing every namespace's events.
fn event_api(client: Client, namespace: &str) -> Api<Event> {
    Api::namespaced(client, namespace)
}

/// The `ListParams::limit` of one `/events` read.
///
/// `events.k8s.io/v1` events are namespaced, short-lived, and per-`Application` few (one object per
/// `(reason, reportingController)`, with a `series.count` for repeats). The listing is still bounded
/// so a pathological namespace cannot make one HTTP request allocate an unbounded event list, and
/// the newest [`MAX_APPLICATION_EVENTS`](crate::state::MAX_APPLICATION_EVENTS) are what the response
/// carries.
pub const EVENT_LIST_LIMIT: u32 = 200;

/// How many `continue` pages one timeline read may follow (bounded work, newest 50 selection).
pub const EVENT_LIST_MAX_PAGES: usize = 5;

/// Merges at most [`EVENT_LIST_MAX_PAGES`] `continue`-linked pages, newest first.
async fn collect_event_pages<F, Fut>(mut fetch: F) -> Result<Vec<ApplicationEvent>, ApiError>
where
    F: FnMut(Option<String>) -> Fut,
    Fut: std::future::Future<Output = Result<kube::core::ObjectList<Event>, ApiError>>,
{
    let mut items = Vec::new();
    let mut token: Option<String> = None;
    for _ in 0..EVENT_LIST_MAX_PAGES {
        let listed = fetch(token.clone()).await?;
        let next = continues_with(&listed);
        items.extend(listed.items);
        match next {
            Some(next) => token = Some(next),
            None => break,
        }
    }
    Ok(event_page(items))
}

/// Whether a listed page asks for another page: only a non-empty `continue` token continues.
#[must_use]
pub fn continues_with(metadata: &kube::core::ObjectList<Event>) -> Option<String> {
    metadata
        .metadata
        .continue_
        .as_deref()
        .filter(|token| !token.is_empty())
        .map(ToOwned::to_owned)
}

/// The `field_selector` that narrows an `events.k8s.io/v1` list to events about `app`.
///
/// Returns `None` — meaning "do not query at all" — when the `Application` has no usable
/// `metadata.uid`, and for a UID that carries selector syntax (`=`, `,`): a field selector built by
/// concatenation must never be able to smuggle in a second term.
#[must_use]
pub fn regarding_uid_selector(app: &Application) -> Option<String> {
    let uid = app.metadata.uid.as_deref().map(str::trim).filter(|uid| {
        !uid.is_empty()
            && !uid.contains(',')
            && !uid.contains('=')
            && !uid.chars().any(char::is_whitespace)
    })?;
    Some(format!("regarding.uid={uid}"))
}

/// Maps a listed `Event` page onto timeline entries, **newest first**.
///
/// Split from the API call so ordering (the thing a timeline is for) is a pure, testable function:
/// `series.lastObservedTime`, `deprecatedLastTimestamp` and `eventTime` are all considered, so both
/// a still-firing event and one written by an older emitter land in the right place.
#[must_use]
pub fn event_page(mut events: Vec<Event>) -> Vec<ApplicationEvent> {
    events.sort_by_key(|event| std::cmp::Reverse(event_instant(event)));
    events.into_iter().map(application_event).collect()
}

/// The instant an `Event` last happened.
///
/// `kube-runtime`'s recorder sets only `event_time` on create and, for repeats, keeps it while
/// patching `series.lastObservedTime`; the series timestamp must therefore win, or a still-firing
/// `Warning` would sort by its first occurrence and sink below stale one-shots.
fn event_instant(event: &Event) -> Option<k8s_openapi::jiff::Timestamp> {
    event
        .series
        .as_ref()
        .map(|series| series.last_observed_time.0)
        .or_else(|| event.deprecated_last_timestamp.as_ref().map(|time| time.0))
        .or_else(|| event.event_time.as_ref().map(|time| time.0))
        .or_else(|| event.deprecated_first_timestamp.as_ref().map(|time| time.0))
}

/// RFC 3339 rendering of a `series.lastObservedTime` (a `MicroTime`).
fn micro_time_string(
    time: &k8s_openapi::apimachinery::pkg::apis::meta::v1::MicroTime,
) -> Option<String> {
    serde_json::to_value(time)
        .ok()
        .and_then(|value| value.as_str().map(ToOwned::to_owned))
}

/// One listed `Event`, reduced to the timeline entry the API renders.
fn application_event(event: Event) -> ApplicationEvent {
    let count = event
        .series
        .as_ref()
        .map(|series| series.count)
        .or(event.deprecated_count)
        .unwrap_or(1);
    ApplicationEvent {
        name: event.name_any(),
        event_type: event
            .type_
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .unwrap_or("Unknown")
            .to_owned(),
        reason: event.reason.unwrap_or_default(),
        // Redacted by `crate::api::event_view`, not here: every source implementation gets the same
        // treatment that way.
        note: event.note.unwrap_or_default(),
        action: event.action.filter(|action| !action.trim().is_empty()),
        count,
        reporting_component: event
            .reporting_controller
            .filter(|component| !component.trim().is_empty()),
        last_observed_at: event
            .series
            .as_ref()
            .and_then(|series| micro_time_string(&series.last_observed_time))
            .or_else(|| event.event_time.as_ref().and_then(micro_time_string))
            .or_else(|| {
                event
                    .deprecated_last_timestamp
                    .as_ref()
                    .and_then(time_string)
            }),
        first_observed_at: event
            .event_time
            .as_ref()
            .and_then(micro_time_string)
            .or_else(|| {
                event
                    .deprecated_first_timestamp
                    .as_ref()
                    .and_then(time_string)
            }),
    }
}

/// RFC 3339 rendering of a Kubernetes `Time`, via the type's own `serde` implementation.
fn time_string(time: &k8s_openapi::apimachinery::pkg::apis::meta::v1::Time) -> Option<String> {
    serde_json::to_value(time)
        .ok()
        .and_then(|value| value.as_str().map(ToOwned::to_owned))
}

/// How often the SSE feed re-reads the `Application` list.
///
/// Two seconds is the point where an incident dashboard feels live without turning one open browser
/// tab into a `kubectl get` loop: the previous 10 s polling lag is what this feed exists to remove,
/// and a snapshot is one namespaced `list` per interval — never a watch, never a cluster-wide read.
pub const SSE_SNAPSHOT_INTERVAL: Duration = Duration::from_secs(2);

/// Turns the `ApplicationSource` seam into the SSE snapshot feed.
///
/// # One shared read loop
///
/// Connections subscribe to a [`tokio::sync::watch`] channel served by a **single** refresher task
/// per feed instance. 20 open dashboards therefore cost one scoped list per interval, not 20 — the
/// per-connection read fan-out the first review flagged. The task starts with the first subscriber
/// and exits when the last receiver is dropped (`send` fails), clearing the slot so a later
/// subscriber starts a fresh loop: a slot holding a closed sender (the previous task has not yet
/// cleared it) is never reused.
///
/// # Backpressure and cleanup
///
/// The watch channel keeps only the latest snapshot; a slow client skips intermediate frames instead
/// of growing a queue (the correct behaviour for an authoritative snapshot: the next one repairs it).
/// Dropping the response body drops the receiver, and with the last one the refresher stops.
type Snapshot = Result<Vec<Application>, ApiError>;
type SnapshotSender = tokio::sync::watch::Sender<Option<Snapshot>>;
type SnapshotReceiver = tokio::sync::watch::Receiver<Option<Snapshot>>;

pub struct PollingApplicationSnapshot {
    source: Arc<dyn ApplicationSource>,
    interval: Duration,
    channel: Arc<Mutex<Option<SnapshotSender>>>,
}

impl std::fmt::Debug for PollingApplicationSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PollingApplicationSnapshot")
            .field("interval", &self.interval)
            .finish_non_exhaustive()
    }
}

impl PollingApplicationSnapshot {
    /// Builds the feed over `source`, re-reading it every `interval`.
    #[must_use]
    pub fn new(source: Arc<dyn ApplicationSource>, interval: Duration) -> Self {
        Self {
            source,
            interval,
            channel: Arc::new(Mutex::new(None)),
        }
    }

    /// The re-read interval (for logs and assertions).
    #[must_use]
    pub fn interval(&self) -> Duration {
        self.interval
    }

    /// Returns the current channel, starting the shared refresher if it is not running.
    fn subscribe_watch(&self) -> SnapshotReceiver {
        let mut guard = self.channel.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(sender) = guard.as_ref().filter(|sender| !sender.is_closed()) {
            return sender.subscribe();
        }
        let (sender, receiver) = tokio::sync::watch::channel(None);
        *guard = Some(sender.clone());
        drop(guard);

        let source = Arc::clone(&self.source);
        let interval = self.interval;
        let channel = Arc::clone(&self.channel);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(interval);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                interval.tick().await;
                if sender.is_closed() {
                    break;
                }
                let snapshot = source.list().await;
                if sender.send(Some(snapshot)).is_err() {
                    break;
                }
            }
            let mut guard = channel.lock().unwrap_or_else(PoisonError::into_inner);
            if guard
                .as_ref()
                .is_some_and(|current| current.same_channel(&sender))
            {
                *guard = None;
            }
        });
        receiver
    }
}

impl ApplicationSnapshotSource for PollingApplicationSnapshot {
    fn subscribe(&self) -> BoxStream<'static, Result<Vec<Application>, ApiError>> {
        struct FeedState {
            receiver: SnapshotReceiver,
            started: bool,
        }
        let state = FeedState {
            receiver: self.subscribe_watch(),
            started: false,
        };
        Box::pin(futures::stream::unfold(state, |mut state| async move {
            loop {
                if state.started {
                    state.receiver.changed().await.ok()?;
                } else {
                    state.started = true;
                }
                let snapshot = state.receiver.borrow_and_update().clone();
                if let Some(snapshot) = snapshot {
                    return Some((snapshot, state));
                }
                if state.receiver.has_changed().is_err() {
                    return None;
                }
            }
        }))
    }
}

/// Lists the cluster registry: `in-cluster` first, then every registration.
pub struct RegistryClusterCatalog {
    clusters: Arc<ClusterManager>,
}
impl std::fmt::Debug for RegistryClusterCatalog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegistryClusterCatalog")
            .field("clusters", &self.clusters.names())
            .finish_non_exhaustive()
    }
}

impl RegistryClusterCatalog {
    /// Wraps the shared registry.
    #[must_use]
    pub fn new(clusters: Arc<ClusterManager>) -> Self {
        Self { clusters }
    }
}

impl ClusterCatalog for RegistryClusterCatalog {
    fn list(&self) -> Vec<ClusterEntry> {
        let mut entries = vec![ClusterEntry {
            name: ferriscd_controller::cluster_manager::IN_CLUSTER.to_owned(),
            in_cluster: true,
        }];
        entries.extend(self.clusters.names().into_iter().map(|name| ClusterEntry {
            name,
            in_cluster: false,
        }));
        entries
    }
}

/// Patches `ferriscd.io/operation` with a resource-version precondition.
pub struct KubeOperationWriter {
    client: Client,
}

impl std::fmt::Debug for KubeOperationWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KubeOperationWriter")
            .finish_non_exhaustive()
    }
}

impl KubeOperationWriter {
    /// Builds a writer over `client`.
    #[must_use]
    pub fn new(client: Client) -> Self {
        Self { client }
    }
}

impl OperationWriter for KubeOperationWriter {
    fn request<'a>(
        &'a self,
        namespace: &'a str,
        name: &'a str,
        resource_version: Option<&'a str>,
        operation: OperationRequest,
    ) -> SeamFuture<'a, ()> {
        let api: Api<Application> = Api::namespaced(self.client.clone(), namespace);
        let name = name.to_owned();
        let resource_version = resource_version.map(ToOwned::to_owned);
        Box::pin(async move {
            // The `resourceVersion` in the body is the compare-and-swap precondition (`kube 5.1`'s
            // `PatchParams` has no field for it): if the object changed between the read that
            // decided the operation was allowed and this write, the API server refuses the merge
            // patch with `409 Conflict` instead of overwriting somebody else's request.
            let mut metadata = serde_json::json!({
                "annotations": { annotations::OPERATION: operation.annotation_value() }
            });
            if let Some(version) = resource_version {
                metadata["resourceVersion"] = serde_json::Value::String(version);
            }
            let patch = serde_json::json!({ "metadata": metadata });
            match api
                .patch(&name, &PatchParams::default(), &Patch::Merge(&patch))
                .await
            {
                Ok(_) => Ok(()),
                Err(kube::Error::Api(status)) if status.code == 409 => Err(ApiError::conflict(
                    "the Application changed while the operation was being recorded; retry",
                )),
                Err(kube::Error::Api(status)) if status.code == 404 => {
                    Err(ApiError::not_found("Application", namespace, &name))
                }
                Err(err) => Err(ApiError::backend(&err)),
            }
        })
    }
}

/// Reads the live state of `status.inventory` through the shared `ClusterStateReader`.
///
/// The read is exactly a reconcile's live read — same discovery cache, same ownership
/// classification (`ferriscd.io/tracking-id`), same bounded concurrency — minus the desired set,
/// because a graph endpoint has no desired set to compare against.
pub struct KubeInventoryReader {
    clusters: Arc<ClusterManager>,
    projects: Arc<dyn ProjectSource>,
    scope: ApplicationScope,
}

impl std::fmt::Debug for KubeInventoryReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KubeInventoryReader")
            .finish_non_exhaustive()
    }
}

impl KubeInventoryReader {
    /// Wraps the shared registry.
    #[must_use]
    pub fn new(
        clusters: Arc<ClusterManager>,
        projects: Arc<dyn ProjectSource>,
        scope: ApplicationScope,
    ) -> Self {
        Self {
            clusters,
            projects,
            scope,
        }
    }
}

impl InventoryReader for KubeInventoryReader {
    fn read<'a>(
        &'a self,
        app: &'a Application,
        traversal: &'a GraphTraversal,
    ) -> SeamFuture<'a, Vec<LiveResourceState>> {
        Box::pin(async move {
            if !app
                .metadata
                .namespace
                .as_deref()
                .is_some_and(|namespace| self.scope.allows(namespace))
            {
                return Err(ApiError::forbidden(
                    "the Application namespace is not authorized",
                ));
            }
            let project = self
                .projects
                .get(&app.spec.project)
                .await
                .map_err(|err| ApiError::backend(&err))?
                .ok_or_else(|| ApiError::forbidden("the Application has no authorized project"))?;
            let policy = AppProjectPolicy::from_project(&project);
            policy.check_application(app, &self.scope).map_err(|_| {
                ApiError::forbidden("the AppProject does not permit this resource graph")
            })?;
            let entries: &[ferriscd_crd::status::InventoryEntry] = app
                .status
                .as_ref()
                .map_or(&[][..], |status| status.inventory.as_slice());
            if entries.is_empty() {
                return Ok(Vec::new());
            }
            let owner = TrackingOwner::for_application(app).ok_or_else(|| {
                ApiError::unprocessable(
                    "the Application has no metadata.namespace, so its resources cannot be verified",
                )
            })?;
            let inventory =
                inventory::from_status_entries(entries).map_err(|err| ApiError::backend(&err))?;
            let handle = self
                .clusters
                .get(app.spec.destination.cluster.trim())
                .map_err(|err| ApiError::backend(&err))?;
            let cluster = handle.name().as_str().to_owned();
            let client = match Impersonation::for_application(app)
                .map_err(|_| ApiError::forbidden("the workload identity is invalid"))?
            {
                Some(identity) => handle
                    .base_connector()
                    .client(&identity)
                    .map_err(|err| ApiError::backend(&err))?,
                None => handle.client().clone(),
            };
            let access = GraphAccess {
                client,
                policy,
                cluster,
            };
            for key in inventory.keys() {
                access.check_resource(key.namespace.as_deref(), &key.group, &key.kind)?;
            }
            let reader =
                ClusterStateReader::new(Arc::new(DynamicApiSource::new(access.client.clone())));
            // No desired set: every request is an inventory key, so `plan_fetch` is the identity.
            let requests =
                ferriscd_controller::live_state::plan_fetch(&Inventory::new(), &inventory);
            let live = reader
                .fetch_live(&requests, handle.discovery(), &[], &[], &owner)
                .await
                .map_err(|err| ApiError::backend(&err))?;
            traversal
                .cluster_access
                .set(access)
                .map_err(|_| ApiError::backend(&"graph traversal was already authorized"))?;
            Ok(live
                .into_iter()
                .map(|(key, state)| LiveResourceState {
                    ownership: state.ownership().map(ownership_label),
                    present: state.is_present(),
                    key,
                })
                .collect())
        })
    }
}

/// A stable, non-secret ownership label.
fn ownership_label(ownership: &ferriscd_engine::inventory::Ownership) -> &'static str {
    match ownership {
        ferriscd_engine::inventory::Ownership::OwnedBySelf => "OwnedBySelf",
        ferriscd_engine::inventory::Ownership::Unmanaged => "Unmanaged",
        ferriscd_engine::inventory::Ownership::OwnedByForeign(_) => "OwnedByForeign",
    }
}

/// Reads one namespace's `ReplicaSet`s or `Pod`s for the graph traversal.
///
/// This is the graph's **only** cluster read, split out so the traversal can cache it per
/// `(cluster, namespace, kind)` and so a test can count the reads without a cluster.
pub trait WorkloadNodeLister: Send + Sync + 'static {
    /// Lists every `ReplicaSet`/`Pod` in `namespace` of `cluster`, reduced to its owner references.
    fn list(
        &self,
        cluster: &str,
        traversal: &GraphTraversal,
        namespace: &str,
        kind: GraphListKind,
    ) -> SeamFuture<'_, Vec<ListedNode>>;
}

/// The kinds the graph traversal lists (never anything else: a `ConfigMap` owns no pods).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraphListKind {
    /// `apps/v1` `ReplicaSet`s (children of a `Deployment`).
    ReplicaSet,
    /// Core `Pod`s (children of a `ReplicaSet`, `StatefulSet`, or `DaemonSet`).
    Pod,
}

impl GraphListKind {
    /// The label used in the per-request cache key and in logs.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::ReplicaSet => "ReplicaSet",
            Self::Pod => "Pod",
        }
    }

    /// The listing parameters: **bounded**, so one huge namespace cannot make one HTTP request
    /// allocate an unbounded node list.
    #[must_use]
    pub fn params(self) -> ListParams {
        ListParams::default().limit(GRAPH_LIST_LIMIT)
    }
}

/// The production lister uses the identity authorized for this request's inventory.
#[derive(Debug)]
pub struct KubeNodeLister;

pub(crate) struct GraphAccess {
    client: Client,
    policy: AppProjectPolicy,
    cluster: String,
}

impl std::fmt::Debug for GraphAccess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GraphAccess").finish_non_exhaustive()
    }
}

impl GraphAccess {
    fn check_resource(
        &self,
        namespace: Option<&str>,
        group: &str,
        kind: &str,
    ) -> Result<(), ApiError> {
        let allowed = match namespace {
            Some(namespace) => {
                self.policy.allows_destination(&self.cluster, namespace)
                    && self.policy.allows_namespace_resource(group, kind)
            }
            None => self.policy.allows_cluster_resource(group, kind),
        };
        if allowed {
            Ok(())
        } else {
            Err(ApiError::forbidden(
                "the AppProject does not permit this resource graph",
            ))
        }
    }
}

impl WorkloadNodeLister for KubeNodeLister {
    fn list(
        &self,
        cluster: &str,
        traversal: &GraphTraversal,
        namespace: &str,
        kind: GraphListKind,
    ) -> SeamFuture<'_, Vec<ListedNode>> {
        let client = (|| {
            let access = traversal.cluster_access.get().ok_or_else(|| {
                ApiError::forbidden("the graph has no authorized workload identity")
            })?;
            if access.cluster != cluster.trim() {
                return Err(ApiError::forbidden("the graph cannot read another cluster"));
            }
            access.check_resource(Some(namespace), child_group(kind), kind.label())?;
            Ok(access.client.clone())
        })();
        let namespace = namespace.to_owned();
        Box::pin(async move {
            let client = client?;
            match kind {
                GraphListKind::ReplicaSet => {
                    let api: Api<ReplicaSet> = Api::namespaced(client, &namespace);
                    let listed = api
                        .list(&kind.params())
                        .await
                        .map_err(|err| ApiError::backend(&err))?;
                    Ok(listed
                        .items
                        .into_iter()
                        .map(|replica_set| {
                            ListedNode::new(replica_set.name_any(), owner_pairs(&replica_set))
                        })
                        .collect())
                }
                GraphListKind::Pod => {
                    let api: Api<Pod> = Api::namespaced(client, &namespace);
                    let listed = api
                        .list(&kind.params())
                        .await
                        .map_err(|err| ApiError::backend(&err))?;
                    Ok(listed
                        .items
                        .into_iter()
                        .map(|pod| ListedNode::new(pod.name_any(), owner_pairs(&pod)))
                        .collect())
                }
            }
        })
    }
}

/// Discovers `Deployment -> ReplicaSet -> Pod` children by `metadata.ownerReferences`.
///
/// The traversal lists each `(cluster, namespace, kind)` **once per request** through
/// [`GraphTraversal`] and matches owner references in memory, so a bundle with twenty
/// `Deployment`s costs one `ReplicaSet` list (plus one `Pod` list per `ReplicaSet`) instead of one
/// listing per workload. Each listing is `limit`ed ([`GRAPH_LIST_LIMIT`]) and the
/// request may issue at most [`MAX_GRAPH_LIST_REQUESTS`](crate::state::MAX_GRAPH_LIST_REQUESTS) of
/// them, so `/resources` is never an unbounded, sequential cluster walk.
pub struct KubeWorkloadGraphSource {
    lister: Arc<dyn WorkloadNodeLister>,
}

impl std::fmt::Debug for KubeWorkloadGraphSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KubeWorkloadGraphSource")
            .finish_non_exhaustive()
    }
}

impl KubeWorkloadGraphSource {
    /// Builds a graph source over an explicit lister (the seam the tests substitute).
    #[must_use]
    pub fn with_lister(lister: Arc<dyn WorkloadNodeLister>) -> Self {
        Self { lister }
    }
}

impl WorkloadGraphSource for KubeWorkloadGraphSource {
    fn children<'a>(
        &'a self,
        traversal: &'a GraphTraversal,
        parent: &GraphRequest<'_>,
    ) -> SeamFuture<'a, Vec<ChildNode>> {
        let cluster = parent.cluster.to_owned();
        let namespace = parent.namespace.to_owned();
        let kind = parent.kind.to_owned();
        let name = parent.name.to_owned();
        Box::pin(async move {
            // Nothing else owns pods; answering "no children" is the honest result.
            let Some(list_kind) = list_kind_for(&kind) else {
                return Ok(Vec::new());
            };
            let key = ListKey::new(&cluster, &namespace, list_kind.label());
            let Some(listed) = traversal
                .listing(key, || {
                    self.lister.list(&cluster, traversal, &namespace, list_kind)
                })
                .await?
            else {
                // The request's listing budget is spent: no children, and the handler reports the
                // graph as truncated.
                return Ok(Vec::new());
            };
            Ok(listed
                .iter()
                .filter(|node| node.owned_by(&kind, &name))
                .map(|node| ChildNode {
                    key: ResourceKey::new(
                        child_group(list_kind),
                        list_kind.label(),
                        Some(namespace.clone()),
                        node.name.clone(),
                    ),
                    cluster: cluster.clone(),
                })
                .collect())
        })
    }
}

/// The kind of listing that has to be read to find `kind`'s children.
fn list_kind_for(kind: &str) -> Option<GraphListKind> {
    match kind {
        "Deployment" => Some(GraphListKind::ReplicaSet),
        "ReplicaSet" | "StatefulSet" | "DaemonSet" => Some(GraphListKind::Pod),
        _ => None,
    }
}

/// The API group of a listed child kind.
const fn child_group(kind: GraphListKind) -> &'static str {
    match kind {
        GraphListKind::ReplicaSet => "apps",
        GraphListKind::Pod => "",
    }
}

/// The `(kind, name)` pairs of an object's `metadata.ownerReferences`.
fn owner_pairs<K: ResourceExt>(object: &K) -> Vec<(String, String)> {
    object
        .meta()
        .owner_references
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(|reference| (reference.kind.clone(), reference.name.clone()))
        .collect()
}

/// The controller's own pipeline, as the API's [`DiffSource`].
pub struct PipelineDiff {
    pipeline: Arc<dyn ferriscd_controller::SyncPipeline>,
}

impl std::fmt::Debug for PipelineDiff {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PipelineDiff").finish_non_exhaustive()
    }
}

impl PipelineDiff {
    /// Wraps the shared pipeline.
    #[must_use]
    pub fn new(pipeline: Arc<dyn ferriscd_controller::SyncPipeline>) -> Self {
        Self { pipeline }
    }
}

impl DiffSource for PipelineDiff {
    fn diff<'a>(&'a self, app: &'a Application) -> SeamFuture<'a, DiffPreview> {
        Box::pin(async move { self.pipeline.diff(app).await.map_err(diff_api_error) })
    }
}

fn diff_api_error(error: ferriscd_controller::ReconcileError) -> ApiError {
    match error.failure_class() {
        ferriscd_controller::FailureClass::Terminal => ApiError::unprocessable(error.to_string()),
        ferriscd_controller::FailureClass::Retryable => ApiError::backend(&error),
    }
}

/// Writes `ferriscd.io/refresh` so the composite watch predicate schedules a reconcile.
pub struct ApiRefreshSink {
    client: Client,
}

impl std::fmt::Debug for ApiRefreshSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiRefreshSink").finish_non_exhaustive()
    }
}

impl ApiRefreshSink {
    /// Builds a sink over `client`.
    #[must_use]
    pub fn new(client: Client) -> Self {
        Self { client }
    }
}

impl RefreshSink for ApiRefreshSink {
    fn refresh(&self, target: RefreshTarget) -> SeamFuture<'_, ()> {
        let api: Api<Application> = Api::namespaced(self.client.clone(), &target.namespace);
        Box::pin(async move {
            // The value must change on every refresh: an identical annotation leaves the composite
            // predicate's hash unchanged and the watch would swallow the request entirely.
            let patch = serde_json::json!({
                "metadata": {
                    "annotations": {
                        annotations::REFRESH: crate::webhooks::refresh_token(),
                    }
                }
            });
            api.patch(&target.name, &PatchParams::default(), &Patch::Merge(&patch))
                .await
                .map(|_| ())
                .map_err(|err| ApiError::backend(&err))
        })
    }
}

/// The production [`TokenAuthenticator`]: one `authentication.k8s.io/v1` `TokenReview` per token.
///
/// # Why a `TokenReview` and not a JWT check
///
/// FerrisCD never issues or introspects credentials itself: Kubernetes is the identity provider for
/// every workload in the cluster, and a `TokenReview` is the only way to ask *it* whether a token is
/// currently valid — including audience binding, expiry and a `ServiceAccount` that has been
/// deleted. Verifying a JWT locally would require the cluster's signing key and would keep accepting
/// a revoked identity until the token expired.
///
/// # Cost
///
/// A `TokenReview` is a create against the API server (an etcd write). This type is therefore always
/// behind [`crate::auth::IdentityCache`], which turns a polling dashboard's requests
/// into one review per identity per 30 s.
///
/// # RBAC
///
/// The control plane's `ServiceAccount` needs `create` on
/// `tokenreviews.authentication.k8s.io`; without it every review fails and every protected request
/// answers `401` (fail closed). The lesson documents the `ClusterRole`.
pub struct KubeTokenAuthenticator {
    client: Client,
    audiences: Option<Vec<String>>,
}

impl std::fmt::Debug for KubeTokenAuthenticator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KubeTokenAuthenticator")
            .finish_non_exhaustive()
    }
}

impl KubeTokenAuthenticator {
    /// Builds the validator over the controller's own client (no second connector pool).
    #[must_use]
    pub fn new(client: Client) -> Self {
        Self {
            client,
            audiences: None,
        }
    }

    /// Restricts TokenReview to the configured audiences, retaining Kubernetes defaults if empty.
    #[must_use]
    pub fn with_audiences(mut self, audiences: Vec<String>) -> Self {
        self.audiences = (!audiences.is_empty()).then_some(audiences);
        self
    }

    fn review(&self, token: &str) -> TokenReview {
        TokenReview {
            spec: TokenReviewSpec {
                token: Some(token.to_owned()),
                audiences: self.audiences.clone(),
            },
            ..TokenReview::default()
        }
    }
}

impl TokenAuthenticator for KubeTokenAuthenticator {
    fn authenticate<'a>(&'a self, token: &'a str) -> SeamFuture<'a, Option<AuthenticatedIdentity>> {
        Box::pin(async move {
            // Defence in depth: the middleware already refused an over-long credential, and this
            // guard keeps the request body bounded even if a future caller forgets.
            if token.is_empty() || token.chars().count() > MAX_BEARER_TOKEN_CHARS {
                return Ok(None);
            }
            let review = self.review(token);
            // `TokenReview` is cluster-scoped: `Api::all`, never a namespace.
            let api: Api<TokenReview> = Api::all(self.client.clone());
            let reviewed = api
                .create(&PostParams::default(), &review)
                .await
                .map_err(|err| ApiError::backend(&err))?;
            let status = reviewed.status.unwrap_or_default();
            if status.authenticated != Some(true) {
                return Ok(None);
            }
            if let Some(expected) = &self.audiences
                && !status
                    .audiences
                    .as_deref()
                    .is_some_and(|actual| actual.iter().any(|entry| expected.contains(entry)))
            {
                return Ok(None);
            }
            let Some(user) = status.user else {
                // `authenticated: true` without a user is not an identity anybody can be authorized
                // against, so it is refused rather than half-trusted.
                return Ok(None);
            };
            let Some(username) = user.username else {
                // `authenticated: true` with no user name is not an identity that can be authorized.
                return Ok(None);
            };
            if username.trim().is_empty() {
                return Ok(None);
            }
            Ok(Some(AuthenticatedIdentity::new(
                username,
                user.groups.unwrap_or_default(),
            )))
        })
    }
}

/// Why the RBAC `ConfigMap` could not be turned into a policy.
///
/// Every variant means **deny everything** (the policy fails closed). None of them quotes
/// a value from the document: the loader's job is to log *which* ConfigMap is broken, not to
/// publish the group names inside it.
#[derive(Debug, thiserror::Error)]
pub enum RbacLoadError {
    /// There is no `ferriscd-rbac-cm` in the control-plane namespace.
    #[error(
        "the RBAC ConfigMap {namespace}/{name} does not exist, so no authenticated caller is \
         authorized for anything"
    )]
    Missing {
        /// Namespace that was searched.
        namespace: String,
        /// ConfigMap name that is required.
        name: String,
    },

    /// The `ConfigMap` exists but has no `policy.yaml` entry.
    #[error(
        "the RBAC ConfigMap {namespace}/{name} has no `{key}` entry, so no authenticated caller is \
         authorized for anything"
    )]
    MissingKey {
        /// Namespace the ConfigMap lives in.
        namespace: String,
        /// ConfigMap name.
        name: String,
        /// The key that was expected.
        key: String,
    },

    /// The `ConfigMap` could not be read from the cluster.
    #[error("the RBAC ConfigMap {namespace}/{name} could not be read: {source}")]
    Read {
        /// Namespace the ConfigMap lives in.
        namespace: String,
        /// ConfigMap name.
        name: String,
        /// The API failure.
        #[source]
        source: kube::Error,
    },

    /// The document is not a valid policy.
    #[error("the RBAC ConfigMap {namespace}/{name} is not a usable policy: {source}")]
    Invalid {
        /// Namespace the ConfigMap lives in.
        namespace: String,
        /// ConfigMap name.
        name: String,
        /// Why the document was rejected.
        #[source]
        source: RbacPolicyError,
    },
}

/// Reads [`RBAC_CONFIGMAP_NAME`] from the control-plane namespace and turns it into a policy.
///
/// Deliberately **not** a per-request load: an `Application` list or a diff already costs cluster
/// reads, and an authorization decision that costs an etcd read per request would be a fine denial
/// of service against the API server. The initial snapshot is loaded at startup, and
/// [`watch_rbac_policy`] keeps the active [`RbacPolicyStore`] hot-reloaded without restarts.
#[derive(Debug, Clone)]
pub struct KubeRbacLoader {
    api: Api<ConfigMap>,
    namespace: String,
}

impl KubeRbacLoader {
    /// Builds a loader reading `namespace` (the control-plane namespace).
    #[must_use]
    pub fn new(client: Client, namespace: impl Into<String>) -> Self {
        let namespace = namespace.into();
        Self {
            api: Api::namespaced(client, &namespace),
            namespace,
        }
    }

    /// The namespace the policy is read from.
    #[must_use]
    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    /// Reads and parses the policy.
    ///
    /// # Errors
    ///
    /// [`RbacLoadError`] when the ConfigMap is missing, unreadable, missing its `policy.yaml` entry,
    /// or not a valid policy document.
    pub async fn load(&self) -> Result<RbacPolicy, RbacLoadError> {
        let config_map =
            self.api
                .get_opt(RBAC_CONFIGMAP_NAME)
                .await
                .map_err(|err| RbacLoadError::Read {
                    namespace: self.namespace.clone(),
                    name: RBAC_CONFIGMAP_NAME.to_owned(),
                    source: err,
                })?;
        let Some(config_map) = config_map else {
            return Err(RbacLoadError::Missing {
                namespace: self.namespace.clone(),
                name: RBAC_CONFIGMAP_NAME.to_owned(),
            });
        };
        let document = config_map
            .data
            .as_ref()
            .and_then(|data| data.get(RBAC_CONFIGMAP_KEY))
            .ok_or_else(|| RbacLoadError::MissingKey {
                namespace: self.namespace.clone(),
                name: RBAC_CONFIGMAP_NAME.to_owned(),
                key: RBAC_CONFIGMAP_KEY.to_owned(),
            })?;
        RbacPolicy::parse(document).map_err(|source| RbacLoadError::Invalid {
            namespace: self.namespace.clone(),
            name: RBAC_CONFIGMAP_NAME.to_owned(),
            source,
        })
    }
}

/// Loads the RBAC policy for the binary, falling back to deny-all with a loud log.
///
/// The fallback is the whole point: a missing, unreadable or malformed policy
/// must make the API authorize **nobody**, never everybody. The server keeps serving (probes and
/// webhooks are unaffected, and an operator can fix the ConfigMap and restart) instead of crashing
/// into a crash loop that hides the actual problem.
pub async fn load_rbac_policy(plane: &ControlPlane) -> RbacPolicy {
    load_initial_rbac_policy(plane).await.0
}

/// Loads the initial RBAC policy and reports whether the Kubernetes API call itself succeeded.
///
/// Returns `(policy, api_reachable)`:
/// - `Ok(_)`, `Err(Missing)`, `Err(MissingKey)`, and `Err(Invalid)` all represent an authoritative
///   answer from the API server (`api_reachable = true`), so `/readyz` can mark the RBAC gate
///   complete (failing closed to deny-all on missing/malformed policy).
/// - `Err(RbacLoadError::Read { .. })` means the API server could not be read (`api_reachable =
///   false`), so `/readyz` stays `503` until [`watch_rbac_policy`]'s first `InitDone` completes.
pub async fn load_initial_rbac_policy(plane: &ControlPlane) -> (RbacPolicy, bool) {
    let loader = KubeRbacLoader::new(plane.client().clone(), plane.namespace());
    let result = loader.load().await;
    let api_reachable = !matches!(result, Err(RbacLoadError::Read { .. }));
    if result.is_ok() {
        tracing::info!(
            configmap = %format!("{}/{}", loader.namespace(), RBAC_CONFIGMAP_NAME),
            rules = result.as_ref().map_or(0, RbacPolicy::rule_count),
            "loaded the project-scoped RBAC policy"
        );
    }
    (fallback_to_deny_all(result), api_reachable)
}

/// The binary's fail-closed fallback: a load error becomes an **empty** policy.
///
/// Split out from [`load_rbac_policy`] so the decision — the one thing that must never regress to
/// "allow everybody" — is a pure function a test can drive without a cluster.
#[must_use]
pub fn fallback_to_deny_all(result: Result<RbacPolicy, RbacLoadError>) -> RbacPolicy {
    match result {
        Ok(policy) => policy,
        Err(error) => {
            tracing::error!(
                error = %error,
                "the RBAC policy could not be loaded; every authenticated request will be refused \
                 (fail closed). Publish or fix the `{}` ConfigMap (key `{}`) — changes reload \
                 automatically without restarting",
                RBAC_CONFIGMAP_NAME,
                RBAC_CONFIGMAP_KEY,
            );
            RbacPolicy::empty()
        }
    }
}

/// Whether `state` would refuse every authenticated caller (used by the startup warnings).
///
/// Every bearer policy is affected, not just `TokenReview` — an OIDC deployment with an empty
/// RBAC policy authenticates a human and then refuses everything they ask for, which reads as a
/// broken login rather than as a missing `policy.yaml`.
#[must_use]
pub fn denies_every_authenticated_caller(state: &AppState) -> bool {
    state.auth.authenticates_bearer() && state.rbac.is_empty()
}

/// The `Secret` that carries the optional OIDC material.
///
/// Lives beside `ferriscd-rbac-cm` in the control-plane namespace and is labelled
/// `ferriscd.io/secret-type: oidc`, the same convention `ClusterManager` uses for cluster
/// credentials.
pub const OIDC_SECRET_NAME: &str = "ferriscd-oidc";

/// The label that marks a `Secret` as OIDC material.
pub const OIDC_SECRET_TYPE_KEY: &str = "ferriscd.io/secret-type";

/// The label value that marks a `Secret` as OIDC material.
pub const OIDC_SECRET_TYPE_VALUE: &str = "oidc";

/// The `Secret` key holding the optional PEM CA bundle used to trust the IdP (an internal IdP with a
/// private CA needs it; a public one does not).
pub const OIDC_CA_KEY: &str = "ca.crt";

/// Reads the optional OIDC CA bundle from `ferriscd-oidc` in the control-plane namespace.
///
/// Returns `None` when the `Secret` (or its `ca.crt` entry) is absent, which is the ordinary case for
/// a public IdP: the system roots are then used. The `Secret` must carry
/// `ferriscd.io/secret-type: oidc`; anything else in that name is ignored with a warning rather than
/// trusted as a CA. The bundle's **contents** are never logged.
pub async fn load_oidc_ca(plane: &ControlPlane) -> Option<Vec<u8>> {
    load_oidc_ca_from(plane.client().clone(), plane.namespace()).await
}

/// [`load_oidc_ca`] over an explicit client and namespace (the testable half).
pub async fn load_oidc_ca_from(client: Client, namespace: &str) -> Option<Vec<u8>> {
    let api: Api<Secret> = Api::namespaced(client, namespace);
    let secret = match api.get_opt(OIDC_SECRET_NAME).await {
        Ok(secret) => secret?,
        Err(error) => {
            tracing::warn!(
                namespace = %namespace,
                secret = OIDC_SECRET_NAME,
                error = %error,
                "the OIDC Secret could not be read; the IdP must be trusted by the system roots"
            );
            return None;
        }
    };
    let is_oidc = secret
        .metadata
        .labels
        .as_ref()
        .and_then(|labels| labels.get(OIDC_SECRET_TYPE_KEY))
        .is_some_and(|value| value == OIDC_SECRET_TYPE_VALUE);
    if !is_oidc {
        tracing::warn!(
            namespace = %namespace,
            secret = OIDC_SECRET_NAME,
            label = OIDC_SECRET_TYPE_KEY,
            "the OIDC Secret is not labelled as OIDC material; ignoring it and trusting the system \
             roots"
        );
        return None;
    }
    let ca = secret
        .data
        .as_ref()
        .and_then(|data| data.get(OIDC_CA_KEY))
        .map(|bytes| bytes.0.clone())
        .filter(|bytes| !bytes.is_empty());
    tracing::info!(
        namespace = %namespace,
        secret = OIDC_SECRET_NAME,
        ca_configured = ca.is_some(),
        "read the OIDC Secret (contents are never logged)"
    );
    ca
}

/// Watches `ferriscd-rbac-cm` in `namespace` (**strictly namespaced**, never cluster-wide —
/// fail-closed policy reload) and updates `store` live without restarting `ferriscd server`.
///
/// - Valid updates atomically swap the active [`RbacPolicy`] and increment
///   `ferriscd_rbac_reload_total{outcome="ok"}`.
/// - Malformed updates or missing `policy.yaml` keys **retain the last known-good policy** and
///   increment `ferriscd_rbac_reload_total{outcome="error"}`.
/// - Deleting `ferriscd-rbac-cm` (or omitting it from a completed watch re-list) transitions
///   immediately to [`RbacPolicy::empty`] (default-deny) and increments
///   `ferriscd_rbac_reload_total{outcome="deleted"}`.
/// - Marks `readiness.mark_rbac_loaded()` once the initial watch snapshot (`InitDone`) completes.
/// - Counts watch-stream failures on `ferriscd_rbac_watch_errors_total` (a fault that yields an
///   `Err` followed by the end of the stream is counted once).
pub async fn watch_rbac_policy(
    client: Client,
    namespace: String,
    store: RbacPolicyStore,
    readiness: ControlPlaneReadiness,
    metrics: Metrics,
    stop: CancellationToken,
) {
    let api = rbac_configmap_api(client, &namespace);
    let config = watcher::Config::default().fields(&format!("metadata.name={RBAC_CONFIGMAP_NAME}"));
    let stream = watcher::watcher(api, config).default_backoff();
    drive_rbac_watch(stream, &namespace, store, readiness, metrics, stop).await;
}

/// Builds the **strictly namespaced** `ConfigMap` API used by the live RBAC watcher.
///
/// The control-plane namespace comes from `--namespace`; this must never be a cluster-wide `Api`
/// .
fn rbac_configmap_api(client: Client, namespace: &str) -> Api<ConfigMap> {
    Api::namespaced(client, namespace)
}

/// Drives the live RBAC policy state machine over any Kubernetes `ConfigMap` watch stream.
///
/// Split out from [`watch_rbac_policy`] so every transition (`Init`/`InitApply`/`InitDone`,
/// re-list omission -> fail-closed `Deleted`, unchanged reconnect deduplication by
/// `resourceVersion`, live `Apply`/`Delete`, watch errors, and `InitDone` readiness) is unit-tested
/// deterministically without a cluster.
pub async fn drive_rbac_watch<S, E>(
    stream: S,
    namespace: &str,
    store: RbacPolicyStore,
    readiness: ControlPlaneReadiness,
    metrics: Metrics,
    stop: CancellationToken,
) where
    S: futures::Stream<Item = Result<WatcherEvent<ConfigMap>, E>>,
    E: std::fmt::Display,
{
    let mut stream = std::pin::pin!(stream);
    let mut seen_in_init = false;
    let mut listing = false;
    let mut initial_sync_done = false;
    let mut last_resource_version: Option<String> = None;
    let mut last_event_was_error = false;

    loop {
        let next = tokio::select! {
            () = stop.cancelled() => break,
            event = stream.next() => event,
        };
        let Some(event) = next else {
            tracing::warn!(
                namespace = %namespace,
                configmap = RBAC_CONFIGMAP_NAME,
                "RBAC ConfigMap watch stream ended; active policy snapshot remains in effect"
            );
            if !last_event_was_error {
                metrics.record_rbac_watch_error();
            }
            break;
        };
        last_event_was_error = false;
        match event {
            Ok(WatcherEvent::Init) => {
                seen_in_init = false;
                listing = true;
            }
            Ok(WatcherEvent::InitApply(cm)) => {
                if listing {
                    seen_in_init = true;
                }
                let rv = cm.metadata.resource_version.clone();
                if initial_sync_done && rv.is_some() && rv == last_resource_version {
                    // Routine watch reconnect / 410 re-list of the identical ConfigMap revision:
                    // skip re-parsing and do not inflate `ferriscd_rbac_reload_total`.
                    continue;
                }
                let doc = cm
                    .data
                    .as_ref()
                    .and_then(|data| data.get(RBAC_CONFIGMAP_KEY))
                    .cloned();
                let outcome = store.apply_event(RbacConfigMapEvent::Applied(doc));
                if outcome == RbacReloadOutcome::Ok {
                    last_resource_version = rv;
                }
                if initial_sync_done || outcome == RbacReloadOutcome::Error {
                    metrics.record_rbac_reload(outcome);
                }
            }
            Ok(WatcherEvent::InitDone) => {
                if std::mem::take(&mut listing) && !seen_in_init {
                    // The ConfigMap was absent from the complete list snapshot. If we had a policy
                    // loaded (e.g. ConfigMap deleted during a watch reconnect), fail closed now.
                    last_resource_version = None;
                    if !store.is_empty() {
                        let outcome = store.apply_event(RbacConfigMapEvent::Deleted);
                        metrics.record_rbac_reload(outcome);
                    }
                }
                initial_sync_done = true;
                readiness.mark_rbac_loaded();
            }
            Ok(WatcherEvent::Apply(cm)) => {
                let rv = cm.metadata.resource_version.clone();
                if rv.is_some() && rv == last_resource_version {
                    continue;
                }
                let doc = cm
                    .data
                    .as_ref()
                    .and_then(|data| data.get(RBAC_CONFIGMAP_KEY))
                    .cloned();
                let outcome = store.apply_event(RbacConfigMapEvent::Applied(doc));
                if outcome == RbacReloadOutcome::Ok {
                    last_resource_version = rv;
                }
                metrics.record_rbac_reload(outcome);
            }
            Ok(WatcherEvent::Delete(_)) => {
                last_resource_version = None;
                let outcome = store.apply_event(RbacConfigMapEvent::Deleted);
                metrics.record_rbac_reload(outcome);
            }
            Err(error) => {
                tracing::warn!(
                    namespace = %namespace,
                    configmap = RBAC_CONFIGMAP_NAME,
                    error = %error,
                    "RBAC ConfigMap watch error; retrying with backoff while retaining active policy"
                );
                metrics.record_rbac_watch_error();
                last_event_was_error = true;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use k8s_openapi::apimachinery::pkg::apis::meta::v1::{ObjectMeta, OwnerReference};

    use super::*;
    use crate::state::MAX_GRAPH_LIST_REQUESTS;

    #[test]
    fn diff_errors_distinguish_invalid_input_from_retryable_backend_failures() {
        use ferriscd_controller::ReconcileError;
        use ferriscd_engine::repo::RepoError;

        let invalid = ReconcileError::Invalid {
            message: "invalid manifest".to_owned(),
        };
        let retryable = ReconcileError::Repo(RepoError::TaskCancelled {
            message: "repo worker cancelled".to_owned(),
        });
        assert_eq!(diff_api_error(invalid).status().as_u16(), 422);
        assert_eq!(diff_api_error(retryable).status().as_u16(), 502);
    }

    #[tokio::test]
    async fn token_review_requires_a_configured_audience_on_the_wire_and_in_the_result() {
        let service = tower::service_fn(
            |request: axum::http::Request<kube::client::Body>| async move {
                let body = axum::body::Body::new(request.into_body());
                let bytes = axum::body::to_bytes(body, 4096)
                    .await
                    .expect("request body");
                let review: TokenReview =
                    serde_json::from_slice(&bytes).expect("TokenReview request");
                assert_eq!(review.spec.audiences, Some(vec!["ferriscd".to_owned()]));
                let audiences = if review.spec.token.as_deref() == Some("matching") {
                    "ferriscd"
                } else {
                    "kubernetes"
                };
                let reply = serde_json::json!({
                    "apiVersion": "authentication.k8s.io/v1", "kind": "TokenReview",
                    "spec": {},
                    "status": {
                        "authenticated": true, "audiences": [audiences], "user": {"username": "alice"}
                    }
                });
                Ok::<_, std::convert::Infallible>(axum::http::Response::new(
                    kube::client::Body::from(serde_json::to_vec(&reply).expect("response JSON")),
                ))
            },
        );
        let authenticator = KubeTokenAuthenticator::new(Client::new(service, "default"))
            .with_audiences(vec!["ferriscd".to_owned()]);
        assert!(
            authenticator
                .authenticate("matching")
                .await
                .expect("accepted")
                .is_some()
        );
        assert!(
            authenticator
                .authenticate("other")
                .await
                .expect("rejected")
                .is_none()
        );
    }

    #[tokio::test]
    async fn tenant_graph_uses_one_impersonated_client_for_get_and_child_lists() {
        use ferriscd_controller::discovery::{DiscoveryFuture, DiscoverySnapshot, DiscoverySource};
        use ferriscd_controller::impersonation::ImpersonationPool;
        use ferriscd_controller::{
            ClusterHandle, ClusterName, ClusterOptions, DiscoveryCache, KubeClusterBuilder,
            ReconcileError,
        };
        use ferriscd_engine::policy::ApplicationNamespaces;
        use kube::discovery::{ApiCapabilities, ApiResource, Scope};
        use serde_json::json;

        struct Discovery;
        impl DiscoverySource for Discovery {
            fn fetch(&self) -> DiscoveryFuture<'_> {
                Box::pin(async {
                    Ok(DiscoverySnapshot::new("v1.35.0").with_resource(
                        ApiResource::erase::<k8s_openapi::api::apps::v1::Deployment>(&()),
                        ApiCapabilities {
                            scope: Scope::Namespaced,
                            subresources: Vec::new(),
                            operations: vec!["get".to_owned()],
                        },
                    ))
                })
            }
        }
        struct Projects(AppProject);
        impl ProjectSource for Projects {
            fn get<'a>(
                &'a self,
                _name: &'a str,
            ) -> futures::future::BoxFuture<'a, Result<Option<AppProject>, ReconcileError>>
            {
                Box::pin(async { Ok(Some(self.0.clone())) })
            }
        }
        let project = serde_json::from_value(json!({
            "apiVersion": "ferriscd.io/v1alpha1", "kind": "AppProject",
            "metadata": {"name": "payments"},
            "spec": {
                "sourceRepos": ["*"], "sourceNamespaces": ["team-a"],
                "allowedServiceAccounts": ["payments/deployer"],
                "destinations": [{"cluster": "in-cluster", "namespace": "payments"}]
            }
        }))
        .expect("project JSON");
        let mut app: Application = serde_json::from_value(json!({
            "apiVersion": "ferriscd.io/v1alpha1", "kind": "Application",
            "metadata": {"name": "workload", "namespace": "team-a"},
            "spec": {
                "project": "payments", "serviceAccountName": "deployer",
                "source": {"git": {"repoURL": "https://example.com/repo", "path": "."}},
                "destination": {"cluster": "in-cluster", "namespace": "payments"}
            }
        }))
        .expect("application JSON");
        app.status = Some(ferriscd_crd::status::ApplicationStatus {
            inventory: vec![ferriscd_crd::status::InventoryEntry::new(
                "apps/Deployment/payments/workload",
                "apps/v1",
            )],
            ..Default::default()
        });

        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("local mock");
        let address = listener.local_addr().expect("mock address");
        let (requests, mut received) = tokio::sync::mpsc::unbounded_channel();
        let router = axum::Router::new().fallback(
            move |headers: axum::http::HeaderMap, uri: axum::http::Uri| {
                let path = uri.path().to_owned();
                requests
                    .send((path.clone(), headers.get("impersonate-user").cloned()))
                    .expect("test consumer");
                async move {
                    axum::Json(match path.as_str() {
                        "/apis/apps/v1/namespaces/payments/deployments/workload" => json!({
                            "apiVersion": "apps/v1", "kind": "Deployment",
                            "metadata": {"name": "workload", "namespace": "payments"}
                        }),
                        "/apis/apps/v1/namespaces/payments/replicasets" => json!({
                            "apiVersion": "apps/v1", "kind": "ReplicaSetList",
                            "metadata": {}, "items": []
                        }),
                        "/api/v1/namespaces/payments/pods" => json!({
                            "apiVersion": "v1", "kind": "PodList", "metadata": {}, "items": []
                        }),
                        _ => panic!("unexpected Kubernetes request: {path}"),
                    })
                }
            },
        );
        let server = tokio::spawn(async move { axum::serve(listener, router).await });
        let config = kube::Config::new(format!("http://{address}").parse().expect("server URI"));
        ferriscd_controller::impersonation::ensure_crypto_provider();
        let client = Client::try_from(config.clone()).expect("Kubernetes client");
        let pool = Arc::new(ImpersonationPool::new(&config).expect("impersonation pool"));
        let in_cluster = Arc::new(ClusterHandle::new(
            ClusterName::in_cluster(),
            client,
            DiscoveryCache::with_source(Arc::new(Discovery), Duration::from_secs(30)),
            pool,
        ));
        let options = ClusterOptions::default();
        let clusters = Arc::new(ClusterManager::new(
            in_cluster,
            "ferriscd-system",
            options,
            Arc::new(KubeClusterBuilder::new(options)),
        ));
        let reader = KubeInventoryReader::new(
            clusters,
            Arc::new(Projects(project)),
            ApplicationScope::new("ferriscd-system", ApplicationNamespaces::All),
        );
        let traversal = GraphTraversal::new();
        assert!(
            reader
                .read(&app, &traversal)
                .await
                .expect("authorized live read")[0]
                .present
        );
        for kind in [GraphListKind::ReplicaSet, GraphListKind::Pod] {
            KubeNodeLister
                .list("in-cluster", &traversal, "payments", kind)
                .await
                .expect("authorized child list");
        }
        for expected in ["deployments/workload", "replicasets", "pods"] {
            let (path, user) = received.try_recv().expect("Kubernetes request");
            assert!(path.ends_with(expected), "{path}");
            assert_eq!(
                user.expect("impersonation header"),
                "system:serviceaccount:payments:deployer"
            );
        }
        app.spec.service_account_name = None;
        let err = reader
            .read(&app, &GraphTraversal::new())
            .await
            .expect_err("tenant needs an identity");
        assert_eq!(err.status(), axum::http::StatusCode::FORBIDDEN);
        app.spec.service_account_name = Some("deployer".to_owned());
        app.spec.destination.namespace = "other".to_owned();
        let err = reader
            .read(&app, &GraphTraversal::new())
            .await
            .expect_err("destination is forbidden");
        assert_eq!(err.status(), axum::http::StatusCode::FORBIDDEN);
        assert!(
            received.try_recv().is_err(),
            "denied graphs must not contact Kubernetes"
        );
        server.abort();
    }

    fn owner(kind: &str, name: &str) -> OwnerReference {
        OwnerReference {
            api_version: "apps/v1".to_owned(),
            kind: kind.to_owned(),
            name: name.to_owned(),
            uid: "uid".to_owned(),
            ..OwnerReference::default()
        }
    }

    fn replica_set(name: &str, owner_kind: &str, owner_name: &str) -> ReplicaSet {
        ReplicaSet {
            metadata: ObjectMeta {
                name: Some(name.to_owned()),
                owner_references: Some(vec![owner(owner_kind, owner_name)]),
                ..ObjectMeta::default()
            },
            ..ReplicaSet::default()
        }
    }

    fn pod(name: &str, replica_set: &str) -> Pod {
        Pod {
            metadata: ObjectMeta {
                name: Some(name.to_owned()),
                owner_references: Some(vec![owner("ReplicaSet", replica_set)]),
                ..ObjectMeta::default()
            },
            ..Pod::default()
        }
    }

    /// The "the RBAC policy is empty, everybody will be refused" startup warning covers
    /// every policy that authenticates a bearer credential — not just `TokenReview` — because an OIDC
    /// deployment with no rules authenticates a human and then refuses everything they ask for.
    #[test]
    fn every_bearer_policy_is_named_by_the_empty_rbac_warning() {
        use crate::auth::AuthPolicy;
        use crate::state::ServingReadiness;

        let empty = crate::tests_support::state(Arc::new(ServingReadiness));
        for policy in [
            AuthPolicy::TokenReview,
            AuthPolicy::Oidc,
            AuthPolicy::TokenReviewOrOidc,
        ] {
            let state = empty.clone().with_auth(policy);
            assert!(
                denies_every_authenticated_caller(&state),
                "{policy:?} with an empty policy authorizes nobody"
            );
        }
        for policy in [AuthPolicy::PassThrough, AuthPolicy::DenyAll] {
            let state = empty.clone().with_auth(policy);
            assert!(
                !denies_every_authenticated_caller(&state),
                "{policy:?} does not authenticate anybody, so the warning would be noise"
            );
        }

        // A loaded rule silences it for every policy.
        let rules = Arc::new(
            RbacPolicy::parse(
                r#"
rules:
  - subject: {kind: group, name: "oidc:payments-team"}
    project: payments
    actions: [get]
"#,
            )
            .expect("the documented policy parses"),
        );
        for auth in [
            AuthPolicy::TokenReview,
            AuthPolicy::Oidc,
            AuthPolicy::TokenReviewOrOidc,
        ] {
            let state = empty.clone().with_auth(auth).with_rbac(rules.clone());
            assert!(!denies_every_authenticated_caller(&state), "{auth:?}");
        }
    }

    #[tokio::test]
    async fn rbac_configmap_watch_is_namespaced_and_never_cluster_wide()
    -> Result<(), Box<dyn std::error::Error>> {
        ferriscd_controller::impersonation::ensure_crypto_provider();
        let config = kube::Config::new("https://127.0.0.1:1".parse()?);
        let client = Client::try_from(config)?;

        let default = rbac_configmap_api(client.clone(), "ferriscd-system");
        assert_eq!(
            default.namespace(),
            Some("ferriscd-system"),
            "the RBAC watch must be scoped to the control-plane namespace"
        );

        let custom = rbac_configmap_api(client, "custom-plane");
        assert_eq!(
            custom.namespace(),
            Some("custom-plane"),
            "the RBAC watch must follow --namespace"
        );
        Ok(())
    }

    #[test]
    fn an_owner_reference_match_requires_kind_and_name() {
        let listed = ListedNode::new(
            "api-abc",
            owner_pairs(&replica_set("api-abc", "Deployment", "api")),
        );
        assert!(listed.owned_by("Deployment", "api"));
        assert!(!listed.owned_by("Deployment", "api-2"));
        assert!(!listed.owned_by("StatefulSet", "api"));
        // A child with no owner references is owned by nothing.
        let orphan = ListedNode::new("loose", owner_pairs(&ReplicaSet::default()));
        assert!(orphan.owners.is_empty());
        assert!(!orphan.owned_by("Deployment", "api"));
    }

    #[test]
    fn ownership_labels_are_stable_and_never_carry_the_foreign_id() {
        assert_eq!(
            ownership_label(&ferriscd_engine::inventory::Ownership::OwnedBySelf),
            "OwnedBySelf"
        );
        assert_eq!(
            ownership_label(&ferriscd_engine::inventory::Ownership::Unmanaged),
            "Unmanaged"
        );
        let foreign = ferriscd_engine::inventory::Ownership::OwnedByForeign(
            "other/app:apps/Deployment/ns/x".to_owned(),
        );
        assert_eq!(ownership_label(&foreign), "OwnedByForeign");
    }

    #[test]
    fn every_listing_is_bounded() {
        for kind in [GraphListKind::ReplicaSet, GraphListKind::Pod] {
            assert_eq!(
                kind.params().limit,
                Some(GRAPH_LIST_LIMIT),
                "a namespace with 10 000 {}s must not produce an unbounded list",
                kind.label()
            );
        }
        assert_eq!(list_kind_for("Deployment"), Some(GraphListKind::ReplicaSet));
        assert_eq!(list_kind_for("StatefulSet"), Some(GraphListKind::Pod));
        assert_eq!(list_kind_for("DaemonSet"), Some(GraphListKind::Pod));
        assert_eq!(list_kind_for("ReplicaSet"), Some(GraphListKind::Pod));
        assert_eq!(list_kind_for("ConfigMap"), None);
        assert_eq!(list_kind_for("Pod"), None);
        assert_eq!(child_group(GraphListKind::ReplicaSet), "apps");
        assert_eq!(child_group(GraphListKind::Pod), "");
    }

    #[tokio::test]
    async fn production_graph_never_lists_without_authorized_traversal() {
        let graph = KubeWorkloadGraphSource::with_lister(Arc::new(KubeNodeLister));
        let error = graph
            .children(
                &GraphTraversal::new(),
                &graph_request("in-cluster", "payments", "Deployment", "api"),
            )
            .await
            .expect_err("a missing workload identity must fail closed");
        assert_eq!(error.status(), axum::http::StatusCode::FORBIDDEN);
    }

    // -----------------------------------------------------------------------
    // The events timeline
    // -----------------------------------------------------------------------

    fn app_with_uid(uid: Option<&str>) -> Application {
        let spec: ferriscd_crd::ApplicationSpec = serde_json::from_value(serde_json::json!({
            "project": "payments",
            "source": {"git": {"repoURL": "https://example.com/r.git", "path": "deploy"}},
            "destination": {"cluster": "in-cluster", "namespace": "payments"},
        }))
        .expect("a valid ApplicationSpec");
        let mut app = Application::new("payments-api", spec);
        app.metadata.namespace = Some("ferriscd-system".to_owned());
        app.metadata.uid = uid.map(ToOwned::to_owned);
        app
    }

    /// Without a `metadata.uid` there is no scoped query at all — and in particular no
    /// namespace-wide fallback, which would hand one tenant every event in the namespace.
    #[test]
    fn the_event_selector_requires_a_uid_and_never_widens() {
        assert_eq!(
            regarding_uid_selector(&app_with_uid(Some("0f6d1c9a-2a91-4c8e-9b6c-1d2e3f4a5b6c"))),
            Some("regarding.uid=0f6d1c9a-2a91-4c8e-9b6c-1d2e3f4a5b6c".to_owned())
        );
        for uid in [None, Some(""), Some("   ")] {
            assert_eq!(
                regarding_uid_selector(&app_with_uid(uid)),
                None,
                "a uid of {uid:?} must not produce a query"
            );
        }
        // A uid carrying field-selector syntax must never append a second selector term.
        assert_eq!(
            regarding_uid_selector(&app_with_uid(Some("x,reason=SyncFailed"))),
            None
        );
        assert_eq!(regarding_uid_selector(&app_with_uid(Some("x=y"))), None);
        assert_eq!(
            regarding_uid_selector(&app_with_uid(Some("a b"))),
            None,
            "whitespace is selector-significant too"
        );
    }

    #[test]
    fn only_a_non_empty_continue_token_requests_another_page() {
        let page = |token: Option<&str>| -> kube::core::ObjectList<Event> {
            serde_json::from_value(serde_json::json!({
                "metadata": { "continue": token },
                "items": [],
            }))
            .expect("a valid list")
        };
        assert_eq!(continues_with(&page(Some("next"))), Some("next".to_owned()));
        assert_eq!(continues_with(&page(Some(""))), None);
        assert_eq!(continues_with(&page(None)), None);
    }

    #[tokio::test]
    async fn event_pages_merge_and_stop_at_the_bounded_page_count() {
        use std::collections::VecDeque;

        let page = |name: &str, next: Option<&str>| -> kube::core::ObjectList<Event> {
            serde_json::from_value(serde_json::json!({
                "metadata": { "continue": next },
                "items": [{ "metadata": { "name": name } }],
            }))
            .expect("a valid list")
        };

        let pages = Arc::new(Mutex::new(VecDeque::from(vec![
            page("one", Some("two")),
            page("two", None),
        ])));
        let mut calls = 0;
        let mut tokens = Vec::new();
        let merged = collect_event_pages(|token| {
            calls += 1;
            tokens.push(token.clone());
            let pages = Arc::clone(&pages);
            async move {
                pages
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .pop_front()
                    .ok_or_else(|| ApiError::backend(&std::io::Error::other("exhausted")))
            }
        })
        .await
        .expect("both pages merge");
        assert_eq!(calls, 2);
        assert_eq!(merged.len(), 2);
        assert_eq!(tokens, vec![None, Some("two".to_owned())]);

        // Always-continuing pages stop at the budget instead of looping forever.
        let endless = Arc::new(Mutex::new(VecDeque::from(
            (0..10)
                .map(|_index| page("row", Some("more")))
                .collect::<Vec<_>>(),
        )));
        let mut calls = 0;
        let merged = collect_event_pages(|_| {
            calls += 1;
            let endless = Arc::clone(&endless);
            async move {
                endless
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .pop_front()
                    .ok_or_else(|| ApiError::backend(&std::io::Error::other("exhausted")))
            }
        })
        .await
        .expect("bounded pagination");
        assert_eq!(calls, EVENT_LIST_MAX_PAGES);
        assert_eq!(merged.len(), EVENT_LIST_MAX_PAGES);
    }

    #[test]
    fn a_series_event_sorts_by_last_observed_time_and_carries_it() {
        let page = event_page(vec![
            kube_event(serde_json::json!({
                "metadata": {"name": "stale"},
                "type": "Normal",
                "reason": "SyncSucceeded",
                "deprecatedLastTimestamp": "2027-01-15T09:00:00Z",
            })),
            kube_event(serde_json::json!({
                "metadata": {"name": "still-firing"},
                "type": "Warning",
                "reason": "SyncFailed",
                "eventTime": "2027-01-15T09:30:00.000000Z",
                "series": {
                    "count": 50,
                    "lastObservedTime": "2027-01-15T12:00:00.000000Z"
                },
            })),
        ]);
        assert_eq!(page[0].name, "still-firing");
        assert_eq!(page[0].count, 50);
        assert_eq!(
            page[0].last_observed_at.as_deref(),
            Some("2027-01-15T12:00:00.000000Z")
        );
        assert_eq!(
            page[0].first_observed_at.as_deref(),
            Some("2027-01-15T09:30:00.000000Z")
        );
    }

    #[tokio::test]
    async fn the_event_api_is_namespaced_and_never_cluster_wide()
    -> Result<(), Box<dyn std::error::Error>> {
        ferriscd_controller::impersonation::ensure_crypto_provider();
        let config = kube::Config::new("https://127.0.0.1:1".parse()?);
        let client = Client::try_from(config)?;
        assert_eq!(event_api(client, "team-a").namespace(), Some("team-a"));
        Ok(())
    }

    fn kube_event(spec: serde_json::Value) -> Event {
        serde_json::from_value(spec).expect("a valid events.k8s.io/v1 Event")
    }

    /// The timeline is ordered newest-first across both the `events.k8s.io/v1` `eventTime` and the
    /// core/v1 compatibility timestamps, and it maps every field the UI renders.
    #[test]
    fn events_are_ordered_newest_first_and_mapped() {
        let page = event_page(vec![
            kube_event(serde_json::json!({
                "metadata": {"name": "old"},
                "type": "Normal",
                "reason": "SyncSucceeded",
                "note": "applied 15 resources",
                "action": "Sync",
                "reportingController": "ferriscd.io/controller",
                "deprecatedFirstTimestamp": "2027-01-15T09:00:00Z",
                "deprecatedLastTimestamp": "2027-01-15T09:00:00Z",
            })),
            kube_event(serde_json::json!({
                "metadata": {"name": "newest"},
                "type": "Warning",
                "reason": "SyncFailed",
                "note": "apply failed",
                "deprecatedCount": 4,
                "eventTime": "2027-01-15T11:00:00.000000Z",
            })),
            kube_event(serde_json::json!({
                "metadata": {"name": "middle"},
                "type": "Normal",
                "reason": "ResourcePruned",
                "note": "pruned 1 resource",
                "deprecatedLastTimestamp": "2027-01-15T10:00:00Z",
            })),
        ]);
        let names: Vec<&str> = page.iter().map(|event| event.name.as_str()).collect();
        assert_eq!(names, vec!["newest", "middle", "old"]);
        assert_eq!(page[0].event_type, "Warning");
        assert_eq!(page[0].count, 4, "deprecatedCount is the recurrence count");
        assert_eq!(page[1].count, 1, "a singleton event counts once");
        assert_eq!(
            page[2].reporting_component.as_deref(),
            Some("ferriscd.io/controller")
        );
        assert_eq!(
            page[2].last_observed_at.as_deref(),
            Some("2027-01-15T09:00:00Z")
        );
        // The note is carried verbatim: redaction belongs to the API layer, for every source.
        assert_eq!(page[0].note, "apply failed");
    }

    /// A series count comes from `series.count` when the emitter wrote one.
    #[test]
    fn a_series_event_reports_its_count() {
        let page = event_page(vec![kube_event(serde_json::json!({
            "metadata": {"name": "series"},
            "type": "Warning",
            "reason": "SyncFailed",
            "series": {"count": 9, "lastObservedTime": "2027-01-15T11:00:00.000000Z"},
            "deprecatedCount": 1,
        }))]);
        assert_eq!(page[0].count, 9);
        assert_eq!(page[0].event_type, "Warning");
    }

    // -----------------------------------------------------------------------
    // The SSE snapshot feed
    // -----------------------------------------------------------------------

    /// An `ApplicationSource` that counts its reads, so the feed's behaviour is observable.
    #[derive(Debug, Default)]
    struct CountingApplications {
        reads: AtomicUsize,
    }

    impl CountingApplications {
        fn reads(&self) -> usize {
            self.reads.load(Ordering::SeqCst)
        }
    }

    impl ApplicationSource for CountingApplications {
        fn list(&self) -> SeamFuture<'_, Vec<Application>> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(vec![app_with_uid(Some("uid"))]) })
        }

        fn get(&self, _namespace: &str, _name: &str) -> SeamFuture<'_, Option<Application>> {
            Box::pin(async { Ok(None) })
        }
    }

    /// **Cleanup on disconnect:** after the last subscriber goes away the shared refresher stops
    /// reading, and a later subscriber starts a fresh loop (never the closed channel).
    #[tokio::test(start_paused = true)]
    async fn the_sse_feed_stops_after_the_last_drop_and_restarts_fresh() {
        let source = Arc::new(CountingApplications::default());
        let feed = PollingApplicationSnapshot::new(source.clone(), Duration::from_secs(2));
        assert_eq!(feed.interval(), Duration::from_secs(2));

        let mut stream = feed.subscribe();
        assert!(stream.next().await.is_some(), "the first snapshot");
        assert_eq!(source.reads(), 1);

        drop(stream);
        tokio::time::advance(Duration::from_secs(30)).await;
        assert_eq!(
            source.reads(),
            1,
            "a dropped connection must stop the reads: nothing keeps running for a gone client"
        );

        // A subscriber arriving after teardown must get a fresh snapshot, not a dead channel.
        let mut restarted = feed.subscribe();
        assert!(restarted.next().await.is_some(), "a restarted feed");
        assert_eq!(
            source.reads(),
            2,
            "the new subscriber starts a new refresher"
        );
    }

    /// Two dashboard connections cost **one** scoped list per interval: the refresher is shared.
    #[tokio::test(start_paused = true)]
    async fn the_sse_feed_shares_one_cluster_read_across_subscribers() {
        let source = Arc::new(CountingApplications::default());
        let feed = PollingApplicationSnapshot::new(source.clone(), Duration::from_secs(2));

        let mut first = feed.subscribe();
        let mut second = feed.subscribe();
        assert!(
            first.next().await.is_some(),
            "the first subscriber's snapshot"
        );
        assert!(
            second.next().await.is_some(),
            "the second sees the same snapshot"
        );
        assert_eq!(
            source.reads(),
            1,
            "one refresher, not one list per connection"
        );

        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(first.next().await.is_some());
        assert!(second.next().await.is_some());
        assert_eq!(source.reads(), 2, "the next tick is shared too");
    }

    /// Records every listing it is asked for, so the graph's cost is asserted, not assumed.
    #[derive(Debug, Default)]
    struct CountingLister {
        replica_sets: Vec<ReplicaSet>,
        pods: Vec<Pod>,
        asked: Mutex<Vec<(String, String, &'static str)>>,
    }

    impl CountingLister {
        fn asked(&self) -> Vec<(String, String, &'static str)> {
            self.asked.lock().expect("test state").clone()
        }
    }

    impl WorkloadNodeLister for CountingLister {
        fn list(
            &self,
            cluster: &str,
            _traversal: &GraphTraversal,
            namespace: &str,
            kind: GraphListKind,
        ) -> SeamFuture<'_, Vec<ListedNode>> {
            self.asked.lock().expect("test state").push((
                cluster.to_owned(),
                namespace.to_owned(),
                kind.label(),
            ));
            let listed = match kind {
                GraphListKind::ReplicaSet => self
                    .replica_sets
                    .iter()
                    .map(|object| ListedNode::new(object.name_any(), owner_pairs(object)))
                    .collect(),
                GraphListKind::Pod => self
                    .pods
                    .iter()
                    .map(|object| ListedNode::new(object.name_any(), owner_pairs(object)))
                    .collect(),
            };
            Box::pin(async move { Ok(listed) })
        }
    }

    fn graph_request<'a>(
        cluster: &'a str,
        namespace: &'a str,
        kind: &'a str,
        name: &'a str,
    ) -> GraphRequest<'a> {
        GraphRequest {
            cluster,
            namespace,
            kind,
            name,
        }
    }

    /// **Verification:** several workloads in one namespace cost **one**
    /// `ReplicaSet` list per request, and the pods of several `ReplicaSet`s cost **one** `Pod` list —
    /// the listing is cached per `(cluster, namespace, kind)` and owner references are matched in
    /// memory. A pre-fix implementation issued one list per workload (4 lists where this asserts 2).
    #[tokio::test]
    async fn several_deployments_cost_one_list_per_kind_and_namespace() {
        let lister = Arc::new(CountingLister {
            replica_sets: vec![
                replica_set("api-abc", "Deployment", "api"),
                replica_set("api-def", "Deployment", "api"),
                replica_set("worker-xyz", "Deployment", "worker"),
                replica_set("cron-1", "Deployment", "cron"),
                // A foreign ReplicaSet nobody in this request owns: listed, never returned.
                replica_set("other-1", "Deployment", "someone-else"),
            ],
            pods: vec![
                pod("api-abc-1", "api-abc"),
                pod("api-def-1", "api-def"),
                pod("worker-xyz-1", "worker-xyz"),
            ],
            asked: Mutex::default(),
        });
        let source = KubeWorkloadGraphSource::with_lister(lister.clone());
        let traversal = GraphTraversal::new();

        let mut children = Vec::new();
        for name in ["api", "worker", "cron"] {
            children.push(
                source
                    .children(
                        &traversal,
                        &graph_request("in-cluster", "payments", "Deployment", name),
                    )
                    .await
                    .expect("the deployment's children"),
            );
        }
        assert_eq!(
            lister.asked(),
            vec![("in-cluster".to_owned(), "payments".to_owned(), "ReplicaSet")],
            "three Deployments in one namespace must cost exactly one listing"
        );
        assert_eq!(
            children[0]
                .iter()
                .map(|child| child.key.canonical())
                .collect::<Vec<_>>(),
            vec![
                "apps/ReplicaSet/payments/api-abc".to_owned(),
                "apps/ReplicaSet/payments/api-def".to_owned(),
            ],
            "owner references are matched in memory, per parent"
        );
        assert_eq!(children[1].len(), 1);
        assert_eq!(children[2].len(), 1);
        assert!(
            children
                .iter()
                .flatten()
                .all(|child| child.key.name != "other-1"),
            "a ReplicaSet of another Deployment is never a child"
        );

        // The pod level: two different ReplicaSets, still one `Pod` listing.
        for replica_set_name in ["api-abc", "api-def"] {
            let pods = source
                .children(
                    &traversal,
                    &graph_request("in-cluster", "payments", "ReplicaSet", replica_set_name),
                )
                .await
                .expect("the replica set's pods");
            assert_eq!(pods.len(), 1, "{replica_set_name}");
            assert_eq!(pods[0].key.canonical(), {
                format!("/Pod/payments/{replica_set_name}-1")
            });
        }
        assert_eq!(
            lister.asked(),
            vec![
                ("in-cluster".to_owned(), "payments".to_owned(), "ReplicaSet"),
                ("in-cluster".to_owned(), "payments".to_owned(), "Pod"),
            ],
            "the whole two-level traversal costs two listings"
        );
        assert_eq!(traversal.listings_issued(), 2);
        assert!(!traversal.is_exhausted());

        // A second namespace is a second listing (a cache shared across namespaces would be wrong).
        source
            .children(
                &traversal,
                &graph_request("in-cluster", "billing", "Deployment", "api"),
            )
            .await
            .expect("another namespace");
        assert_eq!(traversal.listings_issued(), 3);

        // A kind that owns no pods never reaches the cluster at all.
        let before = lister.asked().len();
        let none = source
            .children(
                &traversal,
                &graph_request("in-cluster", "payments", "ConfigMap", "settings"),
            )
            .await
            .expect("no children");
        assert!(none.is_empty());
        assert_eq!(lister.asked().len(), before, "a ConfigMap lists nothing");
    }

    /// The request-wide listing budget is a hard ceiling — a
    /// pathological application stops reading the cluster instead of walking it forever, and the
    /// traversal reports that it did.
    #[tokio::test]
    async fn the_traversal_stops_at_the_listing_budget() {
        let lister = Arc::new(CountingLister::default());
        let source = KubeWorkloadGraphSource::with_lister(lister.clone());
        let traversal = GraphTraversal::new();

        for index in 0..MAX_GRAPH_LIST_REQUESTS + 5 {
            let namespace = format!("namespace-{index}");
            let children = source
                .children(
                    &traversal,
                    &graph_request("in-cluster", &namespace, "Deployment", "api"),
                )
                .await
                .expect("an exhausted traversal is not an error");
            assert!(children.is_empty());
        }
        assert_eq!(
            lister.asked().len(),
            MAX_GRAPH_LIST_REQUESTS,
            "the cluster is never read beyond the budget"
        );
        assert!(traversal.is_exhausted());
    }

    fn rbac_configmap(rv: Option<&str>, policy_yaml: Option<&str>) -> ConfigMap {
        let data = policy_yaml.map(|doc| {
            std::collections::BTreeMap::from([(RBAC_CONFIGMAP_KEY.to_owned(), doc.to_owned())])
        });
        ConfigMap {
            metadata: ObjectMeta {
                name: Some(RBAC_CONFIGMAP_NAME.to_owned()),
                namespace: Some("ferriscd-system".to_owned()),
                resource_version: rv.map(ToOwned::to_owned),
                ..ObjectMeta::default()
            },
            data,
            ..ConfigMap::default()
        }
    }

    fn rbac_watch_error_count(metrics: &Metrics) -> u64 {
        let encoded = metrics.encode().expect("metrics encode");
        let prefix = "ferriscd_rbac_watch_errors_total ";
        encoded
            .lines()
            .find_map(|line| line.strip_prefix(prefix))
            .and_then(|value| value.trim().parse::<u64>().ok())
            .expect("rbac watch error series must be registered")
    }

    fn rbac_reload_count(metrics: &Metrics, outcome: &str) -> u64 {
        let encoded = metrics.encode().expect("metrics encode");
        let prefix = format!(r#"ferriscd_rbac_reload_total{{outcome="{outcome}"}} "#);
        encoded
            .lines()
            .find_map(|line| line.strip_prefix(&prefix))
            .and_then(|value| value.trim().parse::<u64>().ok())
            .expect("rbac reload series must be pre-registered")
    }

    /// `drive_rbac_watch` marks the RBAC readiness gate on `InitDone`, activates the
    /// initial policy, and suppresses the startup `ok` counter increment so routine boot is not
    /// miscounted as a live reload.
    #[tokio::test]
    async fn drive_rbac_watch_marks_readiness_on_init_done_and_suppresses_startup_ok_metric() {
        let (tx, mut rx) =
            tokio::sync::mpsc::unbounded_channel::<Result<WatcherEvent<ConfigMap>, &'static str>>();
        let stream = futures::stream::poll_fn(move |cx| rx.poll_recv(cx));
        let store = RbacPolicyStore::empty();
        let readiness = ControlPlaneReadiness::new();
        readiness.mark_controllers_ready();
        readiness.mark_clusters_seeded();
        let metrics = Metrics::with_fixed_series();
        let stop = CancellationToken::new();

        let task = tokio::spawn(drive_rbac_watch(
            stream,
            "ferriscd-system",
            store.clone(),
            readiness.clone(),
            metrics.clone(),
            stop.clone(),
        ));

        let policy_v1 = r#"
rules:
  - subject: { kind: group, name: payments-dev }
    project: payments
    actions: [get]
"#;
        tx.send(Ok(WatcherEvent::Init)).expect("send Init");
        tx.send(Ok(WatcherEvent::InitApply(rbac_configmap(
            Some("10"),
            Some(policy_v1),
        ))))
        .expect("send InitApply");
        tokio::task::yield_now().await;
        assert!(
            !readiness.is_ready(),
            "readiness must stay false until InitDone completes"
        );

        tx.send(Ok(WatcherEvent::InitDone)).expect("send InitDone");
        drop(tx);
        task.await.expect("watch task finishes cleanly");

        assert!(
            readiness.is_ready(),
            "InitDone must flip the RBAC readiness gate to ready"
        );
        let identity = AuthenticatedIdentity::new("alice", vec!["payments-dev".to_owned()]);
        assert!(
            store
                .snapshot()
                .grants(&identity, "payments")
                .allows(crate::rbac::Action::Get)
        );
        assert_eq!(
            rbac_reload_count(&metrics, "ok"),
            0,
            "initial InitApply must not inflate live reload ok counter"
        );
        assert_eq!(rbac_reload_count(&metrics, "error"), 0);
        assert_eq!(rbac_reload_count(&metrics, "deleted"), 0);
    }

    /// Routine watch reconnects (`410 Gone` re-lists) and duplicate `Apply` events
    /// carrying the already-active `resourceVersion` must neither re-parse nor inflate
    /// `ferriscd_rbac_reload_total`, while a genuinely new `resourceVersion` hot-reloads immediately.
    #[tokio::test]
    async fn drive_rbac_watch_deduplicates_unchanged_resource_version_and_reloads_updates() {
        let policy_v1 = r#"
rules:
  - subject: { kind: group, name: payments-dev }
    project: payments
    actions: [get]
"#;
        let policy_v2 = r#"
rules:
  - subject: { kind: group, name: payments-dev }
    project: payments
    actions: [get, sync]
"#;
        let events: Vec<Result<WatcherEvent<ConfigMap>, &'static str>> = vec![
            Ok(WatcherEvent::Init),
            Ok(WatcherEvent::InitApply(rbac_configmap(
                Some("10"),
                Some(policy_v1),
            ))),
            Ok(WatcherEvent::InitDone),
            // Reconnect re-list with the exact same RV: must be deduplicated.
            Ok(WatcherEvent::Init),
            Ok(WatcherEvent::InitApply(rbac_configmap(
                Some("10"),
                Some(policy_v1),
            ))),
            Ok(WatcherEvent::InitDone),
            // Duplicate Apply with the exact same RV: must be deduplicated.
            Ok(WatcherEvent::Apply(rbac_configmap(
                Some("10"),
                Some(policy_v1),
            ))),
            // Real policy edit at RV 11: must hot-reload and count exactly once.
            Ok(WatcherEvent::Apply(rbac_configmap(
                Some("11"),
                Some(policy_v2),
            ))),
        ];

        let store = RbacPolicyStore::empty();
        let readiness = ControlPlaneReadiness::new();
        let metrics = Metrics::with_fixed_series();
        let stop = CancellationToken::new();

        drive_rbac_watch(
            futures::stream::iter(events),
            "ferriscd-system",
            store.clone(),
            readiness,
            metrics.clone(),
            stop,
        )
        .await;

        let identity = AuthenticatedIdentity::new("alice", vec!["payments-dev".to_owned()]);
        assert!(
            store
                .snapshot()
                .grants(&identity, "payments")
                .allows(crate::rbac::Action::Sync)
        );
        assert_eq!(rbac_reload_count(&metrics, "ok"), 1);
        assert_eq!(rbac_reload_count(&metrics, "error"), 0);
        assert_eq!(rbac_reload_count(&metrics, "deleted"), 0);
    }

    /// Malformed YAML updates, missing `policy.yaml` keys, and transient watch stream
    /// errors must retain the last known-good policy and record `outcome="error"` without breaking
    /// readiness or existing grants.
    #[tokio::test]
    async fn drive_rbac_watch_retains_last_good_on_malformed_updates_and_watch_errors() {
        let valid = r#"
rules:
  - subject: { kind: group, name: payments-dev }
    project: payments
    actions: [get]
"#;
        let events: Vec<Result<WatcherEvent<ConfigMap>, &'static str>> = vec![
            Ok(WatcherEvent::Init),
            Ok(WatcherEvent::InitApply(rbac_configmap(
                Some("10"),
                Some(valid),
            ))),
            Ok(WatcherEvent::InitDone),
            // Malformed YAML at RV 11 -> retain RV 10, increment error.
            Ok(WatcherEvent::Apply(rbac_configmap(
                Some("11"),
                Some("rules: [unterminated"),
            ))),
            // Missing policy.yaml key at RV 12 -> retain RV 10, increment error.
            Ok(WatcherEvent::Apply(rbac_configmap(Some("12"), None))),
            // Transient watch error -> retain RV 10, do not crash or clear store.
            Err("simulated watch disconnect"),
        ];

        let store = RbacPolicyStore::empty();
        let readiness = ControlPlaneReadiness::new();
        let metrics = Metrics::with_fixed_series();
        let stop = CancellationToken::new();

        drive_rbac_watch(
            futures::stream::iter(events),
            "ferriscd-system",
            store.clone(),
            readiness,
            metrics.clone(),
            stop,
        )
        .await;

        let identity = AuthenticatedIdentity::new("alice", vec!["payments-dev".to_owned()]);
        assert!(
            store
                .snapshot()
                .grants(&identity, "payments")
                .allows(crate::rbac::Action::Get),
            "last known-good policy must remain active after malformed updates and watch errors"
        );
        assert_eq!(rbac_reload_count(&metrics, "ok"), 0);
        assert_eq!(
            rbac_reload_count(&metrics, "error"),
            2,
            "malformed updates alone must drive the reload error counter"
        );
        assert_eq!(
            rbac_watch_error_count(&metrics),
            1,
            "one fault (Err followed by stream end) must be counted exactly once"
        );
        assert_eq!(rbac_reload_count(&metrics, "deleted"), 0);
    }

    /// One `Err` and the trailing clean stream end are counted separately, while a
    /// fatal fault (`Err` then end) is counted once; a successful event resets the suppression.
    #[tokio::test]
    async fn watch_error_accounting_resets_after_a_successful_event() {
        let events: Vec<Result<WatcherEvent<ConfigMap>, &'static str>> = vec![
            Ok(WatcherEvent::Init),
            Err("first disconnect"),
            Ok(WatcherEvent::InitDone),
        ];
        let metrics = Metrics::with_fixed_series();
        drive_rbac_watch(
            futures::stream::iter(events),
            "ferriscd-system",
            RbacPolicyStore::empty(),
            ControlPlaneReadiness::new(),
            metrics.clone(),
            CancellationToken::new(),
        )
        .await;

        assert_eq!(
            rbac_watch_error_count(&metrics),
            2,
            "one Err plus the trailing clean stream end must each be counted"
        );
    }

    /// Deleting `ferriscd-rbac-cm` directly (`Delete`) or omitting it from a completed
    /// reconnect re-list (`Init` -> `InitDone` without `InitApply`) must fail closed to
    /// `RbacPolicy::empty()` and increment `outcome="deleted"` once per transition.
    #[tokio::test]
    async fn drive_rbac_watch_fails_closed_on_delete_and_relist_omission() {
        let valid = r#"
rules:
  - subject: { kind: group, name: payments-dev }
    project: payments
    actions: [get]
"#;
        let events: Vec<Result<WatcherEvent<ConfigMap>, &'static str>> = vec![
            // Startup loads RV 10.
            Ok(WatcherEvent::Init),
            Ok(WatcherEvent::InitApply(rbac_configmap(
                Some("10"),
                Some(valid),
            ))),
            Ok(WatcherEvent::InitDone),
            // Explicit Delete -> fail closed (deleted = 1).
            Ok(WatcherEvent::Delete(rbac_configmap(
                Some("11"),
                Some(valid),
            ))),
            // Re-created at RV 12 -> live reload (ok = 1).
            Ok(WatcherEvent::Apply(rbac_configmap(Some("12"), Some(valid)))),
            // Deleted while disconnected; reconnect re-list sees nothing -> fail closed (deleted = 2).
            Ok(WatcherEvent::Init),
            Ok(WatcherEvent::InitDone),
            // Another empty re-list while already empty -> must not double-count deleted.
            Ok(WatcherEvent::Init),
            Ok(WatcherEvent::InitDone),
        ];

        let store = RbacPolicyStore::empty();
        let readiness = ControlPlaneReadiness::new();
        let metrics = Metrics::with_fixed_series();
        let stop = CancellationToken::new();

        drive_rbac_watch(
            futures::stream::iter(events),
            "ferriscd-system",
            store.clone(),
            readiness,
            metrics.clone(),
            stop,
        )
        .await;

        assert!(
            store.is_empty(),
            "store must fail closed to empty after deletion / re-list omission"
        );
        assert_eq!(rbac_reload_count(&metrics, "ok"), 1);
        assert_eq!(rbac_reload_count(&metrics, "error"), 0);
        assert_eq!(rbac_reload_count(&metrics, "deleted"), 2);
    }

    /// Cancelling the shutdown token exits `drive_rbac_watch` promptly even while the
    /// underlying stream is idle.
    #[tokio::test]
    async fn drive_rbac_watch_stops_promptly_on_cancellation() {
        let stop = CancellationToken::new();
        let cancel_handle = stop.clone();
        let stream = futures::stream::pending::<Result<WatcherEvent<ConfigMap>, &'static str>>();
        let task = tokio::spawn(drive_rbac_watch(
            stream,
            "ferriscd-system",
            RbacPolicyStore::empty(),
            ControlPlaneReadiness::new(),
            Metrics::with_fixed_series(),
            stop,
        ));
        cancel_handle.cancel();
        tokio::time::timeout(std::time::Duration::from_secs(2), task)
            .await
            .expect("watch task must exit promptly on cancellation")
            .expect("watch task must not panic");
    }
}
