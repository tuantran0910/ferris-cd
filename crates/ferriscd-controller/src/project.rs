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

//! The `AppProject` fetch seam.
//!
//! `AppProject` objects live in the control-plane namespace — never next to the `Application` —
//! and the sync pipeline needs exactly one of them per reconcile. The engine stays
//! pure, so the fetch is modelled here as a narrow trait: the wired implementation is a single
//! `Api::get` (a scoped read on requeue, never a cluster-wide informer), and hermetic tests
//! substitute a map.
//!
//! Two different "not found"s have to stay distinguishable, because the operator's
//! remedy is different for each:
//!
//! | API server answer | Meaning | Raised as |
//! |---|---|---|
//! | `404` + `details{kind: AppProject, name: ...}` | the project is missing | `Ok(None)` → [`PolicyError::ProjectNotFound`](ferriscd_engine::policy::PolicyError::ProjectNotFound) |
//! | `404` with no `details` ("the server could not find the requested resource") | the CRD is not installed | [`ReconcileError::Invalid`] naming `deploy/crds/appprojects.ferriscd.io.yaml` |
//!
//! A missing project permits nothing (fail closed); an uninstalled CRD is reported as the
//! deployment problem it is instead of as a project somebody forgot to create.
//!
//! #: reporting an unusable `syncWindows` entry
//!
//! A malformed window must fail **closed** at runtime, and the operator has to be able to see why
//! with `kubectl describe appproject`. [`ProjectStatusSink`] is that write: the sync pipeline calls
//! it only for a project that declares windows, and [`ApiProjectStatusSink`] only patches when the
//! recorded condition differs, so neither a permanently broken project nor a healthy one turns
//! every reconcile into an API write.
//!
//! The write is bidirectional. Reporting an unusable entry sets `Ready=False/SyncWindowInvalid`;
//! reporting `None` **removes** it, which is what happens as soon as the windows evaluate again
//! . Without the removal a `kubectl describe appproject` would keep announcing a change
//! freeze for a typo the operator fixed minutes ago.
//!
//! The `observedGeneration` on that condition is the **project's** own `metadata.generation`,
//! stamped by [`ApiProjectStatusSink::report`] from the object it reads: the
//! `Application`'s generation numbers a different object and never belongs here.

use std::sync::Arc;

use ferriscd_crd::status::CONDITION_READY;
use ferriscd_crd::{
    AppProject, AppProjectStatus, CONTROL_PLANE_NAMESPACE, Condition, ConditionStatus,
};
use ferriscd_engine::policy::InvalidSyncWindow;
use futures::future::BoxFuture;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
use kube::Api;
use kube::api::{Patch, PatchParams};

use crate::reconcile::ReconcileError;

/// Reads the `AppProject` an `Application` references.
pub trait ProjectSource: Send + Sync + 'static {
    /// Returns the named project, or `Ok(None)` when it does not exist.
    fn get<'a>(
        &'a self,
        name: &'a str,
    ) -> BoxFuture<'a, Result<Option<AppProject>, ReconcileError>>;
}

/// [`ProjectSource`] backed by `Api<AppProject>` in the control-plane namespace.
#[derive(Clone)]
pub struct ApiProjectSource {
    api: Api<AppProject>,
    namespace: String,
    /// Short-TTL cache of the projects this source has read.
    ///
    /// A pass reads its project more than once (the policy gate, then the sync-window verdict), and
    /// an idle fleet reads the same handful of projects on every reconcile — the steady-state GET
    /// amplification this removes. The TTL is short because an `AppProject` edit (a new allow-list
    /// entry, a sync window) must take effect promptly; a status write from this process also
    /// invalidates the entry, so the pipeline never reads back its own stale copy.
    cache: ProjectCache,
}

/// One cached project read, with the instant it was fetched.
#[derive(Clone)]
struct CachedProject {
    project: AppProject,
    fetched_at: std::time::Instant,
}

/// How long an `AppProject` read may be reused before the API server is asked again.
pub const PROJECT_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(10);

/// Cache size above which expired entries are opportunistically swept on insert.
const PROJECT_CACHE_SWEEP_THRESHOLD: usize = 128;

/// Hard upper bound on cached `AppProject` entries.
const PROJECT_CACHE_MAX_ENTRIES: usize = 1024;

/// Shared project-read cache, so a status write from this process invalidates what the source read
/// and older in-flight `GET`s can never overwrite newer reads or repopulate after invalidation.
#[derive(Clone, Default)]
pub struct ProjectCache {
    inner: Arc<std::sync::Mutex<ProjectCacheInner>>,
}

struct ProjectCacheInner {
    entries: std::collections::HashMap<String, CachedProject>,
    /// Highest ticket that has written or invalidated each project name. A `GET` started with
    /// `ticket` may only publish into `entries` when `ticket > watermark`, preventing both
    /// post-invalidation resurrection and out-of-order stale overwrites.
    watermarks: std::collections::HashMap<String, u64>,
    /// Conservative watermark floor used whenever `watermarks` is compacted to stay bounded.
    floor_ticket: u64,
    next_ticket: u64,
}

impl Default for ProjectCacheInner {
    fn default() -> Self {
        Self {
            entries: std::collections::HashMap::new(),
            watermarks: std::collections::HashMap::new(),
            floor_ticket: 0,
            next_ticket: 1,
        }
    }
}

impl ProjectCache {
    /// Creates an empty shared project cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn get_live(&self, name: &str) -> Option<AppProject> {
        let inner = crate::lock_recover(&self.inner);
        inner
            .entries
            .get(name)
            .filter(|entry| entry.fetched_at.elapsed() < PROJECT_CACHE_TTL)
            .map(|entry| entry.project.clone())
    }

    fn begin_fetch(&self) -> u64 {
        let mut inner = crate::lock_recover(&self.inner);
        let ticket = inner.next_ticket;
        inner.next_ticket = inner.next_ticket.saturating_add(1);
        ticket
    }

    fn store_if_fresh(&self, name: &str, ticket: u64, project: AppProject) {
        let mut inner = crate::lock_recover(&self.inner);
        let watermark = inner
            .watermarks
            .get(name)
            .copied()
            .unwrap_or(inner.floor_ticket);
        if ticket <= watermark {
            return;
        }
        if inner.entries.len() >= PROJECT_CACHE_SWEEP_THRESHOLD {
            inner
                .entries
                .retain(|_, entry| entry.fetched_at.elapsed() < PROJECT_CACHE_TTL);
        }
        if inner.entries.len() >= PROJECT_CACHE_MAX_ENTRIES
            && !inner.entries.contains_key(name)
            && let Some(oldest) = inner
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.fetched_at)
                .map(|(k, _)| k.clone())
        {
            inner.entries.remove(&oldest);
        }
        inner.entries.insert(
            name.to_owned(),
            CachedProject {
                project,
                fetched_at: std::time::Instant::now(),
            },
        );
        Self::record_watermark(&mut inner, name, ticket);
    }

    fn invalidate(&self, name: &str) {
        let mut inner = crate::lock_recover(&self.inner);
        let ticket = inner.next_ticket;
        inner.next_ticket = inner.next_ticket.saturating_add(1);
        inner.entries.remove(name);
        Self::record_watermark(&mut inner, name, ticket);
    }

    /// Records a definitive `404` observation for `name` when `ticket` is still newer than the
    /// key's watermark: drops any older cached snapshot and advances the watermark without caching
    /// the negative result, so an older in-flight `200` `GET` cannot resurrect the deleted project.
    fn record_missing_if_fresh(&self, name: &str, ticket: u64) {
        let mut inner = crate::lock_recover(&self.inner);
        let watermark = inner
            .watermarks
            .get(name)
            .copied()
            .unwrap_or(inner.floor_ticket);
        if ticket <= watermark {
            return;
        }
        inner.entries.remove(name);
        Self::record_watermark(&mut inner, name, ticket);
    }

    fn record_watermark(inner: &mut ProjectCacheInner, name: &str, ticket: u64) {
        if inner.watermarks.len() >= PROJECT_CACHE_MAX_ENTRIES.saturating_mul(2)
            && !inner.watermarks.contains_key(name)
        {
            // Raise the conservative floor to the current ticket horizon and clear per-key
            // watermarks: any older in-flight GET is safely rejected rather than allowed to
            // overwrite fresher state.
            inner.floor_ticket = inner.next_ticket;
            inner.watermarks.clear();
        }
        inner.watermarks.insert(name.to_owned(), ticket);
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        crate::lock_recover(&self.inner).entries.is_empty()
    }
}

impl ApiProjectSource {
    /// Builds a source reading projects from `namespace` (the control-plane namespace).
    ///
    /// `namespace` is the controller's `--namespace`, which defaults to `ferriscd-system`: project
    /// lookups follow the control plane, they are never cluster-wide.
    #[must_use]
    pub fn new(client: kube::Client, namespace: &str) -> Self {
        Self {
            api: Api::namespaced(client, namespace),
            namespace: namespace.to_owned(),
            cache: ProjectCache::new(),
        }
    }

    /// Shares `cache` with a status sink, so a write from this process invalidates the read.
    #[must_use]
    pub fn with_cache(mut self, cache: ProjectCache) -> Self {
        self.cache = cache;
        self
    }

    /// The cache this source reads through (to hand to [`ApiProjectStatusSink::with_cache`]).
    #[must_use]
    pub fn cache(&self) -> ProjectCache {
        self.cache.clone()
    }

    /// Builds a source reading projects from [`CONTROL_PLANE_NAMESPACE`].
    #[must_use]
    pub fn in_control_plane(client: kube::Client) -> Self {
        Self::new(client, CONTROL_PLANE_NAMESPACE)
    }

    /// The namespace projects are read from.
    #[must_use]
    pub fn namespace(&self) -> &str {
        &self.namespace
    }
}

impl std::fmt::Debug for ApiProjectSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiProjectSource")
            .field("namespace", &self.namespace)
            .finish_non_exhaustive()
    }
}

impl ProjectSource for ApiProjectSource {
    fn get<'a>(
        &'a self,
        name: &'a str,
    ) -> BoxFuture<'a, Result<Option<AppProject>, ReconcileError>> {
        Box::pin(async move {
            if let Some(project) = self.cache.get_live(name) {
                return Ok(Some(project));
            }
            let ticket = self.cache.begin_fetch();
            let fetched: Result<Option<AppProject>, ReconcileError> = match self.api.get(name).await
            {
                Ok(project) => Ok(Some(project)),
                Err(kube::Error::Api(status)) if status.code == 404 => {
                    // `Api::get` (rather than `get_opt`) is what keeps the two `404`s apart: only
                    // this form of the call carries the `Status` the discrimination needs.
                    if is_missing_project(&status) {
                        Ok(None)
                    } else {
                        Err(crd_not_installed(&self.namespace, name))
                    }
                }
                // Every other failure (auth, transport, apiserver outage) stays an API error so the
                // reconcile retries instead of silently denying.
                Err(err) => Err(ReconcileError::Api(err)),
            };
            // Positive reads populate the cache when their ticket is still current; `404` misses
            // never occupy cache entries, but still advance the key's watermark (and evict any
            // older snapshot) so an older in-flight `200` cannot resurrect a deleted project.
            match &fetched {
                Ok(Some(project)) => self.cache.store_if_fresh(name, ticket, project.clone()),
                Ok(None) => self.cache.record_missing_if_fresh(name, ticket),
                Err(_) => {}
            }
            fetched
        })
    }
}

/// Writes the `AppProject` `Ready` condition that describes an unusable `syncWindows` entry.
///
/// A thin seam on purpose: the pipeline owns the *policy* verdict, this owns the one `/status`
/// write, and a hermetic test can observe the write without an API server.
pub trait ProjectStatusSink: Send + Sync + 'static {
    /// Records `condition` on the named project's `/status`, or clears the
    /// `Ready=False/SyncWindowInvalid` condition when `condition` is `None`.
    ///
    /// Both directions live in one method because they answer one question — "does this project's
    /// `spec.syncWindows` evaluate?" — and because the clearing write is what stops
    /// `kubectl describe appproject` from announcing a change freeze the operator already fixed
    /// . Clearing is a no-op when the project records no such condition, so a healthy
    /// project costs no write.
    ///
    /// # Errors
    ///
    /// Any API failure of the read or the patch (retryable by classification). The caller logs it:
    /// the sync it belongs to is already denied, so a failed *report* must not escalate.
    fn report<'a>(
        &'a self,
        name: &'a str,
        condition: Option<Condition>,
    ) -> BoxFuture<'a, Result<(), ReconcileError>>;
}

/// [`ProjectStatusSink`] backed by `Api<AppProject>` in the control-plane namespace.
#[derive(Clone)]
pub struct ApiProjectStatusSink {
    api: Api<AppProject>,
    namespace: String,
    /// The source's cache, invalidated after every status write.
    cache: ProjectCache,
}

impl ApiProjectStatusSink {
    /// Builds a sink writing to `namespace` (the control-plane namespace).
    #[must_use]
    pub fn new(client: kube::Client, namespace: &str) -> Self {
        Self {
            api: Api::namespaced(client, namespace),
            namespace: namespace.to_owned(),
            cache: ProjectCache::new(),
        }
    }

    /// Shares `cache` with the source, so every status write invalidates the read it follows.
    #[must_use]
    pub fn with_cache(mut self, cache: ProjectCache) -> Self {
        self.cache = cache;
        self
    }

    /// The namespace the sink writes to.
    #[must_use]
    pub fn namespace(&self) -> &str {
        &self.namespace
    }
}

impl std::fmt::Debug for ApiProjectStatusSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiProjectStatusSink")
            .field("namespace", &self.namespace)
            .finish_non_exhaustive()
    }
}

impl ProjectStatusSink for ApiProjectStatusSink {
    fn report<'a>(
        &'a self,
        name: &'a str,
        condition: Option<Condition>,
    ) -> BoxFuture<'a, Result<(), ReconcileError>> {
        Box::pin(async move {
            // Read first: the patch is skipped entirely when the recorded condition already
            // matches (and when there is nothing to clear), so a project that stays broken — or
            // one that is healthy — costs one GET per reconcile, not one write.
            let project = match self.api.get_opt(name).await {
                Ok(Some(project)) => project,
                // A project deleted between the policy read and here: nothing to report on.
                Ok(None) => return Ok(()),
                Err(err) => return Err(ReconcileError::Api(err)),
            };
            let current = project.status.clone().unwrap_or_default();
            // The observed generation is the **project's** own `metadata.generation`,
            // read from the object this write is about. Passing the `Application`'s generation
            // made the condition claim to describe a revision of the project that never existed.
            let condition = condition.map(|condition| for_project(condition, &project));
            let Some(body) = status_patch(&current, condition.as_ref()) else {
                return Ok(());
            };
            self.api
                .patch_status(
                    name,
                    &PatchParams::default(),
                    &Patch::Merge(serde_json::json!({
                        "status": {
                            "observedGeneration": project.metadata.generation,
                            "conditions": body,
                        }
                    })),
                )
                .await
                .map(|_| ())
                .map_err(ReconcileError::Api)?;
            // The object just changed status; invalidate and advance the watermark so neither the
            // cached entry nor any older in-flight GET can keep serving the pre-write copy.
            self.cache.invalidate(name);
            Ok(())
        })
    }
}

/// Stamps `condition` with the project's own `metadata.generation`.
fn for_project(condition: Condition, project: &AppProject) -> Condition {
    condition.with_observed_generation(project.metadata.generation)
}

/// The new condition list, or `None` when the patch would change nothing.
///
/// Pure, so both "report once per distinct message" and "clear once" are testable without an API
/// server.
///
/// * `Some(condition)` — the existing list is kept as-is except for the entry of the same `type`,
///   which is replaced (a condition list is a *set* keyed on `type`). `None` when that exact
///   condition is already recorded: a project that stays broken must not cost a write per
///   reconcile.
/// * `None` — the `SyncWindowInvalid` condition is removed, because the windows evaluate again
///   . `None` when the project does not record it, so a healthy project never costs a
///   write either.
///
/// `lastTransitionTime` is deliberately not compared: the message is what the operator reads, and
/// re-writing an identical message every reconcile is exactly the churn this guard prevents.
/// `observedGeneration` **is** compared: it is the one field that says *which revision
/// of the project* the condition describes, so a generation bump — the operator edited the project
/// but the message happened to read the same, e.g. two different windows both failing to parse —
/// must still rewrite the condition instead of leaving a stale generation on it.
pub(crate) fn status_patch(
    current: &AppProjectStatus,
    condition: Option<&Condition>,
) -> Option<Vec<Condition>> {
    match condition {
        Some(condition) => {
            let unchanged = current.conditions.iter().any(|existing| {
                existing.type_ == condition.type_
                    && existing.status == condition.status
                    && existing.reason == condition.reason
                    && existing.message == condition.message
                    && existing.observed_generation == condition.observed_generation
            });
            if unchanged {
                return None;
            }
            let mut conditions: Vec<Condition> = current
                .conditions
                .iter()
                .filter(|existing| existing.type_ != condition.type_)
                .cloned()
                .collect();
            conditions.push(condition.clone());
            Some(conditions)
        }
        None => {
            let conditions: Vec<Condition> = current
                .conditions
                .iter()
                .filter(|existing| {
                    !(existing.type_ == CONDITION_READY
                        && existing.reason == REASON_SYNC_WINDOW_INVALID)
                })
                .cloned()
                .collect();
            (conditions.len() != current.conditions.len()).then_some(conditions)
        }
    }
}

/// The `Ready=False` condition for a project with an unusable `syncWindows` entry.
///
/// `observedGeneration` is left empty here: [`ApiProjectStatusSink::report`] stamps it from the
/// project it reads, so no caller has to know which generation to claim.
///
/// `None` when `invalid` is empty — the list that *proves* the windows cannot be evaluated is also
/// what the message is built from, so the one function cannot be called without a finding to report
/// (the previous `invalid[0]` indexed an unchecked slice and panicked on the empty
/// case). The caller passes the verdict's `invalid()` straight through, which is exactly the value
/// the condition is cleared on, so returning `Option` here is what makes `None` mean "clear".
#[must_use]
pub fn sync_window_condition(invalid: &[InvalidSyncWindow], now: Time) -> Option<Condition> {
    let (first, rest) = invalid.split_first()?;
    let message = if rest.is_empty() {
        format!(
            "spec.syncWindows cannot be evaluated (fail closed), so every sync of this project is \
             denied: {first}"
        )
    } else {
        format!(
            "spec.syncWindows cannot be evaluated (fail closed), so every sync of this project is \
             denied: {first} (and {} more)",
            rest.len()
        )
    };
    Some(Condition::new(
        CONDITION_READY,
        ConditionStatus::False,
        REASON_SYNC_WINDOW_INVALID,
        message,
        now,
    ))
}

/// Condition reason recorded when `spec.syncWindows` cannot be evaluated.
///
/// `Ready=False` on the **project** (never on the `Application`): the project is the operand the
/// operator has to fix, and a `Ready=False` `Application` would also trip the `on-sync-failed`
/// notification for a governance decision that is not a sync failure.
///
/// Defined by the CRD crate and re-exported here, because the engine's policy snapshot reads the
/// same condition back to decide whether there is one left to clear.
pub use ferriscd_crd::project::REASON_SYNC_WINDOW_INVALID;

/// Whether a `404` from an `AppProject` `GET` means "this project does not exist".
///
/// The API server attaches `details` (with the object's `name`/`kind`/`group`) when a *named*
/// object is missing, and returns a bare "the server could not find the requested resource" — no
/// `details` — when the resource **type** is not served at all, i.e. when the `AppProject` CRD was
/// never installed.
fn is_missing_project(status: &kube::core::Status) -> bool {
    status
        .details
        .as_ref()
        .is_some_and(|details| !details.name.trim().is_empty() || !details.kind.trim().is_empty())
}

/// Builds the terminal error for "this cluster does not serve `AppProject`".
///
/// Terminal on purpose: no reconcile can install a CRD, so retrying forever would hide a
/// deployment mistake behind an unexplained `Ready=False`.
fn crd_not_installed(namespace: &str, name: &str) -> ReconcileError {
    ReconcileError::Invalid {
        message: format!(
            "this cluster does not serve ferriscd.io/v1alpha1 AppProject, so the project {name:?} \
             referenced by the Application cannot be read: install the CRDs first \
             (`kubectl apply -f deploy/crds/appprojects.ferriscd.io.yaml`). A missing project \
             permits nothing, and an uninstalled CRD is not the same as a missing project \
             (searched namespace: {namespace:?})"
        ),
    }
}

#[cfg(test)]
mod tests {
    use futures::future::BoxFuture;
    use kube::ResourceExt as _;
    use serde_json::json;

    use super::*;

    fn status(value: serde_json::Value) -> kube::core::Status {
        serde_json::from_value(value).expect("a valid kube Status")
    }

    /// The two `404`s an `AppProject` lookup can produce must not be conflated.
    #[test]
    fn a_missing_project_is_distinguished_from_a_missing_crd() {
        // A named object that does not exist: the API server names it in `details`.
        let missing_object = status(json!({
            "kind": "Status",
            "apiVersion": "v1",
            "status": "Failure",
            "message": "appprojects.ferriscd.io \"payments\" not found",
            "reason": "NotFound",
            "details": { "name": "payments", "group": "ferriscd.io", "kind": "appprojects" },
            "code": 404,
        }));
        assert!(
            is_missing_project(&missing_object),
            "an absent AppProject must be reported as ProjectNotFound"
        );

        // The whole resource type is unknown: no `details`, which is the CRD-is-not-installed case.
        let missing_crd = status(json!({
            "kind": "Status",
            "apiVersion": "v1",
            "status": "Failure",
            "message": "the server could not find the requested resource",
            "reason": "NotFound",
            "code": 404,
        }));
        assert!(
            !is_missing_project(&missing_crd),
            "an unserved kind must not be reported as a missing project"
        );

        // A `details` entry with neither a name nor a kind is not an object verdict either.
        let details_but_empty = status(json!({
            "status": "Failure",
            "message": "not found",
            "details": {},
            "code": 404,
        }));
        assert!(!is_missing_project(&details_but_empty));

        let crd_error = crd_not_installed("ferriscd-system", "payments").to_string();
        assert!(
            crd_error.contains("deploy/crds/appprojects.ferriscd.io.yaml"),
            "the message must name the manifest to apply: {crd_error}"
        );
        assert!(crd_error.contains("payments"), "{crd_error}");
        assert!(
            crd_error.contains("not the same as a missing project"),
            "the operator must be able to tell the two apart: {crd_error}"
        );
        assert_eq!(
            crd_not_installed("ferriscd-system", "payments").failure_class(),
            crate::FailureClass::Terminal,
            "no reconcile can install a CRD"
        );
    }

    /// The trait object must stay object-safe: the pipeline holds `Arc<dyn ProjectSource>`.
    #[test]
    fn project_source_is_object_safe() {
        fn assert_object_safe(_: &dyn ProjectSource) {}
        struct Empty;
        impl ProjectSource for Empty {
            fn get<'a>(
                &'a self,
                _name: &'a str,
            ) -> BoxFuture<'a, Result<Option<AppProject>, ReconcileError>> {
                Box::pin(async { Ok(None) })
            }
        }
        assert_object_safe(&Empty);
    }

    /// A scripted source (what the sync-pipeline tests substitute) really does answer per name, and
    /// the wired source really does read from the control-plane namespace.
    #[test]
    fn a_source_answers_per_project_name() {
        struct Scripted(Vec<(&'static str, AppProject)>);
        impl ProjectSource for Scripted {
            fn get<'a>(
                &'a self,
                name: &'a str,
            ) -> BoxFuture<'a, Result<Option<AppProject>, ReconcileError>> {
                let own = self
                    .0
                    .iter()
                    .find(|(key, _)| *key == name)
                    .map(|(_, pro)| pro.clone());
                Box::pin(async move { Ok(own) })
            }
        }

        let project: AppProject = serde_saphyr::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../deploy/manifests/default-project.yaml"
        )))
        .expect("the shipped default project must parse");
        let source = Scripted(vec![("default", project.clone())]);

        let found = futures::executor::block_on(source.get("default"))
            .expect("lookup")
            .expect("the scripted project must be returned");
        assert_eq!(found.name_any(), "default");
        assert_eq!(found.spec, project.spec);
        assert!(
            futures::executor::block_on(source.get("payments"))
                .expect("lookup")
                .is_none(),
            "an unknown project must answer None, never a different project"
        );
    }

    /// A project fixture with the given `metadata.generation`.
    fn project_at_generation(generation: i64) -> AppProject {
        serde_saphyr::from_str(&format!(
            r#"
apiVersion: ferriscd.io/v1alpha1
kind: AppProject
metadata:
  name: payments
  namespace: ferriscd-system
  generation: {generation}
spec:
  sourceRepos:
    - "*"
  sourceNamespaces:
    - ferriscd-system
  destinations:
    - cluster: in-cluster
      namespace: payments
"#
        ))
        .expect("the fixture project must parse")
    }

    fn invalid_window() -> InvalidSyncWindow {
        InvalidSyncWindow {
            index: 0,
            schedule: "every weekday at nine".to_owned(),
            message: "not a cron expression".to_owned(),
        }
    }

    fn now() -> Time {
        Time(
            "2026-01-07T12:00:00Z"
                .parse()
                .expect("a valid RFC 3339 timestamp"),
        )
    }

    /// The recorded condition names the **project's** `metadata.generation`.
    ///
    /// The pipeline used to hand `report` the `Application`'s generation, so the project's
    /// `Ready=False` condition claimed to describe a revision of the *project* that never existed
    /// (the two objects number their generations independently). The generation is now read from
    /// the project object inside the sink, and nothing else supplies it.
    #[test]
    fn the_project_condition_names_the_projects_own_generation() {
        let condition =
            sync_window_condition(&[invalid_window()], now()).expect("a broken window reports");
        assert_eq!(
            condition.observed_generation, None,
            "the caller must not supply a generation: the sink reads the project's own"
        );
        assert_eq!(
            for_project(condition.clone(), &project_at_generation(11)).observed_generation,
            Some(11)
        );
        // A different generation of the same project restamps the condition, so the operator can
        // tell whether the recorded verdict is about the spec they are reading.
        assert_eq!(
            for_project(condition, &project_at_generation(12)).observed_generation,
            Some(12)
        );
    }

    /// Clearing is a real write the first time and a no-op afterwards.
    #[test]
    fn the_invalid_window_condition_is_removed_when_the_windows_evaluate_again() {
        let condition = for_project(
            sync_window_condition(&[invalid_window()], now()).expect("a broken window reports"),
            &project_at_generation(3),
        );
        let recorded = AppProjectStatus {
            observed_generation: Some(3),
            conditions: vec![condition],
        };
        // Nothing else in the list: clearing empties it.
        assert_eq!(status_patch(&recorded, None), Some(Vec::new()));
        // Already cleared (or never set): no write at all.
        assert_eq!(status_patch(&AppProjectStatus::default(), None), None);
        // Another condition is preserved; only the invalid-window `Ready` entry goes.
        let other = Condition::ready(ConditionStatus::True, "SomeOtherReason", "kept", now());
        let mixed = AppProjectStatus {
            observed_generation: Some(4),
            conditions: vec![other.clone(), recorded.conditions[0].clone()],
        };
        assert_eq!(status_patch(&mixed, None), Some(vec![other]));
        // Setting the identical condition again is free: the recorded message is what matters.
        assert_eq!(
            status_patch(&recorded, Some(&recorded.conditions[0].clone())),
            None
        );
        // A different message replaces the `Ready` entry instead of appending a second one.
        let changed = sync_window_condition(
            &[InvalidSyncWindow {
                index: 1,
                schedule: "0 0 * * *".to_owned(),
                message: "duration \"8 days\": longer than the 7d cap".to_owned(),
            }],
            now(),
        )
        .expect("a broken window reports");
        let conditions = status_patch(&recorded, Some(&changed)).expect("a change writes");
        assert_eq!(conditions.len(), 1, "the list is a set keyed on `type`");
        assert!(conditions[0].message.contains("spec.syncWindows[1]"));
    }

    /// An empty `invalid` list is answered, not indexed.
    ///
    /// The function used to read `invalid[0]` unconditionally, so the one call that means "the
    /// windows evaluate again" (`None` = clear) was the call that panicked. It now answers `None`
    /// for the same input, which is also the value the caller hands the sink to clear the condition.
    #[test]
    fn no_invalid_window_yields_no_condition() {
        assert_eq!(sync_window_condition(&[], now()), None);
        assert!(
            sync_window_condition(&[invalid_window()], now()).is_some(),
            "a non-empty list still reports, so the `None` above is the empty-list answer"
        );
    }

    /// A `kube::Client` over a service that never dials out: enough to build the `Api` whose
    /// namespace the source reports.
    fn offline_client() -> kube::Client {
        kube::Client::new(
            tower::service_fn(|_request| async {
                Ok::<_, std::convert::Infallible>(http::Response::new(kube::client::Body::empty()))
            }),
            CONTROL_PLANE_NAMESPACE,
        )
    }
    #[tokio::test]
    async fn projects_are_read_from_the_control_plane_namespace_by_default() {
        // Project lookups follow the control plane; they are never cluster-wide, and they follow
        // `--namespace` when the operator moves it.
        assert_eq!(
            ApiProjectSource::in_control_plane(offline_client()).namespace(),
            CONTROL_PLANE_NAMESPACE
        );
        assert_eq!(
            ApiProjectSource::new(offline_client(), "apps").namespace(),
            "apps",
            "the control-plane namespace follows --namespace"
        );
        assert!(
            format!("{:?}", ApiProjectSource::in_control_plane(offline_client()))
                .contains(CONTROL_PLANE_NAMESPACE),
            "Debug must name the namespace the projects are read from"
        );
    }

    type RecordedRequests = Arc<std::sync::Mutex<Vec<(String, String)>>>;

    /// A recording client: answers every request with `status` + `body` and records `(method, uri)`.
    fn recording_client(status: u16, body: serde_json::Value) -> (kube::Client, RecordedRequests) {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorder = Arc::clone(&seen);
        let body = serde_json::to_vec(&body).expect("serializable body");
        let client = kube::Client::new(
            tower::service_fn(move |request: http::Request<kube::client::Body>| {
                let recorder = Arc::clone(&recorder);
                let body = body.clone();
                async move {
                    crate::lock_recover(&recorder).push((
                        request.method().to_string(),
                        request.uri().path().to_owned(),
                    ));
                    Ok::<_, std::convert::Infallible>(
                        http::Response::builder()
                            .status(status)
                            .header("content-type", "application/json")
                            .body(kube::client::Body::from(body))
                            .expect("valid response"),
                    )
                }
            }),
            CONTROL_PLANE_NAMESPACE,
        );
        (client, seen)
    }

    fn project_json(name: &str) -> serde_json::Value {
        serde_json::json!({
            "apiVersion": "ferriscd.io/v1alpha1",
            "kind": "AppProject",
            "metadata": { "name": name, "namespace": CONTROL_PLANE_NAMESPACE, "generation": 3 },
            "spec": {},
        })
    }

    /// The project read is cached, and a real [`ApiProjectStatusSink::report`] status write
    /// invalidates the shared cache so the next read queries the API server again.
    #[tokio::test]
    async fn a_project_read_is_cached_until_a_status_write_invalidates_it() {
        let (client, seen) = recording_client(200, project_json("payments"));
        let source = ApiProjectSource::in_control_plane(client.clone());
        let cache = source.cache();

        let first = source.get("payments").await.expect("first read");
        assert!(first.is_some());
        assert_eq!(crate::lock_recover(&seen).len(), 1);

        // Second read is served from the cache: no second GET.
        source.get("payments").await.expect("cached read");
        assert_eq!(
            crate::lock_recover(&seen).len(),
            1,
            "a repeat read must hit the cache"
        );

        // A real `ApiProjectStatusSink::report` call reads the project, patches `/status`, and
        // invalidates the shared cache entry so the next `source.get` re-reads from the API server.
        let sink = ApiProjectStatusSink::new(client, CONTROL_PLANE_NAMESPACE).with_cache(cache);
        let condition = Condition::ready(
            ConditionStatus::False,
            "SyncWindowInvalid",
            "invalid schedule",
            k8s_openapi::apimachinery::pkg::apis::meta::v1::Time(
                "2026-11-24T12:00:00Z".parse().expect("valid timestamp"),
            ),
        );
        sink.report("payments", Some(condition))
            .await
            .expect("status report");
        {
            let calls = crate::lock_recover(&seen);
            assert!(
                calls
                    .iter()
                    .any(|(m, uri)| m == "PATCH" && uri.ends_with("/status")),
                "sink.report must issue a PATCH /status request: {calls:?}"
            );
        }
        let calls_after_report = crate::lock_recover(&seen).len();

        source
            .get("payments")
            .await
            .expect("read after invalidation");
        assert_eq!(
            crate::lock_recover(&seen).len(),
            calls_after_report + 1,
            "an invalidated project must be re-read after sink.report()"
        );
    }

    /// A `404` missing-project response must not be cached so creating the missing `AppProject`
    /// takes effect immediately and nonexistent names cannot fill the cache.
    #[tokio::test]
    async fn missing_project_404_is_not_cached() {
        let not_found = serde_json::json!({
            "kind": "Status",
            "apiVersion": "v1",
            "status": "Failure",
            "message": "appprojects.ferriscd.io \"missing\" not found",
            "reason": "NotFound",
            "details": {
                "name": "missing",
                "group": "ferriscd.io",
                "kind": "appprojects"
            },
            "code": 404
        });
        let (client, seen) = recording_client(404, not_found);
        let source = ApiProjectSource::in_control_plane(client);

        assert!(source.get("missing").await.expect("first 404").is_none());
        assert!(source.get("missing").await.expect("second 404").is_none());
        assert_eq!(
            crate::lock_recover(&seen).len(),
            2,
            "404 responses must not be cached"
        );
        assert!(
            source.cache().is_empty(),
            "missing project names must not occupy cache entries"
        );
    }

    fn project_json_with_generation(name: &str, generation: i64) -> serde_json::Value {
        serde_json::json!({
            "apiVersion": "ferriscd.io/v1alpha1",
            "kind": "AppProject",
            "metadata": {
                "name": name,
                "namespace": CONTROL_PLANE_NAMESPACE,
                "generation": generation
            },
            "spec": {},
        })
    }

    /// An in-flight `GET` that started before `ApiProjectStatusSink::report()` invalidated the
    /// cache must not repopulate the cache with its pre-invalidation snapshot when it finishes.
    #[tokio::test]
    async fn in_flight_get_cannot_repopulate_cache_after_status_invalidation() {
        let entered_first_get = Arc::new(tokio::sync::Notify::new());
        let release_first_get = Arc::new(tokio::sync::Notify::new());
        let get_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let entered = Arc::clone(&entered_first_get);
        let release = Arc::clone(&release_first_get);
        let gets = Arc::clone(&get_count);
        let client = kube::Client::new(
            tower::service_fn(move |request: http::Request<kube::client::Body>| {
                let entered = Arc::clone(&entered);
                let release = Arc::clone(&release);
                let gets = Arc::clone(&gets);
                async move {
                    let body = if request.method() == http::Method::GET {
                        let call = gets.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        if call == 0 {
                            entered.notify_one();
                            release.notified().await;
                            project_json_with_generation("payments", 1)
                        } else {
                            project_json_with_generation("payments", 2)
                        }
                    } else {
                        project_json_with_generation("payments", 2)
                    };
                    let bytes = serde_json::to_vec(&body).expect("serializable body");
                    Ok::<_, std::convert::Infallible>(
                        http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(kube::client::Body::from(bytes))
                            .expect("valid response"),
                    )
                }
            }),
            CONTROL_PLANE_NAMESPACE,
        );

        let source = ApiProjectSource::in_control_plane(client.clone());
        let sink =
            ApiProjectStatusSink::new(client, CONTROL_PLANE_NAMESPACE).with_cache(source.cache());

        // Start GET #1 (will return stale generation 1) and pause it mid-flight.
        let slow_source = source.clone();
        let slow_get = tokio::spawn(async move { slow_source.get("payments").await });
        entered_first_get.notified().await;

        // While GET #1 is in flight, `sink.report()` patches `/status` and invalidates the cache.
        let condition = Condition::ready(
            ConditionStatus::False,
            "SyncWindowInvalid",
            "invalid schedule",
            k8s_openapi::apimachinery::pkg::apis::meta::v1::Time(
                "2026-11-24T12:00:00Z".parse().expect("valid timestamp"),
            ),
        );
        sink.report("payments", Some(condition))
            .await
            .expect("status report");

        // Now let GET #1 finish; its stale snapshot must NOT be inserted into the cache.
        release_first_get.notify_one();
        let stale = slow_get
            .await
            .expect("join")
            .expect("get")
            .expect("some project");
        assert_eq!(stale.metadata.generation, Some(1));
        assert!(
            source.cache().is_empty(),
            "a GET started before invalidation must not repopulate the cache"
        );

        // Next read must query the API server and return generation 2.
        let fresh = source
            .get("payments")
            .await
            .expect("fresh read")
            .expect("some project");
        assert_eq!(fresh.metadata.generation, Some(2));
    }

    /// An older slow `GET` that completes after a newer `GET` already cached a fresher snapshot
    /// must not overwrite the newer policy in the cache.
    #[tokio::test]
    async fn older_slow_get_cannot_overwrite_newer_get_in_cache() {
        let entered_first_get = Arc::new(tokio::sync::Notify::new());
        let release_first_get = Arc::new(tokio::sync::Notify::new());
        let get_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let entered = Arc::clone(&entered_first_get);
        let release = Arc::clone(&release_first_get);
        let gets = Arc::clone(&get_count);
        let client = kube::Client::new(
            tower::service_fn(move |_request: http::Request<kube::client::Body>| {
                let entered = Arc::clone(&entered);
                let release = Arc::clone(&release);
                let gets = Arc::clone(&gets);
                async move {
                    let call = gets.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let body = if call == 0 {
                        entered.notify_one();
                        release.notified().await;
                        project_json_with_generation("payments", 1)
                    } else {
                        project_json_with_generation("payments", 2)
                    };
                    let bytes = serde_json::to_vec(&body).expect("serializable body");
                    Ok::<_, std::convert::Infallible>(
                        http::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(kube::client::Body::from(bytes))
                            .expect("valid response"),
                    )
                }
            }),
            CONTROL_PLANE_NAMESPACE,
        );

        let source = ApiProjectSource::in_control_plane(client);

        // Start GET #1 (ticket 1, generation 1) and hold it mid-flight.
        let slow_source = source.clone();
        let slow_get = tokio::spawn(async move { slow_source.get("payments").await });
        entered_first_get.notified().await;

        // GET #2 (ticket 2) runs while cache is still empty and completes with generation 2.
        let newer = source
            .get("payments")
            .await
            .expect("newer get")
            .expect("some project");
        assert_eq!(newer.metadata.generation, Some(2));

        // Release GET #1 (generation 1); it must NOT overwrite generation 2 in the cache.
        release_first_get.notify_one();
        let older = slow_get
            .await
            .expect("join")
            .expect("older get")
            .expect("some project");
        assert_eq!(older.metadata.generation, Some(1));

        // Cached read must still serve generation 2 without issuing a third GET.
        let cached = source
            .get("payments")
            .await
            .expect("cached get")
            .expect("some project");
        assert_eq!(
            cached.metadata.generation,
            Some(2),
            "late completion of an older GET must not overwrite a newer cached snapshot"
        );
        assert_eq!(
            get_count.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "the third read must be served from cache"
        );
    }

    /// An older slow `200` `GET` that completes after a newer `404` `GET` observed the project's
    /// deletion must not resurrect the deleted `AppProject` in the cache.
    #[tokio::test]
    async fn older_200_get_cannot_repopulate_cache_after_newer_404_get() {
        let entered_first_get = Arc::new(tokio::sync::Notify::new());
        let release_first_get = Arc::new(tokio::sync::Notify::new());
        let get_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let entered = Arc::clone(&entered_first_get);
        let release = Arc::clone(&release_first_get);
        let gets = Arc::clone(&get_count);
        let client = kube::Client::new(
            tower::service_fn(move |_request: http::Request<kube::client::Body>| {
                let entered = Arc::clone(&entered);
                let release = Arc::clone(&release);
                let gets = Arc::clone(&gets);
                async move {
                    let call = gets.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let (status, body) = if call == 0 {
                        entered.notify_one();
                        release.notified().await;
                        (200_u16, project_json_with_generation("payments", 1))
                    } else {
                        (
                            404_u16,
                            serde_json::json!({
                                "kind": "Status",
                                "apiVersion": "v1",
                                "status": "Failure",
                                "message": "appprojects.ferriscd.io \"payments\" not found",
                                "reason": "NotFound",
                                "details": {
                                    "name": "payments",
                                    "group": "ferriscd.io",
                                    "kind": "appprojects"
                                },
                                "code": 404
                            }),
                        )
                    };
                    let bytes = serde_json::to_vec(&body).expect("serializable body");
                    Ok::<_, std::convert::Infallible>(
                        http::Response::builder()
                            .status(status)
                            .header("content-type", "application/json")
                            .body(kube::client::Body::from(bytes))
                            .expect("valid response"),
                    )
                }
            }),
            CONTROL_PLANE_NAMESPACE,
        );

        let source = ApiProjectSource::in_control_plane(client);

        // Start GET #1 (ticket 1, will return 200 for the now-deleted project) and pause it.
        let slow_source = source.clone();
        let slow_get = tokio::spawn(async move { slow_source.get("payments").await });
        entered_first_get.notified().await;

        // Newer GET #2 (ticket 2) observes 404 (project deleted) and advances the watermark.
        assert!(
            source.get("payments").await.expect("404 read").is_none(),
            "newer GET must observe the deletion"
        );

        // Release GET #1 (200); its stale snapshot must NOT be stored in the cache.
        release_first_get.notify_one();
        assert!(
            slow_get.await.expect("join").expect("slow get").is_some(),
            "the in-flight call itself still returns the body it read"
        );
        assert!(
            source.cache().is_empty(),
            "an older 200 GET must not resurrect a deleted project after a newer 404 GET"
        );

        // Subsequent read must hit the API server and continue observing 404.
        assert!(
            source
                .get("payments")
                .await
                .expect("post-delete read")
                .is_none(),
            "deleted project must not be served from cache"
        );
        assert_eq!(get_count.load(std::sync::atomic::Ordering::SeqCst), 3);
    }
}
