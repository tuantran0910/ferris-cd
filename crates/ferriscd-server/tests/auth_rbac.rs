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

#![allow(clippy::expect_used, clippy::unwrap_used)]
//! HTTP-level tests for API authentication and project-scoped authorization.
//!
//! Everything runs in-process with `tower::ServiceExt::oneshot`: the *real* router, the *real*
//! middleware chain, the *real* RBAC matcher and the *real* diff/list DTOs, with only the cluster
//! and the `TokenReview` call replaced by fakes. The two fakes are deliberately the only seams:
//!
//! * [`Tokens`] is a table of `token -> identity` with a call counter, so the positive cache, the
//!   `401` paths and the "one review per identity per 30 s" claim are all asserted, not assumed.
//! * the policy is a real [`RbacPolicy`] parsed from the documented YAML, exactly as the binary
//!   parses `ferriscd-rbac-cm`.
//!
//! The live `TokenReview` round trip against a real API server is
//! `tests/integration/v1_0_control_plane_auth.rs` (`#[ignore]`, `kind` only).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::http::{HeaderValue, Request, StatusCode, header};
use ferriscd_controller::DiffPreview;
use ferriscd_crd::{AppProject, Application};
use ferriscd_engine::diff::{DiffSummary, IgnoreRuleSet, ResourceDiff};
use ferriscd_engine::manifest::ResourceKey;
use ferriscd_server::auth::{AuthPolicy, AuthenticatedIdentity, IdentityCache, TokenAuthenticator};
use ferriscd_server::error::ApiError;
use ferriscd_server::rbac::RbacPolicy;
use ferriscd_server::state::{
    AppState, ApplicationSource, ChildNode, ClusterCatalog, ClusterEntry, DiffSource, GraphRequest,
    GraphTraversal, InventoryReader, LiveResourceState, OperationRequest, OperationWriter,
    ProjectCatalog, Readiness, SeamFuture, WorkloadGraphSource,
};
use ferriscd_server::webhooks::{self, RefreshSink, RefreshTarget, WebhookConfig, WebhookSecret};
use serde_json::{Value, json};
use tower::ServiceExt;

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

/// The identity a valid token resolves to, as Kubernetes would report it for a `ServiceAccount`.
const TEAM_USER: &str = "system:serviceaccount:ferriscd-system:payments-deployer";
const TEAM_GROUP: &str = "payments-team";
const ADMIN_USER: &str = "system:serviceaccount:ferriscd-system:platform-admin";
const ADMIN_GROUP: &str = "platform-admins";
const TENANT_A_USER: &str = "system:serviceaccount:ferriscd-system:tenant-a";
const TENANT_A_GROUP: &str = "tenant-a";

/// The policy an operator publishes in `ferriscd-rbac-cm`.
///
/// `payments-team` is a **read-only** tenant (get + diff); `tenant-a` owns a different project;
/// `platform-admins` is the wildcard admin used by the "admin" test.
const POLICY: &str = r#"
rules:
  - subject: {kind: group, name: platform-admins}
    project: "*"
    actions: [admin]
  - subject: {kind: group, name: payments-team}
    project: payments
    actions: [get, diff]
  - subject: {kind: group, name: tenant-a}
    project: tenant-a
    actions: [get, diff, sync]
"#;

fn application(namespace: &str, name: &str, project: &str) -> Application {
    let spec: ferriscd_crd::ApplicationSpec = serde_json::from_value(json!({
        "project": project,
        "source": {
            "git": {
                "repoURL": "https://github.com/example/payment-service.git",
                "targetRevision": "main",
                "path": "deploy",
            },
            "renderer": {"plainYaml": {}},
        },
        "destination": {"cluster": "in-cluster", "namespace": "payments"},
    }))
    .expect("a valid ApplicationSpec");
    let mut app = Application::new(name, spec);
    app.metadata.namespace = Some(namespace.to_owned());
    app.metadata.resource_version = Some("42".to_owned());
    app.status = Some(ferriscd_crd::status::ApplicationStatus {
        history: vec![ferriscd_crd::status::RevisionHistoryEntry::new(
            7,
            Some("8f3a1c2".to_owned()),
            timestamp(),
        )],
        ..ferriscd_crd::status::ApplicationStatus::default()
    });
    app
}

fn timestamp() -> k8s_openapi::apimachinery::pkg::apis::meta::v1::Time {
    serde_json::from_value(serde_json::json!("2027-01-15T10:30:00Z"))
        .expect("a valid RFC 3339 timestamp")
}

/// The cluster, replaced by a table: the only fake state the handlers read.
struct Apps(Vec<Application>);

impl ApplicationSource for Apps {
    fn list(&self) -> SeamFuture<'_, Vec<Application>> {
        Box::pin(async { Ok(self.0.clone()) })
    }

    fn get(&self, namespace: &str, name: &str) -> SeamFuture<'_, Option<Application>> {
        let found = self
            .0
            .iter()
            .find(|app| {
                app.metadata.namespace.as_deref() == Some(namespace)
                    && app.metadata.name.as_deref() == Some(name)
            })
            .cloned();
        Box::pin(async move { Ok(found) })
    }
}

struct Projects(Vec<AppProject>);

impl ProjectCatalog for Projects {
    fn list(&self) -> SeamFuture<'_, Vec<AppProject>> {
        Box::pin(async { Ok(self.0.clone()) })
    }
}

struct Clusters(Vec<ClusterEntry>);

impl ClusterCatalog for Clusters {
    fn list(&self) -> Vec<ClusterEntry> {
        self.0.clone()
    }
}

/// Records every `ferriscd.io/operation` write, so a `403` can be proven to have written nothing.
#[derive(Default)]
struct Operations {
    requests: Mutex<Vec<(String, String, OperationRequest)>>,
}

impl OperationWriter for Operations {
    fn request<'a>(
        &'a self,
        namespace: &'a str,
        name: &'a str,
        _resource_version: Option<&'a str>,
        operation: OperationRequest,
    ) -> SeamFuture<'a, ()> {
        Box::pin(async move {
            self.requests
                .lock()
                .map_err(|_| ApiError::backend(&"poisoned test state"))?
                .push((namespace.to_owned(), name.to_owned(), operation));
            Ok(())
        })
    }
}

struct NoInventory;

impl InventoryReader for NoInventory {
    fn read<'a>(
        &'a self,
        _app: &'a Application,
        _traversal: &'a GraphTraversal,
    ) -> SeamFuture<'a, Vec<LiveResourceState>> {
        Box::pin(async { Ok(Vec::new()) })
    }
}

struct NoGraph;

impl WorkloadGraphSource for NoGraph {
    fn children<'a>(
        &'a self,
        _traversal: &'a GraphTraversal,
        _parent: &GraphRequest<'_>,
    ) -> SeamFuture<'a, Vec<ChildNode>> {
        Box::pin(async { Ok(Vec::new()) })
    }
}

/// A diff source that returns one `OutOfSync` `Secret`, i.e. the redaction path really runs.
struct SecretsDiff;

impl DiffSource for SecretsDiff {
    fn diff<'a>(&'a self, _app: &'a Application) -> SeamFuture<'a, DiffPreview> {
        Box::pin(async {
            let key = ResourceKey::new("", "Secret", Some("payments".to_owned()), "db");
            let live = json!({
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {"name": "db", "namespace": "payments"},
                "data": {"password": "b2xkLXBhc3N3b3Jk"},
            });
            let predicted = json!({
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {"name": "db", "namespace": "payments"},
                "data": {"password": "bmV3LXBhc3N3b3Jk"},
            });
            let diff = ResourceDiff::compare(&key, &live, &predicted, &IgnoreRuleSet::default());
            let diffs = vec![diff];
            Ok(DiffPreview {
                revision: "8f3a1c2".to_owned(),
                summary: DiffSummary::from_diffs(&diffs),
                desired: diffs.len(),
                would_sync: true,
                policy_violations: Vec::new(),
                diffs,
            })
        })
    }
}

struct Ready;

impl Readiness for Ready {
    fn is_ready(&self) -> bool {
        true
    }
}

struct Sink;

impl RefreshSink for Sink {
    fn refresh(&self, _target: RefreshTarget) -> SeamFuture<'_, ()> {
        Box::pin(async { Ok(()) })
    }
}

// ---------------------------------------------------------------------------
// The fake `TokenReview`
// ---------------------------------------------------------------------------

/// A `TokenReview` replacement: a token table plus a counter of how many reviews it performed.
///
/// The counter is what makes the cache tests real — "the second request did not call Kubernetes" is
/// only observable if the call is counted.
#[derive(Default)]
struct Tokens {
    identities: BTreeMap<String, AuthenticatedIdentity>,
    reviews: Mutex<Vec<String>>,
    failure: Option<ApiError>,
}

impl Tokens {
    fn with_policy_identities() -> Self {
        Self {
            identities: BTreeMap::from([
                (
                    "team-token".to_owned(),
                    AuthenticatedIdentity::new(TEAM_USER, vec![TEAM_GROUP.to_owned()]),
                ),
                (
                    "admin-token".to_owned(),
                    AuthenticatedIdentity::new(ADMIN_USER, vec![ADMIN_GROUP.to_owned()]),
                ),
                (
                    "tenant-a-token".to_owned(),
                    AuthenticatedIdentity::new(TENANT_A_USER, vec![TENANT_A_GROUP.to_owned()]),
                ),
            ]),
            ..Self::default()
        }
    }

    fn reviews(&self) -> Vec<String> {
        self.reviews.lock().expect("test state").clone()
    }
}

impl TokenAuthenticator for Tokens {
    fn authenticate<'a>(&'a self, token: &'a str) -> SeamFuture<'a, Option<AuthenticatedIdentity>> {
        self.reviews
            .lock()
            .expect("test state")
            .push(token.to_owned());
        if let Some(failure) = &self.failure {
            return Box::pin(async move { Err(failure.clone()) });
        }
        let identity = self.identities.get(token).cloned();
        Box::pin(async move { Ok(identity) })
    }
}

// ---------------------------------------------------------------------------
// State + HTTP helpers
// ---------------------------------------------------------------------------

fn policy() -> Arc<RbacPolicy> {
    Arc::new(RbacPolicy::parse(POLICY).expect("the documented policy parses"))
}

fn state_with(
    apps: Vec<Application>,
    tokens: Arc<Tokens>,
    policy: Arc<RbacPolicy>,
    cache: IdentityCache,
) -> AppState {
    let project = |name: &str| -> AppProject {
        serde_json::from_value(json!({
            "apiVersion": "ferriscd.io/v1alpha1",
            "kind": "AppProject",
            "metadata": {"name": name, "namespace": "ferriscd-system"},
            "spec": {"destinations": [{"cluster": "in-cluster", "namespace": "*"}]},
        }))
        .expect("a valid AppProject")
    };
    AppState::new(
        Arc::new(Apps(apps)),
        Arc::new(Projects(vec![
            project("payments"),
            project("tenant-a"),
            project("tenant-b"),
        ])),
        Arc::new(Clusters(vec![ClusterEntry {
            name: "in-cluster".to_owned(),
            in_cluster: true,
        }])),
        Arc::new(Operations::default()),
        Arc::new(NoInventory),
        Arc::new(NoGraph),
        Arc::new(SecretsDiff),
        Arc::new(Ready),
    )
    .with_refresh_sink(Arc::new(Sink))
    .with_auth(AuthPolicy::TokenReview)
    .with_token_authenticator(tokens)
    .with_rbac(policy)
    .with_identity_cache(Arc::new(cache))
}

/// The two tenants of the multi-tenancy tests, plus one read-only tenant in `payments`.
fn tenants() -> Vec<Application> {
    vec![
        application("ferriscd-system", "payments-api", "payments"),
        application("ferriscd-system", "tenant-a-api", "tenant-a"),
        application("ferriscd-system", "tenant-b-api", "tenant-b"),
    ]
}

fn state() -> AppState {
    state_with(
        tenants(),
        Arc::new(Tokens::with_policy_identities()),
        policy(),
        IdentityCache::default(),
    )
}

async fn send(
    state: AppState,
    request: Request<Body>,
) -> (StatusCode, Value, axum::http::HeaderMap) {
    let response = ferriscd_server::router(state)
        .oneshot(request)
        .await
        .expect("the router answers");
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("a body");
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
    };
    (status, body, headers)
}

fn as_token(request: Request<Body>, token: Option<&str>) -> Request<Body> {
    match token {
        None => request,
        Some(token) => {
            let (mut parts, body) = request.into_parts();
            parts.headers.insert(
                header::AUTHORIZATION,
                HeaderValue::from_str(&format!("Bearer {token}")).expect("a header value"),
            );
            Request::from_parts(parts, body)
        }
    }
}

async fn get_as(state: AppState, path: &str, token: Option<&str>) -> (StatusCode, Value) {
    let request = Request::builder()
        .method("GET")
        .uri(path)
        .body(Body::empty())
        .expect("a request");
    let (status, body, _) = send(state, as_token(request, token)).await;
    (status, body)
}

async fn post_as(
    state: AppState,
    path: &str,
    token: Option<&str>,
    body: Value,
) -> (StatusCode, Value) {
    let request = Request::builder()
        .method("POST")
        .uri(path)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .expect("a request");
    let (status, response, _) = send(state, as_token(request, token)).await;
    (status, response)
}

const PROTECTED: [&str; 8] = [
    "/api/v1/applications",
    "/api/v1/applications/ferriscd-system/payments-api",
    "/api/v1/applications/ferriscd-system/payments-api/resources",
    "/api/v1/applications/ferriscd-system/payments-api/diff",
    "/api/v1/projects",
    // The read-only `ApplicationSet` view is protected exactly like the rest.
    "/api/v1/applicationsets",
    "/api/v1/clusters",
    "/api/v1/openapi.json",
];

// ---------------------------------------------------------------------------
// TokenReview authentication
// ---------------------------------------------------------------------------

/// **Verification:** every protected route is default-deny — a request with no bearer token
/// is `401` in the crate's error shape, with the standard `WWW-Authenticate` challenge.
#[tokio::test]
async fn a_missing_token_is_a_401_on_every_protected_route() {
    for path in PROTECTED {
        let request = Request::builder()
            .method("GET")
            .uri(path)
            .body(Body::empty())
            .expect("a request");
        let (status, body, headers) = send(state(), request).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
        assert_eq!(body["error"]["code"], "Unauthorized", "{path}");
        assert_eq!(
            headers.get(header::WWW_AUTHENTICATE),
            Some(&HeaderValue::from_static("Bearer")),
            "{path} must tell the client how to authenticate"
        );
    }
    // A protected POST is refused before its body is even decoded: `401`, not `400`.
    for path in [
        "/api/v1/applications/ferriscd-system/payments-api/sync",
        "/api/v1/applications/ferriscd-system/payments-api/rollback",
    ] {
        let (status, body) = post_as(state(), path, None, json!({"nonsense": true})).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
        assert_eq!(body["error"]["code"], "Unauthorized", "{path}");
    }
}

/// **Verification:** an invalid token is `401` — and the answer is *identical* to the
/// missing-token answer, so a caller cannot tell "no credential" from "bad credential".
#[tokio::test]
async fn an_invalid_token_is_a_401_and_never_reveals_the_token() {
    let tokens = Arc::new(Tokens::with_policy_identities());
    for token in ["not-a-token", "team-token-but-wrong"] {
        let state = state_with(
            tenants(),
            tokens.clone(),
            policy(),
            IdentityCache::default(),
        );
        let (status, body) = get_as(state, "/api/v1/applications", Some(token)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{token}");
        assert_eq!(body["error"]["code"], "Unauthorized");
        assert!(
            !body.to_string().contains(token),
            "the refusal must never echo the credential: {body}"
        );
    }
    assert_eq!(
        tokens.reviews().len(),
        2,
        "each unknown token was reviewed once"
    );

    // `Bearer ` with no credential is a malformed header, not something to send to Kubernetes.
    let unreviewed = Arc::new(Tokens::with_policy_identities());
    let state = state_with(
        tenants(),
        unreviewed.clone(),
        policy(),
        IdentityCache::default(),
    );
    let (status, body) = get_as(state.clone(), "/api/v1/applications", Some("")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"]["code"], "Unauthorized");
    assert!(
        unreviewed.reviews().is_empty(),
        "an empty credential must not cost a TokenReview"
    );
    // A non-bearer scheme is refused without a review.
    let request = Request::builder()
        .method("GET")
        .uri("/api/v1/applications")
        .header(header::AUTHORIZATION, "Basic dXNlcjpwYXNz")
        .body(Body::empty())
        .expect("a request");
    let (status, _, _) = send(state, request).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(
        unreviewed.reviews().is_empty(),
        "another scheme is not a bearer token and is never reviewed"
    );
}

/// **Verification:** a valid identity from the `TokenReview` fake reaches the handler and is
/// authorized by its own Kubernetes groups, i.e. the middleware really resolves and
/// attaches the identity rather than letting the request through anonymously.
#[tokio::test]
async fn a_valid_token_resolves_the_identity_and_authorizes_by_group() {
    let tokens = Arc::new(Tokens::with_policy_identities());
    let state = state_with(
        tenants(),
        tokens.clone(),
        policy(),
        IdentityCache::default(),
    );

    let (status, body) = get_as(state.clone(), "/api/v1/applications", Some("team-token")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let names: Vec<&str> = body["items"]
        .as_array()
        .expect("items")
        .iter()
        .filter_map(|item| item["name"].as_str())
        .collect();
    assert_eq!(
        names,
        vec!["payments-api"],
        "the resolver's group is what the RBAC policy matched: {body}"
    );
    assert_eq!(tokens.reviews(), vec!["team-token".to_owned()]);

    // The same token on a single application it may read.
    let (status, body) = get_as(
        state,
        "/api/v1/applications/ferriscd-system/payments-api",
        Some("team-token"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["application"]["project"], "payments");
}

/// **Verification:** a completed `TokenReview` is cached for 30 s per token, so a polling
/// client costs one review, and a second token costs its own.
#[tokio::test]
async fn a_successful_review_is_cached_for_every_later_request() {
    let tokens = Arc::new(Tokens::with_policy_identities());
    let state = state_with(
        tenants(),
        tokens.clone(),
        policy(),
        IdentityCache::default(),
    );

    for _ in 0..5 {
        let (status, _) = get_as(state.clone(), "/api/v1/applications", Some("team-token")).await;
        assert_eq!(status, StatusCode::OK);
    }
    assert_eq!(
        tokens.reviews(),
        vec!["team-token".to_owned()],
        "five requests with one token must cost exactly one TokenReview"
    );

    // A different credential is a different cache key, and a *rejected* credential is never cached
    // (the next request asks Kubernetes again, which is the only way a fresh token can start working).
    let (status, _) = get_as(state.clone(), "/api/v1/applications", Some("admin-token")).await;
    assert_eq!(status, StatusCode::OK);
    for _ in 0..3 {
        let (status, _) = get_as(state.clone(), "/api/v1/applications", Some("bogus")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(
        tokens.reviews(),
        vec![
            "team-token".to_owned(),
            "admin-token".to_owned(),
            "bogus".to_owned(),
            "bogus".to_owned(),
            "bogus".to_owned(),
        ],
        "negatives are not cached: a token Kubernetes just started accepting must work immediately"
    );
}

/// A cache TTL of zero disables caching, which is how the wiring proves the cache is really the
/// thing saving reviews (and not, say, a `OnceCell` in the authenticator).
#[tokio::test]
async fn a_cache_that_is_disabled_reviews_every_request() {
    let tokens = Arc::new(Tokens::with_policy_identities());
    let state = state_with(
        tenants(),
        tokens.clone(),
        policy(),
        IdentityCache::new(Duration::ZERO, 8),
    );
    for _ in 0..3 {
        let (status, _) = get_as(state.clone(), "/api/v1/applications", Some("team-token")).await;
        assert_eq!(status, StatusCode::OK);
    }
    assert_eq!(tokens.reviews().len(), 3);
}

/// **Verification:** a `TokenReview` that *errors* (API server unreachable, RBAC missing) is
/// a `401`. Failing closed is the whole point of an authentication middleware.
#[tokio::test]
async fn a_failed_token_review_refuses_the_request() {
    let tokens = Arc::new(Tokens {
        failure: Some(ApiError::backend(&"the API server is unreachable")),
        ..Tokens::with_policy_identities()
    });
    let state = state_with(tenants(), tokens, policy(), IdentityCache::default());
    let (status, body) = get_as(state, "/api/v1/applications", Some("team-token")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"]["code"], "Unauthorized");
    assert!(
        !body.to_string().contains("unreachable"),
        "the backend failure is logged, not published: {body}"
    );
}

/// **Verification:** the route groups stay disjoint. Probes carry no credential, a webhook
/// authenticates with its own secret, and only `/api/v1/*` needs a bearer token — so enabling
/// authentication cannot lock out a kubelet probe or a Git server.
#[tokio::test]
async fn the_probes_and_webhooks_are_outside_bearer_authentication() {
    let state = state().with_webhooks(WebhookConfig {
        github_secret: Some(WebhookSecret::new("s3cr3t").expect("secret")),
        debounce: Duration::ZERO,
        max_jitter: Duration::ZERO,
        ..WebhookConfig::default()
    });

    for path in ["/healthz", "/readyz"] {
        let (status, body) = get_as(state.clone(), path, None).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
    }

    // The protected group in the *same* state is denied: the split is real, not a property of one
    // particular `AppState` configuration.
    let (status, _) = get_as(state.clone(), "/api/v1/applications", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let body = br#"{"ref":"refs/heads/main","repository":{"html_url":"https://github.com/example/payment-service","default_branch":"main"}}"#.to_vec();
    let signature = {
        let digest = webhooks::hmac_sha256(b"s3cr3t", &body);
        let mut signature = String::from("sha256=");
        for byte in digest {
            signature.push_str(&format!("{byte:02x}"));
        }
        signature
    };
    let request = Request::builder()
        .method("POST")
        .uri("/api/v1/webhooks/github")
        .header(webhooks::GITHUB_SIGNATURE_HEADER, signature)
        .header(webhooks::GITHUB_DELIVERY_HEADER, "delivery-no-token")
        .header(webhooks::GITHUB_EVENT_HEADER, "push")
        .body(Body::from(body))
        .expect("a request");
    let (status, response, _) = send(state, request).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "a webhook authenticates with its secret, never a bearer token: {response}"
    );
}

/// `deny-all` refuses without even looking at the credential, and `pass-through` is the documented
/// development escape (anonymous identity, unrestricted).
#[tokio::test]
async fn deny_all_and_pass_through_are_the_two_documented_extremes() {
    let locked = state_with(
        tenants(),
        Arc::new(Tokens::with_policy_identities()),
        policy(),
        IdentityCache::default(),
    )
    .with_auth(AuthPolicy::DenyAll);
    let (status, _) = get_as(locked.clone(), "/api/v1/applications", Some("admin-token")).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "a lockdown refuses even a valid token"
    );
    assert_eq!(get_as(locked, "/healthz", None).await.0, StatusCode::OK);

    // Pass-through: no token, and the empty policy does not matter — this is the dev escape.
    let pass_through = state_with(
        tenants(),
        Arc::new(Tokens::with_policy_identities()),
        Arc::new(RbacPolicy::empty()),
        IdentityCache::default(),
    )
    .with_auth(AuthPolicy::PassThrough);
    let (status, body) = get_as(pass_through, "/api/v1/applications", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["items"].as_array().expect("items").len(),
        3,
        "pass-through is unrestricted by policy: {body}"
    );
}

// ---------------------------------------------------------------------------
// Project-scoped RBAC
// ---------------------------------------------------------------------------

/// **Verification:** a read-only identity may `get` and `diff`, and is refused (`403`) when
/// it tries to `sync` or `roll back`. Nothing is written when it is refused.
#[tokio::test]
async fn a_read_only_identity_can_read_but_never_mutate() {
    let operations = Arc::new(Operations::default());
    let mut state = state_with(
        tenants(),
        Arc::new(Tokens::with_policy_identities()),
        policy(),
        IdentityCache::default(),
    );
    state.operations = operations.clone();

    let (status, body) = get_as(
        state.clone(),
        "/api/v1/applications/ferriscd-system/payments-api",
        Some("team-token"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (status, body) = get_as(
        state.clone(),
        "/api/v1/applications/ferriscd-system/payments-api/diff",
        Some("team-token"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["resources"][0]["key"], "/Secret/payments/db");
    // The diff really is the redacted one: the policy grants `diff`, and the payload it sees is safe.
    assert!(
        !body.to_string().contains("b2xkLXBhc3N3b3Jk"),
        "a read-only or any other identity never sees a Secret value: {body}"
    );

    let (status, body) = post_as(
        state.clone(),
        "/api/v1/applications/ferriscd-system/payments-api/sync",
        Some("team-token"),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"]["code"], "Forbidden");
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("sync"),
        "the refusal names the missing action: {body}"
    );

    let (status, body) = post_as(
        state,
        "/api/v1/applications/ferriscd-system/payments-api/rollback",
        Some("team-token"),
        json!({"id": 7}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(
        operations.requests.lock().expect("state").is_empty(),
        "a refused mutation must never reach the operation writer"
    );
}

/// **Verification:** a tenant cannot see another tenant's applications, in the list or by
/// name — and the by-name answer is byte-identical to the answer for an application that does not
/// exist at all.
#[tokio::test]
async fn tenant_a_cannot_see_tenant_b_in_a_list_or_by_name() {
    let state = state();

    let (status, body) = get_as(
        state.clone(),
        "/api/v1/applications",
        Some("tenant-a-token"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let names: Vec<&str> = body["items"]
        .as_array()
        .expect("items")
        .iter()
        .filter_map(|item| item["name"].as_str())
        .collect();
    assert_eq!(names, vec!["tenant-a-api"], "{body}");
    assert!(
        !body.to_string().contains("payments-api") && !body.to_string().contains("tenant-b-api"),
        "another tenant's applications must not be in the list: {body}"
    );

    // By name: tenant-b exists, and answers exactly like a name that does not exist.
    let (hidden_status, hidden) = get_as(
        state.clone(),
        "/api/v1/applications/ferriscd-system/tenant-b-api",
        Some("tenant-a-token"),
    )
    .await;
    let (missing_status, missing) = get_as(
        state.clone(),
        "/api/v1/applications/ferriscd-system/no-such-app",
        Some("tenant-a-token"),
    )
    .await;
    assert_eq!(hidden_status, StatusCode::NOT_FOUND, "{hidden}");
    assert_eq!(
        hidden_status, missing_status,
        "an unauthorized read must not be distinguishable from a missing object"
    );
    assert_eq!(hidden["error"]["code"], missing["error"]["code"]);
    // The message is the *not found* sentence for the requested name — never "forbidden", never a
    // hint that this particular name exists. It is formatted exactly like the missing object's.
    assert_eq!(
        hidden["error"]["message"],
        "Application ferriscd-system/tenant-b-api not found"
    );
    assert_eq!(
        missing["error"]["message"], "Application ferriscd-system/no-such-app not found",
        "the two answers differ only in the name the caller themselves supplied"
    );

    // The same for the diff endpoint: an unauthorized tenant gets the missing-object answer.
    let (hidden_diff, _) = get_as(
        state.clone(),
        "/api/v1/applications/ferriscd-system/tenant-b-api/diff",
        Some("tenant-a-token"),
    )
    .await;
    assert_eq!(hidden_diff, StatusCode::NOT_FOUND);

    // And for a mutation the answer is also `404`, not `403`: a tenant with no grant at all must not
    // learn that tenant-b's application exists by trying to sync it.
    let (mutation_status, mutation_body) = post_as(
        state.clone(),
        "/api/v1/applications/ferriscd-system/tenant-b-api/sync",
        Some("tenant-a-token"),
        json!({}),
    )
    .await;
    assert_eq!(mutation_status, StatusCode::NOT_FOUND, "{mutation_body}");
    assert_eq!(mutation_body["error"]["code"], "NotFound");

    // The project catalogue is filtered the same way.
    let (status, body) = get_as(state, "/api/v1/projects", Some("tenant-a-token")).await;
    assert_eq!(status, StatusCode::OK);
    let projects: Vec<&str> = body["items"]
        .as_array()
        .expect("items")
        .iter()
        .filter_map(|item| item["name"].as_str())
        .collect();
    assert_eq!(projects, vec!["tenant-a"], "{body}");
}

/// **Verification:** the group rule is what authorizes — the username alone is not enough,
/// and a user in no group gets nothing.
#[tokio::test]
async fn group_matching_is_what_authorizes() {
    // `team-token` resolves to TEAM_USER *and* TEAM_GROUP; without the group the policy matches
    // nothing.
    let only_user = Arc::new(Tokens {
        identities: BTreeMap::from([(
            "team-token".to_owned(),
            AuthenticatedIdentity::new(TEAM_USER, Vec::new()),
        )]),
        ..Tokens::default()
    });
    let state = state_with(tenants(), only_user, policy(), IdentityCache::default());
    let (status, body) = get_as(
        state.clone(),
        "/api/v1/applications/ferriscd-system/payments-api",
        Some("team-token"),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "an identity in no group matches no rule: {body}"
    );
    let (status, body) = get_as(state, "/api/v1/applications", Some("team-token")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["items"].as_array().expect("items").len(), 0, "{body}");
}

/// **Verification:** an `admin` rule grants every action on every project.
#[tokio::test]
async fn an_admin_rule_can_do_everything_everywhere() {
    let operations = Arc::new(Operations::default());
    let mut state = state_with(
        tenants(),
        Arc::new(Tokens::with_policy_identities()),
        policy(),
        IdentityCache::default(),
    );
    state.operations = operations.clone();

    let (status, body) = get_as(state.clone(), "/api/v1/applications", Some("admin-token")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body["items"].as_array().expect("items").len(),
        3,
        "the wildcard rule sees every project: {body}"
    );
    let (status, _) = get_as(
        state.clone(),
        "/api/v1/applications/ferriscd-system/tenant-b-api/diff",
        Some("admin-token"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, body) = post_as(
        state.clone(),
        "/api/v1/applications/ferriscd-system/tenant-b-api/sync",
        Some("admin-token"),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let (status, body) = post_as(
        state,
        "/api/v1/applications/ferriscd-system/tenant-b-api/rollback",
        Some("admin-token"),
        json!({"id": 7}),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(operations.requests.lock().expect("state").len(), 2);
}

/// **Verification:** a policy that could not be loaded leaves the API denying
/// every authenticated caller — the *only* safe direction. The binary's fallback is
/// [`ferriscd_server::kube::fallback_to_deny_all`]; a malformed ConfigMap document is exactly the
/// input that reaches it.
#[tokio::test]
async fn a_malformed_policy_fails_closed() {
    let malformed =
        "rules:\n  - subject: {kind: group, name: x}\n    project: payments\n    actions: [read]\n";
    let error = RbacPolicy::parse(malformed).expect_err("`read` is not a documented action");
    let policy = ferriscd_server::kube::fallback_to_deny_all(Err(
        ferriscd_server::kube::RbacLoadError::Invalid {
            namespace: "ferriscd-system".to_owned(),
            name: ferriscd_server::rbac::RBAC_CONFIGMAP_NAME.to_owned(),
            source: error,
        },
    ));
    assert!(policy.is_empty(), "a broken policy must deny everything");

    let state = state_with(
        tenants(),
        Arc::new(Tokens::with_policy_identities()),
        Arc::new(policy),
        IdentityCache::default(),
    );
    // Even a token Kubernetes resolves is refused by the empty policy, on every path.
    let (status, body) = get_as(state.clone(), "/api/v1/applications", Some("admin-token")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["items"].as_array().expect("items").len(), 0, "{body}");
    let (status, _) = get_as(
        state.clone(),
        "/api/v1/applications/ferriscd-system/payments-api",
        Some("admin-token"),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = post_as(
        state.clone(),
        "/api/v1/applications/ferriscd-system/payments-api/sync",
        Some("admin-token"),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // The probes stay healthy: the process is up, it just authorizes nobody.
    assert_eq!(get_as(state, "/healthz", None).await.0, StatusCode::OK);
}

/// An `Application` whose project matches a rule the identity holds nothing in is *invisible*, even
/// when a different rule grants the identity `admin` on another project.
#[tokio::test]
async fn a_grant_on_one_project_does_not_leak_into_another() {
    let scoped = Arc::new(
        RbacPolicy::parse(
            r#"
rules:
  - subject: {kind: user, name: system:serviceaccount:ferriscd-system:tenant-a}
    project: tenant-a
    actions: [admin]
"#,
        )
        .expect("a policy"),
    );
    let state = state_with(
        tenants(),
        Arc::new(Tokens::with_policy_identities()),
        scoped,
        IdentityCache::default(),
    );
    let (status, body) = get_as(
        state.clone(),
        "/api/v1/applications",
        Some("tenant-a-token"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["items"].as_array().expect("items").len(), 1, "{body}");
    let (status, _) = get_as(
        state,
        "/api/v1/applications/ferriscd-system/payments-api",
        Some("tenant-a-token"),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// `/readyz` returns `503 Service Unavailable` with a secret-free reason until all three
/// control-plane readiness gates (`Application` watches, `ClusterManager` seed, and initial RBAC
/// policy load) signal `InitDone`.
#[tokio::test]
async fn readyz_flips_503_to_200_strictly_after_all_three_init_done_gates() {
    let readiness = ferriscd_controller::ControlPlaneReadiness::new();
    let state = state_with(
        tenants(),
        Arc::new(Tokens::with_policy_identities()),
        policy(),
        IdentityCache::default(),
    )
    .with_readiness(Arc::new(
        ferriscd_server::kube::KubeControlPlaneReadiness::new(readiness.clone()),
    ));

    // Cold pod: 503 with secret-free reason.
    let (status, body) = get_as(state.clone(), "/readyz", None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["status"], "not ready");
    assert!(
        body["reason"]
            .as_str()
            .is_some_and(|r| r.contains("application watch")
                && r.contains("cluster registry seed")
                && r.contains("RBAC policy")),
        "{body}"
    );

    // Two of three gates done: still 503.
    readiness.mark_clusters_seeded();
    readiness.mark_rbac_loaded();
    let (status, body) = get_as(state.clone(), "/readyz", None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(
        body["reason"]
            .as_str()
            .is_some_and(|r| r.contains("application watch") && !r.contains("RBAC")),
        "{body}"
    );

    // Final gate signals InitDone: 200 OK with no reason.
    readiness.mark_controllers_ready();
    let (status, body) = get_as(state, "/readyz", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "ready");
    assert!(body.get("reason").is_none(), "{body}");
}

/// Live `RbacPolicyStore` updates take effect immediately on the running router without
/// restart; invalid updates retain the last known-good policy; ConfigMap deletion fails closed.
#[tokio::test]
async fn live_rbac_reload_transitions_403_to_200_and_deletion_fails_closed() {
    let store = ferriscd_server::RbacPolicyStore::new(
        RbacPolicy::parse(POLICY).expect("valid initial policy"),
    );
    let state = state_with(
        tenants(),
        Arc::new(Tokens::with_policy_identities()),
        Arc::new(RbacPolicy::empty()),
        IdentityCache::default(),
    )
    .with_rbac_store(store.clone());

    // Initially `payments-team` is read-only: sync is 403 Forbidden.
    let (status, _) = post_as(
        state.clone(),
        "/api/v1/applications/ferriscd-system/payments-api/sync",
        Some("team-token"),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Live ConfigMap update grants `sync` to `payments-team`: takes effect immediately (`202`).
    let expanded = r#"
rules:
  - subject: {kind: group, name: payments-team}
    project: payments
    actions: [get, diff, sync]
"#;
    assert_eq!(
        store.apply_event(ferriscd_server::RbacConfigMapEvent::Applied(Some(
            expanded.to_owned()
        ))),
        ferriscd_controller::RbacReloadOutcome::Ok
    );
    let (status, _) = post_as(
        state.clone(),
        "/api/v1/applications/ferriscd-system/payments-api/sync",
        Some("team-token"),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);

    // Malformed update retains last known-good policy (still authorized).
    assert_eq!(
        store.apply_event(ferriscd_server::RbacConfigMapEvent::Applied(Some(
            "rules: [not-valid".to_owned()
        ))),
        ferriscd_controller::RbacReloadOutcome::Error
    );
    let (status, _) = get_as(
        state.clone(),
        "/api/v1/applications/ferriscd-system/payments-api",
        Some("team-token"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Deleting `ferriscd-rbac-cm` transitions immediately to default-deny (404 hides existence).
    assert_eq!(
        store.apply_event(ferriscd_server::RbacConfigMapEvent::Deleted),
        ferriscd_controller::RbacReloadOutcome::Deleted
    );
    let (status, _) = get_as(
        state,
        "/api/v1/applications/ferriscd-system/payments-api",
        Some("team-token"),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// `GET /api/v1/clusters` hides clusters belonging exclusively to another
/// tenant's `AppProject`, while wildcard `*` and `PassThrough` still see the full registry.
#[tokio::test]
async fn list_clusters_hides_cross_tenant_clusters() {
    struct MultiClusterCatalog;
    impl ClusterCatalog for MultiClusterCatalog {
        fn list(&self) -> Vec<ClusterEntry> {
            vec![
                ClusterEntry {
                    name: "in-cluster".to_owned(),
                    in_cluster: true,
                },
                ClusterEntry {
                    name: "eu-payments-prod".to_owned(),
                    in_cluster: false,
                },
                ClusterEntry {
                    name: "tenant-a-cluster".to_owned(),
                    in_cluster: false,
                },
            ]
        }
    }

    struct ScopedProjects(Vec<AppProject>);
    impl ProjectCatalog for ScopedProjects {
        fn list(&self) -> SeamFuture<'_, Vec<AppProject>> {
            Box::pin(async { Ok(self.0.clone()) })
        }
    }

    let project_with_clusters = |name: &str, clusters: &[&str]| -> AppProject {
        let destinations: Vec<Value> = clusters
            .iter()
            .map(|c| json!({ "cluster": c, "namespace": "*" }))
            .collect();
        let spec: ferriscd_crd::AppProjectSpec = serde_json::from_value(json!({
            "destinations": destinations,
        }))
        .expect("valid AppProjectSpec");
        AppProject::new(name, spec)
    };

    let mut state = state_with(
        tenants(),
        Arc::new(Tokens::with_policy_identities()),
        policy(),
        IdentityCache::default(),
    );
    state.clusters = Arc::new(MultiClusterCatalog);
    state.projects = Arc::new(ScopedProjects(vec![
        project_with_clusters("payments", &["in-cluster", "eu-payments-*"]),
        project_with_clusters("tenant-a", &["tenant-a-cluster"]),
    ]));

    // `payments-team` sees `in-cluster` + `eu-payments-prod`, NEVER `tenant-a-cluster`.
    let (status, body) = get_as(state.clone(), "/api/v1/clusters", Some("team-token")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let names: Vec<&str> = body["items"]
        .as_array()
        .expect("items")
        .iter()
        .filter_map(|item| item["name"].as_str())
        .collect();
    assert_eq!(names, vec!["in-cluster", "eu-payments-prod"]);

    // `tenant-a` sees ONLY `tenant-a-cluster`, NEVER `in-cluster` or `eu-payments-prod`.
    let (status, body) = get_as(state.clone(), "/api/v1/clusters", Some("tenant-a-token")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let names: Vec<&str> = body["items"]
        .as_array()
        .expect("items")
        .iter()
        .filter_map(|item| item["name"].as_str())
        .collect();
    assert_eq!(names, vec!["tenant-a-cluster"]);

    // `platform-admins` sees all visible project clusters (3).
    let (status, body) = get_as(state.clone(), "/api/v1/clusters", Some("admin-token")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let names: Vec<&str> = body["items"]
        .as_array()
        .expect("items")
        .iter()
        .filter_map(|item| item["name"].as_str())
        .collect();
    assert_eq!(
        names,
        vec!["in-cluster", "eu-payments-prod", "tenant-a-cluster"]
    );

    // Caller with zero project grants sees an empty list (never leaks cluster names or count).
    let mut empty_policy_state = state.clone();
    empty_policy_state.rbac = ferriscd_server::RbacPolicyStore::empty();
    let (status, body) = get_as(empty_policy_state, "/api/v1/clusters", Some("team-token")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["items"].as_array().expect("items").len(), 0);

    // Wildcard destinations (`cluster: "*"`) expose every registered cluster.
    let mut wildcard_state = state.clone();
    wildcard_state.projects = Arc::new(ScopedProjects(vec![project_with_clusters(
        "wildcard",
        &["*"],
    )]));
    let (status, body) = get_as(wildcard_state, "/api/v1/clusters", Some("admin-token")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["items"].as_array().expect("items").len(),
        3,
        "a wildcard destination must see every cluster"
    );

    // A visible project with an empty `destinations` list exposes no clusters.
    let mut empty_destinations_state = state.clone();
    empty_destinations_state.projects =
        Arc::new(ScopedProjects(vec![project_with_clusters("empty", &[])]));
    let (status, body) = get_as(
        empty_destinations_state,
        "/api/v1/clusters",
        Some("admin-token"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["items"].as_array().expect("items").len(),
        0,
        "an empty destinations list must not fall back to every cluster"
    );

    // Unrestricted `PassThrough` sees the full registry.
    let pass_through = state.with_auth(AuthPolicy::PassThrough);
    let (status, body) = get_as(pass_through, "/api/v1/clusters", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["items"].as_array().expect("items").len(), 3);
}
