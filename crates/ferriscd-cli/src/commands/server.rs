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

//! `ferriscd server` — run the controller **and** the in-process REST API in one process.
//!
//! This is the modular monolith of ADR-002 in one command: one `kube::Client`, one `RepoCache`, one
//! renderer cache, one `ClusterManager`, one `DiscoveryCache` and one `SyncPipeline`, shared by the
//! reconcile loops and by `GET .../diff` / `GET .../resources`. There is no second process and no
//! state to keep in sync.
//!
//! Shutdown is **unified**: this command owns the single `SIGINT`/`SIGTERM` listener, cancels one
//! [`CancellationToken`](tokio_util::sync::CancellationToken), and the controller (including a held
//! leader `Lease`) and the API server both drain from that one decision.
//!
//! `ferriscd server openapi` exports the OpenAPI 3.1 contract instead of serving, which is what keeps
//! `docs/api/openapi.json` (and the TypeScript client generated from it) honest.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context as _, Result};
use clap::{Args, Subcommand};
use ferriscd_server::{AuthPolicy, WebhookSecret};

use crate::commands::controller::{ControllerArgs, run_options};

/// Arguments for `ferriscd server`.
///
/// `Debug` is written by hand: two of the fields are webhook credentials, and a derived `Debug`
/// would print them the first time anybody logged the parsed arguments.
#[derive(Args)]
pub struct ServerArgs {
    /// Controller flags (`--namespace`, `--allow-local-repos`, `--leader-election`, ...).
    ///
    /// `ferriscd server` runs the controller, so it accepts exactly the same flags.
    #[command(flatten)]
    pub controller: ControllerArgs,

    /// Address the REST API listens on (health/readiness probes included).
    ///
    /// Defaults to loopback: publishing an API is a deliberate act, not a default. The protected
    /// routes authenticate with `TokenReview` (`--auth-policy token-review`), so binding `0.0.0.0`
    /// is defensible in a cluster — do it explicitly, and put a TLS-terminating `Service`/Ingress in
    /// front of it.
    #[arg(
        long = "api-addr",
        value_name = "ADDR",
        default_value = ferriscd_server::DEFAULT_API_ADDR
    )]
    pub api_addr: String,

    /// How the bearer-protected `/api/v1/*` routes are authenticated.
    ///
    /// `token-review` (the default) validates `Authorization: Bearer <token>` with a Kubernetes
    /// `TokenReview`, caching a successful review for 30 s. `oidc` validates an OIDC JWT locally
    /// against the IdP's JWKS and `token-review-or-oidc` accepts either. `pass-through` is
    /// an explicit **development** escape hatch: every protected request is allowed and annotated
    /// anonymous, so it must stay on a loopback address. `deny-all` is a lockdown that refuses every
    /// protected request with `401` without calling the API server. Falls back to
    /// `FERRISCD_AUTH_POLICY`.
    ///
    /// A `token-review` server also needs the `ferriscd-rbac-cm` ConfigMap (project-scoped
    /// authorization); without it every authenticated request is refused (default-deny).
    /// `oidc` and `token-review-or-oidc` additionally need `--oidc-issuer` and `--oidc-client-id`.
    #[arg(
        long = "auth-policy",
        value_name = "POLICY",
        env = "FERRISCD_AUTH_POLICY",
        default_value = "token-review"
    )]
    pub auth_policy: AuthPolicy,

    /// Audiences accepted for Kubernetes tokens. Omit to use the API server's default audience.
    #[arg(
        long = "token-review-audiences",
        value_delimiter = ',',
        env = "FERRISCD_TOKEN_REVIEW_AUDIENCES"
    )]
    pub token_review_audiences: Vec<String>,

    /// OIDC issuer URL, exactly as it appears in the token's `iss` claim.
    ///
    /// Required when `--auth-policy` is `oidc` or `token-review-or-oidc`; `https://` only (see
    /// `--oidc-insecure-http` for a local IdP on `kind`). Falls back to `FERRISCD_OIDC_ISSUER`.
    #[arg(long = "oidc-issuer", value_name = "URL", env = "FERRISCD_OIDC_ISSUER")]
    pub oidc_issuer: Option<String>,

    /// OAuth client id this server is registered as; the token's `aud` must contain it.
    ///
    /// Falls back to `FERRISCD_OIDC_CLIENT_ID`.
    #[arg(
        long = "oidc-client-id",
        value_name = "ID",
        env = "FERRISCD_OIDC_CLIENT_ID"
    )]
    pub oidc_client_id: Option<String>,

    /// Mandatory prefix applied to the OIDC `sub` claim.
    ///
    /// Never empty: without it an IdP claim of `system:masters` would *be* the Kubernetes group.
    #[arg(
        long = "oidc-username-prefix",
        value_name = "PREFIX",
        env = "FERRISCD_OIDC_USERNAME_PREFIX",
        default_value = ferriscd_server::oidc::DEFAULT_USERNAME_PREFIX
    )]
    pub oidc_username_prefix: String,

    /// Mandatory prefix applied to every OIDC group claim.
    #[arg(
        long = "oidc-groups-prefix",
        value_name = "PREFIX",
        env = "FERRISCD_OIDC_GROUPS_PREFIX",
        default_value = ferriscd_server::oidc::DEFAULT_GROUPS_PREFIX
    )]
    pub oidc_groups_prefix: String,

    /// Comma-separated scopes `GET /api/v1/auth/config` advertises to the Web UI and the CLI.
    #[arg(
        long = "oidc-scopes",
        value_name = "SCOPES",
        env = "FERRISCD_OIDC_SCOPES",
        default_value = "openid,profile,email"
    )]
    pub oidc_scopes: String,

    /// Allow a plain-`http://` OIDC issuer.
    ///
    /// **Development only** (a Dex instance on a `kind` cluster): in production the issuer must be
    /// `https://`, and the flag exists so a local experiment does not need a TLS IdP.
    #[arg(long = "oidc-insecure-http")]
    pub oidc_insecure_http: bool,

    /// Enable the optional server-side (BFF) OIDC session flow.
    ///
    /// The browser then holds an AEAD-sealed `HttpOnly; Secure; SameSite=Lax` cookie instead of a
    /// token, which survives a hard refresh at the cost of the server holding the session. Requires
    /// `--oidc-bff-redirect-uri` and `--oidc-bff-session-key-file`. Off by default: the SPA's own
    /// in-memory PKCE flow needs no server-side state and is the stronger XSS posture.
    #[arg(long = "oidc-bff-enabled")]
    pub oidc_bff_enabled: bool,

    /// The **exact** redirect URI registered at the IdP for the BFF flow.
    ///
    /// e.g. `https://ferriscd.example.com/api/v1/auth/callback`. Any other `redirect_uri` a client
    /// supplies to `GET /api/v1/auth/login` is refused, so this route can never become an open
    /// redirect.
    #[arg(
        long = "oidc-bff-redirect-uri",
        value_name = "URL",
        env = "FERRISCD_OIDC_BFF_REDIRECT_URI"
    )]
    pub oidc_bff_redirect_uri: Option<String>,

    /// File holding the 256-bit key that seals the BFF session cookie.
    ///
    /// Mount the `ferriscd.io/secret-type: oidc` `Secret` and point this at its `sessionKey` entry;
    /// the file may hold raw bytes or base64. Read once at startup and never logged.
    #[arg(
        long = "oidc-bff-session-key-file",
        value_name = "PATH",
        env = "FERRISCD_OIDC_BFF_SESSION_KEY_FILE"
    )]
    pub oidc_bff_session_key_file: Option<PathBuf>,

    /// Where the browser lands after a successful BFF sign-in (a same-origin path).
    #[arg(
        long = "oidc-bff-post-login-path",
        value_name = "PATH",
        default_value = ferriscd_server::auth_bff::DEFAULT_POST_LOGIN_PATH
    )]
    pub oidc_bff_post_login_path: String,

    /// BFF session lifetime, in seconds (at most 12 hours).
    #[arg(
        long = "oidc-bff-session-seconds",
        value_name = "SECONDS",
        default_value_t = ferriscd_server::auth_bff::DEFAULT_SESSION_TTL.as_secs()
    )]
    pub oidc_bff_session_seconds: u64,

    /// Immediate proxy networks trusted to append X-Forwarded-For for BFF login.
    #[arg(long, value_delimiter = ',')]
    pub trusted_proxy_cidrs: Vec<String>,

    /// BFF login attempts allowed per client per minute.
    #[arg(long, default_value = "8")]
    pub bff_logins_per_minute: std::num::NonZeroUsize,

    /// Maximum concurrent application event streams per API process.
    #[arg(long, default_value_t = ferriscd_server::state::DEFAULT_SSE_GLOBAL_LIMIT)]
    pub sse_global_limit: usize,

    /// Maximum concurrent application event streams per authenticated subject.
    #[arg(long, default_value_t = ferriscd_server::state::DEFAULT_SSE_SUBJECT_LIMIT)]
    pub sse_subject_limit: usize,

    /// GitHub webhook secret (HMAC-SHA256 key for `X-Hub-Signature-256`).
    ///
    /// Without it `POST /api/v1/webhooks/github` answers `422`: an unverified webhook is never
    /// accepted. Falls back to `FERRISCD_GITHUB_WEBHOOK_SECRET`, which is the recommended way (a
    /// flag is visible in `ps`).
    #[arg(
        long = "github-webhook-secret",
        value_name = "SECRET",
        env = "FERRISCD_GITHUB_WEBHOOK_SECRET",
        hide_env_values = true
    )]
    pub github_webhook_secret: Option<String>,

    /// GitLab webhook token (shared secret for `X-Gitlab-Token`).
    ///
    /// Falls back to `FERRISCD_GITLAB_WEBHOOK_TOKEN`. GitLab signs nothing, so this token is the
    /// whole authentication for `/api/v1/webhooks/gitlab`.
    #[arg(
        long = "gitlab-webhook-token",
        value_name = "TOKEN",
        env = "FERRISCD_GITLAB_WEBHOOK_TOKEN",
        hide_env_values = true
    )]
    pub gitlab_webhook_token: Option<String>,

    /// Per-repository webhook debounce window, in seconds.
    ///
    /// A monorepo push that matches 50 `Application`s is coalesced into one fan-out after this
    /// window instead of fifty simultaneous reconciles.
    #[arg(
        long = "webhook-debounce-seconds",
        value_name = "SECONDS",
        default_value_t = 2
    )]
    pub webhook_debounce_seconds: u64,

    /// Maximum per-`Application` delay inside one webhook fan-out, in milliseconds.
    #[arg(
        long = "webhook-max-jitter-millis",
        value_name = "MILLIS",
        default_value_t = 500
    )]
    pub webhook_max_jitter_millis: u64,

    /// Optional action instead of serving.
    #[command(subcommand)]
    pub command: Option<ServerCommand>,
}

impl std::fmt::Debug for ServerArgs {
    /// Never prints a webhook secret or token: the parsed arguments are logged at startup and may be
    /// shown by a panic message.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerArgs")
            .field("controller", &self.controller)
            .field("api_addr", &self.api_addr)
            .field("metrics_addr", &self.controller.metrics_addr)
            .field("auth_policy", &self.auth_policy)
            .field("oidc_issuer", &self.oidc_issuer)
            .field("oidc_client_id", &self.oidc_client_id)
            .field("oidc_username_prefix", &self.oidc_username_prefix)
            .field("oidc_groups_prefix", &self.oidc_groups_prefix)
            .field("oidc_scopes", &self.oidc_scopes)
            .field("oidc_insecure_http", &self.oidc_insecure_http)
            .field("oidc_bff_enabled", &self.oidc_bff_enabled)
            .field("oidc_bff_redirect_uri", &self.oidc_bff_redirect_uri)
            .field(
                "oidc_bff_session_key_file",
                &redacted(self.oidc_bff_session_key_file.is_some()),
            )
            .field("oidc_bff_post_login_path", &self.oidc_bff_post_login_path)
            .field("oidc_bff_session_seconds", &self.oidc_bff_session_seconds)
            .field(
                "github_webhook_secret",
                &redacted(self.github_webhook_secret.is_some()),
            )
            .field(
                "gitlab_webhook_token",
                &redacted(self.gitlab_webhook_token.is_some()),
            )
            .field("webhook_debounce_seconds", &self.webhook_debounce_seconds)
            .field("webhook_max_jitter_millis", &self.webhook_max_jitter_millis)
            .field("command", &self.command)
            .finish()
    }
}

/// `Some(<redacted>)`/`None`: says whether a credential is configured, never which one.
fn redacted(configured: bool) -> Option<&'static str> {
    configured.then_some("<redacted>")
}

/// Non-serving actions of `ferriscd server`.
#[derive(Debug, Subcommand)]
pub enum ServerCommand {
    /// Write the OpenAPI 3.1 document (the TypeScript client is generated from it).
    Openapi(OpenApiArgs),
}

/// Arguments for `ferriscd server openapi`.
#[derive(Debug, Args)]
pub struct OpenApiArgs {
    /// Where to write the document.
    #[arg(
        long = "output",
        short = 'o',
        value_name = "PATH",
        default_value = "docs/api/openapi.json"
    )]
    pub output: PathBuf,

    /// Fail (exit 1) if the file on disk differs from the generated document.
    #[arg(long = "check")]
    pub check: bool,
}

/// Executes `ferriscd server` (or `ferriscd server openapi`).
pub async fn run(args: ServerArgs) -> Result<()> {
    if let Some(ServerCommand::Openapi(openapi)) = args.command {
        return export_openapi(openapi);
    }
    serve(args).await
}

/// Writes (or checks) the OpenAPI document.
///
/// # Errors
///
/// Fails when the document cannot be serialized, the file cannot be read/written, or `--check` finds
/// a stale file.
pub fn export_openapi(args: OpenApiArgs) -> Result<()> {
    let document = ferriscd_server::openapi::document_json_pretty()
        .context("the OpenAPI document could not be serialized")?;
    let document = format!("{document}\n");
    if args.check {
        let existing = std::fs::read_to_string(&args.output).with_context(|| {
            format!(
                "the committed OpenAPI document {} cannot be read; run `ferriscd server openapi`",
                args.output.display()
            )
        })?;
        anyhow::ensure!(
            existing == document,
            "{} is stale: run `ferriscd server openapi` and commit the result",
            args.output.display()
        );
        println!("{} is up to date", args.output.display());
        return Ok(());
    }
    if let Some(parent) = args.output.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("cannot create {}", parent.display()))?;
    }
    std::fs::write(&args.output, document)
        .with_context(|| format!("cannot write {}", args.output.display()))?;
    println!("wrote {}", args.output.display());
    Ok(())
}

/// Builds the webhook configuration from the flags.
///
/// # Errors
///
/// A flag that parses to an empty secret is an error rather than a silently disabled webhook: an
/// empty HMAC key or token would authenticate everyone.
fn webhook_config(args: &ServerArgs) -> Result<ferriscd_server::WebhookConfig> {
    let github_secret = match args.github_webhook_secret.as_deref() {
        None => None,
        Some(secret) => {
            Some(WebhookSecret::new(secret).context("--github-webhook-secret must not be empty")?)
        }
    };
    let gitlab_secret = match args.gitlab_webhook_token.as_deref() {
        None => None,
        Some(token) => {
            Some(WebhookSecret::new(token).context("--gitlab-webhook-token must not be empty")?)
        }
    };
    Ok(ferriscd_server::WebhookConfig {
        github_secret,
        gitlab_secret,
        debounce: Duration::from_secs(args.webhook_debounce_seconds),
        max_jitter: Duration::from_millis(args.webhook_max_jitter_millis),
        ..ferriscd_server::WebhookConfig::default()
    })
}

/// Refuses a `--metrics-addr` that resolves to the API port.
///
/// The comparison is on the **port** only: two listeners can never share a port even when their
/// addresses differ (`127.0.0.1:8080` and `0.0.0.0:8080` overlap on loopback, and a `0.0.0.0` bind
/// takes the port on every interface), so an address comparison would let that collision through to
/// a confusing "address already in use".
///
/// An unparsable value is left to the controller's own startup validation (which reports it with the
/// expected format), so this check only covers the collision it can recognise.
fn ensure_metrics_addr_differs(api: SocketAddr, metrics_addr: &str) -> Result<()> {
    if let Ok(metrics) = metrics_addr.parse::<SocketAddr>() {
        anyhow::ensure!(
            metrics.port() != api.port(),
            "--metrics-addr ({metrics}) must not use the --api-addr port ({}): the metrics \
             listener is never served on the API/webhook port, whatever address it binds",
            api.port()
        );
    }
    Ok(())
}

/// Builds the OIDC configuration from the flags, refusing an unusable one at startup.
///
/// The three refusals that matter:
///
/// * a policy that authenticates with OIDC needs an issuer and a client id — starting without them
///   would serve a policy that can never authenticate anybody (every request `401`);
/// * `--oidc-issuer`/`--oidc-client-id` without such a policy is a configuration mistake, not an
///   invitation to silently ignore the flags;
/// * the configuration itself must validate (`OidcConfig::validate`): `https`-only issuer (unless
///   the development flag), non-empty identity prefixes, a bounded clock skew.
///
/// # Errors
///
/// A human-readable message naming the flag that has to change.
fn oidc_config(args: &ServerArgs) -> Result<Option<ferriscd_server::oidc::OidcConfig>> {
    use ferriscd_server::oidc::{DEFAULT_SCOPES, OidcConfig};

    let (issuer, client_id) = match (args.oidc_issuer.as_deref(), args.oidc_client_id.as_deref()) {
        (None, None) if args.auth_policy.requires_oidc() => anyhow::bail!(
            "--auth-policy {} requires --oidc-issuer and --oidc-client-id: without them no request \
             could ever be authenticated",
            args.auth_policy.as_str()
        ),
        (None, None) => return Ok(None),
        (Some(_), None) => anyhow::bail!(
            "--oidc-issuer was given without --oidc-client-id: the token `aud` cannot be validated"
        ),
        (None, Some(_)) => anyhow::bail!(
            "--oidc-client-id was given without --oidc-issuer: the token `iss` cannot be validated"
        ),
        (Some(_), Some(_)) if !args.auth_policy.requires_oidc() => anyhow::bail!(
            "--oidc-issuer/--oidc-client-id require --auth-policy oidc or token-review-or-oidc \
             (the current policy is {})",
            args.auth_policy.as_str()
        ),
        (Some(issuer), Some(client_id)) => (issuer, client_id),
    };

    let scopes: Vec<String> = if args.oidc_scopes.trim().is_empty() {
        DEFAULT_SCOPES
            .iter()
            .map(|scope| (*scope).to_owned())
            .collect()
    } else {
        args.oidc_scopes
            .split(',')
            .map(str::trim)
            .filter(|scope| !scope.is_empty())
            .map(ToOwned::to_owned)
            .collect()
    };
    let mut config = OidcConfig::new(issuer, client_id)
        .with_username_prefix(args.oidc_username_prefix.clone())
        .with_groups_prefix(args.oidc_groups_prefix.clone())
        .with_scopes(scopes)
        .with_allow_insecure_http(args.oidc_insecure_http)
        // `OidcConfigError`'s message already names the flag that has to change, so it is the
        // top-level error rather than a context wrapping it.
        .validate()?;
    config.egress = ferriscd_engine::egress::EgressPolicy::from_allowlist_spec(
        args.controller.outbound_allow_private_cidrs.as_deref(),
    )
    .context("invalid --outbound-allow-private-cidrs")?;
    Ok(Some(config))
}

/// Builds the bearer authenticator for the configured policy.
///
/// `token-review` keeps the `TokenReview` the control plane was built with; `oidc` verifies JWTs
/// locally; `token-review-or-oidc` composes them, OIDC first, so a token carrying our issuer never
/// costs a `TokenReview`.
fn oidc_authenticator(
    policy: AuthPolicy,
    token_review: std::sync::Arc<dyn ferriscd_server::TokenAuthenticator>,
    config: ferriscd_server::oidc::OidcConfig,
) -> Result<(
    std::sync::Arc<dyn ferriscd_server::TokenAuthenticator>,
    ferriscd_server::PublicAuthConfig,
)> {
    use std::sync::Arc;

    use ferriscd_server::oidc::{
        CompositeTokenAuthenticator, HttpsJwksSource, JwksCache, OidcTokenAuthenticator,
    };

    let source = HttpsJwksSource::new(&config)?;
    let keys = Arc::new(JwksCache::new(
        Arc::new(source),
        config.jwks_min_refresh_interval,
    )?);
    // Warm-up runs in the background: the first login should not pay for the discovery round trip,
    // but a slow or unreachable IdP must not delay binding the API listener either. The cache logs
    // the outcome and retries on demand.
    let warming = Arc::clone(&keys);
    tokio::spawn(async move {
        let _ = warming.warm_up().await;
    });

    let oidc = Arc::new(OidcTokenAuthenticator::new(config.clone(), keys)?);
    let public = ferriscd_server::PublicAuthConfig::oidc(
        config.issuer.clone(),
        config.client_id.clone(),
        config.scopes.clone(),
    );
    tracing::info!(
        issuer = %config.issuer,
        client_id = %config.client_id,
        scopes = ?config.scopes,
        username_prefix = %config.username_prefix,
        groups_prefix = %config.groups_prefix,
        insecure_http = config.allow_insecure_http,
        "OIDC bearer authentication is enabled: tokens are verified locally against the IdP's JWKS"
    );
    if config.allow_insecure_http {
        tracing::warn!(
            issuer = %config.issuer,
            "--oidc-insecure-http is set: the OIDC issuer is trusted over plain HTTP. This is a \
             development escape hatch for a local IdP, never a production configuration"
        );
    }

    let authenticator: Arc<dyn ferriscd_server::TokenAuthenticator> =
        if policy == AuthPolicy::TokenReviewOrOidc {
            Arc::new(CompositeTokenAuthenticator::new(oidc, token_review))
        } else {
            oidc
        };
    Ok((authenticator, public))
}

/// Validates the optional server-side session flags and key before preparing the control plane.
async fn bff_config(
    args: &ServerArgs,
    config: &ferriscd_server::oidc::OidcConfig,
) -> Result<Option<ferriscd_server::auth_bff::BffConfig>> {
    use ferriscd_server::auth_bff::{BffConfig, SessionKey};

    if !args.oidc_bff_enabled {
        anyhow::ensure!(
            args.oidc_bff_redirect_uri.is_none() && args.oidc_bff_session_key_file.is_none(),
            "--oidc-bff-redirect-uri/--oidc-bff-session-key-file require --oidc-bff-enabled: \
             without the master switch they would silently do nothing"
        );
        return Ok(None);
    }
    let redirect_uri = args.oidc_bff_redirect_uri.clone().context(
        "--oidc-bff-enabled requires --oidc-bff-redirect-uri: the exact URI registered at the IdP",
    )?;
    let key_path = args.oidc_bff_session_key_file.clone().context(
        "--oidc-bff-enabled requires --oidc-bff-session-key-file: a 256-bit key for the session \
         cookie",
    )?;
    let material = tokio::task::spawn_blocking(move || std::fs::read(&key_path))
        .await
        .context("reading the BFF session key panicked")?
        .context("cannot read --oidc-bff-session-key-file")?;
    let key = SessionKey::from_secret_material(&material)?;
    let bff = BffConfig::new(config.issuer.clone(), config.client_id.clone())
        .with_scopes(config.scopes.clone())
        .with_redirect_uri(redirect_uri)
        .with_session_key(key)
        .with_session_ttl(std::time::Duration::from_secs(
            args.oidc_bff_session_seconds,
        ))
        .with_post_login_path(args.oidc_bff_post_login_path.clone())
        .with_allow_insecure_http(config.allow_insecure_http)
        .validate()?;
    let mut bff = bff;
    bff.egress = config.egress.clone();
    bff.trusted_proxies = args
        .trusted_proxy_cidrs
        .iter()
        .map(|network| ferriscd_controller::notifications::ssrf::Cidr::parse(network))
        .collect::<Result<Vec<_>, _>>()
        .context("invalid --trusted-proxy-cidrs")?;
    anyhow::ensure!(
        args.bff_logins_per_minute.get() <= 1024,
        "--bff-logins-per-minute must not exceed 1024"
    );
    bff.logins_per_minute = args.bff_logins_per_minute;
    Ok(Some(bff))
}

fn bff_state(
    config: ferriscd_server::auth_bff::BffConfig,
    oidc: &ferriscd_server::oidc::OidcConfig,
) -> Result<std::sync::Arc<ferriscd_server::BffState>> {
    use std::sync::Arc;

    use ferriscd_server::auth_bff::{BffState, HttpsOidcSession};

    let session = HttpsOidcSession::new(&config, oidc.ca_pem.as_deref(), oidc.http_timeout)?;
    Ok(Arc::new(BffState::new(config, Arc::new(session))?))
}

/// Builds the shared control plane and runs the controller and the API server together.
async fn serve(args: ServerArgs) -> Result<()> {
    let address: SocketAddr = args
        .api_addr
        .parse()
        .with_context(|| format!("--api-addr {:?} is not a socket address", args.api_addr))?;
    // `/metrics` gets its **own** listener. Sharing the API port would put the scrape
    // endpoint behind the same socket as the bearer-protected `/api/v1/*` surface (and the webhook
    // POSTs), which is exactly what split apart — so the collision is refused up front
    // instead of surfacing as a confusing "address already in use" from whichever bind ran second.
    ensure_metrics_addr_differs(address, &args.controller.metrics_addr)?;
    anyhow::ensure!(
        args.sse_global_limit > 0 && args.sse_subject_limit > 0,
        "application stream limits must be positive"
    );
    anyhow::ensure!(
        args.token_review_audiences
            .iter()
            .all(|value| !value.trim().is_empty()),
        "--token-review-audiences may not contain empty audiences"
    );
    let webhooks = webhook_config(&args)?;
    // Refused before any listener is bound, so a misconfigured OIDC deployment cannot start
    // into a state where every protected request answers `401`.
    let oidc = oidc_config(&args)?;
    // The optional BFF session flow is refused up front when it could not work — a session
    // cookie with no key, or no OIDC at all, must not start serving.
    if args.oidc_bff_enabled && oidc.is_none() {
        anyhow::bail!(
            "--oidc-bff-enabled requires --auth-policy oidc or token-review-or-oidc with \
             --oidc-issuer/--oidc-client-id: the server-side flow exchanges an authorization code \
             with the IdP"
        );
    }

    // Fail on invalid flags or session material before preparing the control plane.
    let bff = match oidc.as_ref() {
        Some(config) => bff_config(&args, config).await?,
        None => None,
    };

    // The ONE control plane: the same caches, registry, pipeline and discovery every handler and
    // every reconcile uses.
    let plane = ferriscd_controller::prepare(run_options(args.controller)).await?;
    // Load the initial `ferriscd-rbac-cm` snapshot (fail-closed to deny-all on
    // missing/malformed policy). Mark the RBAC readiness gate complete only when the Kubernetes API
    // read itself succeeded; on transient read failure (`RbacLoadError::Read`), `/readyz` stays 503
    // until `watch_rbac_policy`'s first `InitDone` completes.
    let (initial_rbac, rbac_api_reachable) =
        ferriscd_server::kube::load_initial_rbac_policy(&plane).await;
    let rbac_store = ferriscd_server::RbacPolicyStore::new(initial_rbac);
    if rbac_api_reachable {
        plane.readiness().mark_rbac_loaded();
    }
    let token_review = std::sync::Arc::new(
        ferriscd_server::kube::KubeTokenAuthenticator::new(plane.client().clone())
            .with_audiences(args.token_review_audiences),
    );
    let mut state = ferriscd_server::kube::app_state(&plane, webhooks)
        .with_auth(args.auth_policy)
        .with_token_authenticator(token_review.clone())
        .with_sse_limits(args.sse_global_limit, args.sse_subject_limit)
        .with_rbac_store(rbac_store.clone())
        .with_rbac_namespace(plane.namespace().to_owned());
    // The OIDC authenticator (and, for `token-review-or-oidc`, the composite that falls back
    // to the `TokenReview` the state already holds). The public half of the configuration is what
    // `GET /api/v1/auth/config` publishes to the Web UI and the CLI.
    if let Some(config) = oidc {
        // Both the browser's server-side exchange and JWT verification trust the same CA bundle.
        let config = config.with_ca_pem(ferriscd_server::kube::load_oidc_ca(&plane).await);
        let bff = bff.map(|bff| bff_state(bff, &config)).transpose()?;
        let (authenticator, public) = oidc_authenticator(args.auth_policy, token_review, config)?;
        state = state
            .with_token_authenticator(authenticator)
            .with_auth_config(public);
        if let Some(bff) = bff {
            tracing::info!(
                redirect_uri = %bff.config().redirect_uri,
                session_ttl_seconds = bff.config().session_ttl.as_secs(),
                "the server-side (BFF) session flow is enabled: the browser holds an encrypted \
                 HttpOnly session cookie instead of a token"
            );
            state = state.with_bff(bff);
        }
    }
    if let Some(metrics_addr) = plane.metrics_addr() {
        // Said out loud where the API address is decided, so a scrape that fails is not
        // diagnosed as a missing endpoint.
        tracing::info!(
            metrics_addr = %metrics_addr,
            api_addr = %address,
            "internal Prometheus metrics listener bound (GET /metrics); it is a separate port, \
             never the API/webhook one"
        );
    }
    if ferriscd_server::auth::exposes_unauthenticated_api(address, args.auth_policy) {
        // Before the listener exists, so the operator sees it even if the bind then fails. The
        // listener logs it again with the address it really bound (`serve_listener`).
        tracing::warn!(
            addr = %address,
            auth = args.auth_policy.as_str(),
            "the protected API is UNAUTHENTICATED: --auth-policy=pass-through (a development \
             escape hatch, not the default) is binding {address}, which is not loopback, so any \
             client that can reach it can read diffs and request syncs/rollbacks. Drop \
             --auth-policy to use TokenReview, or bind --api-addr 127.0.0.1:<port>"
        );
    }
    if ferriscd_server::kube::denies_every_authenticated_caller(&state) {
        tracing::warn!(
            auth = state.auth.as_str(),
            "the RBAC policy is empty: every authenticated request will be refused (default-deny). \
             Publish or update the ferriscd-rbac-cm ConfigMap (key policy.yaml) in the \
             control-plane namespace; changes reload automatically without restarting"
        );
    }
    if !state.webhooks.is_configured() {
        tracing::warn!(
            "no webhook secret is configured (--github-webhook-secret / \
             --gitlab-webhook-token): both webhook endpoints answer 422 and push-triggered syncs \
             are disabled; the periodic requeue still reconciles every Application"
        );
    }

    // One shutdown decision for the whole process.
    let stop = tokio_util::sync::CancellationToken::new();
    let signal = stop.clone();
    tokio::spawn(async move {
        let reason = ferriscd_controller::shutdown_signal().await;
        tracing::info!(
            signal = reason.as_str(),
            "graceful shutdown requested; draining the API server and in-flight reconciles"
        );
        signal.cancel();
    });

    let rbac_watch = tokio::spawn(ferriscd_server::kube::watch_rbac_policy(
        plane.client().clone(),
        plane.namespace().to_owned(),
        rbac_store,
        plane.readiness(),
        plane.metrics().clone(),
        stop.clone(),
    ));
    let api_stop = stop.clone();
    let mut api = tokio::spawn(async move {
        ferriscd_server::serve(address, state, api_stop.cancelled_owned()).await
    });
    let controller_stop = stop.clone();
    // Keep the external audit sinks alive past the controller task so audit events from
    // in-flight API handlers are not dropped; flush them only after both producers have drained.
    let audit = plane.audit_sink_handles();
    let mut controller = tokio::spawn(async move { plane.run_until(controller_stop).await });

    let outcome: Result<()> = tokio::select! {
        // The controller ended (a signal, or a leader lease that will not be renewed).
        result = &mut controller => {
            stop.cancel();
            async {
                let served = api
                    .await
                    .context("the API server task panicked")?;
                rbac_watch
                    .await
                    .context("the RBAC policy watch task panicked")?;
                result.context("the controller task panicked")??;
                served?;
                Ok(())
            }
            .await
        }
        // The API server ended first: stop the controller through the same token and wait for it to
        // drain, so a failed listener never leaves a reconciling process that nobody can reach.
        served = &mut api => {
            stop.cancel();
            async {
                let drained = controller
                    .await
                    .context("the controller task panicked")?;
                rbac_watch
                    .await
                    .context("the RBAC policy watch task panicked")?;
                served.context("the API server task panicked")??;
                drained?;
                Ok(())
            }
            .await
        }
    };

    audit.flush().await;
    outcome
}

#[cfg(test)]
mod tests {
    use clap::{CommandFactory, Parser};

    use super::*;

    #[derive(Debug, Parser)]
    #[command(name = "ferriscd")]
    struct Harness {
        #[command(subcommand)]
        command: Command,
    }

    #[derive(Debug, clap::Subcommand)]
    enum Command {
        Server(ServerArgs),
    }

    fn parse(args: &[&str]) -> ServerArgs {
        let harness = Harness::try_parse_from(args).expect("server arguments must parse");
        match harness.command {
            Command::Server(args) => args,
        }
    }

    #[test]
    fn the_server_defaults_are_production_safe() {
        let args = parse(&["ferriscd", "server"]);
        assert_eq!(args.api_addr, ferriscd_server::DEFAULT_API_ADDR);
        assert!(
            args.github_webhook_secret.is_none() && args.gitlab_webhook_token.is_none(),
            "no webhook secret may be defaulted: an empty secret authenticates everybody"
        );
        assert_eq!(args.webhook_debounce_seconds, 2);
        assert_eq!(args.webhook_max_jitter_millis, 500);
        assert!(args.command.is_none());
        // The controller flags are inherited, including their owner.
        assert!(args.controller.namespace.is_none());
        assert!(!args.controller.allow_local_repos);
        // The default policy authenticates every protected request with a
        // `TokenReview`, and the default bind is loopback — the safe combination, from defaults.
        assert_eq!(args.auth_policy, AuthPolicy::TokenReview);
        let address: SocketAddr = args.api_addr.parse().expect("a socket address");
        assert!(
            !ferriscd_server::auth::exposes_unauthenticated_api(address, args.auth_policy),
            "the shipped default must not be the unauthenticated-bind combination: {address}"
        );
        // The metrics listener is inherited from `ferriscd controller`, and its default
        // is a *different* port from the API — the scrape endpoint is never the API/webhook port.
        assert_eq!(
            args.controller.metrics_addr,
            ferriscd_controller::DEFAULT_METRICS_ADDR
        );
        let metrics: SocketAddr = args
            .controller
            .metrics_addr
            .parse()
            .expect("a socket address");
        assert_eq!(metrics.port(), 9090);
        assert_ne!(metrics, address);
        ensure_metrics_addr_differs(address, &args.controller.metrics_addr)
            .expect("the shipped default pair must not collide");
    }

    /// A `--metrics-addr` that lands on the API port is refused before any listener is
    /// bound, instead of surfacing as a confusing "address already in use" from the second bind.
    ///
    /// The check is by port, so a *different* address on the same port is refused too: two
    /// listeners cannot share a port, and `0.0.0.0:8080` overlaps `127.0.0.1:8080` on loopback.
    #[test]
    fn a_metrics_address_that_is_the_api_address_is_refused() {
        let api: SocketAddr = "127.0.0.1:8080".parse().expect("a socket address");
        for metrics_addr in [
            "127.0.0.1:8080",
            "0.0.0.0:8080",
            "[::1]:8080",
            "10.0.0.1:8080",
        ] {
            let error = ensure_metrics_addr_differs(api, metrics_addr)
                .expect_err("sharing the API port must be refused");
            assert!(
                error
                    .to_string()
                    .contains("must not use the --api-addr port"),
                "{error}"
            );
        }
        // The reverse direction collides as well (the API bound to all interfaces).
        let wildcard: SocketAddr = "0.0.0.0:8080".parse().expect("a socket address");
        ensure_metrics_addr_differs(wildcard, "127.0.0.1:8080")
            .expect_err("the same port collides whatever the address is");
        ensure_metrics_addr_differs(api, "0.0.0.0:9090").expect("a distinct address is accepted");
        ensure_metrics_addr_differs(api, "127.0.0.1:9091").expect("a distinct port is accepted");
        // Only a parsed socket address can collide; an unparsable value is the controller's own
        // startup error (with the expected format), not a silent default.
        ensure_metrics_addr_differs(api, "9090").expect("the controller validates the format");
    }

    /// The optional BFF flow is off by default, refuses its dependent flags without the
    /// master switch, refuses to start without a usable 256-bit session key, and — when complete —
    /// turns `bffEnabled` on for `GET /api/v1/auth/config`.
    #[tokio::test]
    async fn the_bff_flags_are_off_by_default_and_validated_when_on() {
        ferriscd_controller::impersonation::ensure_crypto_provider();
        let base = [
            "ferriscd",
            "server",
            "--auth-policy",
            "oidc",
            "--oidc-issuer",
            "https://dex.example.com",
            "--oidc-client-id",
            "ferriscd",
        ];

        // Off by default, and the discovery document then says so.
        let default = parse(&base);
        assert!(!default.oidc_bff_enabled);
        assert_eq!(
            default.oidc_bff_post_login_path,
            ferriscd_server::auth_bff::DEFAULT_POST_LOGIN_PATH
        );
        assert_eq!(
            default.oidc_bff_session_seconds,
            ferriscd_server::auth_bff::DEFAULT_SESSION_TTL.as_secs()
        );
        let config = oidc_config(&default)
            .expect("a complete OIDC configuration")
            .expect("OIDC is configured");
        assert!(
            bff_config(&default, &config)
                .await
                .expect("the disabled flow is not an error")
                .is_none()
        );

        // A dependent flag without the master switch is refused rather than silently ignored.
        let orphan = parse(&[
            "ferriscd",
            "server",
            "--auth-policy",
            "oidc",
            "--oidc-issuer",
            "https://dex.example.com",
            "--oidc-client-id",
            "ferriscd",
            "--oidc-bff-redirect-uri",
            "https://ferriscd.example.com/api/v1/auth/callback",
        ]);
        let orphan_config = oidc_config(&orphan)
            .expect("a complete OIDC configuration")
            .expect("OIDC is configured");
        let error = bff_config(&orphan, &orphan_config)
            .await
            .expect_err("a redirect URI without --oidc-bff-enabled is a mistake");
        assert!(error.to_string().contains("--oidc-bff-enabled"), "{error}");

        // Enabled without a key file: refused before any listener binds.
        let enabled = parse(&[
            "ferriscd",
            "server",
            "--auth-policy",
            "oidc",
            "--oidc-issuer",
            "https://dex.example.com",
            "--oidc-client-id",
            "ferriscd",
            "--oidc-bff-enabled",
            "--oidc-bff-redirect-uri",
            "https://ferriscd.example.com/api/v1/auth/callback",
        ]);
        let enabled_config = oidc_config(&enabled)
            .expect("a complete OIDC configuration")
            .expect("OIDC is configured");
        let error = bff_config(&enabled, &enabled_config)
            .await
            .expect_err("a session cookie needs a key");
        assert!(
            error.to_string().contains("--oidc-bff-session-key-file"),
            "{error}"
        );

        // A complete configuration builds the flow.
        let directory = tempfile::tempdir().expect("a scratch directory");
        let key = directory.path().join("sessionKey");
        let secret = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
        std::fs::write(&key, secret).expect("write the key");
        let complete = parse(&[
            "ferriscd",
            "server",
            "--auth-policy",
            "oidc",
            "--oidc-issuer",
            "https://dex.example.com",
            "--oidc-client-id",
            "ferriscd",
            "--oidc-bff-enabled",
            "--oidc-bff-redirect-uri",
            "https://ferriscd.example.com/api/v1/auth/callback",
            "--oidc-bff-session-key-file",
            key.to_str().expect("a UTF-8 path"),
        ]);
        let complete_config = oidc_config(&complete)
            .expect("a complete OIDC configuration")
            .expect("OIDC is configured");
        let bff = bff_config(&complete, &complete_config)
            .await
            .expect("the complete configuration is accepted")
            .expect("the flow is enabled");
        let invalid_ca = complete_config
            .clone()
            .with_ca_pem(Some(b"not a PEM CA bundle".to_vec()));
        assert!(matches!(
            bff_state(bff.clone(), &invalid_ca)
                .expect_err("the BFF must reject the supplied invalid CA")
                .downcast_ref(),
            Some(ferriscd_server::auth_bff::BffConfigError::InvalidHttpClient)
        ));
        let bff = bff_state(bff, &complete_config).expect("the public roots are accepted");
        assert_eq!(
            bff.config().redirect_uri,
            "https://ferriscd.example.com/api/v1/auth/callback"
        );
        assert_eq!(bff.config().issuer, "https://dex.example.com");
        assert_eq!(bff.config().client_id, "ferriscd");
        // The key is never printed, not even by `Debug`.
        let rendered = format!("{bff:?}");
        assert!(!rendered.contains("0123456789abcdef"), "{rendered}");
        assert!(!rendered.contains(secret), "{rendered}");
        // A short key file is refused.
        std::fs::write(&key, "too-short").expect("write");
        let error = bff_config(&complete, &complete_config)
            .await
            .expect_err("a short key is refused");
        assert!(error.to_string().contains("32 bytes"), "{error}");
    }

    /// The policy is selectable, the flag takes both documented values, a typo
    /// is refused (never silently the permissive default), and the env fallback is declared.
    #[test]
    fn the_auth_policy_flag_and_env_are_wired() {
        assert_eq!(
            parse(&["ferriscd", "server", "--auth-policy", "deny-all"]).auth_policy,
            AuthPolicy::DenyAll
        );
        assert_eq!(
            parse(&["ferriscd", "server", "--auth-policy", " pass-through "]).auth_policy,
            AuthPolicy::PassThrough
        );
        assert_eq!(
            parse(&["ferriscd", "server", "--auth-policy", "token-review"]).auth_policy,
            AuthPolicy::TokenReview
        );

        let rejected = Harness::try_parse_from(["ferriscd", "server", "--auth-policy", "open"]);
        let error = rejected.expect_err("an unknown policy must be refused");
        assert!(
            error.to_string().contains("unknown authentication policy"),
            "{error}"
        );

        // The env var is declared on the flag (clap reads `FERRISCD_AUTH_POLICY` when the flag is
        // absent); asserting the declaration avoids mutating the process environment in a test.
        let mut command = Harness::command();
        let server = command
            .find_subcommand_mut("server")
            .expect("the server subcommand exists");
        let arg = server
            .get_arguments()
            .find(|arg| arg.get_id() == "auth_policy")
            .expect("the --auth-policy argument exists");
        assert_eq!(
            arg.get_env().and_then(|env| env.to_str()),
            Some("FERRISCD_AUTH_POLICY")
        );
        assert_eq!(
            arg.get_default_values()
                .iter()
                .map(|value| value.to_string_lossy().into_owned())
                .collect::<Vec<_>>(),
            vec!["token-review".to_owned()],
            "the default must authenticate: pass-through is an explicit development escape hatch"
        );
    }

    #[test]
    fn the_server_parses_the_api_and_webhook_flags() {
        let args = parse(&[
            "ferriscd",
            "server",
            "--api-addr",
            "127.0.0.1:18080",
            "--github-webhook-secret",
            "s3cr3t",
            "--gitlab-webhook-token",
            "glpat-token",
            "--webhook-debounce-seconds",
            "5",
            "--webhook-max-jitter-millis",
            "50",
            "--namespace",
            "ferriscd-system",
            "--leader-election",
        ]);
        assert_eq!(args.api_addr, "127.0.0.1:18080");
        assert_eq!(args.github_webhook_secret.as_deref(), Some("s3cr3t"));
        assert_eq!(args.gitlab_webhook_token.as_deref(), Some("glpat-token"));
        assert_eq!(args.webhook_debounce_seconds, 5);
        assert_eq!(args.webhook_max_jitter_millis, 50);
        assert!(args.controller.leader_election);

        let config = webhook_config(&args).expect("a non-empty secret is valid");
        assert!(config.github_secret.is_some());
        assert!(config.gitlab_secret.is_some());
        assert_eq!(config.debounce, Duration::from_secs(5));
        // The secrets never reach Debug (a startup log line must stay safe).
        let rendered = format!("{config:?}");
        assert!(!rendered.contains("s3cr3t"), "{rendered}");
        assert!(!rendered.contains("glpat-token"), "{rendered}");
    }

    /// `ServerArgs` holds both webhook credentials in plaintext, so its
    /// `Debug` — which a log line, a panic message or `dbg!` will render — must not print them.
    #[test]
    fn the_parsed_arguments_never_print_a_webhook_secret() {
        let args = parse(&[
            "ferriscd",
            "server",
            "--github-webhook-secret",
            "s3cr3t-value",
            "--gitlab-webhook-token",
            "glpat-secret-value",
        ]);
        let rendered = format!("{args:?}");
        assert!(!rendered.contains("s3cr3t-value"), "{rendered}");
        assert!(!rendered.contains("glpat-secret-value"), "{rendered}");
        assert!(
            rendered.contains("<redacted>"),
            "the credentials are reported as configured, never as content: {rendered}"
        );
        // The non-secret fields stay visible, or the log line would be useless for debugging.
        assert!(
            rendered.contains(ferriscd_server::DEFAULT_API_ADDR),
            "{rendered}"
        );
        assert!(rendered.contains("TokenReview"), "{rendered}");

        // Nothing at all when no credential is configured.
        let none = format!("{:?}", parse(&["ferriscd", "server"]));
        assert!(!none.contains("<redacted>"), "{none}");
    }

    #[test]
    fn an_empty_webhook_secret_is_refused() {
        let args = parse(&["ferriscd", "server", "--github-webhook-secret", "   "]);
        let error = webhook_config(&args).expect_err("an empty secret must be refused");
        assert!(error.to_string().contains("must not be empty"), "{error}");
    }

    /// The OIDC flags parse, publish the documented defaults, and an unusable
    /// configuration is refused at startup rather than serving a policy that can never authenticate.
    #[test]
    fn the_oidc_flags_validate_before_anything_is_served() {
        let oidc = parse(&[
            "ferriscd",
            "server",
            "--auth-policy",
            "oidc",
            "--oidc-issuer",
            "https://dex.example.com",
            "--oidc-client-id",
            "ferriscd",
        ]);
        let config = oidc_config(&oidc)
            .expect("a complete OIDC configuration")
            .expect("OIDC is configured");
        assert_eq!(config.issuer, "https://dex.example.com");
        assert_eq!(config.client_id, "ferriscd");
        assert_eq!(config.username_prefix, "oidc:");
        assert_eq!(config.groups_prefix, "oidc:");
        assert_eq!(config.scopes, vec!["openid", "profile", "email"]);
        assert!(!config.allow_insecure_http);

        // The composite policy builds the same configuration.
        let composite = parse(&[
            "ferriscd",
            "server",
            "--auth-policy",
            "token-review-or-oidc",
            "--oidc-issuer",
            "https://dex.example.com",
            "--oidc-client-id",
            "ferriscd",
            "--oidc-scopes",
            "openid, groups",
        ]);
        let config = oidc_config(&composite)
            .expect("a composite configuration")
            .expect("OIDC is configured");
        assert_eq!(config.scopes, vec!["openid", "groups"]);

        // No OIDC flags and the default policy: nothing to configure, nothing to advertise.
        assert!(
            oidc_config(&parse(&["ferriscd", "server"]))
                .expect("no OIDC")
                .is_none()
        );

        // A policy that authenticates with OIDC cannot start without an issuer *and* a client id.
        for args in [
            parse(&["ferriscd", "server", "--auth-policy", "oidc"]),
            parse(&[
                "ferriscd",
                "server",
                "--auth-policy",
                "oidc",
                "--oidc-issuer",
                "https://dex.example.com",
            ]),
            parse(&[
                "ferriscd",
                "server",
                "--auth-policy",
                "token-review-or-oidc",
                "--oidc-client-id",
                "ferriscd",
            ]),
        ] {
            assert!(
                oidc_config(&args).is_err(),
                "an incomplete OIDC policy must not start"
            );
        }

        // OIDC flags without an OIDC policy are a mistake, not silently ignored.
        let unused = parse(&[
            "ferriscd",
            "server",
            "--oidc-issuer",
            "https://dex.example.com",
            "--oidc-client-id",
            "ferriscd",
        ]);
        let error = oidc_config(&unused).expect_err("the flags need the matching policy");
        assert!(error.to_string().contains("--auth-policy"), "{error}");

        // An empty identity prefix is refused, so an IdP claim can never become a
        // Kubernetes identity.
        let empty_prefix = parse(&[
            "ferriscd",
            "server",
            "--auth-policy",
            "oidc",
            "--oidc-issuer",
            "https://dex.example.com",
            "--oidc-client-id",
            "ferriscd",
            "--oidc-username-prefix",
            "",
        ]);
        let error = oidc_config(&empty_prefix).expect_err("an empty prefix must be refused");
        assert!(
            error.to_string().contains("oidc-username-prefix"),
            "{error}"
        );
        let empty_groups = parse(&[
            "ferriscd",
            "server",
            "--auth-policy",
            "oidc",
            "--oidc-issuer",
            "https://dex.example.com",
            "--oidc-client-id",
            "ferriscd",
            "--oidc-groups-prefix",
            "",
        ]);
        assert!(oidc_config(&empty_groups).is_err());

        // A plain-http issuer needs the explicit development flag.
        let plain = parse(&[
            "ferriscd",
            "server",
            "--auth-policy",
            "oidc",
            "--oidc-issuer",
            "http://dex.ferriscd-system.svc:5556",
            "--oidc-client-id",
            "ferriscd",
        ]);
        let error = oidc_config(&plain).expect_err("http:// is refused by default");
        assert!(error.to_string().contains("oidc-insecure-http"), "{error}");
        let development = parse(&[
            "ferriscd",
            "server",
            "--auth-policy",
            "oidc",
            "--oidc-issuer",
            "http://dex.ferriscd-system.svc:5556",
            "--oidc-client-id",
            "ferriscd",
            "--oidc-insecure-http",
        ]);
        assert!(
            oidc_config(&development)
                .expect("the development flag allows a local IdP")
                .expect("configured")
                .allow_insecure_http
        );

        // The new flags (and their env fallbacks) are documented.
        let mut command = Harness::command();
        let help = command
            .find_subcommand_mut("server")
            .expect("the server subcommand exists")
            .render_long_help()
            .to_string();
        for expected in [
            "--oidc-issuer",
            "FERRISCD_OIDC_ISSUER",
            "--oidc-client-id",
            "FERRISCD_OIDC_CLIENT_ID",
            "--oidc-username-prefix",
            "FERRISCD_OIDC_USERNAME_PREFIX",
            "--oidc-groups-prefix",
            "FERRISCD_OIDC_GROUPS_PREFIX",
            "--oidc-scopes",
            "FERRISCD_OIDC_SCOPES",
            "--oidc-insecure-http",
            "token-review-or-oidc",
        ] {
            assert!(
                help.contains(expected),
                "the flag help must document {expected:?}: {help}"
            );
        }
    }

    #[test]
    fn the_openapi_subcommand_parses_with_defaults_and_overrides() {
        let default = parse(&["ferriscd", "server", "openapi"]);
        match default.command {
            Some(ServerCommand::Openapi(openapi)) => {
                assert_eq!(openapi.output, PathBuf::from("docs/api/openapi.json"));
                assert!(!openapi.check);
            }
            other => panic!("expected the openapi subcommand, got {other:?}"),
        }

        let overridden = parse(&["ferriscd", "server", "openapi", "-o", "api.json", "--check"]);
        match overridden.command {
            Some(ServerCommand::Openapi(openapi)) => {
                assert_eq!(openapi.output, PathBuf::from("api.json"));
                assert!(openapi.check);
            }
            other => panic!("expected the openapi subcommand, got {other:?}"),
        }
    }

    /// The export command is what keeps `docs/api/openapi.json` and the served document
    /// identical; this pins the write/`--check` behaviour without touching the repository.
    #[test]
    fn the_export_writes_and_then_verifies_the_document() {
        let directory = tempfile::tempdir().expect("a scratch directory");
        let output = directory.path().join("api").join("openapi.json");

        export_openapi(OpenApiArgs {
            output: output.clone(),
            check: false,
        })
        .expect("the document is written");
        let written = std::fs::read_to_string(&output).expect("the file exists");
        assert!(written.starts_with('{'));
        assert!(written.ends_with("}\n"));
        let parsed: serde_json::Value = serde_json::from_str(&written).expect("valid JSON");
        assert_eq!(
            parsed["info"]["title"], "FerrisCD Control Plane API",
            "the exported document is the served contract"
        );

        export_openapi(OpenApiArgs {
            output: output.clone(),
            check: true,
        })
        .expect("an up-to-date file passes --check");

        std::fs::write(&output, "{}").expect("the file is overwritten");
        let error = export_openapi(OpenApiArgs {
            output: output.clone(),
            check: true,
        })
        .expect_err("a stale file must fail --check");
        assert!(error.to_string().contains("is stale"), "{error}");

        let missing = directory.path().join("nope.json");
        assert!(
            export_openapi(OpenApiArgs {
                output: missing,
                check: true,
            })
            .is_err(),
            "an unreadable document must fail --check"
        );
    }

    /// The flag help must document the operator-facing security knobs.
    #[test]
    fn the_help_documents_the_api_and_webhook_surface() {
        let mut command = Harness::command();
        let help = command
            .find_subcommand_mut("server")
            .expect("the server subcommand exists")
            .render_long_help()
            .to_string();
        for expected in [
            "--api-addr",
            "--auth-policy",
            "FERRISCD_AUTH_POLICY",
            "token-review",
            "deny-all",
            "ferriscd-rbac-cm",
            "--github-webhook-secret",
            "--gitlab-webhook-token",
            "FERRISCD_GITHUB_WEBHOOK_SECRET",
            "FERRISCD_GITLAB_WEBHOOK_TOKEN",
            "--webhook-debounce-seconds",
            "--webhook-max-jitter-millis",
            "openapi",
            // `ferriscd server` inherits the controller's metrics flag, and the help must
            // say it is a separate port.
            "--metrics-addr",
            "FERRISCD_METRICS_ADDR",
            "ferriscd_reconcile_total",
            "--audit-log-path",
            "FERRISCD_AUDIT_LOG_PATH",
            "--audit-webhook-url",
            "FERRISCD_AUDIT_WEBHOOK_URL",
        ] {
            assert!(
                help.contains(expected),
                "the flag help must document {expected:?}: {help}"
            );
        }
    }

    #[test]
    fn audit_flags_parse_and_redact_userinfo_and_query_in_debug() {
        let args = parse(&[
            "ferriscd",
            "server",
            "--audit-log-path",
            "/tmp/audit.jsonl",
            "--audit-webhook-url",
            "https://user:s3cr3t-audit-key@siem.example.com/ingest?api_key=q-secret#frag",
        ]);
        assert_eq!(
            args.controller.audit_log_path,
            Some(PathBuf::from("/tmp/audit.jsonl"))
        );
        let rendered = format!("{args:?}");
        assert!(!rendered.contains("s3cr3t-audit-key"), "{rendered}");
        assert!(!rendered.contains("q-secret"), "{rendered}");
        assert!(!rendered.contains("frag"), "{rendered}");
        assert!(rendered.contains("siem.example.com/ingest"), "{rendered}");
    }
}
