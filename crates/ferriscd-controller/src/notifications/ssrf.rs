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

//! SSRF egress guard for notification destinations.
//!
//! A notification destination is attacker-influenced in a way no other FerrisCD egress is: the
//! `Application` annotation names the *recipient*, and a tenant who can write that annotation picks
//! which `Secret` (and therefore which URL) is delivered to. Any `reqwest` client that simply posts
//! to whatever URL a `Secret` holds hands the control-plane pod's network identity — its cloud
//! metadata credentials included — to whoever can create a channel `Secret`.
//!
//! The guard is layered so that **one** mistake is never enough:
//!
//! 1. [`ValidatedWebhookUrl::parse`] refuses anything but `https://`, refuses embedded
//!    `user:pass@` credentials, refuses loopback/metadata host names, and refuses a literal IP that
//!    [`EgressPolicy`] blocks.
//! 2. [`resolve_and_validate`] re-classifies **every** address DNS returns, right before a connect,
//!    so a name that resolves to `169.254.169.254` never reaches the socket.
//! 3. [`GuardedResolver`] is installed on the production `reqwest` client, which moves the same check
//!    *inside* the connection pool: a pooled connection is only created for an address this module
//!    approved, which pins the validated IP and defeats DNS rebinding (the name cannot resolve to a
//!    public address for our pre-flight check and to a metadata address milliseconds later).
//! 4. IPv4-mapped (`::ffff:169.254.169.254`) and IPv4-compatible (`::169.254.169.254`) IPv6 forms are
//!    canonicalised to IPv4 before classification — a check on the raw IPv6 text is the classic
//!    bypass — and so is the NAT64 well-known prefix (`64:ff9b::a9fe:a9fe`).
//! 5. Non-routable space is refused as well, because an address nobody owns is
//!    either a rebinding trick or a misconfiguration: TEST-NET (`192.0.2.0/24`, `198.51.100.0/24`,
//!    `203.0.113.0/24`), benchmarking (`198.18.0.0/15`), IETF assignments (`192.0.0.0/24`),
//!    6to4-relay anycast (`192.88.99.0/24`), `240.0.0.0/4`, IPv6 documentation (`2001:db8::/32`),
//!    discard-only (`100::/64`), site-local (`fec0::/10`), and the two tunnel ranges whose *payload*
//!    is an IPv4 address — 6to4 (`2002::/16`, judged by the embedded address) and Teredo
//!    (`2001::/32`, refused outright because its obfuscated field is not decoded here).
//!
//! Redirects are *not* handled here: the delivery worker refuses any 3xx response and the
//! production client is built with `reqwest::redirect::Policy::none()`, because
//! `302 -> http://169.254.169.254/...` is the other classic bypass (see
//! [`crate::notifications::worker`]).
//!
//! ## What the operator allowlist can and cannot unlock
//!
//! `--notifications-allow-private-cidrs 10.20.0.0/16` exists because internal webhook receivers
//! usually live on RFC 1918 addresses. It unlocks **only** [`BlockReason::PrivateNetwork`]:
//! loopback, link-local / cloud metadata, multicast, unspecified and NAT64-embedded addresses stay
//! blocked even when the allowlist is a superset of them (`0.0.0.0/0` is refused at parse time
//! instead of silently disabling the guard).

use std::fmt;
use std::net::{IpAddr, SocketAddr};

use futures::future::BoxFuture;

use crate::audit::redact_audit_url;

pub use ferriscd_engine::egress::{
    BlockReason, Cidr, EgressConfigError, EgressPolicy, GuardedResolver, classify,
};

/// A notification destination URL that passed the static half of the egress guard.
///
/// `Debug` prints only [`Self::redacted`] (query string, fragment and any userinfo removed), so a
/// webhook token in the URL can never reach a log line.
#[derive(Clone, PartialEq, Eq)]
pub struct ValidatedWebhookUrl {
    raw: String,
    redacted: String,
    host: String,
    port: u16,
}

impl fmt::Debug for ValidatedWebhookUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidatedWebhookUrl")
            .field("url", &self.redacted)
            .field("host", &self.host)
            .field("port", &self.port)
            .finish()
    }
}

impl ValidatedWebhookUrl {
    /// Parses and statically validates a destination URL.
    ///
    /// # Errors
    ///
    /// [`SsrfError::Blocked`] for a non-`https` scheme, embedded credentials, a blocked host name,
    /// or a literal IP the policy refuses; [`SsrfError::Unparseable`] for anything that is not an
    /// absolute URL.
    pub fn parse(raw: &str, policy: &EgressPolicy) -> Result<Self, SsrfError> {
        let trimmed = raw.trim();
        let redacted = redact_notification_url(trimmed);
        let parsed = reqwest::Url::parse(trimmed).map_err(|_| SsrfError::Unparseable {
            url: redacted.clone(),
        })?;
        if parsed.scheme() != "https" {
            return Err(SsrfError::Blocked {
                url: redacted,
                reason: BlockReason::Scheme,
                address: None,
            });
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(SsrfError::Blocked {
                url: redacted,
                reason: BlockReason::EmbeddedCredentials,
                address: None,
            });
        }
        let Some(host_str) = parsed.host_str() else {
            return Err(SsrfError::Blocked {
                url: redacted,
                reason: BlockReason::MissingHost,
                address: None,
            });
        };
        let unbracketed = host_str
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(host_str);
        if let Err(reason) = policy.check_host(host_str) {
            return Err(SsrfError::Blocked {
                url: redacted,
                reason,
                address: unbracketed.parse().ok(),
            });
        }
        let port = parsed.port_or_known_default().unwrap_or(443);
        Ok(Self {
            raw: parsed.to_string(),
            redacted,
            host: unbracketed.to_owned(),
            port,
        })
    }

    /// The destination URL to post to (may carry a query string token; never logged).
    #[must_use]
    pub fn raw(&self) -> &str {
        &self.raw
    }

    /// Credential-free form, safe for logs and `Debug`.
    #[must_use]
    pub fn redacted(&self) -> &str {
        &self.redacted
    }

    /// The validated host (unbracketed for IPv6).
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The destination port (`443` when the URL omits it).
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }
}

/// Redacts a notification URL for logs, `Debug` and error messages.
///
/// [`redact_audit_url`] removes userinfo, the query string and the fragment — but Slack and Teams
/// webhook tokens live in the **path** (`https://hooks.slack.com/services/T000/B000/<token>`), so the
/// notification redaction keeps only `scheme://host[:port]` and replaces the path. Nothing an
/// operator could replay is left behind.
#[must_use]
pub fn redact_notification_url(raw: &str) -> String {
    let base = redact_audit_url(raw.trim());
    let Ok(parsed) = reqwest::Url::parse(&base) else {
        return base;
    };
    let host = parsed.host_str().unwrap_or_default();
    if host.is_empty() {
        return base;
    }
    match parsed.port() {
        Some(port) => format!("{}://{host}:{port}/<redacted>", parsed.scheme()),
        None => format!("{}://{host}/<redacted>", parsed.scheme()),
    }
}

/// Errors raised by the notification egress guard.
#[derive(Debug, thiserror::Error)]
pub enum SsrfError {
    /// The URL is not an absolute URL.
    #[error("notification destination {url} is not a valid absolute URL")]
    Unparseable {
        /// The redacted URL.
        url: String,
    },

    /// The URL — or one address it resolves to — is refused by the egress policy.
    #[error(
        "notification destination {url} is refused by the SSRF egress guard ({reason}){}",
        address.map(|address| format!(": {address}")).unwrap_or_default()
    )]
    Blocked {
        /// The redacted URL.
        url: String,
        /// Why it was refused.
        reason: BlockReason,
        /// The offending address, when one is known (never a URL).
        address: Option<IpAddr>,
    },

    /// DNS failed (or returned nothing) for the host.
    #[error("notification destination {url} could not be resolved: {message}")]
    Resolve {
        /// The redacted URL.
        url: String,
        /// The resolver's message (never contains a URL).
        message: String,
    },
}

/// Resolves a destination's addresses right before a connect (the seam tests inject).
///
/// Production uses [`SystemResolution`] ([`resolve_and_validate`]); the delivery tests substitute a
/// resolver so the whole SSRF decision is exercised without network.
pub trait DestinationResolver: Send + Sync + 'static {
    /// Resolves `target` and applies the egress policy to every address.
    fn resolve<'a>(
        &'a self,
        target: &'a ValidatedWebhookUrl,
        policy: &'a EgressPolicy,
    ) -> BoxFuture<'a, Result<Vec<SocketAddr>, SsrfError>>;
}

/// Production [`DestinationResolver`]: the system resolver plus the egress policy.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemResolution;

impl DestinationResolver for SystemResolution {
    fn resolve<'a>(
        &'a self,
        target: &'a ValidatedWebhookUrl,
        policy: &'a EgressPolicy,
    ) -> BoxFuture<'a, Result<Vec<SocketAddr>, SsrfError>> {
        Box::pin(resolve_and_validate(target, policy))
    }
}

impl SsrfError {
    /// The stable block reason, when the failure was a policy refusal.
    #[must_use]
    pub fn reason(&self) -> Option<BlockReason> {
        match self {
            Self::Blocked { reason, .. } => Some(*reason),
            Self::Resolve { .. } | Self::Unparseable { .. } => None,
        }
    }
}

/// Resolves `target` and refuses it if **any** returned address is blocked by `policy`.
///
/// The check runs immediately before the connect, so a name whose DNS answer changed since the
/// channel was configured is judged by what it resolves to *now*.
///
/// # Errors
///
/// [`SsrfError::Blocked`] when a resolved address is refused, [`SsrfError::Resolve`] when DNS fails
/// or returns nothing.
pub async fn resolve_and_validate(
    target: &ValidatedWebhookUrl,
    policy: &EgressPolicy,
) -> Result<Vec<SocketAddr>, SsrfError> {
    if let Ok(ip) = target.host.parse::<IpAddr>() {
        policy.permits(ip).map_err(|reason| SsrfError::Blocked {
            url: target.redacted().to_owned(),
            reason,
            address: Some(ip),
        })?;
        return Ok(vec![SocketAddr::new(ip, target.port)]);
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((target.host.as_str(), target.port))
        .await
        .map_err(|err| SsrfError::Resolve {
            url: target.redacted().to_owned(),
            message: err.to_string(),
        })?
        .collect();
    if addrs.is_empty() {
        return Err(SsrfError::Resolve {
            url: target.redacted().to_owned(),
            message: "DNS returned no address".to_owned(),
        });
    }
    for addr in &addrs {
        policy
            .permits(addr.ip())
            .map_err(|reason| SsrfError::Blocked {
                url: target.redacted().to_owned(),
                reason,
                address: Some(addr.ip()),
            })?;
    }
    Ok(addrs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(spec: Option<&str>) -> EgressPolicy {
        EgressPolicy::from_allowlist_spec(spec).expect("the test allowlist must parse")
    }

    /// **Verification bullet (2):** every address class the roadmap names is refused, including the
    /// IPv4-mapped and IPv4-compatible IPv6 spellings of the same address.
    #[test]
    fn the_guard_blocks_loopback_metadata_and_private_destinations() {
        let strict = EgressPolicy::strict();
        for (url, expected) in [
            ("http://hooks.slack.com/services/x", BlockReason::Scheme),
            ("ftp://hooks.slack.com/x", BlockReason::Scheme),
            ("file:///etc/passwd", BlockReason::Scheme),
            (
                "https://user:pass@hooks.slack.com/x",
                BlockReason::EmbeddedCredentials,
            ),
            (
                "https://169.254.169.254/latest/meta-data/",
                BlockReason::LinkLocal,
            ),
            ("https://127.0.0.1/hook", BlockReason::Loopback),
            ("https://127.1.2.3/hook", BlockReason::Loopback),
            ("https://localhost/hook", BlockReason::Loopback),
            ("https://api.localhost/hook", BlockReason::Loopback),
            (
                "https://metadata.google.internal/computeMetadata/v1/",
                BlockReason::Loopback,
            ),
            ("https://[::1]/hook", BlockReason::Loopback),
            (
                "https://[::ffff:169.254.169.254]/hook",
                BlockReason::LinkLocal,
            ),
            ("https://[::ffff:127.0.0.1]/hook", BlockReason::Loopback),
            ("https://[::169.254.169.254]/hook", BlockReason::LinkLocal),
            ("https://[64:ff9b::a9fe:a9fe]/hook", BlockReason::LinkLocal),
            ("https://[fd00:ec2::254]/hook", BlockReason::MetadataService),
            ("https://[fe80::1]/hook", BlockReason::LinkLocal),
            ("https://10.0.0.7/hook", BlockReason::PrivateNetwork),
            ("https://172.16.4.4/hook", BlockReason::PrivateNetwork),
            ("https://192.168.1.10/hook", BlockReason::PrivateNetwork),
            ("https://100.64.0.9/hook", BlockReason::PrivateNetwork),
            ("https://[fd12:3456::1]/hook", BlockReason::PrivateNetwork),
            ("https://0.0.0.0/hook", BlockReason::Unspecified),
            ("https://224.0.0.1/hook", BlockReason::Multicast),
            ("https://255.255.255.255/hook", BlockReason::Broadcast),
            // Non-routable space nobody owns is never a receiver.
            ("https://192.0.2.10/hook", BlockReason::Reserved),
            ("https://198.51.100.10/hook", BlockReason::Reserved),
            ("https://203.0.113.10/hook", BlockReason::Reserved),
            ("https://198.18.0.1/hook", BlockReason::Reserved),
            ("https://198.19.255.1/hook", BlockReason::Reserved),
            ("https://192.0.0.8/hook", BlockReason::Reserved),
            ("https://192.88.99.1/hook", BlockReason::Reserved),
            ("https://240.0.0.1/hook", BlockReason::Reserved),
            ("https://[2001:db8::1]/hook", BlockReason::Reserved),
            ("https://[100::1]/hook", BlockReason::Reserved),
            ("https://[fec0::1]/hook", BlockReason::Reserved),
            ("https://[2001::1]/hook", BlockReason::Reserved),
            // 6to4 is judged by the IPv4 address it tunnels to.
            ("https://[2002:a9fe:a9fe::1]/hook", BlockReason::LinkLocal),
            ("https://[2002:7f00:1::1]/hook", BlockReason::Loopback),
            ("https://[2002:0808:0808::1]/hook", BlockReason::Reserved),
        ] {
            let err = ValidatedWebhookUrl::parse(url, &strict)
                .expect_err("every blocked destination must be refused by the egress guard");
            assert_eq!(
                err.reason(),
                Some(expected),
                "{url} must be refused for {expected:?}: {err}"
            );
        }
    }

    /// A public HTTPS destination passes, keeps its port, and its redacted form hides the token in
    /// the query string (the shape Slack/PagerDuty webhooks actually use).
    #[test]
    fn a_public_https_destination_is_accepted_but_only_its_redacted_form_is_printable() {
        let target = ValidatedWebhookUrl::parse(
            "https://hooks.slack.com:8443/services/T000/B000/verySecretToken?token=abc123#frag",
            &EgressPolicy::strict(),
        )
        .expect("a public HTTPS destination must be accepted");
        assert_eq!(target.host(), "hooks.slack.com");
        assert_eq!(target.port(), 8443);
        assert!(
            target.raw().contains("verySecretToken"),
            "the raw URL is what gets posted to"
        );

        let printed = format!("{target:?}");
        assert!(
            !printed.contains("verySecretToken"),
            "the path token must never be printable: {printed}"
        );
        assert!(!printed.contains("abc123"), "{printed}");
        assert!(!printed.contains("frag"), "{printed}");
        assert!(printed.contains("hooks.slack.com"), "{printed}");
        assert_eq!(
            redact_notification_url(target.raw()),
            printed_path(&printed)
        );

        // A URL without an explicit port defaults to 443 and is not `http`-downgraded.
        let defaulted =
            ValidatedWebhookUrl::parse("https://example.com/hook", &EgressPolicy::strict())
                .expect("public destination");
        assert_eq!(defaulted.port(), 443);
        assert!(defaulted.raw().starts_with("https://"));
    }

    /// The operator allowlist unlocks RFC 1918 receivers and nothing else, and a
    /// `/{0}` entry is refused instead of disabling the guard.
    #[test]
    fn the_allowlist_unlocks_private_receivers_only() {
        let allowed = policy(Some("10.20.0.0/16, fd00:20::/48"));
        assert!(!allowed.is_strict());
        assert_eq!(allowed.allowlisted_networks().len(), 2);

        // An internal receiver inside the allowlisted subnet is usable.
        let internal = ValidatedWebhookUrl::parse("https://10.20.5.7/hook", &allowed)
            .expect("an allowlisted private receiver must be accepted");
        assert_eq!(internal.host(), "10.20.5.7");
        assert!(internal.raw().ends_with("/hook"));

        // Outside the allowlisted subnet: still refused.
        assert_eq!(
            ValidatedWebhookUrl::parse("https://10.21.5.7/hook", &allowed)
                .expect_err("outside the allowlist")
                .reason(),
            Some(BlockReason::PrivateNetwork)
        );

        // A deliberately over-broad allowlist cannot unlock loopback or the metadata service.
        let over_broad = policy(Some("0.0.0.0/1,169.254.0.0/16,127.0.0.0/8,fd00::/8"));
        for url in [
            "https://169.254.169.254/latest/meta-data/",
            "https://127.0.0.1/hook",
            "https://[fd00:ec2::254]/hook",
        ] {
            assert!(
                ValidatedWebhookUrl::parse(url, &over_broad).is_err(),
                "{url} must stay blocked even with an over-broad allowlist"
            );
        }

        // Malformed and too-broad specs are refused rather than ignored.
        for spec in [
            "10.0.0.0",
            "10.0.0.0/33",
            "::/0",
            "0.0.0.0/0",
            "10.0.0.0/8,,10.1.0.0/16",
            "nope/8",
        ] {
            assert!(
                EgressPolicy::from_allowlist_spec(Some(spec)).is_err(),
                "{spec:?} must be refused"
            );
        }
        assert!(
            EgressPolicy::from_allowlist_spec(None)
                .expect("no spec")
                .is_strict()
        );
        assert!(
            EgressPolicy::from_allowlist_spec(Some("  "))
                .expect("blank")
                .is_strict()
        );
    }

    /// CIDR matching is family-aware and prefix-exact.
    #[test]
    fn cidr_matching_is_family_aware() {
        let net = Cidr::parse("10.20.0.0/16").expect("cidr");
        assert!(net.contains("10.20.0.1".parse().expect("ip")));
        assert!(net.contains("10.20.255.255".parse().expect("ip")));
        assert!(!net.contains("10.21.0.1".parse().expect("ip")));

        // An IPv4-mapped IPv6 candidate is canonicalised before matching.
        let mapped: IpAddr = "::ffff:10.20.0.1".parse().expect("mapped");
        assert!(net.contains(mapped));

        let v6 = Cidr::parse("fd00:20::/48").expect("cidr");
        assert!(v6.contains("fd00:20::1".parse().expect("ip")));
        assert!(!v6.contains("fd00:21::1".parse().expect("ip")));
        assert!(!v6.contains("10.20.0.1".parse().expect("ip")));
        assert_eq!(v6.to_string(), "fd00:20::/48");
    }

    /// **A redirect is refused, and the guard is not the place that proves it.**
    ///
    /// This used to be a standalone test asserting that a handful of hard-coded
    /// `Location` values are refused by [`ValidatedWebhookUrl::parse`] — which is vacuous: those URLs
    /// are refused as *destinations*, and the parse never sees a redirect. The real behaviour is
    /// pinned where it happens, by `worker::tests::a_redirect_is_never_followed` (the worker refuses
    /// every 3xx without retrying, the transport sees exactly one request) and by
    /// `worker::tests::the_production_transport_refuses_plaintext_and_follows_no_redirects` (the
    /// built client follows zero redirects). What is worth pinning *here* is the reason those tests
    /// matter: the guard would block the classic redirect target if it were ever followed.
    #[test]
    fn the_classic_redirect_targets_are_blocked_destinations() {
        for location in [
            "http://169.254.169.254/latest/meta-data/",
            "https://169.254.169.254/latest/meta-data/",
            "https://127.0.0.1:8080/admin",
            "https://[::ffff:169.254.169.254]/latest/meta-data/",
        ] {
            assert!(
                ValidatedWebhookUrl::parse(location, &EgressPolicy::strict()).is_err(),
                "a redirect to {location} must be a blocked destination"
            );
        }
    }

    /// Resolution of a literal address needs no DNS and reports the offending address.
    fn printed_path(printed: &str) -> String {
        // `Debug` prints `url: "<redacted>"`; extract that value to compare against the helper.
        let start = printed.find("url: \"").expect("the debug output has a url") + 5;
        let rest = &printed[start + 1..];
        let end = rest.find('"').expect("the url is quoted");
        rest[..end].to_owned()
    }

    #[tokio::test]
    async fn resolve_and_validate_checks_literal_addresses_without_dns() {
        let strict = EgressPolicy::strict();
        let blocked = ValidatedWebhookUrl::parse("https://example.com/hook", &strict)
            .expect("the public name passes the static check");
        // Point the resolved host at a metadata address: the address check (not the name check) is
        // what refuses it, which is the DNS-rebinding path.
        let retargeted = ValidatedWebhookUrl {
            raw: "https://169.254.169.254/latest/meta-data/".to_owned(),
            redacted: "https://169.254.169.254/latest/meta-data/".to_owned(),
            host: "169.254.169.254".to_owned(),
            port: 443,
        };
        let err = resolve_and_validate(&retargeted, &strict)
            .await
            .expect_err("the metadata address must be refused");
        assert_eq!(err.reason(), Some(BlockReason::LinkLocal));
        assert!(!err.to_string().contains("token"), "{err}");

        // A literal public address resolves to itself with the URL's port.
        let public = resolve_and_validate(&blocked, &strict).await;
        if let Ok(addrs) = public {
            // `example.com` resolves; if the sandbox has no DNS this is simply skipped.
            assert!(addrs.iter().all(|addr| addr.port() == 443));
        }
    }

    /// The resolver used by the production client applies the same policy at connection time.
    #[tokio::test]
    async fn the_reqwest_resolver_refuses_blocked_addresses() {
        use reqwest::dns::Resolve as _;

        let resolver = GuardedResolver::new(policy(Some("10.20.0.0/16")));
        // A literal IP host is not resolved by reqwest (it is parsed as an address), so this drives
        // the resolver through a name whose only sensible answer is loopback: `localhost`.
        let name: reqwest::dns::Name = "localhost".parse().expect("a DNS name");
        let err = resolver
            .resolve(name)
            .await
            .err()
            .expect("localhost must never resolve for a notification client");
        assert!(
            err.to_string().contains("loopback"),
            "the refusal names the reason: {err}"
        );
    }
}
