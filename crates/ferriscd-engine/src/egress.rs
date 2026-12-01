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

//! Shared HTTP egress policy and connection-time DNS enforcement.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// AWS/GCP/Azure-style IPv6 IMDS endpoint (`fd00:ec2::254`).
const AWS_IMDS_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);

/// Host names refused outright, before DNS is ever consulted.
const BLOCKED_HOSTNAMES: [&str; 3] = ["localhost", "metadata", "metadata.google.internal"];

/// Why an address (or URL) is not an acceptable notification destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BlockReason {
    /// The scheme is not `https` (plaintext would leak the payload, `file`/`gopher` are not HTTP).
    Scheme,
    /// The URL has no host (or an empty one).
    MissingHost,
    /// The URL embeds `user:password@`, which would leak a credential into every log line.
    EmbeddedCredentials,
    /// `127.0.0.0/8`, `::1`, the `localhost` names, and their mapped/compatible forms.
    Loopback,
    /// RFC 1918 / CGNAT / IPv6 ULA — the one class an operator allowlist may unlock.
    PrivateNetwork,
    /// `169.254.0.0/16` (cloud metadata) and `fe80::/10`.
    LinkLocal,
    /// `0.0.0.0`, `::`, `0.0.0.0/8`.
    Unspecified,
    /// A multicast destination is never a webhook receiver.
    Multicast,
    /// `255.255.255.255`.
    Broadcast,
    /// A known cloud metadata service (`fd00:ec2::254`).
    MetadataService,
    /// A NAT64 address whose embedded IPv4 address is blocked.
    Nat64,
    /// A non-routable / reserved range: TEST-NET, benchmarking, IETF assignments, `240.0.0.0/4`,
    /// IPv6 documentation and discard-only space, 6to4/Teredo tunnels and site-local addresses.
    Reserved,
    /// DNS returned no address (or failed) for the host.
    Unresolved,
}

impl BlockReason {
    /// Stable label used in logs and metric-free diagnostics (never a URL).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Scheme => "scheme",
            Self::MissingHost => "missing_host",
            Self::EmbeddedCredentials => "embedded_credentials",
            Self::Loopback => "loopback",
            Self::PrivateNetwork => "private_network",
            Self::LinkLocal => "link_local",
            Self::Unspecified => "unspecified",
            Self::Multicast => "multicast",
            Self::Broadcast => "broadcast",
            Self::MetadataService => "metadata_service",
            Self::Nat64 => "nat64",
            Self::Reserved => "reserved",
            Self::Unresolved => "unresolved",
        }
    }
}

impl fmt::Display for BlockReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Classifies one address, returning `None` when the egress guard permits it.
///
/// The classification is on the **canonical** form, so `::ffff:169.254.169.254` is judged as
/// `169.254.169.254`.
#[must_use]
pub fn classify(ip: IpAddr) -> Option<BlockReason> {
    match ip {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => classify_v6(v6),
    }
}

fn classify_v4(v4: Ipv4Addr) -> Option<BlockReason> {
    let octets = v4.octets();
    if v4.is_loopback() {
        return Some(BlockReason::Loopback);
    }
    if v4.is_link_local() {
        // 169.254.0.0/16 covers every cloud IMDS address (169.254.169.254 included).
        return Some(BlockReason::LinkLocal);
    }
    if v4.is_private() {
        return Some(BlockReason::PrivateNetwork);
    }
    if octets == [100, 100, 100, 200] {
        return Some(BlockReason::MetadataService);
    }
    if octets[0] == 100 && (64..=127).contains(&octets[1]) {
        // RFC 6598 carrier-grade NAT; internal receivers are sometimes addressed this way.
        return Some(BlockReason::PrivateNetwork);
    }
    if v4.is_unspecified() || octets[0] == 0 {
        return Some(BlockReason::Unspecified);
    }
    if v4.is_multicast() {
        return Some(BlockReason::Multicast);
    }
    if v4.is_broadcast() {
        return Some(BlockReason::Broadcast);
    }
    if is_reserved_v4(v4) {
        return Some(BlockReason::Reserved);
    }
    None
}

/// Non-routable / reserved IPv4 ranges that are never a valid outbound receiver.
///
/// They are not "private" (an allowlist must not unlock them: a TEST-NET or benchmarking address is
/// not a receiver anyone owns) and they are not link-local, so they are refused before the
/// allowlist is consulted.
fn is_reserved_v4(v4: Ipv4Addr) -> bool {
    let [first, second, third, _] = v4.octets();
    // 192.0.0.0/24 (IETF protocol assignments) and 192.0.2.0/24 (TEST-NET-1).
    if first == 192 && second == 0 && (third == 0 || third == 2) {
        return true;
    }
    // 192.88.99.0/24 (6to4 relay anycast).
    if first == 192 && second == 88 && third == 99 {
        return true;
    }
    // 198.18.0.0/15 (benchmarking) and 198.51.100.0/24 (TEST-NET-2).
    if first == 198 && (second == 18 || second == 19) {
        return true;
    }
    if first == 198 && second == 51 && third == 100 {
        return true;
    }
    // 203.0.113.0/24 (TEST-NET-3).
    if first == 203 && second == 0 && third == 113 {
        return true;
    }
    // 240.0.0.0/4 (reserved; 255.255.255.255 is classified as broadcast first).
    first >= 240
}

fn classify_v6(v6: Ipv6Addr) -> Option<BlockReason> {
    // `::ffff:a.b.c.d` — the spelling a naive IP check is bypassed with.
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return classify_v4(mapped);
    }
    // `::1` and `::` are also IPv4-*compatible* addresses, so they are judged before that
    // conversion (`to_ipv4` would report them as `0.0.0.1` / `0.0.0.0`).
    if v6.is_loopback() {
        return Some(BlockReason::Loopback);
    }
    if v6.is_unspecified() {
        return Some(BlockReason::Unspecified);
    }
    if v6.is_multicast() {
        return Some(BlockReason::Multicast);
    }
    if v6 == AWS_IMDS_V6 {
        // Checked before the ULA branch on purpose: an operator allowlisting `fd00::/8` must not
        // unlock a cloud metadata endpoint.
        return Some(BlockReason::MetadataService);
    }
    let segments = v6.segments();
    if segments[0] == 0x0064 && segments[1] == 0xff9b && segments[2..6] == [0, 0, 0, 0] {
        // NAT64 well-known prefix (RFC 6052): judge the embedded IPv4 address.
        let embedded = Ipv4Addr::new(
            (segments[6] >> 8) as u8,
            (segments[6] & 0xff) as u8,
            (segments[7] >> 8) as u8,
            (segments[7] & 0xff) as u8,
        );
        return match classify_v4(embedded) {
            Some(BlockReason::MetadataService | BlockReason::LinkLocal) => {
                Some(BlockReason::LinkLocal)
            }
            Some(reason) => Some(reason),
            None => None,
        };
    }
    if (segments[0] & 0xffc0) == 0xfe80 {
        return Some(BlockReason::LinkLocal);
    }
    // Deprecated IPv4-compatible form (`::a.b.c.d`), which no legitimate receiver uses.
    if let Some(compat) = v6.to_ipv4() {
        return classify_v4(compat);
    }
    if (segments[0] & 0xfe00) == 0xfc00 {
        // Unique local addresses (fc00::/7).
        return Some(BlockReason::PrivateNetwork);
    }
    // `fec0::/10` is the deprecated site-local range.
    if (segments[0] & 0xffc0) == 0xfec0 {
        return Some(BlockReason::Reserved);
    }
    // 6to4 (`2002::/16`) embeds a public IPv4 address in segments 1-2, so a tunnel to
    // `2002:a9fe:a9fe::` *is* a tunnel to `169.254.169.254`: judge the embedded address,
    // and refuse the range outright when the embedded one is public (an anonymous relay is never a
    // webhook receiver, and following it past the guard's address check is the whole risk).
    if segments[0] == 0x2002 {
        let embedded = Ipv4Addr::new(
            (segments[1] >> 8) as u8,
            (segments[1] & 0xff) as u8,
            (segments[2] >> 8) as u8,
            (segments[2] & 0xff) as u8,
        );
        return match classify_v4(embedded) {
            Some(reason) => Some(reason),
            None => Some(BlockReason::Reserved),
        };
    }
    // Teredo (`2001::/32`) hides the client's IPv4 behind an obfuscated field we do not decode: the
    // range is never a receiver.
    if segments[0] == 0x2001 && segments[1] == 0 {
        return Some(BlockReason::Reserved);
    }
    // 2001:db8::/32 is documentation space, 100::/64 is discard-only.
    if segments[0] == 0x2001 && segments[1] == 0x0db8 {
        return Some(BlockReason::Reserved);
    }
    if segments[0] == 0x0100 && segments[1] == 0 && segments[2] == 0 && segments[3] == 0 {
        return Some(BlockReason::Reserved);
    }
    None
}

/// One allowlisted network (`10.20.0.0/16`, `fd00:20::/48`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Cidr {
    base: IpAddr,
    prefix: u8,
}

impl Cidr {
    /// Parses `addr/prefix`, canonicalising an IPv4-mapped base to IPv4.
    ///
    /// # Errors
    ///
    /// [`EgressConfigError`] when the value is not a CIDR, when the prefix is out of range for the
    /// address family, or when it is `0` — an allowlist that covers everything is refused rather
    /// than silently disabling the guard.
    pub fn parse(spec: &str) -> Result<Self, EgressConfigError> {
        let trimmed = spec.trim();
        let Some((addr, prefix)) = trimmed.split_once('/') else {
            return Err(EgressConfigError::NotCidr {
                value: trimmed.to_owned(),
            });
        };
        let base: IpAddr = addr
            .trim()
            .parse()
            .map_err(|_| EgressConfigError::NotCidr {
                value: trimmed.to_owned(),
            })?;
        let prefix: u8 = prefix
            .trim()
            .parse()
            .map_err(|_| EgressConfigError::InvalidPrefix {
                value: trimmed.to_owned(),
            })?;
        let max = if base.is_ipv4() { 32 } else { 128 };
        if prefix > max {
            return Err(EgressConfigError::InvalidPrefix {
                value: trimmed.to_owned(),
            });
        }
        let canonical = base.to_canonical();
        let prefix = if base.is_ipv6() && canonical.is_ipv4() {
            prefix.saturating_sub(96)
        } else {
            prefix
        };
        if prefix == 0 {
            return Err(EgressConfigError::TooBroad {
                value: trimmed.to_owned(),
            });
        }
        Ok(Self {
            base: canonical,
            prefix,
        })
    }

    /// Returns whether `ip` (canonicalised first) falls inside this network.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.base, ip.to_canonical()) {
            (IpAddr::V4(net), IpAddr::V4(candidate)) => {
                v4_prefix_matches(net, candidate, self.prefix)
            }
            (IpAddr::V6(net), IpAddr::V6(candidate)) => {
                v6_prefix_matches(net, candidate, self.prefix)
            }
            _ => false,
        }
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.base, self.prefix)
    }
}

fn v4_prefix_matches(net: Ipv4Addr, ip: Ipv4Addr, prefix: u8) -> bool {
    if prefix == 0 {
        return true;
    }
    if prefix > 32 {
        return false;
    }
    let mask = u32::MAX << (32 - u32::from(prefix));
    (u32::from(net) & mask) == (u32::from(ip) & mask)
}

fn v6_prefix_matches(net: Ipv6Addr, ip: Ipv6Addr, prefix: u8) -> bool {
    if prefix == 0 {
        return true;
    }
    if prefix > 128 {
        return false;
    }
    let mask = u128::MAX << (128 - u32::from(prefix));
    (u128::from(net) & mask) == (u128::from(ip) & mask)
}

/// Errors raised while parsing the operator's allowlist (`--notifications-allow-private-cidrs`).
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum EgressConfigError {
    /// The value is not `addr/prefix`.
    #[error("{value:?} is not a CIDR (expected e.g. 10.20.0.0/16)")]
    NotCidr {
        /// The rejected value.
        value: String,
    },
    /// The prefix length is unusable for the address family.
    #[error("{value:?} has an invalid prefix length")]
    InvalidPrefix {
        /// The rejected value.
        value: String,
    },
    /// `0.0.0.0/0` / `::/0`: an allowlist that covers everything would disable the guard.
    #[error("{value:?} is too broad: a /0 allowlist would disable the SSRF egress guard")]
    TooBroad {
        /// The rejected value.
        value: String,
    },
}

/// The notification egress policy: strict by default, private networks allowlistable.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EgressPolicy {
    allowlist: Vec<Cidr>,
    operator_private: bool,
}

impl EgressPolicy {
    /// Refuses every non-public destination (the default).
    #[must_use]
    pub fn strict() -> Self {
        Self::default()
    }

    /// An operator-managed in-cluster destination may use private addresses, never metadata or
    /// loopback. Do not use this policy for destinations supplied by tenants.
    pub const fn operator() -> Self {
        Self {
            allowlist: Vec::new(),
            operator_private: true,
        }
    }

    /// Checks a canonical URL or DNS host before connecting, including literals that bypass DNS.
    ///
    /// # Errors
    ///
    /// Returns the reason a host name or literal IP is refused.
    pub fn check_host(&self, host: &str) -> Result<(), BlockReason> {
        let host = host.trim_end_matches('.');
        let lower = host.to_ascii_lowercase();
        if lower.is_empty() {
            return Err(BlockReason::MissingHost);
        }
        if BLOCKED_HOSTNAMES.contains(&lower.as_str()) || lower.ends_with(".localhost") {
            return Err(BlockReason::Loopback);
        }
        let literal = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(host);
        match literal.parse() {
            Ok(ip) => self.permits(ip),
            Err(_) => Ok(()),
        }
    }

    /// Checks a parsed HTTP destination. An explicit development opt-in only exempts
    /// loopback literals over plain HTTP; DNS answers and metadata are never exempted.
    ///
    /// # Errors
    ///
    /// Returns the reason the destination cannot be reached.
    pub fn check_url(&self, url: &reqwest::Url, local_http: bool) -> Result<(), BlockReason> {
        let host = url.host_str().ok_or(BlockReason::MissingHost)?;
        if local_http
            && url.scheme() == "http"
            && host
                .trim_matches(['[', ']'])
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
        {
            return Ok(());
        }
        self.check_host(host)
    }

    /// Builds a policy from a comma-separated CIDR list (`--notifications-allow-private-cidrs`).
    ///
    /// # Errors
    ///
    /// [`EgressConfigError`] for a malformed entry (see [`Cidr::parse`]).
    pub fn from_allowlist_spec(spec: Option<&str>) -> Result<Self, EgressConfigError> {
        let Some(spec) = spec.map(str::trim).filter(|spec| !spec.is_empty()) else {
            return Ok(Self::strict());
        };
        let mut allowlist = Vec::new();
        for entry in spec.split(',') {
            if entry.trim().is_empty() {
                return Err(EgressConfigError::NotCidr {
                    value: spec.to_owned(),
                });
            }
            allowlist.push(Cidr::parse(entry)?);
        }
        Ok(Self {
            allowlist,
            operator_private: false,
        })
    }

    /// Returns `Ok(())` when `ip` may be connected to.
    ///
    /// Only [`BlockReason::PrivateNetwork`] is allowlistable; loopback, link-local/metadata,
    /// multicast, unspecified and NAT64-embedded addresses never are.
    ///
    /// # Errors
    ///
    /// The [`BlockReason`] the address was refused for.
    pub fn permits(&self, ip: IpAddr) -> Result<(), BlockReason> {
        match classify(ip) {
            None => Ok(()),
            Some(BlockReason::PrivateNetwork) => {
                if self.operator_private
                    || self.allowlist.iter().any(|network| network.contains(ip))
                {
                    Ok(())
                } else {
                    Err(BlockReason::PrivateNetwork)
                }
            }
            Some(reason) => Err(reason),
        }
    }

    /// The allowlisted networks (for the startup log and tests).
    #[must_use]
    pub fn allowlisted_networks(&self) -> &[Cidr] {
        &self.allowlist
    }

    /// Returns whether the policy permits no private destination at all.
    #[must_use]
    pub fn is_strict(&self) -> bool {
        !self.operator_private && self.allowlist.is_empty()
    }
}

/// `reqwest` DNS resolver that refuses blocked addresses at connection-pool time.
///
/// This is the *pinning* half of the guard: the pooled connection is opened only towards an address
/// this resolver returned, so a name that resolves to a public address for the pre-flight check and
/// to `169.254.169.254` microseconds later (DNS rebinding) is refused here instead.
#[derive(Debug, Clone)]
pub struct GuardedResolver {
    policy: EgressPolicy,
}

impl GuardedResolver {
    /// Builds a resolver enforcing `policy`.
    #[must_use]
    pub fn new(policy: EgressPolicy) -> Self {
        Self { policy }
    }
}

impl reqwest::dns::Resolve for GuardedResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_owned();
        let policy = self.policy.clone();
        Box::pin(async move {
            policy.check_host(&host).map_err(|reason| {
                std::io::Error::new(std::io::ErrorKind::PermissionDenied, reason.to_string())
            })?;
            let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0_u16))
                .await
                .map_err(std::io::Error::other)?
                .collect();
            validate_dns_answers(&policy, &resolved)?;
            let addrs: reqwest::dns::Addrs = Box::new(resolved.into_iter());
            Ok(addrs)
        })
    }
}

fn validate_dns_answers(policy: &EgressPolicy, answers: &[SocketAddr]) -> std::io::Result<()> {
    if answers.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "the destination host resolved to no address",
        ));
    }
    for address in answers {
        policy.permits(address.ip()).map_err(|reason| {
            std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("the DNS answer {address} was blocked by egress policy ({reason})"),
            )
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_validation_rejects_mixed_answers_and_keeps_metadata_out_of_private_allowlists() {
        let policy = EgressPolicy::from_allowlist_spec(Some("100.64.0.0/10")).expect("CGNAT");
        let allowed: SocketAddr = "100.72.1.2:443".parse().expect("private endpoint");
        validate_dns_answers(&policy, &[allowed]).expect("private allowlist applies");
        for literal in [
            "127.0.0.1:443",
            "169.254.169.254:443",
            "100.100.100.200:443",
        ] {
            let blocked = literal.parse().expect("protected address");
            let error = validate_dns_answers(&policy, &[allowed, blocked])
                .expect_err("any prohibited answer must reject the entire set");
            assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        }
    }
}
