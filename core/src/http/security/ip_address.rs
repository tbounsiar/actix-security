//! IP address matching for `hasIpAddress(...)`.
//!
//! [`IpAddressMatcher`] matches an address against an IPv4 or IPv6 network
//! written in CIDR notation (`10.0.0.0/8`, `2001:db8::/32`) or a single
//! address (`192.168.1.10`, `::1`).
//!
//! The address checked by `hasIpAddress` is the client address recorded on the
//! [`User`](super::User) by the security middleware. By default it is the
//! socket peer address. `X-Forwarded-For` is ignored because any client can
//! set it, unless the peer is one of the proxies passed to
//! `SecurityTransform::trusted_proxies`.
//!
//! # Usage
//!
//! ```ignore
//! use actix_security::http::security::{middleware::SecurityTransform, IpAddressMatcher};
//! use actix_security::pre_authorize;
//!
//! // Behind a load balancer at 10.0.0.5 that appends to X-Forwarded-For
//! App::new().wrap(
//!     SecurityTransform::new()
//!         .config_authenticator(authenticator)
//!         .config_authorizer(authorizer)
//!         .trusted_proxies([IpAddressMatcher::new("10.0.0.5")?]),
//! );
//!
//! #[pre_authorize("hasRole('ADMIN') and hasIpAddress('192.168.1.0/24')")]
//! #[get("/admin")]
//! async fn admin(user: AuthenticatedUser) -> impl Responder {
//!     HttpResponse::Ok()
//! }
//! ```
//!
//! # Trusted proxies
//!
//! When the peer address matches a trusted proxy, `X-Forwarded-For` is read
//! from right to left, skipping addresses of trusted proxies; the first other
//! address is the client, and nothing left of it is read, since the client
//! may have written it. If every address belongs to a trusted proxy the
//! leftmost one is used. A request from a trusted proxy without
//! `X-Forwarded-For`, or where that reading meets an entry that is not an IP
//! address (or `ip:port`), has an unknown client address, and `hasIpAddress`
//! then denies.
//! The socket peer's address is never used as the client address: a proxy that
//! forgets the header on one route would otherwise make every client behind it
//! look like it is on the proxy's network.
//!
//! A request without a peer address has an unknown client address too,
//! whatever the list holds: there is no peer to look up in it. On a Unix
//! domain socket listener (`HttpServer::bind_uds`) that is every request:
//! `hasIpAddress` denies them all, and a login attempt guard gets no
//! address.
//!
//! Every address of the list is believed. List the addresses of the proxies
//! themselves rather than the network they are in: another host of that
//! network that reaches the application directly would choose the address
//! it is seen under.
//!
//! A `SecurityTransform` nested in another one and given no list keeps the
//! client address the outer one resolved, or its answer that the address is
//! unknown. With a list of its own it resolves the address again.
//!
//! IPv4-mapped IPv6 addresses (`::ffff:10.0.0.1`) are compared as the IPv4
//! address they carry, so a dual-stack listener does not let them slip past an
//! IPv4 network.
//!
//! # In a login handler
//!
//! A handler that counts failed logins by address, or gives one to
//! `authenticate_from`, reads it with [`client_address`]: the address
//! `SecurityTransform` resolved for the request. A handler that the
//! middleware does not wrap, as a public login route often is, has the
//! socket peer there. Behind a reverse proxy it resolves the address with
//! [`resolve_client_address`] and its own list of proxies.
//!
//! `ConnectionInfo::realip_remote_addr()` of actix-web is not a substitute:
//! it returns what the `Forwarded` and `X-Forwarded-For` headers say, whoever
//! wrote them, so a client chooses the address it is counted under.
//!
//! # Spring Security Comparison
//!
//! | Spring Security | actix-security |
//! |---|---|
//! | `IpAddressMatcher` | [`IpAddressMatcher`] |
//! | `hasIpAddress('10.0.0.0/8')` | `hasIpAddress('10.0.0.0/8')` |
//! | `HttpServletRequest.getRemoteAddr()` | [`User::get_remote_address`](super::User::get_remote_address) |
//! | `RemoteIpValve` / `ForwardedHeaderFilter` | `SecurityTransform::trusted_proxies` |
//!
//! Spring only offers `hasIpAddress` in web (URL) expressions, where the
//! request is at hand. Here the middleware stores the address on the user so
//! that `#[pre_authorize]` can use it too. Spring treats an IPv4 network and
//! an IPv4-mapped IPv6 address as different families; this module does not.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;

use actix_web::dev::ServiceRequest;
use actix_web::{HttpMessage, HttpRequest};
use derive_more::{Display, Error};

/// Errors raised by [`IpAddressMatcher::new`] and `User::check_ip_address`.
#[derive(Debug, Clone, Display, Error, PartialEq, Eq)]
pub enum IpAddressError {
    /// The address part is not an IPv4 or IPv6 address.
    #[display("invalid IP address in {spec:?}")]
    InvalidAddress {
        /// The rejected specification.
        spec: String,
    },
    /// The prefix length is not a number, or is longer than the address.
    #[display("invalid prefix length in {spec:?}")]
    InvalidPrefix {
        /// The rejected specification.
        spec: String,
    },
    /// The client address of the request is not known (no socket peer, or an
    /// unreadable `X-Forwarded-For` from a trusted proxy).
    #[display("the client IP address is unknown")]
    UnknownRemoteAddress,
}

/// Matches IP addresses against an IPv4 or IPv6 network.
///
/// # Spring Security Equivalent
/// `org.springframework.security.web.util.matcher.IpAddressMatcher`
///
/// # Example
/// ```
/// use actix_security_core::http::security::IpAddressMatcher;
///
/// let matcher = IpAddressMatcher::new("10.0.0.0/8").unwrap();
/// assert!(matcher.matches("10.1.2.3".parse().unwrap()));
/// assert!(!matcher.matches("11.0.0.1".parse().unwrap()));
///
/// let single = IpAddressMatcher::new("2001:db8::1").unwrap();
/// assert!(single.matches("2001:db8::1".parse().unwrap()));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpAddressMatcher {
    network: IpAddr,
    prefix: u8,
}

impl IpAddressMatcher {
    /// Parses `address/prefix` or a single address.
    ///
    /// Host bits set below the prefix are ignored (`10.1.2.3/8` is
    /// `10.0.0.0/8`), as in Spring. Whitespace, zone ids and signs in the
    /// prefix are rejected.
    pub fn new(spec: &str) -> Result<Self, IpAddressError> {
        let (address, prefix) = match spec.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix)),
            None => (spec, None),
        };
        let address = IpAddr::from_str(address).map_err(|_| IpAddressError::InvalidAddress {
            spec: spec.to_string(),
        })?;
        let max = match address {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        let prefix = match prefix {
            None => max,
            // `u8::from_str` accepts a leading `+`; only plain digits are a
            // prefix length.
            Some(p) if !p.is_empty() && p.len() <= 3 && p.bytes().all(|b| b.is_ascii_digit()) => {
                p.parse::<u8>().ok().filter(|p| *p <= max).ok_or_else(|| {
                    IpAddressError::InvalidPrefix {
                        spec: spec.to_string(),
                    }
                })?
            }
            Some(_) => {
                return Err(IpAddressError::InvalidPrefix {
                    spec: spec.to_string(),
                })
            }
        };

        // An IPv4-mapped network is stored as IPv4, matching how addresses
        // are compared.
        let (address, prefix) = match address {
            IpAddr::V6(v6) if prefix >= 96 => match v6.to_ipv4_mapped() {
                Some(v4) => (IpAddr::V4(v4), prefix - 96),
                None => (address, prefix),
            },
            _ => (address, prefix),
        };

        Ok(IpAddressMatcher {
            network: mask(address, prefix),
            prefix,
        })
    }

    /// Returns `true` if `address` is inside the network.
    ///
    /// An IPv4-mapped IPv6 address is compared as its IPv4 address; otherwise
    /// an IPv4 address never matches an IPv6 network, and the reverse.
    pub fn matches(&self, address: IpAddr) -> bool {
        let address = canonical(address);
        match (self.network, address) {
            (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_)) => {
                mask(address, self.prefix) == self.network
            }
            _ => false,
        }
    }
}

impl fmt::Display for IpAddressMatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix)
    }
}

impl FromStr for IpAddressMatcher {
    type Err = IpAddressError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        IpAddressMatcher::new(s)
    }
}

/// An IPv4-mapped IPv6 address as IPv4, any other address unchanged.
pub(crate) fn canonical(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => address,
        },
        IpAddr::V4(_) => address,
    }
}

fn mask(address: IpAddr, prefix: u8) -> IpAddr {
    match address {
        IpAddr::V4(v4) => {
            let bits = u32::from(v4);
            let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
            IpAddr::V4(Ipv4Addr::from(bits & mask))
        }
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
            IpAddr::V6(Ipv6Addr::from(bits & mask))
        }
    }
}

/// The client address of a request: the socket peer, or, when the peer is a
/// trusted proxy, the address found in `X-Forwarded-For` (see the module
/// documentation). `None` when it cannot be determined.
///
/// `forwarded_for` holds the `X-Forwarded-For` header values in the order
/// they appear, as the bytes received.
fn resolve_remote_address<'a>(
    peer: Option<IpAddr>,
    forwarded_for: impl IntoIterator<Item = &'a [u8]>,
    trusted_proxies: &[IpAddressMatcher],
) -> Option<IpAddr> {
    let peer = canonical(peer?);
    let is_trusted = |ip: IpAddr| trusted_proxies.iter().any(|m| m.matches(ip));
    // The header is only as trustworthy as whoever sent it: a direct client
    // can write anything there.
    if !is_trusted(peer) {
        return Some(peer);
    }

    let mut entries = Vec::new();
    for value in forwarded_for {
        entries.extend(value.split(|byte| *byte == b','));
    }
    // A trusted proxy that did not say who the client is: unknown, rather
    // than the proxy's own (internal) address.
    if entries.is_empty() {
        return None;
    }

    // Proxies append, so the right end was written by the closest (trusted)
    // proxy and everything left of the first untrusted address may be forged.
    // Only an entry that is reached is decoded: bytes that are not text, sent
    // by the client, must not hide the address its proxy wrote after them.
    let mut client = peer;
    for entry in entries.iter().rev() {
        let entry = std::str::from_utf8(entry).ok()?;
        client = canonical(parse_forwarded_entry(entry)?);
        if !is_trusted(client) {
            return Some(client);
        }
    }
    Some(client)
}

/// The client address `SecurityTransform` resolved for a request, kept in the
/// request for the authenticator it is about to call.
#[derive(Clone, Copy)]
struct ResolvedClientAddress(Option<IpAddr>);

/// Keeps the client address of a request for [`client_address`].
pub(crate) fn remember_client_address(req: &ServiceRequest, address: Option<IpAddr>) {
    req.extensions_mut().insert(ResolvedClientAddress(address));
}

/// The client address an outer `SecurityTransform` kept for this request:
/// `None` when there is no such middleware, `Some(None)` when it could not
/// tell who the client is.
pub(crate) fn remembered_client_address(req: &ServiceRequest) -> Option<Option<IpAddr>> {
    req.extensions()
        .get::<ResolvedClientAddress>()
        .map(|resolved| resolved.0)
}

/// The client address of a request, as `SecurityTransform` resolved it.
///
/// It is the address `hasIpAddress` and the login attempt guards go by: the
/// socket peer, or the one read from `X-Forwarded-For` when the peer is one
/// of the `trusted_proxies` of the middleware. `None` stands for a client
/// that could not be told, as with a trusted proxy that sent no such header:
/// do not take the address of the proxy for it. On a Unix domain socket
/// listener no request has a peer address, and every client is in that case.
///
/// A request that did not come through a `SecurityTransform` has the address
/// of its socket peer. Behind a reverse proxy that is the proxy: a handler
/// registered outside the middleware calls [`resolve_client_address`].
///
/// # Example
///
/// ```
/// use actix_security_core::http::security::client_address;
/// use actix_web::{HttpRequest, HttpResponse};
///
/// async fn login(req: HttpRequest) -> HttpResponse {
///     let address = client_address(&req);
///     // authenticator.authenticate_from(username, password, address).await
///     # let _ = address;
///     HttpResponse::Ok().finish()
/// }
/// ```
pub fn client_address(req: &HttpRequest) -> Option<IpAddr> {
    if let Some(resolved) = req.extensions().get::<ResolvedClientAddress>() {
        return resolved.0;
    }
    req.peer_addr().map(|peer| canonical(peer.ip()))
}

/// The client address of a request received behind `trusted_proxies`, for a
/// handler that `SecurityTransform` does not wrap.
///
/// The address is resolved as the middleware does it (see the
/// [module documentation](self#trusted-proxies)): the socket peer, unless
/// it is one of `trusted_proxies`, in which case `X-Forwarded-For` is read
/// from the right, past the trusted proxies. `None` when the client cannot
/// be told, which is the case of every request of a Unix domain socket
/// listener: it has no peer address. With no trusted proxy it is the socket
/// peer, whatever the headers say.
///
/// # Example
///
/// ```
/// use actix_security_core::http::security::{resolve_client_address, IpAddressMatcher};
/// use actix_web::{HttpRequest, HttpResponse};
///
/// async fn login(req: HttpRequest) -> HttpResponse {
///     // The address of the reverse proxy. Kept in the application state
///     // in a real handler
///     let proxies = [IpAddressMatcher::new("10.0.0.5").expect("valid address")];
///     let address = resolve_client_address(&req, &proxies);
///     # let _ = address;
///     HttpResponse::Ok().finish()
/// }
/// ```
pub fn resolve_client_address(
    req: &HttpRequest,
    trusted_proxies: &[IpAddressMatcher],
) -> Option<IpAddr> {
    resolve_remote_address(
        req.peer_addr().map(|peer| peer.ip()),
        req.headers()
            .get_all("x-forwarded-for")
            .map(|value| value.as_bytes()),
        trusted_proxies,
    )
}

/// One `X-Forwarded-For` entry: `ip`, `ipv4:port` or `[ipv6]:port`.
fn parse_forwarded_entry(entry: &str) -> Option<IpAddr> {
    // What a header list allows around an entry: spaces and tabs. `trim`
    // also drops what Unicode calls a space, and would make an address of
    // an entry that is none.
    let entry = entry.trim_matches([' ', '\t']);
    IpAddr::from_str(entry)
        .ok()
        .or_else(|| SocketAddr::from_str(entry).ok().map(|s| s.ip()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn matcher(s: &str) -> IpAddressMatcher {
        IpAddressMatcher::new(s).unwrap()
    }

    #[test]
    fn ipv4_network() {
        let m = matcher("10.0.0.0/8");
        assert!(m.matches(ip("10.0.0.0")));
        assert!(m.matches(ip("10.255.255.255")));
        assert!(!m.matches(ip("11.0.0.0")));
        assert!(!m.matches(ip("9.255.255.255")));
    }

    #[test]
    fn ipv4_odd_prefix_and_host_bits() {
        let m = matcher("192.168.1.130/25");
        assert_eq!(m.to_string(), "192.168.1.128/25");
        assert!(m.matches(ip("192.168.1.128")));
        assert!(m.matches(ip("192.168.1.255")));
        assert!(!m.matches(ip("192.168.1.127")));
    }

    #[test]
    fn single_addresses() {
        let m = matcher("192.168.1.10");
        assert!(m.matches(ip("192.168.1.10")));
        assert!(!m.matches(ip("192.168.1.11")));
        let m = matcher("::1");
        assert!(m.matches(ip("::1")));
        assert!(!m.matches(ip("::2")));
    }

    #[test]
    fn zero_prefix_matches_the_whole_family_only() {
        let m = matcher("0.0.0.0/0");
        assert!(m.matches(ip("203.0.113.9")));
        assert!(!m.matches(ip("2001:db8::1")));
        let m = matcher("::/0");
        assert!(m.matches(ip("2001:db8::1")));
        assert!(!m.matches(ip("203.0.113.9")));
    }

    #[test]
    fn ipv6_network() {
        let m = matcher("2001:db8::/32");
        assert!(m.matches(ip("2001:db8::1")));
        assert!(m.matches(ip("2001:db8:ffff:ffff::1")));
        assert!(!m.matches(ip("2001:db9::1")));
        let m = matcher("fe80::/10");
        assert!(m.matches(ip("febf::1")));
        assert!(!m.matches(ip("fec0::1")));
    }

    #[test]
    fn ipv4_mapped_addresses_match_ipv4_networks() {
        let m = matcher("10.0.0.0/8");
        assert!(m.matches(ip("::ffff:10.1.2.3")));
        assert!(!m.matches(ip("::ffff:11.1.2.3")));
        let m = matcher("::ffff:10.0.0.0/104");
        assert_eq!(m.to_string(), "10.0.0.0/8");
        assert!(m.matches(ip("10.9.9.9")));
    }

    #[test]
    fn families_do_not_mix() {
        assert!(!matcher("10.0.0.0/8").matches(ip("2001:db8::1")));
        assert!(!matcher("::/1").matches(ip("10.0.0.1")));
    }

    #[test]
    fn invalid_specs_are_rejected() {
        for spec in [
            "",
            "/8",
            "10.0.0/8",
            "10.0.0.0.0",
            "localhost",
            " 10.0.0.1",
            "fe80::1%eth0",
        ] {
            assert!(
                matches!(
                    IpAddressMatcher::new(spec),
                    Err(IpAddressError::InvalidAddress { .. })
                ),
                "{spec:?}"
            );
        }
        for spec in [
            "10.0.0.0/33",
            "10.0.0.0/",
            "10.0.0.0/+8",
            "10.0.0.0/-1",
            "10.0.0.0/ 8",
            "10.0.0.0/0008",
            "10.0.0.0/8/8",
            "::/129",
            "::/256",
        ] {
            assert!(
                matches!(
                    IpAddressMatcher::new(spec),
                    Err(IpAddressError::InvalidPrefix { .. })
                ),
                "{spec:?}"
            );
        }
    }

    fn resolve(peer: Option<&str>, xff: &[&str], trusted: &[&str]) -> Option<IpAddr> {
        let trusted: Vec<_> = trusted.iter().map(|t| matcher(t)).collect();
        resolve_remote_address(peer.map(ip), xff.iter().map(|v| v.as_bytes()), &trusted)
    }

    #[test]
    fn forwarded_header_is_ignored_without_trusted_proxies() {
        assert_eq!(
            resolve(Some("192.0.2.10"), &["10.1.1.1"], &[]),
            Some(ip("192.0.2.10"))
        );
    }

    #[test]
    fn forwarded_header_is_ignored_from_untrusted_peer() {
        assert_eq!(
            resolve(Some("192.0.2.10"), &["10.1.1.1"], &["10.0.0.0/8"]),
            Some(ip("192.0.2.10"))
        );
    }

    #[test]
    fn no_peer_is_unknown() {
        assert_eq!(resolve(None, &["10.1.1.1"], &["10.0.0.0/8"]), None);
        assert_eq!(resolve(None, &[], &[]), None);
    }

    #[test]
    fn trusted_proxy_without_header_is_unknown() {
        assert_eq!(resolve(Some("10.0.0.5"), &[], &["10.0.0.0/8"]), None);
    }

    #[test]
    fn rightmost_untrusted_entry_wins_over_forged_ones() {
        // The client sent "X-Forwarded-For: 10.9.9.9" itself; the proxy
        // appended the real address.
        assert_eq!(
            resolve(
                Some("10.0.0.5"),
                &["10.9.9.9, 203.0.113.7"],
                &["10.0.0.0/8"]
            ),
            Some(ip("203.0.113.7"))
        );
        assert_eq!(
            resolve(
                Some("10.0.0.5"),
                &["198.51.100.1, 203.0.113.7, 10.0.0.6"],
                &["10.0.0.0/8"]
            ),
            Some(ip("203.0.113.7"))
        );
    }

    #[test]
    fn several_header_lines_are_read_in_order() {
        assert_eq!(
            resolve(
                Some("10.0.0.5"),
                &["198.51.100.1", "203.0.113.7"],
                &["10.0.0.0/8"]
            ),
            Some(ip("203.0.113.7"))
        );
    }

    #[test]
    fn all_trusted_entries_give_the_leftmost() {
        assert_eq!(
            resolve(Some("10.0.0.5"), &["10.0.0.7, 10.0.0.6"], &["10.0.0.0/8"]),
            Some(ip("10.0.0.7"))
        );
    }

    #[test]
    fn ports_and_brackets_are_accepted() {
        assert_eq!(
            resolve(Some("10.0.0.5"), &["203.0.113.7:4711"], &["10.0.0.0/8"]),
            Some(ip("203.0.113.7"))
        );
        assert_eq!(
            resolve(Some("10.0.0.5"), &["[2001:db8::7]:4711"], &["10.0.0.0/8"]),
            Some(ip("2001:db8::7"))
        );
        assert_eq!(
            resolve(Some("10.0.0.5"), &["::ffff:203.0.113.7"], &["10.0.0.0/8"]),
            Some(ip("203.0.113.7"))
        );
    }

    #[test]
    fn unreadable_entry_before_the_client_is_unknown() {
        assert_eq!(
            resolve(Some("10.0.0.5"), &["unknown"], &["10.0.0.0/8"]),
            None
        );
        assert_eq!(resolve(Some("10.0.0.5"), &[""], &["10.0.0.0/8"]), None);
        assert_eq!(
            resolve(
                Some("10.0.0.5"),
                &["203.0.113.7,,10.0.0.6"],
                &["10.0.0.0/8"]
            ),
            None
        );
        let trusted = [matcher("10.0.0.0/8")];
        for forwarded in [
            &b"\xff"[..],
            &b"203.0.113.7, \xff"[..],
            &b"203.0.113.7, \xc3\xa9, 10.0.0.6"[..],
        ] {
            assert_eq!(
                resolve_remote_address(Some(ip("10.0.0.5")), [forwarded], &trusted),
                None,
                "{forwarded:?}"
            );
        }
    }

    #[test]
    fn only_spaces_and_tabs_are_dropped_around_an_entry() {
        assert_eq!(
            resolve(
                Some("10.0.0.5"),
                &[" \t203.0.113.7\t , 10.0.0.6"],
                &["10.0.0.0/8"]
            ),
            Some(ip("203.0.113.7"))
        );
        // A no-break space, an ideographic space, a line feed.
        for forwarded in ["\u{a0}203.0.113.7", "203.0.113.7\u{3000}", "203.0.113.7\n"] {
            assert_eq!(
                resolve(Some("10.0.0.5"), &[forwarded], &["10.0.0.0/8"]),
                None,
                "{forwarded:?}"
            );
        }
    }

    #[test]
    fn garbage_left_of_the_client_is_never_read() {
        assert_eq!(
            resolve(
                Some("10.0.0.5"),
                &["not-an-ip, 203.0.113.7"],
                &["10.0.0.0/8"]
            ),
            Some(ip("203.0.113.7"))
        );
    }

    #[test]
    fn bytes_that_are_not_text_left_of_the_client_are_never_read() {
        let trusted = [matcher("10.0.0.0/8")];

        // On the line the proxy appended to.
        assert_eq!(
            resolve_remote_address(
                Some(ip("10.0.0.5")),
                [&b"\xc3\xa9\xff, 203.0.113.7"[..]],
                &trusted
            ),
            Some(ip("203.0.113.7"))
        );
        // On a line of its own, before the one the proxy added.
        assert_eq!(
            resolve_remote_address(
                Some(ip("10.0.0.5")),
                [&b"\xff"[..], &b"203.0.113.7, 10.0.0.6"[..]],
                &trusted
            ),
            Some(ip("203.0.113.7"))
        );
    }

    #[test]
    fn mapped_peer_is_canonical() {
        assert_eq!(
            resolve(Some("::ffff:192.0.2.10"), &[], &[]),
            Some(ip("192.0.2.10"))
        );
        assert_eq!(
            resolve(Some("::ffff:10.0.0.5"), &["203.0.113.7"], &["10.0.0.0/8"]),
            Some(ip("203.0.113.7"))
        );
    }

    fn request_from(peer: Option<&str>) -> ServiceRequest {
        let req = actix_web::test::TestRequest::default();
        match peer {
            Some(peer) => req.peer_addr(peer.parse().unwrap()),
            None => req,
        }
        .to_srv_request()
    }

    #[test]
    fn client_address_is_the_peer_until_a_transform_resolved_one() {
        assert_eq!(
            client_address(request_from(Some("198.51.100.4:4000")).request()),
            Some(ip("198.51.100.4"))
        );
        assert_eq!(
            client_address(request_from(Some("[::ffff:192.0.2.10]:4000")).request()),
            Some(ip("192.0.2.10"))
        );
        assert_eq!(client_address(request_from(None).request()), None);
    }

    #[test]
    fn client_address_is_the_one_the_transform_resolved() {
        let req = request_from(Some("10.0.0.5:4000"));

        remember_client_address(&req, Some(ip("203.0.113.7")));
        assert_eq!(client_address(req.request()), Some(ip("203.0.113.7")));

        // A later transform, with other proxies, has the last word.
        remember_client_address(&req, Some(ip("192.0.2.10")));
        assert_eq!(client_address(req.request()), Some(ip("192.0.2.10")));
    }

    /// A trusted proxy that named no client: the address of the proxy is
    /// shared by every client behind it, and must not pass for one of them.
    #[test]
    fn client_the_transform_could_not_tell_is_not_the_peer() {
        let req = request_from(Some("10.0.0.5:4000"));

        remember_client_address(&req, None);

        assert_eq!(client_address(req.request()), None);
    }

    /// What a handler extracts is the request the middleware saw: it reads
    /// the address that was resolved for it.
    #[test]
    fn handler_reads_the_address_resolved_for_its_request() {
        let req = request_from(Some("10.0.0.5:4000"));
        remember_client_address(&req, Some(ip("203.0.113.7")));

        let (http_request, _payload) = req.into_parts();

        assert_eq!(client_address(&http_request), Some(ip("203.0.113.7")));
    }

    fn forwarded_request(peer: &str, forwarded_for: &[&str]) -> HttpRequest {
        let mut req = actix_web::test::TestRequest::default().peer_addr(peer.parse().unwrap());
        for value in forwarded_for {
            req = req.append_header(("X-Forwarded-For", *value));
        }
        req.to_http_request()
    }

    #[test]
    fn resolving_without_proxies_ignores_the_forwarded_header() {
        let req = forwarded_request("198.51.100.4:4000", &["203.0.113.7"]);

        assert_eq!(resolve_client_address(&req, &[]), Some(ip("198.51.100.4")));
    }

    #[test]
    fn resolving_behind_a_trusted_proxy_reads_the_forwarded_header() {
        let proxies = [matcher("10.0.0.0/8")];

        // What the client wrote on the left is not believed.
        let req = forwarded_request("10.0.0.5:4000", &["192.0.2.99, 203.0.113.7"]);
        assert_eq!(
            resolve_client_address(&req, &proxies),
            Some(ip("203.0.113.7"))
        );

        // Several header lines are one list.
        let req = forwarded_request("10.0.0.5:4000", &["192.0.2.99", "203.0.113.7, 10.0.0.9"]);
        assert_eq!(
            resolve_client_address(&req, &proxies),
            Some(ip("203.0.113.7"))
        );
    }

    #[test]
    fn resolving_reads_past_header_bytes_that_are_not_text() {
        use actix_web::http::header::{HeaderName, HeaderValue};

        let proxies = [matcher("10.0.0.0/8")];
        let forged = HeaderValue::from_bytes(b"\xff\xc3\xa9, 203.0.113.7").unwrap();
        assert!(forged.to_str().is_err());
        let req = actix_web::test::TestRequest::default()
            .peer_addr("10.0.0.5:4000".parse().unwrap())
            .append_header((HeaderName::from_static("x-forwarded-for"), forged))
            .to_http_request();

        assert_eq!(
            resolve_client_address(&req, &proxies),
            Some(ip("203.0.113.7"))
        );
    }

    #[test]
    fn resolving_behind_a_trusted_proxy_that_named_no_client_gives_none() {
        let proxies = [matcher("10.0.0.0/8")];

        let req = forwarded_request("10.0.0.5:4000", &[]);
        assert_eq!(resolve_client_address(&req, &proxies), None);

        let req = forwarded_request("10.0.0.5:4000", &["not an address"]);
        assert_eq!(resolve_client_address(&req, &proxies), None);
    }

    #[test]
    fn resolving_leaves_the_address_of_the_transform_alone() {
        let req = request_from(Some("10.0.0.5:4000"));
        remember_client_address(&req, Some(ip("203.0.113.7")));

        // No proxy is trusted here: the peer it is.
        assert_eq!(
            resolve_client_address(req.request(), &[]),
            Some(ip("10.0.0.5"))
        );
        assert_eq!(client_address(req.request()), Some(ip("203.0.113.7")));
    }
}
