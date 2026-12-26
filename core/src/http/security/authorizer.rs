//! Request Matcher based Authorization.
//!
//! # Spring Security Equivalent
//! `org.springframework.security.web.access.intercept.RequestMatcherDelegatingAuthorizationManager`

use actix_web::body::EitherBody;
use actix_web::dev::{ServiceRequest, ServiceResponse};
use actix_web::{http, Error, HttpResponse};
use futures_util::future::LocalBoxFuture;
use regex::{Regex, RegexBuilder};

use crate::http::security::config::Authorizer;
use crate::http::security::user::User;

#[cfg(feature = "http-basic")]
use crate::http::security::http_basic::HttpBasicConfig;

/// The path to base an access decision on: the request path as the router
/// reads it, with percent-encoded characters decoded.
///
/// `ServiceRequest::path` returns the path as the client sent it, and a
/// client may encode any character: `/%61dmin/users` is routed to the
/// `/admin/users` handler but does not start with `/admin/`. An
/// [`Authorizer`] that compares the path with a prefix or a pattern has to
/// read it here, as [`RequestMatcherAuthorizer`] does.
///
/// Behind `SecurityTransform` the path is also canonical: the
/// [firewall](crate::http::security::firewall) has answered 400 to the
/// encodings the router leaves alone (`%2F`, `%2E`, `%5C`, `%25`), to control
/// characters and to `//`, `/./` and `/../`.
///
/// One encoding is left in the returned path: `%2B`, which the router does
/// not decode but the `web::Path` extractor does. A handler gets the same
/// parameter for `/files/a%2Bb` and `/files/a+b`, so an authorizer that
/// looks for a name containing a `+` has to look for its `%2B` and `%2b`
/// spellings too. [`RequestMatcherAuthorizer`] does it for its patterns.
pub fn request_path(req: &ServiceRequest) -> &str {
    req.match_info().get_ref().path()
}

/// URL pattern-based authorization.
///
/// # Spring Security Equivalent
/// `RequestMatcher` + `AuthorizationManager`
///
/// # Example
/// ```ignore
/// use actix_security_core::http::security::authorizer::{RequestMatcherAuthorizer, Access};
///
/// let authorizer = RequestMatcherAuthorizer::new()
///     .login_url("/login")
///     .http_basic()
///     .add_matcher("/admin/.*", Access::new().roles(vec!["ADMIN"]))
///     .add_matcher("/api/.*", Access::new().authorities(vec!["api:read"]));
/// ```
pub struct RequestMatcherAuthorizer {
    login_url: &'static str,
    /// Rules in insertion order; the first whose pattern matches the whole
    /// decoded path (or that path without its trailing slashes) wins.
    matchers: Vec<(Regex, Access)>,
    any_request: Option<Access>,
    #[cfg(feature = "http-basic")]
    http_basic: Option<HttpBasicConfig>,
    bearer_challenge: bool,
}

impl RequestMatcherAuthorizer {
    /// Creates a new authorizer with default settings.
    pub fn new() -> Self {
        RequestMatcherAuthorizer {
            login_url: "/login",
            matchers: Vec::new(),
            any_request: None,
            #[cfg(feature = "http-basic")]
            http_basic: None,
            bearer_challenge: false,
        }
    }

    /// Adds a URL pattern with access requirements.
    ///
    /// The pattern is a regex matched against the whole percent-decoded
    /// request path (it is anchored as `^(?:pattern)$`), so `/admin/.*`
    /// covers `/admin/users` but not `/admin` or `/public/admin`. Rules are
    /// evaluated in the order they were added and the first match wins, so
    /// add the most specific patterns first.
    ///
    /// A request must also satisfy the rule for its path with the trailing
    /// slash toggled (`/api/admin/` is checked against the rules for both
    /// `/api/admin/` and `/api/admin`, and the other way round), because
    /// `NormalizePath` may send both forms to the same handler. Where the two
    /// rules differ, the stricter one wins. Only patterns count for the other
    /// form: a path with its own rule is not held to the
    /// [`any_request`](Self::any_request) rule because its other form falls
    /// to it. `.` in a pattern matches any character, newlines included.
    ///
    /// In the same way, a path sent with `%2B` must also satisfy the rule of
    /// the pattern matching it with a `+` instead, which is what the
    /// `web::Path` extractor gives the handler. Write `\+` in the pattern: it
    /// covers both spellings.
    ///
    /// Rules see the decoded path, so a pattern names a character, never its
    /// percent encoding: `/my docs/.*` covers a request for `/my%20docs/a`.
    ///
    /// # Panics
    /// Panics when the pattern is not a valid regex: a rule that cannot be
    /// compiled must not silently disappear.
    ///
    /// Panics too on `**` and on `*` right after a `/`, the wildcards of
    /// Ant-style patterns such as `/admin/**` or `/users/*/profile`. Both are
    /// valid regexes, in which `*` only repeats the character before it:
    /// `/admin/**` matches `/admin` and `/admin/`, never `/admin/users`, so
    /// the rule would be accepted and protect nothing. Write `/admin/.*`, or
    /// `/admin(/.*)?` to cover `/admin` as well, and `[^/]+` for one path
    /// segment. A `*` that is escaped or inside a character class is a
    /// literal and is accepted.
    ///
    /// Panics too on a percent-encoded character such as `%20` or `%2B`,
    /// outside a character class. `/files/a%2Bb` would not cover a request
    /// sent as `/files/a+b`, which reaches the same handler, and any other
    /// encoding never matches a decoded path: the rule would protect less
    /// than it says, or nothing.
    ///
    /// # Arguments
    /// * `url_regex` - A regex pattern to match URLs
    /// * `access` - The access requirements for matching URLs
    pub fn add_matcher(mut self, url_regex: &'static str, access: Access) -> Self {
        if let Some(wildcard) = ant_wildcard(url_regex) {
            panic!(
                "authorization pattern {url_regex:?} uses the Ant-style wildcard `{wildcard}`. \
                 add_matcher takes a regex, in which it only repeats the character before it: \
                 the rule would not cover the paths it was written for. Write `/.*` for \
                 everything under a prefix (`/admin(/.*)?` covers `/admin` too) and `[^/]+` \
                 for one path segment; write `/?` for an optional slash"
            );
        }
        if let Some(encoded) = percent_encoding(url_regex) {
            panic!(
                "authorization pattern {url_regex:?} contains the percent encoding `{encoded}`. \
                 Patterns are matched against the decoded path: the rule would miss requests for \
                 the character sent as it is. Write the character itself, escaped if the regex \
                 syntax needs it: `\\+` for `%2B`, which covers `+`, `%2B` and `%2b`"
            );
        }
        let anchored = format!("^(?:{url_regex})$");
        // `.` must match `\n` too: a rule like `/admin/.*` must not stop
        // short of a decoded newline in the path.
        let regex = RegexBuilder::new(&anchored)
            .dot_matches_new_line(true)
            .build()
            .unwrap_or_else(|e| {
                let hint = if url_regex.contains('{') {
                    "\nIf `{name}` stands for a path variable, write `[^/]+`: patterns are regexes"
                } else {
                    ""
                };
                panic!("invalid authorization pattern {url_regex:?}: {e}{hint}")
            });
        self.matchers.push((regex, access));
        self
    }

    /// Sets the access required for every request that matches no pattern.
    ///
    /// Without it, authenticated users reach unmatched routes (method-level
    /// macros such as `#[secured]` can still protect them). With it, the
    /// catch-all applies: `Access::new().authenticated()` requires only a login,
    /// `Access::new()` denies everyone.
    ///
    /// A pattern without a wildcard covers one spelling: with
    /// `add_matcher("/health", ..)`, `/health/` matches no pattern and gets
    /// this rule as well as the one of `/health`. Write `/health/?` for both.
    ///
    /// # Spring Security Equivalent
    /// `anyRequest().authenticated()` / `anyRequest().denyAll()`
    pub fn any_request(mut self, access: Access) -> Self {
        self.any_request = Some(access);
        self
    }

    /// Sets the login URL (default: "/login").
    ///
    /// Unauthenticated users will be redirected to this URL
    /// unless HTTP Basic auth is enabled.
    pub fn login_url(mut self, url: &'static str) -> Self {
        self.login_url = url;
        self
    }

    /// Enables HTTP Basic authentication.
    ///
    /// # Spring Security Equivalent
    /// `HttpSecurity.httpBasic()`
    ///
    /// When enabled, unauthenticated requests will receive a
    /// `401 Unauthorized` response with `WWW-Authenticate: Basic realm="..."`
    /// header instead of being redirected to the login page.
    #[cfg(feature = "http-basic")]
    pub fn http_basic(mut self) -> Self {
        self.http_basic = Some(HttpBasicConfig::new());
        self
    }

    /// Enables HTTP Basic authentication with custom configuration.
    #[cfg(feature = "http-basic")]
    pub fn http_basic_with_config(mut self, config: HttpBasicConfig) -> Self {
        self.http_basic = Some(config);
        self
    }

    /// Answers unauthenticated requests with `401 Unauthorized` and
    /// `WWW-Authenticate: Bearer` instead of redirecting to the login page,
    /// as an API protected by bearer tokens should (RFC 6750).
    ///
    /// # Spring Security Equivalent
    /// `BearerTokenAuthenticationEntryPoint`, set up by
    /// `HttpSecurity.oauth2ResourceServer()`
    ///
    /// Combined with [`http_basic`](Self::http_basic), both challenges are
    /// sent.
    pub fn bearer_challenge(mut self) -> Self {
        self.bearer_challenge = true;
        self
    }

    /// Returns the access rule for a decoded path: the first matching pattern
    /// in insertion order, else the `any_request` rule if configured.
    pub fn matches(&self, path: &str) -> Option<&Access> {
        self.pattern_rule(path).or(self.any_request.as_ref())
    }

    /// The rule of the first pattern matching `path`, in insertion order.
    fn pattern_rule(&self, path: &str) -> Option<&Access> {
        self.matchers
            .iter()
            .find(|(regex, _)| regex.is_match(path))
            .map(|(_, access)| access)
    }

    /// Rules a request must satisfy: the one for `path`, and those of the
    /// patterns matching its other forms, if any: the trailing slash toggled,
    /// `%2B` read as `+`, or both.
    fn required_access(&self, path: &str) -> Vec<&Access> {
        // `NormalizePath` inside the security middleware routes `/x` and `/x/`
        // to the same handler, so the stricter of the two rules has to hold.
        let mut other_forms: Vec<String> = toggle_trailing_slash(path).into_iter().collect();
        // The router leaves `%2B` in the path it matches, and `web::Path`
        // decodes it: the handler is given the `+` a rule may name.
        if let Some(decoded) = decode_plus(path) {
            other_forms.extend(toggle_trailing_slash(&decoded));
            other_forms.push(decoded);
        }
        let mut rules: Vec<&Access> = self.matches(path).into_iter().collect();
        // Only a pattern counts for the other forms. The `any_request` rule
        // stands for paths that match no pattern: taking it here would hold
        // `/health`, which has its own rule, to what `/health/` falls to.
        rules.extend(other_forms.iter().filter_map(|p| self.pattern_rule(p)));
        rules
    }

    fn check_access(&self, user: &User, access: &Access) -> bool {
        access.permits(user)
    }
}

impl Default for RequestMatcherAuthorizer {
    fn default() -> Self {
        Self::new()
    }
}

/// `path` with its trailing slash added or removed; `None` for the root.
fn toggle_trailing_slash(path: &str) -> Option<String> {
    if path == "/" {
        None
    } else if path.ends_with('/') {
        let trimmed = path.trim_end_matches('/');
        Some(if trimmed.is_empty() {
            "/".to_string()
        } else {
            trimmed.to_string()
        })
    } else {
        Some(format!("{path}/"))
    }
}

/// `path` with its encoded plus signs decoded; `None` when it has none.
fn decode_plus(path: &str) -> Option<String> {
    (path.contains("%2B") || path.contains("%2b"))
        .then(|| path.replace("%2B", "+").replace("%2b", "+"))
}

/// The Ant-style wildcard that `pattern` contains, if any: `**`, or a `*`
/// that follows a `/`. Escaped characters and character classes are skipped,
/// `*` being a literal there.
fn ant_wildcard(pattern: &str) -> Option<&'static str> {
    let mut chars = pattern.chars().peekable();
    let mut class_depth = 0usize;
    let mut previous = None;
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                chars.next();
                previous = None;
            }
            '[' => {
                class_depth += 1;
                // A `]` that comes first in a class, negated or not, is a
                // literal and does not close it.
                chars.next_if_eq(&'^');
                chars.next_if_eq(&']');
                previous = None;
            }
            ']' if class_depth > 0 => {
                class_depth -= 1;
                previous = None;
            }
            _ if class_depth > 0 => {}
            '*' if previous == Some('*') => return Some("**"),
            '*' if previous == Some('/') => {
                return Some(if chars.peek() == Some(&'*') {
                    "**"
                } else {
                    "/*"
                });
            }
            _ => previous = Some(c),
        }
    }
    None
}

/// The first percent encoding written in `pattern`, up to its two digits.
/// Character classes are skipped: `[\w.@%]` accepts the character `%`, which
/// is how a pattern admits a `%2B` it does not name.
fn percent_encoding(pattern: &str) -> Option<&str> {
    let mut chars = pattern.char_indices().peekable();
    let mut class_depth = 0usize;
    while let Some((start, mut c)) = chars.next() {
        let escaped = c == '\\';
        if escaped {
            c = chars.next()?.1;
        }
        match c {
            '[' if !escaped => {
                class_depth += 1;
                // As in `ant_wildcard`: a leading `]` is a literal.
                chars.next_if(|&(_, c)| c == '^');
                chars.next_if(|&(_, c)| c == ']');
            }
            ']' if !escaped => class_depth = class_depth.saturating_sub(1),
            // One digit is enough: `%2[Bb]` is an encoding too.
            '%' if class_depth == 0 => {
                if let Some((end, digit)) = chars.next_if(|&(_, c)| c.is_ascii_hexdigit()) {
                    let end = chars
                        .next_if(|&(_, c)| c.is_ascii_hexdigit())
                        .map_or(end + digit.len_utf8(), |(end, digit)| {
                            end + digit.len_utf8()
                        });
                    return Some(&pattern[start..end]);
                }
            }
            _ => {}
        }
    }
    None
}

impl<B: 'static> Authorizer<B> for RequestMatcherAuthorizer {
    fn process(
        &self,
        req: ServiceRequest,
        user: Option<&User>,
        next: impl FnOnce(ServiceRequest) -> LocalBoxFuture<'static, Result<ServiceResponse<B>, Error>>
            + 'static,
    ) -> LocalBoxFuture<'static, Result<ServiceResponse<EitherBody<B>>, Error>> {
        // The router dispatches on the percent-decoded path, so rules must
        // see the same string or `/%61dmin` would escape a `/admin` rule.
        let path = request_path(&req).to_string();
        let login_url = self.login_url;
        let mut challenges: Vec<String> = Vec::new();
        #[cfg(feature = "http-basic")]
        if let Some(basic_config) = &self.http_basic {
            challenges.push(basic_config.www_authenticate_header());
        }
        if self.bearer_challenge {
            challenges.push("Bearer".to_string());
        }

        match user {
            Some(u) => {
                // Authenticated user
                if path == login_url {
                    // Redirect authenticated users away from login page
                    return Box::pin(async move {
                        Ok(req.into_response(
                            HttpResponse::Found()
                                .append_header((http::header::LOCATION, "/"))
                                .finish()
                                .map_into_right_body(),
                        ))
                    });
                }

                // Check if user has required access
                let rules = self.required_access(&path);
                if let Some(&access) = rules
                    .iter()
                    .find(|a| !self.check_access(u, a))
                    .or(rules.first())
                {
                    if self.check_access(u, access) {
                        // User has access, forward to inner service
                        #[cfg(feature = "audit")]
                        tracing::debug!(
                            target: "actix_security::audit",
                            event_type = "ACCESS_GRANTED",
                            user = ?u.get_username(),
                            path = ?path,
                            "Access granted"
                        );
                        return Box::pin(async move {
                            let res = next(req).await?;
                            Ok(res.map_into_left_body())
                        });
                    } else {
                        // User lacks required access -> 403 Forbidden
                        #[cfg(feature = "audit")]
                        tracing::warn!(
                            target: "actix_security::audit",
                            event_type = "ACCESS_DENIED",
                            user = ?u.get_username(),
                            path = ?path,
                            required_roles = ?access.roles,
                            required_authorities = ?access.authorities,
                            rule = ?access,
                            "Access denied: insufficient permissions"
                        );
                        return Box::pin(async move {
                            Ok(req.into_response(
                                HttpResponse::Forbidden().finish().map_into_right_body(),
                            ))
                        });
                    }
                }

                // No matching pattern - allow through to handler
                // (handler may use macro-level security like #[secured])
                Box::pin(async move {
                    let res = next(req).await?;
                    Ok(res.map_into_left_body())
                })
            }
            None => {
                // Unauthenticated user
                if path == login_url {
                    // Allow access to login page
                    Box::pin(async move {
                        let res = next(req).await?;
                        Ok(res.map_into_left_body())
                    })
                } else {
                    if !challenges.is_empty() {
                        #[cfg(feature = "audit")]
                        let auth_method = challenges
                            .iter()
                            .map(|c| match c.split(' ').next() {
                                Some("Basic") => "http_basic",
                                _ => "bearer",
                            })
                            .collect::<Vec<_>>()
                            .join(",");
                        // HTTP Basic and/or bearer: 401 with one WWW-Authenticate
                        // header per scheme
                        #[cfg(feature = "audit")]
                        tracing::debug!(
                            target: "actix_security::audit",
                            event_type = "AUTHENTICATION_REQUIRED",
                            path = ?path,
                            auth_method = %auth_method,
                            challenges = ?challenges,
                            "Authentication required (WWW-Authenticate challenge)"
                        );
                        return Box::pin(async move {
                            let mut response = HttpResponse::Unauthorized();
                            for challenge in challenges {
                                response.append_header((http::header::WWW_AUTHENTICATE, challenge));
                            }
                            Ok(req.into_response(response.finish().map_into_right_body()))
                        });
                    }

                    // Redirect to login page (fallback when no challenge is configured)
                    #[cfg(feature = "audit")]
                    tracing::debug!(
                        target: "actix_security::audit",
                        event_type = "AUTHENTICATION_REQUIRED",
                        path = ?path,
                        redirect_to = %login_url,
                        "Authentication required (redirecting to login)"
                    );
                    let redirect_url = login_url.to_string();
                    Box::pin(async move {
                        Ok(req.into_response(
                            HttpResponse::Found()
                                .append_header((http::header::LOCATION, redirect_url))
                                .finish()
                                .map_into_right_body(),
                        ))
                    })
                }
            }
        }
    }
}

// =============================================================================
// Access Configuration
// =============================================================================

/// Access configuration for URL patterns.
///
/// Every criterion set on a rule has to hold: the user needs one of the
/// [`roles`](Self::roles) when some are listed, **and** one of the
/// [`authorities`](Self::authorities) when some are listed, **and** has to
/// satisfy one of the [`any_of`](Self::any_of) alternatives when they are
/// given. [`authenticated`](Self::authenticated) adds no condition of its
/// own: rules are only evaluated for authenticated users, so alone it grants
/// any of them. [`deny_all`](Self::deny_all) refuses everyone, whatever else
/// the rule holds. A rule without any criterion denies.
///
/// # Spring Security Equivalent
/// `AuthorizeHttpRequestsConfigurer`
///
/// # Example
/// ```ignore
/// use actix_security_core::http::security::authorizer::Access;
///
/// // Require ADMIN role
/// let admin_access = Access::new().roles(vec!["ADMIN"]);
///
/// // Require any of these authorities
/// let api_access = Access::new().authorities(vec!["api:read", "api:write"]);
///
/// // Require ADMIN or MANAGER role
/// let management_access = Access::new().roles(vec!["ADMIN", "MANAGER"]);
///
/// // Require the USER role and the premium:access authority
/// let premium_access = Access::new()
///     .roles(vec!["USER"])
///     .authorities(vec!["premium:access"]);
///
/// // Require the ADMIN role or the users:write authority
/// let write_access = Access::any_of(vec![
///     Access::new().roles(vec!["ADMIN"]),
///     Access::new().authorities(vec!["users:write"]),
/// ]);
///
/// // Any authenticated user
/// let user_access = Access::new().authenticated();
/// ```
#[derive(Default, Debug, Clone)]
pub struct Access {
    pub(crate) roles: Vec<String>,
    pub(crate) authorities: Vec<String>,
    pub(crate) authenticated: bool,
    deny_all: bool,
    /// Alternatives given to [`Access::any_of`]; an empty list matches nobody.
    any_of: Option<Vec<Access>>,
}

impl Access {
    /// Creates a new empty access configuration, which denies everyone until
    /// roles or authorities are added.
    pub fn new() -> Self {
        Access {
            roles: Vec::new(),
            authorities: Vec::new(),
            authenticated: false,
            deny_all: false,
            any_of: None,
        }
    }

    /// Grants access when at least one of `rules` does.
    ///
    /// Criteria set on a single rule must all hold, so this is how a rule
    /// accepts a role *or* an authority. An empty list grants nothing.
    /// Criteria chained after it still apply on top of the alternatives.
    ///
    /// # Spring Security Equivalent
    /// `AuthorizationManagers.anyOf(...)`
    ///
    /// # Example
    /// ```ignore
    /// let access = Access::any_of(vec![
    ///     Access::new().roles(vec!["ADMIN"]),
    ///     Access::new().authorities(vec!["users:write"]),
    /// ]);
    /// ```
    pub fn any_of(rules: Vec<Access>) -> Self {
        Access {
            any_of: Some(rules),
            ..Access::new()
        }
    }

    /// Requires an authenticated user.
    ///
    /// Alone, this grants any logged-in user, whatever their roles. On a
    /// rule that also lists roles, authorities or alternatives, those still
    /// have to match: it never widens a rule.
    ///
    /// # Spring Security Equivalent
    /// `authenticated()`
    pub fn authenticated(mut self) -> Self {
        self.authenticated = true;
        self
    }

    /// Denies every request, authenticated or not.
    ///
    /// The refusal is final: roles, authorities or alternatives set before
    /// or after this call do not reopen the rule.
    ///
    /// # Spring Security Equivalent
    /// `denyAll()`
    pub fn deny_all(mut self) -> Self {
        self.deny_all = true;
        self
    }

    /// Whether `user` satisfies the rule.
    pub(crate) fn permits(&self, user: &User) -> bool {
        if self.deny_all {
            return false;
        }
        // Fail closed: a rule nobody filled in must not mean "everyone".
        let has_criterion = self.authenticated
            || !self.roles.is_empty()
            || !self.authorities.is_empty()
            || self.any_of.is_some();
        // Each criterion narrows the rule. Evaluating them as alternatives
        // would let a user holding only the role through a rule that also
        // asks for an authority.
        has_criterion
            && (self.roles.is_empty() || user.has_roles(&self.roles))
            && (self.authorities.is_empty() || user.has_authorities(&self.authorities))
            && self
                .any_of
                .as_ref()
                .is_none_or(|rules| rules.iter().any(|rule| rule.permits(user)))
    }

    /// Requires any of the specified roles.
    ///
    /// # Spring Security Equivalent
    /// `hasAnyRole("ADMIN", "USER")`
    pub fn roles(mut self, roles: Vec<&str>) -> Self {
        for role in roles {
            let role_str = String::from(role);
            if !self.roles.contains(&role_str) {
                self.roles.push(role_str);
            }
        }
        self
    }

    /// Requires any of the specified authorities.
    ///
    /// # Spring Security Equivalent
    /// `hasAnyAuthority("users:read", "users:write")`
    pub fn authorities(mut self, authorities: Vec<&str>) -> Self {
        for authority in authorities {
            let auth_str = String::from(authority);
            if !self.authorities.contains(&auth_str) {
                self.authorities.push(auth_str);
            }
        }
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roles_of(access: Option<&Access>) -> Option<Vec<String>> {
        access.map(|a| a.roles.clone())
    }

    #[test]
    fn request_path_is_the_path_the_router_reads() {
        let req = actix_web::test::TestRequest::with_uri("/%61dmin/us%65rs?next=%2Fadmin")
            .to_srv_request();
        assert_eq!(req.path(), "/%61dmin/us%65rs");
        assert_eq!(request_path(&req), "/admin/users");

        let req = actix_web::test::TestRequest::with_uri("/admin/users").to_srv_request();
        assert_eq!(request_path(&req), "/admin/users");
    }

    #[test]
    fn ant_wildcards_are_recognised() {
        for (pattern, wildcard) in [
            ("/admin/**", "**"),
            ("/**", "**"),
            ("/api/**/public", "**"),
            ("/admin**", "**"),
            ("/api/*", "/*"),
            ("/users/*/profile", "/*"),
            ("/*.css", "/*"),
            ("/api/*?", "/*"),
            ("/a/[0-9]/*", "/*"),
            (r"/a\[/*", "/*"),
        ] {
            assert_eq!(ant_wildcard(pattern), Some(wildcard), "{pattern}");
        }
    }

    #[test]
    fn regex_stars_are_not_taken_for_ant_wildcards() {
        for pattern in [
            "/admin/.*",
            "/admin(/.*)?",
            "/files/[^/]*",
            "/health/?",
            "/a+b*",
            r"/files/\*\*",
            r"/files/\**",
            r"/\*",
            r"\/*x",
            "(/)*x",
            "/a/[/*]x",
            "/[]/*]x",
            "/[^]/*]x",
            "/[a[/*]]x",
            "/[[:alpha:]/*]+",
            r"/[\]/*]x",
        ] {
            assert_eq!(ant_wildcard(pattern), None, "{pattern}");
            // Each of them is a regex the authorizer accepts.
            let _ = RequestMatcherAuthorizer::new().add_matcher(pattern, Access::new());
        }
    }

    #[test]
    #[should_panic(expected = "uses the Ant-style wildcard `**`")]
    fn ant_double_wildcard_is_refused() {
        let _ = RequestMatcherAuthorizer::new()
            .add_matcher("/admin/**", Access::new().roles(vec!["ADMIN"]));
    }

    #[test]
    #[should_panic(expected = "uses the Ant-style wildcard `/*`")]
    fn ant_single_wildcard_is_refused() {
        let _ = RequestMatcherAuthorizer::new()
            .add_matcher("/users/*/profile", Access::new().roles(vec!["ADMIN"]));
    }

    #[test]
    fn percent_encodings_are_recognised() {
        for (pattern, encoded) in [
            ("/files/a%2Bb", "%2B"),
            ("/files/a%2bb", "%2b"),
            (r"/files/(\+|%2B)", "%2B"),
            ("/files/a%2[Bb]b", "%2"),
            (r"/files/a\%2Bb", r"\%2B"),
            ("/my%20docs/.*", "%20"),
            ("/caf%C3%A9", "%C3"),
            ("[^]%]%41", "%41"),
            (r"\[%41]", "%41"),
        ] {
            assert_eq!(percent_encoding(pattern), Some(encoded), "{pattern}");
        }
        for pattern in [
            r"/files/a\+b",
            "/my docs/.*",
            r"/users/[\w.@%]+",
            "/users/[a-z%A-Z0-9]+",
            "/[]%4]x",
            "/x%",
            "/x%y",
            r"/x\\",
        ] {
            assert_eq!(percent_encoding(pattern), None, "{pattern}");
            let _ = RequestMatcherAuthorizer::new().add_matcher(pattern, Access::new());
        }
    }

    #[test]
    #[should_panic(expected = r"`\+` for `%2B`")]
    fn encoded_plus_in_a_pattern_is_refused() {
        let _ = RequestMatcherAuthorizer::new()
            .add_matcher("/files/a%2Bb", Access::new().roles(vec!["ADMIN"]));
    }

    #[test]
    #[should_panic(expected = "stands for a path variable")]
    fn path_variable_is_refused_with_a_hint() {
        let _ = RequestMatcherAuthorizer::new()
            .add_matcher("/users/{id}", Access::new().roles(vec!["ADMIN"]));
    }

    #[test]
    fn regex_spelling_of_an_ant_pattern_covers_the_same_paths() {
        let authorizer = RequestMatcherAuthorizer::new()
            .add_matcher("/admin(/.*)?", Access::new().roles(vec!["ADMIN"]))
            .add_matcher("/users/[^/]+/profile", Access::new().roles(vec!["USER"]));
        for path in ["/admin", "/admin/", "/admin/users", "/admin/users/1/edit"] {
            assert_eq!(
                roles_of(authorizer.matches(path)),
                Some(vec!["ADMIN".to_string()]),
                "{path}"
            );
        }
        assert_eq!(
            roles_of(authorizer.matches("/users/42/profile")),
            Some(vec!["USER".to_string()])
        );
        for path in ["/administrators", "/users/profile", "/users/42/x/profile"] {
            assert!(authorizer.matches(path).is_none(), "{path}");
        }
    }

    /// The table of the guide ("Coming From Ant Patterns"): each regex covers
    /// the paths its Ant pattern does.
    #[test]
    fn documented_regex_spellings_agree_with_the_ant_patterns() {
        use crate::http::security::ant_matcher::AntMatcher;

        let paths = [
            "/",
            "/admin",
            "/admin/",
            "/admin/users",
            "/admin/users/1/",
            "/administrators",
            "/api",
            "/api/",
            "/api/x",
            "/api/x/",
            "/api/x/y",
            "/users",
            "/users/1",
            "/users/1/",
            "/users/profile",
            "/users/1/profile",
            "/users/1/profile/",
            "/users/1/2/profile",
            "/a.css",
            "/.css",
            "/css",
            "/a/b.css",
        ];
        for (ant, regex) in [
            ("/admin/**", "/admin(/.*)?"),
            ("/api/*", "/api/[^/]+"),
            ("/users/*/profile", "/users/[^/]+/profile"),
            ("/users/{id}", "/users/[^/]+"),
            ("/*.css", r"/[^/]*\.css"),
        ] {
            let ant_matcher = AntMatcher::new(ant);
            let authorizer = RequestMatcherAuthorizer::new().add_matcher(regex, Access::new());
            for path in paths {
                assert_eq!(
                    !authorizer.required_access(path).is_empty(),
                    ant_matcher.matches(path),
                    "{ant} and {regex} disagree on {path}"
                );
            }
        }
    }

    #[test]
    fn dot_matches_a_decoded_newline() {
        let authorizer = RequestMatcherAuthorizer::new()
            .add_matcher("/admin/.*", Access::new().roles(vec!["ADMIN"]));
        for path in ["/admin/x\n", "/admin/\nx", "/admin/x\r\n", "/admin/x\t"] {
            assert_eq!(
                roles_of(authorizer.matches(path)),
                Some(vec!["ADMIN".to_string()]),
                "{path:?}"
            );
        }
    }

    fn required_roles(authorizer: &RequestMatcherAuthorizer, path: &str) -> Vec<Vec<String>> {
        authorizer
            .required_access(path)
            .into_iter()
            .map(|a| a.roles.clone())
            .collect()
    }

    #[test]
    fn trailing_slash_does_not_escape_an_exact_rule() {
        let authorizer = RequestMatcherAuthorizer::new()
            .add_matcher("/api/admin", Access::new().roles(vec!["ADMIN"]));
        for path in ["/api/admin", "/api/admin/", "/api/admin//"] {
            assert_eq!(
                required_roles(&authorizer, path),
                vec![vec!["ADMIN".to_string()]],
                "{path}"
            );
        }
        assert!(authorizer.required_access("/api/admin/x").is_empty());
        assert!(authorizer.required_access("/api/adminx/").is_empty());
    }

    #[test]
    fn rule_written_with_trailing_slash_covers_the_path_without_it() {
        let authorizer = RequestMatcherAuthorizer::new()
            .add_matcher("/api/admin/", Access::new().roles(vec!["ADMIN"]));
        assert_eq!(
            required_roles(&authorizer, "/api/admin"),
            vec![vec!["ADMIN".to_string()]]
        );
    }

    #[test]
    fn catch_all_does_not_apply_to_a_path_with_its_own_rule() {
        let authorizer = RequestMatcherAuthorizer::new()
            .add_matcher("/health", Access::new().authenticated())
            .any_request(Access::new().deny_all());
        let someone = user(&["USER"], &[]);

        let rules = authorizer.required_access("/health");
        assert_eq!(rules.len(), 1);
        assert!(authorizer.check_access(&someone, rules[0]));

        // `/health/` matches no pattern: the catch-all applies, together with
        // the rule of `/health`.
        let rules = authorizer.required_access("/health/");
        assert_eq!(rules.len(), 2);
        assert!(rules.iter().any(|a| !authorizer.check_access(&someone, a)));
    }

    #[test]
    fn trailing_slash_does_not_escape_an_exact_rule_under_a_catch_all() {
        let authorizer = RequestMatcherAuthorizer::new()
            .add_matcher("/api/admin", Access::new().roles(vec!["ADMIN"]))
            .any_request(Access::new().authenticated());
        let bob = user(&["USER"], &[]);
        let root = user(&["ADMIN"], &[]);

        for path in ["/api/admin", "/api/admin/", "/api/admin//"] {
            let rules = authorizer.required_access(path);
            assert!(
                rules.iter().any(|a| !authorizer.check_access(&bob, a)),
                "{path} open to a user without the role"
            );
            assert!(
                rules.iter().all(|a| authorizer.check_access(&root, a)),
                "{path}"
            );
        }

        for path in ["/other", "/other/", "/"] {
            let rules = authorizer.required_access(path);
            assert_eq!(rules.len(), 1, "{path}");
            assert!(authorizer.check_access(&bob, rules[0]), "{path}");
        }
    }

    #[test]
    fn catch_all_and_the_rule_of_the_other_form_both_apply() {
        // The request path has no pattern, its other form has one.
        let authorizer = RequestMatcherAuthorizer::new()
            .add_matcher("/reports/", Access::new().authorities(vec!["reports:read"]))
            .any_request(Access::new().roles(vec!["STAFF"]));

        let rules = authorizer.required_access("/reports");
        assert_eq!(rules.len(), 2);
        for (who, allowed) in [
            (user(&["STAFF"], &[]), false),
            (user(&[], &["reports:read"]), false),
            (user(&["STAFF"], &["reports:read"]), true),
        ] {
            assert_eq!(
                rules.iter().all(|a| authorizer.check_access(&who, a)),
                allowed,
                "{who:?}"
            );
        }
    }

    #[test]
    fn stricter_rule_wins_when_trailing_slash_forms_differ() {
        let authorizer = RequestMatcherAuthorizer::new()
            .add_matcher("/api/public", Access::new().authenticated())
            .add_matcher("/api/.*", Access::new().roles(vec!["ADMIN"]));
        let rules = authorizer.required_access("/api/public/");
        assert_eq!(rules.len(), 2);

        let user = User::new("bob".to_string(), String::new()).roles(&["USER".into()]);
        assert!(rules.iter().any(|a| !authorizer.check_access(&user, a)));
        let admin = User::new("root".to_string(), String::new()).roles(&["ADMIN".into()]);
        assert!(rules.iter().all(|a| authorizer.check_access(&admin, a)));
    }

    #[test]
    fn encoded_plus_does_not_escape_a_rule_naming_it() {
        let authorizer = RequestMatcherAuthorizer::new()
            .add_matcher(r"/files/a\+b\+c", Access::new().roles(vec!["ADMIN"]));
        for path in [
            "/files/a+b+c",
            "/files/a%2Bb%2Bc",
            "/files/a%2bb%2bc",
            "/files/a+b%2Bc",
            "/files/a%2Bb%2bc/",
        ] {
            assert_eq!(
                required_roles(&authorizer, path),
                vec![vec!["ADMIN".to_string()]],
                "{path}"
            );
        }
        for path in ["/files/abc", "/files/a%2Bb", "/files/a b c", "/files/a%2Cb"] {
            assert!(authorizer.required_access(path).is_empty(), "{path}");
        }
    }

    #[test]
    fn encoded_plus_never_replaces_the_rule_of_the_path_as_sent() {
        let bob = user(&["USER"], &[]);
        let root = user(&["ADMIN"], &[]);
        let allows = |authorizer: &RequestMatcherAuthorizer, who: &User, path: &str| {
            let rules = authorizer.required_access(path);
            assert!(!rules.is_empty(), "{path}");
            rules.iter().all(|a| authorizer.check_access(who, a))
        };

        // The stricter rule is the one of the path as sent.
        let authorizer = RequestMatcherAuthorizer::new()
            .add_matcher(r"/files/a\+b", Access::new().authenticated())
            .add_matcher("/files/[^/]*", Access::new().roles(vec!["ADMIN"]));
        assert!(allows(&authorizer, &bob, "/files/a+b"));
        assert!(!allows(&authorizer, &bob, "/files/a%2Bb"));
        assert!(allows(&authorizer, &root, "/files/a%2Bb"));

        // So is the catch-all for a path that matches no pattern as sent.
        let authorizer = RequestMatcherAuthorizer::new()
            .add_matcher(r"/files/a\+b", Access::new().authenticated())
            .any_request(Access::new().deny_all());
        assert!(!allows(&authorizer, &root, "/files/a%2Bb"));

        // The catch-all is not added to a path that has its own rule.
        let authorizer = RequestMatcherAuthorizer::new()
            .add_matcher(r"/users/[\w.@%]+", Access::new().authenticated())
            .any_request(Access::new().deny_all());
        assert!(allows(&authorizer, &bob, "/users/bob%2Btest@example.com"));
    }

    fn user(roles: &[&str], authorities: &[&str]) -> User {
        let roles: Vec<String> = roles.iter().map(|r| r.to_string()).collect();
        let authorities: Vec<String> = authorities.iter().map(|a| a.to_string()).collect();
        User::new("someone".to_string(), String::new())
            .roles(&roles)
            .authorities(&authorities)
    }

    #[test]
    fn roles_and_authorities_must_both_match() {
        let access = Access::new()
            .roles(vec!["USER"])
            .authorities(vec!["premium:access"]);

        assert!(access.permits(&user(&["USER"], &["premium:access"])));
        assert!(!access.permits(&user(&["USER"], &[])));
        assert!(!access.permits(&user(&["USER"], &["users:read"])));
        assert!(!access.permits(&user(&[], &["premium:access"])));
        assert!(!access.permits(&user(&["GUEST"], &["premium:access"])));
        assert!(!access.permits(&user(&[], &[])));
    }

    #[test]
    fn one_listed_role_and_one_listed_authority_are_enough() {
        let access = Access::new()
            .roles(vec!["ADMIN", "MANAGER"])
            .authorities(vec!["users:read", "users:write"]);

        assert!(access.permits(&user(&["MANAGER"], &["users:write"])));
        assert!(!access.permits(&user(&["MANAGER"], &["reports:view"])));
    }

    #[test]
    fn authenticated_never_widens_a_rule() {
        for access in [
            Access::new().roles(vec!["ADMIN"]).authenticated(),
            Access::new().authenticated().roles(vec!["ADMIN"]),
        ] {
            assert!(access.permits(&user(&["ADMIN"], &[])));
            assert!(!access.permits(&user(&["USER"], &[])));
            assert!(!access.permits(&user(&[], &[])));
        }

        for access in [
            Access::new()
                .authorities(vec!["users:write"])
                .authenticated(),
            Access::new()
                .authenticated()
                .authorities(vec!["users:write"]),
        ] {
            assert!(access.permits(&user(&[], &["users:write"])));
            assert!(!access.permits(&user(&["ADMIN"], &["users:read"])));
        }
    }

    #[test]
    fn authenticated_alone_grants_any_user() {
        let access = Access::new().authenticated();
        assert!(access.permits(&user(&[], &[])));
        assert!(access.permits(&user(&["GUEST"], &[])));
    }

    #[test]
    fn empty_rule_denies_everyone() {
        for access in [Access::new(), Access::default()] {
            assert!(!access.permits(&user(&["ADMIN"], &["users:write"])));
            assert!(!access.permits(&user(&[], &[])));
        }
    }

    #[test]
    fn deny_all_wins_whatever_the_call_order() {
        let admin = user(&["ADMIN"], &["users:write"]);
        for access in [
            Access::new().deny_all(),
            Access::new().deny_all().roles(vec!["ADMIN"]),
            Access::new().roles(vec!["ADMIN"]).deny_all(),
            Access::new().deny_all().authorities(vec!["users:write"]),
            Access::new().deny_all().authenticated(),
            Access::new().authenticated().deny_all(),
            Access::any_of(vec![Access::new().authenticated()]).deny_all(),
        ] {
            assert!(!access.permits(&admin), "{access:?}");
        }
    }

    #[test]
    fn any_of_grants_when_one_alternative_matches() {
        let access = Access::any_of(vec![
            Access::new().roles(vec!["ADMIN"]),
            Access::new().authorities(vec!["users:write"]),
        ]);

        assert!(access.permits(&user(&["ADMIN"], &[])));
        assert!(access.permits(&user(&[], &["users:write"])));
        assert!(!access.permits(&user(&["USER"], &["users:read"])));
        assert!(!access.permits(&user(&[], &[])));
    }

    #[test]
    fn any_of_without_a_matching_alternative_denies() {
        let admin = user(&["ADMIN"], &["users:write"]);

        assert!(!Access::any_of(Vec::new()).permits(&admin));
        // An empty list stays a refusal even next to another criterion.
        assert!(!Access::any_of(Vec::new()).authenticated().permits(&admin));
        assert!(!Access::any_of(vec![Access::new()]).permits(&admin));
        assert!(!Access::any_of(vec![Access::new().authenticated().deny_all()]).permits(&admin));
    }

    #[test]
    fn criteria_chained_after_any_of_still_apply() {
        let access = Access::any_of(vec![
            Access::new().authorities(vec!["reports:view"]),
            Access::new().authorities(vec!["reports:export"]),
        ])
        .roles(vec!["STAFF"]);

        assert!(access.permits(&user(&["STAFF"], &["reports:export"])));
        assert!(!access.permits(&user(&["STAFF"], &[])));
        assert!(!access.permits(&user(&["GUEST"], &["reports:view"])));
    }

    #[test]
    fn root_path_is_not_trimmed() {
        let authorizer = RequestMatcherAuthorizer::new().add_matcher("", Access::new());
        assert!(authorizer.required_access("/").is_empty());
        let authorizer = RequestMatcherAuthorizer::new().add_matcher("/", Access::new());
        assert_eq!(authorizer.required_access("/").len(), 1);
    }

    mod challenge {
        use super::*;
        use crate::http::security::middleware::SecurityTransform;
        use crate::http::security::{MemoryAuthenticator, NoOpPasswordEncoder};
        use actix_web::http::header::{LOCATION, WWW_AUTHENTICATE};
        use actix_web::http::StatusCode;
        use actix_web::test::{call_service, init_service, TestRequest};
        use actix_web::{web, App};

        fn authenticator() -> MemoryAuthenticator {
            MemoryAuthenticator::with_encoder(NoOpPasswordEncoder)
        }

        fn redirect() -> RequestMatcherAuthorizer {
            RequestMatcherAuthorizer::new().add_matcher("/api.*", Access::new().authenticated())
        }

        fn bearer() -> RequestMatcherAuthorizer {
            redirect().bearer_challenge()
        }

        #[cfg(feature = "http-basic")]
        fn basic_and_bearer() -> RequestMatcherAuthorizer {
            bearer().http_basic()
        }

        async fn anonymous_get(
            authorizer: fn() -> RequestMatcherAuthorizer,
        ) -> ServiceResponse<impl actix_web::body::MessageBody> {
            let app = init_service(
                App::new()
                    .wrap(
                        SecurityTransform::new()
                            .config_authenticator(authenticator)
                            .config_authorizer(authorizer),
                    )
                    .default_service(web::to(HttpResponse::Ok)),
            )
            .await;
            call_service(&app, TestRequest::get().uri("/api").to_request()).await
        }

        fn challenges<B>(res: &ServiceResponse<B>) -> Vec<String> {
            res.headers()
                .get_all(WWW_AUTHENTICATE)
                .map(|v| v.to_str().unwrap().to_string())
                .collect()
        }

        #[actix_web::test]
        async fn without_challenge_anonymous_is_redirected_to_login() {
            let res = anonymous_get(redirect).await;
            assert_eq!(res.status(), StatusCode::FOUND);
            assert_eq!(res.headers().get(LOCATION).unwrap(), "/login");
        }

        #[actix_web::test]
        async fn bearer_challenge_answers_401() {
            let res = anonymous_get(bearer).await;
            assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(challenges(&res), ["Bearer"]);
        }

        #[cfg(feature = "http-basic")]
        #[actix_web::test]
        async fn basic_and_bearer_send_both_challenges() {
            let res = anonymous_get(basic_and_bearer).await;
            assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(challenges(&res), ["Basic realm=\"Restricted\"", "Bearer"]);
        }
    }
}
