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
    /// rules differ, the stricter one wins. `.` in a pattern matches any
    /// character, newlines included.
    ///
    /// # Panics
    /// Panics when the pattern is not a valid regex: a rule that cannot be
    /// compiled must not silently disappear.
    ///
    /// # Arguments
    /// * `url_regex` - A regex pattern to match URLs
    /// * `access` - The access requirements for matching URLs
    pub fn add_matcher(mut self, url_regex: &'static str, access: Access) -> Self {
        let anchored = format!("^(?:{url_regex})$");
        // `.` must match `\n` too: a rule like `/admin/.*` must not stop
        // short of a decoded newline in the path.
        let regex = RegexBuilder::new(&anchored)
            .dot_matches_new_line(true)
            .build()
            .unwrap_or_else(|e| panic!("invalid authorization pattern {url_regex:?}: {e}"));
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

    /// Returns the access rule for a decoded path: the first matching pattern
    /// in insertion order, else the `any_request` rule if configured.
    pub fn matches(&self, path: &str) -> Option<&Access> {
        self.matchers
            .iter()
            .find(|(regex, _)| regex.is_match(path))
            .map(|(_, access)| access)
            .or(self.any_request.as_ref())
    }

    /// Rules a request must satisfy: the one for `path` and the one for `path`
    /// with its trailing slash toggled.
    fn required_access(&self, path: &str) -> Vec<&Access> {
        // `NormalizePath` inside the security middleware routes `/x` and `/x/`
        // to the same handler, so the stricter of the two rules has to hold.
        let toggled = if path == "/" {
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
        };
        let mut rules: Vec<&Access> = self.matches(path).into_iter().collect();
        if let Some(other) = toggled.as_deref().and_then(|p| self.matches(p)) {
            rules.push(other);
        }
        rules
    }

    fn check_access(&self, user: &User, access: &Access) -> bool {
        access.authenticated
            || user.has_authorities(&access.authorities)
            || user.has_roles(&access.roles)
    }
}

impl Default for RequestMatcherAuthorizer {
    fn default() -> Self {
        Self::new()
    }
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
        let path = req.match_info().get_ref().path().to_string();
        let login_url = self.login_url;
        #[cfg(feature = "http-basic")]
        let http_basic = self.http_basic.clone();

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
                            user = %u.get_username(),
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
                            user = %u.get_username(),
                            path = ?path,
                            required_roles = ?access.roles,
                            required_authorities = ?access.authorities,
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
                    #[cfg(feature = "http-basic")]
                    if let Some(basic_config) = http_basic {
                        // HTTP Basic Auth: Return 401 with WWW-Authenticate header
                        #[cfg(feature = "audit")]
                        tracing::debug!(
                            target: "actix_security::audit",
                            event_type = "AUTHENTICATION_REQUIRED",
                            path = ?path,
                            auth_method = "http_basic",
                            "Authentication required (HTTP Basic challenge)"
                        );
                        let www_auth = basic_config.www_authenticate_header();
                        return Box::pin(async move {
                            Ok(req.into_response(
                                HttpResponse::Unauthorized()
                                    .append_header((http::header::WWW_AUTHENTICATE, www_auth))
                                    .finish()
                                    .map_into_right_body(),
                            ))
                        });
                    }

                    // Redirect to login page (fallback when http-basic not enabled or not configured)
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
/// // Any authenticated user
/// let user_access = Access::new().authenticated();
/// ```
#[derive(Default, Debug, Clone)]
pub struct Access {
    pub(crate) roles: Vec<String>,
    pub(crate) authorities: Vec<String>,
    pub(crate) authenticated: bool,
}

impl Access {
    /// Creates a new empty access configuration, which denies everyone until
    /// roles or authorities are added.
    pub fn new() -> Self {
        Access {
            roles: Vec::new(),
            authorities: Vec::new(),
            authenticated: false,
        }
    }

    /// Grants access to any authenticated user, whatever their roles.
    ///
    /// # Spring Security Equivalent
    /// `authenticated()`
    pub fn authenticated(mut self) -> Self {
        self.authenticated = true;
        self
    }

    /// Denies every request, authenticated or not.
    ///
    /// # Spring Security Equivalent
    /// `denyAll()`
    pub fn deny_all(self) -> Self {
        Access::new()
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
    fn root_path_is_not_trimmed() {
        let authorizer = RequestMatcherAuthorizer::new().add_matcher("", Access::new());
        assert!(authorizer.required_access("/").is_empty());
        let authorizer = RequestMatcherAuthorizer::new().add_matcher("/", Access::new());
        assert_eq!(authorizer.required_access("/").len(), 1);
    }
}
