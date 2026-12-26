//! Bearer token authenticator.

use std::sync::Arc;

use actix_web::dev::ServiceRequest;
use actix_web::http::header::AUTHORIZATION;
use futures_util::future::LocalBoxFuture;
use serde_json::Value;

use super::error::ResourceServerError;
use super::introspection::OpaqueTokenIntrospector;
use super::jwks::{JwkSetDecoder, Refused, TokenClaims};
use crate::http::security::config::AsyncAuthenticator;
use crate::http::security::report::{credential, reason, Event, Refusals, Report};
use crate::http::security::User;

/// How claims become the principal, roles and authorities of a [`User`].
#[derive(Debug, Clone)]
struct ClaimsMapping {
    principal_claim: String,
    scope_prefix: Option<String>,
    roles_claim: Option<String>,
    authorities_claim: Option<String>,
}

impl ClaimsMapping {
    fn to_user(&self, claims: &TokenClaims) -> Option<User> {
        // No principal means no identity to report: treat the request as
        // anonymous rather than invent one.
        let principal = claim(claims, &self.principal_claim)?.as_str()?;
        if principal.is_empty() {
            return None;
        }

        let mut authorities = Vec::new();
        if let Some(prefix) = &self.scope_prefix {
            for name in ["scope", "scp"] {
                if let Some(value) = claims.get(name) {
                    authorities.extend(strings(value).map(|s| format!("{prefix}{s}")));
                }
            }
        }
        if let Some(path) = &self.authorities_claim {
            if let Some(value) = claim(claims, path) {
                authorities.extend(strings(value).map(str::to_owned));
            }
        }
        let roles: Vec<String> = self
            .roles_claim
            .as_deref()
            .and_then(|path| claim(claims, path))
            .map(|value| strings(value).map(str::to_owned).collect())
            .unwrap_or_default();

        Some(
            User::new(principal.to_owned(), String::new())
                .roles(&roles)
                .authorities(&authorities),
        )
    }
}

/// Looks a claim up by exact name first (`https://example.com/roles`), then
/// as a dotted path into nested objects (`realm_access.roles`).
fn claim<'a>(claims: &'a TokenClaims, path: &str) -> Option<&'a Value> {
    if let Some(value) = claims.get(path) {
        return Some(value);
    }
    let mut segments = path.split('.');
    let mut value = claims.get(segments.next()?)?;
    for segment in segments {
        value = value.as_object()?.get(segment)?;
    }
    Some(value)
}

/// Strings of a claim holding either an array of strings or a
/// space-separated string (the OAuth2 `scope` format).
fn strings(value: &Value) -> Box<dyn Iterator<Item = &str> + '_> {
    match value {
        Value::String(s) => Box::new(s.split(' ').filter(|s| !s.is_empty())),
        Value::Array(items) => Box::new(items.iter().filter_map(Value::as_str)),
        _ => Box::new(std::iter::empty()),
    }
}

/// Reads the token of an `Authorization: Bearer <token>` header (RFC 6750).
fn bearer_token(req: &ServiceRequest) -> Option<String> {
    let header = req.headers().get(AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = header.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = token.trim();
    let valid = !token.is_empty()
        && token.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'+' | b'/' | b'=')
        });
    if !valid {
        Report::failure(credential::BEARER_TOKEN, reason::MALFORMED).defer(req);
    }
    valid.then(|| token.to_owned())
}

/// What the audit log says of a token that was not accepted.
fn refusal(refused: &Refused) -> Report {
    let error = match refused {
        Refused::Expired => {
            return Report::failure(credential::BEARER_TOKEN, reason::EXPIRED_TOKEN);
        }
        Refused::Because(error) => error,
    };
    match error {
        ResourceServerError::JwksUnavailable
        | ResourceServerError::IntrospectionUnavailable
        | ResourceServerError::Configuration(_) => Report::new(Event::AuthenticationBackendError)
            .credential(credential::BEARER_TOKEN)
            .error(error)
            .regardless(),
        ResourceServerError::UnknownKey => Report::failure(credential::BEARER_TOKEN, "unknown_key"),
        ResourceServerError::InvalidToken => {
            Report::failure(credential::BEARER_TOKEN, reason::INVALID_TOKEN)
        }
    }
}

/// How bearer tokens are checked.
#[derive(Debug, Clone)]
enum Verifier {
    Jwt(JwkSetDecoder),
    Opaque(OpaqueTokenIntrospector),
}

impl Verifier {
    async fn verify(&self, token: &str) -> Result<TokenClaims, Refused> {
        match self {
            Self::Jwt(decoder) => decoder.check(token).await,
            Self::Opaque(introspector) => Ok(introspector.introspect(token).await?),
        }
    }
}

/// Authenticates requests carrying a bearer token: a JWT signed by a key of
/// a JWK Set ([`new`](Self::new)), or an opaque token checked at an
/// introspection endpoint ([`opaque`](Self::opaque)).
///
/// A request without a bearer token, or with one that fails validation, is
/// anonymous: the authorizer then answers 401 where authentication is
/// required.
///
/// Claim mapping defaults follow Spring: the principal is `sub`, and each
/// entry of `scope` / `scp` becomes a `SCOPE_<name>` authority.
///
/// # Spring Equivalent
/// `BearerTokenAuthenticationFilter` with `JwtAuthenticationProvider` and
/// `JwtAuthenticationConverter`, or with `OpaqueTokenAuthenticationProvider`.
///
/// # Example
///
/// ```ignore
/// static DECODER: OnceLock<JwkSetDecoder> = OnceLock::new();
///
/// fn authenticator() -> BearerTokenAuthenticator {
///     BearerTokenAuthenticator::new(DECODER.get().expect("decoder set in main").clone())
///         .roles_claim("realm_access.roles")
/// }
///
/// // In main, before HttpServer::new, so all workers share one key cache:
/// DECODER.set(JwkSetDecoder::new(
///     JwkSetConfig::new("https://idp.example.com/realms/demo/protocol/openid-connect/certs")
///         .issuer("https://idp.example.com/realms/demo")
///         .audience("orders-api"),
/// )?).unwrap();
///
/// App::new().wrap(
///     SecurityTransform::new()
///         .config_authenticator(authenticator)
///         .config_authorizer(authorizer),
/// )
/// ```
#[derive(Debug, Clone)]
pub struct BearerTokenAuthenticator {
    verifier: Verifier,
    mapping: Arc<ClaimsMapping>,
}

impl BearerTokenAuthenticator {
    /// Creates an authenticator validating JWTs with `decoder`.
    pub fn new(decoder: JwkSetDecoder) -> Self {
        Self::with_verifier(Verifier::Jwt(decoder))
    }

    /// Creates an authenticator validating opaque tokens with
    /// `introspector`. The members of the introspection response are mapped
    /// like JWT claims; RFC 7662 providers usually put the login in
    /// `username` and the subject in `sub`.
    pub fn opaque(introspector: OpaqueTokenIntrospector) -> Self {
        Self::with_verifier(Verifier::Opaque(introspector))
    }

    fn with_verifier(verifier: Verifier) -> Self {
        Self {
            verifier,
            mapping: Arc::new(ClaimsMapping {
                principal_claim: "sub".to_owned(),
                scope_prefix: Some("SCOPE_".to_owned()),
                roles_claim: None,
                authorities_claim: None,
            }),
        }
    }

    fn mapping_mut(&mut self) -> &mut ClaimsMapping {
        Arc::make_mut(&mut self.mapping)
    }

    /// Claim holding the username (default: `sub`). Keycloak users may
    /// prefer `preferred_username`.
    pub fn principal_claim(mut self, claim: impl Into<String>) -> Self {
        self.mapping_mut().principal_claim = claim.into();
        self
    }

    /// Prefix of the authorities built from `scope` / `scp`
    /// (default: `SCOPE_`).
    pub fn scope_authority_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.mapping_mut().scope_prefix = Some(prefix.into());
        self
    }

    /// Does not turn `scope` / `scp` into authorities.
    pub fn without_scope_authorities(mut self) -> Self {
        self.mapping_mut().scope_prefix = None;
        self
    }

    /// Claim holding the roles, by name or dotted path
    /// (e.g. `realm_access.roles` for Keycloak realm roles). The claim may be
    /// an array of strings or a space-separated string. Roles are taken as
    /// they are, without prefix.
    pub fn roles_claim(mut self, claim: impl Into<String>) -> Self {
        self.mapping_mut().roles_claim = Some(claim.into());
        self
    }

    /// Claim whose entries are added as authorities, without prefix.
    pub fn authorities_claim(mut self, claim: impl Into<String>) -> Self {
        self.mapping_mut().authorities_claim = Some(claim.into());
        self
    }

    /// Returns the JWT decoder, if this authenticator validates JWTs.
    pub fn decoder(&self) -> Option<&JwkSetDecoder> {
        match &self.verifier {
            Verifier::Jwt(decoder) => Some(decoder),
            Verifier::Opaque(_) => None,
        }
    }

    /// Returns the introspector, if this authenticator validates opaque
    /// tokens.
    pub fn introspector(&self) -> Option<&OpaqueTokenIntrospector> {
        match &self.verifier {
            Verifier::Opaque(introspector) => Some(introspector),
            Verifier::Jwt(_) => None,
        }
    }
}

impl AsyncAuthenticator for BearerTokenAuthenticator {
    fn authenticate_request(&self, req: &ServiceRequest) -> LocalBoxFuture<'static, Option<User>> {
        let Some(token) = bearer_token(req) else {
            return Box::pin(std::future::ready(None));
        };
        let verifier = self.verifier.clone();
        let mapping = Arc::clone(&self.mapping);
        let refusals = Refusals::of(req);
        Box::pin(async move {
            match verifier.verify(&token).await {
                Ok(claims) => {
                    let user = mapping.to_user(&claims);
                    if user.is_none() {
                        // A valid token without the claim that names the user.
                        refusals.add(Report::failure(credential::BEARER_TOKEN, "no_principal"));
                    }
                    user
                }
                Err(err) => {
                    refusals.add(refusal(&err));
                    None
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn mapping() -> ClaimsMapping {
        ClaimsMapping {
            principal_claim: "sub".into(),
            scope_prefix: Some("SCOPE_".into()),
            roles_claim: None,
            authorities_claim: None,
        }
    }

    fn claims(value: Value) -> TokenClaims {
        value.as_object().unwrap().clone()
    }

    #[test]
    fn maps_principal_and_scopes() {
        let user = mapping()
            .to_user(&claims(json!({"sub": "alice", "scope": "read  write"})))
            .unwrap();
        assert_eq!(user.get_username(), "alice");
        assert_eq!(user.get_authorities(), ["SCOPE_read", "SCOPE_write"]);
        assert!(user.get_roles().is_empty());
    }

    #[test]
    fn maps_scp_array() {
        let user = mapping()
            .to_user(&claims(json!({"sub": "alice", "scp": ["read", 7]})))
            .unwrap();
        assert_eq!(user.get_authorities(), ["SCOPE_read"]);
    }

    #[test]
    fn maps_nested_roles_and_url_named_claims() {
        let mut mapping = mapping();
        mapping.roles_claim = Some("realm_access.roles".into());
        mapping.authorities_claim = Some("https://example.com/perms".into());
        mapping.scope_prefix = None;
        let user = mapping
            .to_user(&claims(json!({
                "sub": "bob",
                "scope": "read",
                "realm_access": {"roles": ["ADMIN", "USER"]},
                "https://example.com/perms": ["orders:read"]
            })))
            .unwrap();
        assert_eq!(user.get_roles(), ["ADMIN", "USER"]);
        assert_eq!(user.get_authorities(), ["orders:read"]);
    }

    #[test]
    fn missing_or_empty_principal_is_anonymous() {
        assert!(mapping()
            .to_user(&claims(json!({"scope": "read"})))
            .is_none());
        assert!(mapping().to_user(&claims(json!({"sub": ""}))).is_none());
        assert!(mapping().to_user(&claims(json!({"sub": 42}))).is_none());
    }

    fn request(header: &str) -> ServiceRequest {
        actix_web::test::TestRequest::default()
            .insert_header((AUTHORIZATION, header))
            .to_srv_request()
    }

    #[test]
    fn extracts_bearer_token() {
        assert_eq!(
            bearer_token(&request("Bearer abc.def-_~+/=")).as_deref(),
            Some("abc.def-_~+/=")
        );
        assert_eq!(bearer_token(&request("bearer abc")).as_deref(), Some("abc"));
    }

    #[test]
    fn rejects_other_schemes_and_malformed_tokens() {
        assert!(bearer_token(&request("Basic abc")).is_none());
        assert!(bearer_token(&request("Bearer")).is_none());
        assert!(bearer_token(&request("Bearer ")).is_none());
        assert!(bearer_token(&request("Bearer a b")).is_none());
        assert!(bearer_token(&request("Bearer a\"b")).is_none());
        let req = actix_web::test::TestRequest::default().to_srv_request();
        assert!(bearer_token(&req).is_none());
    }
}
