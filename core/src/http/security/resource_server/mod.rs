//! OAuth2 resource server: bearer JWT validation against a JWK Set, and
//! opaque token introspection (RFC 7662).
//!
//! # Overview
//!
//! An API protected by an OAuth2 / OpenID Connect provider (Keycloak, Auth0,
//! Entra ID, Okta...) receives access tokens in `Authorization: Bearer`
//! headers. [`JwkSetDecoder`] verifies them with the public keys the provider
//! publishes at its JWK Set URI (`jwks_uri` in its discovery document), and
//! [`BearerTokenAuthenticator`] turns the claims into a [`User`](crate::http::security::User).
//!
//! Providers that issue opaque tokens instead of JWTs are asked about each
//! token by [`OpaqueTokenIntrospector`], at their introspection endpoint;
//! [`BearerTokenAuthenticator::opaque`] maps the response the same way.
//!
//! # Key rotation
//!
//! Keys are fetched on the first request and cached for
//! [`JwkSetConfig::cache_ttl`]. A token whose `kid` is not in the cache
//! triggers a new fetch, so a key the provider just introduced is accepted
//! without waiting for the cache to expire. Fetches are spaced by at least
//! [`JwkSetConfig::refresh_cooldown`]. When a fetch fails, the cached keys
//! stay in use until they are [`JwkSetConfig::max_stale`] old; after that,
//! every token is rejected until a fetch succeeds.
//!
//! # Security
//!
//! - Only the algorithms listed in the configuration are accepted (default
//!   `RS256`); the token header cannot pick another one. HMAC algorithms and
//!   symmetric (`oct`) keys are refused.
//! - `exp` is required and checked, as is `nbf` when present.
//! - [`JwkSetConfig::issuer`] and [`JwkSetConfig::audience`] have to be set:
//!   without an audience, any token the provider issued for another client is
//!   accepted. [`JwkSetDecoder::new`] fails otherwise, unless
//!   [`JwkSetConfig::allow_any_issuer`] or
//!   [`JwkSetConfig::allow_any_audience`] gives the check up.
//! - A token whose `typ` header names something else than an access token,
//!   such as `logout+jwt`, is refused. [`JwkSetConfig::required_typ`] sets
//!   the only `typ` to accept.
//! - RSA keys of less than 2048 bits are ignored.
//! - The JWK Set URI must be HTTPS, redirects are not followed, and the
//!   response size is capped.
//! - Introspection: only `"active": true` is accepted. A response that
//!   names another kind of token (`token_type` other than `Bearer`,
//!   `token_use` other than `access_token`) or a bound token (`cnf`) is
//!   refused, and `exp`, `nbf`, `iss` and `aud` are checked again when
//!   present or configured. The same
//!   HTTPS, redirect and size rules apply. Results are not cached unless
//!   [`IntrospectionConfig::cache_ttl`] is set; a revoked token then stays
//!   accepted until its entry expires.
//!
//! # Usage
//!
//! ```ignore
//! use std::sync::OnceLock;
//! use actix_security::http::security::resource_server::{
//!     BearerTokenAuthenticator, JwkSetConfig, JwkSetDecoder,
//! };
//!
//! static DECODER: OnceLock<JwkSetDecoder> = OnceLock::new();
//!
//! fn authenticator() -> BearerTokenAuthenticator {
//!     BearerTokenAuthenticator::new(DECODER.get().expect("decoder set in main").clone())
//!         .roles_claim("realm_access.roles")
//! }
//!
//! #[actix_web::main]
//! async fn main() -> std::io::Result<()> {
//!     let decoder = JwkSetDecoder::new(
//!         JwkSetConfig::new("https://idp.example.com/realms/demo/protocol/openid-connect/certs")
//!             .issuer("https://idp.example.com/realms/demo")
//!             .audience("orders-api"),
//!     )
//!     .expect("valid resource server configuration");
//!     DECODER.set(decoder).unwrap();
//!
//!     HttpServer::new(|| {
//!         App::new().wrap(
//!             SecurityTransform::new()
//!                 .config_authenticator(authenticator)
//!                 .config_authorizer(authorizer),
//!         )
//!     })
//!     .bind("127.0.0.1:8080")?
//!     .run()
//!     .await
//! }
//! ```
//!
//! Opaque tokens:
//!
//! ```ignore
//! static INTROSPECTOR: OnceLock<OpaqueTokenIntrospector> = OnceLock::new();
//!
//! fn authenticator() -> BearerTokenAuthenticator {
//!     BearerTokenAuthenticator::opaque(INTROSPECTOR.get().expect("set in main").clone())
//!         .principal_claim("username")
//! }
//!
//! // In main:
//! INTROSPECTOR.set(OpaqueTokenIntrospector::new(
//!     IntrospectionConfig::new(
//!         "https://idp.example.com/realms/demo/protocol/openid-connect/token/introspect",
//!         "orders-api",
//!         std::env::var("INTROSPECTION_CLIENT_SECRET")?,
//!     )
//!     .audience("orders-api"),
//! )?).unwrap();
//! ```
//!
//! # Spring Security Comparison
//!
//! | Spring Security | Actix Security |
//! |-----------------|----------------|
//! | `oauth2ResourceServer().jwt()` | `BearerTokenAuthenticator::new` |
//! | `oauth2ResourceServer().opaqueToken()` | `BearerTokenAuthenticator::opaque` |
//! | `NimbusJwtDecoder.withJwkSetUri(...)` | `JwkSetDecoder` |
//! | `SpringOpaqueTokenIntrospector` | `OpaqueTokenIntrospector` |
//! | `jwt.issuer-uri`, `jwt.audiences`, `jws-algorithms` | `JwkSetConfig` |
//! | `opaquetoken.introspection-uri`, `client-id`, `client-secret` | `IntrospectionConfig` |
//! | `JwtAuthenticationConverter` (`SCOPE_` authorities, principal claim) | `BearerTokenAuthenticator` claim mapping |
//!
//! Unlike Spring, the issuer is not discovered from `issuer-uri`: give the
//! JWK Set URI directly.

mod authenticator;
mod config;
mod error;
mod http;
mod introspection;
mod jwks;

pub use authenticator::BearerTokenAuthenticator;
pub use config::{IntrospectionConfig, JwkSetConfig};
pub use error::ResourceServerError;
pub use introspection::OpaqueTokenIntrospector;
pub use jwks::{JwkSetDecoder, TokenClaims};

#[cfg(test)]
mod tests;
