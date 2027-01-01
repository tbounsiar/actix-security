//! Security module providing authentication and authorization.
//!
//! # Spring Equivalent
//! `org.springframework.security` package
//!
//! # Module Structure
//!
//! - `authenticator` - User authentication implementations (MemoryAuthenticator)
//! - `authorizer` - Request authorization implementations (RequestMatcherAuthorizer)
//! - `config` - Core traits (Authenticator, Authorizer)
//! - `crypto` - Password encoding (Argon2, BCrypt, PBKDF2, scrypt, NoOp, Delegating)
//! - `delegating_authenticator` - Chains several authenticators (DelegatingAuthenticator)
//! - `error_pages` - Default pages for the 403, 429 and 503 answers (ErrorPages)
//! - `extractor` - Actix Web extractors (AuthenticatedUser, OptionalUser)
//! - `http_basic` - HTTP Basic Authentication support
//! - `jwt` - JWT (JSON Web Token) Authentication
//! - `login_attempt` - Guard asked about each login attempt of the password authenticators (LoginAttemptGuard)
//! - `login_page` - Default login page and its stylesheet, for form login
//! - `one_time_token` - One-time token login: the token, what a store keeps of it, and an in-memory store
//! - `session` - Session-based Authentication, concurrent session control
//! - `manager` - Factory methods (AuthenticationManager, AuthorizationManager)
//! - `middleware` - Security middleware (SecurityTransform)
//! - `password_check` - Bound on the password checks running at once (PasswordCheckLimit)
//! - `user` - User model
//! - `permission` - Domain object permissions (`hasPermission`, PermissionEvaluator)
//! - `role_hierarchy` - Role hierarchy (`ADMIN > STAFF > USER`) applied by every role check
//! - `web` - Re-exports for backward compatibility
//! - `expression` - Security Expression Language (SpEL-like)
//! - `context` - Security context for accessing current user
//! - `headers` - Security headers middleware (X-Frame-Options, CSP, HSTS, etc.)
//! - `rate_limit` - Rate limiting middleware (brute-force protection)
//! - `audit` - Security audit logging
//! - `account` - Account locking on failed attempts
//! - `metrics` - Counters of security events, through the `metrics` facade
//! - `ldap` - LDAP/Active Directory Authentication
//! - `saml` - SAML 2.0 Single Sign-On
//! - `resource_server` - OAuth2 resource server (bearer JWT validated against a JWK Set, opaque token introspection)
//! - `ant_matcher` - Ant-style URL pattern matching
//! - `channel` - Channel security (HTTPS enforcement)
//!
//! # Feature Flags
//! - `argon2`: Enables `Argon2PasswordEncoder`. This one and the three below also enable `DelegatingPasswordEncoder` and `MemoryAuthenticator::new`
//! - `bcrypt`: Enables `BCryptPasswordEncoder`
//! - `pbkdf2`: Enables `Pbkdf2PasswordEncoder`
//! - `scrypt`: Enables `SCryptPasswordEncoder`
//! - `http-basic`: Enables HTTP Basic Authentication
//! - `jwt`: Enables JWT Authentication
//! - `session`: Enables Session-based Authentication
//! - `oauth2`: Enables OAuth2/OIDC Authentication
//! - `resource-server`: Enables bearer JWT validation against a JWK Set and opaque token introspection (OAuth2 resource server)
//! - `rate-limit`: Enables Rate Limiting middleware
//! - `audit`: Enables Security Audit Logging
//! - `account-lock`: Enables Account Locking
//! - `metrics`: Enables the counters of security events
//! - `ldap`: Enables LDAP/Active Directory Authentication
//! - `saml`: Enables SAML 2.0 Single Sign-On
//! - `api-key`: Enables API Key Authentication
//! - `one-time-token`: Enables one-time token login: the service, the delivery and store traits, the in-memory store (with `user-details`)
//! - `error-pages`: Enables `ErrorPages`, HTML pages for the 403, 429 and 503 answers
//! - `websocket`: Enables WebSocket security (origin validation, auth during handshake)
//! - `test-util`: Enables `MockLdapClient` (with `ldap`), for tests only; not part of `full`

// Re-exports for convenience
#[cfg(feature = "account-lock")]
pub use account::{
    check_login, normalize_identifier, AccountLockManager, AccountStats, LockConfig, LockStatus,
    LoginCheckResult, PendingAttempt,
};
pub use ant_matcher::{AntMatcher, AntMatcherBuilder, AntMatchers, IntoAntMatcher};
#[cfg(feature = "api-key")]
pub use api_key::{
    ApiKey, ApiKeyAuthenticator, ApiKeyBuilder, ApiKeyConfig, ApiKeyError, ApiKeyLocation,
    ApiKeyRepository, AsyncApiKeyAuthenticator, AsyncApiKeyRepository, InMemoryApiKeyRepository,
};
#[cfg(feature = "audit")]
pub use audit::{
    audit_log, global_logger, init_global_logger, AuditError, AuditLogger, InMemoryEventStore,
    SecurityEvent, SecurityEventHandler, SecurityEventSeverity, SecurityEventType, StdoutHandler,
    TracingHandler,
};
pub use authenticator::MemoryAuthenticator;
pub use authorizer::{request_path, Access, RequestMatcherAuthorizer};
pub use channel::{ChannelRequirement, ChannelSecurity, ChannelSecurityConfig, PortMapper};
pub use config::{AsyncAuthenticator, AuthenticationUnavailable, Authenticator, Authorizer};
pub use constant_time::{constant_time_eq, constant_time_eq_str};
pub use context::SecurityContext;
#[cfg(feature = "argon2")]
pub use crypto::Argon2PasswordEncoder;
#[cfg(feature = "bcrypt")]
pub use crypto::BCryptPasswordEncoder;
#[cfg(any(feature = "argon2", feature = "pbkdf2", feature = "scrypt"))]
pub use crypto::InvalidEncoderParams;
#[cfg(feature = "pbkdf2")]
pub use crypto::Pbkdf2PasswordEncoder;
#[cfg(feature = "scrypt")]
pub use crypto::SCryptPasswordEncoder;
#[cfg(any(
    feature = "argon2",
    feature = "bcrypt",
    feature = "pbkdf2",
    feature = "scrypt"
))]
pub use crypto::{DefaultEncoder, DelegatingPasswordEncoder};
pub use crypto::{NoOpPasswordEncoder, PasswordEncoder};
#[cfg(feature = "csrf")]
pub use csrf::{
    regenerate_token, CsrfConfig, CsrfError, CsrfProtection, CsrfToken, CsrfTokenRepository,
    SessionCsrfTokenRepository,
};
pub use delegating_authenticator::DelegatingAuthenticator;
#[cfg(feature = "error-pages")]
pub use error_pages::{ErrorPage, ErrorPageColors, ErrorPageTexts, ErrorPages, ErrorPagesError};
pub use extractor::{AuthenticatedUser, OptionalUser, SecurityExt};
pub use firewall::{check_path, FirewallError};
#[cfg(feature = "form-login")]
pub use form_login::{
    is_safe_redirect, FormLoginConfig, FormLoginError, FormLoginHandler, FormLoginService,
    LoginFields, LoginForm, LoginFormError,
};
pub use headers::SecurityHeaders;
#[cfg(feature = "http-basic")]
pub use http_basic::HttpBasicConfig;
pub use ip_address::{client_address, resolve_client_address, IpAddressError, IpAddressMatcher};
#[cfg(feature = "jwt")]
pub use jwt::{
    Claims as JwtClaims, InMemoryRefreshTokenStore, JwtAuthenticator, JwtConfig, JwtTokenService,
    RefreshTokenStore,
};
#[cfg(all(feature = "ldap", any(test, feature = "test-util")))]
pub use ldap::MockLdapClient;
#[cfg(feature = "ldap")]
pub use ldap::{
    LdapAuthResult, LdapAuthenticator, LdapConfig, LdapContextMapper, LdapError, LdapOperations,
};
pub use login_attempt::{LoginAttempt, LoginAttemptGuard};
#[cfg(feature = "form-login")]
pub use login_page::{LoginPage, LoginPageColors, LoginPageError, LoginPageTexts};
pub use manager::{AuthenticationManager, AuthorizationManager};
#[cfg(feature = "oauth2")]
pub use oauth2::{
    ClientAuthenticationMethod, ClientCredentialsConfig, ClientCredentialsManager,
    ClientCredentialsToken, OAuth2Client, OAuth2Config, OAuth2Provider, OAuth2User, OidcUser,
};
#[cfg(feature = "one-time-token")]
pub use one_time_token::{
    InMemoryOneTimeTokenStore, OneTimeToken, OneTimeTokenDelivery, OneTimeTokenEntry,
    OneTimeTokenError, OneTimeTokenService, OneTimeTokenStore,
};
#[cfg(any(feature = "form-login", feature = "error-pages"))]
pub use page::TextDirection;
pub use password_check::{PasswordCheckError, PasswordCheckLimit};
pub use permission::{DenyAllPermissionEvaluator, PermissionError, PermissionEvaluator};
#[cfg(feature = "rate-limit")]
pub use rate_limit::{
    KeyExtractor, RateLimitAlgorithm, RateLimitConfig, RateLimitInfo, RateLimiter, RateLimiterState,
};
#[cfg(feature = "remember-me")]
pub use remember_me::{RememberMeConfig, RememberMeError, RememberMeServices, RememberMeToken};
#[cfg(feature = "resource-server")]
pub use resource_server::{
    BearerTokenAuthenticator, IntrospectionConfig, JwkSetConfig, JwkSetDecoder,
    OpaqueTokenIntrospector, ResourceServerError,
};
pub use role_hierarchy::{
    RoleHierarchy, RoleHierarchyBuilder, RoleHierarchyError, RoleHierarchyRoleBuilder,
};
#[cfg(feature = "saml")]
pub use saml::{
    AuthnContextClass, AuthnRequest, NameIdFormat, SamlAssertion, SamlAuthResult,
    SamlAuthenticator, SamlBinding, SamlConfig, SamlError, SamlLogin, SamlResponse, SamlStatusCode,
    SubjectConfirmationData,
};
#[cfg(feature = "session")]
pub use session::{
    ConcurrentSessionControl, CredentialAuthenticator, InMemorySessionRegistry,
    SessionAuthenticator, SessionConfig, SessionError, SessionFixationStrategy, SessionInformation,
    SessionLimit, SessionLoginService, SessionRegistry, SessionUser,
};
pub use user::User;
#[cfg(feature = "user-details")]
pub use user_details::{
    CachingUserDetailsService, InMemoryUserDetailsService, UserDetailsAuthenticator,
    UserDetailsError, UserDetailsManager, UserDetailsService,
};
#[cfg(feature = "websocket")]
pub use websocket::{
    OriginValidator, OriginValidatorBuilder, WebSocketSecurityConfig,
    WebSocketSecurityConfigBuilder, WebSocketSecurityError, WebSocketUpgrade, WebSocketUser,
};

// Internal modules (private implementation details)
mod config;
mod error_mark;
mod extractor;
mod report;
mod user;

// Public modules
#[cfg(feature = "account-lock")]
pub mod account;
pub mod ant_matcher;
#[cfg(feature = "api-key")]
pub mod api_key;
#[cfg(feature = "audit")]
pub mod audit;
pub mod authenticator;
pub mod authorizer;
pub mod channel;
pub mod constant_time;
pub mod context;
pub mod crypto;
#[cfg(feature = "csrf")]
pub mod csrf;
pub mod delegating_authenticator;
#[cfg(feature = "error-pages")]
pub mod error_pages;
pub mod expression;
pub mod firewall;
#[cfg(feature = "form-login")]
pub mod form_login;
pub mod headers;
pub mod http_basic;
pub mod ip_address;
#[cfg(feature = "jwt")]
pub mod jwt;
#[cfg(feature = "ldap")]
pub mod ldap;
pub mod login_attempt;
#[cfg(feature = "form-login")]
pub mod login_page;
pub mod manager;
#[cfg(feature = "metrics")]
pub mod metrics;
pub mod middleware;
#[cfg(feature = "oauth2")]
pub mod oauth2;
#[cfg(feature = "one-time-token")]
pub mod one_time_token;
#[cfg(any(feature = "form-login", feature = "error-pages"))]
mod page;
pub mod password_check;
pub mod permission;
#[cfg(feature = "rate-limit")]
pub mod rate_limit;
#[cfg(feature = "remember-me")]
pub mod remember_me;
#[cfg(feature = "resource-server")]
pub mod resource_server;
pub mod role_hierarchy;
#[cfg(feature = "saml")]
pub mod saml;
#[cfg(feature = "session")]
pub mod session;
#[cfg(feature = "user-details")]
pub mod user_details;
#[cfg(feature = "websocket")]
pub mod websocket;

// Backward compatibility module
pub mod web;
