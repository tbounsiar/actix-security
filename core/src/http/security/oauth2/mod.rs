//! OAuth2 and OpenID Connect (OIDC) Authentication
//!
//! This module provides OAuth2 2.0 and OpenID Connect authentication support,
//! similar to Spring Security's OAuth2 Login.
//!
//! # Features
//!
//! - **Authorization Code Flow** - Standard OAuth2 flow for web applications
//! - **PKCE Support** - Proof Key for Code Exchange for enhanced security
//! - **OIDC Discovery** - Automatic provider configuration via well-known endpoints
//! - **Multiple Providers** - Built-in support for Google, GitHub, Microsoft, etc.
//! - **Custom Providers** - Easy to add custom OAuth2/OIDC providers
//!
//! # Quick Start
//!
//! ```rust,ignore
//! use actix_security_core::http::security::oauth2::{
//!     OAuth2Config, OAuth2Provider, OAuth2Client
//! };
//!
//! // Configure Google OAuth2
//! let config = OAuth2Config::new(
//!     "your-client-id",
//!     "your-client-secret",
//!     "http://localhost:8080/oauth2/callback/google"
//! )
//! .provider(OAuth2Provider::Google)
//! .scopes(vec!["openid", "email", "profile"]);
//!
//! let client = OAuth2Client::new(config).await?;
//!
//! // Generate authorization URL
//! let (auth_url, state, pkce_verifier, nonce) = client.authorization_url();
//! ```
//!
//! Keep the secrets of the last three in the session. The callback removes
//! them, checks the state with [`validate_state`] and gives the others to
//! [`OAuth2Client::exchange_code`], with [`PkceCodeVerifier::new`] and
//! [`Nonce::new`].
//!
//! # Principal name
//!
//! The principal is `<registration id>|<subject>`, for example
//! `google|1234567890`: two providers that hand out the same subject never
//! give the same name. An application with a single provider can keep the bare
//! subject with [`OAuth2Config::use_bare_subject_as_username`]. The
//! registration id, the issuer and the subject are separate fields of
//! [`OAuth2User`].
//!
//! # Spring Security Comparison
//!
//! | Spring Security | Actix Security |
//! |-----------------|----------------|
//! | `ClientRegistration` | `OAuth2Config` |
//! | `ClientRegistrationRepository` | `OAuth2ClientRepository` |
//! | `OAuth2AuthorizedClient` | `OAuth2Client` |
//! | `OAuth2User` | `OAuth2User` |
//! | `OidcUser` | `OidcUser` |
//!
//! # Requests to the provider
//!
//! Discovery, token and userinfo requests each end after 10 seconds, the
//! connection included, and a response over 512 KiB is refused. Redirects are
//! not followed.
//!
//! The signing keys are read again when an ID token needs a key the client
//! does not have, and by the first login after they are 5 minutes old. Two
//! discoveries are at least 30 seconds apart. While the provider cannot be
//! reached the former keys serve until they are one hour old, then logins
//! fail. Clones of an [`OAuth2Client`] share the keys.
//!
//! Every provider URL must use HTTPS, the endpoints of the discovery document
//! included: the client secret, the authorization codes and the tokens go
//! through these requests. [`OAuth2Config::dangerous_allow_http`] lifts this
//! for a provider on the development machine.
//!
//! For service-to-service calls with the client credentials grant, see
//! [`client_credentials`].

pub mod client_credentials;
mod http;
mod oidc_provider;

pub use client_credentials::{
    ClientAuthenticationMethod, ClientCredentialsConfig, ClientCredentialsManager,
    ClientCredentialsToken,
};

/// PKCE verifier of a login, returned by [`OAuth2Client::authorization_url`]
/// and required by [`OAuth2Client::exchange_code`].
#[doc(inline)]
pub use oauth2::PkceCodeVerifier;
/// Nonce of an OIDC login, returned by [`OAuth2Client::authorization_url`]
/// and required by [`OAuth2Client::exchange_code`].
#[doc(inline)]
pub use openidconnect::Nonce;

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use oauth2::basic::BasicClient;
use oauth2::{
    AuthUrl, AuthorizationCode, ClientId, ClientSecret, CsrfToken, EndpointMaybeSet,
    EndpointNotSet, EndpointSet, PkceCodeChallenge, RedirectUrl, Scope, TokenResponse, TokenUrl,
};
use openidconnect::core::{
    CoreAuthenticationFlow, CoreClient, CoreJsonWebKeySet, CoreProviderMetadata,
};
use openidconnect::{
    AuthenticationContextClass, ClientId as OidcClientId, ClientSecret as OidcClientSecret,
    IssuerUrl, RedirectUrl as OidcRedirectUrl, TokenResponse as OidcTokenResponse,
};
use serde::{Deserialize, Serialize};
use url::Url;

use super::constant_time::constant_time_eq_str;
use super::report::{credential, Event, Report};
use super::user::User;
use http::HttpClient;
use oidc_provider::OidcProvider;

const REDACTED: &str = "<redacted>";

/// Compares the `state` stored at login with the one received on the callback.
///
/// Returns `false` when either side is missing, so a callback without a state
/// parameter never matches an empty session, and compares in constant time.
///
/// ```ignore
/// use actix_security_core::http::security::oauth2::validate_state;
///
/// let stored: Option<String> = session.get("oauth2_state").ok().flatten();
/// if !validate_state(stored.as_deref(), query.state.as_deref()) {
///     return HttpResponse::BadRequest().body("Invalid state parameter");
/// }
/// ```
pub fn validate_state(expected: Option<&str>, received: Option<&str>) -> bool {
    let valid = match (expected, received) {
        (Some(expected), Some(received)) => constant_time_eq_str(expected, received),
        _ => false,
    };
    if !valid {
        Report::failure(credential::OAUTH2_CALLBACK, "invalid_state").emit();
    }
    valid
}

/// Generates a random `state` value for a hand-written authorization request.
///
/// Uses the same CSPRNG as [`OAuth2Client::authorization_url`]; prefer that
/// method when the client is used for the whole flow.
pub fn generate_state() -> String {
    CsrfToken::new_random().secret().clone()
}

/// Limit on each request to the provider, from the connection to the end of the
/// response.
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);

/// Largest response read from the provider. The largest are JWK Sets, hence the
/// default of the resource server for them.
const MAX_RESPONSE_BYTES: usize = 512 * 1024;

/// Clock difference tolerated when the age of an authentication is checked.
/// It also lets `max_age=0` work: the login ends some seconds before the ID
/// token is read.
const AUTH_TIME_LEEWAY_SECS: i64 = 60;

/// Separates the registration id from the subject in the principal name.
const PRINCIPAL_SEPARATOR: char = '|';

/// Authorization request parameters set by the client itself. A second value
/// would let a configuration replace the redirect URI, or turn the state, the
/// nonce or PKCE into something the callback does not check.
const RESERVED_AUTHORIZATION_PARAMS: [&str; 11] = [
    "client_id",
    "redirect_uri",
    "response_type",
    "response_mode",
    "scope",
    "state",
    "nonce",
    "code_challenge",
    "code_challenge_method",
    "request",
    "request_uri",
];

/// Microsoft endpoints shared by several tenants. No ID token carries them as
/// its issuer: it names the tenant of the user, and accepting any tenant would
/// let anyone with a Microsoft account sign in.
const MICROSOFT_SHARED_ISSUERS: [&str; 3] = [
    "https://login.microsoftonline.com/common/",
    "https://login.microsoftonline.com/organizations/",
    "https://login.microsoftonline.com/consumers/",
];

const PKCE_VERIFIER_REQUIRED: &str =
    "PKCE is enabled: the verifier returned by authorization_url is required";

/// OAuth2 error types
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OAuth2Error {
    /// Configuration error
    Configuration(String),
    /// Provider discovery failed
    Discovery(String),
    /// Token exchange failed
    TokenExchange(String),
    /// Token validation failed
    TokenValidation(String),
    /// User info retrieval failed
    UserInfo(String),
    /// Invalid state/CSRF token
    InvalidState(String),
    /// Invalid nonce
    InvalidNonce(String),
}

impl fmt::Display for OAuth2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OAuth2Error::Configuration(msg) => write!(f, "Configuration error: {}", msg),
            OAuth2Error::Discovery(msg) => write!(f, "Discovery error: {}", msg),
            OAuth2Error::TokenExchange(msg) => write!(f, "Token exchange error: {}", msg),
            OAuth2Error::TokenValidation(msg) => write!(f, "Token validation error: {}", msg),
            OAuth2Error::UserInfo(msg) => write!(f, "User info error: {}", msg),
            OAuth2Error::InvalidState(msg) => write!(f, "Invalid state: {}", msg),
            OAuth2Error::InvalidNonce(msg) => write!(f, "Invalid nonce: {}", msg),
        }
    }
}

impl std::error::Error for OAuth2Error {}

impl OAuth2Error {
    /// What the audit log says of a callback that ended in this error.
    fn report(&self) -> Report {
        let reason = match self {
            OAuth2Error::Configuration(_) | OAuth2Error::Discovery(_) => {
                return Report::new(Event::AuthenticationBackendError)
                    .credential(credential::OAUTH2_CALLBACK)
                    .error(self)
            }
            OAuth2Error::TokenExchange(_) => "code_exchange_failed",
            OAuth2Error::TokenValidation(_) => "invalid_id_token",
            OAuth2Error::UserInfo(_) => "userinfo_failed",
            OAuth2Error::InvalidState(_) => "invalid_state",
            OAuth2Error::InvalidNonce(_) => "invalid_nonce",
        };
        Report::failure(credential::OAUTH2_CALLBACK, reason)
    }
}

/// Common OAuth2/OIDC providers with pre-configured endpoints
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OAuth2Provider {
    /// Google OAuth2/OIDC
    Google,
    /// GitHub OAuth2
    GitHub,
    /// Microsoft/Azure AD OAuth2/OIDC. Needs the
    /// [`issuer_uri`](OAuth2Config::issuer_uri) of a tenant.
    Microsoft,
    /// Facebook OAuth2
    Facebook,
    /// Apple Sign In
    Apple,
    /// Okta OIDC
    Okta,
    /// Auth0 OIDC
    Auth0,
    /// Keycloak OIDC
    Keycloak,
    /// Custom provider (requires manual configuration)
    Custom,
}

impl OAuth2Provider {
    /// Get the OIDC discovery URL for this provider
    pub fn discovery_url(&self) -> Option<&'static str> {
        match self {
            OAuth2Provider::Google => {
                Some("https://accounts.google.com/.well-known/openid-configuration")
            }
            OAuth2Provider::Microsoft => Some(
                "https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration",
            ),
            OAuth2Provider::Apple => {
                Some("https://appleid.apple.com/.well-known/openid-configuration")
            }
            _ => None,
        }
    }

    /// Get the authorization endpoint for this provider
    pub fn auth_url(&self) -> Option<&'static str> {
        match self {
            OAuth2Provider::Google => Some("https://accounts.google.com/o/oauth2/v2/auth"),
            OAuth2Provider::GitHub => Some("https://github.com/login/oauth/authorize"),
            OAuth2Provider::Microsoft => {
                Some("https://login.microsoftonline.com/common/oauth2/v2.0/authorize")
            }
            OAuth2Provider::Facebook => Some("https://www.facebook.com/v18.0/dialog/oauth"),
            OAuth2Provider::Apple => Some("https://appleid.apple.com/auth/authorize"),
            _ => None,
        }
    }

    /// Get the token endpoint for this provider
    pub fn token_url(&self) -> Option<&'static str> {
        match self {
            OAuth2Provider::Google => Some("https://oauth2.googleapis.com/token"),
            OAuth2Provider::GitHub => Some("https://github.com/login/oauth/access_token"),
            OAuth2Provider::Microsoft => {
                Some("https://login.microsoftonline.com/common/oauth2/v2.0/token")
            }
            OAuth2Provider::Facebook => Some("https://graph.facebook.com/v18.0/oauth/access_token"),
            OAuth2Provider::Apple => Some("https://appleid.apple.com/auth/token"),
            _ => None,
        }
    }

    /// Get the user info endpoint for this provider
    pub fn userinfo_url(&self) -> Option<&'static str> {
        match self {
            OAuth2Provider::Google => Some("https://openidconnect.googleapis.com/v1/userinfo"),
            OAuth2Provider::GitHub => Some("https://api.github.com/user"),
            OAuth2Provider::Microsoft => Some("https://graph.microsoft.com/oidc/userinfo"),
            OAuth2Provider::Facebook => Some("https://graph.facebook.com/me?fields=id,name,email"),
            _ => None,
        }
    }

    /// Get default scopes for this provider
    pub fn default_scopes(&self) -> Vec<&'static str> {
        match self {
            OAuth2Provider::Google => vec!["openid", "email", "profile"],
            OAuth2Provider::GitHub => vec!["read:user", "user:email"],
            OAuth2Provider::Microsoft => vec!["openid", "email", "profile"],
            OAuth2Provider::Facebook => vec!["email", "public_profile"],
            OAuth2Provider::Apple => vec!["openid", "email", "name"],
            OAuth2Provider::Okta => vec!["openid", "email", "profile"],
            OAuth2Provider::Auth0 => vec!["openid", "email", "profile"],
            OAuth2Provider::Keycloak => vec!["openid", "email", "profile"],
            OAuth2Provider::Custom => vec!["openid"],
        }
    }

    /// Check if this provider supports OIDC
    pub fn supports_oidc(&self) -> bool {
        matches!(
            self,
            OAuth2Provider::Google
                | OAuth2Provider::Microsoft
                | OAuth2Provider::Apple
                | OAuth2Provider::Okta
                | OAuth2Provider::Auth0
                | OAuth2Provider::Keycloak
        )
    }
}

/// OAuth2 configuration for a client registration
///
/// Similar to Spring Security's `ClientRegistration`.
///
/// # Example
///
/// ```rust,ignore
/// let config = OAuth2Config::new(
///     "client-id",
///     "client-secret",
///     "http://localhost:8080/oauth2/callback/google"
/// )
/// .provider(OAuth2Provider::Google)
/// .scopes(vec!["openid", "email", "profile"]);
/// ```
#[derive(Clone)]
pub struct OAuth2Config {
    /// Registration ID (e.g., "google", "github"), first part of the
    /// principal name. Unique per provider.
    pub registration_id: String,
    /// OAuth2 client ID
    pub client_id: String,
    /// OAuth2 client secret
    pub client_secret: String,
    /// Redirect URI for callbacks
    pub redirect_uri: String,
    /// OAuth2 provider
    pub provider: OAuth2Provider,
    /// Authorization endpoint URL (unused with OIDC, where discovery gives it)
    pub authorization_uri: Option<String>,
    /// Token endpoint URL (unused with OIDC, where discovery gives it)
    pub token_uri: Option<String>,
    /// User info endpoint URL (unused with OIDC, where the user comes from the
    /// ID token)
    pub userinfo_uri: Option<String>,
    /// OIDC issuer URL. Setting it turns on OIDC for any provider.
    pub issuer_uri: Option<String>,
    /// Issuer expected in ID tokens when it differs from `issuer_uri`
    pub public_issuer_uri: Option<String>,
    /// OAuth2 scopes
    pub scopes: Vec<String>,
    /// Use PKCE (Proof Key for Code Exchange). Enabled by default for every
    /// provider.
    pub use_pkce: bool,
    /// Custom parameters for authorization request
    pub authorization_params: HashMap<String, String>,
    /// Claim that gives the subject part of the principal name
    pub username_attribute: String,
    /// Use the verified email as the principal name
    pub use_email_as_username: bool,
    /// Leave the registration id out of the principal name
    pub use_bare_subject_as_username: bool,
    /// `acr` values accepted in the ID token. Empty: not checked.
    pub required_acr_values: Vec<String>,
    /// Oldest authentication accepted, from `auth_time` in the ID token
    pub max_authentication_age: Option<Duration>,
    /// Accept `http://` provider URLs
    pub allow_http: bool,
}

impl fmt::Debug for OAuth2Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuth2Config")
            .field("registration_id", &self.registration_id)
            .field("client_id", &self.client_id)
            .field("client_secret", &REDACTED)
            .field("redirect_uri", &self.redirect_uri)
            .field("provider", &self.provider)
            .field("authorization_uri", &self.authorization_uri)
            .field("token_uri", &self.token_uri)
            .field("userinfo_uri", &self.userinfo_uri)
            .field("issuer_uri", &self.issuer_uri)
            .field("public_issuer_uri", &self.public_issuer_uri)
            .field("scopes", &self.scopes)
            .field("use_pkce", &self.use_pkce)
            .field("authorization_params", &self.authorization_params)
            .field("username_attribute", &self.username_attribute)
            .field("use_email_as_username", &self.use_email_as_username)
            .field(
                "use_bare_subject_as_username",
                &self.use_bare_subject_as_username,
            )
            .field("required_acr_values", &self.required_acr_values)
            .field("max_authentication_age", &self.max_authentication_age)
            .field("allow_http", &self.allow_http)
            .finish()
    }
}

impl OAuth2Config {
    /// Create a new OAuth2 configuration
    ///
    /// # Arguments
    ///
    /// * `client_id` - The OAuth2 client ID
    /// * `client_secret` - The OAuth2 client secret
    /// * `redirect_uri` - The callback URL for authorization response
    pub fn new(
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        redirect_uri: impl Into<String>,
    ) -> Self {
        Self {
            registration_id: String::new(),
            client_id: client_id.into(),
            client_secret: client_secret.into(),
            redirect_uri: redirect_uri.into(),
            provider: OAuth2Provider::Custom,
            authorization_uri: None,
            token_uri: None,
            userinfo_uri: None,
            issuer_uri: None,
            public_issuer_uri: None,
            scopes: vec!["openid".to_string()],
            use_pkce: true,
            authorization_params: HashMap::new(),
            username_attribute: "sub".to_string(),
            use_email_as_username: false,
            use_bare_subject_as_username: false,
            required_acr_values: Vec::new(),
            max_authentication_age: None,
            allow_http: false,
        }
    }

    /// Set the registration ID
    ///
    /// It is the first part of the principal name, so give each provider its
    /// own and do not change it once accounts exist. It cannot be empty or
    /// contain `|`. [`provider`](Self::provider) derives it from the name of a
    /// known provider; [`OAuth2Provider::Custom`] has none, set it here.
    pub fn registration_id(mut self, id: impl Into<String>) -> Self {
        self.registration_id = id.into();
        self
    }

    /// Set the OAuth2 provider
    ///
    /// This will auto-configure endpoints for known providers.
    pub fn provider(mut self, provider: OAuth2Provider) -> Self {
        self.provider = provider;
        // Two custom providers would share the name "custom", and with it the
        // namespace of their subjects.
        if self.registration_id.is_empty() && provider != OAuth2Provider::Custom {
            self.registration_id = format!("{:?}", provider).to_lowercase();
        }

        // Set default endpoints from provider
        if let Some(auth_url) = provider.auth_url() {
            self.authorization_uri = Some(auth_url.to_string());
        }
        if let Some(token_url) = provider.token_url() {
            self.token_uri = Some(token_url.to_string());
        }
        if let Some(userinfo_url) = provider.userinfo_url() {
            self.userinfo_uri = Some(userinfo_url.to_string());
        }

        // Set default scopes
        if self.scopes.len() == 1 && self.scopes[0] == "openid" {
            self.scopes = provider
                .default_scopes()
                .into_iter()
                .map(String::from)
                .collect();
        }

        // `use_pkce` is deliberately left alone: PKCE stays on for every
        // provider unless the application turns it off. An authorization
        // server must ignore parameters it does not recognize (RFC 6749,
        // section 3.1), while dropping PKCE here would silently remove the
        // protection against authorization code injection, including after
        // an explicit `use_pkce(true)`.
        self
    }

    /// Set the authorization endpoint URL
    pub fn authorization_uri(mut self, uri: impl Into<String>) -> Self {
        self.authorization_uri = Some(uri.into());
        self
    }

    /// Set the token endpoint URL
    pub fn token_uri(mut self, uri: impl Into<String>) -> Self {
        self.token_uri = Some(uri.into());
        self
    }

    /// Set the user info endpoint URL
    pub fn userinfo_uri(mut self, uri: impl Into<String>) -> Self {
        self.userinfo_uri = Some(uri.into());
        self
    }

    /// Set the OIDC issuer URL
    ///
    /// This turns on OIDC for any provider, [`OAuth2Provider::Custom`]
    /// included: [`OAuth2Client::new`] reads the endpoints and the signing
    /// keys from the discovery document, and logins need a nonce and a valid
    /// ID token. [`OAuth2Client::new_basic`] refuses it.
    pub fn issuer_uri(mut self, uri: impl Into<String>) -> Self {
        self.issuer_uri = Some(uri.into());
        self
    }

    /// Set the issuer the provider puts in ID tokens, when it differs from
    /// the [`issuer_uri`](Self::issuer_uri) used to reach discovery
    ///
    /// Typical case: the application reaches Keycloak through an internal
    /// address (`http://keycloak:8080/realms/demo`) while browsers, and so
    /// the `iss` claim, use the public one (`https://sso.example.com/realms/demo`).
    /// Discovery then accepts a document advertising either URL, and ID
    /// tokens must carry this issuer.
    pub fn public_issuer_uri(mut self, uri: impl Into<String>) -> Self {
        self.public_issuer_uri = Some(uri.into());
        self
    }

    /// Set the OAuth2 scopes
    pub fn scopes(mut self, scopes: Vec<impl Into<String>>) -> Self {
        self.scopes = scopes.into_iter().map(|s| s.into()).collect();
        self
    }

    /// Add a scope
    pub fn add_scope(mut self, scope: impl Into<String>) -> Self {
        self.scopes.push(scope.into());
        self
    }

    /// Enable or disable PKCE.
    ///
    /// PKCE is enabled by default and selecting a provider never changes it.
    /// Disable it only for a provider that rejects the `code_challenge`
    /// parameter.
    pub fn use_pkce(mut self, use_pkce: bool) -> Self {
        self.use_pkce = use_pkce;
        self
    }

    /// Add a parameter to the authorization URL, such as `prompt` or
    /// `acr_values`
    ///
    /// The client refuses, when it is built, the parameters it sets itself:
    /// `client_id`, `redirect_uri`, `response_type`, `response_mode`,
    /// `scope`, `state`, `nonce`, `code_challenge`, `code_challenge_method`,
    /// `request` and `request_uri`. It also refuses `max_age`, which means
    /// nothing unless the answer is checked: use
    /// [`max_authentication_age`](Self::max_authentication_age).
    pub fn authorization_param(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.authorization_params.insert(key.into(), value.into());
        self
    }

    /// Set the claim that gives the subject part of the principal name
    ///
    /// The claim is read from the ID token with OIDC, from the userinfo
    /// response otherwise. A login without it fails. The default, `sub`, falls
    /// back on `id`, then `user_id`, for a provider without OIDC.
    ///
    /// # Security
    /// The claim must be stable and unique at the provider, like `oid` at
    /// Microsoft. With one that users can change (`login`,
    /// `preferred_username`, `name`), someone who takes a name another user
    /// gave up gets that user's account. `email` is refused when the client is
    /// built: see [`use_email_as_username`](Self::use_email_as_username).
    pub fn username_attribute(mut self, attr: impl Into<String>) -> Self {
        self.username_attribute = attr.into();
        self
    }

    /// Leave the registration id out of the principal name
    ///
    /// # Security
    /// Only for an application with a single provider. With two, the same
    /// subject at both is the same principal, and whoever controls an
    /// identifier at one of them gets the account of the other.
    pub fn use_bare_subject_as_username(mut self, enabled: bool) -> Self {
        self.use_bare_subject_as_username = enabled;
        self
    }

    /// Require one of these `acr` values in the ID token
    ///
    /// A login whose ID token has another `acr`, or none, fails with
    /// [`OAuth2Error::TokenValidation`]. The values are also sent as
    /// `acr_values`, unless [`authorization_param`](Self::authorization_param)
    /// sets that parameter. OIDC only.
    pub fn required_acr_values<I, S>(mut self, values: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.required_acr_values = values.into_iter().map(Into::into).collect();
        self
    }

    /// Refuse a login when the user authenticated at the provider longer ago
    /// than this
    ///
    /// Sends `max_age`, in whole seconds, and requires an `auth_time` in the
    /// ID token that is recent enough, with 60 seconds of tolerance. OIDC
    /// only.
    pub fn max_authentication_age(mut self, max_age: Duration) -> Self {
        self.max_authentication_age = Some(max_age);
        self
    }

    /// Accept plain `http://` provider URLs
    ///
    /// # Security
    /// The client secret, the authorization codes and the tokens then cross
    /// the network in clear text, and so do the keys ID tokens are checked
    /// with. Only use it for a provider on the same host, on a private
    /// container network, or in tests.
    pub fn dangerous_allow_http(mut self) -> Self {
        self.allow_http = true;
        self
    }

    /// Use the email address as the principal name.
    ///
    /// # Security
    /// Reserved to a provider that is authoritative for the address: the one
    /// that hosts the mailboxes, or the directory of the organization. The
    /// name carries no registration id, so any provider with this option can
    /// sign in as any address it declares verified.
    ///
    /// Only applies when the provider reports `email_verified == true`;
    /// otherwise [`OAuth2User::username`] still returns the default name.
    /// Enable this only when accounts are keyed by email on purpose: a `sub`
    /// is stable and unique per provider, an email can change hands or be
    /// unverified, and an attacker who registers a victim's address at a lax
    /// provider could otherwise take over the victim's account.
    pub fn use_email_as_username(mut self, enabled: bool) -> Self {
        self.use_email_as_username = enabled;
        self
    }

    /// Whether logins go through OIDC discovery and ID token validation.
    fn uses_oidc(&self) -> bool {
        self.issuer_uri.is_some() || self.provider.supports_oidc()
    }

    fn validate(&self) -> Result<(), OAuth2Error> {
        if self.registration_id.is_empty() {
            return Err(configuration(
                "registration_id is required: it identifies the provider in the principal name",
            ));
        }
        if self.registration_id.contains(PRINCIPAL_SEPARATOR) {
            return Err(configuration("registration_id cannot contain `|`"));
        }

        for (uri, what) in [
            (&self.authorization_uri, "authorization URI"),
            (&self.token_uri, "token URI"),
            (&self.userinfo_uri, "userinfo URI"),
            (&self.issuer_uri, "issuer URI"),
            (&self.public_issuer_uri, "public issuer URI"),
        ] {
            if let Some(uri) = uri {
                self.check_provider_uri(uri, what)?;
            }
        }

        for name in self.authorization_params.keys() {
            // Some servers match parameter names without their case.
            if RESERVED_AUTHORIZATION_PARAMS
                .iter()
                .any(|reserved| name.eq_ignore_ascii_case(reserved))
            {
                return Err(configuration(&format!(
                    "authorization_param cannot set `{name}`: the client controls it"
                )));
            }
            if name.eq_ignore_ascii_case("max_age") {
                return Err(configuration(
                    "authorization_param cannot set `max_age`: \
                     use max_authentication_age, which also checks auth_time",
                ));
            }
        }

        if self.username_attribute.is_empty() {
            return Err(configuration("username_attribute cannot be empty"));
        }
        if self.username_attribute == "email" {
            return Err(configuration(
                "username_attribute cannot be `email`: \
                 use use_email_as_username, which requires a verified address",
            ));
        }
        Ok(())
    }

    fn check_provider_uri(&self, uri: &str, what: &str) -> Result<(), OAuth2Error> {
        let url = Url::parse(uri).map_err(|_| configuration(&format!("invalid {what}")))?;
        if is_secure(&url, self.allow_http) {
            Ok(())
        } else {
            Err(configuration(&format!("the {what} must use https")))
        }
    }
}

fn configuration(message: &str) -> OAuth2Error {
    OAuth2Error::Configuration(message.to_string())
}

fn is_secure(url: &Url, allow_http: bool) -> bool {
    match url.scheme() {
        "https" => true,
        "http" => allow_http,
        _ => false,
    }
}

/// User information retrieved from OAuth2 provider
#[derive(Clone, Serialize, Deserialize)]
pub struct OAuth2User {
    /// Subject: the user's identifier at the provider. Unique only together
    /// with [`registration_id`](Self::registration_id) or
    /// [`issuer`](Self::issuer).
    pub sub: String,
    /// Registration ID of the provider that authenticated this user
    pub registration_id: String,
    /// Issuer of the ID token. `None` for a login without OIDC.
    pub issuer: Option<String>,
    /// User's name
    pub name: Option<String>,
    /// User's given name
    pub given_name: Option<String>,
    /// User's family name
    pub family_name: Option<String>,
    /// User's email
    pub email: Option<String>,
    /// Whether email is verified
    pub email_verified: Option<bool>,
    /// User's picture URL
    pub picture: Option<String>,
    /// User's locale
    pub locale: Option<String>,
    /// Provider-specific attributes
    // Not flattened: the provider chooses these names, and `issuer` or
    // `registration_id` among them would clash with the fields above.
    #[serde(default)]
    pub attributes: HashMap<String, serde_json::Value>,
    /// OAuth2 access token
    #[serde(skip)]
    pub access_token: Option<String>,
    /// OAuth2 refresh token
    #[serde(skip)]
    pub refresh_token: Option<String>,
    /// Token expiration time (Unix timestamp)
    pub expires_at: Option<i64>,
    /// Subject part of the principal name, when
    /// [`OAuth2Config::username_attribute`] names another claim of the ID
    /// token than `sub`
    #[serde(default)]
    pub username_subject: Option<String>,
    /// Whether a verified email is the principal name
    /// (see [`OAuth2Config::use_email_as_username`])
    #[serde(default)]
    pub use_email_as_username: bool,
    /// Whether the registration id is left out of the principal name
    /// (see [`OAuth2Config::use_bare_subject_as_username`])
    #[serde(default)]
    pub use_bare_subject_as_username: bool,
}

impl fmt::Debug for OAuth2User {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuth2User")
            .field("sub", &self.sub)
            .field("registration_id", &self.registration_id)
            .field("issuer", &self.issuer)
            .field("name", &self.name)
            .field("given_name", &self.given_name)
            .field("family_name", &self.family_name)
            .field("email", &self.email)
            .field("email_verified", &self.email_verified)
            .field("picture", &self.picture)
            .field("locale", &self.locale)
            .field("attributes", &self.attributes)
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| REDACTED),
            )
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| REDACTED),
            )
            .field("expires_at", &self.expires_at)
            .field("username_subject", &self.username_subject)
            .field("use_email_as_username", &self.use_email_as_username)
            .field(
                "use_bare_subject_as_username",
                &self.use_bare_subject_as_username,
            )
            .finish()
    }
}

impl OAuth2User {
    /// Create a new OAuth2User with minimal information
    pub fn new(sub: impl Into<String>, registration_id: impl Into<String>) -> Self {
        Self {
            sub: sub.into(),
            registration_id: registration_id.into(),
            issuer: None,
            name: None,
            given_name: None,
            family_name: None,
            email: None,
            email_verified: None,
            picture: None,
            locale: None,
            attributes: HashMap::new(),
            access_token: None,
            refresh_token: None,
            expires_at: None,
            username_subject: None,
            use_email_as_username: false,
            use_bare_subject_as_username: false,
        }
    }

    /// Get a specific attribute value
    pub fn get_attribute(&self, key: &str) -> Option<&serde_json::Value> {
        self.attributes.get(key)
    }

    /// Get the principal name: `<registration id>|<subject>`.
    ///
    /// The email is returned instead when
    /// [`use_email_as_username`](Self::use_email_as_username) is set and the
    /// provider reported `email_verified == true`; an unverified or missing
    /// email never becomes the principal. With
    /// [`use_bare_subject_as_username`](Self::use_bare_subject_as_username)
    /// the name is the subject alone.
    pub fn username(&self) -> String {
        if self.use_email_as_username && self.email_verified == Some(true) {
            if let Some(email) = &self.email {
                return email.clone();
            }
        }
        let subject = self.username_subject.as_ref().unwrap_or(&self.sub);
        if self.use_bare_subject_as_username {
            return subject.clone();
        }
        format!("{}{PRINCIPAL_SEPARATOR}{subject}", self.registration_id)
    }

    /// Convert to a User for authentication
    pub fn to_user(&self) -> User {
        // No local password; `{null}` never matches under `DelegatingPasswordEncoder`.
        User::with_encoded_password(&self.username(), "{null}".to_string())
            .roles(&["USER".to_string()])
            .authorities(&[format!(
                "OAUTH2_USER_{}",
                self.registration_id.to_ascii_uppercase()
            )])
    }
}

/// OIDC user with ID token claims
#[derive(Clone, Serialize, Deserialize)]
pub struct OidcUser {
    /// Base OAuth2 user info
    #[serde(flatten)]
    pub oauth2_user: OAuth2User,
    /// ID token claims
    pub id_token_claims: Option<IdTokenClaims>,
    /// Raw ID token (JWT)
    #[serde(skip)]
    pub id_token: Option<String>,
}

impl fmt::Debug for OidcUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcUser")
            .field("oauth2_user", &self.oauth2_user)
            .field("id_token_claims", &self.id_token_claims)
            .field("id_token", &self.id_token.as_ref().map(|_| REDACTED))
            .finish()
    }
}

/// ID Token claims
///
/// `Debug` does not print the nonce.
#[derive(Clone, Serialize, Deserialize)]
pub struct IdTokenClaims {
    /// Issuer
    pub iss: String,
    /// Subject
    pub sub: String,
    /// Audience
    pub aud: Vec<String>,
    /// Expiration time
    pub exp: i64,
    /// Issued at time
    pub iat: i64,
    /// When the user authenticated at the provider (Unix timestamp)
    pub auth_time: Option<i64>,
    /// Authentication context class reference: the level of assurance the
    /// provider declares. To require one, see
    /// [`OAuth2Config::required_acr_values`].
    pub acr: Option<String>,
    /// Authentication methods, such as `pwd` or `otp`
    #[serde(default)]
    pub amr: Vec<String>,
    /// Nonce of the login, checked by [`OAuth2Client::exchange_code`]
    pub nonce: Option<String>,
    /// Access token hash, when the provider sends one. Checked against the
    /// access token by [`OAuth2Client::exchange_code`].
    pub at_hash: Option<String>,
}

impl fmt::Debug for IdTokenClaims {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdTokenClaims")
            .field("iss", &self.iss)
            .field("sub", &self.sub)
            .field("aud", &self.aud)
            .field("exp", &self.exp)
            .field("iat", &self.iat)
            .field("auth_time", &self.auth_time)
            .field("acr", &self.acr)
            .field("amr", &self.amr)
            .field("nonce", &self.nonce.as_ref().map(|_| REDACTED))
            .field("at_hash", &self.at_hash)
            .finish()
    }
}

impl OidcUser {
    /// Convert to a User for authentication
    pub fn to_user(&self) -> User {
        self.oauth2_user.to_user()
    }
}

/// Authorization request state (stored in session)
///
/// `Debug` does not print the state, the PKCE verifier or the nonce.
#[derive(Clone, Serialize, Deserialize)]
pub struct AuthorizationRequestState {
    /// CSRF state token
    pub state: String,
    /// PKCE code verifier (if PKCE is used)
    pub pkce_verifier: Option<String>,
    /// OIDC nonce (if OIDC is used)
    pub nonce: Option<String>,
    /// Redirect URL after successful authentication
    pub redirect_uri: Option<String>,
    /// Provider registration ID
    pub registration_id: String,
    /// Timestamp when the request was created
    pub created_at: i64,
}

impl fmt::Debug for AuthorizationRequestState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizationRequestState")
            .field("state", &REDACTED)
            .field(
                "pkce_verifier",
                &self.pkce_verifier.as_ref().map(|_| REDACTED),
            )
            .field("nonce", &self.nonce.as_ref().map(|_| REDACTED))
            .field("redirect_uri", &self.redirect_uri)
            .field("registration_id", &self.registration_id)
            .field("created_at", &self.created_at)
            .finish()
    }
}

/// `BasicClient` with the authorization and token endpoints set, as built from
/// an [`OAuth2Config`].
type ConfiguredBasicClient =
    BasicClient<EndpointSet, EndpointNotSet, EndpointNotSet, EndpointNotSet, EndpointSet>;

/// `CoreClient` as returned by discovery: the authorization endpoint is always
/// advertised, the token and userinfo endpoints only maybe.
type DiscoveredCoreClient = CoreClient<
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointMaybeSet,
    EndpointMaybeSet,
>;

/// HTTP client used for discovery, token and userinfo requests.
///
/// Redirects are disabled: following them would let a provider send the token
/// request, and the client secret with it, to an arbitrary host (SSRF).
fn build_http_client() -> Result<HttpClient, OAuth2Error> {
    HttpClient::new(HTTP_TIMEOUT, MAX_RESPONSE_BYTES)
}

fn discovery_failed() -> OAuth2Error {
    OAuth2Error::Discovery("OIDC provider discovery failed".to_string())
}

/// OIDC discovery for a provider reached through `issuer_url` whose ID tokens
/// carry `public_issuer_url`, the same URL unless configured otherwise.
///
/// `CoreProviderMetadata::discover_async` requires the advertised issuer to
/// equal the URL it fetched from, which fails when the provider advertises its
/// public address, and fetches the keys before the scheme of their URL can be
/// checked. This accepts either configured URL and nothing else, then pins the
/// issuer expected in ID tokens to `public_issuer_url`.
async fn discover(
    issuer_url: &IssuerUrl,
    public_issuer_url: IssuerUrl,
    allow_http: bool,
    http_client: &HttpClient,
) -> Result<CoreProviderMetadata, OAuth2Error> {
    let discovery_url = issuer_url
        .join(".well-known/openid-configuration")
        .map_err(|e| OAuth2Error::Configuration(e.to_string()))?;

    let mut response = http_client
        .get(discovery_url.as_str())
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|_| discovery_failed())?;
    if response.status() != reqwest::StatusCode::OK {
        return Err(discovery_failed());
    }
    let is_json = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|media_type| media_type.trim().eq_ignore_ascii_case("application/json"));
    if !is_json {
        return Err(discovery_failed());
    }
    let body = http_client
        .read_body(&mut response)
        .await
        .map_err(|_| discovery_failed())?;
    let metadata: CoreProviderMetadata =
        serde_json::from_slice(&body).map_err(|_| discovery_failed())?;

    if metadata.issuer() != issuer_url && metadata.issuer() != &public_issuer_url {
        return Err(discovery_failed());
    }

    let endpoints = [
        Some(metadata.authorization_endpoint().url()),
        metadata.token_endpoint().map(|endpoint| endpoint.url()),
        metadata.userinfo_endpoint().map(|endpoint| endpoint.url()),
        Some(metadata.jwks_uri().url()),
    ];
    if !endpoints
        .into_iter()
        .flatten()
        .all(|url| is_secure(url, allow_http))
    {
        return Err(OAuth2Error::Discovery(
            "the provider advertises an endpoint that does not use https".to_string(),
        ));
    }

    let jwks = CoreJsonWebKeySet::fetch_async(metadata.jwks_uri(), http_client)
        .await
        .map_err(|_| discovery_failed())?;

    Ok(metadata.set_jwks(jwks).set_issuer(public_issuer_url))
}

/// Claims of an ID token whose signature was already verified, for the ones
/// `openidconnect` does not model.
fn id_token_payload(id_token: &str) -> Option<HashMap<String, serde_json::Value>> {
    let payload = URL_SAFE_NO_PAD.decode(id_token.split('.').nth(1)?).ok()?;
    serde_json::from_slice(&payload).ok()
}

/// Value of an identifier claim: a non-empty string, or an integer.
fn identifier(value: &serde_json::Value) -> Option<String> {
    match value {
        serde_json::Value::String(s) if !s.is_empty() => Some(s.clone()),
        serde_json::Value::Number(n) if n.is_i64() || n.is_u64() => Some(n.to_string()),
        _ => None,
    }
}

#[derive(Clone)]
enum Flow {
    OAuth2(Arc<ConfiguredBasicClient>),
    Oidc(Arc<OidcProvider>),
}

/// OAuth2 client for handling authorization flows
///
/// Similar to Spring Security's `OAuth2AuthorizedClientService`.
#[derive(Clone)]
pub struct OAuth2Client {
    config: OAuth2Config,
    flow: Flow,
    http_client: HttpClient,
}

impl OAuth2Client {
    /// Create a new OAuth2 client from configuration
    ///
    /// With an [`issuer_uri`](OAuth2Config::issuer_uri), or an OIDC provider
    /// (see [`OAuth2Provider::supports_oidc`]), this performs discovery against
    /// `issuer_uri`, or the provider's well-known issuer when none is
    /// configured. A discovery failure is returned as
    /// [`OAuth2Error::Discovery`]; the client never silently falls back to
    /// plain OAuth2, which would skip ID token and nonce validation. Use
    /// [`new_basic`](Self::new_basic) for a deliberate OAuth2-only client.
    ///
    /// Returns [`OAuth2Error::Configuration`] for a provider URL that is not
    /// HTTPS (unless [`OAuth2Config::dangerous_allow_http`]), a missing
    /// registration id, a reserved
    /// [`authorization_param`](OAuth2Config::authorization_param), or
    /// [`OAuth2Provider::Microsoft`] without the issuer of a tenant.
    pub async fn new(config: OAuth2Config) -> Result<Self, OAuth2Error> {
        if !config.uses_oidc() {
            return Self::new_basic(config);
        }
        config.validate()?;
        let http_client = build_http_client()?;

        let issuer = match (&config.issuer_uri, config.provider.discovery_url()) {
            (Some(issuer_uri), _) => issuer_uri.clone(),
            (None, Some(discovery_url)) => discovery_url
                .trim_end_matches("/.well-known/openid-configuration")
                .to_string(),
            (None, None) => {
                return Err(configuration(
                    "OIDC provider requires issuer_uri for discovery; \
                     use OAuth2Client::new_basic for plain OAuth2",
                ))
            }
        };
        if MICROSOFT_SHARED_ISSUERS.iter().any(|shared| {
            issuer
                .get(..shared.len())
                .is_some_and(|start| start.eq_ignore_ascii_case(shared))
        }) {
            return Err(configuration(
                "Microsoft needs the issuer of your tenant: \
                 .issuer_uri(\"https://login.microsoftonline.com/<tenant id>/v2.0\"); \
                 `common`, `organizations` and `consumers` are not issuers",
            ));
        }
        let provider = OidcProvider::discover(&config, issuer, &http_client).await?;

        Ok(Self {
            config,
            flow: Flow::Oidc(Arc::new(provider)),
            http_client,
        })
    }

    /// Create a new OAuth2 client without OIDC discovery (sync)
    ///
    /// Use this when you don't need OIDC features or want to avoid async initialization.
    ///
    /// There is no ID token then, so a configuration that relies on one
    /// (`issuer_uri`, `public_issuer_uri`, `required_acr_values`,
    /// `max_authentication_age`) is refused with
    /// [`OAuth2Error::Configuration`], along with what [`new`](Self::new)
    /// refuses.
    pub fn new_basic(config: OAuth2Config) -> Result<Self, OAuth2Error> {
        config.validate()?;
        for (set, name) in [
            (config.issuer_uri.is_some(), "issuer_uri"),
            (config.public_issuer_uri.is_some(), "public_issuer_uri"),
            (
                !config.required_acr_values.is_empty(),
                "required_acr_values",
            ),
            (
                config.max_authentication_age.is_some(),
                "max_authentication_age",
            ),
        ] {
            if set {
                return Err(configuration(&format!(
                    "{name} needs OIDC: use OAuth2Client::new with an issuer_uri"
                )));
            }
        }
        let oauth2_client = Self::build_oauth2_client(&config)?;
        let http_client = build_http_client()?;

        Ok(Self {
            config,
            flow: Flow::OAuth2(Arc::new(oauth2_client)),
            http_client,
        })
    }

    /// Build the plain OAuth2 client from the configured endpoints
    fn build_oauth2_client(config: &OAuth2Config) -> Result<ConfiguredBasicClient, OAuth2Error> {
        let auth_url = config
            .authorization_uri
            .as_ref()
            .ok_or_else(|| OAuth2Error::Configuration("Missing authorization URI".to_string()))?;

        let token_url = config
            .token_uri
            .as_ref()
            .ok_or_else(|| OAuth2Error::Configuration("Missing token URI".to_string()))?;

        let client = BasicClient::new(ClientId::new(config.client_id.clone()))
            .set_client_secret(ClientSecret::new(config.client_secret.clone()))
            .set_auth_uri(
                AuthUrl::new(auth_url.clone())
                    .map_err(|e| OAuth2Error::Configuration(e.to_string()))?,
            )
            .set_token_uri(
                TokenUrl::new(token_url.clone())
                    .map_err(|e| OAuth2Error::Configuration(e.to_string()))?,
            )
            .set_redirect_uri(
                RedirectUrl::new(config.redirect_uri.clone())
                    .map_err(|e| OAuth2Error::Configuration(e.to_string()))?,
            );

        Ok(client)
    }

    /// Create an OIDC client with discovery
    async fn create_oidc_client(
        config: &OAuth2Config,
        issuer_uri: &str,
        http_client: &HttpClient,
    ) -> Result<DiscoveredCoreClient, OAuth2Error> {
        let issuer_url = IssuerUrl::new(issuer_uri.to_string())
            .map_err(|e| OAuth2Error::Configuration(e.to_string()))?;

        let public_issuer_url = match &config.public_issuer_uri {
            None => issuer_url.clone(),
            Some(public_issuer_uri) => IssuerUrl::new(public_issuer_uri.clone())
                .map_err(|e| OAuth2Error::Configuration(e.to_string()))?,
        };
        let provider_metadata = discover(
            &issuer_url,
            public_issuer_url,
            config.allow_http,
            http_client,
        )
        .await?;

        // Build OIDC client
        let client = CoreClient::from_provider_metadata(
            provider_metadata,
            OidcClientId::new(config.client_id.clone()),
            Some(OidcClientSecret::new(config.client_secret.clone())),
        )
        .set_redirect_uri(
            OidcRedirectUrl::new(config.redirect_uri.clone())
                .map_err(|e| OAuth2Error::Configuration(e.to_string()))?,
        );

        Ok(client)
    }

    /// Generate an authorization URL for the OAuth2 flow
    ///
    /// Returns (authorization_url, state, pkce_verifier, nonce)
    pub fn authorization_url(&self) -> (Url, CsrfToken, Option<PkceCodeVerifier>, Option<Nonce>) {
        match &self.flow {
            Flow::Oidc(provider) => {
                // OIDC flow with nonce
                let oidc_client = provider.client();
                let mut auth_request = oidc_client.authorize_url(
                    CoreAuthenticationFlow::AuthorizationCode,
                    CsrfToken::new_random,
                    Nonce::new_random,
                );

                // Add scopes; `openid` is already in the request
                for scope in self.config.scopes.iter().filter(|s| *s != "openid") {
                    auth_request = auth_request.add_scope(openidconnect::Scope::new(scope.clone()));
                }

                for (name, value) in &self.config.authorization_params {
                    auth_request = auth_request.add_extra_param(name.as_str(), value.as_str());
                }
                if !self.config.authorization_params.contains_key("acr_values") {
                    for acr in &self.config.required_acr_values {
                        auth_request = auth_request
                            .add_auth_context_value(AuthenticationContextClass::new(acr.clone()));
                    }
                }
                if let Some(max_age) = self.config.max_authentication_age {
                    auth_request = auth_request.set_max_age(max_age);
                }

                // Add PKCE if enabled
                let pkce_verifier = if self.config.use_pkce {
                    let (pkce_challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();
                    auth_request = auth_request.set_pkce_challenge(pkce_challenge);
                    Some(pkce_verifier)
                } else {
                    None
                };

                let (url, state, nonce) = auth_request.url();
                (url, state, pkce_verifier, Some(nonce))
            }
            Flow::OAuth2(oauth2_client) => {
                // Standard OAuth2 flow
                let mut auth_request = oauth2_client.authorize_url(CsrfToken::new_random);

                // Add scopes
                for scope in &self.config.scopes {
                    auth_request = auth_request.add_scope(Scope::new(scope.clone()));
                }

                for (name, value) in &self.config.authorization_params {
                    auth_request = auth_request.add_extra_param(name.as_str(), value.as_str());
                }

                // Add PKCE if enabled
                let pkce_verifier = if self.config.use_pkce {
                    let (pkce_challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();
                    auth_request = auth_request.set_pkce_challenge(pkce_challenge);
                    Some(pkce_verifier)
                } else {
                    None
                };

                let (url, state) = auth_request.url();
                (url, state, pkce_verifier, None)
            }
        }
    }

    /// Exchange authorization code for tokens
    ///
    /// With PKCE enabled (the default), `pkce_verifier` must be the verifier
    /// that [`authorization_url`](Self::authorization_url) returned for this
    /// login. Without it the exchange is refused with
    /// [`OAuth2Error::TokenExchange`] and nothing is sent to the provider.
    ///
    /// On the OIDC path the `nonce` generated by
    /// [`authorization_url`](Self::authorization_url) is mandatory: without it
    /// the ID token cannot be bound to this login and
    /// [`OAuth2Error::InvalidNonce`] is returned.
    ///
    /// When the ID token has an `at_hash`, it must be the one of the access
    /// token received with it.
    ///
    /// An ID token signed by a key the client does not know makes it read the
    /// keys of the provider again, at most every 30 seconds, and check the
    /// same token once more: the code is sent only once.
    /// [`OAuth2Error::Discovery`] is returned when the keys could not be read.
    pub async fn exchange_code(
        &self,
        code: &str,
        pkce_verifier: Option<PkceCodeVerifier>,
        nonce: Option<&Nonce>,
    ) -> Result<(OAuth2User, Option<OidcUser>), OAuth2Error> {
        let result = self.exchange(code, pkce_verifier, nonce).await;
        match &result {
            Ok((user, _)) => Report::new(Event::AuthenticationSuccess)
                .credential(credential::OAUTH2_CALLBACK)
                .user(&user.username())
                .emit(),
            Err(error) => error.report().emit(),
        }
        result
    }

    async fn exchange(
        &self,
        code: &str,
        pkce_verifier: Option<PkceCodeVerifier>,
        nonce: Option<&Nonce>,
    ) -> Result<(OAuth2User, Option<OidcUser>), OAuth2Error> {
        // The authorization request carried a challenge. Sending the code
        // without its verifier fails at a provider that checks it, and at
        // one that does not it completes a login that lost its protection
        // against an injected authorization code.
        if self.config.use_pkce && pkce_verifier.is_none() {
            return Err(OAuth2Error::TokenExchange(
                PKCE_VERIFIER_REQUIRED.to_string(),
            ));
        }

        match &self.flow {
            Flow::Oidc(provider) => {
                // Checked before the network round trip so a missing nonce never
                // spends a single-use authorization code.
                let nonce = nonce.ok_or_else(|| {
                    OAuth2Error::InvalidNonce("nonce is required for OIDC logins".to_string())
                })?;

                // Discovery metadata may omit the token endpoint; that is a
                // provider configuration problem, not a failed request.
                let oidc_client = provider.client();
                let mut token_request = oidc_client
                    .exchange_code(AuthorizationCode::new(code.to_string()))
                    .map_err(|_| {
                        OAuth2Error::Configuration(
                            "provider metadata has no token endpoint".to_string(),
                        )
                    })?;

                if let Some(verifier) = pkce_verifier {
                    token_request = token_request.set_pkce_verifier(verifier);
                }

                let token_response = token_request
                    .request_async(&self.http_client)
                    .await
                    .map_err(|_| {
                        OAuth2Error::TokenExchange("token endpoint request failed".to_string())
                    })?;

                let id_token = token_response
                    .id_token()
                    .ok_or_else(|| OAuth2Error::TokenValidation("Missing ID token".to_string()))?;

                let claims = provider
                    .verify(
                        &self.config,
                        &self.http_client,
                        id_token,
                        nonce,
                        token_response.access_token(),
                    )
                    .await?;

                let subject = claims.subject().as_str().to_string();
                let issuer = claims.issuer().as_str().to_string();
                let exp = claims.expiration().timestamp();
                let iat = claims.issue_time().timestamp();
                let auth_time = claims.auth_time().map(|time| time.timestamp());
                let acr = claims
                    .auth_context_ref()
                    .map(|acr| acr.as_str().to_string());
                let amr = claims
                    .auth_method_refs()
                    .map(|methods| methods.iter().map(|m| m.as_str().to_string()).collect())
                    .unwrap_or_default();
                self.check_authentication(acr.as_deref(), auth_time)?;

                let mut oauth2_user = self.new_user(subject.clone());
                oauth2_user.issuer = Some(issuer.clone());
                if self.config.username_attribute != "sub" {
                    let username_subject = id_token_payload(&id_token.to_string())
                        .and_then(|claims| {
                            claims
                                .get(&self.config.username_attribute)
                                .and_then(identifier)
                        })
                        .ok_or_else(|| {
                            OAuth2Error::TokenValidation(
                                "the ID token has no usable username_attribute claim".to_string(),
                            )
                        })?;
                    oauth2_user.username_subject = Some(username_subject);
                }
                oauth2_user.access_token = Some(token_response.access_token().secret().clone());
                oauth2_user.refresh_token =
                    token_response.refresh_token().map(|t| t.secret().clone());
                oauth2_user.email = claims.email().map(|e| e.as_str().to_string());
                oauth2_user.email_verified = claims.email_verified();

                // Build OidcUser with basic claims
                let oidc_user = OidcUser {
                    oauth2_user: oauth2_user.clone(),
                    id_token_claims: Some(IdTokenClaims {
                        iss: issuer,
                        sub: subject,
                        aud: vec![self.config.client_id.clone()],
                        exp,
                        iat,
                        auth_time,
                        acr,
                        amr,
                        nonce: claims.nonce().map(|nonce| nonce.secret().clone()),
                        at_hash: claims.access_token_hash().map(|hash| hash.to_string()),
                    }),
                    id_token: Some(id_token.to_string()),
                };

                Ok((oauth2_user, Some(oidc_user)))
            }
            Flow::OAuth2(oauth2_client) => {
                // Standard OAuth2 token exchange
                let mut token_request =
                    oauth2_client.exchange_code(AuthorizationCode::new(code.to_string()));

                if let Some(verifier) = pkce_verifier {
                    token_request = token_request.set_pkce_verifier(verifier);
                }

                let token_response = token_request
                    .request_async(&self.http_client)
                    .await
                    .map_err(|_| {
                        OAuth2Error::TokenExchange("token endpoint request failed".to_string())
                    })?;

                let mut oauth2_user = self
                    .fetch_user_info(token_response.access_token().secret())
                    .await?;

                oauth2_user.access_token = Some(token_response.access_token().secret().clone());
                oauth2_user.refresh_token =
                    token_response.refresh_token().map(|t| t.secret().clone());

                Ok((oauth2_user, None))
            }
        }
    }

    /// Checks the claims about the authentication itself, once the ID token
    /// is verified. A provider may ignore `acr_values` and `max_age`, so what
    /// was asked for proves nothing.
    fn check_authentication(
        &self,
        acr: Option<&str>,
        auth_time: Option<i64>,
    ) -> Result<(), OAuth2Error> {
        let accepted = &self.config.required_acr_values;
        if !accepted.is_empty() && !acr.is_some_and(|acr| accepted.iter().any(|a| a == acr)) {
            return Err(OAuth2Error::TokenValidation(
                "the ID token has no accepted acr value".to_string(),
            ));
        }

        if let Some(max_age) = self.config.max_authentication_age {
            let auth_time = auth_time.ok_or_else(|| {
                OAuth2Error::TokenValidation("the ID token has no auth_time".to_string())
            })?;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .ok()
                .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
                .ok_or_else(|| {
                    OAuth2Error::TokenValidation("the system clock is not usable".to_string())
                })?;
            let max_age = i64::try_from(max_age.as_secs()).unwrap_or(i64::MAX);
            let age = now.saturating_sub(auth_time);
            if age < -AUTH_TIME_LEEWAY_SECS || age > max_age.saturating_add(AUTH_TIME_LEEWAY_SECS) {
                return Err(OAuth2Error::TokenValidation(
                    "the authentication at the provider is too old, or dated in the future"
                        .to_string(),
                ));
            }
        }
        Ok(())
    }

    /// Copies the options that decide the principal name.
    fn new_user(&self, sub: String) -> OAuth2User {
        let mut user = OAuth2User::new(sub, &self.config.registration_id);
        user.use_email_as_username = self.config.use_email_as_username;
        user.use_bare_subject_as_username = self.config.use_bare_subject_as_username;
        user
    }

    /// Fetch user info from the provider's userinfo endpoint
    async fn fetch_user_info(&self, access_token: &str) -> Result<OAuth2User, OAuth2Error> {
        let userinfo_url = self
            .config
            .userinfo_uri
            .as_ref()
            .ok_or_else(|| OAuth2Error::UserInfo("Missing userinfo URI".to_string()))?;

        let mut response = self
            .http_client
            .get(userinfo_url)
            .bearer_auth(access_token)
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(|_| OAuth2Error::UserInfo("userinfo request failed".to_string()))?;

        if !response.status().is_success() {
            return Err(OAuth2Error::UserInfo(format!(
                "userinfo endpoint returned HTTP {}",
                response.status().as_u16()
            )));
        }

        let body = self
            .http_client
            .read_body(&mut response)
            .await
            .map_err(|_| OAuth2Error::UserInfo("userinfo request failed".to_string()))?;
        let attributes: HashMap<String, serde_json::Value> = serde_json::from_slice(&body)
            .map_err(|_| {
                OAuth2Error::UserInfo("userinfo response is not valid JSON".to_string())
            })?;

        let sub = self.extract_user_id(&attributes)?;
        let mut user = self.new_user(sub);
        user.access_token = Some(access_token.to_string());
        user.attributes = attributes.clone();

        user.name = attributes
            .get("name")
            .and_then(|v| v.as_str())
            .map(String::from);
        user.email = attributes
            .get("email")
            .and_then(|v| v.as_str())
            .map(String::from);
        user.email_verified = attributes
            .get("email_verified")
            .or_else(|| attributes.get("verified_email"))
            .and_then(|v| v.as_bool());
        user.picture = attributes
            .get("picture")
            .or_else(|| attributes.get("avatar_url"))
            .and_then(|v| v.as_str())
            .map(String::from);

        Ok(user)
    }

    /// Extract the user's identifier from the userinfo response
    fn extract_user_id(
        &self,
        attributes: &HashMap<String, serde_json::Value>,
    ) -> Result<String, OAuth2Error> {
        // `login` is left out: users can change it, and someone else can then
        // take the old one.
        let id_fields = match self.config.username_attribute.as_str() {
            "sub" => &["sub", "id", "user_id"][..],
            attribute => &[attribute][..],
        };

        // The first field present decides: falling through to another one
        // when its value is unusable could give the user a second identity.
        id_fields
            .iter()
            .find_map(|field| attributes.get(*field))
            .and_then(identifier)
            .ok_or_else(|| {
                OAuth2Error::UserInfo("userinfo response has no usable user identifier".to_string())
            })
    }

    /// Get the configuration
    pub fn config(&self) -> &OAuth2Config {
        &self.config
    }

    /// Check if OIDC is available
    pub fn has_oidc(&self) -> bool {
        matches!(self.flow, Flow::Oidc(_))
    }
}

/// Repository for multiple OAuth2 client registrations
///
/// Similar to Spring Security's `ClientRegistrationRepository`.
#[derive(Clone, Default)]
pub struct OAuth2ClientRepository {
    clients: HashMap<String, OAuth2Client>,
}

impl OAuth2ClientRepository {
    /// Create a new empty repository
    pub fn new() -> Self {
        Self {
            clients: HashMap::new(),
        }
    }

    /// Add a client registration. It replaces the one with the same
    /// registration id.
    pub fn add_client(&mut self, client: OAuth2Client) {
        self.clients
            .insert(client.config.registration_id.clone(), client);
    }

    /// Get a client by registration ID
    pub fn get_client(&self, registration_id: &str) -> Option<&OAuth2Client> {
        self.clients.get(registration_id)
    }

    /// Get all registration IDs
    pub fn registration_ids(&self) -> Vec<&String> {
        self.clients.keys().collect()
    }

    /// Build a repository from multiple configurations
    ///
    /// Two configurations with the same registration id are refused with
    /// [`OAuth2Error::Configuration`].
    pub async fn from_configs(configs: Vec<OAuth2Config>) -> Result<Self, OAuth2Error> {
        let mut ids = HashSet::new();
        if let Some(config) = configs
            .iter()
            .find(|config| !ids.insert(config.registration_id.as_str()))
        {
            return Err(configuration(&format!(
                "two clients have the registration_id `{}`",
                config.registration_id
            )));
        }

        let mut repo = Self::new();
        for config in configs {
            let client = OAuth2Client::new(config).await?;
            repo.add_client(client);
        }
        Ok(repo)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_oauth2_config_builder() {
        let config = OAuth2Config::new("client-id", "secret", "http://localhost/callback")
            .provider(OAuth2Provider::Google)
            .add_scope("custom_scope");

        assert_eq!(config.client_id, "client-id");
        assert_eq!(config.provider, OAuth2Provider::Google);
        assert!(config.scopes.contains(&"openid".to_string()));
        assert!(config.scopes.contains(&"email".to_string()));
        assert!(config.scopes.contains(&"custom_scope".to_string()));
        assert!(config.use_pkce);
    }

    #[test]
    fn pkce_stays_enabled_for_every_provider() {
        for provider in [
            OAuth2Provider::Google,
            OAuth2Provider::GitHub,
            OAuth2Provider::Microsoft,
            OAuth2Provider::Facebook,
            OAuth2Provider::Apple,
            OAuth2Provider::Okta,
            OAuth2Provider::Auth0,
            OAuth2Provider::Keycloak,
            OAuth2Provider::Custom,
        ] {
            let config = OAuth2Config::new("client-id", "secret", "http://localhost/callback")
                .provider(provider);
            assert!(config.use_pkce, "PKCE disabled for {provider:?}");
        }
    }

    #[test]
    fn provider_does_not_override_an_explicit_pkce_setting() {
        let enabled_first = OAuth2Config::new("client-id", "secret", "http://localhost/callback")
            .use_pkce(true)
            .provider(OAuth2Provider::GitHub);
        assert!(enabled_first.use_pkce);

        let disabled_first = OAuth2Config::new("client-id", "secret", "http://localhost/callback")
            .use_pkce(false)
            .provider(OAuth2Provider::Google);
        assert!(!disabled_first.use_pkce);

        let disabled_last = OAuth2Config::new("client-id", "secret", "http://localhost/callback")
            .provider(OAuth2Provider::GitHub)
            .use_pkce(false);
        assert!(!disabled_last.use_pkce);
    }

    #[test]
    fn github_authorization_url_carries_a_pkce_challenge() {
        let config = OAuth2Config::new("client-id", "secret", "http://localhost/callback")
            .provider(OAuth2Provider::GitHub);
        let client = OAuth2Client::new_basic(config).unwrap();

        let (url, _state, verifier, _nonce) = client.authorization_url();
        assert!(verifier.is_some());
        let query: HashMap<_, _> = url.query_pairs().into_owned().collect();
        assert!(query.contains_key("code_challenge"));
        assert_eq!(
            query.get("code_challenge_method").map(String::as_str),
            Some("S256")
        );
    }

    #[test]
    fn test_oauth2_provider_endpoints() {
        assert!(OAuth2Provider::Google.auth_url().is_some());
        assert!(OAuth2Provider::Google.token_url().is_some());
        assert!(OAuth2Provider::Google.userinfo_url().is_some());
        assert!(OAuth2Provider::Google.supports_oidc());

        assert!(OAuth2Provider::GitHub.auth_url().is_some());
        assert!(!OAuth2Provider::GitHub.supports_oidc());
    }

    #[test]
    fn test_oauth2_user() {
        let mut user = OAuth2User::new("user123", "google");
        user.email = Some("user@example.com".to_string());
        user.name = Some("Test User".to_string());

        assert_eq!(user.username(), "google|user123");

        let auth_user = user.to_user();
        assert_eq!(auth_user.get_username(), "google|user123");
        assert!(auth_user.has_authority("OAUTH2_USER_GOOGLE"));
        assert!(auth_user.get_roles().contains(&"USER".to_string()));
        assert_eq!(auth_user.get_password(), "{null}");
    }

    #[test]
    fn email_is_username_only_when_verified_and_opted_in() {
        let mut user = OAuth2User::new("user123", "google");
        user.email = Some("user@example.com".to_string());

        user.use_email_as_username = true;
        assert_eq!(user.username(), "google|user123", "missing email_verified");

        user.email_verified = Some(false);
        assert_eq!(user.username(), "google|user123", "unverified email");

        user.email_verified = Some(true);
        assert_eq!(user.username(), "user@example.com");

        user.use_email_as_username = false;
        assert_eq!(
            user.username(),
            "google|user123",
            "verified but not opted in"
        );
    }

    #[test]
    fn two_providers_never_share_a_principal_name() {
        let github = OAuth2User::new("12345", "github");
        let corporate = OAuth2User::new("12345", "corporate-idp");

        assert_eq!(github.username(), "github|12345");
        assert_ne!(github.username(), corporate.username());
        assert_ne!(
            github.to_user().get_username(),
            corporate.to_user().get_username()
        );
    }

    #[test]
    fn bare_subject_is_an_explicit_choice() {
        let mut user = OAuth2User::new("12345", "github");
        user.use_bare_subject_as_username = true;
        assert_eq!(user.username(), "12345");

        user.username_subject = Some("67890".to_string());
        assert_eq!(user.username(), "67890");
        user.use_bare_subject_as_username = false;
        assert_eq!(user.username(), "github|67890");
    }

    /// Attributes come from the provider: none of them may take the place of
    /// a field that says who the user is.
    #[test]
    fn a_stored_user_keeps_its_identity_whatever_its_attributes() {
        let mut user = OAuth2User::new("12345", "github");
        user.name = Some("Alice".to_string());
        for name in [
            "sub",
            "name",
            "registration_id",
            "issuer",
            "username_subject",
            "use_bare_subject_as_username",
        ] {
            user.attributes.insert(name.to_string(), "forged".into());
        }
        let oidc = OidcUser {
            oauth2_user: user.clone(),
            id_token_claims: None,
            id_token: None,
        };

        let stored = serde_json::to_string(&user).unwrap();
        let restored: OAuth2User = serde_json::from_str(&stored).unwrap();
        assert_eq!(restored.username(), "github|12345");
        assert_eq!(restored.attributes, user.attributes);

        let stored = serde_json::to_value(&oidc).unwrap();
        let restored: OidcUser = serde_json::from_value(stored).unwrap();
        assert_eq!(restored.oauth2_user.username(), "github|12345");
        assert_eq!(restored.oauth2_user.issuer, None);
    }

    #[test]
    fn authorization_request_state_debug_redacts_secrets() {
        let state = AuthorizationRequestState {
            state: "state-value".to_string(),
            pkce_verifier: Some("verifier-value".to_string()),
            nonce: Some("nonce-value".to_string()),
            redirect_uri: Some("/account".to_string()),
            registration_id: "google".to_string(),
            created_at: 1,
        };
        let debug = format!("{state:?}");
        for secret in ["state-value", "verifier-value", "nonce-value"] {
            assert!(!debug.contains(secret), "{debug}");
        }
        assert!(debug.contains("google") && debug.contains("/account"));
    }

    #[test]
    fn id_token_claims_debug_redacts_the_nonce() {
        let claims = IdTokenClaims {
            iss: "https://issuer.example".to_string(),
            sub: "12345".to_string(),
            aud: vec!["client-id".to_string()],
            exp: 2,
            iat: 1,
            auth_time: None,
            acr: Some("silver".to_string()),
            amr: vec!["otp".to_string()],
            nonce: Some("nonce-value".to_string()),
            at_hash: Some("hash-value".to_string()),
        };
        let user = OidcUser {
            oauth2_user: OAuth2User::new("12345", "corporate"),
            id_token_claims: Some(claims.clone()),
            id_token: None,
        };
        for debug in [format!("{claims:?}"), format!("{user:?}")] {
            assert!(!debug.contains("nonce-value"), "{debug}");
            for shown in ["issuer.example", "client-id", "silver", "otp", "hash-value"] {
                assert!(debug.contains(shown), "{debug}");
            }
        }
    }

    fn github() -> OAuth2Config {
        OAuth2Config::new("client-id", "secret", "http://localhost/callback")
            .provider(OAuth2Provider::GitHub)
    }

    #[track_caller]
    fn assert_refused(config: OAuth2Config, expected: &str) {
        match OAuth2Client::new_basic(config).err() {
            Some(OAuth2Error::Configuration(message)) => {
                assert!(message.contains(expected), "{message}")
            }
            other => panic!("expected a configuration error on {expected}, got {other:?}"),
        }
    }

    #[test]
    fn registration_id_is_required_and_cannot_be_ambiguous() {
        let custom = || {
            OAuth2Config::new("client-id", "secret", "http://localhost/callback")
                .provider(OAuth2Provider::Custom)
                .authorization_uri("https://idp.example.com/auth")
                .token_uri("https://idp.example.com/token")
        };
        assert_refused(custom(), "registration_id is required");
        assert_refused(custom().registration_id("a|b"), "registration_id");
        assert!(OAuth2Client::new_basic(custom().registration_id("corporate")).is_ok());
    }

    #[test]
    fn provider_urls_must_use_https() {
        type Setter = fn(OAuth2Config, String) -> OAuth2Config;
        let setters: [(&str, Setter); 5] = [
            ("the authorization URI", |c, u| c.authorization_uri(u)),
            ("the token URI", |c, u| c.token_uri(u)),
            ("the userinfo URI", |c, u| c.userinfo_uri(u)),
            ("the issuer URI", |c, u| c.issuer_uri(u)),
            ("the public issuer URI", |c, u| c.public_issuer_uri(u)),
        ];
        for (name, set) in setters {
            // No exception for a loopback address, as in the resource server.
            for uri in ["http://idp.example.com/x", "http://localhost/x"] {
                let expected = format!("{name} must use https");
                assert_refused(set(github(), uri.to_string()), &expected);
                assert!(set(github(), uri.to_string())
                    .dangerous_allow_http()
                    .validate()
                    .is_ok());
            }
            // The opt-out allows http, nothing else.
            assert_refused(
                set(github(), "ftp://idp.example.com/x".to_string()).dangerous_allow_http(),
                "must use https",
            );
            assert_refused(set(github(), "not a url".to_string()), "invalid");
        }
    }

    #[tokio::test]
    async fn oidc_client_refuses_an_http_issuer_before_any_request() {
        let (addr, hit, _server) = spawn_redirect_target();
        let config = OAuth2Config::new("client-id", "secret", "http://localhost/callback")
            .provider(OAuth2Provider::Keycloak)
            .issuer_uri(format!("http://{addr}/realms/demo"));

        assert_eq!(
            OAuth2Client::new(config).await.err(),
            Some(configuration("the issuer URI must use https"))
        );
        assert!(!hit.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[test]
    fn authorization_params_reach_the_url() {
        let config = github()
            .authorization_param("prompt", "select_account")
            .authorization_param("login", "octo cat&x=1");
        let client = OAuth2Client::new_basic(config).unwrap();

        let query: HashMap<_, _> = client
            .authorization_url()
            .0
            .query_pairs()
            .into_owned()
            .collect();
        assert_eq!(query["prompt"], "select_account");
        assert_eq!(query["login"], "octo cat&x=1");
        assert_eq!(query["client_id"], "client-id");
    }

    #[test]
    fn authorization_params_controlled_by_the_client_are_refused() {
        for name in RESERVED_AUTHORIZATION_PARAMS {
            assert_refused(github().authorization_param(name, "x"), name);
        }
        assert_refused(
            github().authorization_param("Redirect_URI", "https://attacker.example.com"),
            "Redirect_URI",
        );
        assert_refused(
            github().authorization_param("max_age", "0"),
            "max_authentication_age",
        );
    }

    #[test]
    fn basic_client_refuses_options_that_need_an_id_token() {
        assert_refused(github().issuer_uri("https://idp.example.com"), "issuer_uri");
        assert_refused(
            github().public_issuer_uri("https://idp.example.com"),
            "public_issuer_uri",
        );
        assert_refused(github().required_acr_values(["mfa"]), "required_acr_values");
        assert_refused(
            github().max_authentication_age(Duration::from_secs(60)),
            "max_authentication_age",
        );
    }

    #[test]
    fn email_and_empty_username_attributes_are_refused() {
        assert_refused(
            github().username_attribute("email"),
            "use_email_as_username",
        );
        assert_refused(github().username_attribute(""), "username_attribute");
    }

    #[test]
    fn user_id_comes_from_a_stable_attribute() {
        let id = |config: OAuth2Config, body: serde_json::Value| {
            let client = OAuth2Client::new_basic(config).unwrap();
            client.extract_user_id(&serde_json::from_value(body).unwrap())
        };
        use serde_json::json;

        assert_eq!(
            id(github(), json!({"id": 42, "login": "alice"})).unwrap(),
            "42"
        );
        assert_eq!(
            id(github(), json!({"id": u64::MAX, "user_id": "other"})).unwrap(),
            u64::MAX.to_string()
        );
        for body in [
            json!({"login": "alice"}),
            json!({"id": null, "user_id": "other"}),
            json!({"sub": "", "id": "other"}),
            json!({"id": 1.5}),
        ] {
            assert!(
                matches!(id(github(), body.clone()), Err(OAuth2Error::UserInfo(_))),
                "{body}"
            );
        }

        let by_node = || github().username_attribute("node_id");
        assert_eq!(
            id(by_node(), json!({"id": 42, "node_id": "MDQ6"})).unwrap(),
            "MDQ6"
        );
        assert!(id(by_node(), json!({"id": 42})).is_err());
    }

    #[tokio::test]
    async fn repository_refuses_two_clients_with_one_registration_id() {
        let error = OAuth2ClientRepository::from_configs(vec![github(), github()])
            .await
            .err();
        assert!(matches!(error, Some(OAuth2Error::Configuration(_))));

        let repository = OAuth2ClientRepository::from_configs(vec![
            github(),
            github().registration_id("github-enterprise"),
        ])
        .await
        .unwrap();
        assert_eq!(repository.registration_ids().len(), 2);
    }

    #[test]
    fn debug_output_redacts_secrets() {
        let config = OAuth2Config::new("client-id", "hunter2-client-secret", "http://x/cb");
        let debug = format!("{:?}", config);
        assert!(debug.contains("client-id"));
        assert!(!debug.contains("hunter2-client-secret"));

        let mut user = OAuth2User::new("user123", "google");
        user.access_token = Some("ya29.access-token".to_string());
        user.refresh_token = Some("1//refresh-token".to_string());
        let oidc = OidcUser {
            oauth2_user: user,
            id_token_claims: None,
            id_token: Some("eyJ.id-token".to_string()),
        };
        let debug = format!("{:?}", oidc);
        assert!(debug.contains("user123"));
        assert!(!debug.contains("ya29.access-token"));
        assert!(!debug.contains("1//refresh-token"));
        assert!(!debug.contains("eyJ.id-token"));
    }

    #[test]
    fn validate_state_requires_both_sides() {
        assert!(validate_state(Some("abc"), Some("abc")));
        assert!(!validate_state(Some("abc"), Some("abd")));
        assert!(!validate_state(None, None));
        assert!(!validate_state(Some("abc"), None));
        assert!(!validate_state(None, Some("abc")));
    }

    #[test]
    fn generated_state_is_random() {
        let a = generate_state();
        let b = generate_state();
        assert!(!a.is_empty());
        assert_ne!(a, b);
    }

    #[tokio::test]
    async fn oidc_provider_without_issuer_is_a_configuration_error() {
        let config = OAuth2Config::new("client-id", "secret", "http://localhost/callback")
            .provider(OAuth2Provider::Keycloak)
            .authorization_uri("http://localhost:8180/auth")
            .token_uri("http://localhost:8180/token")
            .dangerous_allow_http();

        assert!(matches!(
            OAuth2Client::new(config).await,
            Err(OAuth2Error::Configuration(_))
        ));
    }

    #[tokio::test]
    async fn microsoft_needs_the_issuer_of_a_tenant() {
        let config = OAuth2Config::new("client-id", "secret", "http://localhost/callback")
            .provider(OAuth2Provider::Microsoft);
        let shared = ["common", "organizations", "consumers"].map(|tenant| {
            let issuer = format!("https://login.microsoftonline.com/{tenant}/v2.0");
            config.clone().issuer_uri(issuer)
        });
        let other_case = config
            .clone()
            .issuer_uri("https://Login.MicrosoftOnline.com/Common/v2.0");
        for config in shared.into_iter().chain([other_case, config]) {
            // A discovery error would mean that a request was sent.
            match OAuth2Client::new(config).await.err() {
                Some(OAuth2Error::Configuration(message)) => assert!(
                    message.contains(
                        r#".issuer_uri("https://login.microsoftonline.com/<tenant id>/v2.0")"#
                    ),
                    "{message}"
                ),
                other => panic!("expected a configuration error, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn oidc_discovery_failure_is_an_error() {
        let config = OAuth2Config::new("client-id", "secret", "http://localhost/callback")
            .provider(OAuth2Provider::Keycloak)
            .authorization_uri("http://127.0.0.1:9/auth")
            .token_uri("http://127.0.0.1:9/token")
            .issuer_uri("http://127.0.0.1:9/realms/none")
            .dangerous_allow_http();

        let err = OAuth2Client::new(config)
            .await
            .err()
            .expect("discovery must fail");
        assert!(matches!(err, OAuth2Error::Discovery(_)));
        assert!(!err.to_string().contains("127.0.0.1"));
    }

    #[test]
    fn test_provider_default_scopes() {
        let google_scopes = OAuth2Provider::Google.default_scopes();
        assert!(google_scopes.contains(&"openid"));
        assert!(google_scopes.contains(&"email"));

        let github_scopes = OAuth2Provider::GitHub.default_scopes();
        assert!(github_scopes.contains(&"read:user"));
    }

    #[test]
    fn test_oauth2_client_basic() {
        let config = OAuth2Config::new("client-id", "secret", "http://localhost/callback")
            .provider(OAuth2Provider::GitHub);

        let client = OAuth2Client::new_basic(config).unwrap();
        assert!(!client.has_oidc());
    }

    /// Serves one request on a listener that answers like a real endpoint, and
    /// records whether anything reached it.
    fn spawn_redirect_target() -> (
        std::net::SocketAddr,
        std::sync::Arc<std::sync::atomic::AtomicBool>,
        std::thread::JoinHandle<()>,
    ) {
        use std::io::{Read, Write};

        let target = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        target.set_nonblocking(true).unwrap();
        let addr = target.local_addr().unwrap();
        let target_hit = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hit = target_hit.clone();
        let handle = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
            while std::time::Instant::now() < deadline {
                if let Ok((mut stream, _)) = target.accept() {
                    hit.store(true, std::sync::atomic::Ordering::SeqCst);
                    stream.set_nonblocking(false).unwrap();
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf);
                    let body = r#"{"id":"victim","access_token":"t","token_type":"bearer"}"#;
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(response.as_bytes());
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        });
        (addr, target_hit, handle)
    }

    /// Answers one request with a redirect to `target`.
    fn spawn_redirector(
        status: &'static str,
        target: std::net::SocketAddr,
    ) -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
        use std::io::{Read, Write};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let response = format!(
                "HTTP/1.1 {status}\r\nLocation: http://{target}/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            stream.write_all(response.as_bytes()).unwrap();
        });
        (addr, handle)
    }

    #[actix_web::test]
    async fn userinfo_redirect_is_not_followed() {
        let (target_addr, target_hit, target_server) = spawn_redirect_target();
        let (userinfo_addr, server) = spawn_redirector("302 Found", target_addr);

        let config = OAuth2Config::new("client-id", "secret", "http://localhost/callback")
            .provider(OAuth2Provider::GitHub)
            .userinfo_uri(format!("http://{userinfo_addr}/userinfo"))
            .dangerous_allow_http();
        let client = OAuth2Client::new_basic(config).unwrap();

        let result = client.fetch_user_info("access-token").await;
        server.join().unwrap();
        target_server.join().unwrap();

        assert!(matches!(result, Err(OAuth2Error::UserInfo(_))));
        assert!(
            !target_hit.load(std::sync::atomic::Ordering::SeqCst),
            "the access token must not be sent to the redirect target"
        );
    }

    #[actix_web::test]
    async fn token_endpoint_redirect_is_not_followed() {
        // 307 makes a redirect-following client resend the form body, client
        // secret and authorization code included.
        let (target_addr, target_hit, target_server) = spawn_redirect_target();
        let (token_addr, server) = spawn_redirector("307 Temporary Redirect", target_addr);

        let config = OAuth2Config::new("client-id", "secret", "http://localhost/callback")
            .provider(OAuth2Provider::GitHub)
            .token_uri(format!("http://{token_addr}/token"))
            .dangerous_allow_http();
        let client = OAuth2Client::new_basic(config).unwrap();

        let (_, _, verifier, _) = client.authorization_url();
        let result = client.exchange_code("auth-code", verifier, None).await;
        server.join().unwrap();
        target_server.join().unwrap();

        assert!(matches!(result, Err(OAuth2Error::TokenExchange(_))));
        assert!(
            !target_hit.load(std::sync::atomic::Ordering::SeqCst),
            "the client secret must not be sent to the redirect target"
        );
    }

    #[actix_web::test]
    async fn code_exchange_without_the_pkce_verifier_sends_nothing() {
        let (token_addr, token_hit, _token_server) = spawn_redirect_target();
        let config = OAuth2Config::new("client-id", "secret", "http://localhost/callback")
            .provider(OAuth2Provider::GitHub)
            .token_uri(format!("http://{token_addr}/token"))
            .dangerous_allow_http();
        let client = OAuth2Client::new_basic(config).unwrap();

        let result = client.exchange_code("auth-code", None, None).await;

        assert_eq!(
            result.err(),
            Some(OAuth2Error::TokenExchange(
                PKCE_VERIFIER_REQUIRED.to_string()
            ))
        );
        assert!(
            !token_hit.load(std::sync::atomic::Ordering::SeqCst),
            "the authorization code must not be sent without its verifier"
        );
    }

    #[actix_web::test]
    async fn code_exchange_needs_no_verifier_once_pkce_is_disabled() {
        let (target_addr, _target_hit, _target_server) = spawn_redirect_target();
        let (token_addr, server) = spawn_redirector("307 Temporary Redirect", target_addr);
        let config = OAuth2Config::new("client-id", "secret", "http://localhost/callback")
            .provider(OAuth2Provider::GitHub)
            .use_pkce(false)
            .token_uri(format!("http://{token_addr}/token"))
            .dangerous_allow_http();
        let client = OAuth2Client::new_basic(config).unwrap();

        let result = client.exchange_code("auth-code", None, None).await;
        // The token endpoint was called: it is its answer that failed.
        server.join().unwrap();

        assert_eq!(
            result.err(),
            Some(OAuth2Error::TokenExchange(
                "token endpoint request failed".to_string()
            ))
        );
    }

    /// Serves an OIDC discovery document advertising `advertised_issuer` (with
    /// `{addr}` replaced by the server address) and an empty JWKS, for
    /// `connections` requests.
    fn spawn_oidc_provider(
        advertised_issuer: &'static str,
        connections: usize,
    ) -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
        spawn_oidc_provider_with(advertised_issuer, connections, "application/json", "certs")
    }

    fn spawn_oidc_provider_with(
        advertised_issuer: &'static str,
        connections: usize,
        discovery_content_type: &'static str,
        jwks_path: &'static str,
    ) -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
        use std::io::{Read, Write};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            for _ in 0..connections {
                let Ok((mut stream, _)) = listener.accept() else {
                    return;
                };
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]);
                let (content_type, body) = if request
                    .starts_with("GET /realms/demo/.well-known/openid-configuration ")
                {
                    let issuer = advertised_issuer.replace("{addr}", &addr.to_string());
                    (
                        discovery_content_type,
                        format!(
                            r#"{{"issuer":"{issuer}","authorization_endpoint":"https://sso.example.com/realms/demo/auth","token_endpoint":"http://{addr}/realms/demo/token","jwks_uri":"http://{addr}/realms/demo/{jwks_path}","response_types_supported":["code"],"subject_types_supported":["public"],"id_token_signing_alg_values_supported":["RS256"]}}"#
                        ),
                    )
                } else if request.starts_with("GET /realms/demo/certs ") {
                    ("application/json", r#"{"keys":[]}"#.to_string())
                } else {
                    ("application/json", String::new())
                };
                let status = if body.is_empty() {
                    "404 Not Found"
                } else {
                    "200 OK"
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes());
            }
        });
        (addr, handle)
    }

    async fn discover(
        addr: std::net::SocketAddr,
        public_issuer: &str,
    ) -> Result<CoreProviderMetadata, OAuth2Error> {
        let issuer_url = IssuerUrl::new(format!("http://{addr}/realms/demo")).unwrap();
        let public_issuer_url = IssuerUrl::new(public_issuer.to_string()).unwrap();
        super::discover(&issuer_url, public_issuer_url, true, &build_http_client()?).await
    }

    #[actix_web::test]
    async fn public_issuer_is_accepted_when_advertised() {
        let (addr, server) = spawn_oidc_provider("https://sso.example.com/realms/demo", 2);

        let metadata = discover(addr, "https://sso.example.com/realms/demo")
            .await
            .unwrap();
        server.join().unwrap();

        assert_eq!(
            metadata.issuer().as_str(),
            "https://sso.example.com/realms/demo"
        );
        assert_eq!(
            metadata.token_endpoint().unwrap().as_str(),
            format!("http://{addr}/realms/demo/token")
        );
    }

    #[actix_web::test]
    async fn id_tokens_must_carry_public_issuer_when_internal_one_is_advertised() {
        let (addr, server) = spawn_oidc_provider("http://{addr}/realms/demo", 2);

        let metadata = discover(addr, "https://sso.example.com/realms/demo")
            .await
            .unwrap();
        server.join().unwrap();

        assert_eq!(
            metadata.issuer().as_str(),
            "https://sso.example.com/realms/demo"
        );
    }

    #[actix_web::test]
    async fn unexpected_advertised_issuer_fails_discovery() {
        let (addr, server) = spawn_oidc_provider("https://attacker.example.com/realms/demo", 1);

        let result = discover(addr, "https://sso.example.com/realms/demo").await;
        server.join().unwrap();

        assert!(matches!(result, Err(OAuth2Error::Discovery(_))));
    }

    #[actix_web::test]
    async fn public_issuer_does_not_relax_discovery_when_unset() {
        let (addr, server) = spawn_oidc_provider("https://sso.example.com/realms/demo", 1);

        let config = OAuth2Config::new("client-id", "secret", "http://localhost/callback")
            .provider(OAuth2Provider::Keycloak)
            .authorization_uri("https://sso.example.com/realms/demo/auth")
            .token_uri(format!("http://{addr}/realms/demo/token"))
            .issuer_uri(format!("http://{addr}/realms/demo"))
            .dangerous_allow_http();
        let result = OAuth2Client::new(config).await;
        server.join().unwrap();

        assert!(matches!(result, Err(OAuth2Error::Discovery(_))));
    }

    #[actix_web::test]
    async fn client_builds_with_public_issuer_uri() {
        let (addr, server) = spawn_oidc_provider("https://sso.example.com/realms/demo", 2);

        let config = OAuth2Config::new("client-id", "secret", "http://localhost/callback")
            .provider(OAuth2Provider::Keycloak)
            .authorization_uri("https://sso.example.com/realms/demo/auth")
            .token_uri(format!("http://{addr}/realms/demo/token"))
            .issuer_uri(format!("http://{addr}/realms/demo"))
            .public_issuer_uri("https://sso.example.com/realms/demo")
            .dangerous_allow_http();
        let client = OAuth2Client::new(config).await;
        server.join().unwrap();

        assert!(client.unwrap().has_oidc());
    }

    #[actix_web::test]
    async fn discovery_error_status_fails_discovery() {
        let (addr, server) = spawn_oidc_provider("https://sso.example.com/realms/demo", 1);

        let issuer_url = IssuerUrl::new(format!("http://{addr}/realms/other")).unwrap();
        let public_issuer_url =
            IssuerUrl::new("https://sso.example.com/realms/other".to_string()).unwrap();
        let result = super::discover(
            &issuer_url,
            public_issuer_url,
            true,
            &build_http_client().unwrap(),
        )
        .await;
        server.join().unwrap();

        assert!(matches!(result, Err(OAuth2Error::Discovery(_))));
    }

    #[actix_web::test]
    async fn discovery_without_json_content_type_fails() {
        let (addr, server) = spawn_oidc_provider_with(
            "https://sso.example.com/realms/demo",
            1,
            "text/html",
            "certs",
        );

        let result = discover(addr, "https://sso.example.com/realms/demo").await;
        server.join().unwrap();

        assert!(matches!(result, Err(OAuth2Error::Discovery(_))));
    }

    #[actix_web::test]
    async fn discovery_content_type_parameters_are_ignored() {
        let (addr, server) = spawn_oidc_provider_with(
            "https://sso.example.com/realms/demo",
            2,
            "application/json; charset=utf-8",
            "certs",
        );

        let result = discover(addr, "https://sso.example.com/realms/demo").await;
        server.join().unwrap();

        assert!(result.is_ok());
    }

    #[actix_web::test]
    async fn jwks_failure_fails_discovery() {
        let (addr, server) = spawn_oidc_provider_with(
            "https://sso.example.com/realms/demo",
            2,
            "application/json",
            "missing-certs",
        );

        let result = discover(addr, "https://sso.example.com/realms/demo").await;
        server.join().unwrap();

        assert!(matches!(result, Err(OAuth2Error::Discovery(_))));
    }

    #[actix_web::test]
    async fn discovery_redirect_is_not_followed() {
        let (target_addr, target_hit, target_server) = spawn_redirect_target();
        let (addr, server) = spawn_redirector("302 Found", target_addr);

        let issuer_url = IssuerUrl::new(format!("http://{addr}/realms/demo")).unwrap();
        let public_issuer_url =
            IssuerUrl::new("https://sso.example.com/realms/demo".to_string()).unwrap();
        let result = super::discover(
            &issuer_url,
            public_issuer_url,
            true,
            &build_http_client().unwrap(),
        )
        .await;
        server.join().unwrap();
        target_server.join().unwrap();

        assert!(matches!(result, Err(OAuth2Error::Discovery(_))));
        assert!(!target_hit.load(std::sync::atomic::Ordering::SeqCst));
    }

    mod provider_limits {
        use super::*;
        use std::io::{Read, Write};
        use std::time::Instant;

        /// Answers each request with `respond(path)`: the headers and body
        /// after the status line, and whether to hold the connection open
        /// instead of ending the response.
        pub(super) fn spawn_provider(
            respond: impl Fn(&str, std::net::SocketAddr) -> (String, bool) + Send + 'static,
        ) -> std::net::SocketAddr {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            std::thread::spawn(move || {
                let mut held = Vec::new();
                while let Ok((mut stream, _)) = listener.accept() {
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let request = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let path = request.split(' ').nth(1).unwrap_or_default();
                    let (response, hold) = respond(path, addr);
                    let _ = stream.write_all(format!("HTTP/1.1 200 OK\r\n{response}").as_bytes());
                    if hold {
                        held.push(stream);
                    }
                }
            });
            addr
        }

        pub(super) fn json(body: &str) -> (String, bool) {
            let headers = "Content-Type: application/json\r\nConnection: close";
            let length = body.len();
            (
                format!("{headers}\r\nContent-Length: {length}\r\n\r\n{body}"),
                false,
            )
        }

        /// `body` followed by spaces, valid JSON all the same, up to `len`
        /// bytes. Sent without a length, so only reading it tells.
        fn padded_json(body: &str, len: usize) -> (String, bool) {
            let headers = "Content-Type: application/json\r\nConnection: close";
            let padding = " ".repeat(len.saturating_sub(body.len()));
            (format!("{headers}\r\n\r\n{body}{padding}"), false)
        }

        fn basic_client(addr: std::net::SocketAddr) -> OAuth2Client {
            let config = OAuth2Config::new("client-id", "secret", "http://localhost/callback")
                .provider(OAuth2Provider::GitHub)
                .token_uri(format!("http://{addr}/token"))
                .userinfo_uri(format!("http://{addr}/userinfo"))
                .dangerous_allow_http();
            OAuth2Client::new_basic(config).unwrap()
        }

        const TOKEN: &str = r#"{"access_token":"t","token_type":"bearer"}"#;
        const USER: &str = r#"{"id":"alice"}"#;

        async fn login(addr: std::net::SocketAddr) -> Result<OAuth2User, OAuth2Error> {
            let client = basic_client(addr);
            let (_, _, verifier, _) = client.authorization_url();
            client
                .exchange_code("auth-code", verifier, None)
                .await
                .map(|(user, _)| user)
        }

        #[actix_web::test]
        async fn token_and_userinfo_responses_are_capped() {
            let at_limit = spawn_provider(|path, _| match path {
                "/token" => padded_json(TOKEN, MAX_RESPONSE_BYTES),
                _ => padded_json(USER, MAX_RESPONSE_BYTES),
            });
            assert_eq!(login(at_limit).await.unwrap().sub, "alice");

            let big_token = spawn_provider(|path, _| match path {
                "/token" => padded_json(TOKEN, MAX_RESPONSE_BYTES + 1),
                _ => json(USER),
            });
            assert!(matches!(
                login(big_token).await,
                Err(OAuth2Error::TokenExchange(_))
            ));

            let big_user = spawn_provider(|path, _| match path {
                "/token" => json(TOKEN),
                _ => padded_json(USER, MAX_RESPONSE_BYTES + 1),
            });
            assert!(matches!(
                login(big_user).await,
                Err(OAuth2Error::UserInfo(_))
            ));
        }

        #[actix_web::test]
        async fn discovery_and_jwks_responses_are_capped() {
            fn metadata(addr: std::net::SocketAddr) -> String {
                format!(
                    r#"{{"issuer":"http://{addr}","authorization_endpoint":"http://{addr}/auth","token_endpoint":"http://{addr}/token","jwks_uri":"http://{addr}/certs","response_types_supported":["code"],"subject_types_supported":["public"],"id_token_signing_alg_values_supported":["RS256"]}}"#
                )
            }
            async fn connect(addr: std::net::SocketAddr, public: bool) -> Option<OAuth2Error> {
                let mut config =
                    OAuth2Config::new("client-id", "secret", "http://localhost/callback")
                        .provider(OAuth2Provider::Keycloak)
                        .authorization_uri(format!("http://{addr}/auth"))
                        .token_uri(format!("http://{addr}/token"))
                        .issuer_uri(format!("http://{addr}"))
                        .dangerous_allow_http();
                if public {
                    config = config.public_issuer_uri("https://sso.example.com");
                }
                OAuth2Client::new(config).await.err()
            }

            for (metadata_len, jwks_len, accepted) in [
                (MAX_RESPONSE_BYTES, MAX_RESPONSE_BYTES, true),
                (MAX_RESPONSE_BYTES + 1, 0, false),
                (0, MAX_RESPONSE_BYTES + 1, false),
            ] {
                let addr = spawn_provider(move |path, addr| match path {
                    "/certs" => padded_json(r#"{"keys":[]}"#, jwks_len),
                    _ => padded_json(&metadata(addr), metadata_len),
                });
                // With and without `public_issuer_uri`: two code paths.
                for public in [false, true] {
                    let error = connect(addr, public).await;
                    if accepted {
                        assert_eq!(error, None);
                    } else {
                        assert!(matches!(error, Some(OAuth2Error::Discovery(_))));
                    }
                }
            }
        }

        #[actix_web::test]
        async fn stalled_response_is_given_up() {
            // One provider sends nothing after the status line, the other
            // stops in the middle of the body.
            for partial in ["", "Content-Length: 1000\r\n\r\n{"] {
                let addr = spawn_provider(move |_, _| (partial.to_string(), true));
                let mut client = basic_client(addr);
                client.http_client =
                    HttpClient::new(Duration::from_millis(300), MAX_RESPONSE_BYTES).unwrap();

                let started = Instant::now();
                let (_, _, verifier, _) = client.authorization_url();
                let result = client.exchange_code("auth-code", verifier, None).await;
                assert!(matches!(result, Err(OAuth2Error::TokenExchange(_))));
                let result = client.fetch_user_info("access-token").await;
                assert!(matches!(result, Err(OAuth2Error::UserInfo(_))));
                assert!(started.elapsed() < Duration::from_secs(5));
            }
        }

        #[test]
        fn clients_are_built_with_the_time_limit() {
            let client = basic_client(([127, 0, 0, 1], 9).into());
            let settings = format!("{:?}", client.http_client);
            assert!(settings.contains("Timeout: 10s"), "{settings}");
        }

        #[test]
        fn login_futures_can_be_spawned() {
            fn assert_send<T: Send>(_: T) {}
            let client = basic_client(([127, 0, 0, 1], 9).into());
            assert_send(client.exchange_code("auth-code", None, None));
            assert_send(OAuth2Client::new(client.config().clone()));
        }
    }

    /// Logins against a provider that signs its ID tokens.
    mod oidc_login {
        use super::provider_limits::{json, spawn_provider};
        use super::*;
        use openidconnect::core::{CoreJwsSigningAlgorithm, CoreRsaPrivateSigningKey};
        use openidconnect::PrivateSigningKey;
        use rsa::pkcs1::EncodeRsaPrivateKey;
        use serde_json::{json as value, Value};
        use std::sync::{Mutex, OnceLock};

        fn signing_key() -> &'static CoreRsaPrivateSigningKey {
            static KEY: OnceLock<CoreRsaPrivateSigningKey> = OnceLock::new();
            KEY.get_or_init(|| {
                let key = rsa::RsaPrivateKey::new(&mut rand::thread_rng(), 2048).unwrap();
                let pem = key.to_pkcs1_pem(Default::default()).unwrap();
                CoreRsaPrivateSigningKey::from_pem(&pem, None).unwrap()
            })
        }

        fn sign(claims: &Value) -> String {
            let encode = |bytes: &[u8]| URL_SAFE_NO_PAD.encode(bytes);
            let input = format!(
                "{}.{}",
                encode(br#"{"alg":"RS256"}"#),
                encode(claims.to_string().as_bytes())
            );
            let signature = signing_key()
                .sign(
                    &CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
                    input.as_bytes(),
                )
                .unwrap();
            format!("{input}.{}", encode(&signature))
        }

        fn now() -> u64 {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs()
        }

        struct Provider {
            addr: std::net::SocketAddr,
            /// Claims added to, or replacing, the default ones.
            claims: Arc<Mutex<Value>>,
        }

        impl Provider {
            fn start() -> Self {
                Self::advertising("http")
            }

            fn advertising(userinfo_scheme: &'static str) -> Self {
                // Made before the server answers: generating the key can take
                // longer than the request timeout of the client.
                signing_key();
                let claims = Arc::new(Mutex::new(value!({})));
                let shared = claims.clone();
                let addr = spawn_provider(move |path, addr| {
                    let issuer = format!("http://{addr}");
                    let body = match path {
                        "/certs" => value!({"keys": [signing_key().as_verification_key()]}),
                        "/token" => {
                            let mut claims = value!({
                                "iss": issuer, "sub": "12345", "aud": "client-id",
                                "iat": now(), "exp": now() + 300,
                            });
                            for (name, value) in shared.lock().unwrap().as_object().unwrap() {
                                claims[name] = value.clone();
                            }
                            value!({
                                "access_token": "t", "token_type": "bearer",
                                "id_token": sign(&claims),
                            })
                        }
                        _ => value!({
                            "issuer": issuer,
                            "authorization_endpoint": format!("{issuer}/auth"),
                            "token_endpoint": format!("{issuer}/token"),
                            "userinfo_endpoint": format!("{userinfo_scheme}://{addr}/userinfo"),
                            "jwks_uri": format!("{issuer}/certs"),
                            "response_types_supported": ["code"],
                            "subject_types_supported": ["public"],
                            "id_token_signing_alg_values_supported": ["RS256"],
                        }),
                    };
                    json(&body.to_string())
                });
                Self { addr, claims }
            }

            /// A custom provider, configured with nothing but its issuer.
            fn config(&self) -> OAuth2Config {
                OAuth2Config::new("client-id", "secret", "http://localhost/callback")
                    .registration_id("corporate")
                    .issuer_uri(format!("http://{}", self.addr))
                    .dangerous_allow_http()
            }

            async fn login(
                &self,
                client: &OAuth2Client,
                claims: Value,
            ) -> Result<OidcUser, OAuth2Error> {
                let (_, _, verifier, nonce) = client.authorization_url();
                let nonce = nonce.expect("an OIDC login has a nonce");
                let mut all = value!({"nonce": nonce.secret()});
                for (name, value) in claims.as_object().unwrap() {
                    all[name] = value.clone();
                }
                *self.claims.lock().unwrap() = all;
                let (user, oidc_user) = client
                    .exchange_code("auth-code", verifier, Some(&nonce))
                    .await?;
                let oidc_user = oidc_user.expect("an OIDC login has an ID token");
                assert_eq!(user.username(), oidc_user.oauth2_user.username());
                Ok(oidc_user)
            }
        }

        fn query(client: &OAuth2Client) -> HashMap<String, String> {
            let (url, ..) = client.authorization_url();
            url.query_pairs().into_owned().collect()
        }

        #[actix_web::test]
        async fn issuer_uri_turns_on_oidc_for_a_custom_provider() {
            let provider = Provider::start();
            let client = OAuth2Client::new(provider.config()).await.unwrap();
            assert!(client.has_oidc());

            let user = provider.login(&client, value!({})).await.unwrap();
            let issuer = format!("http://{}", provider.addr);
            assert_eq!(user.oauth2_user.sub, "12345");
            assert_eq!(user.oauth2_user.registration_id, "corporate");
            assert_eq!(user.oauth2_user.issuer.as_deref(), Some(issuer.as_str()));
            assert_eq!(user.to_user().get_username(), "corporate|12345");

            // The nonce is checked, and required.
            let result = provider.login(&client, value!({"nonce": "other"})).await;
            assert!(matches!(result, Err(OAuth2Error::TokenValidation(_))));
            let (_, _, verifier, _) = client.authorization_url();
            let result = client.exchange_code("auth-code", verifier, None).await;
            assert!(matches!(result, Err(OAuth2Error::InvalidNonce(_))));
        }

        #[actix_web::test]
        async fn id_token_without_a_nonce_is_refused() {
            let provider = Provider::start();
            let client = OAuth2Client::new(provider.config()).await.unwrap();
            for claims in [value!({}), value!({"nonce": null}), value!({"nonce": ""})] {
                *provider.claims.lock().unwrap() = claims.clone();
                let (_, _, verifier, nonce) = client.authorization_url();
                let result = client
                    .exchange_code("auth-code", verifier, nonce.as_ref())
                    .await;
                let refused = matches!(result, Err(OAuth2Error::TokenValidation(_)));
                assert!(refused, "{claims}");
            }
        }

        #[cfg(feature = "audit")]
        #[actix_web::test]
        async fn callbacks_are_reported_without_code_nor_token() {
            use crate::http::security::audit::testing::Captured;

            let captured = Captured::start();
            let provider = Provider::start();
            let client = OAuth2Client::new(provider.config()).await.unwrap();
            let secrets = ["auth-code", "other-nonce", "wrong-state", "\"secret"];

            assert!(!validate_state(Some("right-state"), Some("wrong-state")));
            let (event, _) = captured.only("AUTHENTICATION_FAILURE", "invalid_state", &secrets);
            assert_eq!(event.field("credential"), "oauth2_callback");
            captured.clear();

            let result = provider.login(&client, value!({"nonce": "other-nonce"}));
            assert!(result.await.is_err());
            captured.only("AUTHENTICATION_FAILURE", "invalid_id_token", &secrets);
            captured.clear();

            assert!(client.exchange_code("auth-code", None, None).await.is_err());
            assert_eq!(captured.types(), ["AUTHENTICATION_FAILURE"]);
            captured.assert_without(&secrets);
            captured.clear();

            provider.login(&client, value!({})).await.unwrap();
            let (event, _) = captured.only("AUTHENTICATION_SUCCESS", "", &secrets);
            assert_eq!(event.field("user"), "\"corporate|12345\"");
        }

        #[actix_web::test]
        async fn openid_scope_is_sent_once() {
            let provider = Provider::start();
            for scopes in [vec!["openid", "email"], vec!["email"]] {
                let config = provider.config().scopes(scopes);
                let client = OAuth2Client::new(config).await.unwrap();
                assert_eq!(query(&client)["scope"], "openid email");
            }
        }

        #[actix_web::test]
        async fn issuer_uri_turns_on_oidc_for_a_provider_without_it() {
            let provider = Provider::start();
            let config = provider.config().provider(OAuth2Provider::GitHub);
            let client = OAuth2Client::new(config).await.unwrap();
            assert!(client.has_oidc());
        }

        #[actix_web::test]
        async fn advertised_http_endpoints_need_the_opt_out() {
            for (scheme, allow_http) in [("http", false), ("ftp", true)] {
                let provider = Provider::advertising(scheme);
                let issuer = IssuerUrl::new(format!("http://{}", provider.addr)).unwrap();
                let result = super::super::discover(
                    &issuer,
                    issuer.clone(),
                    allow_http,
                    &build_http_client().unwrap(),
                )
                .await;
                match result.err() {
                    Some(OAuth2Error::Discovery(message)) => {
                        assert!(message.contains("https"), "{message}")
                    }
                    other => panic!("expected a discovery error, got {other:?}"),
                }
            }
        }

        #[actix_web::test]
        async fn authentication_claims_are_exposed() {
            let provider = Provider::start();
            let client = OAuth2Client::new(provider.config()).await.unwrap();

            let claims =
                value!({"acr": "silver", "amr": ["pwd", "otp"], "auth_time": 1_700_000_000});
            let user = provider.login(&client, claims).await.unwrap();
            let claims = user.id_token_claims.unwrap();
            assert_eq!(claims.acr.as_deref(), Some("silver"));
            assert_eq!(claims.amr, ["pwd", "otp"]);
            assert_eq!(claims.auth_time, Some(1_700_000_000));

            let user = provider.login(&client, value!({})).await.unwrap();
            let claims = user.id_token_claims.unwrap();
            assert_eq!((claims.acr, claims.auth_time), (None, None));
            assert!(claims.amr.is_empty());
        }

        #[actix_web::test]
        async fn required_acr_is_requested_and_checked() {
            let provider = Provider::start();
            let config = provider.config().required_acr_values(["gold", "platinum"]);
            let client = OAuth2Client::new(config.clone()).await.unwrap();
            assert_eq!(query(&client)["acr_values"], "gold platinum");

            for acr in ["gold", "platinum"] {
                let result = provider.login(&client, value!({ "acr": acr })).await;
                assert!(result.is_ok(), "{acr}");
            }
            for claims in [
                value!({}),
                value!({"acr": "silver"}),
                value!({"acr": "GOLD"}),
            ] {
                let result = provider.login(&client, claims.clone()).await;
                assert!(
                    matches!(result, Err(OAuth2Error::TokenValidation(_))),
                    "{claims}"
                );
            }

            let config = config.authorization_param("acr_values", "platinum");
            let client = OAuth2Client::new(config).await.unwrap();
            let (url, ..) = client.authorization_url();
            let sent: Vec<_> = url
                .query_pairs()
                .filter(|(name, _)| name == "acr_values")
                .map(|(_, value)| value.into_owned())
                .collect();
            assert_eq!(sent, ["platinum"]);
        }

        #[actix_web::test]
        async fn authentication_age_is_requested_and_checked() {
            let provider = Provider::start();
            let config = provider
                .config()
                .max_authentication_age(Duration::from_secs(600));
            let client = OAuth2Client::new(config).await.unwrap();
            assert_eq!(query(&client)["max_age"], "600");

            for auth_time in [now(), now() - 590] {
                let result = provider
                    .login(&client, value!({ "auth_time": auth_time }))
                    .await;
                assert!(result.is_ok());
            }
            for claims in [
                value!({}),
                value!({"auth_time": now() - 700}),
                value!({"auth_time": now() + 120}),
            ] {
                let result = provider.login(&client, claims.clone()).await;
                assert!(
                    matches!(result, Err(OAuth2Error::TokenValidation(_))),
                    "{claims}"
                );
            }
        }

        #[actix_web::test]
        async fn username_attribute_is_read_from_the_id_token() {
            let provider = Provider::start();
            let config = provider.config().username_attribute("oid");
            let client = OAuth2Client::new(config).await.unwrap();

            let user = provider
                .login(&client, value!({"oid": "0000-abcd"}))
                .await
                .unwrap();
            assert_eq!(user.oauth2_user.username(), "corporate|0000-abcd");
            assert_eq!(user.oauth2_user.sub, "12345");

            for claims in [value!({}), value!({"oid": ""}), value!({"oid": ["a"]})] {
                let result = provider.login(&client, claims.clone()).await;
                assert!(
                    matches!(result, Err(OAuth2Error::TokenValidation(_))),
                    "{claims}"
                );
            }
        }

        #[actix_web::test]
        async fn principal_options_reach_the_user() {
            let provider = Provider::start();
            let claims = value!({"email": "alice@example.com", "email_verified": true});

            let config = provider.config().use_bare_subject_as_username(true);
            let client = OAuth2Client::new(config).await.unwrap();
            let user = provider.login(&client, claims.clone()).await.unwrap();
            assert_eq!(user.oauth2_user.username(), "12345");

            let config = provider.config().use_email_as_username(true);
            let client = OAuth2Client::new(config).await.unwrap();
            let user = provider.login(&client, claims).await.unwrap();
            assert_eq!(user.oauth2_user.username(), "alice@example.com");
        }
    }
}
