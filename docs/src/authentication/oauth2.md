# OAuth2 / OpenID Connect Authentication

OAuth2 and OpenID Connect (OIDC) authentication for social login and enterprise SSO.

## Overview

OAuth2/OIDC authentication is ideal for:
- Social login (Google, GitHub, Facebook, etc.)
- Enterprise SSO (Okta, Auth0, Keycloak, Azure AD)
- Single Sign-On across multiple applications
- Delegated authentication

## Feature Flag

Enable OAuth2 support in your `Cargo.toml`:

```toml
[dependencies]
actix-security = { version = "0.10", features = ["oauth2"] }
```

## Quick Start

### Google OAuth2

```rust
use actix_security::http::security::oauth2::{
    OAuth2Config, OAuth2Provider, OAuth2Client
};

// Configure Google OAuth2
let config = OAuth2Config::new(
    std::env::var("GOOGLE_CLIENT_ID").unwrap(),
    std::env::var("GOOGLE_CLIENT_SECRET").unwrap(),
    "http://localhost:8080/oauth2/callback/google"
)
.provider(OAuth2Provider::Google);

// Create client (async - performs OIDC discovery; a discovery failure is an
// error, the client never silently falls back to plain OAuth2)
let client = OAuth2Client::new(config).await?;

// Generate authorization URL
let (auth_url, state, pkce_verifier, nonce) = client.authorization_url();

// Redirect user to auth_url...
// Store state, pkce_verifier, and nonce in session for callback verification
```

### GitHub OAuth2

```rust
let config = OAuth2Config::new(
    std::env::var("GITHUB_CLIENT_ID").unwrap(),
    std::env::var("GITHUB_CLIENT_SECRET").unwrap(),
    "http://localhost:8080/oauth2/callback/github"
)
.provider(OAuth2Provider::GitHub);

// GitHub doesn't support OIDC, so no discovery needed
let client = OAuth2Client::new_basic(config)?;
```

### Microsoft

Microsoft has one issuer per tenant, so `issuer_uri` is required:

```rust
let config = OAuth2Config::new(
    std::env::var("MICROSOFT_CLIENT_ID").unwrap(),
    std::env::var("MICROSOFT_CLIENT_SECRET").unwrap(),
    "https://app.example.com/oauth2/callback/microsoft"
)
.provider(OAuth2Provider::Microsoft)
.issuer_uri("https://login.microsoftonline.com/<tenant id>/v2.0");
```

Use the tenant id (a GUID), not a domain name: it is what the issuer contains.
Without `issuer_uri`, or with the shared `common`, `organizations` or
`consumers` endpoint, `OAuth2Client::new` returns `OAuth2Error::Configuration`
before it sends anything. The ID tokens of those endpoints carry the tenant of
the user as issuer, and accepting any tenant would let anyone with a Microsoft
account sign in.

## Supported Providers

| Provider | OIDC Support | PKCE by default | Default Scopes |
|----------|--------------|--------------|----------------|
| Google | Yes | Yes | `openid`, `email`, `profile` |
| GitHub | No | Yes | `read:user`, `user:email` |
| Microsoft | Yes | Yes | `openid`, `email`, `profile` |
| Facebook | No | Yes | `email`, `public_profile` |
| Apple | Yes | Yes | `openid`, `email`, `name` |
| Okta | Yes | Yes | `openid`, `email`, `profile` |
| Auth0 | Yes | Yes | `openid`, `email`, `profile` |
| Keycloak | Yes | Yes | `openid`, `email`, `profile` |

### PKCE

PKCE (Proof Key for Code Exchange) with the `S256` method is enabled by default for every provider, and selecting a provider never changes the setting. An authorization server has to ignore request parameters it does not recognize (RFC 6749, section 3.1), so a provider without PKCE support is not affected. Turn it off only for a provider that rejects the `code_challenge` parameter:

```rust
let github = OAuth2Config::new(id, secret, redirect)
    .provider(OAuth2Provider::GitHub);
assert!(github.use_pkce);  // true

let legacy = OAuth2Config::new(id, secret, redirect)
    .provider(OAuth2Provider::Custom)
    .use_pkce(false);
assert!(!legacy.use_pkce);
```

While PKCE is enabled, `exchange_code` needs the verifier that `authorization_url` returned for the login: keep it in the session next to the state and pass it back, as the callback below does. A call without it returns `OAuth2Error::TokenExchange` and sends nothing to the provider.

### Registration ID

The `registration_id` identifies the provider in URLs and callbacks:

```rust
// Automatically set from provider name
let config = OAuth2Config::new(id, secret, redirect)
    .provider(OAuth2Provider::Google);
assert_eq!(config.registration_id, "google");

// Or set explicitly for custom naming
let config = OAuth2Config::new(id, secret, redirect)
    .registration_id("my-google-oauth")
    .provider(OAuth2Provider::Google);
assert_eq!(config.registration_id, "my-google-oauth");
```

It is also the first part of the [principal name](#principal-name), so it cannot be empty or contain `|`, and changing it renames every user of the provider. `OAuth2Provider::Custom` has no default: set one, different for each provider. `OAuth2ClientRepository::from_configs` refuses two configurations with the same ID.

## Configuration Options

```rust
let config = OAuth2Config::new("client-id", "client-secret", "redirect-uri")
    // Use a pre-configured provider
    .provider(OAuth2Provider::Keycloak)

    // OIDC: discovery gives the endpoints and the signing keys
    .issuer_uri("https://auth.example.com/realms/demo")

    // Scopes
    .scopes(vec!["openid", "email", "profile"])
    .add_scope("custom_scope")

    // PKCE (enabled by default, for every provider)
    .use_pkce(true)

    // Claim that gives the subject part of the principal name (default: "sub")
    .username_attribute("sub")

    // Extra parameters of the authorization URL
    .authorization_param("prompt", "consent")

    // What the ID token must say about the authentication
    .required_acr_values(["gold"])
    .max_authentication_age(Duration::from_secs(3600));
```

For a provider without OIDC, set `authorization_uri`, `token_uri` and `userinfo_uri` instead of `issuer_uri`. With OIDC they are not used.

`authorization_param` is refused, when the client is built, for the parameters the client controls: `client_id`, `redirect_uri`, `response_type`, `response_mode`, `scope`, `state`, `nonce`, `code_challenge`, `code_challenge_method`, `request` and `request_uri`. `max_age` is refused too: use `max_authentication_age`, which also checks the answer.

### OIDC providers and discovery

`OAuth2Client::new` uses OIDC when `issuer_uri` is set, whatever the provider,
and for the providers where `supports_oidc()` is true (Google, Microsoft,
Apple, Okta, Auth0, Keycloak). It runs discovery against `issuer_uri`, or the
provider's well-known issuer when none is set (Google and Apple). Logins then need a nonce and a
valid ID token. If discovery fails, `new` returns `OAuth2Error::Discovery`; an
OIDC provider without any issuer returns `OAuth2Error::Configuration`.

Use `OAuth2Client::new_basic` when you deliberately want an OAuth2-only client
without ID token validation. It returns `OAuth2Error::Configuration` when the
configuration relies on an ID token: `issuer_uri`, `public_issuer_uri`,
`required_acr_values` or `max_authentication_age`.

### Requiring a kind of authentication

`required_acr_values` lists the `acr` values you accept, and
`max_authentication_age` limits how long ago the user signed in at the
provider:

```rust
let config = OAuth2Config::new("client-id", "client-secret", "redirect-uri")
    .provider(OAuth2Provider::Keycloak)
    .issuer_uri("https://sso.example.com/realms/demo")
    .required_acr_values(["gold"])
    .max_authentication_age(Duration::from_secs(600));
```

The client sends `acr_values` and `max_age` in the authorization URL, then
checks the ID token, because a provider may ignore the request. A login whose
`acr` is missing or not in the list, or whose `auth_time` is missing or too
old, fails with `OAuth2Error::TokenValidation`. The age is checked with 60
seconds of tolerance. The meaning of an `acr` value is up to the provider. The
three claims are also available as `acr`, `amr` and `auth_time` in
`IdTokenClaims`.

### Internal and public issuer

When the application reaches the provider through a different address than
browsers do, for example Keycloak in Docker Compose, set `issuer_uri` to the
address the application can reach and `public_issuer_uri` to the one in the
`iss` claim of ID tokens:

```rust
let config = OAuth2Config::new("client-id", "client-secret", "redirect-uri")
    .provider(OAuth2Provider::Keycloak)
    .issuer_uri("http://keycloak:8080/realms/demo")
    .public_issuer_uri("https://sso.example.com/realms/demo")
    // http:// inside the Compose network (see "Requests to the provider")
    .dangerous_allow_http();
```

Discovery fetches `http://keycloak:8080/realms/demo/.well-known/openid-configuration`
and accepts a document whose `issuer` is either of the two URLs; any other
issuer fails with `OAuth2Error::Discovery`. ID tokens must then carry
`https://sso.example.com/realms/demo`. The endpoints come from the discovery
document as is, so the provider must advertise an authorization endpoint
browsers can reach and token and JWKS endpoints the application can reach
(Keycloak 25 and later do this with `KC_HOSTNAME` set to the public URL and
`KC_HOSTNAME_BACKCHANNEL_DYNAMIC=true`).

### Requests to the provider

Each discovery, token and userinfo request ends after 10 seconds, the
connection included, and a response over 512 KiB is refused: a provider that
stops answering fails the login instead of holding it. Redirects are not
followed. The user agent is `actix-security/<version>`; GitHub refuses requests
without one.

Every provider URL must use `https://`: the client secret, the authorization
codes and the tokens go through these requests. `OAuth2Client::new` and
`new_basic` return `OAuth2Error::Configuration` for a configured `http://`
URL, and `OAuth2Error::Discovery` for one in the discovery document. There is
no exception for `localhost`. For a provider on the same host or on a private
container network, call `dangerous_allow_http()`; everything above then
crosses that network in clear text. The redirect URI is not concerned.

### Key rotation

`OAuth2Client::new` reads the signing keys of an OIDC provider. The client
reads them again, by running discovery with all its checks:

- when no key it has verifies an ID token. The same token is then checked once
  more, so the user of the first login after a rotation notices nothing;
- at the first login after the keys are 5 minutes old, so that a key the
  provider withdrew stops being accepted.

Two discoveries are at least 30 seconds apart, and concurrent logins share one.
If discovery fails, the keys already read serve until they are one hour old.
After that, or when an ID token needs a key that could not be read,
`exchange_code` returns `OAuth2Error::Discovery` until the provider answers
again. With the `audit` feature, each failure logs a `JWKS_REFRESH_FAILED`
warning. These limits are fixed.

Build the client once, before `HttpServer::new`, and clone it for each worker:
clones share the keys.

## Authorization Code Flow

The handlers below need the `session` and `csrf` features next to `oauth2`.

### Step 1: Start the login

`authorization_url` returns what the callback needs to check that it answers this login. Keep it in the session:

```rust
use actix_security::http::security::oauth2::OAuth2ClientRepository;
use actix_session::Session;
use actix_web::http::header::LOCATION;
use actix_web::{post, web, HttpResponse};
use serde::{Deserialize, Serialize};

const PENDING_LOGIN: &str = "pending_login";

#[derive(Serialize, Deserialize)]
struct PendingLogin {
    provider: String,
    state: String,
    pkce_verifier: Option<String>,
    nonce: Option<String>,
}

#[post("/oauth2/authorize/{provider}")]
async fn authorize(
    provider: web::Path<String>,
    session: Session,
    clients: web::Data<OAuth2ClientRepository>,
) -> HttpResponse {
    let Some(client) = clients.get_client(&provider) else {
        return HttpResponse::NotFound().finish();
    };
    let (url, state, pkce_verifier, nonce) = client.authorization_url();
    let pending = PendingLogin {
        provider: provider.into_inner(),
        state: state.secret().clone(),
        pkce_verifier: pkce_verifier.map(|verifier| verifier.secret().clone()),
        nonce: nonce.map(|nonce| nonce.secret().clone()),
    };
    if session.insert(PENDING_LOGIN, pending).is_err() {
        return HttpResponse::InternalServerError().finish();
    }
    see_other(url.as_str())
}

fn see_other(location: &str) -> HttpResponse {
    HttpResponse::SeeOther()
        .insert_header((LOCATION, location))
        .finish()
}
```

### Step 2: Handle the callback

The callback takes the pending login out of the session before it checks anything, so that it serves once, whatever becomes of it. `SessionAuthenticator::login` then stores the user:

```rust
use std::sync::LazyLock;

use actix_security::http::security::oauth2::{validate_state, Nonce, PkceCodeVerifier};
use actix_security::http::security::{
    SessionAuthenticator, SessionConfig, SessionFixationStrategy,
};
use actix_web::get;

/// Shared by the handlers and the authenticator. `NewSession`: a login starts
/// from an empty session, with a new CSRF token.
static SESSION_CONFIG: LazyLock<SessionConfig> =
    LazyLock::new(|| SessionConfig::new().fixation_strategy(SessionFixationStrategy::NewSession));

#[derive(Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
}

#[get("/oauth2/callback/{provider}")]
async fn callback(
    provider: web::Path<String>,
    query: web::Query<CallbackQuery>,
    session: Session,
    clients: web::Data<OAuth2ClientRepository>,
) -> HttpResponse {
    let pending = session
        .remove_as::<PendingLogin>(PENDING_LOGIN)
        .and_then(Result::ok)
        // The code of one provider must not be sent to another.
        .filter(|pending| pending.provider == *provider);
    let expected_state = pending.as_ref().map(|pending| pending.state.as_str());
    if !validate_state(expected_state, query.state.as_deref()) {
        return HttpResponse::BadRequest().body("No login in progress, or not this one");
    }
    let (Some(pending), Some(client), Some(code)) = (
        pending,
        clients.get_client(&provider),
        query.code.as_deref(),
    ) else {
        // The provider sends an `error` instead of a code when the user refuses.
        return HttpResponse::Unauthorized().body("Login refused");
    };

    let result = client
        .exchange_code(
            code,
            pending.pkce_verifier.map(PkceCodeVerifier::new),
            pending.nonce.map(Nonce::new).as_ref(),
        )
        .await;
    // The second value is the `OidcUser`, with the claims of the ID token.
    let Ok((user, _)) = result else {
        return HttpResponse::Unauthorized().body("Login failed");
    };
    if SessionAuthenticator::login(&session, &user.to_user(), &SESSION_CONFIG).is_err() {
        return HttpResponse::InternalServerError().finish();
    }
    see_other("/profile")
}
```

`PkceCodeVerifier` and `Nonce` are the types of the `oauth2` and `openidconnect` crates, exported by the module: the application does not depend on these crates.

## OAuth2User

The `OAuth2User` contains information retrieved from the OAuth2 provider:

```rust
pub struct OAuth2User {
    pub sub: String,              // Subject: identifier at the provider
    pub registration_id: String,  // Which provider
    pub issuer: Option<String>,   // Issuer of the ID token (OIDC only)
    pub name: Option<String>,
    pub email: Option<String>,
    pub email_verified: Option<bool>,
    pub picture: Option<String>,
    pub locale: Option<String>,
    pub attributes: HashMap<String, Value>,  // Provider-specific
    pub access_token: Option<String>,
    pub refresh_token: Option<String>,
    pub expires_at: Option<i64>,
    pub username_subject: Option<String>,
    pub use_email_as_username: bool,
    pub use_bare_subject_as_username: bool,
}

// Get the principal name, "google|1234567890" for instance
let username = oauth2_user.username();

// Convert to security User
let user = oauth2_user.to_user();
// User has role "USER" and authority "OAUTH2_USER_GOOGLE"
```

### Principal name

`username()` returns `<registration id>|<subject>`, for example
`github|583231`. The subject alone is only unique at one provider: without the
prefix, whoever holds the subject `583231` at another provider would be the
same user. `sub`, `registration_id` and `issuer` are also there separately, for
an account table keyed by provider and subject.

The subject is the `sub` claim of the ID token. Without OIDC it is the first of
`sub`, `id` and `user_id` in the userinfo response. A login name such as
GitHub's `login` is never used: a user can change it and someone else can take
the old one. `username_attribute` names another claim, for instance `oid` at
Microsoft. It has to be stable and unique at the provider, and a login without
it fails. `email` is refused there.

An application with a single provider can keep the bare subject:

```rust
let config = OAuth2Config::new("client-id", "client-secret", "redirect-uri")
    .provider(OAuth2Provider::Google)
    .use_bare_subject_as_username(true);
```

Remove that option before adding a second provider.

`username()` returns the email only when both conditions hold:

- the configuration opted in with `OAuth2Config::use_email_as_username(true)`
  (copied to `OAuth2User::use_email_as_username`), and
- the provider reported `email_verified == true`.

Reserve it to a provider that is authoritative for the address, such as the
directory of your organization. The name then says nothing about the provider,
so each provider with this option can sign in as any address it declares
verified.

An unverified or missing email never becomes the principal: at a provider
that does not verify addresses, an attacker could otherwise register a
victim's email and log in as them. Keep the default unless your accounts
are deliberately keyed by email.

The `Debug` output of `OAuth2Config`, `OAuth2User` and `OidcUser` redacts
the client secret and the access, refresh and ID tokens. Errors returned by
`exchange_code` carry fixed messages and never embed provider responses.

## OidcUser

For OIDC providers, you also get ID token claims:

```rust
pub struct OidcUser {
    pub oauth2_user: OAuth2User,
    pub id_token_claims: Option<IdTokenClaims>,
    pub id_token: Option<String>,  // Raw JWT
}

pub struct IdTokenClaims {
    pub iss: String,    // Issuer
    pub sub: String,    // Subject
    pub aud: Vec<String>,  // Audience
    pub exp: i64,       // Expiration
    pub iat: i64,       // Issued at
    pub auth_time: Option<i64>,  // When the user signed in at the provider
    pub acr: Option<String>,     // Level of authentication
    pub amr: Vec<String>,        // Methods: "pwd", "otp"...
    pub nonce: Option<String>,   // Nonce of the login
    pub at_hash: Option<String>, // Hash of the access token, if the provider sends it
}
```

`exchange_code` has already checked them. When the ID token has an `at_hash`
that is not the one of the access token received with it, the login fails with
`OAuth2Error::TokenValidation`.

## Multiple Providers

Use `OAuth2ClientRepository` to manage multiple providers:

```rust
use actix_security::http::security::oauth2::OAuth2ClientRepository;

// Build repository from configs
let configs = vec![
    OAuth2Config::new(google_id, google_secret, google_redirect)
        .provider(OAuth2Provider::Google),
    OAuth2Config::new(github_id, github_secret, github_redirect)
        .provider(OAuth2Provider::GitHub),
];

let repository = OAuth2ClientRepository::from_configs(configs).await?;

// Use in Actix Web
App::new()
    .app_data(web::Data::new(repository))
    .service(authorize)
    .service(callback)
```

## Custom Provider

For an OIDC provider, the issuer is enough:

```rust
let config = OAuth2Config::new("client-id", "secret", "redirect-uri")
    .registration_id("corporate")
    .issuer_uri("https://sso.example.com")
    .scopes(vec!["openid", "email", "profile"]);
let client = OAuth2Client::new(config).await?;
```

For a plain OAuth2 provider, give the three endpoints:

```rust
let config = OAuth2Config::new("client-id", "secret", "redirect-uri")
    .registration_id("forge")
    .authorization_uri("https://forge.example.com/oauth/authorize")
    .token_uri("https://forge.example.com/oauth/token")
    .userinfo_uri("https://forge.example.com/oauth/userinfo")
    .scopes(vec!["read_user"]);
let client = OAuth2Client::new_basic(config)?;
```

## Complete Example

The rest of the application around the two handlers above:

```rust
use actix_security::http::security::middleware::SecurityTransform;
use actix_security::http::security::oauth2::{OAuth2Config, OAuth2Provider};
use actix_security::http::security::{AuthenticatedUser, CsrfConfig, CsrfProtection, CsrfToken};
use actix_session::{storage::CookieSessionStore, SessionMiddleware};
use actix_web::cookie::Key;
use actix_web::{App, HttpServer};

#[get("/")]
async fn index(csrf: web::ReqData<CsrfToken>) -> HttpResponse {
    let token = csrf.value();
    HttpResponse::Ok()
        .content_type("text/html; charset=utf-8")
        .body(format!(
            r#"<form method="post" action="/oauth2/authorize/google">
    <input type="hidden" name="_csrf" value="{token}">
    <button type="submit">Sign in with Google</button>
</form>
<form method="post" action="/logout">
    <input type="hidden" name="_csrf" value="{token}">
    <button type="submit">Logout</button>
</form>"#
        ))
}

/// The `AuthenticatedUser` extractor answers 401 when nobody is signed in.
#[get("/profile")]
async fn profile(user: AuthenticatedUser) -> String {
    format!("Signed in as {}", user.get_username())
}

/// Ends the session of this application. The user stays signed in at Google.
#[post("/logout")]
async fn logout(session: Session) -> HttpResponse {
    SessionAuthenticator::logout(&session, &SESSION_CONFIG);
    see_other("/")
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    let google = OAuth2Config::new(
        std::env::var("GOOGLE_CLIENT_ID").expect("GOOGLE_CLIENT_ID"),
        std::env::var("GOOGLE_CLIENT_SECRET").expect("GOOGLE_CLIENT_SECRET"),
        "http://localhost:8080/oauth2/callback/google",
    )
    .provider(OAuth2Provider::Google);

    let clients = OAuth2ClientRepository::from_configs(vec![google])
        .await
        .expect("OAuth2 clients");

    // Load it from your secret store: with a new key at each start, a restart
    // ends every session.
    let session_key = Key::generate();

    HttpServer::new(move || {
        App::new()
            .app_data(web::Data::new(clients.clone()))
            // The last middleware registered runs first: the CSRF check and
            // the authenticator read the session.
            .wrap(
                SecurityTransform::new()
                    .config_authenticator(|| SessionAuthenticator::new(SESSION_CONFIG.clone()))
                    .method_security_only(),
            )
            .wrap(CsrfProtection::new(CsrfConfig::new()))
            .wrap(SessionMiddleware::new(
                CookieSessionStore::default(),
                session_key.clone(),
            ))
            .service(index)
            .service(authorize)
            .service(callback)
            .service(profile)
            .service(logout)
    })
    .bind("127.0.0.1:8080")?
    .run()
    .await
}
```

`examples/src/oauth2_google` and `examples/src/oidc_keycloak` are complete programs built this way. The second one also takes roles from the access token and signs the user out of Keycloak.

## Client Credentials (service-to-service)

A service calling another service with its own identity uses the client credentials grant (RFC 6749 section 4.4). `ClientCredentialsManager` fetches the token from the token endpoint, reuses it until it is about to expire and attaches it to outgoing `reqwest` requests. It needs only the `oauth2` feature.

```rust
use std::time::Duration;
use actix_security::http::security::oauth2::{
    ClientAuthenticationMethod, ClientCredentialsConfig, ClientCredentialsManager,
};

let manager = ClientCredentialsManager::new(
    ClientCredentialsConfig::new(
        "https://idp.example.com/realms/demo/protocol/openid-connect/token",
        "orders-service",
        std::env::var("ORDERS_CLIENT_SECRET").expect("ORDERS_CLIENT_SECRET"),
    )
    .scopes(["inventory.read"])
    .authentication_method(ClientAuthenticationMethod::ClientSecretBasic)
    .clock_skew(Duration::from_secs(60)),
)?;

// Build it once, before HttpServer::new, and share it: clones share the token.
let http = reqwest::Client::new();
let response = manager
    .authorize(http.get("https://inventory.internal/items"))
    .await?
    .send()
    .await?;
```

`access_token()` returns the token itself (`secret()`, `expires_at()`, `scopes()`), for clients other than `reqwest` or to drop a token the resource server rejected before it expired (revoked):

```rust
let token = manager.access_token().await?;
let response = http
    .get("https://inventory.internal/items")
    .bearer_auth(token.secret())
    .send()
    .await?;
if response.status() == reqwest::StatusCode::UNAUTHORIZED {
    // Only drops this token: if another request already replaced it, nothing happens.
    manager.invalidate(&token).await;
}
```

How it behaves:

- `ClientSecretBasic` (the default) sends the URL-encoded id and secret as HTTP Basic; `ClientSecretPost` sends them in the form body.
- A token is reused until it expires within the clock skew (60 seconds by default), then replaced. A response without `expires_in` is used for the request that fetched it and not cached.
- One token request runs at a time. Callers that arrive while it runs wait for it and get its token or its error. A failed request is not cached; the next call tries again.
- The token URI must use HTTPS (`dangerous_allow_http()` lifts this for local tests), redirects are not followed, the response is capped at 64 KiB (`max_response_bytes`) and each token request at 10 seconds (`http_timeout`).
- Only `Bearer` tokens are accepted.
- Errors are `OAuth2Error::TokenExchange` with a fixed message, plus the standard error code (`invalid_client`, `invalid_scope`...) when the token endpoint sent one. The error description, the secret and the token never appear in errors or `Debug` output.

| Spring Security | Actix Security |
|-----------------|----------------|
| `ClientRegistration` with `AuthorizationGrantType.CLIENT_CREDENTIALS` | `ClientCredentialsConfig` |
| `AuthorizedClientServiceOAuth2AuthorizedClientManager` + `ClientCredentialsOAuth2AuthorizedClientProvider` | `ClientCredentialsManager` |
| `OAuth2AuthorizedClientManager.authorize(...)` | `access_token()` |
| `ServletOAuth2AuthorizedClientExchangeFilterFunction` | `authorize(request)` |
| `clockSkew` (60 s) | `clock_skew` (60 s) |

## Security Best Practices

1. **Always validate state** - Use `validate_state`, which rejects a missing state on either side and compares in constant time
2. **Use PKCE** - Prevents authorization code interception
3. **Validate nonce for OIDC** - `exchange_code` requires the nonce on the OIDC path and returns `OAuth2Error::InvalidNonce` without it
4. **Use HTTPS** - Always in production
5. **Validate redirect URIs** - Prevent open redirects
6. **Store tokens securely** - Use encrypted sessions
7. **Handle token expiration** - Implement refresh token flow

## Spring Security Comparison

**Spring Security:**
```java
@Configuration
public class OAuth2Config {
    @Bean
    public ClientRegistrationRepository clientRegistrationRepository() {
        return new InMemoryClientRegistrationRepository(
            CommonOAuth2Provider.GOOGLE.getBuilder("google")
                .clientId("client-id")
                .clientSecret("client-secret")
                .build()
        );
    }
}
```

**Actix Security:**
```rust
let config = OAuth2Config::new("client-id", "client-secret", "redirect-uri")
    .provider(OAuth2Provider::Google);

let repository = OAuth2ClientRepository::from_configs(vec![config]).await?;
```
