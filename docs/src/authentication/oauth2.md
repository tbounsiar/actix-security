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
actix-security = { version = "0.6", features = ["oauth2"] }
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

## Configuration Options

```rust
let config = OAuth2Config::new("client-id", "client-secret", "redirect-uri")
    // Use a pre-configured provider
    .provider(OAuth2Provider::Google)

    // Or configure custom endpoints
    .authorization_uri("https://auth.example.com/authorize")
    .token_uri("https://auth.example.com/token")
    .userinfo_uri("https://auth.example.com/userinfo")

    // OIDC issuer for auto-discovery
    .issuer_uri("https://auth.example.com")

    // Issuer in ID tokens, when it differs from issuer_uri (see below)
    .public_issuer_uri("https://sso.example.com")

    // Scopes
    .scopes(vec!["openid", "email", "profile"])
    .add_scope("custom_scope")

    // PKCE (enabled by default, for every provider)
    .use_pkce(true)

    // Username attribute extraction
    .username_attribute("sub")

    // Use the verified email as principal instead of sub (opt-in, see below)
    .use_email_as_username(true)

    // Custom authorization parameters
    .authorization_param("prompt", "consent");
```

### OIDC providers and discovery

For providers where `supports_oidc()` is true (Google, Microsoft, Apple,
Okta, Auth0, Keycloak), `OAuth2Client::new` runs OIDC discovery against
`issuer_uri`, or the provider's well-known issuer when none is set. If
discovery fails, `new` returns `OAuth2Error::Discovery`; an OIDC provider
without any issuer returns `OAuth2Error::Configuration`. Use
`OAuth2Client::new_basic` when you deliberately want an OAuth2-only client
without ID token validation.

### Internal and public issuer

When the application reaches the provider through a different address than
browsers do, for example Keycloak in Docker Compose, set `issuer_uri` to the
address the application can reach and `public_issuer_uri` to the one in the
`iss` claim of ID tokens:

```rust
let config = OAuth2Config::new("client-id", "client-secret", "redirect-uri")
    .provider(OAuth2Provider::Keycloak)
    .issuer_uri("http://keycloak:8080/realms/demo")
    .public_issuer_uri("https://sso.example.com/realms/demo");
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
followed.

`http://` endpoints are accepted, so that a provider on the development
machine works. Nothing warns about one in production: use `https://` for every
endpoint there, because the client secret, the authorization codes and the
tokens go through these requests.

## Authorization Code Flow

### Step 1: Generate Authorization URL

```rust
use actix_web::{get, web, HttpResponse};
use actix_session::Session;

#[get("/oauth2/authorize/{provider}")]
async fn authorize(
    provider: web::Path<String>,
    session: Session,
    clients: web::Data<OAuth2ClientRepository>,
) -> HttpResponse {
    let client = clients.get_client(&provider).unwrap();

    // Generate authorization URL with PKCE and nonce
    let (auth_url, state, pkce_verifier, nonce) = client.authorization_url();

    // Store state in session for CSRF protection
    session.insert("oauth2_state", state.secret()).unwrap();

    // Store PKCE verifier for token exchange
    if let Some(verifier) = pkce_verifier {
        session.insert("oauth2_pkce", verifier.secret()).unwrap();
    }

    // Store nonce for OIDC token validation
    if let Some(n) = nonce {
        session.insert("oauth2_nonce", n.secret()).unwrap();
    }

    HttpResponse::Found()
        .append_header(("Location", auth_url.to_string()))
        .finish()
}
```

### Step 2: Handle Callback

```rust
use actix_security::http::security::oauth2::validate_state;
use oauth2::{CsrfToken, PkceCodeVerifier};
use openidconnect::Nonce;

#[derive(Deserialize)]
struct CallbackQuery {
    code: String,
    state: Option<String>,
}

#[get("/oauth2/callback/{provider}")]
async fn callback(
    provider: web::Path<String>,
    query: web::Query<CallbackQuery>,
    session: Session,
    clients: web::Data<OAuth2ClientRepository>,
) -> HttpResponse {
    let client = clients.get_client(&provider).unwrap();

    // Verify state (CSRF protection): both sides must be present and are
    // compared in constant time
    let stored_state: Option<String> = session.get("oauth2_state").ok().flatten();
    session.remove("oauth2_state");
    if !validate_state(stored_state.as_deref(), query.state.as_deref()) {
        return HttpResponse::BadRequest().body("Invalid state");
    }

    // Retrieve PKCE verifier
    let pkce_verifier = session
        .get::<String>("oauth2_pkce")
        .unwrap()
        .map(|s| PkceCodeVerifier::new(s));

    // Retrieve nonce for OIDC: required by exchange_code on the OIDC path
    let nonce = session
        .get::<String>("oauth2_nonce")
        .unwrap()
        .map(|s| Nonce::new(s));

    // Exchange code for tokens
    let (oauth2_user, oidc_user) = client
        .exchange_code(&query.code, pkce_verifier, nonce.as_ref())
        .await
        .map_err(|e| HttpResponse::InternalServerError().body(e.to_string()))?;

    // Convert to authenticated user
    let user = oauth2_user.to_user();

    // Store user in session
    session.insert("user", serde_json::to_string(&oauth2_user).unwrap()).unwrap();

    HttpResponse::Found()
        .append_header(("Location", "/"))
        .finish()
}
```

## OAuth2User

The `OAuth2User` contains information retrieved from the OAuth2 provider:

```rust
pub struct OAuth2User {
    pub sub: String,              // Unique identifier
    pub name: Option<String>,
    pub email: Option<String>,
    pub email_verified: Option<bool>,
    pub picture: Option<String>,
    pub locale: Option<String>,
    pub attributes: HashMap<String, Value>,  // Provider-specific
    pub access_token: Option<String>,
    pub refresh_token: Option<String>,
    pub expires_at: Option<i64>,
    pub provider: String,
    pub use_email_as_username: bool,
}

// Get the principal name: sub by default
let username = oauth2_user.username();

// Convert to security User
let user = oauth2_user.to_user();
// User has role "USER" and authority "OAUTH2_USER_GOOGLE"
```

### Principal name

`username()` returns `sub`, the provider's stable unique identifier. It
returns the email only when both conditions hold:

- the configuration opted in with `OAuth2Config::use_email_as_username(true)`
  (copied to `OAuth2User::use_email_as_username`), and
- the provider reported `email_verified == true`.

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
    pub auth_time: Option<i64>,
    pub nonce: Option<String>,
    pub at_hash: Option<String>,
}
```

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

Configure a custom OAuth2/OIDC provider:

```rust
let config = OAuth2Config::new("client-id", "secret", "redirect-uri")
    .registration_id("custom")
    .authorization_uri("https://custom.example.com/oauth/authorize")
    .token_uri("https://custom.example.com/oauth/token")
    .userinfo_uri("https://custom.example.com/oauth/userinfo")
    // For OIDC with discovery:
    .issuer_uri("https://custom.example.com")
    .scopes(vec!["openid", "email", "profile"]);
```

## Complete Example

```rust
use actix_web::{get, web, App, HttpServer, HttpResponse};
use actix_session::{Session, SessionMiddleware, storage::CookieSessionStore};
use actix_web::cookie::Key;
use actix_security::http::security::oauth2::{
    OAuth2Config, OAuth2Provider, OAuth2Client, OAuth2ClientRepository
};

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    // Configure OAuth2 providers
    let google_config = OAuth2Config::new(
        std::env::var("GOOGLE_CLIENT_ID").unwrap(),
        std::env::var("GOOGLE_CLIENT_SECRET").unwrap(),
        "http://localhost:8080/oauth2/callback/google"
    )
    .provider(OAuth2Provider::Google);

    let repository = OAuth2ClientRepository::from_configs(vec![google_config])
        .await
        .expect("Failed to create OAuth2 repository");

    let secret_key = Key::generate();

    HttpServer::new(move || {
        App::new()
            .wrap(SessionMiddleware::new(
                CookieSessionStore::default(),
                secret_key.clone()
            ))
            .app_data(web::Data::new(repository.clone()))
            .service(login_page)
            .service(authorize)
            .service(callback)
            .service(profile)
    })
    .bind("127.0.0.1:8080")?
    .run()
    .await
}

#[get("/login")]
async fn login_page() -> HttpResponse {
    HttpResponse::Ok().body(r#"
        <a href="/oauth2/authorize/google">Login with Google</a>
    "#)
}

#[get("/profile")]
async fn profile(session: Session) -> HttpResponse {
    if let Some(user_json) = session.get::<String>("user").unwrap() {
        HttpResponse::Ok().body(format!("Logged in as: {}", user_json))
    } else {
        HttpResponse::Found()
            .append_header(("Location", "/login"))
            .finish()
    }
}
```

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
