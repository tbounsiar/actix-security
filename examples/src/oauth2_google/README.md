# Google Login Example

This example signs users in with their Google account, with `OAuth2Client` (OpenID Connect) and a session.

## Quick Start

Add these dependencies to your `Cargo.toml`:

```toml
[dependencies]
actix-web = "4"
actix-session = { version = "0.12", features = ["cookie-session"] }
actix-security = { version = "0.10", features = ["oauth2", "session", "csrf"] }
serde = { version = "1", features = ["derive"] }
env_logger = "0.11"
log = "0.4"
```

The pages use `examples/src/page.rs` and `examples/src/style.css`. In your own project, copy both next to `main.rs`, add `mod page;` and import `page::{page, style}` from there.

## Prerequisites

1. Create a Google Cloud project at https://console.cloud.google.com
2. Create OAuth2 credentials (Web application type)
3. Add the authorized redirect URI: `http://localhost:8080/auth/callback`

## Features

- OpenID Connect discovery: Google's endpoints and signing keys are read at startup, and again when the keys change
- PKCE, `state` and nonce, new for each login, kept in the encrypted session cookie and removed at the first callback
- ID token validation: signature, issuer, audience, expiry, nonce
- Login through `SessionAuthenticator::login`, which starts from an empty session and applies the default limits: 30 minutes without a request, 12 hours in all
- CSRF token on the login and logout forms

The principal is `google|<sub>`. The email address is only displayed, and only when Google says it is verified. The access token is not kept.

## Running the Example

```bash
export GOOGLE_CLIENT_ID=<client id>
export GOOGLE_CLIENT_SECRET=<client secret>

cargo run -p actix-security-examples --bin oauth2_google
```

The example stops with a message when a variable is missing or when Google cannot be reached. `REDIRECT_URI` replaces the default `http://localhost:8080/auth/callback`.

The server will start at `http://localhost:8080`.

## Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/` | GET | Sign-in button, or the user's principal and email |
| `/auth/login` | POST | Start a login: redirect to Google. Needs the CSRF token |
| `/auth/callback` | GET | Check the state, exchange the code, open the session |
| `/logout` | POST | Close the session. Needs the CSRF token |
| `/style.css` | GET | Style sheet of the examples, public |

The callback answers `400` when this browser has no login in progress or the state is not the one of that login, and `401` when Google refused the login or the code or the ID token is not valid. The reason goes to the log, not to the browser.

## Testing

1. Open http://localhost:8080 in your browser
2. Click "Sign in with Google"
3. Authenticate with your Google account
4. The home page shows your principal and email
5. Click "Logout". You stay signed in at Google

`examples/tests/oidc_login_tests.rs` runs these routes against a local provider:

```bash
cargo test -p actix-security-examples --test oidc_login_tests
```

## Code Overview

```rust
// Discovery; an error here stops the application
let client = OAuth2Client::new(
    OAuth2Config::new(client_id, client_secret, redirect_uri)
        .provider(OAuth2Provider::Google)
        .scopes(vec!["openid", "email"]),
)
.await?;

// POST /auth/login: keep the three values in the session, redirect to `url`
let (url, state, pkce_verifier, nonce) = client.authorization_url();

// GET /auth/callback: take them out of the session, then
if !validate_state(expected_state, query.state.as_deref()) {
    return HttpResponse::BadRequest().finish();
}
let (user, _) = client
    .exchange_code(code, pkce_verifier, nonce.as_ref())
    .await?;
SessionAuthenticator::login(&session, &user.to_user(), &SESSION_CONFIG)?;
```

## Before Production

- Serve the application over HTTPS and set an `https://` redirect URI: the session cookie is then `Secure`. With the `http://` one of this example, it is not.
- Load the session key from your secret store. The example generates one at startup, so a restart ends every session and two instances cannot share them.
- The state of a cookie session is in the browser: a copy of the cookie made before the logout works until a limit ends it. Use a store on the server if that matters to you.

## Spring Security Comparison

| Spring Security | Actix Security |
|-----------------|----------------|
| `oauth2Login()` | The `login` and `callback` handlers of this example |
| `CommonOAuth2Provider.GOOGLE` | `OAuth2Provider::Google` |
| `HttpSessionOAuth2AuthorizationRequestRepository` | `PendingLogin` in the session |
| `OidcAuthorizationCodeAuthenticationProvider` | `OAuth2Client::exchange_code` |
| `sessionFixation().newSession()` | `SessionFixationStrategy::NewSession` |

## Related Examples

- [OIDC Keycloak](../oidc_keycloak/README.md) - Enterprise SSO
- [Form Login](../form_login/README.md) - Form-based auth
- [Session Authentication](../session_auth/README.md) - Session management
