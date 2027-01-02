# OpenID Connect with Keycloak Example

This example signs users in with Keycloak, with `OAuth2Client` (OpenID Connect) and a session, and uses the realm roles.

## Quick Start

Add these dependencies to your `Cargo.toml`:

```toml
[dependencies]
actix-web = "4"
actix-session = { version = "0.12", features = ["cookie-session"] }
actix-security = { version = "0.10", features = ["oauth2", "resource-server", "session", "csrf"] }
reqwest = { version = "0.12", default-features = false } # Url
serde = { version = "1", features = ["derive"] }
serde_json = "1"
env_logger = "0.11"
log = "0.4"
```

The pages use `examples/src/page.rs` and `examples/src/style.css`. In your own project, copy both next to `main.rs`, add `mod page;` and import `page::{page, style}` from there.

## Features

- OpenID Connect discovery from the issuer URL
- PKCE, `state` and nonce, new for each login, kept in the encrypted session cookie and removed at the first callback
- ID token validation: signature, issuer, audience, expiry, nonce
- Realm roles read from the access token after its signature, issuer and expiry are verified
- Login through `SessionAuthenticator::login`, which starts from an empty session and applies the default limits: 30 minutes without a request, 12 hours in all
- CSRF token on the login and logout forms

The principal is `keycloak|<sub>`, not `preferred_username`: a username can change and be given to someone else. The email address is only displayed, and only when Keycloak says it is verified. The access token is read once, at login, and not kept: a role removed in Keycloak stays until the session ends.

## Prerequisites

`examples/keycloak/` holds a Docker Compose file and the `actix-demo` realm export. Keycloak imports the realm on first start: the `actix-app` confidential client, the `user` and `admin` realm roles and two users.

```bash
docker compose -f examples/keycloak/compose.yaml up -d --wait
```

| User | Password | Realm roles |
|------|----------|-------------|
| `alice` | `password` | `user`, `admin` |
| `bob` | `password` | `user` |

Keycloak listens on `http://localhost:8180`, admin console at `http://localhost:8180/admin` (`admin` / `admin`). The import skips a realm that already exists: after editing `realm-actix-demo.json`, recreate the container with `docker compose -f examples/keycloak/compose.yaml down` then `up` again. To keep a change made in the console, use Realm settings > Action > Partial export and copy the parts you need into the file: the partial export leaves out users and masks client secrets.

## Running the Example

The client secret is required. For the imported realm, it is the demo secret of the realm file:

```bash
KEYCLOAK_CLIENT_SECRET=actix-app-local cargo run -p actix-security-examples --bin oidc_keycloak
```

The example stops with a message when the secret is missing or when Keycloak cannot be reached. The server starts at `http://localhost:8081`. To use another Keycloak, set these variables:

| Variable | Default |
|----------|---------|
| `KEYCLOAK_CLIENT_SECRET` | None, required |
| `KEYCLOAK_URL` | `http://localhost:8180` |
| `KEYCLOAK_REALM` | `actix-demo` |
| `KEYCLOAK_CLIENT_ID` | `actix-app` |
| `REDIRECT_URI` | `http://localhost:8081/auth/callback` |

`KEYCLOAK_URL` may be `http://` for `localhost` and `127.0.0.1` only. The post-logout URL is `/` on the host of `REDIRECT_URI`: allow it in the client settings.

## Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/` | GET | Login button, or the user's principal, email and roles |
| `/admin` | GET | Needs the realm role `admin`: `401` when signed out, `403` without the role |
| `/auth/login` | POST | Start a login: redirect to Keycloak. Needs the CSRF token |
| `/auth/callback` | GET | Check the state, exchange the code, open the session |
| `/logout` | POST | Close the session and redirect to the Keycloak logout. Needs the CSRF token |
| `/style.css` | GET | Style sheet of the examples, public |

The callback answers `400` when this browser has no login in progress or the state is not the one of that login, and `401` when Keycloak refused the login or the code or a token is not valid. The reason goes to the log, not to the browser.

## Testing

1. Open `http://localhost:8081` and click "Login with Keycloak".
2. Sign in as `alice` / `password`. The home page lists her roles, `admin` and `user` among them, and the admin page opens.
3. Click "Logout", confirm on the Keycloak page, and you are back on the home page, signed out.
4. Sign in as `bob` / `password`: the admin page answers `403`.

`examples/tests/oidc_login_tests.rs` runs these routes against a local provider, without Keycloak:

```bash
cargo test -p actix-security-examples --test oidc_login_tests
```

## Code Overview

```rust
// Discovery; an error here stops the application
let client = OAuth2Client::new(
    OAuth2Config::new(client_id, client_secret, redirect_uri)
        .provider(OAuth2Provider::Keycloak)
        .issuer_uri("https://sso.example.com/realms/demo")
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
let roles = keycloak.realm_roles(&user).await?;
SessionAuthenticator::login(&session, &user.to_user().roles(&roles), &SESSION_CONFIG)?;
```

## Keycloak Role Mapping

By default Keycloak puts the realm roles in the access token only:

```json
{
  "azp": "actix-app",
  "realm_access": {
    "roles": ["admin", "user"]
  }
}
```

`Keycloak::realm_roles` has `JwkSetDecoder` verify the token, then checks that it was issued to this client (`azp`) for the user who signs in (`sub`). A login whose access token fails is refused. The roles keep the names they have in Keycloak: `#[secured("admin")]`, not `ADMIN`. `to_user()` adds the role `USER` for every signed-in user.

Keycloak does not name the client as an audience of its own access tokens, hence `allow_any_audience()` and the check of `azp`. An API that receives tokens from other applications has to set an audience instead: see the [resource server example](../resource_server/README.md).

## Spring Security Equivalent

```java
@Configuration
@EnableWebSecurity
public class SecurityConfig {
    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/admin").hasRole("admin")
                .anyRequest().permitAll())
            // An OAuth2UserService that maps the realm roles goes here
            .oauth2Login(Customizer.withDefaults());
        return http.build();
    }
}

// application.yml
spring:
  security:
    oauth2:
      client:
        registration:
          keycloak:
            client-id: actix-app
            client-secret: ${KEYCLOAK_CLIENT_SECRET}
            scope: openid,email
        provider:
          keycloak:
            issuer-uri: http://localhost:8180/realms/actix-demo
```

## Before Production

- Serve the application over HTTPS and set an `https://` redirect URI: the session cookie is then `Secure`. With the `http://` one of this example, it is not.
- Reach Keycloak over HTTPS. The example calls `dangerous_allow_http()` for a Keycloak on the same machine only.
- Load the session key from your secret store. The example generates one at startup, so a restart ends every session and two instances cannot share them.
- The state of a cookie session is in the browser: a copy of the cookie made before the logout works until a limit ends it. Use a store on the server if that matters to you.

## Troubleshooting

### Discovery fails at startup
- Check that Keycloak is running and that `<KEYCLOAK_URL>/realms/<KEYCLOAK_REALM>/.well-known/openid-configuration` answers
- Its `issuer` has to be that same URL

### Invalid redirect URI
- Ensure the callback URL matches exactly in Keycloak client settings

### Login failed
- The log of the example names the check that failed
- Ensure clock sync between servers

### Missing roles
- Check Keycloak role mappings
- The client needs the `roles` client scope, which puts the realm roles in the access token

## Related Examples

- [JWT Auth](../jwt_auth/README.md) - Standalone JWT authentication
- [Session Auth](../session_auth/README.md) - Session management
- [Security Complete](../security_complete/README.md) - All features combined
