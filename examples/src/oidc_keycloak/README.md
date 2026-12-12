# OpenID Connect with Keycloak Example

This example demonstrates OAuth2/OpenID Connect authentication with Keycloak using the actix-security library.

## Quick Start

Add these dependencies to your `Cargo.toml`:

```toml
[dependencies]
actix-web = "4"
actix-security = { version = "0.2", features = ["oauth2", "session"] }
actix-session = { version = "0.10", features = ["cookie-session"] }
serde = { version = "1", features = ["derive"] }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

## Features

- OpenID Connect authentication flow
- Keycloak integration
- JWT token validation
- User info endpoint access
- Role mapping from Keycloak
- Token refresh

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

```bash
cargo run -p actix-security-examples --bin oidc_keycloak
```

The server starts at `http://localhost:8081`. The defaults match the imported realm; to use another Keycloak, set these variables:

| Variable | Default |
|----------|---------|
| `KEYCLOAK_URL` | `http://localhost:8180` |
| `KEYCLOAK_REALM` | `actix-demo` |
| `KEYCLOAK_CLIENT_ID` | `actix-app` |
| `KEYCLOAK_CLIENT_SECRET` | `actix-app-local`, the demo secret from the realm file |
| `REDIRECT_URI` | `http://localhost:8081/auth/callback` |

## Endpoints

| Endpoint | Description |
|----------|-------------|
| `/` | Home page: login link, or the user's name, email and roles |
| `/auth/login` | Redirects to the Keycloak authorization endpoint |
| `/auth/callback` | Checks the state, exchanges the code, stores the user in the session |
| `/logout` | Clears the session and redirects to the Keycloak logout endpoint |

## Testing

1. Open `http://localhost:8081` and click "Login with Keycloak".
2. Sign in as `alice` / `password`. The home page lists her realm roles, `admin` and `user` among them.
3. Click "Logout", confirm on the Keycloak page, and you are back on the home page, signed out.

## Code Overview

```rust
// OAuth2/OIDC configuration
let oauth2_config = OAuth2Config::keycloak(
    "http://localhost:8180",
    "actix-demo",
    "actix-app",
    "actix-app-local",
)
.redirect_uri("http://localhost:8081/auth/callback")
.scopes(vec!["openid", "profile", "email"]);

// Create OAuth2 client
let oauth2_client = OAuth2Client::new(oauth2_config)?;

// Initiate login
let (auth_url, csrf_state) = oauth2_client.authorization_url();

// Handle callback
let token = oauth2_client.exchange_code(code, state).await?;

// Get user info
let user_info = oauth2_client.userinfo(&token.access_token).await?;
```

## Keycloak Role Mapping

Roles from Keycloak are automatically mapped to actix-security roles:

```rust
// In Keycloak token claims
{
  "realm_access": {
    "roles": ["admin", "user"]
  }
}

// Mapped to User
user.has_role("ADMIN") // true
user.has_role("USER")  // true
```

## Spring Security Equivalent

```java
@Configuration
@EnableWebSecurity
public class SecurityConfig {
    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/protected/**").authenticated()
                .anyRequest().permitAll())
            .oauth2Login()
            .and()
            .oauth2ResourceServer(oauth2 -> oauth2.jwt());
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
            client-secret: actix-app-local
            scope: openid,profile,email
        provider:
          keycloak:
            issuer-uri: http://localhost:8180/realms/actix-demo
```

## Configuration Options

| Option | Description | Default |
|--------|-------------|---------|
| `client_id` | OAuth2 client ID | Required |
| `client_secret` | OAuth2 client secret | Required |
| `redirect_uri` | Callback URL | Required |
| `scopes` | OAuth2 scopes | ["openid"] |
| `issuer_url` | OIDC issuer URL | Required |

## Troubleshooting

### Invalid redirect URI
- Ensure the callback URL matches exactly in Keycloak client settings

### Token validation fails
- Check that the Keycloak URL is accessible
- Verify the realm name is correct
- Ensure clock sync between servers

### Missing roles
- Check Keycloak role mappings
- Verify "Full scope allowed" in client settings

## Related Examples

- [JWT Auth](../jwt_auth/README.md) - Standalone JWT authentication
- [Session Auth](../session_auth/README.md) - Session management
- [Security Complete](../security_complete/README.md) - All features combined
