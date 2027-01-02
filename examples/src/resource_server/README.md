# OAuth2 Resource Server Example

An API that accepts access tokens issued by Keycloak. By default tokens are checked against the realm's JWK Set; nothing is shared between Keycloak and the API but the public keys. With `INTROSPECTION_CLIENT_SECRET` set, the API asks Keycloak about each token instead (RFC 7662 introspection), so a revoked token is refused at once.

## Quick Start

Add these dependencies to your `Cargo.toml`:

```toml
[dependencies]
actix-web = "4"
actix-security = { version = "0.10", features = ["resource-server"] }
serde_json = "1"
reqwest = { version = "0.12", default-features = false }  # parses the URLs, to allow plain HTTP on localhost only
```

## Features

- Bearer JWT validation against a JWK Set URI (`JwkSetDecoder`)
- Signature, `exp`, `iss` and `aud` checks
- Key cache with refetch on unknown `kid` (key rotation)
- Opaque token introspection with a confidential client (`OpaqueTokenIntrospector`)
- Keycloak realm roles mapped from `realm_access.roles`
- `401` with `WWW-Authenticate: Bearer` for requests without a valid token

## Prerequisites

The demo Keycloak in `examples/keycloak/` imports the `actix-demo` realm, with the `actix-cli` public client used below to get tokens from the command line. Its tokens carry the `actix-api` audience.

```bash
docker compose -f examples/keycloak/compose.yaml up -d --wait
```

| User | Password | Realm roles |
|------|----------|-------------|
| `alice` | `password` | `user`, `admin` |
| `bob` | `password` | `user` |

The import skips a realm that already exists. If your Keycloak container was created before `actix-cli` was added to the realm file, recreate it: `docker compose -f examples/keycloak/compose.yaml down`, then `up` again.

## Running the Example

```bash
cargo run -p actix-security-examples --bin resource_server
```

The server starts at `http://127.0.0.1:8080`. The defaults match the demo realm; to use another provider, set these variables:

| Variable | Default |
|----------|---------|
| `ISSUER` | `http://localhost:8180/realms/actix-demo` |
| `JWK_SET_URI` | `$ISSUER/protocol/openid-connect/certs` |
| `AUDIENCE` | `actix-api` |
| `INTROSPECTION_CLIENT_SECRET` | unset: JWK Set mode |
| `INTROSPECTION_CLIENT_ID` | `actix-app` |
| `INTROSPECTION_URI` | `$ISSUER/protocol/openid-connect/token/introspect` |

The JWK Set and introspection URIs must be HTTPS, except on `localhost` and `127.0.0.1`.

To introspect tokens with the demo realm's confidential client `actix-app`:

```bash
INTROSPECTION_CLIENT_SECRET=actix-app-local cargo run -p actix-security-examples --bin resource_server
```

## Endpoints

| Endpoint | Authorization | Description |
|----------|---------------|-------------|
| `/health` | None | Health check |
| `/api/me` | Valid token | Subject, roles and authorities from the token |
| `/api/admin` | Realm role `admin` | Admin area |

## Testing

```bash
# Get an access token for bob (requires jq)
TOKEN=$(curl -s -d grant_type=password -d client_id=actix-cli \
  -d username=bob -d password=password \
  http://localhost:8180/realms/actix-demo/protocol/openid-connect/token | jq -r .access_token)

# Public health check (200 OK)
curl http://127.0.0.1:8080/health

# No token (401 Unauthorized, WWW-Authenticate: Bearer)
curl -i http://127.0.0.1:8080/api/me

# Valid token (200 OK)
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8080/api/me

# bob is not admin (403 Forbidden)
curl -i -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8080/api/admin

# Tampered token (401 Unauthorized)
curl -i -H "Authorization: Bearer ${TOKEN%?}x" http://127.0.0.1:8080/api/me
```

Repeat with `username=alice` to get `200 OK` on `/api/admin`.

In introspection mode, a refresh token is refused, and logging the session out at Keycloak makes its access token fail on the next request:

```bash
RESPONSE=$(curl -s -d grant_type=password -d client_id=actix-cli \
  -d username=bob -d password=password \
  http://localhost:8180/realms/actix-demo/protocol/openid-connect/token)
TOKEN=$(echo "$RESPONSE" | jq -r .access_token)
REFRESH=$(echo "$RESPONSE" | jq -r .refresh_token)

# Refresh token used as an access token (401 Unauthorized)
curl -i -H "Authorization: Bearer $REFRESH" http://127.0.0.1:8080/api/me

# Log the session out, then retry the access token (401 Unauthorized)
curl -d client_id=actix-cli -d "refresh_token=$REFRESH" \
  http://localhost:8180/realms/actix-demo/protocol/openid-connect/logout
curl -i -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8080/api/me
```

The password grant keeps the demo to plain `curl`. Real clients get their tokens through the authorization code flow (see the `oidc_keycloak` example) or client credentials.

## Spring Security Equivalent

```java
@Bean
SecurityFilterChain api(HttpSecurity http) throws Exception {
    http
        .authorizeHttpRequests(auth -> auth
            .requestMatchers("/health").permitAll()
            // needs a JwtAuthenticationConverter that maps realm_access.roles
            .requestMatchers("/api/admin/**").hasAuthority("admin")
            .anyRequest().authenticated())
        .oauth2ResourceServer(oauth2 -> oauth2.jwt(Customizer.withDefaults()));
    return http.build();
}
```

```properties
spring.security.oauth2.resourceserver.jwt.jwk-set-uri=http://localhost:8180/realms/actix-demo/protocol/openid-connect/certs
spring.security.oauth2.resourceserver.jwt.issuer-uri=http://localhost:8180/realms/actix-demo
spring.security.oauth2.resourceserver.jwt.audiences=actix-api
```

Introspection mode corresponds to `oauth2.opaqueToken(...)` with the `spring.security.oauth2.resourceserver.opaquetoken.introspection-uri`, `client-id` and `client-secret` properties.

## Related Examples

- [OIDC with Keycloak](../oidc_keycloak/README.md) - Browser login against the same realm
- [JWT Authentication](../jwt_auth/README.md) - Tokens signed with a key the application holds
