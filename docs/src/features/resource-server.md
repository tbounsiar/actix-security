# OAuth2 Resource Server

An API protected by an OAuth2 or OpenID Connect provider (Keycloak, Auth0, Entra ID, Okta...) receives access tokens in `Authorization: Bearer` headers. The `resource-server` feature checks those tokens with the public keys the provider publishes at its JWK Set URI, or asks the provider about each one at its introspection endpoint, and turns their claims into a `User`.

Use it when tokens are issued by someone else. When your application signs its own tokens with a key it holds, use [JWT Authentication](../authentication/jwt.md) instead.

## Feature Flag

```toml
[dependencies]
actix-security = { version = "0.10", features = ["resource-server"] }
```

The feature enables `jwt`.

## Setup

`SecurityTransform` takes a plain function, so the decoder lives in a static. Build it once in `main`, before `HttpServer::new`: every worker then shares the same key cache.

```rust
use std::sync::OnceLock;

use actix_security::http::security::middleware::SecurityTransform;
use actix_security::http::security::resource_server::{
    BearerTokenAuthenticator, JwkSetConfig, JwkSetDecoder,
};
use actix_security::http::security::web::{Access, RequestMatcherAuthorizer};
use actix_security::http::security::AuthorizationManager;
use actix_web::{App, HttpServer};

static DECODER: OnceLock<JwkSetDecoder> = OnceLock::new();

fn authenticator() -> BearerTokenAuthenticator {
    BearerTokenAuthenticator::new(DECODER.get().expect("decoder set in main").clone())
        .roles_claim("realm_access.roles")
}

fn authorizer() -> RequestMatcherAuthorizer {
    AuthorizationManager::request_matcher()
        .bearer_challenge()
        .add_matcher("/api/admin.*", Access::new().roles(vec!["admin"]))
        .add_matcher("/api/.*", Access::new().authenticated())
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    let decoder = JwkSetDecoder::new(
        JwkSetConfig::new("https://idp.example.com/realms/demo/protocol/openid-connect/certs")
            .issuer("https://idp.example.com/realms/demo")
            .audience("orders-api"),
    )
    .expect("valid resource server configuration");
    DECODER.set(decoder).unwrap();

    HttpServer::new(|| {
        App::new().wrap(
            SecurityTransform::new()
                .config_authenticator(authenticator)
                .config_authorizer(authorizer),
        )
    })
    .bind("127.0.0.1:8080")?
    .run()
    .await
}
```

`bearer_challenge()` makes the authorizer answer requests without a valid token with `401 Unauthorized` and `WWW-Authenticate: Bearer`. Without it, they are redirected to the login page.

A missing, malformed, expired or forged token leaves the request anonymous, so the client gets the same 401 whatever the reason. To combine bearer tokens with another method (a session, HTTP Basic), put `BearerTokenAuthenticator` in a `DelegatingAuthenticator`.

## Token Validation

`JwkSetDecoder::decode` accepts a token only if:

- its header names an algorithm from `JwkSetConfig::algorithms` (default `RS256`);
- a key of the JWK Set matches its `kid` (a token without `kid` is accepted only when exactly one key fits) and verifies its signature;
- `exp` is present and in the future, and `nbf`, when present, is in the past, give or take the leeway (a value that is not a number is refused);
- `iss` equals the configured issuer and `aud` contains a configured audience;
- its header has no `typ`, or one that says `JWT` or `at+jwt`; with `required_typ`, the one given there and nothing else;
- its header has no `crit` parameter: it names extensions the recipient has to implement (RFC 7515), and none is implemented here;
- it has no `cnf` claim: a token bound to a client certificate (RFC 8705) or a DPoP key (RFC 9449) is refused, since the binding cannot be checked here.

HMAC algorithms cannot be configured, and symmetric (`oct`) keys in the JWK Set are ignored: a JWK Set is public, so such a key would let anyone sign tokens. Keys marked for encryption (`"use": "enc"`) are ignored too, as are RSA keys of less than 2048 bits.

### Issuer and audience

Both have to be set: `JwkSetDecoder::new` returns a `Configuration` error otherwise. Without an audience, a token the provider issued for any other client of the same realm would be accepted, ID tokens included.

Some providers put no `aud` in their access tokens, or publish one JWK Set for several issuers. Give up the check explicitly then:

```rust
let config = JwkSetConfig::new("https://idp.example.com/jwks")
    .issuer("https://idp.example.com")
    .allow_any_audience();
```

Look at a token of your provider before doing so. With `allow_any_audience()`, whoever receives a token of your users, another API of the same provider for instance, can replay it on yours; check a claim such as `client_id`, `azp` or `scope` in the application. With `allow_any_issuer()`, any token signed by a key of the set is accepted, those of other tenants included.

### Kind of token

A provider signs other things than access tokens with the same keys: ID tokens, logout tokens (`logout+jwt`), DPoP proofs (`dpop+jwt`). By default a token whose `typ` header is present and is neither `JWT` nor `at+jwt` is refused. The comparison ignores case and an `application/` prefix.

If the provider marks access tokens with `"typ": "at+jwt"` (RFC 9068), set `required_typ("at+jwt")`: everything else is then refused, a token without `typ` included. It is not the default because many providers write `JWT` in every token, so that `typ` does not tell an ID token from an access token; the audience does. For a provider with a `typ` of its own, give that value to `required_typ`.

## Key Rotation

Keys are fetched on the first request, or earlier with `decoder.refresh().await`, and cached for `cache_ttl`. A token whose `kid` is not in the cache triggers a new fetch, so a key the provider just introduced is accepted at once. A key the provider removed stops working at the next fetch.

Fetches are spaced by at least `refresh_cooldown`, so clients sending made-up key ids cannot make the server flood the provider. Concurrent requests that need a fetch share it, and a fetch goes on when the client that caused it leaves. If a fetch fails, the cached keys stay in use until they are `max_stale` old (one hour by default); after that every token is rejected until a fetch succeeds, so a key the provider withdrew cannot stay accepted just because fetches keep failing. With the `audit` feature, a `JWKS_REFRESH_FAILED` warning is logged, and a request rejected because no key could be loaded logs `AUTHENTICATION_BACKEND_ERROR`.

## Configuration Options

| Method | Default | Description |
|--------|---------|-------------|
| `JwkSetConfig::new(uri)` | | JWK Set URI; must be HTTPS |
| `issuer(iss)` | mandatory | Required `iss` value |
| `allow_any_issuer()` | off | Do not check `iss` |
| `audience(aud)` | mandatory | Accepted `aud` value; call again to accept several |
| `allow_any_audience()` | off | Do not check `aud` |
| `required_typ(typ)` | `JWT`, `at+jwt` or absent | Only accepted `typ` header, e.g. `at+jwt` |
| `algorithms(vec)` | `[RS256]` | Accepted signature algorithms (RSA, RSA-PSS, ECDSA, EdDSA) |
| `leeway_secs(n)` | 60 | Clock skew tolerated on `exp` and `nbf` |
| `cache_ttl(d)` | 5 minutes | How long fetched keys are used before fetching again |
| `max_stale(d)` | 1 hour | How long cached keys stay usable while fetches fail |
| `refresh_cooldown(d)` | 30 seconds | Minimum delay between two fetches |
| `http_timeout(d)` | 10 seconds | Timeout of one fetch |
| `max_response_bytes(n)` | 512 KiB | Largest accepted JWK Set document |
| `dangerous_allow_http()` | off | Accept an `http://` URI, for a provider on localhost or in tests |

Redirects are not followed when fetching the JWK Set.

## Claim Mapping

| Method | Default | Description |
|--------|---------|-------------|
| `principal_claim(name)` | `sub` | Claim used as the username; a token without it is rejected |
| `scope_authority_prefix(p)` | `SCOPE_` | Each entry of `scope` / `scp` becomes the authority `<p><entry>` |
| `without_scope_authorities()` | | Do not map `scope` / `scp` |
| `roles_claim(path)` | none | Claim holding the roles, e.g. `realm_access.roles` (Keycloak) |
| `authorities_claim(path)` | none | Claim whose entries are added as authorities, without prefix |

A claim is looked up by its exact name first, so `https://example.com/roles` works, then as a dotted path into nested objects. It may hold an array of strings or a space-separated string. Roles are taken as they are: with `roles_claim("realm_access.roles")`, a Keycloak realm role `admin` matches `Access::new().roles(vec!["admin"])`.

## Opaque Tokens

Some providers issue opaque access tokens: random strings that only the provider can read. `OpaqueTokenIntrospector` sends each one to the provider's introspection endpoint (RFC 7662), authenticating as a confidential client with HTTP Basic. Providers that issue JWTs usually accept them at that endpoint too, which gives immediate revocation at the cost of one request to the provider per API call.

```rust
use std::sync::OnceLock;

use actix_security::http::security::resource_server::{
    BearerTokenAuthenticator, IntrospectionConfig, OpaqueTokenIntrospector,
};

static INTROSPECTOR: OnceLock<OpaqueTokenIntrospector> = OnceLock::new();

fn authenticator() -> BearerTokenAuthenticator {
    BearerTokenAuthenticator::opaque(INTROSPECTOR.get().expect("introspector set in main").clone())
        .roles_claim("realm_access.roles")
}

// In main, before HttpServer::new:
let introspector = OpaqueTokenIntrospector::new(
    IntrospectionConfig::new(
        "https://idp.example.com/realms/demo/protocol/openid-connect/token/introspect",
        "orders-api",
        std::env::var("INTROSPECTION_CLIENT_SECRET").expect("client secret"),
    )
    .issuer("https://idp.example.com/realms/demo")
    .audience("orders-api"),
)
.expect("valid introspection configuration");
INTROSPECTOR.set(introspector).unwrap();
```

The response members are mapped like JWT claims (see [Claim Mapping](#claim-mapping)). A token is accepted only if:

- the response says `"active": true` (the boolean, not a string);
- its `token_type`, when present, is `Bearer`, and its `token_use`, when present, is `access_token`: providers also report refresh tokens as active, with the same audience;
- it has no `cnf` member: a token bound to a client certificate (RFC 8705) or a DPoP key (RFC 9449) is refused, since the binding cannot be checked here;
- `exp` and `nbf`, when present, pass the same checks as for a JWT;
- `iss` and `aud` match the configured issuer and audience, when they are set.

The issuer and the audience are not mandatory here. The endpoint you configured is the issuer, and RFC 7662 lets a provider leave `iss` and `aud` out of the response. When it does send `aud`, set `audience`: a token issued for another API is active too.

If the endpoint cannot be reached, rejects the client credentials or returns something other than JSON, the request stays anonymous and, with the `audit` feature, `AUTHENTICATION_BACKEND_ERROR` is logged.

| Method | Default | Description |
|--------|---------|-------------|
| `IntrospectionConfig::new(uri, client_id, client_secret)` | | Introspection endpoint and client credentials; the URI must be HTTPS |
| `issuer(iss)` | none | Required `iss` value |
| `audience(aud)` | none | Accepted `aud` value; call again to accept several |
| `leeway_secs(n)` | 60 | Clock skew tolerated on `exp` and `nbf` |
| `cache_ttl(d)` | no cache | Cache active tokens for `d`, or until their `exp` if sooner |
| `max_cache_entries(n)` | 10 000 | Largest number of cached tokens; once full of live entries, new results are not cached |
| `http_timeout(d)` | 10 seconds | Timeout of one request |
| `max_response_bytes(n)` | 64 KiB | Largest accepted response |
| `dangerous_allow_http()` | off | Accept an `http://` URI, for a provider on localhost or in tests |

Without a cache, a token revoked at the provider is refused on the next request. With `cache_ttl`, it stays accepted until its entry expires, so keep the TTL short. The cache is keyed by a SHA-256 of the token, so tokens are not kept in memory; inactive answers are not cached. Redirects are not followed, and `Debug` output hides the client secret.

## Example

The `resource_server` example runs against the demo Keycloak in `examples/keycloak/`:

```bash
docker compose -f examples/keycloak/compose.yaml up -d --wait
cargo run -p actix-security-examples --bin resource_server
```

With `INTROSPECTION_CLIENT_SECRET` set, it introspects tokens instead of checking their signature.

## Spring Security Comparison

| Spring Security | Actix Security |
|-----------------|----------------|
| `oauth2ResourceServer().jwt()` | `BearerTokenAuthenticator::new` |
| `oauth2ResourceServer().opaqueToken()` | `BearerTokenAuthenticator::opaque` |
| `NimbusJwtDecoder.withJwkSetUri(...)` | `JwkSetDecoder` |
| `SpringOpaqueTokenIntrospector` | `OpaqueTokenIntrospector` |
| `...opaquetoken.introspection-uri`, `client-id`, `client-secret` | `IntrospectionConfig::new` |
| `spring.security.oauth2.resourceserver.jwt.jwk-set-uri` | `JwkSetConfig::new` |
| `...jwt.issuer-uri` (issuer check only) | `JwkSetConfig::issuer` |
| `...jwt.audiences` | `JwkSetConfig::audience` |
| `...jwt.jws-algorithms` | `JwkSetConfig::algorithms` |
| `JwtGrantedAuthoritiesConverter` (`SCOPE_` prefix) | `scope_authority_prefix`, `authorities_claim` |
| `JwtAuthenticationConverter.setPrincipalClaimName` | `principal_claim` |
| `BearerTokenAuthenticationEntryPoint` | `RequestMatcherAuthorizer::bearer_challenge` |

Spring can discover the JWK Set URI from `issuer-uri`; here you give the JWK Set URI directly. Spring's introspector does not check `token_type` or `token_use`, so it accepts an active refresh token as an access token. This one refuses a refresh token when the provider says what kind of token it is, which Keycloak and Ory Hydra do; with a provider that does not, set an audience.
