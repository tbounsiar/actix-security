# SAML 2.0 Authentication Example

This example demonstrates SAML 2.0 Single Sign-On (SSO) authentication.

Every response posted to `/saml/acs` must carry an assertion signed by the IdP: the example runs with `want_assertions_signed(true)` and verifies the XML signature with the certificate in `SAML_IDP_CERTIFICATE`. It needs an IdP: [Testing with Keycloak](#testing-with-keycloak) starts one on your machine.

## Quick Start

Add these dependencies to your `Cargo.toml`:

```toml
[dependencies]
actix-web = "4"
actix-session = { version = "0.12", features = ["cookie-session"] }
actix-security = { version = "0.10", features = ["saml", "session", "form-login", "csrf"] } # form-login: is_safe_redirect
serde = { version = "1", features = ["derive"] }
env_logger = "0.11"
log = "0.4"
```

The pages use `examples/src/page.rs` and `examples/src/style.css`. In your own project, copy both next to `main.rs`, add `mod page;` and import `page::{page, style}` from there.

## Features

- SAML 2.0 Service Provider (SP) implementation
- SP-initiated SSO flow (HTTP-Redirect binding, DEFLATE-encoded AuthnRequest)
- XML signature verification (rsa-sha256, exclusive and inclusive C14N) with the configured IdP certificate
- Response accepted only from the browser that started the login: the request ID is kept in a cookie and passed to `process_response_for`
- Required authentication context
- Roles from the `Role` attribute
- Login through `SessionAuthenticator::login`, which starts from an empty session and applies the default limits: 30 minutes without a request, 12 hours in all
- CSRF token on the login and logout forms

The principal is the `NameID`, an email address here. If accounts have to outlive the address, ask the IdP for `NameIdFormat::Persistent`.

## Prerequisites

Configure a SAML Identity Provider (IdP) such as:
- **Keycloak** - Open source identity management
- **Okta** - Cloud identity platform
- **Auth0** - Identity-as-a-service
- **SimpleSAMLphp** - Testing IdP
- **Azure AD** - Microsoft identity platform

## Running the Example

```bash
# Required
export SAML_IDP_SSO_URL=https://idp.example.com/saml/sso
export SAML_IDP_ENTITY_ID=https://idp.example.com
export SAML_IDP_CERTIFICATE=/path/to/idp-cert.pem
# Optional, with their defaults
export SAML_ENTITY_ID=http://localhost:8080/saml/metadata
export SAML_ACS_URL=http://localhost:8080/saml/acs

cargo run -p actix-security-examples --bin saml_auth
```

The example stops with a message when a required variable is missing or when the certificate cannot be used. The server will start at `http://localhost:8080`. Open it on the host of `SAML_ACS_URL`: the cookie that carries the request ID is set for that host.

## Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/` | GET | Login button, or the user's NameID and roles |
| `/saml/login` | POST | Start SAML login flow. Needs the CSRF token |
| `/saml/acs` | POST | Assertion Consumer Service: `401` for a response that is not valid, or not for this browser |
| `/saml/metadata` | GET | SP metadata XML |
| `/saml/logout` | POST | Close the session of this application. Needs the CSRF token |
| `/style.css` | GET | Style sheet of the examples, public |

`/saml/acs` is left out of the CSRF check, because the IdP posts to it without a token. The request ID does that work there.

The logout is local: the user stays signed in at the IdP. The library builds a logout request with `create_logout_request` when `idp_slo_url` is set; the example does not use it.

## SAML Flow

1. User clicks "Login with SAML"
2. SP generates AuthnRequest and redirects to IdP
3. User authenticates at IdP
4. IdP sends SAML Response to SP's ACS URL
5. SP validates response, checks that it answers the request this browser started, and creates session

```text
User                    SP                      IdP
 |                       |                       |
 |--POST /saml/login---->|                       |
 |                       |                       |
 |<--Redirect with AuthnRequest, request cookie--|
 |                       |                       |
 |---------------Authenticate------------------->|
 |                       |                       |
 |<--Page that posts the SAML Response-----------|
 |                       |                       |
 |--POST /saml/acs------>|                       |
 |                       |                       |
 |<--Session created-----|                       |
 |                       |                       |
```

## Configuration

```rust
let saml_config = SamlConfig::new()
    .entity_id("https://myapp.example.com/saml/metadata")
    .acs_url("http://localhost:8080/saml/acs")
    .idp_entity_id("https://idp.example.com")
    .idp_sso_url("https://idp.example.com/saml/sso")
    .idp_certificate(certificate)
    .want_assertions_signed(true)
    .role_attribute("Role")
    .name_id_format(NameIdFormat::EmailAddress)
    .authn_context_class(AuthnContextClass::PasswordProtectedTransport)
    .accept_authn_context_class(AuthnContextClass::Unspecified);
```

## Configuration Options

| Option | Description | Example |
|--------|-------------|---------|
| `entity_id` | SP entity ID | `https://myapp.example.com/saml/metadata` |
| `acs_url` | Assertion Consumer Service URL | `http://localhost:8080/saml/acs` |
| `idp_sso_url` | IdP SSO URL | `https://idp.example.com/saml/sso` |
| `idp_entity_id` | IdP entity ID (required), checked against the response and assertion issuer | `https://idp.example.com` |
| `idp_certificate` | IdP X.509 certificate used to verify signatures (RSA, 2048 bits minimum) | PEM, or the base64 `X509Certificate` from the IdP metadata |
| `name_id_format` | NameID format asked for and required in the assertion | `EmailAddress`, `Persistent`, `Transient` |
| `accept_name_id_format` | Another format accepted in the assertion | `Unspecified`, for an IdP that does not say. Keycloak sends the format asked for |
| `authn_context_class` | Authentication context class asked for and required in the assertion | `PasswordProtectedTransport` |
| `accept_authn_context_class` | Another class accepted in the assertion | `Unspecified`, the one Keycloak reports |
| `want_assertions_signed` | Require a valid signature on the assertion (default `true`) | `false` only with `want_response_signed(true)` or on a development machine |
| `want_response_signed` | Require a valid signature on the response (default `false`) | `true` for an IdP that signs only the response |
| `allow_sha1` | Accept `rsa-sha1` / `sha1` (default `false`) | `true` only for an IdP stuck on SHA-1 |
| `max_response_size` | Largest base64 `SAMLResponse` accepted, in bytes (default 262 144) | Raise only as far as the IdP's responses need |

`role_attribute` turns each value of the attribute into a role. Whoever names roles or groups at the IdP then names yours: with an IdP you do not run, name the values you trust with `role_mapping`.

## Testing with Keycloak

`examples/keycloak/` starts a Keycloak whose imported `actix-demo` realm already has a SAML client for this example: client ID `http://localhost:8080/saml/metadata` (the default `SAML_ENTITY_ID`), ACS `http://localhost:8080/saml/acs`, email NameID, signed assertions with RSA-SHA256, and `email` and `Role` attributes. The users are `alice` / `password` and `bob` / `password`.

```bash
docker compose -f examples/keycloak/compose.yaml up -d --wait
```

Keycloak generates the realm signing key on first start, so fetch its certificate from the IdP metadata once the container is up. The descriptor of a fresh realm lists a single signing certificate, which is what the command extracts; written under `target/`, it stays out of git:

```bash
curl -s http://localhost:8180/realms/actix-demo/protocol/saml/descriptor \
  | sed -n 's:.*<ds\:X509Certificate>\([^<]*\)</ds\:X509Certificate>.*:\1:p' > target/idp-cert.txt

export SAML_IDP_SSO_URL=http://localhost:8180/realms/actix-demo/protocol/saml
export SAML_IDP_ENTITY_ID=http://localhost:8180/realms/actix-demo
export SAML_IDP_CERTIFICATE=target/idp-cert.txt
cargo run -p actix-security-examples --bin saml_auth
```

Open `http://localhost:8080`, click "Login with SAML" and sign in. The `Role` attribute is mapped to roles with `role_attribute("Role")`, upper-cased: `alice` gets `ADMIN` and `USER`, among the default roles of the realm. The certificate changes when the container is recreated: fetch it again after `docker compose down`.

`examples/tests/saml_tests.rs` runs the routes of the example without an IdP, with assertions signed by a test key:

```bash
cargo test -p actix-security-examples --test saml_tests
```

## Code Overview

```rust
// Built once and shared by the workers: it holds the pending requests
let saml = web::Data::new(SamlAuthenticator::new(saml_config)?);

// POST /saml/login: the relay state is a relative path. The request ID goes to
// the browser in a cookie (see `request_cookie` in main.rs).
let started = saml.start_login(Some("/"))?;
HttpResponse::SeeOther()
    .insert_header((LOCATION, started.redirect_url))
    .cookie(request_cookie(started.request_id, saml.config()))
    .finish()

// POST /saml/acs: the second argument is the ID read back from the cookie. A
// response to a request started by another browser is rejected.
match saml.process_response_for(&form.saml_response, expected_request_id) {
    Ok(result) => {
        SessionAuthenticator::login(&session, &result.user, &SESSION_CONFIG)?;
        // result.relay_state is the stored path to redirect to
    }
    Err(e) => {
        log::warn!("SAML validation error: {e}"); // never returned to the client
    }
}
```

## Spring Security Comparison

| Spring Security | Actix Security |
|-----------------|----------------|
| `Saml2LoginConfigurer` | `SamlConfig` |
| `RelyingPartyRegistration` | SP configuration |
| `Saml2AuthenticationRequestResolver` | `start_login()` |
| `OpenSaml4AuthenticationProvider` | `SamlAuthenticator` |

## Security Best Practices

1. **Keep `want_assertions_signed(true)`** - the assertion signature is the only proof that the IdP issued it
2. **Use HTTPS** - Always in production. With an `https://` ACS URL the example marks its cookies `Secure`; with an `http://` one, for development only, it does not
3. **Check assertion validity** - NotBefore/NotOnOrAfter (done by `process_response_for`)
4. **Validate audience** - Ensure assertion is for your SP (done by `process_response_for`)
5. **Generic error responses** - log the `SamlError`, return a plain 401
6. **Tie the response to the browser** - keep the request ID in a cookie and pass it to `process_response_for`; the deprecated `process_response` accepts the response to anyone's request
7. **Load the session key from your secret store** - The example generates one at startup, so a restart ends every session and two instances cannot share them
8. **End the session when the IdP says so** - The example does not read `SamlAuthResult::session_not_on_or_after`: the session follows the limits of `SessionConfig`

## Related Examples

- [OAuth2 Google](../oauth2_google/README.md) - OAuth2 social login
- [OIDC Keycloak](../oidc_keycloak/README.md) - OpenID Connect
- [LDAP Authentication](../ldap_auth/README.md) - Directory auth
