# SAML 2.0 Authentication Example

This example demonstrates SAML 2.0 Single Sign-On (SSO) authentication.

Every response posted to `/saml/acs` must carry an assertion signed by the IdP: the example runs with `want_assertions_signed(true)` and verifies the XML signature with the certificate in `SAML_IDP_CERTIFICATE`. It refuses to start without that variable. The `/saml/demo-response` endpoint only writes a fake user into the session so the home page can be seen without an IdP; it does not go through `process_response_for`.

## Quick Start

Add these dependencies to your `Cargo.toml`:

```toml
[dependencies]
actix-web = "4"
actix-session = { version = "0.10", features = ["cookie-session"] }
actix-security = { version = "0.6", features = ["saml"] }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

## Features

- SAML 2.0 Service Provider (SP) implementation
- SP-initiated SSO flow (HTTP-Redirect binding, DEFLATE-encoded AuthnRequest)
- XML signature verification (rsa-sha256, exclusive and inclusive C14N) with the configured IdP certificate
- Configurable authentication contexts
- Attribute mapping

## Prerequisites

Configure a SAML Identity Provider (IdP) such as:
- **Keycloak** - Open source identity management
- **Okta** - Cloud identity platform
- **Auth0** - Identity-as-a-service
- **SimpleSAMLphp** - Testing IdP
- **Azure AD** - Microsoft identity platform

## Running the Example

```bash
# Set environment variables; SAML_IDP_CERTIFICATE is required
export SAML_ENTITY_ID=http://localhost:8080/saml/metadata
export SAML_IDP_SSO_URL=https://idp.example.com/saml/sso
export SAML_IDP_ENTITY_ID=https://idp.example.com
export SAML_ACS_URL=http://localhost:8080/saml/acs
export SAML_IDP_CERTIFICATE=/path/to/idp-cert.pem

# From the project root
cargo run --bin saml_auth

# Or from the examples directory
cargo run -p actix-security-examples --bin saml_auth
```

The server will start at `http://localhost:8080`.

## Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/` | GET | Home page |
| `/saml/login` | GET | Start SAML login flow |
| `/saml/acs` | POST | Assertion Consumer Service |
| `/saml/metadata` | GET | SP metadata XML |
| `/logout` | GET | Clear session |

## SAML Flow

1. User accesses protected resource on SP
2. SP generates AuthnRequest and redirects to IdP
3. User authenticates at IdP
4. IdP sends SAML Response to SP's ACS URL
5. SP validates response, checks that it answers the request this browser started, and creates session

```text
User                    SP                      IdP
 |                       |                       |
 |--Access protected---->|                       |
 |                       |--AuthnRequest-------->|
 |                       |                       |
 |<-----------Redirect to IdP login page---------|
 |                       |                       |
 |---------------Authenticate------------------>|
 |                       |                       |
 |                       |<----SAML Response-----|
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
    .name_id_format(NameIdFormat::EmailAddress)
    .authn_context_class(AuthnContextClass::PasswordProtectedTransport);
```

## Configuration Options

| Option | Description | Example |
|--------|-------------|---------|
| `entity_id` | SP entity ID | `https://myapp.example.com/saml/metadata` |
| `acs_url` | Assertion Consumer Service URL | `http://localhost:8080/saml/acs` |
| `idp_sso_url` | IdP SSO URL | `https://idp.example.com/saml/sso` |
| `idp_entity_id` | IdP entity ID (required), checked against the response and assertion issuer | `https://idp.example.com` |
| `idp_certificate` | IdP X.509 certificate used to verify signatures (RSA, 2048 bits minimum) | PEM, or the base64 `X509Certificate` from the IdP metadata |
| `name_id_format` | NameID format | `EmailAddress`, `Persistent`, `Transient` |
| `authn_context_class` | Authentication context class asked for and required in the assertion | `PasswordProtectedTransport` |
| `accept_authn_context_class` | Another class accepted in the assertion | `Unspecified`, the one Keycloak reports |
| `want_assertions_signed` | Require a valid signature on the assertion (default `true`) | `false` only with `want_response_signed(true)` or on a development machine |
| `want_response_signed` | Require a valid signature on the response (default `false`) | `true` for an IdP that signs only the response |
| `allow_sha1` | Accept `rsa-sha1` / `sha1` (default `false`) | `true` only for an IdP stuck on SHA-1 |
| `max_response_size` | Largest base64 `SAMLResponse` accepted, in bytes (default 262 144) | Raise only as far as the IdP's responses need |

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

Open `http://localhost:8080/saml/login` and sign in. The `Role` attribute is mapped to roles with `role_attribute("Role")`, upper-cased: `alice` gets `ADMIN` and `USER`. The certificate changes when the container is recreated: fetch it again after `docker compose down`.

## Code Overview

```rust
// SAML configuration
let saml_config = SamlConfig::new()
    .entity_id(&config.entity_id)
    .acs_url(&config.acs_url)
    .idp_sso_url(&config.idp_sso_url)
    .idp_certificate(certificate)
    .want_assertions_signed(true);

// Create authenticator
let saml_authenticator = SamlAuthenticator::new(saml_config.clone())?;

// Generate and remember the AuthnRequest; the relay state is a relative path.
// Its ID goes to the browser in a cookie (see `request_cookie` in main.rs).
let authn_request = saml_authenticator.create_authn_request();
saml_authenticator.store_pending_request(&authn_request, Some("/".to_string()));

// Validate the base64 SAMLResponse form field at the ACS. The second argument
// is the ID read back from the cookie: a response to a request started by
// another browser is rejected.
match saml_authenticator.process_response_for(&form.saml_response, expected_request_id) {
    Ok(result) => {
        let user = SamlUser {
            name_id: result.name_id,
            attributes: result.attributes,
            session_index: result.session_index,
        };
        // result.relay_state is the stored path to redirect to
    }
    Err(e) => {
        log::warn!("SAML validation error: {}", e); // never returned to the client
    }
}
```

## Spring Security Comparison

| Spring Security | Actix Security |
|-----------------|----------------|
| `Saml2LoginConfigurer` | `SamlConfig` |
| `RelyingPartyRegistration` | SP configuration |
| `Saml2AuthenticationRequestFactory` | `create_authn_request()` |
| `OpenSamlAuthenticationProvider` | `SamlAuthenticator` |

## Security Best Practices

1. **Keep `want_assertions_signed(true)`** - the assertion signature is the only proof that the IdP issued it
2. **Use HTTPS** - Always in production
3. **Check assertion validity** - NotBefore/NotOnOrAfter (done by `process_response_for`)
4. **Validate audience** - Ensure assertion is for your SP (done by `process_response_for`)
5. **Generic error responses** - log the `SamlError`, return a plain 401
6. **Use secure bindings** - Prefer HTTP-POST over HTTP-Redirect
7. **Tie the response to the browser** - keep the request ID in a cookie and pass it to `process_response_for`; the deprecated `process_response` accepts the response to anyone's request

## Related Examples

- [OAuth2 Google](../oauth2_google/README.md) - OAuth2 social login
- [OIDC Keycloak](../oidc_keycloak/README.md) - OpenID Connect
- [LDAP Authentication](../ldap_auth/README.md) - Directory auth
