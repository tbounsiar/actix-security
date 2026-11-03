# SAML 2.0 Authentication

SAML 2.0 (Security Assertion Markup Language) enables Single Sign-On (SSO) with enterprise identity providers like Okta, Azure AD, ADFS, and Google Workspace.

**This feature is experimental and must not be used in production.** XML signature verification is not implemented. With the default `want_assertions_signed(true)`, `process_response` rejects every response with `SamlError::SignatureVerificationFailed`. With `want_assertions_signed(false)`, the authenticator accepts whatever is posted to the ACS URL: the `NameID`, roles and attributes of the resulting user are chosen by the sender. See [Assertion Validation](#assertion-validation) for what is and is not checked.

## Enabling SAML Authentication

Add the `saml` feature to your `Cargo.toml`:

```toml
[dependencies]
actix-security = { version = "0.2", features = ["saml"] }
```

## Basic Usage

```rust
use actix_security::http::security::{SamlAuthenticator, SamlConfig};
use actix_web::{App, HttpServer};

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    let saml_config = SamlConfig::new()
        .entity_id("https://myapp.example.com")
        .acs_url("https://myapp.example.com/saml/acs")
        .idp_entity_id("https://idp.example.com")
        .idp_sso_url("https://idp.example.com/sso")
        .idp_certificate(include_str!("../idp_cert.pem"));

    let authenticator = SamlAuthenticator::new(saml_config)
        .expect("Failed to create SAML authenticator");

    HttpServer::new(move || {
        App::new()
            // Configure routes for SAML
            // ...
    })
    .bind("127.0.0.1:8080")?
    .run()
    .await
}
```

## Provider Presets

Use preset configurations for common identity providers:

### Okta

```rust
let config = SamlConfig::okta(
    "dev-123456.okta.com",                  // Okta domain
    "0oa1234567890abcdef",                  // App ID
    "https://myapp.example.com",            // SP Entity ID
)
.acs_url("https://myapp.example.com/saml/acs")
.idp_certificate(include_str!("okta_cert.pem"));
```

### Azure AD

```rust
let config = SamlConfig::azure_ad(
    "tenant-id-here",                       // Azure tenant ID
    "app-id-here",                          // Azure app ID
    "https://myapp.example.com",            // SP Entity ID
)
.acs_url("https://myapp.example.com/saml/acs")
.idp_certificate(include_str!("azure_cert.pem"));
```

### Google Workspace

```rust
let config = SamlConfig::google_workspace(
    "https://myapp.example.com",            // SP Entity ID
    "https://myapp.example.com/saml/acs",   // ACS URL
)
.idp_certificate(include_str!("google_cert.pem"));
```

### ADFS

```rust
let config = SamlConfig::adfs(
    "adfs.company.com",                     // ADFS host
    "https://myapp.example.com",            // SP Entity ID
)
.acs_url("https://myapp.example.com/saml/acs")
.idp_certificate(include_str!("adfs_cert.pem"));
```

## Configuration Options

```rust
SamlConfig::new()
    // Service Provider (your application) settings
    .entity_id("https://myapp.example.com")
    .acs_url("https://myapp.example.com/saml/acs")
    .sls_url("https://myapp.example.com/saml/slo")  // Single Logout Service

    // Identity Provider settings
    .idp_entity_id("https://idp.example.com")
    .idp_sso_url("https://idp.example.com/sso")
    .idp_slo_url("https://idp.example.com/slo")
    .idp_certificate("-----BEGIN CERTIFICATE-----...")

    // Request settings
    .name_id_format(NameIdFormat::EmailAddress)
    .authn_context_class(AuthnContextClass::PasswordProtectedTransport)
    .sign_authn_request(false)              // Sign outgoing AuthnRequest
    .want_assertions_signed(true)           // Default; rejects every response until
                                            // signature verification is implemented

    // Attribute mapping
    .role_attribute("groups")               // Attribute containing roles
```

## SAML Routes

You need to set up routes to handle SAML flow:

```rust
use actix_security::http::security::SamlAuthenticator;
use actix_web::{web, HttpResponse};
use serde::Deserialize;

#[derive(Deserialize)]
struct SamlResponseForm {
    #[serde(rename = "SAMLResponse")]
    saml_response: String,
}

// Initiate SAML login
async fn saml_login(saml: web::Data<SamlAuthenticator>) -> HttpResponse {
    // initiate_login creates and stores the AuthnRequest, returns redirect URL.
    // The relay state is handed back by process_response; it must be a
    // relative path on this application, never a value taken from the request.
    let redirect_url = saml.initiate_login(Some("/dashboard"));

    HttpResponse::Found()
        .insert_header(("Location", redirect_url))
        .finish()
}

// Handle SAML response (Assertion Consumer Service)
async fn saml_acs(
    saml: web::Data<SamlAuthenticator>,
    form: web::Form<SamlResponseForm>,
) -> HttpResponse {
    match saml.process_response(&form.saml_response) {
        Ok(auth_result) => {
            // auth_result contains: user, session_index, name_id, attributes,
            // relay_state. Store the user in the session, then redirect to
            // the stored relay state after checking it is a relative path.
            let target = auth_result
                .relay_state
                .filter(|s| s.starts_with('/') && !s.starts_with("//"))
                .unwrap_or_else(|| "/".to_string());
            HttpResponse::Found()
                .insert_header(("Location", target))
                .finish()
        }
        Err(e) => {
            // The error says which check failed: log it, never send it back.
            log::warn!("SAML authentication failed: {}", e);
            HttpResponse::Unauthorized().body("SAML authentication failed")
        }
    }
}

// Configure routes
App::new()
    .route("/saml/login", web::get().to(saml_login))
    .route("/saml/acs", web::post().to(saml_acs))
```

## SP Metadata Generation

Generate SAML metadata for your IdP:

```rust
// Serve at /saml/metadata
async fn saml_metadata(saml: web::Data<SamlAuthenticator>) -> HttpResponse {
    let metadata = saml.generate_metadata();
    HttpResponse::Ok()
        .content_type("application/xml")
        .body(metadata)
}
```

## Assertion Validation

`process_response` runs these checks and fails closed on each of them:

- **Signature**: not implemented. While `want_assertions_signed` is `true` (the default) every response is rejected with `SamlError::SignatureVerificationFailed`. Nothing verifies that a response comes from the configured IdP; `idp_certificate` is only checked for presence.
- **InResponseTo**: must name a request stored by `initiate_login` or `store_pending_request` less than 10 minutes ago. The stored request is removed before the other checks run, so a rejected response cannot be retried. A response without `InResponseTo` is rejected unless `allow_unsolicited_responses(true)` is set.
- **Status**: must be `urn:oasis:names:tc:SAML:2.0:status:Success`.
- **Destination**: required, must equal `acs_url`.
- **Issuer**: the response and assertion issuer must equal `idp_entity_id` when it is configured.
- **Timing**: `Conditions/NotOnOrAfter` is required. It, `NotBefore` and `SessionNotOnOrAfter` must be valid `xs:dateTime` values (`SamlError::InvalidTimestamp` otherwise) and hold at the current time, within `max_clock_skew`.
- **Audience**: the assertion must list `entity_id` in an `AudienceRestriction`; an assertion without one is rejected.
- **Replay**: the response ID and the assertion ID are remembered (last 10,000 per authenticator) and a second response reusing either is rejected.

The response parser is a string scanner. It tolerates namespace prefixes (`<samlp:Response>`, `<saml:Assertion>`) but does not resolve namespaces, decode XML entities, or handle CDATA sections and comments, and it reads only the first assertion. `SubjectConfirmationData` is not checked and `EncryptedAssertion` is not decrypted.

A production implementation needs a namespace-aware XML parser, exclusive canonicalisation (C14N), XML-DSig verification against `idp_certificate`, and a check that the signed `Reference` covers the assertion that is actually consumed, so that a signature wrapping attack cannot smuggle an unsigned assertion next to a signed one.

## Error Handling

`SamlError` is the error type of `SamlAuthenticator::new` and `process_response`. Its `Display` output describes the failed check in fixed wording and never includes text from the response, so it is safe to log; do not return it to the client.

```rust
use actix_security::http::security::{SamlError, SamlStatusCode};

match result {
    Err(SamlError::Configuration(msg)) => {}               // invalid SamlConfig
    Err(SamlError::SignatureVerificationFailed(msg)) => {} // always, with want_assertions_signed(true)
    Err(SamlError::InvalidResponse(msg)) => {}             // InResponseTo, Destination, issuer, replay
    Err(SamlError::XmlParsingError(msg)) => {}             // required element or attribute missing
    Err(SamlError::InvalidTimestamp(attribute)) => {}      // NotBefore/NotOnOrAfter not an xs:dateTime
    Err(SamlError::TimeConditionNotMet(msg)) => {}         // assertion expired or not yet valid
    Err(SamlError::AudienceRestrictionNotMet(msg)) => {}   // entity_id not an audience
    Err(SamlError::AssertionValidationFailed(msg)) => {}   // missing NotOnOrAfter or NameID, issuer mismatch
    Err(SamlError::IdpError(SamlStatusCode::AuthnFailed, message)) => {} // IdP status
    Err(other) => {}
    Ok(auth_result) => {}
}
```

## Group/Role Mapping

Map SAML attributes to application roles and authorities:

```rust
let config = SamlConfig::new()
    // ... base configuration
    .role_attribute("groups")          // each value becomes an upper-cased role
    .authority_attribute("permissions") // each value becomes an authority
    .default_roles(vec!["USER".to_string()]);
```

## Single Logout (SLO)

Support for SAML Single Logout:

```rust
// Initiate logout; returns None when idp_slo_url is not configured
async fn saml_logout(saml: web::Data<SamlAuthenticator>) -> HttpResponse {
    // name_id and session_index come from the SamlAuthResult stored at login
    let redirect_url = saml.create_logout_request(&name_id, session_index.as_deref());

    // Clear local session
    // ...

    match redirect_url {
        Some(url) => HttpResponse::Found().insert_header(("Location", url)).finish(),
        None => HttpResponse::Found().insert_header(("Location", "/")).finish(),
    }
}
```

## Spring Security Comparison

| Spring Security | Actix Security |
|-----------------|----------------|
| `Saml2LoginConfigurer` | `SamlConfig` |
| `RelyingPartyRegistration` | `SamlConfig` builder methods |
| `Saml2AuthenticationRequestResolver` | `create_authn_request()` |
| `OpenSaml4AuthenticationProvider` | `SamlAuthenticator` |
| `Saml2MetadataFilter` | `generate_metadata()` |

## Security Considerations

1. **Not production ready**: signature verification is missing, so the feature cannot authenticate anyone safely. Keep `want_assertions_signed(true)` (which rejects everything) anywhere reachable from an untrusted network.
2. **Use HTTPS**: Always use HTTPS for ACS URL in production
3. **Relay state**: `SamlAuthResult::relay_state` is the value your application stored, not the form field posted by the IdP. Still check it is a relative path before redirecting.
4. **Error responses**: return a generic 401 and log the `SamlError`; its message names the failed check.
5. **Certificate Management**: Keep IdP certificates up to date
6. **Clock Synchronization**: Ensure servers have synchronized time
7. **Secure Storage**: Protect SP private keys if using signed requests
