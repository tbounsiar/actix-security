# SAML 2.0 Authentication

SAML 2.0 (Security Assertion Markup Language) enables Single Sign-On (SSO) with enterprise identity providers like Okta, Azure AD, ADFS, and Google Workspace.

`process_response_for` verifies the XML signature of the assertion (and of the response when present) with the configured `idp_certificate`, then checks status, `InResponseTo`, `Destination`, issuer, time conditions, audience, authentication context, subject confirmation and replay. See [Assertion Validation](#assertion-validation) for the details and for what is not supported (`EncryptedAssertion`, non-RSA keys).

## Enabling SAML Authentication

Add the `saml` feature to your `Cargo.toml`:

```toml
[dependencies]
actix-security = { version = "0.10", features = ["saml"] }
```

The [route example](#saml-routes) below also uses `is_safe_redirect`, which comes with the `form-login` feature.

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
// Both from the Google admin console; they end with the same idpid
.idp_sso_url("https://accounts.google.com/o/saml2/idp?idpid=C01abcdef")
.idp_entity_id("https://accounts.google.com/o/saml2?idpid=C01abcdef")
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
    .idp_certificate("-----BEGIN CERTIFICATE-----...") // or the bare base64 from the IdP metadata

    // Request settings
    .name_id_format(NameIdFormat::EmailAddress) // Asked for and required (see below)
    .authn_context_class(AuthnContextClass::PasswordProtectedTransport) // Asked for and required (see below)
    .want_assertions_signed(true)           // Default: the assertion must carry a valid signature
    .want_response_signed(false)            // Default: a response signature is verified when present
    .allow_sha1(false)                      // Default: only rsa-sha256 / sha256
    .max_response_size(256 * 1024)          // Default: largest base64 SAMLResponse accepted, in bytes

    // Attribute mapping
    .role_attribute("groups")               // Attribute containing roles
    .role_mapping("erp-administrators", "ADMIN") // Optional: only mapped values give a role
```

### Authentication Level

`authn_context_class` is sent in the `AuthnRequest`, and the assertion must report the same class: another class, or none, fails with `SamlError::AssertionValidationFailed`. Many IdPs do not report the class they were asked for. Keycloak answers `unspecified` by default, others answer a stronger class. Name each one you accept:

```rust
SamlConfig::new()
    // ...
    .authn_context_class(AuthnContextClass::PasswordProtectedTransport)
    .accept_authn_context_class(AuthnContextClass::MultiFactor)
```

`AuthnContextClass::Custom` takes any other URN. Accepting `Unspecified` accepts whatever the IdP does not describe, so it enforces nothing. The class the IdP reported is in `SamlAuthResult::authn_context_class`.

To ask more of one login, set `authn_context` on its request:

```rust
let mut request = saml.create_authn_request();
request.authn_context = Some(AuthnContextClass::MultiFactor);
saml.store_pending_request(&request, Some("/admin".to_string()))?;

let redirect_url = request.to_redirect_url(Some("/admin"));
// Keep request.id in the cookie, as with start_login
```

Its response must report that class, and no other. The classes given to `accept_authn_context_class` stand in for the configured class only: accepted for an ordinary login, they do not answer a request that asks for more. Change the request before `store_pending_request`, which records what it asks for.

The user of the browser decides which login to complete. Before an operation that needs the stronger one, look at `authn_context_class` in the result, not at the fact that a login was started for it.

### The Username

The username of the signed-in user is the `NameID`, as the IdP wrote it and with nothing about where it comes from. Two sources can therefore give one name to two people: two IdPs, each with its `alice`, or an IdP next to local accounts, LDAP or another login. Whatever your application keeps under the username, such as data, an account lock, a remember-me token or roles looked up in your own database, is then shared between them. Whoever chooses names at one IdP can also pick the name of a local administrator.

With a single IdP and no other login there is nothing to do. Otherwise, put the source in the name before the user goes into the session. Use one `SamlConfig` and one `SamlAuthenticator` per IdP, each with its own ACS route, so that the route knows which IdP signed the response:

```rust
use actix_security::http::security::User;

let result = saml.process_response_for(&form.saml_response, expected_request_id)?;

// SAML users have no local password: `{null}` matches none
let user = User::with_encoded_password(
    &format!("saml-corp:{}", result.name_id),
    "{null}".to_string(),
)
.roles(result.user.get_roles())
.authorities(result.user.get_authorities());
```

Choose a prefix that no other login can produce: a local sign-up form must refuse names that start with it. Or look up `(IdP, NameID)` in a table of linked accounts and sign in the account it names. Do not link an account because the email address is the same, unless you trust that IdP for the addresses of that domain.

An email address can be given to someone else one day. `NameIdFormat::Persistent` asks for an identifier that is not reused. `NameIdFormat::Transient` gives a new one at each login, so it cannot name an account.

### Forcing a New Authentication

An IdP reuses the session it has with the user, so a login says that they signed in there at some point, maybe hours ago. `force_authn` asks the IdP to authenticate them again, before a sensitive operation for example:

```rust
let request = saml.create_authn_request().force_authn(true);
saml.store_pending_request(&request, Some("/admin".to_string()))?;

let redirect_url = request.to_redirect_url(Some("/admin"));
// Keep request.id in the cookie, as with start_login
```

The browser can take `ForceAuthn` out of the request on its way to the IdP. So the response to such a request must have an `AuthnInstant` no older than the request, and not in the future, both within `max_clock_skew` (2 minutes by default). Without one it fails with `SamlError::AssertionValidationFailed`, with one that cannot be read with `InvalidTimestamp`, and with an older one with `TimeConditionNotMet`.

This rests on the IdP writing the time of the authentication in `AuthnInstant`. Keycloak 26.4 writes the time of the response, even when it reuses its session, so the check always passes there and proves nothing. To see what yours does, sign in twice in the same browser and compare `SamlAuthResult::authn_instant`: the second value must be the first one. With Keycloak, use OpenID Connect and [`max_authentication_age`](../authentication/oauth2.md) when the date of the authentication matters.

`authn_instant` is `None` when the assertion has no date that can be read, which only the response to a forced request is refused for. As with the class, look at it in the result before the sensitive operation: the user of the browser may complete another login than the one you started for it. A response to no request (`allow_unsolicited_responses(true)`) is held to none of what a request asks for; its `in_response_to` is `None`.

### NameID Format

`name_id_format` is sent in the `AuthnRequest`, and the `NameID` of the assertion must have the same `Format`. Another format, `unspecified` or no `Format` at all fails with `SamlError::AssertionValidationFailed`. `Unspecified` is the default and accepts any format. Set another one when the username matters to your application: the request is not signed, so the browser can ask for a format of its own, and some IdPs then give the same person another name.

The Okta, Azure AD and Google Workspace presets ask for `EmailAddress`. Some IdPs take the format from the settings of the application on their side and not from the request, and answer `unspecified` until it is set there. Set it at the IdP first. If you cannot, name what it sends:

```rust
SamlConfig::new()
    // ...
    .name_id_format(NameIdFormat::EmailAddress)
    .accept_name_id_format(NameIdFormat::Unspecified)
```

The `NameID` becomes the username, so accept only a format whose values you know: `Unspecified` says nothing about what the IdP puts there.

A format set on one request (`request.name_id_format`) follows the rule of `authn_context`: its response must have that format, whatever is accepted for the configured one.

### Request Signing

`AuthnRequest`s go through the HTTP-Redirect binding and are not signed; the SP metadata says `AuthnRequestsSigned="false"`. An IdP that requires signed requests cannot be used.

## SAML Routes

You need to set up routes to handle SAML flow:

```rust
use actix_security::http::security::{is_safe_redirect, SamlAuthenticator}; // is_safe_redirect: feature form-login
use actix_web::cookie::{time::Duration, Cookie, SameSite};
use actix_web::{web, HttpRequest, HttpResponse};
use serde::Deserialize;

#[derive(Deserialize)]
struct SamlResponseForm {
    #[serde(rename = "SAMLResponse")]
    saml_response: String,
}

/// Carries the ID of the pending request from the login to the ACS.
fn request_cookie(request_id: String) -> Cookie<'static> {
    Cookie::build("__Host-saml-request", request_id)
        .path("/")
        .secure(true)
        .http_only(true)
        .same_site(SameSite::None)
        .max_age(Duration::minutes(10))
        .finish()
}

// Start the login
async fn saml_login(saml: web::Data<SamlAuthenticator>) -> HttpResponse {
    // start_login creates and stores the AuthnRequest. The relay state is
    // handed back by process_response_for; it must be a relative path on
    // this application, never a value taken from the request.
    let login = match saml.start_login(Some("/dashboard")) {
        Ok(login) => login,
        Err(e) => {
            // The relay state is too long.
            log::warn!("SAML login refused: {}", e);
            return HttpResponse::BadRequest().finish();
        }
    };

    HttpResponse::Found()
        .insert_header(("Location", login.redirect_url))
        .cookie(request_cookie(login.request_id))
        .finish()
}

// Handle SAML response (Assertion Consumer Service)
async fn saml_acs(
    req: HttpRequest,
    saml: web::Data<SamlAuthenticator>,
    form: web::Form<SamlResponseForm>,
) -> HttpResponse {
    let mut cookie = request_cookie(String::new());
    let sent = req.cookie(cookie.name());
    let expected_request_id = sent.as_ref().map(|sent| sent.value());

    match saml.process_response_for(&form.saml_response, expected_request_id) {
        Ok(auth_result) => {
            // auth_result contains: user, session_index, session_not_on_or_after,
            // authn_context_class, authn_instant, name_id, name_id_format,
            // attributes, relay_state, in_response_to. Store the user in the session,
            // then redirect to the stored relay state after checking it is a
            // local path.
            let target = auth_result
                .relay_state
                .filter(|s| is_safe_redirect(s))
                .unwrap_or_else(|| "/".to_string());
            cookie.make_removal();
            HttpResponse::Found()
                .insert_header(("Location", target))
                .cookie(cookie)
                .finish()
        }
        Err(e) => {
            // The error says which check failed: log it, never send it back.
            // The cookie stays: a forged post must not cancel a login that
            // is still in progress.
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

### Tying the Response to the Browser

`process_response_for` takes the ID of the request this browser started and rejects a response to any other request, pending or not. The pending requests are one table for all browsers. Without the ID, someone with an account at the IdP could sign in, hold the response back and have another user's browser post it to the ACS: that user would be signed in to the attacker's account and leave their data there (login CSRF).

The ID has to come back with the request that the IdP's page sends to the ACS. That request is a cross-site `POST`, and a browser attaches neither `SameSite=Lax` nor `SameSite=Strict` cookies to it. The cookies of `actix-session` are `Lax` by default, so an ID kept in the session does not reach the ACS. Hence the cookie of the example:

- `SameSite=None`, which browsers accept only on a `Secure` cookie, so the ACS has to be served over HTTPS;
- the `__Host-` prefix, which keeps another subdomain from planting an ID of its own in the browser;
- `HttpOnly` and a lifetime of 10 minutes, the time a pending request lasts.

Pass `None` when the cookie is missing: a response that names a request is then rejected.

On a development machine without HTTPS, with the IdP on the same site (both on `localhost`), a `Lax` cookie without `Secure` and without the prefix does the job. The `saml_auth` example picks one or the other from the scheme of `acs_url`.

A response without `InResponseTo` (IdP-initiated login) answers no request, so nothing ties it to a browser. It is rejected unless `allow_unsolicited_responses(true)` is set; set it only if you need that flow.

`web::Form` rejects a body over its own limit before `process_response_for` sees it: 32 KiB by default in current Actix Web 4 releases, 16 KiB in older ones. A response with a certificate and a long list of groups can be larger. Raise the limit on the ACS route only, and no further than your IdP needs:

```rust
App::new().service(
    web::resource("/saml/acs")
        .app_data(web::FormConfig::default().limit(128 * 1024))
        .route(web::post().to(saml_acs)),
)
```

`process_response_for` has its own limit, `max_response_size`, on the `SAMLResponse` value: see [Limits on a response](#limits-on-a-response).

### Session Lifetime

`SamlAuthResult::session_not_on_or_after` is the time at which the IdP wants the session to end, when it sends one (`SessionNotOnOrAfter`). The library refuses a response past it, and does not end your session later: store it with the user and log the user out by then.

### Pending Requests

The requests that wait for a response are kept in memory by the `SamlAuthenticator`, for 10 minutes at most and up to 100,000 of them. When the table is full, a new login takes the place of the oldest one, whose response is then rejected: that user has to log in again. Anyone can start logins, so limit the rate of the login route like that of the ACS (see [Security Considerations](#security-considerations)). The relay state is stored with the request and may take 1024 bytes: `start_login` and `store_pending_request` return `SamlError::RelayStateTooLong` for a longer one. It also travels through the IdP. The SAML bindings specification allows 80 bytes there, so an IdP may refuse more: for a long return path, keep the path in your session and pass a short key.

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

`process_response_for` runs these checks and fails closed on each of them:

- **Signature**: with `want_assertions_signed(true)` (the default) the assertion must carry a valid enveloped XML signature; with `want_response_signed(true)` the response must. Every signature present is verified with the key from `idp_certificate` (`ds:KeyInfo` is ignored). An IdP that signs only the response needs `want_assertions_signed(false).want_response_signed(true)`. See [Signature verification](#signature-verification).
- **InResponseTo**: must equal the request ID passed as `expected_request_id` ([Tying the Response to the Browser](#tying-the-response-to-the-browser)) and name a request stored by `start_login` or `store_pending_request` less than 10 minutes ago. The stored request is removed once the signatures verify, whatever happens next, so a rejected signed response cannot be retried; an unsigned or wrongly signed response leaves it in place. A response without `InResponseTo` is rejected unless `allow_unsolicited_responses(true)` is set. Without that option, a signature must also cover the request ID: either the response itself is signed, or the signed assertion carries `InResponseTo` on a `SubjectConfirmationData`. The SAML Web Browser SSO profile requires the latter of every IdP that answers a request.
- **Status**: must be `urn:oasis:names:tc:SAML:2.0:status:Success`.
- **Destination**: required, must equal `acs_url`.
- **Issuer**: the response and assertion issuer must equal `idp_entity_id`, which is required.
- **Timing**: `Conditions/NotOnOrAfter` is required. It, `NotBefore` and `SessionNotOnOrAfter` must be valid `xs:dateTime` values (`SamlError::InvalidTimestamp` otherwise) and hold at the current time, within `max_clock_skew`.
- **Audience**: the assertion must have an `AudienceRestriction`, and `entity_id` must be one of the audiences of each of them.
- **Authentication context**: the class must be the configured one or an accepted one, when there is one, or the class this request asked for when it is another. See [Authentication Level](#authentication-level).
- **New authentication**: the response to a request sent with `force_authn(true)` must have an `AuthnInstant` no older than that request. See [Forcing a New Authentication](#forcing-a-new-authentication).
- **NameID format**: the `Format` must be the configured one or an accepted one, unless the configured one is `Unspecified`. See [NameID Format](#nameid-format).
- **Subject confirmation**: at least one `SubjectConfirmation` must use the `bearer` method, with `SubjectConfirmationData` whose `Recipient` equals `acs_url` and whose `NotOnOrAfter` (required) and `NotBefore` hold at the current time. Other confirmations are ignored. Any `InResponseTo` on a confirmation must equal the response's.
- **Replay**: the response ID and the assertion ID are remembered until the assertion's `NotOnOrAfter` plus `max_clock_skew`, and a second response reusing either is rejected. Unexpired IDs are never evicted: when the cache (100,000 entries) is full, responses are rejected. The cache lives in the `SamlAuthenticator`, so it is per process; several instances behind a load balancer need sticky sessions or a shared replay store.

The parser is namespace-aware (`roxmltree`, DTDs and entity expansion disabled, with the [limits](#limits-on-a-response) below) and matches elements by namespace URI, so the `samlp:`/`saml:` prefixes of ADFS and Keycloak, the `saml2p:`/`saml2:` prefixes of Okta and Azure AD, and default namespaces all work. Element text is the full text content, comments ignored: `alice<!-- -->@example.com` is `alice@example.com`, not `alice`. A `NameID` with child elements is rejected.

## Limits on a response

Anyone can post to the ACS URL, and a response has to be decoded and parsed before its signature can be checked. These limits bound that work. A response over one of them is rejected:

| Limit | Value | Error |
|-------|-------|-------|
| Base64 `SAMLResponse` value | `max_response_size`, 256 KiB by default | `InvalidResponse` |
| Element nesting | 64 levels | `XmlParsingError` |
| Namespace declarations in scope on an element (its own and its ancestors') | 64 | `XmlParsingError` |
| Attributes on an element, namespace declarations included | 64 | `XmlParsingError` |
| Namespace URI | 512 bytes | `XmlParsingError` |
| Namespace prefix | 64 bytes | `XmlParsingError` |
| Nodes (elements, text, comments, processing instructions) | 100,000 | `XmlParsingError` |
| Canonical form of a signed element | 16 times the size of the response | `SignatureVerificationFailed` |

Elements that declare a namespace are also charged against the size of the response: each one costs the square of the number of declarations in scope on it, and the total may not exceed 32 per byte of XML. A response made of small elements that each declare a namespace passes with 20 declarations in scope and not with 60.

Only `max_response_size` can be changed. `SamlResponse::from_base64` and `SamlResponse::from_xml`, which verify nothing, apply the same limits with the default size.

With these limits, the most expensive response we know how to build at the largest default size takes about 35 ms of CPU in a release build on a desktop machine, and an ordinary one of that size about 2 ms. That cost grows in proportion to `max_response_size`: about 70 ms at 512 KiB, 140 ms at 1 MiB and 290 ms at 2 MiB. Nothing here limits how many responses are posted: see [Security Considerations](#security-considerations).

## Signature verification

Signatures are XML-DSig enveloped signatures, verified with the RSA public key taken from `idp_certificate`. The value can be a PEM `CERTIFICATE` block (with or without the `BEGIN`/`END` lines, so the `X509Certificate` text from the IdP metadata can be pasted as is) or a PEM `PUBLIC KEY` / `RSA PUBLIC KEY` block. `SamlAuthenticator::new` fails with `SamlError::Configuration` when it does not parse, is not RSA or is shorter than 2048 bits.

Accepted algorithms: `SignatureMethod` `rsa-sha256` with `DigestMethod` `sha256`; `rsa-sha1` and `sha1` only with `allow_sha1(true)`. `CanonicalizationMethod` and the second `Transform` must be Exclusive XML Canonicalization 1.0 (`xml-exc-c14n#`, with an optional `InclusiveNamespaces` prefix list) or inclusive Canonical XML 1.0 (`REC-xml-c14n-20010315`); the `#WithComments` variants are rejected. The `Reference` must carry exactly two transforms, `enveloped-signature` then the canonicalization, and nothing else. Anything outside this list fails with `SamlError::SignatureVerificationFailed`.

Signature wrapping is defeated structurally. The document must be a `samlp:Response` with at most one `saml:Assertion`, which must be a direct child of the response; an assertion anywhere else, a second assertion or an `EncryptedAssertion` is rejected before any signature is looked at. A `ds:Signature` only counts for the element that directly contains it, and its single `Reference` must point at that element's own `ID`. There is no lookup by ID over the document, so a valid signature cannot be moved onto another element.

Not supported: `EncryptedAssertion` (rejected with `SamlError::DecryptionFailed`; `want_assertions_encrypted(true)` is a configuration error), non-RSA keys, RSA-PSS, signatures with `Object` or XPath transforms, and signatures over elements other than the response and its assertion.

## Error Handling

`SamlError` is the error type of `SamlAuthenticator::new` and `process_response_for`. Its `Display` output describes the failed check in fixed wording and never includes text from the response, so it is safe to log; do not return it to the client.

```rust
use actix_security::http::security::{SamlError, SamlStatusCode};

match result {
    Err(SamlError::Configuration(msg)) => {}               // invalid SamlConfig
    Err(SamlError::SignatureVerificationFailed(msg)) => {} // missing, invalid or unsupported signature
    Err(SamlError::DecryptionFailed(msg)) => {}            // EncryptedAssertion (not supported)
    Err(SamlError::InvalidResponse(msg)) => {}             // size, InResponseTo, Destination, issuer, replay
    Err(SamlError::XmlParsingError(msg)) => {}             // malformed XML, a limit exceeded, required element missing
    Err(SamlError::InvalidTimestamp(attribute)) => {}      // NotBefore/NotOnOrAfter not an xs:dateTime
    Err(SamlError::TimeConditionNotMet(msg)) => {}         // assertion expired or not yet valid, authentication too old
    Err(SamlError::AudienceRestrictionNotMet(msg)) => {}   // entity_id not an audience
    Err(SamlError::AssertionValidationFailed(msg)) => {}   // missing NotOnOrAfter, issuer, class or NameID format mismatch
    Err(SamlError::IdpError(SamlStatusCode::AuthnFailed, message)) => {} // IdP status
    // Err(SamlError::RelayStateTooLong) comes from start_login
    Err(other) => {}
    Ok(auth_result) => {}
}
```

## Group/Role Mapping

Map SAML attributes to application roles and authorities:

```rust
let config = SamlConfig::new()
    // ... base configuration
    .role_attribute("groups")          // each value becomes a role, in upper case (ASCII letters only)
    .authority_attribute("permissions") // each value becomes an authority
    .default_roles(vec!["USER".to_string()]);
```

Without a mapping, the names chosen at the IdP are your roles: whoever can create a group named `admin` there makes administrators here. Name the values you trust instead:

```rust
let config = SamlConfig::new()
    // ... base configuration
    .role_attribute("groups")
    .role_mapping("erp-administrators", "ADMIN")
    .role_mapping("erp-users", "USER");
```

The value is compared exactly, case included, and the role is used as written. Once one `role_mapping` is set, a value without a mapping gives no role. `default_roles` are given to every user in both cases; the default is `USER`.

`map_attribute("mail", "email")` turns the first value of the `mail` attribute into the authority `email:<value>`. `email` is the only field it takes. Read the other attributes from `SamlAuthResult::attributes`.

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
| `Saml2AuthenticationRequestResolver` | `create_authn_request()`, `start_login()` |
| `Saml2AuthenticationRequestRepository` | the request ID kept by the application and passed to `process_response_for()` |
| `OpenSaml4AuthenticationProvider` | `SamlAuthenticator` |
| `Saml2MetadataFilter` | `generate_metadata()` |

## Security Considerations

1. **Keep signatures required**: `want_assertions_signed(false)` without `want_response_signed(true)` accepts unsigned responses, so anyone who can post to the ACS URL picks the user. Only use it on a development machine.
2. **Use HTTPS**: Always use HTTPS for ACS URL in production
3. **Tie the response to the browser**: call `process_response_for` with the request ID kept for this browser, not the deprecated `process_response`, which accepts the response to anyone's request. See [Tying the Response to the Browser](#tying-the-response-to-the-browser).
4. **Relay state**: `SamlAuthResult::relay_state` is the value your application stored, not the form field posted by the IdP. Still check it with `is_safe_redirect` before redirecting: a filter on `//` alone lets `/\evil.example` through, which browsers read as another host.
5. **Error responses**: return a generic 401 and log the `SamlError`; its message names the failed check.
6. **Certificate Management**: Keep IdP certificates up to date; an IdP key rollover means updating `idp_certificate`
7. **Clock Synchronization**: Ensure servers have synchronized time
8. **Authentication level**: set `authn_context_class` when the application depends on MFA or another kind of authentication. Without it any class is accepted. See [Authentication Level](#authentication-level).
9. **Usernames**: with more than one IdP, or other logins next to SAML, put the source in the username. See [The Username](#the-username).
10. **Rate-limit the login route and the ACS URL**: logins started fast enough push out those of other users ([Pending Requests](#pending-requests)). The ACS accepts unauthenticated posts, and each one is parsed before its signature can be checked. The [limits](#limits-on-a-response) bound the cost of one response, not their number. Put a [rate limiter](./rate-limiting.md) or a reverse proxy limit in front of it.
