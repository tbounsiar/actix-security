//! Integration tests for the saml_auth example.
//!
//! They run the routes of the example itself. The tests play the IdP: they
//! sign the assertions with a key generated for the run, so a refusal is about
//! the check under test and not about a malformed response.

mod common;

#[allow(dead_code)]
#[path = "../src/saml_auth/main.rs"]
mod example;

use std::sync::OnceLock;

use actix_security::http::security::SamlAuthenticator;
use actix_web::cookie::time::format_description::well_known::Rfc3339;
use actix_web::cookie::time::{Duration, OffsetDateTime};
use actix_web::cookie::Key;
use actix_web::http::StatusCode;
use actix_web::{test, web, App};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use common::{csrf_token, refusal_to_start, Browser};
use rsa::pkcs1v15::SigningKey;
use rsa::pkcs8::{EncodePublicKey, LineEnding};
use rsa::sha2::{Digest, Sha256};
use rsa::signature::{SignatureEncoding, Signer};
use rsa::PrivateKey;

const IDP: &str = "https://idp.example.com";
const ENTITY_ID: &str = "http://localhost:8080/saml/metadata";
const ACS_URL: &str = "http://localhost:8080/saml/acs";
const REQUEST_COOKIE: &str = "saml-request";
const USER: &str = "alice@example.org";

fn idp_key() -> &'static PrivateKey {
    static KEY: OnceLock<PrivateKey> = OnceLock::new();
    KEY.get_or_init(|| PrivateKey::new(&mut getrandom::SysRng, 2048).unwrap())
}

/// A response with a signed assertion for `alice`, as the IdP posts it.
///
/// The assertion and `SignedInfo` are written in their canonical form, so the
/// digest and the signature are those of the text. The `NameID` format and the
/// authentication context class are the ones the demo Keycloak sends.
fn saml_response(request_id: &str) -> String {
    const EXC_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
    const DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";

    let time = |offset: i64| {
        let time = OffsetDateTime::now_utc() + Duration::seconds(offset);
        time.replace_nanosecond(0)
            .unwrap()
            .format(&Rfc3339)
            .unwrap()
    };
    let (now, before, after) = (time(0), time(-60), time(60));
    let head = format!(
        r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_assertion-{request_id}" IssueInstant="{now}" Version="2.0"><saml:Issuer>{IDP}</saml:Issuer>"#
    );
    let tail = format!(
        concat!(
            r#"<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">{user}</saml:NameID>"#,
            r#"<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">"#,
            r#"<saml:SubjectConfirmationData InResponseTo="{request_id}" NotOnOrAfter="{after}" Recipient="{acs}"></saml:SubjectConfirmationData>"#,
            r#"</saml:SubjectConfirmation></saml:Subject>"#,
            r#"<saml:Conditions NotBefore="{before}" NotOnOrAfter="{after}"><saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction></saml:Conditions>"#,
            r#"<saml:AuthnStatement AuthnInstant="{now}"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>"#,
            r#"<saml:AttributeStatement><saml:Attribute Name="Role"><saml:AttributeValue>admin</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>"#,
            r#"</saml:Assertion>"#
        ),
        user = USER,
        request_id = request_id,
        after = after,
        before = before,
        now = now,
        acs = ACS_URL,
        audience = ENTITY_ID,
    );

    let digest = STANDARD.encode(Sha256::digest(format!("{head}{tail}")));
    let signed_info = format!(
        concat!(
            r#"<ds:SignedInfo xmlns:ds="{dsig}">"#,
            r#"<ds:CanonicalizationMethod Algorithm="{c14n}"></ds:CanonicalizationMethod>"#,
            r#"<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"></ds:SignatureMethod>"#,
            r##"<ds:Reference URI="#_assertion-{request_id}">"##,
            r#"<ds:Transforms><ds:Transform Algorithm="{dsig}enveloped-signature"></ds:Transform>"#,
            r#"<ds:Transform Algorithm="{c14n}"></ds:Transform></ds:Transforms>"#,
            r#"<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></ds:DigestMethod>"#,
            r#"<ds:DigestValue>{digest}</ds:DigestValue></ds:Reference></ds:SignedInfo>"#
        ),
        dsig = DSIG,
        c14n = EXC_C14N,
        request_id = request_id,
        digest = digest,
    );
    let signature = SigningKey::<Sha256>::new(idp_key().clone()).sign(signed_info.as_bytes());
    let signature = STANDARD.encode(signature.to_bytes());

    STANDARD.encode(format!(
        concat!(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_response-{request_id}" InResponseTo="{request_id}" Version="2.0" IssueInstant="{now}" Destination="{acs}">"#,
            r#"<saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">{idp}</saml:Issuer>"#,
            r#"<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>"#,
            r#"{head}<ds:Signature xmlns:ds="{dsig}">{signed_info}<ds:SignatureValue>{signature}</ds:SignatureValue></ds:Signature>{tail}"#,
            r#"</samlp:Response>"#
        ),
        request_id = request_id,
        now = now,
        acs = ACS_URL,
        idp = IDP,
        head = head,
        dsig = DSIG,
        signed_info = signed_info,
        signature = signature,
        tail = tail,
    ))
}

macro_rules! app {
    () => {
        app!(ACS_URL)
    };
    ($acs_url:expr) => {{
        let certificate = idp_key()
            .to_public_key()
            .to_public_key_pem(LineEnding::LF)
            .unwrap();
        let config = example::saml_config(
            IDP,
            "https://idp.example.com/sso",
            &certificate,
            ENTITY_ID,
            $acs_url,
        );
        let saml = web::Data::new(SamlAuthenticator::new(config).unwrap());
        let key = Key::generate();
        test::init_service(App::new().configure(|cfg| example::routes(cfg, &saml, &key))).await
    }};
}

macro_rules! assert_anonymous {
    ($browser:expr) => {{
        let home = $browser.get("/").await.body;
        assert!(home.contains(r#"action="/saml/login""#), "{home}");
        assert!(home.contains(r#"href="/style.css""#), "{home}");
        assert_eq!($browser.get("/style.css").await.status, StatusCode::OK);
        assert!(!home.contains(USER), "{home}");
    }};
}

#[actix_web::test]
async fn response_to_the_request_of_this_browser_signs_the_user_in() {
    let app = app!();
    let mut browser = Browser::new(&app);
    let before = csrf_token(&browser.get("/").await.body);

    let started = browser.submit("/saml/login").await;
    assert_eq!(started.status, StatusCode::SEE_OTHER);
    assert!(started
        .location
        .starts_with("https://idp.example.com/sso?SAMLRequest="));

    let request_id = browser.cookie(REQUEST_COOKIE).unwrap().to_string();
    let response = saml_response(&request_id);
    // The IdP posts without a CSRF token, and its relay state is not followed.
    let form = [
        ("SAMLResponse", response.as_str()),
        ("RelayState", "https://evil.example.com"),
    ];
    let done = browser.post("/saml/acs", &form).await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{done:?}");
    assert_eq!(done.location, "/");
    assert_eq!(browser.cookie(REQUEST_COOKIE), None);

    let home = browser.get("/").await.body;
    assert!(home.contains(&format!("<code>{USER}</code>")), "{home}");
    assert!(home.contains("ADMIN"), "{home}");
    assert_ne!(csrf_token(&home), before);

    let left = browser.submit("/saml/logout").await;
    assert_eq!(left.status, StatusCode::SEE_OTHER);
    assert_anonymous!(browser);
}

#[actix_web::test]
async fn response_without_a_pending_request_is_refused() {
    let app = app!();

    // A request nobody started, whether the browser claims it or not.
    let mut browser = Browser::new(&app);
    let form = [("SAMLResponse", &*saml_response("_unknown"))];
    let refused = browser.post("/saml/acs", &form).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    assert_anonymous!(browser);

    browser.submit("/saml/login").await;
    let refused = browser.post("/saml/acs", &form).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    assert_anonymous!(browser);
}

#[actix_web::test]
async fn response_to_the_request_of_another_browser_is_refused() {
    let app = app!();
    let mut attacker = Browser::new(&app);
    attacker.submit("/saml/login").await;
    let request_id = attacker.cookie(REQUEST_COOKIE).unwrap().to_string();
    let response = saml_response(&request_id);
    let form = [("SAMLResponse", response.as_str())];

    let mut victim = Browser::new(&app);
    let refused = victim.post("/saml/acs", &form).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    assert_anonymous!(victim);

    victim.submit("/saml/login").await;
    let refused = victim.post("/saml/acs", &form).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    assert_anonymous!(victim);

    // The response itself was good, and served nobody else.
    let done = attacker.post("/saml/acs", &form).await;
    assert_eq!(done.status, StatusCode::SEE_OTHER);
}

#[actix_web::test]
async fn login_and_logout_need_the_csrf_token() {
    let app = app!();
    let mut browser = Browser::new(&app);
    browser.get("/").await;
    for path in ["/saml/login", "/saml/logout"] {
        assert_eq!(browser.post(path, &[]).await.status, StatusCode::FORBIDDEN);
        assert_eq!(
            browser.get(path).await.status,
            StatusCode::METHOD_NOT_ALLOWED
        );
    }
}

#[actix_web::test]
async fn no_route_signs_in_without_a_response() {
    let app = app!();
    let mut browser = Browser::new(&app);
    let absent = browser.get("/saml/demo-response").await;
    assert_eq!(absent.status, StatusCode::NOT_FOUND);
    assert_anonymous!(browser);
}

#[actix_web::test]
async fn request_cookie_is_locked_to_the_host_over_https() {
    let app = app!("https://sp.example.com/saml/acs");
    let mut browser = Browser::new(&app);
    browser.submit("/saml/login").await;

    assert!(browser.cookie("__Host-saml-request").is_some());
    assert_eq!(browser.cookie(REQUEST_COOKIE), None);
}

#[actix_web::test]
async fn example_does_not_start_without_the_idp() {
    let binary = env!("CARGO_BIN_EXE_saml_auth");
    let removed = [
        "SAML_IDP_CERTIFICATE",
        "SAML_IDP_ENTITY_ID",
        "SAML_IDP_SSO_URL",
    ];
    let message = refusal_to_start(binary, &removed, &[]);
    assert!(
        message.contains("SAML_IDP_CERTIFICATE is not set"),
        "{message}"
    );

    // Any readable file: the entity ID is asked for before it is parsed.
    let certificate = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
    let message = refusal_to_start(binary, &removed, &[("SAML_IDP_CERTIFICATE", certificate)]);
    assert!(
        message.contains("SAML_IDP_ENTITY_ID is not set"),
        "{message}"
    );
}
