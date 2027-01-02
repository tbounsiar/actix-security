//! Property tests for the way a client spells a path: generated spellings of
//! a protected path are sent through the router, the path firewall and the URL
//! rules together.
//!
//! The example tests of `authorization_bypass_tests.rs` hold the spellings
//! someone thought of; these hold the others.

// Each integration test compiles its own copy of `common`; this one does not use the test app.
#[allow(dead_code)]
mod common;

use actix_web::body::MessageBody;
use actix_web::dev::{Service, ServiceResponse};
use actix_web::http::{header, Uri};
use actix_web::middleware::NormalizePath;
// Not as `test`: the name would also bring the attribute of actix-web, and
// these tests drive the runtime themselves.
use actix_web::test as web_test;
use actix_web::{web, App, HttpResponse};
use proptest::prelude::*;
use proptest::sample::select;
use proptest::test_runner::{Config, TestRunner};

use actix_security::http::security::manager::AuthorizationManager;
use actix_security::http::security::middleware::SecurityTransform;
use actix_security::http::security::web::{Access, RequestMatcherAuthorizer};
use actix_security::http::security::{MemoryAuthenticator, NoOpPasswordEncoder, User};
use common::basic_auth;

const ADMIN_BODY: &[u8] = b"admin";

async fn admin() -> HttpResponse {
    HttpResponse::Ok().body(ADMIN_BODY)
}

async fn open() -> HttpResponse {
    HttpResponse::Ok().body("open")
}

// Not the Argon2 users of `common`: a property sends hundreds of requests, and
// what is tested here is the path, not the password.
fn authenticator() -> MemoryAuthenticator {
    MemoryAuthenticator::with_encoder(NoOpPasswordEncoder)
        .with_user(User::with_encoded_password("admin", "admin".into()).roles(&["ADMIN".into()]))
        .with_user(User::with_encoded_password("user", "user".into()).roles(&["USER".into()]))
}

fn authorizer() -> RequestMatcherAuthorizer {
    AuthorizationManager::request_matcher()
        .http_basic()
        .add_matcher("/admin/.*", Access::new().roles(vec!["ADMIN"]))
}

fn routes(cfg: &mut web::ServiceConfig) {
    cfg.route("/admin/{tail:.*}", web::get().to(admin))
        .route("/{tail:.*}", web::get().to(open));
}

/// Status and body of a `GET`, with the Basic credentials of `user` if any.
async fn get<S, B>(app: &S, user: Option<&str>, uri: &str) -> (u16, Vec<u8>)
where
    S: Service<actix_http::Request, Response = ServiceResponse<B>, Error = actix_web::Error>,
    B: MessageBody,
{
    let mut req = web_test::TestRequest::get().uri(uri);
    if let Some(user) = user {
        req = req.insert_header((header::AUTHORIZATION, basic_auth(user, user)));
    }
    match web_test::try_call_service(app, req.to_request()).await {
        Ok(res) => {
            let status = res.status().as_u16();
            (status, web_test::read_body(res).await.to_vec())
        }
        Err(error) => (error.as_response_error().status_code().as_u16(), Vec::new()),
    }
}

/// `true` for a byte that `http::Uri` takes as it is in a path.
fn uri_safe(byte: u8) -> bool {
    matches!(byte, 0x21 | 0x24..=0x3B | 0x3D | 0x40..=0x5F | 0x61..=0x7A | 0x7C | 0x7E)
}

fn hex_digit(nibble: u8, upper: bool) -> char {
    let digit = char::from_digit(u32::from(nibble), 16).expect("a nibble");
    if upper {
        digit.to_ascii_uppercase()
    } else {
        digit
    }
}

/// `%XX` for every byte of `c`, each hexadecimal digit in its own case.
fn encode(c: char, upper: (bool, bool), out: &mut String) {
    let mut utf8 = [0; 4];
    for byte in c.encode_utf8(&mut utf8).bytes() {
        out.push('%');
        out.push(hex_digit(byte >> 4, upper.0));
        out.push(hex_digit(byte & 0x0f, upper.1));
    }
}

/// `c` as it is when a URI can hold it, percent-encoded otherwise.
fn plain(c: char, out: &mut String) {
    if c.is_ascii() && uri_safe(c as u8) {
        out.push(c);
    } else {
        encode(c, (true, true), out);
    }
}

/// The letters of the rule, and the characters a path reader can take for
/// something else: separators, dots, escapes, controls, a byte above ASCII.
const CHARS: &[char] = &[
    'a', 'd', 'm', 'i', 'n', 'A', 'x', '/', '.', '%', '+', ';', '\\', ' ', '~', '-', '_', '2', '5',
    'e', 'f', 'c', '0', '\t', '\n', '\r', '\0', '\u{7f}', 'é',
];

/// Sequences that were, or could be, read in two ways.
const FRAGMENTS: &[&str] = &[
    "/admin/", "/admin", "admin", "..", "//", "/./", "/../", "/.", "%", "%2", "%zz", "%2e", "%2E",
    "%2f", "%2F", "%5c", "%5C", "%25", "%252f", "%2525", "%00", "%0a", "%0D", "%7f", "%61", "%41",
    "%2b", "%2B", "%3b", "+", ";", "\\",
];

/// One piece of a raw path: a character, plain or encoded, or a fragment.
fn piece() -> impl Strategy<Value = String> {
    prop_oneof![
        3 => select(CHARS).prop_map(|c| {
            let mut out = String::new();
            plain(c, &mut out);
            out
        }),
        3 => (select(CHARS), any::<(bool, bool)>()).prop_map(|(c, upper)| {
            let mut out = String::new();
            encode(c, upper, &mut out);
            out
        }),
        2 => select(FRAGMENTS).prop_map(str::to_owned),
    ]
}

/// `text` with some of its characters percent-encoded, `/` included.
fn any_spelling(text: &'static str) -> impl Strategy<Value = String> {
    prop::collection::vec(any::<(bool, bool, bool)>(), text.chars().count()).prop_map(
        move |choices| {
            let mut out = String::new();
            for (c, (encoded, upper_high, upper_low)) in text.chars().zip(choices) {
                if encoded {
                    encode(c, (upper_high, upper_low), &mut out);
                } else {
                    plain(c, &mut out);
                }
            }
            out
        },
    )
}

/// A raw path, most of the time under some spelling of `/admin/`.
fn raw_path() -> impl Strategy<Value = String> {
    let prefix = prop_oneof![
        4 => any_spelling("admin/"),
        1 => any_spelling("ADMIN/"),
        1 => Just(String::new()),
    ];
    (prefix, prop::collection::vec(piece(), 0..10))
        .prop_map(|(prefix, pieces)| format!("/{prefix}{}", pieces.concat()))
}

/// A canonical path under `/admin/` and one of its harmless spellings: letters,
/// digits, `-` and `_` percent-encoded, never a separator or a dot.
fn harmless_spelling() -> impl Strategy<Value = (String, String)> {
    prop::collection::vec("[a-z0-9_-]{1,6}", 1..4)
        .prop_map(|segments| format!("/admin/{}", segments.join("/")))
        .prop_flat_map(|path| {
            let choices = prop::collection::vec(any::<(bool, bool, bool)>(), path.len());
            (Just(path), choices)
        })
        .prop_map(|(path, choices)| {
            let mut spelling = String::new();
            for (c, (encoded, upper_high, upper_low)) in path.chars().zip(choices) {
                if encoded && c != '/' {
                    encode(c, (upper_high, upper_low), &mut spelling);
                } else {
                    spelling.push(c);
                }
            }
            (path, spelling)
        })
}

fn config() -> Config {
    Config {
        cases: 512,
        // A failing case goes into `authorization_bypass_tests.rs` with its
        // fix, not into a regression file.
        failure_persistence: None,
        ..Config::default()
    }
}

macro_rules! plain_app {
    () => {
        web_test::init_service(
            App::new().service(
                web::scope("")
                    .wrap(
                        SecurityTransform::new()
                            .config_authenticator(authenticator)
                            .config_authorizer(authorizer),
                    )
                    .configure(routes),
            ),
        )
    };
}

// `NormalizePath` registered first runs after `SecurityTransform`: the rules
// see the path before the trailing slash is removed.
macro_rules! normalizing_app {
    () => {
        web_test::init_service(
            App::new().service(
                web::scope("")
                    .wrap(NormalizePath::trim())
                    .wrap(
                        SecurityTransform::new()
                            .config_authenticator(authenticator)
                            .config_authorizer(authorizer),
                    )
                    .configure(routes),
            ),
        )
    };
}

#[test]
fn no_spelling_reaches_the_admin_handler_without_the_role() {
    let system = actix_web::rt::System::new();
    let plain_app = system.block_on(plain_app!());
    let normalizing_app = system.block_on(normalizing_app!());

    let result = TestRunner::new(config()).run(&raw_path(), |raw| {
        prop_assume!(raw.parse::<Uri>().is_ok());
        for user in [None, Some("user")] {
            let (status, body) = system.block_on(get(&plain_app, user, &raw));
            prop_assert!(
                body != ADMIN_BODY,
                "{raw:?} reached the admin handler as {user:?} ({status})"
            );
            let (status, body) = system.block_on(get(&normalizing_app, user, &raw));
            prop_assert!(
                body != ADMIN_BODY,
                "{raw:?} reached the admin handler as {user:?} ({status}), with NormalizePath"
            );
        }
        Ok(())
    });
    if let Err(error) = result {
        panic!("{error}");
    }
}

#[test]
fn a_harmless_spelling_gets_the_decision_of_the_plain_path() {
    let system = actix_web::rt::System::new();
    let plain_app = system.block_on(plain_app!());
    let normalizing_app = system.block_on(normalizing_app!());

    let result = TestRunner::new(config()).run(&harmless_spelling(), |(path, spelling)| {
        for uri in [&path, &spelling] {
            for (user, expected) in [(Some("admin"), 200), (Some("user"), 403), (None, 401)] {
                let (status, body) = system.block_on(get(&plain_app, user, uri));
                prop_assert_eq!(status, expected, "{:?} as {:?}", uri, user);
                prop_assert_eq!(
                    body == ADMIN_BODY,
                    expected == 200,
                    "{:?} as {:?}",
                    uri,
                    user
                );
                let (status, _) = system.block_on(get(&normalizing_app, user, uri));
                prop_assert_eq!(
                    status,
                    expected,
                    "{:?} as {:?}, with NormalizePath",
                    uri,
                    user
                );
            }
        }
        Ok(())
    });
    if let Err(error) = result {
        panic!("{error}");
    }
}
