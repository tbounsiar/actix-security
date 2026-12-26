//! `hasIpAddress`, `isFullyAuthenticated`, `isRememberMe` and comparisons
//! with `authentication.name` / `principal.username` in `#[pre_authorize]`.
//!
//! Users come from the `X-User` header; `X-Remember-Me: 1` marks the login as
//! a remember-me login. The client address is the socket peer, or the
//! `X-Forwarded-For` entry when the peer is a trusted proxy.

use actix_web::dev::ServiceRequest;
use actix_web::http::StatusCode;
use actix_web::web::{Json, Path};
use actix_web::{get, put, test, web, App, HttpRequest, HttpResponse, Responder};
use serde::Deserialize;

use actix_security::http::security::manager::AuthorizationManager;
use actix_security::http::security::middleware::SecurityTransform;
use actix_security::http::security::web::RequestMatcherAuthorizer;
use actix_security::http::security::{
    client_address, AuthenticatedUser, Authenticator, IpAddressMatcher, User,
};
use actix_security::pre_authorize;

struct HeaderAuthenticator;

impl Authenticator for HeaderAuthenticator {
    fn get_user(&self, req: &ServiceRequest) -> Option<User> {
        let name = req.headers().get("X-User")?.to_str().ok()?;
        let remember_me = req.headers().contains_key("X-Remember-Me");
        let roles = if name == "admin" {
            vec!["ADMIN".to_string()]
        } else {
            vec!["USER".to_string()]
        };
        Some(
            User::new(name.to_string(), String::new())
                .roles(&roles)
                .with_remember_me(remember_me)
                // The middleware must replace whatever the authenticator set.
                .with_remote_address(Some("192.168.1.99".parse().unwrap())),
        )
    }
}

fn authenticator() -> HeaderAuthenticator {
    HeaderAuthenticator
}

fn authorizer() -> RequestMatcherAuthorizer {
    AuthorizationManager::request_matcher().http_basic()
}

#[derive(Deserialize)]
struct Post {
    owner: String,
}

#[pre_authorize("hasIpAddress('192.168.1.0/24')")]
#[get("/office")]
async fn office(_user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok()
}

#[pre_authorize("not hasIpAddress('192.168.1.0/24')")]
#[get("/outside")]
async fn outside(_user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok()
}

#[pre_authorize("hasIpAddress('2001:db8::/32')")]
#[get("/v6")]
async fn v6(_user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok()
}

#[pre_authorize("isFullyAuthenticated()")]
#[get("/sensitive")]
async fn sensitive(_user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok()
}

#[pre_authorize("isRememberMe()")]
#[get("/remembered")]
async fn remembered(_user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok()
}

#[pre_authorize("#username == authentication.name or hasRole('ADMIN')")]
#[get("/users/{username}")]
async fn profile(username: Path<String>, _user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().body(username.into_inner())
}

#[pre_authorize("#post.owner == principal.username")]
#[put("/posts")]
async fn edit_post(post: Json<Post>, _user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().body(post.into_inner().owner)
}

#[pre_authorize("authentication.name != 'bob'")]
#[get("/not-bob")]
async fn not_bob(_user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok()
}

macro_rules! app {
    ($transform:expr) => {
        test::init_service(
            App::new().service(
                web::scope("")
                    .wrap($transform)
                    .service(office)
                    .service(outside)
                    .service(v6)
                    .service(sensitive)
                    .service(remembered)
                    .service(profile)
                    .service(edit_post)
                    .service(not_bob),
            ),
        )
        .await
    };
}

fn transform() -> SecurityTransform<HeaderAuthenticator, RequestMatcherAuthorizer> {
    SecurityTransform::new()
        .config_authenticator(authenticator)
        .config_authorizer(authorizer)
}

fn behind_proxy() -> SecurityTransform<HeaderAuthenticator, RequestMatcherAuthorizer> {
    transform().trusted_proxies([IpAddressMatcher::new("10.0.0.0/8").unwrap()])
}

const OK: StatusCode = StatusCode::OK;
const FORBIDDEN: StatusCode = StatusCode::FORBIDDEN;
const UNAUTHORIZED: StatusCode = StatusCode::UNAUTHORIZED;

fn get(uri: &str, user: &str) -> test::TestRequest {
    test::TestRequest::get()
        .uri(uri)
        .insert_header(("X-User", user.to_string()))
}

macro_rules! status {
    ($app:expr, $req:expr) => {
        test::call_service(&$app, $req.to_request()).await.status()
    };
}

#[actix_web::test]
async fn has_ip_address_uses_the_socket_peer() {
    let app = app!(transform());

    let from = |peer: &str, uri: &str| get(uri, "alice").peer_addr(peer.parse().unwrap());

    assert_eq!(status!(app, from("192.168.1.20:5000", "/office")), OK);
    assert_eq!(
        status!(app, from("192.168.2.20:5000", "/office")),
        FORBIDDEN
    );
    assert_eq!(status!(app, from("192.168.2.20:5000", "/outside")), OK);
    assert_eq!(
        status!(app, from("192.168.1.20:5000", "/outside")),
        FORBIDDEN
    );
    assert_eq!(status!(app, from("[2001:db8::5]:5000", "/v6")), OK);
    assert_eq!(status!(app, from("192.168.1.20:5000", "/v6")), FORBIDDEN);
    // IPv4-mapped peer on a dual-stack listener.
    assert_eq!(
        status!(app, from("[::ffff:192.168.1.20]:5000", "/office")),
        OK
    );
    assert_eq!(
        status!(app, from("[::ffff:192.168.1.20]:5000", "/outside")),
        FORBIDDEN
    );
}

#[actix_web::test]
async fn forwarded_header_is_ignored_by_default() {
    let app = app!(transform());

    let req = get("/office", "alice")
        .peer_addr("203.0.113.7:5000".parse().unwrap())
        .insert_header(("X-Forwarded-For", "192.168.1.20"));
    assert_eq!(status!(app, req), FORBIDDEN);

    // Even from an address that would be a proxy, nothing is trusted.
    let req = get("/office", "alice")
        .peer_addr("10.0.0.5:5000".parse().unwrap())
        .insert_header(("X-Forwarded-For", "192.168.1.20"));
    assert_eq!(status!(app, req), FORBIDDEN);
}

#[actix_web::test]
async fn forwarded_header_from_trusted_proxy() {
    let app = app!(behind_proxy());

    let via_proxy = |xff: &str| {
        get("/office", "alice")
            .peer_addr("10.0.0.5:5000".parse().unwrap())
            .insert_header(("X-Forwarded-For", xff.to_string()))
    };

    assert_eq!(status!(app, via_proxy("192.168.1.20")), OK);
    assert_eq!(status!(app, via_proxy("203.0.113.7")), FORBIDDEN);
    // A client forging the header gets its own address appended by the proxy.
    assert_eq!(
        status!(app, via_proxy("192.168.1.20, 203.0.113.7")),
        FORBIDDEN
    );
    assert_eq!(
        status!(app, via_proxy("203.0.113.7, 192.168.1.20, 10.0.0.9")),
        OK
    );

    // An untrusted peer cannot use the header.
    let req = get("/office", "alice")
        .peer_addr("203.0.113.7:5000".parse().unwrap())
        .insert_header(("X-Forwarded-For", "192.168.1.20"));
    assert_eq!(status!(app, req), FORBIDDEN);
}

macro_rules! nested_app {
    ($outer:expr, $inner:expr) => {
        test::init_service(
            App::new().service(
                web::scope("/outer").wrap($outer).service(outside).service(
                    web::scope("/inner")
                        .wrap($inner)
                        .service(office)
                        .service(outside)
                        .service(proxy_network)
                        .service(address),
                ),
            ),
        )
        .await
    };
}

#[pre_authorize("hasIpAddress('10.0.0.0/8')")]
#[get("/proxy-network")]
async fn proxy_network(_user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok()
}

#[get("/address")]
async fn address(req: HttpRequest) -> impl Responder {
    client_address(&req).map_or_else(|| "unknown".to_string(), |a| a.to_string())
}

#[actix_web::test]
async fn nested_transform_keeps_the_address_resolved_by_the_outer_one() {
    let app = nested_app!(behind_proxy(), transform());
    let via_proxy = |uri: &str, xff: &str| {
        get(uri, "alice")
            .peer_addr("10.0.0.5:5000".parse().unwrap())
            .insert_header(("X-Forwarded-For", xff.to_string()))
    };

    // The proxy is not the client.
    assert_eq!(
        status!(app, via_proxy("/outer/inner/proxy-network", "203.0.113.9")),
        FORBIDDEN
    );
    assert_eq!(
        status!(app, via_proxy("/outer/inner/office", "192.168.1.20")),
        OK
    );
    assert_eq!(
        status!(app, via_proxy("/outer/inner/office", "203.0.113.9")),
        FORBIDDEN
    );
    let req = via_proxy("/outer/inner/address", "192.168.1.20, 203.0.113.9").to_request();
    assert_eq!(test::call_and_read_body(&app, req).await, "203.0.113.9");

    // An address the outer one could not tell stays unknown.
    for uri in [
        "/outer/inner/proxy-network",
        "/outer/inner/office",
        "/outer/inner/outside",
    ] {
        let req = get(uri, "alice").peer_addr("10.0.0.5:5000".parse().unwrap());
        assert_eq!(status!(app, req), FORBIDDEN, "{uri}");
    }
}

#[actix_web::test]
async fn nested_transform_with_its_own_proxies_resolves_the_address_itself() {
    let from_proxy = |xff: &str| {
        get("/outer/inner/address", "alice")
            .peer_addr("10.0.0.5:5000".parse().unwrap())
            .insert_header(("X-Forwarded-For", xff.to_string()))
            .to_request()
    };

    // The outer one lists no proxy: its answer is the proxy.
    let app = nested_app!(transform(), behind_proxy());
    let body = test::call_and_read_body(&app, from_proxy("203.0.113.9")).await;
    assert_eq!(body, "203.0.113.9");

    // The list of the outer one is not added to that of the inner one.
    let other_proxy = transform().trusted_proxies([IpAddressMatcher::new("172.16.0.1").unwrap()]);
    let app = nested_app!(behind_proxy(), other_proxy);
    let body = test::call_and_read_body(&app, from_proxy("203.0.113.9")).await;
    assert_eq!(body, "10.0.0.5");
}

#[actix_web::test]
async fn unknown_client_address_denies_even_negated() {
    let app = app!(behind_proxy());

    // No socket peer at all: the address the authenticator set is not used.
    assert_eq!(status!(app, get("/office", "alice")), FORBIDDEN);
    assert_eq!(status!(app, get("/outside", "alice")), FORBIDDEN);

    // A trusted proxy that sends no X-Forwarded-For: its own address is
    // not used.
    for uri in ["/office", "/outside"] {
        let req = get(uri, "alice").peer_addr("10.0.0.5:5000".parse().unwrap());
        assert_eq!(status!(app, req), FORBIDDEN, "{uri}");
    }

    // Unreadable header from a trusted proxy.
    for uri in ["/office", "/outside"] {
        let req = get(uri, "alice")
            .peer_addr("10.0.0.5:5000".parse().unwrap())
            .insert_header(("X-Forwarded-For", "unknown"));
        assert_eq!(status!(app, req), FORBIDDEN, "{uri}");
    }
}

#[actix_web::test]
async fn anonymous_is_challenged() {
    let app = app!(transform());
    for uri in ["/office", "/outside", "/sensitive", "/not-bob"] {
        let req = test::TestRequest::get()
            .uri(uri)
            .peer_addr("192.168.1.20:5000".parse().unwrap());
        assert_eq!(status!(app, req), UNAUTHORIZED, "{uri}");
    }
}

#[actix_web::test]
async fn remember_me_logins_are_not_fully_authenticated() {
    let app = app!(transform());

    assert_eq!(status!(app, get("/sensitive", "alice")), OK);
    assert_eq!(status!(app, get("/remembered", "alice")), FORBIDDEN);

    let remember_me_login = |uri: &str| get(uri, "alice").insert_header(("X-Remember-Me", "1"));
    assert_eq!(status!(app, remember_me_login("/sensitive")), FORBIDDEN);
    assert_eq!(status!(app, remember_me_login("/remembered")), OK);
}

#[actix_web::test]
async fn principal_compared_with_path_parameter() {
    let app = app!(transform());

    assert_eq!(status!(app, get("/users/alice", "alice")), OK);
    assert_eq!(status!(app, get("/users/bob", "alice")), FORBIDDEN);
    assert_eq!(status!(app, get("/users/Alice", "alice")), FORBIDDEN);
    assert_eq!(status!(app, get("/users/bob", "admin")), OK);
}

#[actix_web::test]
async fn principal_compared_with_json_field() {
    let app = app!(transform());

    let put = |owner: &str, user: &str| {
        test::TestRequest::put()
            .uri("/posts")
            .insert_header(("X-User", user.to_string()))
            .set_json(std::collections::HashMap::from([(
                "owner",
                owner.to_string(),
            )]))
    };
    assert_eq!(status!(app, put("alice", "alice")), OK);
    assert_eq!(status!(app, put("alice", "bob")), FORBIDDEN);
}

#[actix_web::test]
async fn principal_not_equal() {
    let app = app!(transform());

    assert_eq!(status!(app, get("/not-bob", "alice")), OK);
    assert_eq!(status!(app, get("/not-bob", "bob")), FORBIDDEN);
}
