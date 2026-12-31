//! Deny-path tests for the request matcher authorizer and the path firewall:
//! encoded paths, non-canonical paths, encoded control characters, trailing
//! slashes, overlapping rules and rules combining several criteria.

// Each integration test compiles its own copy of `common`; this one does not use the test app.
#[allow(dead_code)]
mod common;

use actix_web::middleware::NormalizePath;
use actix_web::{get, http::header, test, web, App, HttpResponse, Responder};

use actix_security::http::security::manager::AuthorizationManager;
use actix_security::http::security::middleware::SecurityTransform;
use actix_security::http::security::web::{Access, RequestMatcherAuthorizer};
use common::{basic_auth, test_authenticator};

#[get("/admin/secret")]
async fn admin_secret() -> impl Responder {
    HttpResponse::Ok().body("secret")
}

#[get("/admin/{id}")]
async fn admin_item() -> impl Responder {
    HttpResponse::Ok().body("admin item")
}

#[get("/api/admin")]
async fn api_admin_exact() -> impl Responder {
    HttpResponse::Ok().body("api admin exact")
}

#[get("/api/admin/x")]
async fn api_admin() -> impl Responder {
    HttpResponse::Ok().body("api admin")
}

#[get("/api/data")]
async fn api_data() -> impl Responder {
    HttpResponse::Ok().body("data")
}

#[get("/open")]
async fn open() -> impl Responder {
    HttpResponse::Ok().body("open")
}

fn authorizer() -> RequestMatcherAuthorizer {
    AuthorizationManager::request_matcher()
        .http_basic()
        .add_matcher("/admin/.*", Access::new().roles(vec!["ADMIN"]))
        .add_matcher("/api/admin/.*", Access::new().roles(vec!["ADMIN"]))
        .add_matcher("/api/.*", Access::new().authorities(vec!["users:read"]))
}

fn authorizer_with_catch_all() -> RequestMatcherAuthorizer {
    authorizer().any_request(Access::new().roles(vec!["ADMIN"]))
}

macro_rules! app {
    ($authorizer:expr) => {
        test::init_service(
            App::new().service(
                web::scope("")
                    .wrap(
                        SecurityTransform::new()
                            .config_authenticator(test_authenticator)
                            .config_authorizer($authorizer),
                    )
                    .service(admin_secret)
                    .service(admin_item)
                    .service(api_admin)
                    .service(api_data)
                    .service(open),
            ),
        )
        .await
    };
}

async fn status_as<S, B>(app: &S, user: &str, uri: &str) -> u16
where
    S: actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse<B>,
        Error = actix_web::Error,
    >,
    B: actix_web::body::MessageBody,
{
    let req = test::TestRequest::get()
        .uri(uri)
        .insert_header((header::AUTHORIZATION, basic_auth(user, user)))
        .to_request();
    test::call_service(app, req).await.status().as_u16()
}

#[actix_web::test]
async fn percent_encoded_path_is_still_authorized() {
    let app = app!(authorizer);

    assert_eq!(status_as(&app, "user", "/admin/secret").await, 403);
    assert_eq!(status_as(&app, "user", "/%61dmin/secret").await, 403);
    assert_eq!(status_as(&app, "user", "/admin/%73ecret").await, 403);
    assert_eq!(status_as(&app, "admin", "/%61dmin/secret").await, 200);
}

#[actix_web::test]
async fn non_canonical_paths_are_rejected_with_400() {
    let app = app!(authorizer);

    for uri in [
        "/admin%2Fsecret",
        "/admin%2fsecret",
        "//admin/secret",
        "/admin/../admin/secret",
        "/admin/./secret",
        "/%2e%2e/admin/secret",
        "/admin%00/secret",
        "/admin%25/secret",
        "/admin%5csecret",
    ] {
        assert_eq!(status_as(&app, "admin", uri).await, 400, "{uri}");
    }
}

#[actix_web::test]
async fn overlapping_rules_resolve_in_insertion_order() {
    for _ in 0..10 {
        let app = app!(authorizer);
        assert_eq!(status_as(&app, "user", "/api/admin/x").await, 403);
        assert_eq!(status_as(&app, "admin", "/api/admin/x").await, 200);
        assert_eq!(status_as(&app, "user", "/api/data").await, 200);
    }
}

#[actix_web::test]
async fn patterns_match_the_whole_path() {
    let app = app!(authorizer);

    // `/api/.*` does not cover `/open`, which has no rule and stays open to
    // authenticated users
    assert_eq!(status_as(&app, "guest", "/open").await, 200);
    // nor does `/admin/.*` cover a path merely containing it
    assert_eq!(status_as(&app, "guest", "/api/data").await, 403);
}

#[actix_web::test]
async fn any_request_rule_applies_to_unmatched_paths() {
    let app = app!(authorizer_with_catch_all);

    assert_eq!(status_as(&app, "guest", "/open").await, 403);
    assert_eq!(status_as(&app, "admin", "/open").await, 200);
}

#[actix_web::test]
async fn unauthenticated_requests_are_challenged() {
    let app = app!(authorizer);

    let req = test::TestRequest::get().uri("/%61dmin/secret").to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 401);
    assert!(resp.headers().contains_key(header::WWW_AUTHENTICATE));
}

#[actix_web::test]
#[should_panic(expected = "invalid authorization pattern")]
async fn invalid_pattern_panics_at_configuration() {
    let _ = RequestMatcherAuthorizer::new().add_matcher("/admin/(", Access::new());
}

/// `/admin/**` is a valid regex that matches `/admin` and `/admin/` only.
/// Accepted, the rule would leave `/admin/secret` to every authenticated
/// user.
#[actix_web::test]
#[should_panic(expected = "Ant-style wildcard")]
async fn ant_style_pattern_panics_at_configuration() {
    let _ = RequestMatcherAuthorizer::new()
        .add_matcher("/admin/**", Access::new().roles(vec!["ADMIN"]));
}

fn prefix_authorizer() -> RequestMatcherAuthorizer {
    AuthorizationManager::request_matcher()
        .http_basic()
        .add_matcher("/admin(/.*)?", Access::new().roles(vec!["ADMIN"]))
}

#[actix_web::test]
async fn regex_spelling_of_an_ant_pattern_protects_what_is_under_the_prefix() {
    let app = app!(prefix_authorizer);

    for uri in [
        "/admin/secret",
        "/admin/42",
        "/admin/secret/",
        "/%61dmin/secret",
    ] {
        assert_eq!(status_as(&app, "user", uri).await, 403, "{uri}");
    }
    assert_eq!(status_as(&app, "admin", "/admin/secret").await, 200);
    assert_eq!(status_as(&app, "user", "/open").await, 200);
}

#[actix_web::test]
async fn encoded_control_characters_are_rejected_with_400() {
    let app = app!(authorizer);

    for uri in [
        "/admin/x%0A",
        "/admin/x%0a",
        "/admin/x%0d",
        "/admin/x%0D%0A",
        "/admin/x%09",
        "/admin/%7Fx",
    ] {
        assert_eq!(status_as(&app, "user", uri).await, 400, "{uri}");
        assert_eq!(status_as(&app, "admin", uri).await, 400, "{uri}");
    }
    // the handler behind `/admin/{id}` stays reachable for admins only
    assert_eq!(status_as(&app, "user", "/admin/x").await, 403);
    assert_eq!(status_as(&app, "admin", "/admin/x").await, 200);
}

#[actix_web::test]
async fn trailing_slash_does_not_escape_an_exact_rule() {
    let app = test::init_service(
        App::new().service(
            web::scope("")
                .wrap(NormalizePath::trim())
                .wrap(
                    SecurityTransform::new()
                        .config_authenticator(test_authenticator)
                        .config_authorizer(|| {
                            AuthorizationManager::request_matcher()
                                .http_basic()
                                .add_matcher("/api/admin", Access::new().roles(vec!["ADMIN"]))
                        }),
                )
                .service(api_admin_exact),
        ),
    )
    .await;

    for uri in ["/api/admin", "/api/admin/"] {
        assert_eq!(status_as(&app, "user", uri).await, 403, "{uri}");
        assert_eq!(status_as(&app, "admin", uri).await, 200, "{uri}");
    }
}

#[get("/files/{name}")]
async fn file(name: web::Path<String>) -> impl Responder {
    HttpResponse::Ok().body(name.into_inner())
}

#[actix_web::test]
async fn encoded_plus_does_not_escape_a_rule_naming_it() {
    let app = test::init_service(
        App::new().service(
            web::scope("")
                .wrap(NormalizePath::trim())
                .wrap(
                    SecurityTransform::new()
                        .config_authenticator(test_authenticator)
                        .config_authorizer(|| {
                            AuthorizationManager::request_matcher()
                                .http_basic()
                                .add_matcher(
                                    r"/files/secret\+plan",
                                    Access::new().roles(vec!["ADMIN"]),
                                )
                        }),
                )
                .service(file),
        ),
    )
    .await;

    // The extractor gives the handler the same name for each of them.
    for uri in [
        "/files/secret+plan",
        "/files/secret%2Bplan",
        "/files/secret%2bplan",
        "/files/%73ecret%2Bplan",
        "/files/secret%2Bplan/",
    ] {
        assert_eq!(status_as(&app, "user", uri).await, 403, "{uri}");
        assert_eq!(status_as(&app, "admin", uri).await, 200, "{uri}");
        let req = test::TestRequest::get()
            .uri(uri)
            .insert_header((header::AUTHORIZATION, basic_auth("admin", "admin")))
            .to_request();
        assert_eq!(test::call_and_read_body(&app, req).await, "secret+plan");
    }

    // An encoded plus stays usable where no rule names it.
    let uri = "/files/bob%2Btest@example.com";
    assert_eq!(status_as(&app, "user", uri).await, 200);
}

#[get("/health")]
async fn health() -> impl Responder {
    HttpResponse::Ok().body("ok")
}

#[actix_web::test]
async fn exact_rule_is_not_held_to_a_stricter_catch_all() {
    let app = test::init_service(
        App::new().service(
            web::scope("")
                .wrap(NormalizePath::trim())
                .wrap(
                    SecurityTransform::new()
                        .config_authenticator(test_authenticator)
                        .config_authorizer(|| {
                            AuthorizationManager::request_matcher()
                                .http_basic()
                                .add_matcher("/health", Access::new().authenticated())
                                .add_matcher("/api/admin", Access::new().roles(vec!["ADMIN"]))
                                .any_request(Access::new().deny_all())
                        }),
                )
                .service(health)
                .service(api_admin_exact)
                .service(open),
        ),
    )
    .await;

    // The rule written for the path decides for it.
    assert_eq!(status_as(&app, "guest", "/health").await, 200);
    assert_eq!(status_as(&app, "user", "/api/admin").await, 403);
    assert_eq!(status_as(&app, "admin", "/api/admin").await, 200);

    // The other spelling matches no pattern and falls to the catch-all, even
    // though `NormalizePath` routes it to the same handler.
    for user in ["guest", "admin"] {
        assert_eq!(status_as(&app, user, "/health/").await, 403, "{user}");
        assert_eq!(status_as(&app, user, "/api/admin/").await, 403, "{user}");
        assert_eq!(status_as(&app, user, "/open").await, 403, "{user}");
    }
}

fn combined_rules() -> RequestMatcherAuthorizer {
    AuthorizationManager::request_matcher()
        .http_basic()
        .add_matcher(
            "/premium/.*",
            Access::new()
                .roles(vec!["USER"])
                .authorities(vec!["premium:access"]),
        )
        .add_matcher(
            "/staff/.*",
            Access::new().roles(vec!["ADMIN"]).authenticated(),
        )
        .add_matcher("/members/.*", Access::new().authenticated())
        .add_matcher("/legacy/.*", Access::new().deny_all().roles(vec!["ADMIN"]))
        .add_matcher("/retired/.*", Access::new().roles(vec!["ADMIN"]).deny_all())
        .add_matcher(
            "/either/.*",
            Access::any_of(vec![
                Access::new().roles(vec!["ADMIN"]),
                Access::new().authorities(vec!["premium:access"]),
            ]),
        )
        .add_matcher("/nobody/.*", Access::new())
}

macro_rules! combined_app {
    () => {
        test::init_service(
            App::new()
                .wrap(
                    SecurityTransform::new()
                        .config_authenticator(test_authenticator)
                        .config_authorizer(combined_rules),
                )
                .default_service(web::to(HttpResponse::Ok)),
        )
        .await
    };
}

#[actix_web::test]
async fn role_and_authority_on_one_rule_are_both_required() {
    let app = combined_app!();

    // `user` holds the USER role but not premium:access.
    assert_eq!(status_as(&app, "user", "/premium/report").await, 403);
    assert_eq!(status_as(&app, "guest", "/premium/report").await, 403);
    assert_eq!(status_as(&app, "premium", "/premium/report").await, 200);
}

#[actix_web::test]
async fn authenticated_does_not_open_a_role_rule() {
    let app = combined_app!();

    assert_eq!(status_as(&app, "user", "/staff/list").await, 403);
    assert_eq!(status_as(&app, "guest", "/staff/list").await, 403);
    assert_eq!(status_as(&app, "admin", "/staff/list").await, 200);

    // Alone, `authenticated()` still grants every logged-in user.
    assert_eq!(status_as(&app, "guest", "/members/home").await, 200);
}

#[actix_web::test]
async fn deny_all_is_final_whatever_the_call_order() {
    let app = combined_app!();

    for uri in ["/legacy/x", "/retired/x", "/nobody/x"] {
        assert_eq!(status_as(&app, "admin", uri).await, 403, "{uri}");
        assert_eq!(status_as(&app, "user", uri).await, 403, "{uri}");
    }
}

#[actix_web::test]
async fn any_of_accepts_either_alternative_and_nothing_else() {
    let app = combined_app!();

    assert_eq!(status_as(&app, "admin", "/either/x").await, 200);
    assert_eq!(status_as(&app, "premium", "/either/x").await, 200);
    assert_eq!(status_as(&app, "user", "/either/x").await, 403);
    assert_eq!(status_as(&app, "guest", "/either/x").await, 403);
}

#[actix_web::test]
async fn combined_rules_still_challenge_anonymous_requests() {
    let app = combined_app!();

    for uri in ["/premium/report", "/staff/list", "/legacy/x", "/either/x"] {
        let res = test::call_service(&app, test::TestRequest::get().uri(uri).to_request()).await;
        assert_eq!(res.status().as_u16(), 401, "{uri}");
    }
}
