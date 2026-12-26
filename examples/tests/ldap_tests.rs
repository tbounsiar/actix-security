//! Integration tests for the ldap_auth example.
//!
//! They run the routes of the example itself, and check that the awaited bind
//! reaches the authorizer and the handlers.

#[allow(dead_code)]
#[path = "../src/ldap_auth/main.rs"]
mod example;

use actix_security_examples::credentials::basic_auth;
use actix_security_examples::server::{assert_forbidden, assert_ok, assert_unauthorized};
use actix_web::{test, App};

macro_rules! app {
    () => {
        test::init_service(App::new().configure(example::routes)).await
    };
}

#[actix_web::test]
async fn valid_credentials_reach_the_handler() {
    let app = app!();
    let req = test::TestRequest::get()
        .uri("/profile")
        .insert_header(("Authorization", basic_auth("john.doe", "password")))
        .to_request();
    let res = test::call_service(&app, req).await;

    assert_ok(&res);
    let body: serde_json::Value = test::read_body_json(res).await;
    assert_eq!(body["username"], "john.doe");
    assert_eq!(body["roles"], serde_json::json!(["ROLE_USERS"]));
}

#[actix_web::test]
async fn admin_group_maps_to_admin_role() {
    let app = app!();
    let req = test::TestRequest::get()
        .uri("/admin")
        .insert_header(("Authorization", basic_auth("admin", "admin123")))
        .to_request();
    let res = test::call_service(&app, req).await;

    assert_ok(&res);
}

#[actix_web::test]
async fn user_without_admin_group_is_forbidden() {
    let app = app!();
    let req = test::TestRequest::get()
        .uri("/admin")
        .insert_header(("Authorization", basic_auth("john.doe", "password")))
        .to_request();
    let res = test::call_service(&app, req).await;

    assert_forbidden(&res);
}

#[actix_web::test]
async fn bad_or_missing_credentials_are_unauthorized() {
    let app = app!();
    for header in [
        Some(basic_auth("john.doe", "wrong")),
        Some(basic_auth("unknown", "password")),
        Some(basic_auth("john.doe", "")),
        None,
    ] {
        let mut req = test::TestRequest::get().uri("/profile");
        if let Some(header) = header {
            req = req.insert_header(("Authorization", header));
        }
        let res = test::call_service(&app, req.to_request()).await;

        assert_unauthorized(&res);
    }
}

#[actix_web::test]
async fn health_is_public_outside_the_secured_scope() {
    let app = app!();
    let req = test::TestRequest::get().uri("/health").to_request();
    let res = test::call_service(&app, req).await;

    assert_ok(&res);
}

#[actix_web::test]
async fn secured_routes_still_reject_anonymous_requests() {
    let app = app!();
    let req = test::TestRequest::get().uri("/admin").to_request();
    let res = test::call_service(&app, req).await;

    assert_unauthorized(&res);
}
