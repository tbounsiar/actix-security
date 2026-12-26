//! Integration tests for the ldap_auth example.
//!
//! `LdapAuthenticator` is given to `SecurityTransform` directly: these tests
//! check that the awaited bind reaches the authorizer and the handlers.

use actix_security::http::security::middleware::SecurityTransform;
use actix_security::http::security::web::{Access, RequestMatcherAuthorizer};
use actix_security::http::security::{
    AuthenticatedUser, AuthorizationManager, LdapAuthenticator, LdapConfig, MockLdapClient,
};
use actix_security_examples::credentials::basic_auth;
use actix_security_examples::server::{assert_forbidden, assert_ok, assert_unauthorized};
use actix_web::{get, test, web, App, HttpResponse, Responder};
use std::collections::HashMap;

#[get("/profile")]
async fn profile(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().body(user.get_username().to_string())
}

#[get("/admin")]
async fn admin(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().body(format!("Admin: {}", user.get_username()))
}

#[get("/health")]
async fn health() -> impl Responder {
    HttpResponse::Ok().body("healthy")
}

fn authenticator() -> LdapAuthenticator {
    let mock = MockLdapClient::new();
    mock.add_user(
        "john.doe",
        "password",
        HashMap::new(),
        vec!["cn=users,ou=groups,dc=example,dc=com".to_string()],
    );
    mock.add_user(
        "admin",
        "admin123",
        HashMap::new(),
        vec![
            "cn=users,ou=groups,dc=example,dc=com".to_string(),
            "cn=admins,ou=groups,dc=example,dc=com".to_string(),
        ],
    );
    let config = LdapConfig::new("ldaps://ldap.example.com")
        .base_dn("dc=example,dc=com")
        .role_prefix("ROLE_")
        .convert_to_uppercase(true);
    LdapAuthenticator::new(config, mock).expect("valid LDAP configuration")
}

fn authorizer() -> RequestMatcherAuthorizer {
    AuthorizationManager::request_matcher()
        .http_basic()
        .add_matcher("/admin.*", Access::new().roles(vec!["ROLE_ADMINS"]))
        .add_matcher("/profile.*", Access::new().roles(vec!["ROLE_USERS"]))
}

macro_rules! app {
    () => {
        test::init_service(
            App::new().service(health).service(
                web::scope("")
                    .wrap(
                        SecurityTransform::new()
                            .config_authenticator(authenticator)
                            .config_authorizer(authorizer),
                    )
                    .service(profile)
                    .service(admin),
            ),
        )
        .await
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
    assert_eq!(test::read_body(res).await, "john.doe");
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
