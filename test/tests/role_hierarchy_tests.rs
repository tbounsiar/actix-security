//! Role hierarchy tests.
//!
//! With `ADMIN > STAFF > USER` configured on the middleware, a higher role
//! passes checks for the roles below it, in URL rules, `#[secured]`,
//! `#[roles_allowed]` and `#[pre_authorize]`, while a lower role is still
//! denied the routes of a higher one.

use actix_web::http::StatusCode;
use actix_web::{get, test, web, App, HttpResponse, Responder};
use base64::prelude::*;

use actix_security::http::security::manager::AuthorizationManager;
use actix_security::http::security::middleware::SecurityTransform;
use actix_security::http::security::web::{Access, MemoryAuthenticator, RequestMatcherAuthorizer};
use actix_security::http::security::{
    AuthenticatedUser, DelegatingPasswordEncoder, RoleHierarchy, User,
};
use actix_security::{pre_authorize, roles_allowed, secured};

fn authenticator() -> MemoryAuthenticator {
    MemoryAuthenticator::with_encoder(DelegatingPasswordEncoder::new().allow_plain_text_passwords())
        .with_user(
            User::with_encoded_password("admin", "{noop}admin".into()).roles(&["ADMIN".into()]),
        )
        .with_user(
            User::with_encoded_password("staff", "{noop}staff".into()).roles(&["STAFF".into()]),
        )
        .with_user(User::with_encoded_password("user", "{noop}user".into()).roles(&["USER".into()]))
        .with_user(
            User::with_encoded_password("guest", "{noop}guest".into()).roles(&["GUEST".into()]),
        )
        // Holds `ADMIN` as an authority, not as a role.
        .with_user(
            User::with_encoded_password("holder", "{noop}holder".into())
                .authorities(&["ADMIN".into()]),
        )
}

fn authorizer() -> RequestMatcherAuthorizer {
    AuthorizationManager::request_matcher()
        .http_basic()
        .add_matcher("/admin/.*", Access::new().roles(vec!["ADMIN"]))
        .add_matcher("/staff/.*", Access::new().roles(vec!["STAFF"]))
        .add_matcher("/user/.*", Access::new().roles(vec!["USER"]))
}

fn hierarchy() -> RoleHierarchy {
    RoleHierarchy::from_hierarchy("ADMIN > STAFF > USER").expect("valid hierarchy")
}

#[get("/admin/panel")]
async fn admin_panel(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().body(user.get_username().to_string())
}

#[get("/staff/board")]
async fn staff_board(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().body(user.get_username().to_string())
}

#[get("/user/home")]
async fn user_home(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().body(user.get_username().to_string())
}

#[secured("ADMIN")]
#[get("/method/secured-admin")]
async fn secured_admin(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().body(user.get_username().to_string())
}

#[secured("USER")]
#[get("/method/secured-user")]
async fn secured_user(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().body(user.get_username().to_string())
}

#[roles_allowed("STAFF")]
#[get("/method/roles-allowed-staff")]
async fn roles_allowed_staff(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().body(user.get_username().to_string())
}

#[pre_authorize("hasRole('USER')")]
#[get("/method/expr-user")]
async fn expr_user(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().body(user.get_username().to_string())
}

#[pre_authorize("hasAnyRole('ADMIN', 'GUEST')")]
#[get("/method/expr-admin-or-guest")]
async fn expr_admin_or_guest(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().body(user.get_username().to_string())
}

/// Shows that the granted roles are not rewritten by the hierarchy.
#[get("/whoami")]
async fn whoami(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().body(user.get_roles().join(","))
}

macro_rules! app {
    ($transform:expr) => {
        test::init_service(
            App::new().service(
                web::scope("")
                    .wrap($transform)
                    .service(admin_panel)
                    .service(staff_board)
                    .service(user_home)
                    .service(secured_admin)
                    .service(secured_user)
                    .service(roles_allowed_staff)
                    .service(expr_user)
                    .service(expr_admin_or_guest)
                    .service(whoami),
            ),
        )
        .await
    };
}

fn basic_auth(username: &str, password: &str) -> String {
    format!(
        "Basic {}",
        BASE64_STANDARD.encode(format!("{username}:{password}"))
    )
}

async fn status_of<S>(app: &S, uri: &str, login: &str) -> StatusCode
where
    S: actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
{
    let req = test::TestRequest::get()
        .uri(uri)
        .insert_header(("Authorization", basic_auth(login, login)))
        .to_request();
    test::call_service(app, req).await.status()
}

/// (uri, login, expected status) with `ADMIN > STAFF > USER`.
const WITH_HIERARCHY: &[(&str, &str, StatusCode)] = &[
    // URL rules
    ("/admin/panel", "admin", StatusCode::OK),
    ("/admin/panel", "staff", StatusCode::FORBIDDEN),
    ("/admin/panel", "user", StatusCode::FORBIDDEN),
    ("/admin/panel", "guest", StatusCode::FORBIDDEN),
    ("/admin/panel", "holder", StatusCode::FORBIDDEN),
    ("/staff/board", "admin", StatusCode::OK),
    ("/staff/board", "staff", StatusCode::OK),
    ("/staff/board", "user", StatusCode::FORBIDDEN),
    ("/user/home", "admin", StatusCode::OK),
    ("/user/home", "staff", StatusCode::OK),
    ("/user/home", "user", StatusCode::OK),
    ("/user/home", "guest", StatusCode::FORBIDDEN),
    ("/user/home", "holder", StatusCode::FORBIDDEN),
    // #[secured]
    ("/method/secured-admin", "admin", StatusCode::OK),
    ("/method/secured-admin", "staff", StatusCode::FORBIDDEN),
    ("/method/secured-admin", "user", StatusCode::FORBIDDEN),
    ("/method/secured-user", "admin", StatusCode::OK),
    ("/method/secured-user", "staff", StatusCode::OK),
    ("/method/secured-user", "guest", StatusCode::FORBIDDEN),
    // #[roles_allowed]
    ("/method/roles-allowed-staff", "admin", StatusCode::OK),
    ("/method/roles-allowed-staff", "staff", StatusCode::OK),
    ("/method/roles-allowed-staff", "user", StatusCode::FORBIDDEN),
    // #[pre_authorize] expressions
    ("/method/expr-user", "admin", StatusCode::OK),
    ("/method/expr-user", "staff", StatusCode::OK),
    ("/method/expr-user", "guest", StatusCode::FORBIDDEN),
    ("/method/expr-user", "holder", StatusCode::FORBIDDEN),
    ("/method/expr-admin-or-guest", "admin", StatusCode::OK),
    ("/method/expr-admin-or-guest", "guest", StatusCode::OK),
    (
        "/method/expr-admin-or-guest",
        "staff",
        StatusCode::FORBIDDEN,
    ),
    ("/method/expr-admin-or-guest", "user", StatusCode::FORBIDDEN),
];

#[actix_web::test]
async fn hierarchy_applies_to_every_role_check() {
    let app = app!(SecurityTransform::new()
        .config_authenticator(authenticator)
        .config_authorizer(authorizer)
        .role_hierarchy(hierarchy()));

    for &(uri, login, expected) in WITH_HIERARCHY {
        assert_eq!(status_of(&app, uri, login).await, expected, "{login} {uri}");
    }
}

#[actix_web::test]
async fn lower_role_is_denied_admin_route() {
    let app = app!(SecurityTransform::new()
        .config_authenticator(authenticator)
        .config_authorizer(authorizer)
        .role_hierarchy(hierarchy()));

    for login in ["staff", "user", "guest", "holder"] {
        assert_eq!(
            status_of(&app, "/admin/panel", login).await,
            StatusCode::FORBIDDEN,
            "{login}"
        );
        assert_eq!(
            status_of(&app, "/method/secured-admin", login).await,
            StatusCode::FORBIDDEN,
            "{login}"
        );
    }

    let anonymous = test::TestRequest::get().uri("/admin/panel").to_request();
    assert_eq!(
        test::call_service(&app, anonymous).await.status(),
        StatusCode::UNAUTHORIZED
    );
}

#[actix_web::test]
async fn hierarchy_does_not_rewrite_granted_roles() {
    let app = app!(SecurityTransform::new()
        .config_authenticator(authenticator)
        .config_authorizer(authorizer)
        .role_hierarchy(hierarchy()));

    let req = test::TestRequest::get()
        .uri("/whoami")
        .insert_header(("Authorization", basic_auth("admin", "admin")))
        .to_request();
    let body = test::call_and_read_body(&app, req).await;
    assert_eq!(body, "ADMIN");
}

#[actix_web::test]
async fn without_hierarchy_roles_are_exact() {
    let app = app!(SecurityTransform::new()
        .config_authenticator(authenticator)
        .config_authorizer(authorizer));

    for &(uri, login, expected) in &[
        ("/admin/panel", "admin", StatusCode::OK),
        ("/staff/board", "admin", StatusCode::FORBIDDEN),
        ("/user/home", "admin", StatusCode::FORBIDDEN),
        ("/user/home", "staff", StatusCode::FORBIDDEN),
        ("/user/home", "user", StatusCode::OK),
        ("/method/secured-user", "admin", StatusCode::FORBIDDEN),
        (
            "/method/roles-allowed-staff",
            "admin",
            StatusCode::FORBIDDEN,
        ),
        ("/method/expr-user", "admin", StatusCode::FORBIDDEN),
        ("/method/expr-user", "user", StatusCode::OK),
    ] {
        assert_eq!(status_of(&app, uri, login).await, expected, "{login} {uri}");
    }
}
