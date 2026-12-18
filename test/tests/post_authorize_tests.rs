//! `#[post_authorize]`: the handler runs, then the expression is checked
//! against its result (`returnObject`).
//!
//! Documents 1 and 2 belong to `alice` and `bob`. Users come from the
//! `X-User` header.

use std::sync::atomic::{AtomicUsize, Ordering};

use actix_web::dev::ServiceRequest;
use actix_web::http::StatusCode;
use actix_web::web::{Json, Path};
use actix_web::{get, test, web, App, HttpResponse, Responder};
use serde::Serialize;

use actix_security::http::security::manager::AuthorizationManager;
use actix_security::http::security::middleware::SecurityTransform;
use actix_security::http::security::web::RequestMatcherAuthorizer;
use actix_security::http::security::{AuthenticatedUser, Authenticator, User};
use actix_security::{post_authorize, pre_authorize};

struct HeaderAuthenticator;

impl Authenticator for HeaderAuthenticator {
    fn get_user(&self, req: &ServiceRequest) -> Option<User> {
        let name = req.headers().get("X-User")?.to_str().ok()?;
        let role = if name == "admin" { "ADMIN" } else { "USER" };
        Some(User::new(name.to_string(), String::new()).roles(&[role.to_string()]))
    }
}

fn authenticator() -> HeaderAuthenticator {
    HeaderAuthenticator
}

fn authorizer() -> RequestMatcherAuthorizer {
    AuthorizationManager::request_matcher().http_basic()
}

#[derive(Serialize)]
struct Owner {
    name: String,
}

#[derive(Serialize)]
struct Document {
    id: u64,
    owner: String,
    author: Owner,
}

fn load(id: u64) -> Option<Document> {
    let owner = match id {
        1 => "alice",
        2 => "bob",
        _ => return None,
    };
    Some(Document {
        id,
        owner: owner.to_string(),
        author: Owner {
            name: owner.to_string(),
        },
    })
}

#[post_authorize("returnObject.owner == authentication.name")]
#[get("/documents/{id}")]
async fn document(id: Path<u64>, _user: AuthenticatedUser) -> Json<Document> {
    Json(load(id.into_inner()).unwrap())
}

/// Runs of `counted`, only called by `handler_runs_before_the_check`.
static COUNTED_RUNS: AtomicUsize = AtomicUsize::new(0);

#[post_authorize("returnObject.owner == authentication.name")]
#[get("/counted/{id}")]
async fn counted(id: Path<u64>, _user: AuthenticatedUser) -> Json<Document> {
    COUNTED_RUNS.fetch_add(1, Ordering::SeqCst);
    Json(load(id.into_inner()).unwrap())
}

/// Runs of `both`, only called by `combined_with_pre_authorize`.
static BOTH_RUNS: AtomicUsize = AtomicUsize::new(0);

#[post_authorize("returnObject.author.name == principal.username or hasRole('ADMIN')")]
#[get("/documents/{id}/or-admin")]
async fn document_or_admin(id: Path<u64>, _user: AuthenticatedUser) -> Json<Document> {
    Json(load(id.into_inner()).unwrap())
}

/// An `Err` from the handler is returned without a check.
#[post_authorize("returnObject.owner == authentication.name")]
#[get("/maybe/{id}")]
async fn maybe_document(
    id: Path<u64>,
    _user: AuthenticatedUser,
) -> Result<Json<Document>, actix_web::Error> {
    let id = id.into_inner();
    // `?` and early `return` leave the handler body, not the check.
    if id == 0 {
        return Err(actix_web::error::ErrorBadRequest("bad id"));
    }
    let found = load(id).ok_or_else(|| actix_web::error::ErrorNotFound("no document"))?;
    Ok(Json(found))
}

/// The handler consumes the user parameter; the check uses a copy.
#[post_authorize("returnObject != authentication.name")]
#[get("/whoami-not-me")]
async fn consumes_user(user: AuthenticatedUser) -> String {
    let user: User = user.into_inner();
    user.get_username().to_uppercase()
}

#[post_authorize("returnObject.owner == authentication.name")]
#[get("/impl/{id}")]
async fn impl_responder(id: Path<u64>, _user: AuthenticatedUser) -> impl Responder {
    Json(load(id.into_inner()).unwrap())
}

/// Both macros on one handler: parameters before, result after.
#[post_authorize("returnObject.owner == authentication.name")]
#[pre_authorize("#id != '2'")]
#[get("/both/{id}")]
async fn both(id: Path<u64>, _user: AuthenticatedUser) -> Json<Document> {
    BOTH_RUNS.fetch_add(1, Ordering::SeqCst);
    Json(load(id.into_inner()).unwrap())
}

#[post_authorize("returnObject.owner == authentication.name")]
#[pre_authorize("#id != '2'")]
#[get("/both-result/{id}")]
async fn both_result(
    id: Path<u64>,
    _user: AuthenticatedUser,
) -> Result<Json<Document>, actix_web::Error> {
    let found = load(id.into_inner()).ok_or_else(|| actix_web::error::ErrorNotFound("none"))?;
    Ok(Json(found))
}

/// An unknown client address denies, even negated.
#[post_authorize("not hasIpAddress('10.0.0.0/8')")]
#[get("/not-internal")]
async fn not_internal(_user: AuthenticatedUser) -> HttpResponse {
    HttpResponse::Ok().body("secret")
}

/// No permission evaluator is configured: denied, even negated.
#[post_authorize("not hasPermission('1', 'Document', 'flagged')")]
#[get("/not-flagged")]
async fn not_flagged(_user: AuthenticatedUser) -> HttpResponse {
    HttpResponse::Ok().body("secret")
}

#[post_authorize("denyAll()")]
#[get("/never")]
async fn never(_user: AuthenticatedUser) -> HttpResponse {
    HttpResponse::Ok().body("secret")
}

macro_rules! app {
    () => {
        test::init_service(
            App::new().service(
                web::scope("")
                    .wrap(
                        SecurityTransform::new()
                            .config_authenticator(authenticator)
                            .config_authorizer(authorizer),
                    )
                    .service(document)
                    .service(document_or_admin)
                    .service(maybe_document)
                    .service(consumes_user)
                    .service(impl_responder)
                    .service(both)
                    .service(both_result)
                    .service(counted)
                    .service(not_internal)
                    .service(not_flagged)
                    .service(never),
            ),
        )
        .await
    };
}

const OK: StatusCode = StatusCode::OK;
const FORBIDDEN: StatusCode = StatusCode::FORBIDDEN;

fn get(uri: &str, user: &str) -> test::TestRequest {
    test::TestRequest::get()
        .uri(uri)
        .insert_header(("X-User", user.to_string()))
}

#[actix_web::test]
async fn owner_gets_the_result_other_users_are_denied() {
    let app = app!();

    let res = test::call_service(&app, get("/documents/1", "alice").to_request()).await;
    assert_eq!(res.status(), OK);
    let body = test::read_body(res).await;
    assert!(String::from_utf8_lossy(&body).contains("\"owner\":\"alice\""));

    let res = test::call_service(&app, get("/documents/1", "bob").to_request()).await;
    assert_eq!(res.status(), FORBIDDEN);
    // The denied response carries nothing from the result.
    let body = test::read_body(res).await;
    assert!(!String::from_utf8_lossy(&body).contains("alice"));
}

#[actix_web::test]
async fn handler_runs_before_the_check() {
    let app = app!();
    let res = test::call_service(&app, get("/counted/2", "alice").to_request()).await;
    assert_eq!(res.status(), FORBIDDEN);
    assert_eq!(COUNTED_RUNS.load(Ordering::SeqCst), 1);
}

#[actix_web::test]
async fn nested_fields_and_functions() {
    let app = app!();
    for (user, status) in [("bob", OK), ("alice", FORBIDDEN), ("admin", OK)] {
        let res = test::call_service(&app, get("/documents/2/or-admin", user).to_request()).await;
        assert_eq!(res.status(), status, "{user}");
    }
}

#[actix_web::test]
async fn errors_pass_through_unchecked() {
    let app = app!();
    let status = |uri: &'static str, user: &'static str| {
        let req = get(uri, user).to_request();
        let app = &app;
        async move { test::call_service(app, req).await.status() }
    };
    assert_eq!(status("/maybe/1", "alice").await, OK);
    assert_eq!(status("/maybe/1", "bob").await, FORBIDDEN);
    assert_eq!(status("/maybe/0", "bob").await, StatusCode::BAD_REQUEST);
    assert_eq!(status("/maybe/9", "bob").await, StatusCode::NOT_FOUND);
}

#[actix_web::test]
async fn handler_may_consume_the_user() {
    let app = app!();
    let res = test::call_service(&app, get("/whoami-not-me", "alice").to_request()).await;
    assert_eq!(res.status(), OK);
    // "ALICE" == "ALICE" would be denied: the comparison is exact.
    let res = test::call_service(&app, get("/whoami-not-me", "ALICE").to_request()).await;
    assert_eq!(res.status(), FORBIDDEN);
}

#[actix_web::test]
async fn impl_responder_return_type() {
    let app = app!();
    let res = test::call_service(&app, get("/impl/1", "alice").to_request()).await;
    assert_eq!(res.status(), OK);
    let res = test::call_service(&app, get("/impl/1", "bob").to_request()).await;
    assert_eq!(res.status(), FORBIDDEN);
}

#[actix_web::test]
async fn combined_with_pre_authorize() {
    let app = app!();
    let res = test::call_service(&app, get("/both/1", "alice").to_request()).await;
    assert_eq!(res.status(), OK);
    let res = test::call_service(&app, get("/both/1", "bob").to_request()).await;
    assert_eq!(res.status(), FORBIDDEN);
    assert_eq!(BOTH_RUNS.load(Ordering::SeqCst), 2);
    // Refused by #[pre_authorize] before the handler runs.
    let res = test::call_service(&app, get("/both/2", "bob").to_request()).await;
    assert_eq!(res.status(), FORBIDDEN);
    assert_eq!(BOTH_RUNS.load(Ordering::SeqCst), 2);

    for (uri, user, status) in [
        ("/both-result/1", "alice", OK),
        ("/both-result/1", "bob", FORBIDDEN),
        ("/both-result/2", "bob", FORBIDDEN),
        ("/both-result/9", "bob", StatusCode::NOT_FOUND),
    ] {
        let res = test::call_service(&app, get(uri, user).to_request()).await;
        assert_eq!(res.status(), status, "{uri} {user}");
    }
}

#[actix_web::test]
async fn undecidable_checks_deny_even_negated() {
    let app = app!();
    for uri in ["/not-internal", "/not-flagged"] {
        // No socket peer and no permission evaluator.
        let res = test::call_service(&app, get(uri, "admin").to_request()).await;
        assert_eq!(res.status(), FORBIDDEN, "{uri}");
        let body = test::read_body(res).await;
        assert!(!String::from_utf8_lossy(&body).contains("secret"), "{uri}");
    }
}

#[actix_web::test]
async fn deny_all_and_anonymous() {
    let app = app!();
    let res = test::call_service(&app, get("/never", "admin").to_request()).await;
    assert_eq!(res.status(), FORBIDDEN);
    let body = test::read_body(res).await;
    assert!(!String::from_utf8_lossy(&body).contains("secret"));

    let req = test::TestRequest::get().uri("/documents/1").to_request();
    assert_eq!(
        test::call_service(&app, req).await.status(),
        StatusCode::UNAUTHORIZED
    );
}
