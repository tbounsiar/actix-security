//! `hasPermission` in `#[pre_authorize]`, answered by a `PermissionEvaluator`
//! configured on the middleware.
//!
//! Posts 1 and 2 belong to `alice` and `bob`; looking up post 500 fails.
//! The owner is allowed, another user is denied, and every check is denied
//! when no evaluator is configured or the evaluator fails, including under
//! `not`.

use std::any::Any;

use actix_web::http::StatusCode;
use actix_web::web::{Json, Path};
use actix_web::{get, put, test, web, App, HttpResponse, Responder};
use base64::prelude::*;
use serde::Deserialize;

use actix_security::http::security::manager::AuthorizationManager;
use actix_security::http::security::middleware::SecurityTransform;
use actix_security::http::security::permission::BoxFuture;
use actix_security::http::security::web::{MemoryAuthenticator, RequestMatcherAuthorizer};
use actix_security::http::security::{
    AuthenticatedUser, DelegatingPasswordEncoder, DenyAllPermissionEvaluator, PermissionError,
    PermissionEvaluator, User,
};
use actix_security::pre_authorize;

#[derive(Deserialize)]
struct Post {
    author: String,
}

struct PostPermissions;

impl PostPermissions {
    fn owner(id: &str) -> Result<Option<&'static str>, PermissionError> {
        match id {
            "1" => Ok(Some("alice")),
            "2" => Ok(Some("bob")),
            "500" => Err(PermissionError::new("post store unavailable")),
            _ => Ok(None),
        }
    }
}

impl PermissionEvaluator for PostPermissions {
    fn has_permission<'a>(
        &'a self,
        user: &'a User,
        target: &'a (dyn Any + Send + Sync),
        permission: &'a str,
    ) -> BoxFuture<'a, Result<bool, PermissionError>> {
        Box::pin(async move {
            let Some(post) = target.downcast_ref::<Post>() else {
                return Ok(false);
            };
            Ok(permission == "edit" && post.author == user.get_username())
        })
    }

    fn has_permission_by_id<'a>(
        &'a self,
        user: &'a User,
        target_id: &'a str,
        target_type: &'a str,
        permission: &'a str,
    ) -> BoxFuture<'a, Result<bool, PermissionError>> {
        Box::pin(async move {
            if target_type != "Post" {
                return Ok(false);
            }
            let owner = Self::owner(target_id)?;
            Ok(matches!(permission, "read" | "flagged") && owner == Some(user.get_username()))
        })
    }
}

fn authenticator() -> MemoryAuthenticator {
    MemoryAuthenticator::with_encoder(DelegatingPasswordEncoder::new().allow_plain_text_passwords())
        .with_user(
            User::with_encoded_password("alice", "{noop}alice".into()).roles(&["USER".into()]),
        )
        .with_user(User::with_encoded_password("bob", "{noop}bob".into()).roles(&["USER".into()]))
        .with_user(
            User::with_encoded_password("admin", "{noop}admin".into()).roles(&["ADMIN".into()]),
        )
}

fn authorizer() -> RequestMatcherAuthorizer {
    AuthorizationManager::request_matcher().http_basic()
}

#[pre_authorize("hasPermission(#id, 'Post', 'read')")]
#[get("/posts/{id}")]
async fn read_post(id: Path<u64>, user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().body(format!("{} read {}", user.get_username(), id))
}

#[pre_authorize("hasPermission(#id, 'Comment', 'read')")]
#[get("/comments/{id}")]
async fn read_comment(id: Path<u64>, user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().body(format!("{} read comment {}", user.get_username(), id))
}

#[pre_authorize("hasRole('ADMIN') or hasPermission(#id, 'Post', 'read')")]
#[get("/posts/{id}/admin-or-owner")]
async fn admin_or_owner(id: Path<u64>, user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().body(format!("{} {}", user.get_username(), id))
}

#[pre_authorize("not hasPermission(#id, 'Post', 'flagged')")]
#[get("/posts/{id}/unflagged")]
async fn unflagged(id: Path<u64>, user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().body(format!("{} {}", user.get_username(), id))
}

#[pre_authorize("hasPermission(#post, 'edit')")]
#[put("/posts")]
async fn edit_post(post: Json<Post>, user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().body(format!("{} edited {}", user.get_username(), post.author))
}

macro_rules! app {
    ($transform:expr) => {
        test::init_service(
            App::new().service(
                web::scope("")
                    .wrap($transform)
                    .service(read_post)
                    .service(read_comment)
                    .service(admin_or_owner)
                    .service(unflagged)
                    .service(edit_post),
            ),
        )
        .await
    };
}

fn basic_auth(login: &str) -> String {
    format!(
        "Basic {}",
        BASE64_STANDARD.encode(format!("{login}:{login}"))
    )
}

async fn get_status<S>(app: &S, uri: &str, login: Option<&str>) -> StatusCode
where
    S: actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
{
    let mut req = test::TestRequest::get().uri(uri);
    if let Some(login) = login {
        req = req.insert_header(("Authorization", basic_auth(login)));
    }
    test::call_service(app, req.to_request()).await.status()
}

async fn put_status<S>(app: &S, author: &str, login: &str) -> StatusCode
where
    S: actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse,
        Error = actix_web::Error,
    >,
{
    let req = test::TestRequest::put()
        .uri("/posts")
        .insert_header(("Authorization", basic_auth(login)))
        .set_json(post_body(author))
        .to_request();
    test::call_service(app, req).await.status()
}

fn post_body(author: &str) -> std::collections::HashMap<&'static str, String> {
    std::collections::HashMap::from([("author", author.to_string())])
}

const OK: StatusCode = StatusCode::OK;
const FORBIDDEN: StatusCode = StatusCode::FORBIDDEN;

#[actix_web::test]
async fn owner_allowed_other_user_denied() {
    let app = app!(SecurityTransform::new()
        .config_authenticator(authenticator)
        .config_authorizer(authorizer)
        .permission_evaluator(PostPermissions));

    let cases: &[(&str, &str, StatusCode)] = &[
        ("/posts/1", "alice", OK),
        ("/posts/1", "bob", FORBIDDEN),
        ("/posts/2", "bob", OK),
        ("/posts/2", "alice", FORBIDDEN),
        // Roles do not imply permissions.
        ("/posts/1", "admin", FORBIDDEN),
        // Unknown target id and unknown target type.
        ("/posts/99", "alice", FORBIDDEN),
        ("/comments/1", "alice", FORBIDDEN),
        // Combined with a role check.
        ("/posts/1/admin-or-owner", "admin", OK),
        ("/posts/1/admin-or-owner", "alice", OK),
        ("/posts/1/admin-or-owner", "bob", FORBIDDEN),
        // Negation of a plain denial is a grant, as in Spring.
        ("/posts/1/unflagged", "bob", OK),
        ("/posts/1/unflagged", "alice", FORBIDDEN),
    ];
    for &(uri, login, expected) in cases {
        assert_eq!(
            get_status(&app, uri, Some(login)).await,
            expected,
            "{login} {uri}"
        );
    }

    assert_eq!(put_status(&app, "alice", "alice").await, OK);
    assert_eq!(put_status(&app, "alice", "bob").await, FORBIDDEN);
}

#[actix_web::test]
async fn anonymous_is_unauthorized() {
    let app = app!(SecurityTransform::new()
        .config_authenticator(authenticator)
        .config_authorizer(authorizer)
        .permission_evaluator(PostPermissions));

    assert_eq!(
        get_status(&app, "/posts/1", None).await,
        StatusCode::UNAUTHORIZED
    );
}

#[actix_web::test]
async fn evaluator_error_denies_even_when_negated() {
    let app = app!(SecurityTransform::new()
        .config_authenticator(authenticator)
        .config_authorizer(authorizer)
        .permission_evaluator(PostPermissions));

    assert_eq!(
        get_status(&app, "/posts/500", Some("alice")).await,
        FORBIDDEN
    );
    assert_eq!(
        get_status(&app, "/posts/500/unflagged", Some("alice")).await,
        FORBIDDEN
    );
    // A role that grants on its own short-circuits before the lookup.
    assert_eq!(
        get_status(&app, "/posts/500/admin-or-owner", Some("admin")).await,
        OK
    );
}

#[actix_web::test]
async fn no_evaluator_denies_every_permission_check() {
    let app = app!(SecurityTransform::new()
        .config_authenticator(authenticator)
        .config_authorizer(authorizer));

    let cases: &[(&str, &str, StatusCode)] = &[
        ("/posts/1", "alice", FORBIDDEN),
        ("/posts/2", "bob", FORBIDDEN),
        ("/posts/1/admin-or-owner", "alice", FORBIDDEN),
        ("/posts/1/admin-or-owner", "admin", OK),
        // A missing evaluator is a misconfiguration, not "no permission":
        // the negated check is denied too.
        ("/posts/1/unflagged", "bob", FORBIDDEN),
    ];
    for &(uri, login, expected) in cases {
        assert_eq!(
            get_status(&app, uri, Some(login)).await,
            expected,
            "{login} {uri}"
        );
    }
    assert_eq!(put_status(&app, "alice", "alice").await, FORBIDDEN);
}

#[actix_web::test]
async fn deny_all_evaluator_denies_every_permission() {
    let app = app!(SecurityTransform::new()
        .config_authenticator(authenticator)
        .config_authorizer(authorizer)
        .permission_evaluator(DenyAllPermissionEvaluator));

    assert_eq!(get_status(&app, "/posts/1", Some("alice")).await, FORBIDDEN);
    assert_eq!(put_status(&app, "alice", "alice").await, FORBIDDEN);
    // An explicit DenyAllPermissionEvaluator answers "no", so its negation
    // is a grant, as in Spring.
    assert_eq!(
        get_status(&app, "/posts/1/unflagged", Some("alice")).await,
        OK
    );
}
