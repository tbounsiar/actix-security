//! `SecurityContext` behind `SecurityTransform`: the user of the request is
//! readable from code that is not given it, and is the one the extractors see.
//!
//! The outer middleware reads the user from the `X-User` header, the nested
//! one from `X-Inner-User`; roles follow the name (`alice:USER,EDITOR`).

use std::cell::RefCell;

use actix_web::body::{EitherBody, MessageBody};
use actix_web::dev::{ServiceRequest, ServiceResponse};
use actix_web::middleware::{from_fn, Next};
use actix_web::{test, web, App, Error, HttpResponse, Responder};
use futures_util::future::{join, LocalBoxFuture};

use actix_security::http::security::middleware::SecurityTransform;
use actix_security::http::security::{
    Access, Authenticator, Authorizer, OptionalUser, RequestMatcherAuthorizer, RoleHierarchy,
    SecurityContext, User,
};

struct HeaderAuthenticator(&'static str);

impl Authenticator for HeaderAuthenticator {
    fn get_user(&self, req: &ServiceRequest) -> Option<User> {
        let (name, roles) = req.headers().get(self.0)?.to_str().ok()?.split_once(':')?;
        let roles: Vec<String> = roles.split(',').map(String::from).collect();
        Some(User::new(name.to_string(), String::new()).roles(&roles))
    }
}

/// Lets every request through, anonymous ones included.
struct Open;

impl<B: 'static> Authorizer<B> for Open {
    fn process(
        &self,
        req: ServiceRequest,
        _user: Option<&User>,
        next: impl FnOnce(ServiceRequest) -> LocalBoxFuture<'static, Result<ServiceResponse<B>, Error>>
            + 'static,
    ) -> LocalBoxFuture<'static, Result<ServiceResponse<EitherBody<B>>, Error>> {
        Box::pin(async move { Ok(next(req).await?.map_into_left_body()) })
    }
}

fn transform(header: fn() -> HeaderAuthenticator) -> SecurityTransform<HeaderAuthenticator, Open> {
    SecurityTransform::new()
        .config_authenticator(header)
        .config_authorizer(|| Open)
}

fn outer() -> SecurityTransform<HeaderAuthenticator, Open> {
    transform(|| HeaderAuthenticator("X-User"))
}

fn inner() -> SecurityTransform<HeaderAuthenticator, Open> {
    transform(|| HeaderAuthenticator("X-Inner-User"))
}

fn context_name() -> String {
    SecurityContext::get_username().unwrap_or_else(|| "anonymous".to_string())
}

/// The name in the context, before and after an await, and the one the
/// extractor gives.
async fn whoami(user: OptionalUser) -> impl Responder {
    let before = context_name();
    tokio::task::yield_now().await;
    let extracted = user
        .into_inner()
        .map_or_else(|| "anonymous".to_string(), |u| u.get_username().to_string());
    format!("{before} {} {extracted}", context_name())
}

/// A service layer that refuses a role, without being given the user.
async fn comment() -> HttpResponse {
    if SecurityContext::has_role("BANNED") {
        return HttpResponse::Forbidden().finish();
    }
    HttpResponse::Created().finish()
}

fn get(uri: &str, headers: &[(&'static str, &'static str)]) -> actix_http::Request {
    let mut req = test::TestRequest::get().uri(uri);
    for header in headers {
        req = req.insert_header(*header);
    }
    req.to_request()
}

#[actix_web::test]
async fn handler_reads_the_authenticated_user() {
    let app = test::init_service(
        App::new()
            .wrap(outer())
            .route("/whoami", web::get().to(whoami)),
    )
    .await;

    let body = test::call_and_read_body(&app, get("/whoami", &[("X-User", "alice:USER")])).await;
    assert_eq!(body, "alice alice alice");

    // Nothing is left of the previous request.
    let body = test::call_and_read_body(&app, get("/whoami", &[])).await;
    assert_eq!(body, "anonymous anonymous anonymous");
    assert!(!SecurityContext::is_authenticated());
}

#[actix_web::test]
async fn negative_role_check_sees_the_user() {
    let app = test::init_service(
        App::new()
            .wrap(outer())
            .route("/comment", web::get().to(comment)),
    )
    .await;

    for (user, status) in [("alice:USER", 201), ("mallory:USER,BANNED", 403)] {
        let res = test::call_service(&app, get("/comment", &[("X-User", user)])).await;
        assert_eq!(res.status().as_u16(), status, "{user}");
    }
}

#[actix_web::test]
async fn context_user_carries_the_role_hierarchy() {
    let hierarchy = RoleHierarchy::from_hierarchy("ADMIN > USER").unwrap();
    let app = test::init_service(App::new().wrap(outer().role_hierarchy(hierarchy)).route(
        "/",
        web::get().to(|| async { SecurityContext::has_role("USER").to_string() }),
    ))
    .await;

    let body = test::call_and_read_body(&app, get("/", &[("X-User", "root:ADMIN")])).await;
    assert_eq!(body, "true");
}

#[actix_web::test]
async fn context_is_filled_behind_url_rules_and_without_an_authorizer() {
    let with_rules = SecurityTransform::new()
        .config_authenticator(|| HeaderAuthenticator("X-User"))
        .config_authorizer(|| {
            RequestMatcherAuthorizer::new().any_request(Access::new().authenticated())
        });
    let without_authorizer =
        SecurityTransform::<HeaderAuthenticator, RequestMatcherAuthorizer>::new()
            .config_authenticator(|| HeaderAuthenticator("X-User"));
    let app = test::init_service(
        App::new()
            .service(
                web::scope("/rules")
                    .wrap(with_rules)
                    .route("/whoami", web::get().to(whoami)),
            )
            .service(
                web::scope("/bare")
                    .wrap(without_authorizer)
                    .route("/whoami", web::get().to(whoami)),
            ),
    )
    .await;

    for uri in ["/rules/whoami", "/bare/whoami"] {
        let body = test::call_and_read_body(&app, get(uri, &[("X-User", "alice:USER")])).await;
        assert_eq!(body, "alice alice alice", "{uri}");
    }
}

thread_local! {
    static BETWEEN: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

/// Sits between the two middlewares and notes the user on the way in and out.
async fn note_user(
    req: ServiceRequest,
    next: Next<impl MessageBody>,
) -> Result<ServiceResponse<impl MessageBody>, Error> {
    BETWEEN.with_borrow_mut(|names| names.push(context_name()));
    let res = next.call(req).await;
    BETWEEN.with_borrow_mut(|names| names.push(context_name()));
    res
}

#[actix_web::test]
async fn nested_transforms_each_show_their_user() {
    let app = test::init_service(
        App::new().service(
            web::scope("")
                .wrap(inner())
                .wrap(from_fn(note_user))
                .wrap(outer())
                .route("/whoami", web::get().to(whoami))
                .route("/comment", web::get().to(comment)),
        ),
    )
    .await;

    let both = [("X-User", "alice:USER"), ("X-Inner-User", "carol:USER")];
    let body = test::call_and_read_body(&app, get("/whoami", &both)).await;
    assert_eq!(body, "carol carol carol");
    assert_eq!(BETWEEN.take(), ["alice", "alice"]);

    // Nobody for the inner one: the handler still has the outer user, and a
    // role it lacks is not hidden.
    let body = test::call_and_read_body(&app, get("/whoami", &both[..1])).await;
    assert_eq!(body, "alice alice alice");
    let banned = get("/comment", &[("X-User", "mallory:BANNED")]);
    assert_eq!(test::call_service(&app, banned).await.status(), 403);

    let body = test::call_and_read_body(&app, get("/whoami", &both[1..])).await;
    assert_eq!(body, "carol carol carol");
}

#[actix_web::test]
async fn interleaved_requests_do_not_share_a_user() {
    let app = test::init_service(
        App::new()
            .wrap(outer())
            .route("/whoami", web::get().to(whoami)),
    )
    .await;

    let (alice, anonymous) = join(
        test::call_and_read_body(&app, get("/whoami", &[("X-User", "alice:USER")])),
        test::call_and_read_body(&app, get("/whoami", &[])),
    )
    .await;
    assert_eq!(alice, "alice alice alice");
    assert_eq!(anonymous, "anonymous anonymous anonymous");
}

#[actix_web::test]
async fn scopes_opened_by_the_application_keep_working() {
    let app = test::init_service(
        App::new()
            .wrap(outer())
            .route("/whoami", web::get().to(whoami))
            .route(
                "/as-system",
                web::get().to(|| {
                    let system = User::new("system".to_string(), String::new());
                    SecurityContext::run_with(Some(system), async { context_name() })
                }),
            ),
    )
    .await;

    let body = test::call_and_read_body(&app, get("/as-system", &[("X-User", "alice:USER")])).await;
    assert_eq!(body, "system");

    // Around the middleware: replaced by the user of the request, if any.
    let system = User::new("system".to_string(), String::new());
    SecurityContext::run_with(Some(system), async {
        let alice = get("/whoami", &[("X-User", "alice:USER")]);
        let body = test::call_and_read_body(&app, alice).await;
        assert_eq!(body, "alice alice alice");
        let body = test::call_and_read_body(&app, get("/whoami", &[])).await;
        assert_eq!(body, "system system anonymous");
    })
    .await;
}
