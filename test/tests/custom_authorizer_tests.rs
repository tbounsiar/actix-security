//! The authorizers of the "Custom Authorizers" guide page, compiled and run:
//! one that wraps the URL rules, one written from scratch and one that
//! decides after an asynchronous call. Each is tested on its deny paths,
//! percent-encoded spellings of a protected path included.

#[allow(dead_code)]
mod common;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use actix_web::body::EitherBody;
use actix_web::dev::{ServiceRequest, ServiceResponse};
use actix_web::http::{header, Method};
use actix_web::{test, web, App, Error, HttpResponse};
use futures_util::future::LocalBoxFuture;

use actix_security::http::security::middleware::SecurityTransform;
use actix_security::http::security::{
    request_path, Access, Authorizer, RequestMatcherAuthorizer, User,
};
use common::{basic_auth, test_authenticator};

/// Serves `/admin` to the listed addresses only, then applies the URL rules
/// of `inner`.
pub struct AdminNetworkAuthorizer {
    inner: RequestMatcherAuthorizer,
    admin_addresses: Vec<IpAddr>,
}

impl<B: 'static> Authorizer<B> for AdminNetworkAuthorizer {
    fn process(
        &self,
        req: ServiceRequest,
        user: Option<&User>,
        next: impl FnOnce(ServiceRequest) -> LocalBoxFuture<'static, Result<ServiceResponse<B>, Error>>
            + 'static,
    ) -> LocalBoxFuture<'static, Result<ServiceResponse<EitherBody<B>>, Error>> {
        let path = request_path(&req);
        if path == "/admin" || path.starts_with("/admin/") {
            let from_admin_network = req
                .peer_addr()
                .is_some_and(|peer| self.admin_addresses.contains(&peer.ip()));
            if !from_admin_network {
                return Box::pin(async move {
                    Ok(req.into_response(HttpResponse::Forbidden().finish().map_into_right_body()))
                });
            }
        }
        self.inner.process(req, user, next)
    }
}

fn admin_network_authorizer() -> AdminNetworkAuthorizer {
    AdminNetworkAuthorizer {
        inner: RequestMatcherAuthorizer::new()
            .http_basic()
            .add_matcher("/admin(/.*)?", Access::new().roles(vec!["ADMIN"]))
            .any_request(Access::new().authenticated()),
        admin_addresses: vec![IpAddr::from([10, 0, 0, 1])],
    }
}

/// Any authenticated user reads, only an `ADMIN` writes.
pub struct ReadOnlyUnlessAdmin;

impl<B: 'static> Authorizer<B> for ReadOnlyUnlessAdmin {
    fn process(
        &self,
        req: ServiceRequest,
        user: Option<&User>,
        next: impl FnOnce(ServiceRequest) -> LocalBoxFuture<'static, Result<ServiceResponse<B>, Error>>
            + 'static,
    ) -> LocalBoxFuture<'static, Result<ServiceResponse<EitherBody<B>>, Error>> {
        let Some(user) = user else {
            return Box::pin(async move {
                Ok(req.into_response(
                    HttpResponse::Unauthorized()
                        .append_header((header::WWW_AUTHENTICATE, "Basic realm=\"api\""))
                        .finish()
                        .map_into_right_body(),
                ))
            });
        };

        let reads = matches!(*req.method(), Method::GET | Method::HEAD);
        if reads || user.has_role("ADMIN") {
            Box::pin(async move { Ok(next(req).await?.map_into_left_body()) })
        } else {
            Box::pin(async move {
                Ok(req.into_response(HttpResponse::Forbidden().finish().map_into_right_body()))
            })
        }
    }
}

fn read_only_unless_admin() -> ReadOnlyUnlessAdmin {
    ReadOnlyUnlessAdmin
}

/// Stands for the client of a policy service.
pub struct PolicyClient;

impl PolicyClient {
    /// `user` may read `/reports` and what is under it; nobody else may.
    async fn allows(&self, username: &str, path: &str) -> Result<bool, std::io::Error> {
        if path.contains("unreachable") {
            return Err(std::io::Error::other("policy service unreachable"));
        }
        Ok(username == "user" && (path == "/reports" || path.starts_with("/reports/")))
    }
}

/// Asks a policy service, and refuses when it does not answer.
pub struct PolicyAuthorizer {
    policies: Arc<PolicyClient>,
}

impl<B: 'static> Authorizer<B> for PolicyAuthorizer {
    fn process(
        &self,
        req: ServiceRequest,
        user: Option<&User>,
        next: impl FnOnce(ServiceRequest) -> LocalBoxFuture<'static, Result<ServiceResponse<B>, Error>>
            + 'static,
    ) -> LocalBoxFuture<'static, Result<ServiceResponse<EitherBody<B>>, Error>> {
        // The future outlives `user` and must not borrow the request it
        // answers: copy what the decision needs.
        let Some(username) = user.map(|user| user.get_username().to_string()) else {
            return Box::pin(async move {
                Ok(req.into_response(
                    HttpResponse::Unauthorized()
                        .append_header((header::WWW_AUTHENTICATE, "Basic realm=\"api\""))
                        .finish()
                        .map_into_right_body(),
                ))
            });
        };
        let path = request_path(&req).to_string();
        let policies = Arc::clone(&self.policies);

        Box::pin(async move {
            let allowed = policies.allows(&username, &path).await.unwrap_or(false);
            if allowed {
                Ok(next(req).await?.map_into_left_body())
            } else {
                Ok(req.into_response(HttpResponse::Forbidden().finish().map_into_right_body()))
            }
        })
    }
}

fn policy_authorizer() -> PolicyAuthorizer {
    PolicyAuthorizer {
        policies: Arc::new(PolicyClient),
    }
}

async fn ok() -> HttpResponse {
    HttpResponse::Ok().finish()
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
                    .route("/admin", web::get().to(ok))
                    .route("/admin/secret", web::get().to(ok))
                    .route("/administrators", web::get().to(ok))
                    .route("/items", web::get().to(ok))
                    .route("/items", web::post().to(ok))
                    .route("/reports/2026", web::get().to(ok))
                    .route("/reports/unreachable", web::get().to(ok))
                    .route("/other", web::get().to(ok)),
            ),
        )
        .await
    };
}

const ADMIN_NETWORK: &str = "10.0.0.1:40000";
const ELSEWHERE: &str = "203.0.113.7:40000";

async fn status<S, B>(app: &S, method: Method, uri: &str, user: Option<&str>, peer: &str) -> u16
where
    S: actix_web::dev::Service<
        actix_http::Request,
        Response = ServiceResponse<B>,
        Error = actix_web::Error,
    >,
    B: actix_web::body::MessageBody,
{
    let mut req = test::TestRequest::default()
        .method(method)
        .uri(uri)
        .peer_addr(peer.parse::<SocketAddr>().unwrap());
    if let Some(user) = user {
        req = req.insert_header((header::AUTHORIZATION, basic_auth(user, user)));
    }
    test::call_service(app, req.to_request())
        .await
        .status()
        .as_u16()
}

#[actix_web::test]
async fn wrapper_refuses_the_admin_area_from_another_network() {
    let app = app!(admin_network_authorizer);

    assert_eq!(
        status(
            &app,
            Method::GET,
            "/admin/secret",
            Some("admin"),
            ADMIN_NETWORK
        )
        .await,
        200
    );
    for uri in [
        "/admin",
        "/admin/secret",
        "/%61dmin/secret",
        "/admin/%73ecret",
    ] {
        assert_eq!(
            status(&app, Method::GET, uri, Some("admin"), ELSEWHERE).await,
            403,
            "{uri}"
        );
        assert_eq!(
            status(&app, Method::GET, uri, None, ELSEWHERE).await,
            403,
            "{uri}"
        );
    }
}

#[actix_web::test]
async fn wrapper_still_applies_the_url_rules() {
    let app = app!(admin_network_authorizer);

    for uri in ["/admin/secret", "/%61dmin/secret"] {
        assert_eq!(
            status(&app, Method::GET, uri, Some("user"), ADMIN_NETWORK).await,
            403,
            "{uri}"
        );
        assert_eq!(
            status(&app, Method::GET, uri, None, ADMIN_NETWORK).await,
            401,
            "{uri}"
        );
    }
    // A path that only shares the prefix is not the admin area.
    assert_eq!(
        status(
            &app,
            Method::GET,
            "/administrators",
            Some("user"),
            ELSEWHERE
        )
        .await,
        200
    );
    assert_eq!(
        status(&app, Method::GET, "/administrators", None, ELSEWHERE).await,
        401
    );
}

#[actix_web::test]
async fn authorizer_written_from_scratch_answers_every_case() {
    let app = app!(read_only_unless_admin);

    assert_eq!(
        status(&app, Method::GET, "/items", None, ELSEWHERE).await,
        401
    );
    assert_eq!(
        status(&app, Method::POST, "/items", None, ELSEWHERE).await,
        401
    );
    assert_eq!(
        status(&app, Method::GET, "/items", Some("user"), ELSEWHERE).await,
        200
    );
    assert_eq!(
        status(&app, Method::POST, "/items", Some("user"), ELSEWHERE).await,
        403
    );
    assert_eq!(
        status(&app, Method::POST, "/%69tems", Some("user"), ELSEWHERE).await,
        403
    );
    assert_eq!(
        status(&app, Method::POST, "/items", Some("admin"), ELSEWHERE).await,
        200
    );
}

#[actix_web::test]
async fn asynchronous_decision_refuses_on_denial_and_on_error() {
    let app = app!(policy_authorizer);

    assert_eq!(
        status(&app, Method::GET, "/reports/2026", Some("user"), ELSEWHERE).await,
        200
    );
    assert_eq!(
        status(
            &app,
            Method::GET,
            "/%72eports/2026",
            Some("user"),
            ELSEWHERE
        )
        .await,
        200
    );
    assert_eq!(
        status(&app, Method::GET, "/reports/2026", Some("guest"), ELSEWHERE).await,
        403
    );
    assert_eq!(
        status(&app, Method::GET, "/other", Some("user"), ELSEWHERE).await,
        403
    );
    assert_eq!(
        status(&app, Method::GET, "/reports/2026", None, ELSEWHERE).await,
        401
    );
    // The policy service fails: the request is refused, not let through.
    assert_eq!(
        status(
            &app,
            Method::GET,
            "/reports/unreachable",
            Some("user"),
            ELSEWHERE
        )
        .await,
        403
    );
}

/// What the guide warns against: the same check on the raw path lets an
/// encoded spelling through to the handler.
#[actix_web::test]
async fn raw_path_does_not_see_an_encoded_spelling() {
    let req = test::TestRequest::with_uri("/%61dmin/secret").to_srv_request();

    assert!(!req.path().starts_with("/admin/"));
    assert!(request_path(&req).starts_with("/admin/"));
}
