//! `ErrorPages` around the security macros and the URL rules.

use actix_security::http::security::manager::AuthorizationManager;
use actix_security::http::security::middleware::SecurityTransform;
use actix_security::http::security::{
    Access, AuthenticatedUser, Authenticator, ErrorPages, SecurityHeaders, User,
};
use actix_security::secured;
use actix_web::dev::ServiceRequest;
use actix_web::http::StatusCode;
use actix_web::test::{call_service, init_service, read_body, TestRequest};
use actix_web::{get, web, App, HttpResponse, Responder};

struct Reader;

impl Authenticator for Reader {
    fn get_user(&self, _req: &ServiceRequest) -> Option<User> {
        Some(User::new("reader".to_string(), String::new()).roles(&["READER".to_string()]))
    }
}

#[secured("EDITOR")]
#[get("/shelves/{shelf}/books/{book}/edit")]
async fn edit(_user: AuthenticatedUser, _path: web::Path<(String, u32)>) -> impl Responder {
    HttpResponse::Ok().body("edited")
}

#[secured("READER")]
#[get("/shelves/{shelf}/books/{book}")]
async fn book(_user: AuthenticatedUser, path: web::Path<(String, u32)>) -> impl Responder {
    HttpResponse::Ok().body(format!("{} {}", path.0, path.1))
}

async fn get_as_browser(uri: &str, accept: &str) -> (StatusCode, String) {
    let app = init_service(
        App::new()
            .wrap(
                SecurityTransform::new()
                    .config_authenticator(|| Reader)
                    .config_authorizer(|| {
                        AuthorizationManager::request_matcher()
                            .add_matcher("/admin/.*", Access::new().roles(vec!["ADMIN"]))
                    }),
            )
            .wrap(ErrorPages::new())
            .wrap(SecurityHeaders::strict())
            .service(edit)
            .service(book),
    )
    .await;
    let req = TestRequest::get()
        .uri(uri)
        .insert_header(("Accept", accept));
    let res = call_service(&app, req.to_request()).await;
    let status = res.status();
    let body = read_body(res).await;
    (status, String::from_utf8(body.to_vec()).unwrap())
}

#[actix_web::test]
async fn refusal_of_a_macro_has_the_page_of_a_url_rule() {
    let (status, by_macro) = get_as_browser("/shelves/a/books/12/edit", "text/html").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(by_macro.contains("<h1>Access denied</h1>"));

    let (status, by_rule) = get_as_browser("/admin/users", "text/html").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(by_macro, by_rule);
}

#[actix_web::test]
async fn refusal_of_a_macro_keeps_its_body_for_other_clients() {
    let (status, body) = get_as_browser("/shelves/a/books/12/edit", "*/*").await;
    assert_eq!(
        (status, body.as_str()),
        (StatusCode::FORBIDDEN, "forbidden")
    );
}

#[actix_web::test]
async fn granted_request_reads_its_path_parameters() {
    let (status, body) = get_as_browser("/shelves/a/books/12", "text/html").await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "a 12"));
}
