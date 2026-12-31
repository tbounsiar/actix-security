//! Default pages for the 403, 429 and 503 answers of this crate.
//!
//! Without this middleware these answers have an empty or a one-line body.
//! [`ErrorPages`] gives a browser a small HTML page in their place, in the
//! style of the default login page. The status and the headers of the answer
//! stay, `Retry-After` for example. These are added:
//!
//! - `Vary: Accept, Sec-Fetch-Mode`, for every client;
//! - `Cache-Control: no-store` and the `Content-Type` of the page, with a page.
//!
//! Other clients keep the body they had.
//!
//! | Answer | Page |
//! |--------|------|
//! | 403 of a URL rule | [`ErrorPage::AccessDenied`] |
//! | 403 of a security macro, or [`AuthError::Forbidden`] from a handler | [`ErrorPage::AccessDenied`] |
//! | 403 of `CsrfProtection` | [`ErrorPage::PageExpired`] |
//! | 429 of `RateLimiter`, without a custom `error_response` | [`ErrorPage::TooManyRequests`] |
//! | 503 of `SecurityTransform`, when credentials could not be checked | [`ErrorPage::Unavailable`] |
//!
//! No other answer is replaced: a 403, 429 or 503 that the application makes
//! itself keeps its body.
//!
//! An answer of the table that a middleware of the application changes further
//! in is recognised by its status, if that is another one, or by its
//! `Content-Type`: this crate sends these answers without one. So set a
//! `Content-Type` when you rewrite the body of one of them, or the page
//! replaces your body.
//!
//! # Who gets the page
//!
//! A request whose `Accept` names `text/html` or `application/xhtml+xml` with
//! a quality above 0. `*/*` alone is not enough: `curl` and `fetch()` send it.
//! If the request has a `Sec-Fetch-Mode`, it must be `navigate`.
//!
//! # Where to put it
//!
//! Outside the middlewares whose answers it replaces, so after them in the
//! list of `wrap` calls, and inside `SecurityHeaders`:
//!
//! ```ignore
//! let pages = ErrorPages::new()
//!     .application_name("Riverside Library")
//!     .home_url("/")?;
//!
//! App::new()
//!     .wrap(security_transform)
//!     .wrap(csrf)
//!     .wrap(session)
//!     .wrap(rate_limiter)
//!     .wrap(pages.clone())
//!     .wrap(SecurityHeaders::strict())
//! ```
//!
//! A middleware that adds a default `Content-Type`, such as
//! `DefaultHeaders::add_content_type`, goes outside `ErrorPages` too. Further
//! in, it makes every answer look like one of the application, and no page is
//! shown.
//!
//! The application serves the stylesheet, on a route that neither
//! `SecurityTransform` nor the rate limiter wraps. Behind the first one, an
//! anonymous visitor gets the login page in place of the style; behind the
//! second one, the 429 page has none.
//!
//! # Spring Security Comparison
//!
//! | Spring Security | Actix Security |
//! |-----------------|----------------|
//! | `exceptionHandling().accessDeniedPage(..)` | [`ErrorPages`] |
//! | `AccessDeniedHandlerImpl` | [`ErrorPage::AccessDenied`], [`ErrorPage::PageExpired`] |
//!
//! # Example
//! ```rust
//! use actix_security_core::http::security::{ErrorPages, ErrorPagesError};
//! use actix_web::{web, HttpResponse};
//!
//! async fn error_css(pages: web::Data<ErrorPages>) -> HttpResponse {
//!     pages.stylesheet()
//! }
//!
//! # fn main() -> Result<(), ErrorPagesError> {
//! let pages = ErrorPages::new()
//!     .application_name("Riverside Library")
//!     .home_url("/")?;
//! assert_eq!(pages.get_stylesheet_url(), "/error.css");
//! # Ok(())
//! # }
//! ```

use std::rc::Rc;

use actix_service::{forward_ready, Service, Transform};
use actix_web::body::EitherBody;
use actix_web::dev::{ServiceRequest, ServiceResponse};
use actix_web::http::header::{
    HeaderMap, HeaderName, HeaderValue, ACCEPT, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_LENGTH,
    CONTENT_TYPE, VARY,
};
use actix_web::http::StatusCode;
use actix_web::{Error, HttpRequest, HttpResponse};
use futures_util::future::{ok, LocalBoxFuture, Ready};

use crate::http::error::AuthError;
use crate::http::security::error_mark::marked;
use crate::http::security::page::{common_css, escape_html, is_local_path, Colors, Layout};

pub use crate::http::security::error_mark::ErrorPage;
pub use crate::http::security::page::TextDirection;

const STYLESHEET: &str = concat!(common_css!(), include_str!("error_pages.css"));

const SEC_FETCH_MODE: HeaderName = HeaderName::from_static("sec-fetch-mode");

/// The request headers [`wants_html`] reads.
const VARY_ON: HeaderValue = HeaderValue::from_static("Accept, Sec-Fetch-Mode");

/// Why [`ErrorPages`] cannot be built.
///
/// Holds values of the application, never a submitted one.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorPagesError {
    /// The colour is not written `#rrggbb`
    InvalidColor(String),
    /// The URL is not a path of this origin, such as `/logo.svg`
    InvalidUrl(String),
}

impl std::fmt::Display for ErrorPagesError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ErrorPagesError::InvalidColor(color) => {
                write!(f, "Not a #rrggbb colour: {color:?}")
            }
            ErrorPagesError::InvalidUrl(url) => {
                write!(f, "Not a path of this origin: {url:?}")
            }
        }
    }
}

impl std::error::Error for ErrorPagesError {}

/// Colours of the link, for one colour scheme.
///
/// Only the format is checked. Keep a contrast of at least 4.5:1 between the
/// accent, or the hover colour, and the text on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorPageColors(Colors);

impl ErrorPageColors {
    /// The accent, the accent under the pointer and the text on them, each
    /// written `#rrggbb`.
    ///
    /// # Errors
    /// Any other notation is refused with [`ErrorPagesError::InvalidColor`]:
    /// the values are written into the stylesheet.
    pub fn new(accent: &str, hover: &str, on_accent: &str) -> Result<Self, ErrorPagesError> {
        Colors::new(accent, hover, on_accent)
            .map(Self)
            .map_err(ErrorPagesError::InvalidColor)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PageText {
    heading: String,
    message: String,
}

impl PageText {
    fn new(heading: &str, message: &str) -> Self {
        Self {
            heading: heading.to_string(),
            message: message.to_string(),
        }
    }
}

/// Texts of the pages, in English by default.
///
/// They are plain text: markup in them is shown, not interpreted. Do not name
/// a role, a rule or a limit in them: the page is shown to the person who was
/// refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorPageTexts {
    access_denied: PageText,
    page_expired: PageText,
    too_many_requests: PageText,
    unavailable: PageText,
    home_link: String,
}

impl Default for ErrorPageTexts {
    fn default() -> Self {
        Self::new()
    }
}

impl ErrorPageTexts {
    /// The default texts.
    pub fn new() -> Self {
        Self {
            access_denied: PageText::new("Access denied", "You do not have access to this page."),
            page_expired: PageText::new(
                "Page expired",
                "This page was open for too long. Go back, reload it and try again.",
            ),
            too_many_requests: PageText::new(
                "Too many requests",
                "Wait a while before you try again.",
            ),
            unavailable: PageText::new(
                "Temporarily unavailable",
                "The service cannot answer right now. Try again in a few minutes.",
            ),
            home_link: "Go to the home page".to_string(),
        }
    }

    /// Heading and message of [`ErrorPage::AccessDenied`].
    pub fn access_denied(mut self, heading: &str, message: &str) -> Self {
        self.access_denied = PageText::new(heading, message);
        self
    }

    /// Heading and message of [`ErrorPage::PageExpired`].
    ///
    /// Shown for a missing and for a wrong CSRF token alike.
    pub fn page_expired(mut self, heading: &str, message: &str) -> Self {
        self.page_expired = PageText::new(heading, message);
        self
    }

    /// Heading and message of [`ErrorPage::TooManyRequests`].
    pub fn too_many_requests(mut self, heading: &str, message: &str) -> Self {
        self.too_many_requests = PageText::new(heading, message);
        self
    }

    /// Heading and message of [`ErrorPage::Unavailable`].
    pub fn unavailable(mut self, heading: &str, message: &str) -> Self {
        self.unavailable = PageText::new(heading, message);
        self
    }

    /// Text of the link to [`ErrorPages::home_url`].
    pub fn home_link(mut self, text: &str) -> Self {
        self.home_link = text.to_string();
        self
    }

    fn of(&self, page: ErrorPage) -> &PageText {
        match page {
            ErrorPage::AccessDenied => &self.access_denied,
            ErrorPage::PageExpired => &self.page_expired,
            ErrorPage::TooManyRequests => &self.too_many_requests,
            ErrorPage::Unavailable => &self.unavailable,
        }
    }
}

/// Middleware that answers a browser with a page where this crate refuses a
/// request, and the stylesheet of these pages.
///
/// See the [module documentation](self) for the answers it replaces and its
/// place among the other middlewares.
///
/// Nothing from the request is written into a page.
///
/// # Spring Security Equivalent
/// `exceptionHandling().accessDeniedPage(..)`
#[derive(Debug, Clone)]
pub struct ErrorPages {
    texts: ErrorPageTexts,
    home_url: Option<String>,
    layout: Layout,
}

impl Default for ErrorPages {
    fn default() -> Self {
        Self::new()
    }
}

impl ErrorPages {
    /// Pages with the default texts and colours, and no link.
    pub fn new() -> Self {
        Self {
            texts: ErrorPageTexts::new(),
            home_url: None,
            layout: Layout::new("/error.css"),
        }
    }

    /// Name of the application, shown above the heading and in the title.
    pub fn application_name(mut self, name: &str) -> Self {
        self.layout.application_name = Some(name.to_string());
        self
    }

    /// Logo above the application name, 48 px high at most.
    ///
    /// `name` is what a screen reader says when there is no
    /// [`application_name`](Self::application_name). With one, the logo is
    /// decorative and `name` is not used.
    ///
    /// Like the stylesheet, the logo is served by the application, on a route
    /// that needs no login and has no rate limit.
    ///
    /// # Errors
    /// [`ErrorPagesError::InvalidUrl`] when `url` is not a path of this origin.
    pub fn logo(mut self, url: &str, name: &str) -> Result<Self, ErrorPagesError> {
        self.layout.set_logo(checked_url(url)?, name);
        Ok(self)
    }

    /// Adds a link to this path under the message (default: no link).
    ///
    /// # Errors
    /// [`ErrorPagesError::InvalidUrl`] when `url` is not a path of this origin.
    pub fn home_url(mut self, url: &str) -> Result<Self, ErrorPagesError> {
        self.home_url = Some(checked_url(url)?);
        Ok(self)
    }

    /// Language of the texts (default: `en`), for the `lang` attribute.
    pub fn lang(mut self, lang: &str) -> Self {
        self.layout.lang = lang.to_string();
        self
    }

    /// Direction of the texts (default: left to right).
    pub fn direction(mut self, direction: TextDirection) -> Self {
        self.layout.direction = direction;
        self
    }

    /// Texts of the pages.
    pub fn texts(mut self, texts: ErrorPageTexts) -> Self {
        self.texts = texts;
        self
    }

    /// Colours for a browser in light mode.
    pub fn light_colors(mut self, colors: ErrorPageColors) -> Self {
        self.layout.light = Some(colors.0);
        self
    }

    /// Colours for a browser in dark mode.
    pub fn dark_colors(mut self, colors: ErrorPageColors) -> Self {
        self.layout.dark = Some(colors.0);
        self
    }

    /// URL of the stylesheet (default: `/error.css`).
    ///
    /// # Errors
    /// [`ErrorPagesError::InvalidUrl`] when `url` is not a path of this origin.
    pub fn stylesheet_url(mut self, url: &str) -> Result<Self, ErrorPagesError> {
        self.layout.stylesheet_url = checked_url(url)?;
        Ok(self)
    }

    /// Get the URL of the stylesheet.
    pub fn get_stylesheet_url(&self) -> &str {
        &self.layout.stylesheet_url
    }

    /// Answers with this page from a handler, for a refusal that the
    /// application decides itself: a login handler whose user store is down,
    /// for example.
    ///
    /// The status is the one of the page (403, 429 or 503). A client that does
    /// not ask for HTML gets it with an empty body. The answer has no
    /// `Retry-After`: add it if you know the delay.
    ///
    /// The middleware is not needed for this, and leaves the answer as it is.
    pub fn render(&self, page: ErrorPage, req: &HttpRequest) -> HttpResponse {
        let response = HttpResponse::new(status_of(page));
        if wants_html(req.headers()) {
            self.fill(page, response)
        } else {
            vary(response)
        }
    }

    /// Answer a GET of the stylesheet.
    ///
    /// Register the route outside `SecurityTransform` and outside the rate
    /// limiter: see the [module documentation](self#where-to-put-it).
    pub fn stylesheet(&self) -> HttpResponse {
        HttpResponse::Ok()
            .insert_header((CONTENT_TYPE, "text/css; charset=utf-8"))
            .body(self.layout.css(STYLESHEET))
    }

    /// Puts the page in the place of the body, with the headers that describe
    /// it. The other headers stay.
    fn fill<B>(&self, page: ErrorPage, response: HttpResponse<B>) -> HttpResponse {
        let mut response = vary(response)
            .set_body(self.html(page))
            .map_into_boxed_body();
        let headers = response.headers_mut();
        // These describe the body that was replaced: a wrong length cuts the
        // page or blocks the connection, and a browser cannot decode a page
        // that was not encoded.
        headers.remove(CONTENT_LENGTH);
        headers.remove(CONTENT_ENCODING);
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        response
    }

    fn html(&self, page: ErrorPage) -> String {
        let text = self.texts.of(page);
        let mut content = format!("\n  <p class=\"text\">{}</p>", escape_html(&text.message));
        if let Some(url) = &self.home_url {
            content.push_str(&format!(
                "\n  <a class=\"home\" href=\"{}\">{}</a>",
                escape_html(url),
                escape_html(&self.texts.home_link)
            ));
        }
        self.layout.html(&text.heading, &text.heading, &content)
    }
}

fn checked_url(url: &str) -> Result<String, ErrorPagesError> {
    if is_local_path(url) {
        Ok(url.to_string())
    } else {
        Err(ErrorPagesError::InvalidUrl(url.to_string()))
    }
}

fn status_of(page: ErrorPage) -> StatusCode {
    match page {
        ErrorPage::AccessDenied | ErrorPage::PageExpired => StatusCode::FORBIDDEN,
        ErrorPage::TooManyRequests => StatusCode::TOO_MANY_REQUESTS,
        ErrorPage::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
    }
}

/// Appended, not set: a middleware further in may have its own `Vary`.
fn vary<B>(mut response: HttpResponse<B>) -> HttpResponse<B> {
    response.headers_mut().append(VARY, VARY_ON);
    response
}

/// Whether the client is a browser that shows the answer as a page.
///
/// In doubt the answer is no: the client then gets the body it had without
/// this middleware.
fn wants_html(headers: &HeaderMap) -> bool {
    let navigates = headers
        .get_all(SEC_FETCH_MODE)
        .all(|mode| mode.as_bytes() == b"navigate");
    navigates && accepts_html(headers)
}

fn accepts_html(headers: &HeaderMap) -> bool {
    let mut accepted = false;
    for range in headers
        .get_all(ACCEPT)
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
    {
        let mut parts = range.split(';').map(str::trim);
        let media_type = parts.next().unwrap_or_default();
        let html = media_type.eq_ignore_ascii_case("text/html");
        if !html && !media_type.eq_ignore_ascii_case("application/xhtml+xml") {
            continue;
        }
        let quality = parts
            .filter_map(|parameter| parameter.split_once('='))
            .find(|(name, _)| name.trim().eq_ignore_ascii_case("q"))
            .map_or(Some(1.0), |(_, value)| value.trim().parse::<f32>().ok());
        if quality.is_some_and(|quality| quality > 0.0 && quality <= 1.0) {
            accepted = true;
        } else if html {
            // The page is sent as `text/html`, which this client refuses
            // whatever it says of XHTML.
            return false;
        }
    }
    accepted
}

fn is_access_denied(error: &Error) -> bool {
    matches!(error.as_error::<AuthError>(), Some(AuthError::Forbidden))
}

/// The page of this answer, if it is one of this crate that nobody changed
/// since.
fn page_of<B>(response: &HttpResponse<B>, access_denied: bool) -> Option<ErrorPage> {
    let page = marked(response).or(access_denied.then_some(ErrorPage::AccessDenied))?;
    // A middleware of the application may have put its own answer in the
    // place of ours: the mark and the error stay on the response when only
    // its status or its body changes. None of our answers has a
    // `Content-Type`.
    let ours =
        response.status() == status_of(page) && !response.headers().contains_key(CONTENT_TYPE);
    ours.then_some(page)
}

impl<S, B> Transform<S, ServiceRequest> for ErrorPages
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = Error;
    type Transform = ErrorPagesMiddleware<S>;
    type InitError = ();
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ok(ErrorPagesMiddleware {
            service,
            pages: Rc::new(self.clone()),
        })
    }
}

/// Error pages middleware service.
pub struct ErrorPagesMiddleware<S> {
    service: S,
    pages: Rc<ErrorPages>,
}

impl<S, B> Service<ServiceRequest> for ErrorPagesMiddleware<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = Error;
    type Future = LocalBoxFuture<'static, Result<Self::Response, Self::Error>>;

    forward_ready!(service);

    fn call(&self, req: ServiceRequest) -> Self::Future {
        // Read now, rather than from a clone of the request kept for later:
        // the router of actix-web panics on a request that is shared.
        let wants_html = wants_html(req.headers());
        let pages = Rc::clone(&self.pages);
        let answer = self.service.call(req);

        Box::pin(async move {
            match answer.await {
                Ok(res) => {
                    let (req, response) = res.into_parts();
                    let access_denied = response.error().is_some_and(is_access_denied);
                    let response = match page_of(&response, access_denied) {
                        Some(page) if wants_html => {
                            pages.fill(page, response).map_into_right_body()
                        }
                        Some(_) => vary(response).map_into_left_body(),
                        None => response.map_into_left_body(),
                    };
                    Ok(ServiceResponse::new(req, response))
                }
                // The rate limiter answers this way. The error stays one, for
                // the outer middlewares that look for it.
                Err(mut err) => {
                    let access_denied = is_access_denied(&err);
                    err.add_response_mapper(move |response| {
                        match page_of(&response, access_denied) {
                            Some(page) if wants_html => pages.fill(page, response),
                            Some(_) => vary(response),
                            None => response,
                        }
                    });
                    Err(err)
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    use actix_web::http::header::{RETRY_AFTER, SET_COOKIE};
    use actix_web::test::{init_service, try_call_service, TestRequest};
    use actix_web::{web, App};

    use crate::http::security::middleware::SecurityTransform;
    use crate::http::security::{
        Access, AsyncAuthenticator, AuthenticationUnavailable, RequestMatcherAuthorizer, User,
    };

    /// What Firefox sends for a page.
    const BROWSER: &str = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8";
    const MARKUP: &str = "<b>\"x'&";

    struct Answer {
        status: StatusCode,
        headers: HeaderMap,
        body: String,
    }

    impl Answer {
        fn is_html(&self) -> bool {
            self.header("content-type") == Some("text/html; charset=utf-8")
        }

        fn header(&self, name: &str) -> Option<&str> {
            self.headers.get(name).map(|value| value.to_str().unwrap())
        }

        /// Without the headers that go with the body.
        fn other_headers(&self) -> Vec<(String, String)> {
            let mut headers: Vec<_> = self
                .headers
                .iter()
                .filter(|(name, _)| *name != CONTENT_TYPE && *name != CACHE_CONTROL)
                .map(|(name, value)| (name.to_string(), value.to_str().unwrap().to_string()))
                .collect();
            headers.sort();
            headers
        }
    }

    async fn read<B: actix_web::body::MessageBody>(response: HttpResponse<B>) -> Answer {
        let (status, headers) = (response.status(), response.headers().clone());
        let body = actix_web::body::to_bytes(response.into_body())
            .await
            .unwrap_or_else(|_| panic!("unreadable body"));
        Answer {
            status,
            headers,
            body: String::from_utf8(body.to_vec()).unwrap(),
        }
    }

    /// The answer as a server sends it, from `Ok` or `Err`.
    macro_rules! answer {
        ($app:expr, $req:expr) => {
            match try_call_service(&$app, $req.to_request()).await {
                Ok(res) => read(res.into_parts().1).await,
                Err(err) => read(err.error_response()).await,
            }
        };
    }

    fn browser(uri: &str) -> TestRequest {
        TestRequest::get()
            .uri(uri)
            .insert_header((ACCEPT, BROWSER))
            .insert_header(("Sec-Fetch-Mode", "navigate"))
    }

    /// Takes the name of the user from `X-User`; `X-Busy` stands for a check
    /// that could not be made.
    struct HeaderAuthenticator;

    impl AsyncAuthenticator for HeaderAuthenticator {
        fn authenticate_request(
            &self,
            req: &ServiceRequest,
        ) -> LocalBoxFuture<'static, Option<User>> {
            if req.headers().contains_key("X-Busy") {
                AuthenticationUnavailable::of(req).report();
            }
            let user = req
                .headers()
                .get("X-User")
                .map(|name| User::new(name.to_str().unwrap().to_string(), String::new()));
            Box::pin(async move { user })
        }
    }

    fn security() -> SecurityTransform<HeaderAuthenticator, RequestMatcherAuthorizer> {
        SecurityTransform::new()
            .config_authenticator(|| HeaderAuthenticator)
            .config_authorizer(|| {
                RequestMatcherAuthorizer::new()
                    .add_matcher("/admin/.*", Access::new().roles(vec!["ADMIN"]))
            })
    }

    async fn forbidden() -> Result<HttpResponse, AuthError> {
        Err(AuthError::Forbidden)
    }

    macro_rules! secured_app {
        ($calls:expr) => {{
            let calls = Rc::clone(&$calls);
            init_service(
                App::new()
                    .wrap(security())
                    .wrap(ErrorPages::new())
                    .route(
                        "/admin/{name}",
                        web::get().to(move || {
                            calls.set(calls.get() + 1);
                            async { "admin" }
                        }),
                    )
                    .route("/macro/{name}", web::get().to(forbidden))
                    .route(
                        "/books/{shelf}/{book}",
                        web::get().to(
                            |path: web::Path<(String, u32)>, req: HttpRequest| async move {
                                format!("{} {} {:?}", path.0, path.1, req.match_pattern())
                            },
                        ),
                    ),
            )
            .await
        }};
    }

    #[actix_web::test]
    async fn refusals_of_the_security_middleware_have_a_page() {
        let calls = Rc::new(Cell::new(0));
        let app = secured_app!(calls);

        for (uri, busy, status, heading, plain_body) in [
            (
                "/admin/x",
                false,
                StatusCode::FORBIDDEN,
                "Access denied",
                "",
            ),
            (
                "/macro/x",
                false,
                StatusCode::FORBIDDEN,
                "Access denied",
                "forbidden",
            ),
            (
                "/admin/x",
                true,
                StatusCode::SERVICE_UNAVAILABLE,
                "Temporarily unavailable",
                "",
            ),
        ] {
            let request = |req: TestRequest| match busy {
                true => req.insert_header(("X-Busy", "1")),
                false => req.insert_header(("X-User", "ann")),
            };
            let page = answer!(app, request(browser(uri)));
            let plain = answer!(app, request(TestRequest::get().uri(uri)));

            assert_eq!(page.status, status, "{uri}");
            assert!(page.is_html(), "{uri}");
            assert!(page.body.contains(&format!("<h1>{heading}</h1>")), "{uri}");
            assert_eq!(page.header("cache-control"), Some("no-store"));
            assert_eq!(page.header("vary"), Some("Accept, Sec-Fetch-Mode"));

            assert_eq!(plain.status, status, "{uri}");
            assert_eq!(plain.body, plain_body, "{uri}");
            assert_eq!(plain.header("cache-control"), None);
            assert_eq!(page.other_headers(), plain.other_headers(), "{uri}");
            assert_eq!(page.header("retry-after"), busy.then_some("1"));
        }
        assert_eq!(calls.get(), 0, "a refused request reached the handler");
    }

    #[actix_web::test]
    async fn routed_handler_reads_its_path_parameters() {
        let app = secured_app!(Rc::new(Cell::new(0)));
        // Twice: actix-web reuses the request of the first call.
        for _ in 0..2 {
            let answer = answer!(app, browser("/books/a/12").insert_header(("X-User", "ann")));
            assert_eq!(answer.status, StatusCode::OK);
            assert_eq!(answer.body, "a 12 Some(\"/books/{shelf}/{book}\")");
            assert_eq!(answer.header("vary"), None);
        }
    }

    #[actix_web::test]
    async fn other_clients_keep_the_body() {
        let app = secured_app!(Rc::new(Cell::new(0)));
        let accept = |value: &'static str| Some(value);
        for (accept, mode) in [
            (None, None),
            (accept("*/*"), None),
            (accept("application/json"), None),
            (accept("text/*"), None),
            (accept("text/html;q=0"), None),
            (accept("text/html; Q=0.000, */*"), None),
            (accept("text/html;q=0, application/xhtml+xml"), None),
            (accept("application/xhtml+xml, text/html;q=0"), None),
            (accept("text/html;q=high"), None),
            (accept("text/html;q=nan"), None),
            (accept("text/htmlx"), None),
            (accept(BROWSER), Some("cors")),
            (accept(BROWSER), Some("no-cors")),
            (accept(BROWSER), Some("")),
        ] {
            let mut req = TestRequest::get()
                .uri("/macro/x")
                .insert_header(("X-User", "ann"));
            if let Some(accept) = accept {
                req = req.insert_header((ACCEPT, accept));
            }
            if let Some(mode) = mode {
                req = req.insert_header(("Sec-Fetch-Mode", mode));
            }
            let answer = answer!(app, req);
            assert_eq!(answer.status, StatusCode::FORBIDDEN);
            assert_eq!(answer.body, "forbidden", "{accept:?} {mode:?}");
            assert_eq!(answer.header("content-type"), None);
            assert_eq!(answer.header("vary"), Some("Accept, Sec-Fetch-Mode"));
        }
    }

    #[actix_web::test]
    async fn clients_that_name_html_get_the_page() {
        let app = secured_app!(Rc::new(Cell::new(0)));
        for accept in [
            "text/html",
            "TEXT/HTML",
            "application/xhtml+xml",
            "application/json, text/html;level=1; q=0.1",
        ] {
            let req = TestRequest::get()
                .uri("/macro/x")
                .insert_header(("X-User", "ann"))
                .insert_header((ACCEPT, accept));
            assert!(answer!(app, req).is_html(), "{accept}");
        }
        let split = TestRequest::get()
            .uri("/macro/x")
            .insert_header(("X-User", "ann"))
            .append_header((ACCEPT, "application/json"))
            .append_header((ACCEPT, "text/html"));
        assert!(answer!(app, split).is_html());
    }

    #[actix_web::test]
    async fn answers_of_the_application_are_untouched() {
        let app = init_service(
            App::new()
                .wrap(ErrorPages::new())
                .route(
                    "/empty/{status}",
                    web::get().to(|status: web::Path<u16>| async move {
                        HttpResponse::new(StatusCode::from_u16(*status).unwrap())
                    }),
                )
                .route(
                    "/text/{status}",
                    web::get().to(|status: web::Path<u16>| async move {
                        HttpResponse::build(StatusCode::from_u16(*status).unwrap()).body("mine")
                    }),
                )
                .route(
                    "/error/{status}",
                    web::get().to(|status: web::Path<u16>| async move {
                        Err::<HttpResponse, _>(actix_web::error::InternalError::new(
                            "mine",
                            StatusCode::from_u16(*status).unwrap(),
                        ))
                    }),
                )
                .route(
                    "/unauthorized/{status}",
                    web::get().to(|| async { Err::<HttpResponse, _>(AuthError::Unauthorized) }),
                ),
        )
        .await;
        for status in [403, 429, 503] {
            for (kind, body) in [
                ("empty", ""),
                ("text", "mine"),
                ("error", "mine"),
                ("unauthorized", "unauthorized"),
            ] {
                let answer = answer!(app, browser(&format!("/{kind}/{status}")));
                assert_eq!(answer.body, body, "{kind} {status}");
                assert!(!answer.is_html());
                assert_eq!(answer.header("vary"), None);
                assert_eq!(answer.header("cache-control"), None);
            }
        }
    }

    #[actix_web::test]
    async fn answer_changed_by_the_application_is_untouched() {
        for (status, content_type) in [
            (StatusCode::FORBIDDEN, "application/json"),
            (StatusCode::FORBIDDEN, "text/plain; charset=utf-8"),
            (StatusCode::NOT_FOUND, "text/plain; charset=utf-8"),
        ] {
            let app = init_service(
                App::new()
                    .wrap(security())
                    .wrap_fn(move |req, service| {
                        let answer = service.call(req);
                        async move {
                            Ok(answer.await?.map_body(|head, _| {
                                head.status = status;
                                head.headers
                                    .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
                                "changed"
                            }))
                        }
                    })
                    .wrap(ErrorPages::new())
                    .route("/macro", web::get().to(forbidden)),
            )
            .await;
            for uri in ["/macro", "/admin/x"] {
                let answer = answer!(app, browser(uri).insert_header(("X-User", "ann")));
                assert_eq!(answer.status, status);
                assert_eq!(answer.body, "changed", "{uri}");
                assert_eq!(answer.header("content-type"), Some(content_type));
            }
        }
    }

    #[actix_web::test]
    async fn headers_of_the_former_body_do_not_survive() {
        let app = init_service(
            App::new()
                .wrap(security())
                .wrap_fn(|req, service| {
                    let answer = service.call(req);
                    async move {
                        let mut res = answer.await?;
                        let headers = res.headers_mut();
                        headers.insert(CONTENT_LENGTH, HeaderValue::from_static("9"));
                        headers.insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
                        headers.insert(VARY, HeaderValue::from_static("Origin"));
                        headers.insert(SET_COOKIE, HeaderValue::from_static("a=b"));
                        Ok(res)
                    }
                })
                .wrap(ErrorPages::new())
                .route("/macro", web::get().to(forbidden)),
        )
        .await;
        let answer = answer!(app, browser("/macro").insert_header(("X-User", "ann")));
        assert!(answer.is_html());
        assert_eq!(answer.header("content-length"), None);
        assert_eq!(answer.header("content-encoding"), None);
        assert_eq!(answer.header("set-cookie"), Some("a=b"));
        let vary: Vec<_> = answer.headers.get_all(VARY).collect();
        assert_eq!(vary, ["Origin", "Accept, Sec-Fetch-Mode"]);
    }

    #[actix_web::test]
    async fn nothing_of_the_request_is_in_the_page() {
        let app = secured_app!(Rc::new(Cell::new(0)));
        let get = |uri: &str, user: &'static str| browser(uri).insert_header(("X-User", user));
        let expected = answer!(app, get("/admin/x", "ann"));
        assert!(expected.is_html());
        for uri in [
            "/admin/%3Cb%3E%22x'&",
            "/admin/x?q=<b>\"x'&",
            "/admin/x?error=%3Cscript%3E",
            "/macro/%3Cb%3E%22x'&?q=%3Cb%3E",
        ] {
            let uri = uri
                .replace('<', "%3C")
                .replace('>', "%3E")
                .replace('"', "%22");
            let page = answer!(app, get(&uri, MARKUP));
            assert_eq!(page.status, StatusCode::FORBIDDEN, "{uri}");
            assert_eq!(page.body, expected.body, "{uri}");
        }
    }

    #[actix_web::test]
    async fn error_of_an_inner_middleware_gets_its_page_and_stays_an_error() {
        let app = init_service(
            App::new()
                .wrap_fn(|_, _| async {
                    Err::<ServiceResponse, _>(Error::from(AuthError::Forbidden))
                })
                .wrap(ErrorPages::new()),
        )
        .await;
        let err = try_call_service(&app, browser("/").to_request())
            .await
            .unwrap_err();
        assert!(matches!(err.as_error(), Some(AuthError::Forbidden)));
        let page = read(err.error_response()).await;
        assert_eq!(page.status, StatusCode::FORBIDDEN);
        assert!(page.body.contains("<h1>Access denied</h1>"));

        let plain = answer!(app, TestRequest::get());
        assert_eq!(plain.body, "forbidden");
    }

    #[cfg(feature = "rate-limit")]
    #[actix_web::test]
    async fn throttled_browser_gets_the_page_through_the_error_path() {
        use crate::http::security::{RateLimitConfig, RateLimiter, SecurityHeaders};

        let calls = Rc::new(Cell::new(0));
        let counted = Rc::clone(&calls);
        let app = init_service(
            App::new()
                .wrap(RateLimiter::new(RateLimitConfig::new().max_requests(1)))
                .wrap(ErrorPages::new())
                .wrap(SecurityHeaders::strict())
                .route(
                    "/{name}",
                    web::get().to(move || {
                        counted.set(counted.get() + 1);
                        async { "ok" }
                    }),
                ),
        )
        .await;
        assert_eq!(answer!(app, browser("/x")).body, "ok");

        let err = try_call_service(&app, browser("/x").to_request())
            .await
            .expect_err("the refusal stays an error");
        let page = read(err.error_response()).await;
        let plain = answer!(app, TestRequest::get().uri("/x"));

        assert_eq!(page.status, StatusCode::TOO_MANY_REQUESTS);
        assert!(page.is_html());
        assert!(page.body.contains("<h1>Too many requests</h1>"));
        for name in ["retry-after", "x-ratelimit-limit", "x-ratelimit-remaining"] {
            assert!(page.header(name).is_some(), "{name}");
        }
        assert_eq!(page.header("x-ratelimit-limit"), Some("1"));
        assert!(page.header("content-security-policy").is_some());
        assert!(!page.body.contains(page.header("retry-after").unwrap()));

        assert_eq!(plain.status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(plain.body, "Rate limit exceeded");
        assert_eq!(page.other_headers(), plain.other_headers());
        assert_eq!(calls.get(), 1);
    }

    #[cfg(feature = "rate-limit")]
    #[actix_web::test]
    async fn custom_answer_of_the_rate_limiter_is_untouched() {
        use crate::http::security::{RateLimitConfig, RateLimiter};

        let config = RateLimitConfig::new()
            .max_requests(1)
            .error_response(|_| HttpResponse::TooManyRequests().body("slow down"));
        let app = init_service(
            App::new()
                .wrap(RateLimiter::new(config))
                .wrap(ErrorPages::new()),
        )
        .await;
        answer!(app, browser("/"));
        let answer = answer!(app, browser("/"));
        assert_eq!(answer.status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(answer.body, "slow down");
        assert_eq!(answer.header("vary"), None);
    }

    #[cfg(feature = "csrf")]
    #[actix_web::test]
    async fn missing_and_wrong_csrf_tokens_have_the_same_page() {
        use crate::http::security::{CsrfConfig, CsrfProtection};
        use actix_session::{storage::CookieSessionStore, SessionMiddleware};
        use actix_web::cookie::{Cookie, Key};

        let calls = Rc::new(Cell::new(0));
        let counted = Rc::clone(&calls);
        let app = init_service(
            App::new()
                .wrap(CsrfProtection::new(CsrfConfig::new()))
                .wrap(SessionMiddleware::new(
                    CookieSessionStore::default(),
                    Key::from(&[7; 64]),
                ))
                .wrap(ErrorPages::new())
                .route("/form", web::get().to(HttpResponse::Ok))
                .route(
                    "/form",
                    web::post().to(move || {
                        counted.set(counted.get() + 1);
                        async { "saved" }
                    }),
                ),
        )
        .await;
        let form = answer!(app, browser("/form"));
        let cookie = Cookie::parse(form.header("set-cookie").unwrap().to_string()).unwrap();
        let post = |req: TestRequest, token: Option<&str>| {
            let req = req
                .method(actix_web::http::Method::POST)
                .cookie(cookie.clone());
            match token {
                Some(token) => req.insert_header(("X-CSRF-TOKEN", token)),
                None => req,
            }
        };

        let missing = answer!(app, post(browser("/form"), None));
        let wrong = answer!(app, post(browser("/form"), Some("wrong")));
        assert_eq!(missing.status, StatusCode::FORBIDDEN);
        assert!(missing.body.contains("<h1>Page expired</h1>"));
        assert_eq!(missing.status, wrong.status);
        assert_eq!(missing.body, wrong.body);
        assert_eq!(missing.other_headers(), wrong.other_headers());

        let plain = |token| post(TestRequest::get().uri("/form"), token);
        assert_eq!(answer!(app, plain(None)).body, "CSRF token missing");
        assert_eq!(
            answer!(app, plain(Some("wrong"))).body,
            "CSRF token mismatch"
        );
        assert_eq!(calls.get(), 0);
    }

    /// Over a real connection: the server is what leaves out the body.
    #[actix_web::test]
    async fn head_has_the_headers_of_the_page_and_no_body() {
        use std::io::{Read, Write};

        let server =
            actix_web::HttpServer::new(|| App::new().wrap(security()).wrap(ErrorPages::new()))
                .workers(1)
                .disable_signals()
                .bind(("127.0.0.1", 0))
                .unwrap();
        let address = server.addrs()[0];
        let server = server.run();
        let handle = server.handle();
        actix_web::rt::spawn(server);

        let send = |method: &'static str| {
            web::block(move || {
                let mut stream = std::net::TcpStream::connect(address).unwrap();
                write!(
                    stream,
                    "{method} /admin/x HTTP/1.1\r\nHost: localhost\r\nX-User: ann\r\n\
                     Accept: text/html\r\nConnection: close\r\n\r\n"
                )
                .unwrap();
                let mut answer = String::new();
                stream.read_to_string(&mut answer).unwrap();
                let (head, body) = answer.split_once("\r\n\r\n").unwrap();
                let mut head: Vec<_> = head
                    .lines()
                    .map(str::to_ascii_lowercase)
                    .filter(|line| !line.starts_with("date:"))
                    .collect();
                head.sort();
                (head, body.to_string())
            })
        };
        let (get_head, page) = send("GET").await.unwrap();
        let (head_head, no_body) = send("HEAD").await.unwrap();
        handle.stop(false).await;

        assert!(page.contains("<h1>Access denied</h1>"));
        assert!(get_head.contains(&"http/1.1 403 forbidden".to_string()));
        assert!(get_head.contains(&format!("content-length: {}", page.len())));
        assert_eq!(head_head, get_head);
        assert_eq!(no_body, "");
    }

    #[actix_web::test]
    async fn default_content_type_further_in_turns_the_page_off() {
        use actix_web::middleware::DefaultHeaders;

        let inside = init_service(
            App::new()
                .wrap(security())
                .wrap(DefaultHeaders::new().add_content_type())
                .wrap(ErrorPages::new()),
        )
        .await;
        let outside = init_service(
            App::new()
                .wrap(security())
                .wrap(ErrorPages::new())
                .wrap(DefaultHeaders::new().add_content_type()),
        )
        .await;
        let request = || browser("/admin/x").insert_header(("X-User", "ann"));
        assert_eq!(answer!(inside, request()).body, "");
        assert!(answer!(outside, request()).is_html());
    }

    const PAGES: [ErrorPage; 4] = [
        ErrorPage::AccessDenied,
        ErrorPage::PageExpired,
        ErrorPage::TooManyRequests,
        ErrorPage::Unavailable,
    ];

    fn full() -> ErrorPages {
        ErrorPages::new()
            .application_name("Library")
            .logo("/logo.svg", "Library")
            .unwrap()
            .home_url("/")
            .unwrap()
    }

    #[test]
    fn pages_fit_a_strict_policy() {
        for page in PAGES {
            let html = full().html(page);
            for refused in ["<script", "<style", "style=", "<form", "://", "\"//"] {
                assert!(!html.contains(refused), "{refused} in {page:?}");
            }
            assert!(html.contains(r#"<link rel="stylesheet" href="/error.css">"#));
        }
    }

    #[test]
    fn pages_have_their_texts() {
        for (page, heading, message) in [
            (
                ErrorPage::AccessDenied,
                "Access denied",
                "You do not have access to this page.",
            ),
            (
                ErrorPage::PageExpired,
                "Page expired",
                "This page was open for too long. Go back, reload it and try again.",
            ),
            (
                ErrorPage::TooManyRequests,
                "Too many requests",
                "Wait a while before you try again.",
            ),
            (
                ErrorPage::Unavailable,
                "Temporarily unavailable",
                "The service cannot answer right now. Try again in a few minutes.",
            ),
        ] {
            let html = ErrorPages::new().html(page);
            assert!(html.contains(&format!("<title>{heading}</title>")));
            assert!(html.contains(&format!("<h1>{heading}</h1>")));
            assert!(html.contains(&format!("<p class=\"text\">{message}</p>")));
            assert!(!html.contains("<a "), "no link by default");
        }
        let html = full().html(ErrorPage::AccessDenied);
        assert!(html.contains("<title>Access denied - Library</title>"));
        assert!(html.contains(r#"<a class="home" href="/">Go to the home page</a>"#));
    }

    #[test]
    fn settings_are_escaped() {
        let texts = ErrorPageTexts::new()
            .access_denied(MARKUP, MARKUP)
            .page_expired(MARKUP, MARKUP)
            .too_many_requests(MARKUP, MARKUP)
            .unavailable(MARKUP, MARKUP)
            .home_link(MARKUP);
        let pages = ErrorPages::new()
            .application_name(MARKUP)
            .lang(MARKUP)
            .direction(TextDirection::RightToLeft)
            .home_url("/<b>\"x'&")
            .unwrap()
            .texts(texts);
        for page in PAGES {
            let html = pages.html(page);
            assert!(!html.contains("<b>"), "{page:?}");
            assert!(html.contains("<h1>&lt;b&gt;&quot;x&#39;&amp;</h1>"));
            assert!(html.contains(r#" dir="rtl">"#));
        }
    }

    #[test]
    fn urls_of_another_origin_are_refused() {
        for url in [
            "https://example.com/",
            "//example.com",
            "/\\example.com",
            "javascript:alert(1)",
            "home",
            "",
        ] {
            let refused = Some(ErrorPagesError::InvalidUrl(url.to_string()));
            assert_eq!(ErrorPages::new().home_url(url).err(), refused);
            assert_eq!(ErrorPages::new().logo(url, "x").err(), refused);
            assert_eq!(ErrorPages::new().stylesheet_url(url).err(), refused);
        }
    }

    #[actix_web::test]
    async fn stylesheet_has_the_colours_of_the_application() {
        let default = read(ErrorPages::new().stylesheet()).await;
        assert_eq!(default.status, StatusCode::OK);
        assert_eq!(
            default.header("content-type"),
            Some("text/css; charset=utf-8")
        );
        assert_eq!(default.body, STYLESHEET);
        assert!(!default.body.contains("url("));

        let colors = |accent| ErrorPageColors::new(accent, "#222222", "#ffffff");
        let changed = ErrorPages::new()
            .light_colors(colors("#111111").unwrap())
            .dark_colors(colors("#333333").unwrap())
            .stylesheet();
        let changed = read(changed).await.body;
        assert!(changed.contains("--accent: #111111;"));
        assert!(changed.contains("--accent: #333333;"));
        assert_eq!(
            colors("red;}").unwrap_err(),
            ErrorPagesError::InvalidColor("red;}".to_string())
        );
    }

    #[actix_web::test]
    async fn handler_renders_a_page_that_the_middleware_leaves_alone() {
        let pages = ErrorPages::new();
        let shared = pages.clone();
        let app = init_service(App::new().wrap(pages.clone()).route(
            "/login",
            web::get().to(move |req: HttpRequest| {
                let mut response = shared.render(ErrorPage::Unavailable, &req);
                response
                    .headers_mut()
                    .insert(RETRY_AFTER, HeaderValue::from_static("30"));
                async { response }
            }),
        ))
        .await;
        let page = answer!(app, browser("/login?q=%3Cb%3E"));
        assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(page.body, pages.html(ErrorPage::Unavailable));
        assert_eq!(page.header("cache-control"), Some("no-store"));
        assert_eq!(page.header("retry-after"), Some("30"));
        assert_eq!(page.headers.get_all(VARY).count(), 1);

        let plain = answer!(app, TestRequest::get().uri("/login"));
        assert_eq!(plain.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(plain.body, "");
        assert_eq!(plain.headers.get_all(VARY).count(), 1);
    }
}
