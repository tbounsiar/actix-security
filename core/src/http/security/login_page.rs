//! Default login page.
//!
//! One HTML page and one stylesheet for [`FormLoginConfig`], without a script,
//! a font or an icon. The page works under `SecurityHeaders::strict()`.
//!
//! # Spring Security Comparison
//!
//! | Spring Security | Actix Security |
//! |-----------------|----------------|
//! | `DefaultLoginPageGeneratingFilter` | [`LoginPage`] |
//! | `formLogin(Customizer.withDefaults())` | [`LoginPage::render`] in the handler of the login URL |
//! | `DefaultResourcesFilter` | [`LoginPage::stylesheet`] in a public handler |
//!
//! # Example
//! ```rust
//! use actix_security_core::http::security::{FormLoginConfig, LoginPage, LoginPageError};
//! use actix_web::{web, HttpRequest, HttpResponse};
//!
//! async fn login_page(req: HttpRequest, page: web::Data<LoginPage>) -> HttpResponse {
//!     page.render(&req)
//! }
//!
//! // Registered outside the scope that `SecurityTransform` wraps
//! async fn login_css(page: web::Data<LoginPage>) -> HttpResponse {
//!     page.stylesheet()
//! }
//!
//! # fn main() -> Result<(), LoginPageError> {
//! let page = LoginPage::new(&FormLoginConfig::new())?.application_name("Riverside Library");
//! assert_eq!(page.get_stylesheet_url(), "/login.css");
//! # Ok(())
//! # }
//! ```

use crate::http::security::csrf::CsrfToken;
use crate::http::security::form_login::{is_safe_redirect, FormLoginConfig};
use actix_web::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use actix_web::{HttpMessage, HttpRequest, HttpResponse};
use std::fmt::Write;

const STYLESHEET: &str = include_str!("login_page.css");

/// Why a [`LoginPage`] cannot be built.
///
/// Holds values of the application, never a submitted one.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum LoginPageError {
    /// The colour is not written `#rrggbb`
    InvalidColor(String),
    /// The URL is not a path of this origin, such as `/logo.svg`
    InvalidUrl(String),
    /// The configuration gives the same name to two fields
    ConflictingNames,
}

impl std::fmt::Display for LoginPageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LoginPageError::InvalidColor(color) => {
                write!(f, "Not a #rrggbb colour: {color:?}")
            }
            LoginPageError::InvalidUrl(url) => {
                write!(f, "Not a path of this origin: {url:?}")
            }
            LoginPageError::ConflictingNames => {
                write!(f, "Two login form parameters have the same name")
            }
        }
    }
}

impl std::error::Error for LoginPageError {}

/// Colours of the submit button and of the checkbox, for one colour scheme.
///
/// Only the format is checked. Keep a contrast of at least 4.5:1 between the
/// accent, or the hover colour, and the text on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginPageColors {
    accent: String,
    hover: String,
    on_accent: String,
}

impl LoginPageColors {
    /// The accent, the accent under the pointer and the text on them, each
    /// written `#rrggbb`.
    ///
    /// # Errors
    /// Any other notation is refused with [`LoginPageError::InvalidColor`]:
    /// the values are written into the stylesheet.
    pub fn new(accent: &str, hover: &str, on_accent: &str) -> Result<Self, LoginPageError> {
        Ok(Self {
            accent: checked_color(accent)?,
            hover: checked_color(hover)?,
            on_accent: checked_color(on_accent)?,
        })
    }

    // The defaults repeat those of login_page.css; a test compares them.
    fn default_light() -> Self {
        Self {
            accent: "#1f5a94".to_string(),
            hover: "#174672".to_string(),
            on_accent: "#ffffff".to_string(),
        }
    }

    fn default_dark() -> Self {
        Self {
            accent: "#8ab8e6".to_string(),
            hover: "#a8cbee".to_string(),
            on_accent: "#10202f".to_string(),
        }
    }

    fn declarations(&self) -> String {
        format!(
            "--accent: {}; --accent-hover: {}; --on-accent: {};",
            self.accent, self.hover, self.on_accent
        )
    }
}

fn checked_color(color: &str) -> Result<String, LoginPageError> {
    match color.strip_prefix('#') {
        Some(digits) if digits.len() == 6 && digits.bytes().all(|b| b.is_ascii_hexdigit()) => {
            Ok(color.to_string())
        }
        _ => Err(LoginPageError::InvalidColor(color.to_string())),
    }
}

/// Texts of the login page, in English by default.
///
/// They are plain text: markup in them is shown, not interpreted. There is no
/// text for a locked account, since a message of its own would tell that the
/// account is locked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginPageTexts {
    heading: String,
    error_title: String,
    error_message: String,
    logout_title: String,
    logout_message: String,
    username: String,
    password: String,
    remember_me: String,
    submit: String,
}

impl Default for LoginPageTexts {
    fn default() -> Self {
        Self::new()
    }
}

impl LoginPageTexts {
    /// The default texts.
    pub fn new() -> Self {
        Self {
            heading: "Sign in".to_string(),
            error_title: "Sign-in failed".to_string(),
            error_message: "Check your username and password. After several failed attempts, \
                            wait a while before you try again."
                .to_string(),
            logout_title: "Signed out".to_string(),
            logout_message: "You have signed out.".to_string(),
            username: "Username".to_string(),
            password: "Password".to_string(),
            remember_me: "Keep me signed in on this device".to_string(),
            submit: "Sign in".to_string(),
        }
    }

    /// Heading of the page, and its title on a first visit.
    pub fn heading(mut self, text: &str) -> Self {
        self.heading = text.to_string();
        self
    }

    /// First line of the message after a refused login, and the page title.
    pub fn error_title(mut self, text: &str) -> Self {
        self.error_title = text.to_string();
        self
    }

    /// Advice after a refused login.
    ///
    /// It is shown for an unknown user, a wrong password and a locked account
    /// alike: do not name one of them.
    pub fn error_message(mut self, text: &str) -> Self {
        self.error_message = text.to_string();
        self
    }

    /// Page title after a logout.
    pub fn logout_title(mut self, text: &str) -> Self {
        self.logout_title = text.to_string();
        self
    }

    /// Message after a logout.
    pub fn logout_message(mut self, text: &str) -> Self {
        self.logout_message = text.to_string();
        self
    }

    /// Label of the username field.
    pub fn username(mut self, text: &str) -> Self {
        self.username = text.to_string();
        self
    }

    /// Label of the password field.
    pub fn password(mut self, text: &str) -> Self {
        self.password = text.to_string();
        self
    }

    /// Label of the remember-me checkbox.
    pub fn remember_me(mut self, text: &str) -> Self {
        self.remember_me = text.to_string();
        self
    }

    /// Text of the submit button.
    pub fn submit(mut self, text: &str) -> Self {
        self.submit = text.to_string();
        self
    }
}

/// Direction of the text of the login page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TextDirection {
    /// `dir="ltr"`, which is also the default of a page
    #[default]
    LeftToRight,
    /// `dir="rtl"`, for Arabic or Hebrew for instance
    RightToLeft,
}

#[derive(Debug, Clone)]
struct Logo {
    url: String,
    name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    FirstVisit,
    Refused,
    SignedOut,
}

impl State {
    /// Looks at the keys only: a value of the query string is never used.
    fn from_query(query: &str) -> Self {
        let has = |key: &str| {
            query
                .split('&')
                .any(|pair| pair.split('=').next() == Some(key))
        };
        if has("error") {
            State::Refused
        } else if has("logout") {
            State::SignedOut
        } else {
            State::FirstVisit
        }
    }
}

/// The default login page and its stylesheet.
///
/// Build it once at startup, share it with `web::Data`, and call
/// [`render`](Self::render) and [`stylesheet`](Self::stylesheet) from two
/// handlers.
///
/// The message depends on the query string: `error` for a refused login,
/// `logout` after a logout. The default `failure_url` and
/// `logout_success_url` of [`FormLoginConfig`] have them; keep these keys when
/// you change the URLs.
///
/// # Spring Security Equivalent
/// `DefaultLoginPageGeneratingFilter`
#[derive(Debug, Clone)]
pub struct LoginPage {
    action: String,
    username_parameter: String,
    password_parameter: String,
    remember_me_parameter: Option<String>,
    application_name: Option<String>,
    logo: Option<Logo>,
    lang: String,
    direction: TextDirection,
    texts: LoginPageTexts,
    light: Option<LoginPageColors>,
    dark: Option<LoginPageColors>,
    stylesheet_url: String,
}

impl LoginPage {
    /// The page for this configuration: `login_processing_url` and the names
    /// of the fields come from it. The remember-me checkbox is there when
    /// `remember_me_parameter` is set.
    ///
    /// Read the form with [`FormLoginConfig::read_form`], which knows the same
    /// names.
    ///
    /// Behind `RequestMatcherAuthorizer`, `login_processing_url` must be the
    /// path given to its `login_url`, as `/login` is by default for both. It
    /// is the only path open to an anonymous request: a form sent to another
    /// one is answered with a redirect to the login page, and nobody can log
    /// in.
    ///
    /// # Errors
    /// - [`LoginPageError::InvalidUrl`] when `login_processing_url` is not a
    ///   path of this origin: the password would go elsewhere.
    /// - [`LoginPageError::ConflictingNames`] when two fields have one name:
    ///   `read_form` would refuse every login.
    pub fn new(config: &FormLoginConfig) -> Result<Self, LoginPageError> {
        if config.has_conflicting_names() {
            return Err(LoginPageError::ConflictingNames);
        }
        Ok(Self {
            action: checked_url(config.get_login_processing_url())?,
            username_parameter: config.get_username_parameter().to_string(),
            password_parameter: config.get_password_parameter().to_string(),
            remember_me_parameter: config.get_remember_me_parameter().map(str::to_string),
            application_name: None,
            logo: None,
            lang: "en".to_string(),
            direction: TextDirection::default(),
            texts: LoginPageTexts::new(),
            light: None,
            dark: None,
            stylesheet_url: "/login.css".to_string(),
        })
    }

    /// Name of the application, shown above the heading and in the title.
    pub fn application_name(mut self, name: &str) -> Self {
        self.application_name = Some(name.to_string());
        self
    }

    /// Logo above the application name, 48 px high at most.
    ///
    /// `name` is what a screen reader says when there is no
    /// [`application_name`](Self::application_name). With one, the logo is
    /// decorative and `name` is not used.
    ///
    /// Like the stylesheet, the logo is served by the application, on a route
    /// that needs no login.
    ///
    /// # Errors
    /// [`LoginPageError::InvalidUrl`] when `url` is not a path of this origin.
    pub fn logo(mut self, url: &str, name: &str) -> Result<Self, LoginPageError> {
        self.logo = Some(Logo {
            url: checked_url(url)?,
            name: name.to_string(),
        });
        Ok(self)
    }

    /// Language of the texts (default: `en`), for the `lang` attribute.
    pub fn lang(mut self, lang: &str) -> Self {
        self.lang = lang.to_string();
        self
    }

    /// Direction of the texts (default: left to right).
    pub fn direction(mut self, direction: TextDirection) -> Self {
        self.direction = direction;
        self
    }

    /// Texts of the page.
    pub fn texts(mut self, texts: LoginPageTexts) -> Self {
        self.texts = texts;
        self
    }

    /// Colours for a browser in light mode.
    pub fn light_colors(mut self, colors: LoginPageColors) -> Self {
        self.light = Some(colors);
        self
    }

    /// Colours for a browser in dark mode.
    pub fn dark_colors(mut self, colors: LoginPageColors) -> Self {
        self.dark = Some(colors);
        self
    }

    /// URL of the stylesheet (default: `/login.css`).
    ///
    /// # Errors
    /// [`LoginPageError::InvalidUrl`] when `url` is not a path of this origin.
    pub fn stylesheet_url(mut self, url: &str) -> Result<Self, LoginPageError> {
        self.stylesheet_url = checked_url(url)?;
        Ok(self)
    }

    /// Get the URL of the stylesheet.
    pub fn get_stylesheet_url(&self) -> &str {
        &self.stylesheet_url
    }

    /// Answer a GET of the login page.
    ///
    /// The route must be behind `CsrfProtection`, and its path must not match
    /// `CsrfConfig::ignore_path`: without a [`CsrfToken`] in the request the
    /// answer is an empty 500, because a form without the token could never be
    /// accepted. The `audit` feature logs the cause as an error.
    ///
    /// Both answers carry `Cache-Control: no-store`. A middleware that sets
    /// the header replaces it, as `SecurityHeaders::cache_control` does: do
    /// not give that one a value that lets a cache store the page, such as
    /// `public`. The page holds the CSRF token of one session.
    pub fn render(&self, req: &HttpRequest) -> HttpResponse {
        let extensions = req.extensions();
        let Some(token) = extensions.get::<CsrfToken>() else {
            #[cfg(feature = "audit")]
            tracing::error!(
                target: crate::http::security::audit::TARGET,
                event_type = "LOGIN_PAGE_WITHOUT_CSRF_TOKEN",
                "The login page has no CSRF token: its route must be behind CsrfProtection \
                 and must not match CsrfConfig::ignore_path"
            );
            return HttpResponse::InternalServerError()
                .insert_header((CACHE_CONTROL, "no-store"))
                .finish();
        };
        HttpResponse::Ok()
            .insert_header((CONTENT_TYPE, "text/html; charset=utf-8"))
            .insert_header((CACHE_CONTROL, "no-store"))
            .body(self.html(State::from_query(req.query_string()), token))
    }

    /// Answer a GET of the stylesheet.
    ///
    /// Register the route outside the scope that `SecurityTransform` wraps:
    /// `RequestMatcherAuthorizer` lets only the login URL through, and would
    /// answer a redirect to the login page.
    pub fn stylesheet(&self) -> HttpResponse {
        HttpResponse::Ok()
            .insert_header((CONTENT_TYPE, "text/css; charset=utf-8"))
            .body(self.css())
    }

    fn css(&self) -> String {
        let mut css = STYLESHEET.to_string();
        if self.light.is_some() || self.dark.is_some() {
            // Both schemes are written even if one is set: a later `:root`
            // for light would also replace the dark colours above it.
            let light = self
                .light
                .clone()
                .unwrap_or_else(LoginPageColors::default_light);
            let dark = self
                .dark
                .clone()
                .unwrap_or_else(LoginPageColors::default_dark);
            css.push_str(&format!(
                "\n:root {{ {} }}\n@media (prefers-color-scheme: dark) {{\n  :root {{ {} }}\n}}\n",
                light.declarations(),
                dark.declarations()
            ));
        }
        css
    }

    fn html(&self, state: State, token: &CsrfToken) -> String {
        let texts = &self.texts;
        let direction = match self.direction {
            TextDirection::LeftToRight => "",
            TextDirection::RightToLeft => r#" dir="rtl""#,
        };
        let state_title = match state {
            State::FirstVisit => &texts.heading,
            State::Refused => &texts.error_title,
            State::SignedOut => &texts.logout_title,
        };
        let title = match &self.application_name {
            Some(name) => format!("{state_title} - {name}"),
            None => state_title.clone(),
        };

        let mut brand = String::new();
        if let Some(logo) = &self.logo {
            let alt = match self.application_name {
                Some(_) => "",
                None => logo.name.as_str(),
            };
            let _ = write!(
                brand,
                "\n  <img class=\"logo\" src=\"{}\" alt=\"{}\">",
                escape_html(&logo.url),
                escape_html(alt)
            );
        }
        if let Some(name) = &self.application_name {
            let _ = write!(brand, "\n  <p class=\"app\">{}</p>", escape_html(name));
        }

        let message = match state {
            State::FirstVisit => String::new(),
            State::Refused => format!(
                r#"
  <div class="message error" id="login-message">
    <p><strong>{}</strong></p>
    <p>{}</p>
  </div>"#,
                escape_html(&texts.error_title),
                escape_html(&texts.error_message)
            ),
            State::SignedOut => format!(
                r#"
  <div class="message" id="login-message">
    <p>{}</p>
  </div>"#,
                escape_html(&texts.logout_message)
            ),
        };
        let described_by = match state {
            State::FirstVisit => "",
            State::Refused | State::SignedOut => r#" aria-describedby="login-message""#,
        };

        let remember_me = match &self.remember_me_parameter {
            None => String::new(),
            Some(name) => format!(
                r#"
    <div class="remember">
      <input type="checkbox" id="remember" name="{}" value="true">
      <label for="remember">{}</label>
    </div>"#,
                escape_html(name),
                escape_html(&texts.remember_me)
            ),
        };

        format!(
            r#"<!DOCTYPE html>
<html lang="{lang}"{direction}>
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="light dark">
  <title>{title}</title>
  <link rel="stylesheet" href="{stylesheet_url}">
</head>
<body>
<main>{brand}
  <h1>{heading}</h1>{message}
  <form action="{action}" method="post">
    <input type="hidden" name="{csrf_name}" value="{csrf_value}">
    <div class="field">
      <label for="username">{username}</label>
      <input type="text" id="username" name="{username_name}" autocomplete="username" autocapitalize="none" spellcheck="false" required autofocus{described_by}>
    </div>
    <div class="field">
      <label for="password">{password}</label>
      <input type="password" id="password" name="{password_name}" autocomplete="current-password" required>
    </div>{remember_me}
    <button type="submit">{submit}</button>
  </form>
</main>
</body>
</html>
"#,
            lang = escape_html(&self.lang),
            title = escape_html(&title),
            stylesheet_url = escape_html(&self.stylesheet_url),
            heading = escape_html(&texts.heading),
            action = escape_html(&self.action),
            csrf_name = escape_html(token.parameter_name()),
            csrf_value = escape_html(token.value()),
            username = escape_html(&texts.username),
            username_name = escape_html(&self.username_parameter),
            password = escape_html(&texts.password),
            password_name = escape_html(&self.password_parameter),
            submit = escape_html(&texts.submit),
        )
    }
}

/// Refuses what would leave this origin; same rule as a redirect after login.
fn checked_url(url: &str) -> Result<String, LoginPageError> {
    if is_safe_redirect(url) {
        Ok(url.to_string())
    } else {
        Err(LoginPageError::InvalidUrl(url.to_string()))
    }
}

/// For element content and quoted attribute values.
fn escape_html(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            _ => escaped.push(c),
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::body::to_bytes;
    use actix_web::http::StatusCode;
    use actix_web::test::TestRequest;

    fn page() -> LoginPage {
        LoginPage::new(&FormLoginConfig::new()).unwrap()
    }

    fn request(uri: &str) -> HttpRequest {
        let req = TestRequest::get().uri(uri).to_http_request();
        req.extensions_mut()
            .insert(CsrfToken::new("token-value".to_string()));
        req
    }

    async fn body(response: HttpResponse) -> String {
        String::from_utf8(to_bytes(response.into_body()).await.unwrap().to_vec()).unwrap()
    }

    async fn html(page: &LoginPage, uri: &str) -> String {
        body(page.render(&request(uri))).await
    }

    #[actix_web::test]
    async fn first_visit_has_the_form_and_no_message() {
        let response = page().render(&request("/login"));
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(CONTENT_TYPE).unwrap(),
            "text/html; charset=utf-8"
        );
        assert_eq!(response.headers().get(CACHE_CONTROL).unwrap(), "no-store");

        let html = body(response).await;
        assert!(html.contains(r#"<html lang="en">"#));
        assert!(html.contains("<title>Sign in</title>"));
        assert!(html.contains(r#"<form action="/login" method="post">"#));
        assert!(html.contains(r#"<input type="hidden" name="_csrf" value="token-value">"#));
        assert!(html.contains(r#"autocomplete="username" autocapitalize="none" spellcheck="false" required autofocus>"#));
        assert!(html.contains(r#"name="password" autocomplete="current-password" required>"#));
        assert!(!html.contains("login-message"));
        assert!(!html.contains("checkbox"));
        assert!(!html.contains("placeholder"));
    }

    #[actix_web::test]
    async fn page_fits_a_strict_policy() {
        let page = LoginPage::new(&FormLoginConfig::new().remember_me_parameter("remember-me"))
            .unwrap()
            .application_name("Library")
            .logo("/logo.svg", "Library")
            .unwrap();
        for uri in ["/login", "/login?error", "/login?logout"] {
            let html = html(&page, uri).await;
            for refused in ["<script", "<style", "style=", "://", "\"//"] {
                assert!(!html.contains(refused), "{refused} in {uri}");
            }
        }
    }

    #[actix_web::test]
    async fn message_depends_on_the_presence_of_the_key() {
        let page = page();
        let first = html(&page, "/login").await;
        let refused = html(&page, "/login?error").await;
        let signed_out = html(&page, "/login?logout").await;

        assert!(refused.contains("<title>Sign-in failed</title>"));
        assert!(refused.contains("<p><strong>Sign-in failed</strong></p>"));
        assert!(refused.contains("wait a while before you try again.</p>"));
        assert!(refused.contains(r#"autofocus aria-describedby="login-message">"#));
        assert!(signed_out.contains("<title>Signed out</title>"));
        assert!(signed_out.contains("<p>You have signed out.</p>"));
        assert!(signed_out.contains(r#"autofocus aria-describedby="login-message">"#));

        for (uri, expected) in [
            ("/login?error=true", &refused),
            ("/login?error=", &refused),
            ("/login?a=b&error", &refused),
            ("/login?logout&error", &refused),
            ("/login?error=%3Cscript%3Ealert(1)%3C/script%3E", &refused),
            ("/login?logout=1", &signed_out),
            ("/login?locked", &first),
            ("/login?errors", &first),
            ("/login?a=error", &first),
            ("/login?username=admin", &first),
        ] {
            assert_eq!(&html(&page, uri).await, expected, "{uri}");
        }
    }

    #[actix_web::test]
    async fn without_a_csrf_token_the_answer_is_a_500() {
        let req = TestRequest::get().uri("/login").to_http_request();
        let response = page().render(&req);
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(response.headers().get(CACHE_CONTROL).unwrap(), "no-store");
        assert_eq!(body(response).await, "");
    }

    #[actix_web::test]
    async fn field_names_come_from_the_configuration_and_the_token() {
        let config = FormLoginConfig::new()
            .login_processing_url("/do-login")
            .username_parameter("email")
            .password_parameter("pass")
            .remember_me_parameter("keep");
        let req = TestRequest::get().uri("/login").to_http_request();
        req.extensions_mut().insert(CsrfToken::with_names(
            "t".to_string(),
            "X-CSRF-TOKEN",
            "my_csrf",
        ));
        let html = body(LoginPage::new(&config).unwrap().render(&req)).await;

        assert!(html.contains(r#"<form action="/do-login" method="post">"#));
        assert!(html.contains(r#"name="my_csrf" value="t""#));
        assert!(html.contains(r#"id="username" name="email""#));
        assert!(html.contains(r#"id="password" name="pass""#));
        assert!(html.contains(r#"<input type="checkbox" id="remember" name="keep" value="true">"#));
        assert!(html.contains("Keep me signed in on this device</label>"));
    }

    #[cfg(feature = "audit")]
    #[actix_web::test]
    async fn a_missing_csrf_token_is_logged_without_request_data() {
        use crate::http::security::audit::testing::Captured;

        let captured = Captured::start();
        let req = TestRequest::get()
            .uri("/login?error=from-the-query")
            .insert_header(("x-test", "from-a-header"))
            .to_http_request();
        page().render(&req);
        assert_eq!(captured.types(), ["LOGIN_PAGE_WITHOUT_CSRF_TOKEN"]);
        assert_eq!(captured.all()[0].level, tracing::Level::ERROR);
        captured.assert_without(&["/login", "from-the-query", "from-a-header"]);

        captured.clear();
        page().render(&request("/login"));
        assert!(captured.all().is_empty());
    }

    #[actix_web::test]
    async fn default_texts_are_in_their_place() {
        let page =
            LoginPage::new(&FormLoginConfig::new().remember_me_parameter("remember-me")).unwrap();
        let html = html(&page, "/login").await;
        for text in [
            "<h1>Sign in</h1>",
            r#"<label for="username">Username</label>"#,
            r#"<label for="password">Password</label>"#,
            r#"<label for="remember">Keep me signed in on this device</label>"#,
            r#"<button type="submit">Sign in</button>"#,
        ] {
            assert!(html.contains(text), "{text}");
        }
    }

    #[actix_web::test]
    async fn application_texts_are_escaped_each_in_its_place() {
        const EVIL: &str = r#"'"><script>&"#;
        const ESCAPED: &str = "&#39;&quot;&gt;&lt;script&gt;&amp;";
        let evil = |name: &str| format!("{name}{EVIL}");
        let path = |name: &str| format!(r#"/{name}"><script>"#);

        let texts = LoginPageTexts::new()
            .heading(&evil("heading"))
            .error_title(&evil("error-title"))
            .error_message(&evil("error-message"))
            .logout_title(&evil("logout-title"))
            .logout_message(&evil("logout-message"))
            .username(&evil("username-label"))
            .password(&evil("password-label"))
            .remember_me(&evil("remember-label"))
            .submit(&evil("submit"));
        let config = FormLoginConfig::new()
            .login_processing_url(&path("action"))
            .username_parameter(&evil("username-name"))
            .password_parameter(&evil("password-name"))
            .remember_me_parameter(&evil("remember-name"));
        let unnamed = LoginPage::new(&config)
            .unwrap()
            .texts(texts)
            .lang(&evil("lang"))
            .stylesheet_url(&path("css"))
            .unwrap()
            .logo(&path("logo"), &evil("logo-name"))
            .unwrap();
        let named = unnamed.clone().application_name(&evil("app"));

        let everywhere = [
            r#"<html lang="lang{}">"#,
            r#"<link rel="stylesheet" href="/css&quot;&gt;&lt;script&gt;">"#,
            "<h1>heading{}</h1>",
            r#"<form action="/action&quot;&gt;&lt;script&gt;" method="post">"#,
            r#"<input type="hidden" name="csrf-name{}" value="csrf-value{}">"#,
            r#"<label for="username">username-label{}</label>"#,
            r#"id="username" name="username-name{}""#,
            r#"<label for="password">password-label{}</label>"#,
            r#"id="password" name="password-name{}""#,
            r#"id="remember" name="remember-name{}""#,
            r#"<label for="remember">remember-label{}</label>"#,
            r#"<button type="submit">submit{}</button>"#,
        ];
        let logo = r#"src="/logo&quot;&gt;&lt;script&gt;" alt="#;
        let without_name = [format!(r#"{logo}"logo-name{{}}">"#)];
        let with_name = [
            format!(r#"{logo}"">"#),
            r#"<p class="app">app{}</p>"#.to_string(),
        ];
        let states: [(&str, &str, &[&str]); 3] = [
            ("/login", "heading{}", &[]),
            (
                "/login?error",
                "error-title{}",
                &[
                    "<p><strong>error-title{}</strong></p>",
                    "<p>error-message{}</p>",
                ],
            ),
            (
                "/login?logout",
                "logout-title{}",
                &["<p>logout-message{}</p>"],
            ),
        ];

        for (page, brand, suffix) in [
            (&unnamed, &without_name[..], ""),
            (&named, &with_name[..], " - app{}"),
        ] {
            for (uri, title, message) in states {
                let req = TestRequest::get().uri(uri).to_http_request();
                req.extensions_mut().insert(CsrfToken::with_names(
                    evil("csrf-value"),
                    "X",
                    &evil("csrf-name"),
                ));
                let html = body(page.render(&req)).await;
                assert!(!html.contains("<script"), "{html}");

                let title = format!("<title>{title}{suffix}</title>");
                for expected in everywhere
                    .into_iter()
                    .chain(brand.iter().map(String::as_str))
                    .chain(message.iter().copied())
                    .chain([title.as_str()])
                {
                    let expected = expected.replace("{}", ESCAPED);
                    assert!(html.contains(&expected), "{expected} in {html}");
                }
            }
        }
    }

    #[actix_web::test]
    async fn name_logo_language_and_texts_are_shown() {
        let page = page()
            .lang("ar")
            .direction(TextDirection::RightToLeft)
            .texts(LoginPageTexts::new().heading("Connexion").submit("Entrer"))
            .logo("/logo.svg", "Library")
            .unwrap();
        let alone = html(&page, "/login").await;
        assert!(alone.contains(r#"<html lang="ar" dir="rtl">"#));
        assert!(alone.contains(r#"<img class="logo" src="/logo.svg" alt="Library">"#));
        assert!(alone.contains("<title>Connexion</title>"));
        assert!(alone.contains("<h1>Connexion</h1>"));
        assert!(alone.contains(">Entrer</button>"));

        let page = page.application_name("Riverside Library");
        let named = html(&page, "/login").await;
        assert!(named.contains(r#"src="/logo.svg" alt="">"#));
        assert!(named.contains(r#"<p class="app">Riverside Library</p>"#));
        assert!(named.contains("<title>Connexion - Riverside Library</title>"));
        assert!(html(&page, "/login?error")
            .await
            .contains("<title>Sign-in failed - Riverside Library</title>"));
    }

    #[actix_web::test]
    async fn only_rrggbb_colours_are_accepted() {
        assert!(LoginPageColors::new("#1F5a94", "#000000", "#ffffff").is_ok());
        for color in [
            "",
            "#",
            "1f5a94",
            "#fff",
            "#1f5a9",
            "#1f5a944",
            "#1f5a94ff",
            "#1f5a9g",
            "#1f5a9é",
            " #1f5a94",
            "#1f5a94;",
            "red",
            "rgb(0,0,0)",
            "url(//evil.example)",
            "#ffffff;}body{display:none",
        ] {
            let refused = Err(LoginPageError::InvalidColor(color.to_string()));
            assert_eq!(LoginPageColors::new(color, "#000000", "#000000"), refused);
            assert_eq!(LoginPageColors::new("#000000", color, "#000000"), refused);
            assert_eq!(LoginPageColors::new("#000000", "#000000", color), refused);
        }
    }

    #[actix_web::test]
    async fn colours_go_into_the_stylesheet_for_both_schemes() {
        let default = page().stylesheet();
        assert_eq!(default.status(), StatusCode::OK);
        assert_eq!(
            default.headers().get(CONTENT_TYPE).unwrap(),
            "text/css; charset=utf-8"
        );
        assert_eq!(body(default).await, STYLESHEET);

        // Only light is set: dark keeps its own accent
        let colors = LoginPageColors::new("#112233", "#223344", "#ffeedd").unwrap();
        let page = page().light_colors(colors);
        let css = body(page.stylesheet()).await;
        let added = css.strip_prefix(STYLESHEET).unwrap();
        let (light, dark) = added.split_once("@media").unwrap();
        assert!(light.contains("--accent: #112233; --accent-hover: #223344; --on-accent: #ffeedd;"));
        assert!(dark.contains("--accent: #8ab8e6; --accent-hover: #a8cbee; --on-accent: #10202f;"));
        assert!(!html(&page, "/login").await.contains("#112233"));

        // Only dark is set: light keeps its own
        let colors = LoginPageColors::new("#445566", "#556677", "#001122").unwrap();
        let page = LoginPage::new(&FormLoginConfig::new())
            .unwrap()
            .dark_colors(colors.clone());
        let css = body(page.stylesheet()).await;
        let added = css.strip_prefix(STYLESHEET).unwrap();
        let (light, dark) = added.split_once("@media").unwrap();
        assert!(light.contains(&LoginPageColors::default_light().declarations()));
        assert!(dark.contains("--accent: #445566; --accent-hover: #556677; --on-accent: #001122;"));

        // Both are set, each in its scheme
        let page = page.light_colors(LoginPageColors::default_dark());
        let css = body(page.stylesheet()).await;
        let added = css.strip_prefix(STYLESHEET).unwrap();
        let (light, dark) = added.split_once("@media").unwrap();
        assert!(light.contains(&LoginPageColors::default_dark().declarations()));
        assert!(dark.contains(&colors.declarations()));
    }

    #[actix_web::test]
    async fn default_colours_are_those_of_the_stylesheet() {
        let (light, dark) = STYLESHEET.split_once("@media").unwrap();
        for (css, colors) in [
            (light, LoginPageColors::default_light()),
            (dark, LoginPageColors::default_dark()),
        ] {
            for declaration in colors.declarations().split_inclusive(';') {
                assert!(css.contains(declaration.trim()), "{declaration}");
            }
        }
    }

    #[actix_web::test]
    async fn urls_of_another_origin_are_refused() {
        for url in [
            "https://evil.example/x",
            "//evil.example/x",
            "/\\evil.example",
            "javascript:alert(1)",
            "data:text/css,",
            "",
        ] {
            let refused = LoginPageError::InvalidUrl(url.to_string());
            assert_eq!(page().stylesheet_url(url).unwrap_err(), refused);
            assert_eq!(page().logo(url, "x").unwrap_err(), refused);
            let config = FormLoginConfig::new().login_processing_url(url);
            assert_eq!(LoginPage::new(&config).unwrap_err(), refused);
        }
        let page = page().stylesheet_url("/static/login.css?v=2").unwrap();
        assert_eq!(page.get_stylesheet_url(), "/static/login.css?v=2");
        assert!(html(&page, "/login")
            .await
            .contains(r#"<link rel="stylesheet" href="/static/login.css?v=2">"#));
    }

    #[actix_web::test]
    async fn two_fields_with_one_name_are_refused() {
        for config in [
            FormLoginConfig::new().username_parameter("password"),
            FormLoginConfig::new().remember_me_parameter("username"),
            FormLoginConfig::new().password_parameter("remember-me"),
        ] {
            assert_eq!(
                LoginPage::new(&config).unwrap_err(),
                LoginPageError::ConflictingNames
            );
        }
    }
}
