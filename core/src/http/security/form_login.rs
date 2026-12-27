//! Form-based Login Authentication.
//!
//! # Spring Security Equivalent
//! Similar to Spring Security's `formLogin()` configuration.
//!
//! # Features
//! - POST-based login form processing
//! - Configurable login/logout URLs
//! - Saved request redirect after login, restricted to local paths
//! - Session fixation protection and CSRF token regeneration on login
//! - Session invalidation and remember-me cookie removal on logout
//!
//! # Example
//! ```rust,ignore
//! use actix_security_core::http::security::form_login::{FormLoginConfig, FormLoginHandler};
//!
//! let form_login = FormLoginConfig::new()
//!     .login_page("/login")
//!     .login_processing_url("/login")
//!     .default_success_url("/dashboard")
//!     .failure_url("/login?error=true")
//!     .logout_url("/logout")
//!     .logout_success_url("/login?logout");
//!
//! // The form login handler processes POST /login
//! // and redirects on success/failure
//! ```

use crate::http::security::csrf::regenerate_token;
use crate::http::security::report::{credential, reason, Event, Report};
use crate::http::security::session::{
    CredentialAuthenticator, SessionAuthenticator, SessionConfig,
};
use crate::http::security::User;
use actix_session::SessionExt;
use actix_web::cookie::{Cookie, SameSite};
use actix_web::http::header::LOCATION;
use actix_web::http::StatusCode;
use actix_web::{HttpRequest, HttpResponse, ResponseError};
use serde::de::{Error as _, IgnoredAny, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};

/// Returns `true` if `url` is a local path safe to redirect to.
///
/// Accepted: paths starting with a single `/` (query strings allowed).
/// Rejected: protocol-relative URLs (`//evil`), backslash variants (`/\evil`,
/// browsers treat `\` as `/`), absolute URLs and schemes (`https://evil`,
/// `javascript:`), and anything containing control characters.
///
/// # Spring Security Equivalent
/// The check `DefaultRedirectStrategy` relies on when
/// `SavedRequestAwareAuthenticationSuccessHandler` replays a saved request:
/// only server-relative targets are followed.
pub fn is_safe_redirect(url: &str) -> bool {
    let mut chars = url.chars();
    if chars.next() != Some('/') {
        return false;
    }
    if matches!(chars.next(), Some('/') | Some('\\')) {
        return false;
    }
    !url.chars()
        .any(|c| c == '\\' || c.is_control() || c.is_whitespace())
}

// =============================================================================
// Form Login Configuration
// =============================================================================

/// Form login configuration.
///
/// # Spring Security Equivalent
/// Similar to `FormLoginConfigurer` in Spring Security.
///
/// # Example
/// ```rust,ignore
/// let config = FormLoginConfig::new()
///     .login_page("/login")
///     .login_processing_url("/login")
///     .username_parameter("username")
///     .password_parameter("password")
///     .default_success_url("/")
///     .failure_url("/login?error");
/// ```
#[derive(Clone)]
pub struct FormLoginConfig {
    /// URL of the login page (GET)
    login_page: String,
    /// URL that processes login form (POST)
    login_processing_url: String,
    /// Form parameter name for username
    username_parameter: String,
    /// Form parameter name for password
    password_parameter: String,
    /// Default URL after successful login
    default_success_url: String,
    /// Always redirect to default success URL (ignore saved request)
    always_use_default_success_url: bool,
    /// URL after failed login
    failure_url: String,
    /// URL for logout (POST)
    logout_url: String,
    /// URL after successful logout
    logout_success_url: String,
    /// Form parameter name for remember-me checkbox
    remember_me_parameter: Option<String>,
    /// Name of the remember-me cookie to clear on logout
    remember_me_cookie_name: Option<String>,
    /// Path of the remember-me cookie
    remember_me_cookie_path: String,
    /// Domain of the remember-me cookie (None = current domain)
    remember_me_cookie_domain: Option<String>,
    /// Whether the remember-me cookie carries the Secure attribute
    remember_me_cookie_secure: bool,
    /// Whether the remember-me cookie carries the HttpOnly attribute
    remember_me_cookie_http_only: bool,
}

impl Default for FormLoginConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl FormLoginConfig {
    /// Create a new form login configuration with default values.
    pub fn new() -> Self {
        Self {
            login_page: "/login".to_string(),
            login_processing_url: "/login".to_string(),
            username_parameter: "username".to_string(),
            password_parameter: "password".to_string(),
            default_success_url: "/".to_string(),
            always_use_default_success_url: false,
            failure_url: "/login?error".to_string(),
            logout_url: "/logout".to_string(),
            logout_success_url: "/login?logout".to_string(),
            remember_me_parameter: None,
            remember_me_cookie_name: None,
            remember_me_cookie_path: "/".to_string(),
            remember_me_cookie_domain: None,
            remember_me_cookie_secure: true,
            remember_me_cookie_http_only: true,
        }
    }

    /// Set the login page URL (GET request).
    ///
    /// # Spring Equivalent
    /// `formLogin().loginPage("/login")`
    pub fn login_page(mut self, url: &str) -> Self {
        self.login_page = url.to_string();
        self
    }

    /// Set the login processing URL (POST request).
    ///
    /// # Spring Equivalent
    /// `formLogin().loginProcessingUrl("/login")`
    pub fn login_processing_url(mut self, url: &str) -> Self {
        self.login_processing_url = url.to_string();
        self
    }

    /// Set the username parameter name.
    ///
    /// Read by [`read_form`](Self::read_form). A `Form<LoginForm>` parameter
    /// does not know the configuration and keeps the default names.
    ///
    /// # Spring Equivalent
    /// `formLogin().usernameParameter("username")`
    pub fn username_parameter(mut self, param: &str) -> Self {
        self.username_parameter = param.to_string();
        self
    }

    /// Set the password parameter name.
    ///
    /// Read by [`read_form`](Self::read_form), like the username parameter.
    ///
    /// # Spring Equivalent
    /// `formLogin().passwordParameter("password")`
    pub fn password_parameter(mut self, param: &str) -> Self {
        self.password_parameter = param.to_string();
        self
    }

    /// Set the default success URL.
    ///
    /// # Spring Equivalent
    /// `formLogin().defaultSuccessUrl("/")`
    pub fn default_success_url(mut self, url: &str) -> Self {
        self.default_success_url = url.to_string();
        self
    }

    /// Always redirect to default success URL, ignoring saved request.
    ///
    /// # Spring Equivalent
    /// `formLogin().defaultSuccessUrl("/", true)`
    pub fn always_use_default_success_url(mut self, always: bool) -> Self {
        self.always_use_default_success_url = always;
        self
    }

    /// Set the failure URL.
    ///
    /// # Spring Equivalent
    /// `formLogin().failureUrl("/login?error")`
    pub fn failure_url(mut self, url: &str) -> Self {
        self.failure_url = url.to_string();
        self
    }

    /// Set the logout URL (POST request).
    ///
    /// # Spring Equivalent
    /// `logout().logoutUrl("/logout")`
    pub fn logout_url(mut self, url: &str) -> Self {
        self.logout_url = url.to_string();
        self
    }

    /// Set the logout success URL.
    ///
    /// # Spring Equivalent
    /// `logout().logoutSuccessUrl("/login?logout")`
    pub fn logout_success_url(mut self, url: &str) -> Self {
        self.logout_success_url = url.to_string();
        self
    }

    /// Set the remember-me parameter name.
    ///
    /// [`read_form`](Self::read_form) then reads this name only. Without it,
    /// it reads `remember-me` and `remember_me`. With a renamed
    /// `RememberMeConfig::parameter_name`, give the same name here.
    pub fn remember_me_parameter(mut self, param: &str) -> Self {
        self.remember_me_parameter = Some(param.to_string());
        self
    }

    /// Name of the remember-me cookie to clear on logout.
    ///
    /// Use the same name as `RememberMeConfig::cookie_name`. The clearing
    /// cookie must carry the same path, domain and `Secure` flag as the
    /// original or browsers keep the old one: see [`remember_me_cookie_path`],
    /// [`remember_me_cookie_domain`] and [`remember_me_cookie_secure`].
    ///
    /// [`remember_me_cookie_path`]: FormLoginConfig::remember_me_cookie_path
    /// [`remember_me_cookie_domain`]: FormLoginConfig::remember_me_cookie_domain
    /// [`remember_me_cookie_secure`]: FormLoginConfig::remember_me_cookie_secure
    ///
    /// # Spring Equivalent
    /// `logout().deleteCookies("remember-me")`
    pub fn remember_me_cookie_name(mut self, name: &str) -> Self {
        self.remember_me_cookie_name = Some(name.to_string());
        self
    }

    /// Path of the remember-me cookie (default: `/`).
    pub fn remember_me_cookie_path(mut self, path: &str) -> Self {
        self.remember_me_cookie_path = path.to_string();
        self
    }

    /// Domain of the remember-me cookie (default: none, the current host).
    ///
    /// Set it to the value of `RememberMeConfig::cookie_domain` when there is
    /// one. Without it the browser keeps the cookie after a logout, and the
    /// next visit logs the user in again.
    pub fn remember_me_cookie_domain(mut self, domain: &str) -> Self {
        self.remember_me_cookie_domain = Some(domain.to_string());
        self
    }

    /// Whether the remember-me cookie is `Secure` (default: `true`).
    pub fn remember_me_cookie_secure(mut self, secure: bool) -> Self {
        self.remember_me_cookie_secure = secure;
        self
    }

    /// Whether the remember-me cookie is `HttpOnly` (default: `true`).
    pub fn remember_me_cookie_http_only(mut self, http_only: bool) -> Self {
        self.remember_me_cookie_http_only = http_only;
        self
    }

    // Getters

    /// Get the login page URL.
    pub fn get_login_page(&self) -> &str {
        &self.login_page
    }

    /// Get the login processing URL.
    pub fn get_login_processing_url(&self) -> &str {
        &self.login_processing_url
    }

    /// Get the username parameter name.
    pub fn get_username_parameter(&self) -> &str {
        &self.username_parameter
    }

    /// Get the password parameter name.
    pub fn get_password_parameter(&self) -> &str {
        &self.password_parameter
    }

    /// Get the default success URL.
    pub fn get_default_success_url(&self) -> &str {
        &self.default_success_url
    }

    /// Check if always use default success URL.
    pub fn is_always_use_default_success_url(&self) -> bool {
        self.always_use_default_success_url
    }

    /// Get the failure URL.
    pub fn get_failure_url(&self) -> &str {
        &self.failure_url
    }

    /// Get the logout URL.
    pub fn get_logout_url(&self) -> &str {
        &self.logout_url
    }

    /// Get the logout success URL.
    pub fn get_logout_success_url(&self) -> &str {
        &self.logout_success_url
    }

    /// Get the remember-me parameter name.
    pub fn get_remember_me_parameter(&self) -> Option<&str> {
        self.remember_me_parameter.as_deref()
    }

    /// Get the remember-me cookie name cleared on logout.
    pub fn get_remember_me_cookie_name(&self) -> Option<&str> {
        self.remember_me_cookie_name.as_deref()
    }

    /// Read a submitted login form with the parameter names of this
    /// configuration.
    ///
    /// Other fields, such as the CSRF token, are ignored.
    ///
    /// # Errors
    /// A username or a password that is missing, empty or sent twice is
    /// refused. The remember-me checkbox may be repeated, as with a hidden
    /// input next to it: it is on if one of its values is.
    ///
    /// [`LoginFormError`] is a `ResponseError`, so a handler that returns
    /// `actix_web::Result` can use `?`.
    ///
    /// # Example
    /// ```rust
    /// use actix_security_core::http::security::{FormLoginHandler, LoginFields};
    /// use actix_web::{web, HttpResponse};
    ///
    /// // FormLoginConfig::new().username_parameter("email").password_parameter("pass")
    /// async fn login(
    ///     fields: web::Form<LoginFields>,
    ///     handler: web::Data<FormLoginHandler>,
    /// ) -> actix_web::Result<HttpResponse> {
    ///     let form = handler.config().read_form(fields.into_inner())?;
    ///     // Check form.username and form.password, then form.is_remember_me()
    /// #   let _ = form;
    /// #   Ok(HttpResponse::Ok().finish())
    /// }
    /// ```
    pub fn read_form(&self, fields: LoginFields) -> Result<LoginForm, LoginFormError> {
        // One field read as two would put the password in the username, which
        // is logged.
        if self.has_conflicting_names() {
            return Err(LoginFormError::ConflictingNames);
        }
        let remember_me_names = self.remember_me_names();

        let mut username = None;
        let mut password = None;
        let mut remember_me = None;
        for (name, value) in fields.0 {
            let slot = if name == self.username_parameter {
                &mut username
            } else if name == self.password_parameter {
                &mut password
            } else {
                if remember_me_names.contains(&name.as_str()) {
                    add_checkbox_value(&mut remember_me, value);
                }
                continue;
            };
            if slot.replace(value).is_some() {
                return Err(LoginFormError::RepeatedParameter(name));
            }
        }

        let required = |value: Option<String>, name: &str| {
            value
                .filter(|value| !value.is_empty())
                .ok_or_else(|| LoginFormError::MissingParameter(name.to_string()))
        };
        Ok(LoginForm {
            username: required(username, &self.username_parameter)?,
            password: required(password, &self.password_parameter)?,
            remember_me,
        })
    }

    /// The names under which `read_form` finds the remember-me checkbox.
    fn remember_me_names(&self) -> Vec<&str> {
        match &self.remember_me_parameter {
            Some(name) => vec![name.as_str()],
            None => DEFAULT_REMEMBER_ME_PARAMETERS.to_vec(),
        }
    }

    /// Whether two fields of the form have the same name.
    pub(crate) fn has_conflicting_names(&self) -> bool {
        let remember_me_names = self.remember_me_names();
        self.username_parameter == self.password_parameter
            || remember_me_names.contains(&self.username_parameter.as_str())
            || remember_me_names.contains(&self.password_parameter.as_str())
    }

    /// Build the cookie that removes the remember-me cookie, if configured.
    fn remember_me_clearing_cookie(&self) -> Option<Cookie<'static>> {
        let name = self.remember_me_cookie_name.clone()?;
        let mut cookie = Cookie::build(name, "")
            .path(self.remember_me_cookie_path.clone())
            .secure(self.remember_me_cookie_secure)
            .http_only(self.remember_me_cookie_http_only)
            .same_site(SameSite::Lax)
            .finish();
        if let Some(domain) = &self.remember_me_cookie_domain {
            cookie.set_domain(domain.clone());
        }
        cookie.make_removal();
        Some(cookie)
    }
}

// =============================================================================
// Login Form Data
// =============================================================================

/// Names of the remember-me checkbox read when none is configured.
const DEFAULT_REMEMBER_ME_PARAMETERS: [&str; 2] = ["remember-me", "remember_me"];

fn is_checked(value: &str) -> bool {
    matches!(value, "on" | "true" | "1")
}

/// Keeps a value that means "on" over one that does not, in any order.
fn add_checkbox_value(current: &mut Option<String>, value: String) {
    if current.is_none() || is_checked(&value) {
        *current = Some(value);
    }
}

/// Login form data structure.
///
/// `Form<LoginForm>` reads the default names: `username`, `password`, and
/// `remember-me` or `remember_me`. It refuses a missing or repeated username
/// or password, and accepts an empty one. The checkbox may be repeated: it is
/// on if one of its values is. For the names of a [`FormLoginConfig`], use
/// [`FormLoginConfig::read_form`].
///
/// `Debug` output redacts the password.
pub struct LoginForm {
    /// Username from form
    pub username: String,
    /// Password from form
    pub password: String,
    /// Remember-me checkbox (optional)
    pub remember_me: Option<String>,
}

impl std::fmt::Debug for LoginForm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginForm")
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("remember_me", &self.remember_me)
            .finish()
    }
}

impl LoginForm {
    /// Check if remember-me is enabled.
    pub fn is_remember_me(&self) -> bool {
        self.remember_me.as_deref().is_some_and(is_checked)
    }
}

// Written by hand: the derived code refuses a field sent twice, and a checkbox
// is, when a hidden input goes with it.
impl<'de> Deserialize<'de> for LoginForm {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(field_identifier)]
        enum Field {
            #[serde(rename = "username")]
            Username,
            #[serde(rename = "password")]
            Password,
            #[serde(rename = "remember_me")]
            RememberMe,
            #[serde(rename = "remember-me")]
            RememberMeHyphen,
            #[serde(other)]
            Other,
        }

        /// 0.7.0 ignored `remember-me`, so a value of another type must not
        /// fail the login.
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Lenient {
            Text(String),
            Other(IgnoredAny),
        }

        struct FormVisitor;

        impl<'de> Visitor<'de> for FormVisitor {
            type Value = LoginForm;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a login form")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<LoginForm, A::Error> {
                let mut username = None;
                let mut password = None;
                let mut remember_me = None;
                while let Some(field) = map.next_key()? {
                    match field {
                        Field::Username => {
                            if username.replace(map.next_value()?).is_some() {
                                return Err(A::Error::duplicate_field("username"));
                            }
                        }
                        Field::Password => {
                            if password.replace(map.next_value()?).is_some() {
                                return Err(A::Error::duplicate_field("password"));
                            }
                        }
                        Field::RememberMe => {
                            if let Some(value) = map.next_value::<Option<String>>()? {
                                add_checkbox_value(&mut remember_me, value);
                            }
                        }
                        Field::RememberMeHyphen => {
                            if let Lenient::Text(value) = map.next_value()? {
                                add_checkbox_value(&mut remember_me, value);
                            }
                        }
                        Field::Other => {
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(LoginForm {
                    username: username.ok_or_else(|| A::Error::missing_field("username"))?,
                    password: password.ok_or_else(|| A::Error::missing_field("password"))?,
                    remember_me,
                })
            }
        }

        const FIELDS: &[&str] = &["username", "password", "remember_me", "remember-me"];
        deserializer.deserialize_struct("LoginForm", FIELDS, FormVisitor)
    }
}

/// The fields of a submitted login form, before they are matched with the
/// parameter names of a [`FormLoginConfig`].
///
/// Take it as `Form<LoginFields>` and give it to
/// [`FormLoginConfig::read_form`]. `Debug` output shows no name and no value:
/// which field holds the password is not known yet.
#[derive(Deserialize)]
#[serde(transparent)]
pub struct LoginFields(Vec<(String, String)>);

impl std::fmt::Debug for LoginFields {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LoginFields([REDACTED])")
    }
}

/// Why [`FormLoginConfig::read_form`] refused a form.
///
/// Holds names of the configuration, never a submitted value. As a response,
/// it is a 400, or a 500 for [`ConflictingNames`](Self::ConflictingNames).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum LoginFormError {
    /// The username or the password is not in the form, or is empty
    MissingParameter(String),
    /// The username or the password is sent twice
    RepeatedParameter(String),
    /// The configuration gives the same name to two fields
    ConflictingNames,
}

impl std::fmt::Display for LoginFormError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LoginFormError::MissingParameter(name) => write!(f, "Missing parameter: {name}"),
            LoginFormError::RepeatedParameter(name) => write!(f, "Repeated parameter: {name}"),
            LoginFormError::ConflictingNames => {
                write!(f, "Two login form parameters have the same name")
            }
        }
    }
}

impl std::error::Error for LoginFormError {}

impl ResponseError for LoginFormError {
    fn status_code(&self) -> StatusCode {
        match self {
            LoginFormError::MissingParameter(_) | LoginFormError::RepeatedParameter(_) => {
                StatusCode::BAD_REQUEST
            }
            LoginFormError::ConflictingNames => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

// =============================================================================
// Form Login Handler
// =============================================================================

/// Form login handler for processing login/logout requests.
///
/// # Spring Security Equivalent
/// Similar to `UsernamePasswordAuthenticationFilter` in Spring Security.
///
/// # Example
/// ```rust,ignore
/// use actix_security_core::http::security::form_login::{FormLoginHandler, FormLoginConfig, LoginForm};
/// use actix_security_core::http::security::session::SessionConfig;
///
/// let handler = FormLoginHandler::new(
///     FormLoginConfig::new(),
///     SessionConfig::new(),
/// );
///
/// // In your login route handler
/// async fn login(
///     req: HttpRequest,
///     form: Form<LoginForm>,
///     authenticator: Data<MemoryAuthenticator>,
///     handler: Data<FormLoginHandler>,
/// ) -> HttpResponse {
///     // Validate credentials
///     match authenticator.authenticate(&form.username, &form.password).await {
///         Ok(Some(user)) => handler.on_authentication_success(&req, &user, None),
///         // Too many password checks at once: this one was not made, and
///         // the password may be the right one
///         Err(PasswordCheckError::Overloaded) => HttpResponse::ServiceUnavailable().finish(),
///         // Wrong credentials, or a check that did not finish
///         Ok(None) | Err(_) => handler.on_authentication_failure(),
///     }
/// }
/// ```
#[derive(Clone)]
pub struct FormLoginHandler {
    config: FormLoginConfig,
    session_config: SessionConfig,
}

impl FormLoginHandler {
    /// Create a new form login handler.
    pub fn new(config: FormLoginConfig, session_config: SessionConfig) -> Self {
        Self {
            config,
            session_config,
        }
    }

    /// Handle successful authentication.
    ///
    /// This method:
    /// 1. Stores user in the request's session (with fixation protection)
    /// 2. Regenerates the CSRF token when `CsrfProtection` wraps the request
    /// 3. Redirects to the saved request URL or the default success URL
    ///
    /// The redirect target is taken from `saved_url`, then from the session
    /// (`SessionAuthenticator::save_request`). The saved request is read and
    /// removed before the session is renewed, so it survives
    /// `SessionFixationStrategy::NewSession`. Either is used only if
    /// [`is_safe_redirect`] accepts it; otherwise the default success URL is
    /// used, so a login link such as `?redirect=//evil.example` cannot send
    /// the user off-site.
    ///
    /// # Arguments
    /// * `req` - The current request (the session is read from it)
    /// * `user` - The authenticated user
    /// * `saved_url` - Optional saved URL from before login redirect
    pub fn on_authentication_success(
        &self,
        req: &HttpRequest,
        user: &User,
        saved_url: Option<String>,
    ) -> HttpResponse {
        let session = req.get_session();

        let saved_request_key = self.session_config.get_saved_request_key();
        let session_saved_url = session.get::<String>(saved_request_key).ok().flatten();
        session.remove(saved_request_key);

        if SessionAuthenticator::login(&session, user, &self.session_config).is_err() {
            if let Some(url) = &session_saved_url {
                let _ = session.insert(saved_request_key, url);
            }
            return self.on_authentication_failure();
        }

        if regenerate_token(req).is_err() {
            // The session now holds the user but no usable CSRF token: every
            // later form post would fail, so do not report a successful login.
            SessionAuthenticator::logout(&session, &self.session_config);
            return self.on_authentication_failure();
        }

        let redirect_url = if self.config.always_use_default_success_url {
            self.config.default_success_url.clone()
        } else {
            match saved_url.or(session_saved_url) {
                Some(candidate) if is_safe_redirect(&candidate) => candidate,
                _ => self.config.default_success_url.clone(),
            }
        };

        HttpResponse::Found()
            .insert_header((LOCATION, redirect_url))
            .finish()
    }

    /// Handle failed authentication.
    ///
    /// Redirects to the failure URL.
    pub fn on_authentication_failure(&self) -> HttpResponse {
        HttpResponse::Found()
            .insert_header((LOCATION, self.config.failure_url.clone()))
            .finish()
    }

    /// Handle logout.
    ///
    /// This method:
    /// 1. Invalidates the session (`SessionAuthenticator::logout`)
    /// 2. Clears the remember-me cookie if `remember_me_cookie_name` is set
    /// 3. Redirects to logout success URL
    ///
    /// # Spring Equivalent
    /// `logout().invalidateHttpSession(true).deleteCookies(...)`
    pub fn on_logout(&self, session: &actix_session::Session) -> HttpResponse {
        SessionAuthenticator::logout(session, &self.session_config);

        let mut response = HttpResponse::Found();
        response.insert_header((LOCATION, self.config.logout_success_url.clone()));
        if let Some(cookie) = self.config.remember_me_clearing_cookie() {
            response.cookie(cookie);
        }
        response.finish()
    }

    /// Save the current request URL for redirect after login.
    ///
    /// Call this before redirecting to the login page. URLs rejected by
    /// [`is_safe_redirect`] are not saved.
    pub fn save_request(&self, session: &actix_session::Session, url: &str) {
        if is_safe_redirect(url) {
            let _ = SessionAuthenticator::save_request(session, url, &self.session_config);
        }
    }

    /// Get the login page URL.
    pub fn login_page_url(&self) -> &str {
        &self.config.login_page
    }

    /// Get the login processing URL.
    pub fn login_processing_url(&self) -> &str {
        &self.config.login_processing_url
    }

    /// Get the logout URL.
    pub fn logout_url(&self) -> &str {
        &self.config.logout_url
    }

    /// Check if a URL is the login page.
    pub fn is_login_page(&self, url: &str) -> bool {
        url == self.config.login_page || url.starts_with(&format!("{}?", self.config.login_page))
    }

    /// Check if a URL is the login processing URL.
    pub fn is_login_processing_url(&self, url: &str) -> bool {
        url == self.config.login_processing_url
    }

    /// Check if a URL is the logout URL.
    pub fn is_logout_url(&self, url: &str) -> bool {
        url == self.config.logout_url
    }

    /// Get the form login configuration.
    pub fn config(&self) -> &FormLoginConfig {
        &self.config
    }

    /// Get the session configuration.
    pub fn session_config(&self) -> &SessionConfig {
        &self.session_config
    }
}

// =============================================================================
// Form Login Service
// =============================================================================

/// Complete form login service combining authentication and session management.
///
/// [`attempt_authentication`](Self::attempt_authentication) calls the
/// [`CredentialAuthenticator`] on the thread that serves the request, so the
/// service suits an authenticator that answers without hashing a password.
/// To check a password, use [`FormLoginHandler`] as its example shows:
/// `MemoryAuthenticator` and `UserDetailsAuthenticator` check off that thread
/// and do not implement `CredentialAuthenticator`.
///
/// # Example
/// ```rust,ignore
/// let service = FormLoginService::new(
///     my_authenticator,
///     FormLoginConfig::new(),
///     SessionConfig::new(),
/// );
///
/// // In login handler
/// async fn login(
///     req: HttpRequest,
///     form: Form<LoginForm>,
///     service: Data<FormLoginService<MyAuthenticator>>,
/// ) -> impl Responder {
///     service.attempt_authentication(&req, &form.username, &form.password)
/// }
/// ```
#[derive(Clone)]
pub struct FormLoginService<A>
where
    A: CredentialAuthenticator + Clone,
{
    authenticator: A,
    handler: FormLoginHandler,
}

impl<A> FormLoginService<A>
where
    A: CredentialAuthenticator + Clone,
{
    /// Create a new form login service.
    pub fn new(authenticator: A, config: FormLoginConfig, session_config: SessionConfig) -> Self {
        Self {
            authenticator,
            handler: FormLoginHandler::new(config, session_config),
        }
    }

    /// Attempt authentication with username and password.
    ///
    /// Returns an HTTP response (redirect to success or failure URL).
    pub fn attempt_authentication(
        &self,
        req: &HttpRequest,
        username: &str,
        password: &str,
    ) -> HttpResponse {
        match self.authenticator.authenticate(username, password) {
            Some(user) => {
                Report::new(Event::AuthenticationSuccess)
                    .credential(credential::PASSWORD)
                    .user(user.get_username())
                    .request(req)
                    .emit();
                self.handler.on_authentication_success(req, &user, None)
            }
            None => {
                // Without the name: the authenticator does not tell whether
                // it is one, or a password typed in the wrong field.
                Report::failure(credential::PASSWORD, reason::BAD_CREDENTIALS)
                    .request(req)
                    .emit();
                self.handler.on_authentication_failure()
            }
        }
    }

    /// Attempt authentication with login form data.
    pub fn attempt_authentication_with_form(
        &self,
        req: &HttpRequest,
        form: &LoginForm,
    ) -> HttpResponse {
        self.attempt_authentication(req, &form.username, &form.password)
    }

    /// Handle logout.
    pub fn logout(&self, session: &actix_session::Session) -> HttpResponse {
        self.handler.on_logout(session)
    }

    /// Get the form login handler.
    pub fn handler(&self) -> &FormLoginHandler {
        &self.handler
    }

    /// Get the authenticator.
    pub fn authenticator(&self) -> &A {
        &self.authenticator
    }
}

// =============================================================================
// Form Login Error
// =============================================================================

/// Form login related errors.
#[derive(Debug)]
pub enum FormLoginError {
    /// Invalid credentials
    InvalidCredentials,
    /// Session error
    SessionError(String),
    /// Missing required parameter
    MissingParameter(String),
}

impl std::fmt::Display for FormLoginError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FormLoginError::InvalidCredentials => write!(f, "Invalid credentials"),
            FormLoginError::SessionError(e) => write!(f, "Session error: {}", e),
            FormLoginError::MissingParameter(p) => write!(f, "Missing parameter: {}", p),
        }
    }
}

impl std::error::Error for FormLoginError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_form_login_config_default() {
        let config = FormLoginConfig::new();

        assert_eq!(config.get_login_page(), "/login");
        assert_eq!(config.get_login_processing_url(), "/login");
        assert_eq!(config.get_username_parameter(), "username");
        assert_eq!(config.get_password_parameter(), "password");
        assert_eq!(config.get_default_success_url(), "/");
        assert_eq!(config.get_failure_url(), "/login?error");
        assert_eq!(config.get_logout_url(), "/logout");
        assert_eq!(config.get_logout_success_url(), "/login?logout");
    }

    #[test]
    fn test_form_login_config_builder() {
        let config = FormLoginConfig::new()
            .login_page("/auth/login")
            .login_processing_url("/auth/authenticate")
            .username_parameter("user")
            .password_parameter("pass")
            .default_success_url("/dashboard")
            .failure_url("/auth/login?failed=true")
            .logout_url("/auth/logout")
            .logout_success_url("/auth/login?loggedout")
            .remember_me_parameter("rememberMe")
            .always_use_default_success_url(true);

        assert_eq!(config.get_login_page(), "/auth/login");
        assert_eq!(config.get_login_processing_url(), "/auth/authenticate");
        assert_eq!(config.get_username_parameter(), "user");
        assert_eq!(config.get_password_parameter(), "pass");
        assert_eq!(config.get_default_success_url(), "/dashboard");
        assert!(config.is_always_use_default_success_url());
        assert_eq!(config.get_failure_url(), "/auth/login?failed=true");
        assert_eq!(config.get_logout_url(), "/auth/logout");
        assert_eq!(config.get_logout_success_url(), "/auth/login?loggedout");
        assert_eq!(config.get_remember_me_parameter(), Some("rememberMe"));
    }

    #[test]
    fn test_login_form_remember_me() {
        let form = LoginForm {
            username: "user".to_string(),
            password: "pass".to_string(),
            remember_me: Some("on".to_string()),
        };
        assert!(form.is_remember_me());

        let form2 = LoginForm {
            username: "user".to_string(),
            password: "pass".to_string(),
            remember_me: Some("true".to_string()),
        };
        assert!(form2.is_remember_me());

        let form3 = LoginForm {
            username: "user".to_string(),
            password: "pass".to_string(),
            remember_me: None,
        };
        assert!(!form3.is_remember_me());
    }

    #[test]
    fn test_form_login_handler_url_checks() {
        let config = FormLoginConfig::new()
            .login_page("/login")
            .logout_url("/logout");

        let handler = FormLoginHandler::new(config, SessionConfig::new());

        assert!(handler.is_login_page("/login"));
        assert!(handler.is_login_page("/login?error"));
        assert!(!handler.is_login_page("/dashboard"));

        assert!(handler.is_logout_url("/logout"));
        assert!(!handler.is_logout_url("/login"));
    }

    #[test]
    fn test_is_safe_redirect_accepts_local_paths() {
        assert!(is_safe_redirect("/"));
        assert!(is_safe_redirect("/dashboard"));
        assert!(is_safe_redirect("/account/settings?tab=1&x=y"));
        assert!(is_safe_redirect("/a/b#frag"));
    }

    #[test]
    fn test_is_safe_redirect_rejects_offsite_targets() {
        for url in [
            "",
            "//evil.example",
            "//evil.example/path",
            "/\\evil.example",
            "\\evil.example",
            "https://evil.example",
            "http://evil.example/",
            "javascript:alert(1)",
            "data:text/html,x",
            "evil.example",
            "dashboard",
            "/ok\\evil",
            "/ok\r\nSet-Cookie: x=y",
            "/ok\n",
            "/ok\0",
            "/ok evil",
            "/ok\tevil",
            " /ok",
        ] {
            assert!(!is_safe_redirect(url), "{:?} must be rejected", url);
        }
    }

    #[test]
    fn test_login_form_debug_redacts_password() {
        let form = LoginForm {
            username: "user".to_string(),
            password: "hunter2".to_string(),
            remember_me: None,
        };
        let debug = format!("{:?}", form);
        assert!(debug.contains("user"));
        assert!(!debug.contains("hunter2"));
        assert!(debug.contains("[REDACTED]"));
    }

    #[test]
    fn test_remember_me_clearing_cookie() {
        let config = FormLoginConfig::new();
        assert!(config.remember_me_clearing_cookie().is_none());

        let config = FormLoginConfig::new()
            .remember_me_cookie_name("remember-me")
            .remember_me_cookie_path("/app")
            .remember_me_cookie_secure(false)
            .remember_me_cookie_http_only(true);
        let cookie = config.remember_me_clearing_cookie().unwrap();
        assert_eq!(cookie.name(), "remember-me");
        assert_eq!(cookie.value(), "");
        assert_eq!(cookie.path(), Some("/app"));
        assert_eq!(cookie.domain(), None);
        assert_eq!(cookie.secure(), Some(false));
        assert_eq!(cookie.http_only(), Some(true));
        assert!(cookie
            .max_age()
            .map(|age| age.is_zero() || age.is_negative())
            .unwrap_or(false));
    }

    #[cfg(feature = "remember-me")]
    #[actix_web::test]
    async fn logout_removes_the_remember_me_cookie_of_a_domain() {
        use crate::http::security::{RememberMeConfig, RememberMeServices, User};
        use actix_session::storage::CookieSessionStore;
        use actix_session::{SessionExt, SessionMiddleware};
        use actix_web::cookie::Key;
        use actix_web::test::{call_service, init_service, TestRequest};
        use actix_web::{web, App};

        let services = RememberMeServices::new(
            RememberMeConfig::new("0123456789abcdef0123456789abcdef")
                .cookie_domain("example.com")
                .cookie_path("/app"),
        );
        let issued = services.login_success(&User::new("user".into(), String::new()));

        let app = init_service(
            App::new()
                .wrap(SessionMiddleware::new(
                    CookieSessionStore::default(),
                    Key::from(&[7; 64]),
                ))
                .route(
                    "/logout",
                    web::post().to(|req: HttpRequest| async move {
                        FormLoginHandler::new(
                            FormLoginConfig::new()
                                .remember_me_cookie_name("remember-me")
                                .remember_me_cookie_domain("example.com")
                                .remember_me_cookie_path("/app"),
                            SessionConfig::new(),
                        )
                        .on_logout(&req.get_session())
                    }),
                ),
        )
        .await;
        let resp = call_service(&app, TestRequest::post().uri("/logout").to_request()).await;
        let removal = resp
            .response()
            .cookies()
            .find(|cookie| cookie.name() == issued.name())
            .expect("removal cookie");

        // A browser replaces a cookie only when its name, domain and path match
        assert_eq!(removal.domain(), Some("example.com"));
        assert_eq!(removal.domain(), issued.domain());
        assert_eq!(removal.path(), issued.path());
        assert_eq!(removal.value(), "");
        assert!(removal.max_age().is_some_and(|age| age.is_zero()));
    }

    mod fields {
        use super::super::*;
        use actix_web::test::{call_service, init_service, read_body, TestRequest};
        use actix_web::{web, App};

        /// Posts a form body to a handler and evaluates to `(status, body)`.
        macro_rules! post {
            ($handler:expr, $body:expr) => {
                post!(FormLoginConfig::new(), $handler, $body)
            };
            ($config:expr, $handler:expr, $body:expr) => {{
                let app = init_service(
                    App::new()
                        .app_data(web::Data::new($config))
                        .route("/login", web::post().to($handler)),
                )
                .await;
                let req = TestRequest::post()
                    .uri("/login")
                    .insert_header(("content-type", "application/x-www-form-urlencoded"))
                    .set_payload($body)
                    .to_request();
                let resp = call_service(&app, req).await;
                let status = resp.status();
                let body = String::from_utf8(read_body(resp).await.to_vec()).unwrap();
                (status, body)
            }};
        }

        fn show(form: &LoginForm) -> String {
            format!(
                "{}|{}|{}",
                form.username,
                form.password,
                form.is_remember_me()
            )
        }

        async fn plain(form: web::Form<LoginForm>) -> String {
            show(&form)
        }

        #[actix_web::test]
        async fn login_form_reads_both_default_remember_me_names() {
            for field in [
                "remember-me=on",
                "remember-me=true",
                "remember_me=on",
                "remember_me=true",
            ] {
                let body = format!("username=alice&password=hunter2&{field}");
                assert_eq!(
                    post!(plain, body),
                    (StatusCode::OK, "alice|hunter2|true".to_string()),
                    "{field}"
                );
            }
            assert_eq!(
                post!(plain, "username=alice&password=hunter2").1,
                "alice|hunter2|false"
            );
        }

        #[actix_web::test]
        async fn login_form_refuses_missing_and_repeated_fields() {
            for body in [
                "password=hunter2",
                "username=alice",
                "username=alice&username=bob&password=hunter2",
                "username=alice&password=hunter2&password=hunter3",
            ] {
                let (status, answer) = post!(plain, body);
                assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
                assert!(!answer.contains("hunter"), "{answer}");
            }
        }

        /// Checkbox fields sent more than once, and whether they mean "on".
        const REPEATED_CHECKBOX: [(&str, bool); 8] = [
            ("remember-me=false&remember-me=on", true),
            ("remember-me=on&remember-me=false", true),
            ("remember_me=false&remember_me=true", true),
            ("remember_me=on&remember-me=on", true),
            ("remember_me=false&remember-me=on", true),
            ("remember-me=false&remember_me=on", true),
            ("remember-me=false", false),
            ("remember-me=false&remember_me=false", false),
        ];

        #[actix_web::test]
        async fn a_repeated_checkbox_is_on_if_one_value_is() {
            for (fields, remembered) in REPEATED_CHECKBOX {
                let body = format!("username=alice&password=hunter2&{fields}");
                let expected = (StatusCode::OK, format!("alice|hunter2|{remembered}"));
                assert_eq!(post!(plain, body.clone()), expected, "{fields}");
                assert_eq!(post!(configured, body), expected, "{fields}");
            }
            assert_eq!(
                post!(
                    renamed(),
                    configured,
                    "email=alice&pass+word=hunter2&keep=false&keep=on"
                ),
                (StatusCode::OK, "alice|hunter2|true".to_string())
            );
        }

        #[test]
        fn login_form_reads_json_as_before() {
            let read = |json| serde_json::from_str::<LoginForm>(json);
            let form = read(r#"{"username":"alice","password":"p","remember_me":null}"#).unwrap();
            assert_eq!(form.remember_me, None);
            let form = read(r#"{"username":"alice","password":"p","remember_me":"on"}"#).unwrap();
            assert!(form.is_remember_me());
            // An unknown field until the name was read, so any type is let through
            let form = read(r#"{"username":"alice","password":"p","remember-me":true,"x":[1]}"#);
            assert_eq!(form.unwrap().remember_me, None);
        }

        #[actix_web::test]
        async fn only_login_form_accepts_an_empty_username_or_password() {
            for (body, form, name) in [
                ("username=&password=hunter2", "|hunter2|false", "username"),
                ("username=alice&password=", "alice||false", "password"),
                ("username=alice&password", "alice||false", "password"),
            ] {
                assert_eq!(post!(plain, body), (StatusCode::OK, form.to_string()));
                assert_eq!(
                    post!(configured, body),
                    (
                        StatusCode::BAD_REQUEST,
                        format!("Missing parameter: {name}")
                    )
                );
            }
        }

        async fn configured(
            fields: web::Form<LoginFields>,
            config: web::Data<FormLoginConfig>,
        ) -> actix_web::Result<String> {
            Ok(show(&config.read_form(fields.into_inner())?))
        }

        fn renamed() -> FormLoginConfig {
            FormLoginConfig::new()
                .username_parameter("email")
                .password_parameter("pass word")
                .remember_me_parameter("keep")
        }

        #[actix_web::test]
        async fn read_form_uses_the_default_names() {
            for (field, remembered) in [
                ("", false),
                ("&remember-me=on", true),
                ("&remember-me=true", true),
                ("&remember_me=on", true),
                ("&remember_me=true", true),
                ("&remember-me=false", false),
            ] {
                let body = format!("_csrf=t&username=alice&password=hunter2{field}");
                assert_eq!(
                    post!(FormLoginConfig::new(), configured, body),
                    (StatusCode::OK, format!("alice|hunter2|{remembered}")),
                    "{field}"
                );
            }
        }

        #[actix_web::test]
        async fn read_form_uses_the_configured_names() {
            for value in ["on", "true"] {
                let body = format!("email=a%40b.example&pass+word=hunter+2%26&keep={value}");
                assert_eq!(
                    post!(renamed(), configured, body),
                    (StatusCode::OK, "a@b.example|hunter 2&|true".to_string())
                );
            }
            // The default names mean nothing once renamed
            assert_eq!(
                post!(
                    renamed(),
                    configured,
                    "email=alice&username=bob&pass+word=hunter2&remember-me=on"
                )
                .1,
                "alice|hunter2|false"
            );
        }

        #[actix_web::test]
        async fn read_form_refuses_missing_and_repeated_fields() {
            for (config, body, message) in [
                (renamed(), "pass+word=hunter2", "Missing parameter: email"),
                (renamed(), "email=alice", "Missing parameter: pass word"),
                (
                    renamed(),
                    "username=alice&password=hunter2",
                    "Missing parameter: email",
                ),
                (
                    renamed(),
                    "email=alice&email=bob&pass+word=hunter2",
                    "Repeated parameter: email",
                ),
                (
                    renamed(),
                    "email=alice&pass+word=hunter2&pass%20word=hunter3",
                    "Repeated parameter: pass word",
                ),
            ] {
                assert_eq!(
                    post!(config, configured, body),
                    (StatusCode::BAD_REQUEST, message.to_string()),
                    "{body}"
                );
            }
        }

        #[actix_web::test]
        async fn read_form_refuses_a_configuration_with_one_name_for_two_fields() {
            for config in [
                FormLoginConfig::new().username_parameter("password"),
                FormLoginConfig::new().remember_me_parameter("username"),
                FormLoginConfig::new().remember_me_parameter("password"),
                FormLoginConfig::new().password_parameter("remember_me"),
            ] {
                let (status, answer) = post!(
                    config,
                    configured,
                    "username=alice&password=hunter2&remember_me=hunter2"
                );
                assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
                assert!(!answer.contains("hunter2"), "{answer}");
            }
        }

        #[test]
        fn debug_of_the_fields_shows_no_value() {
            let fields = LoginFields(vec![("pass".to_string(), "hunter2".to_string())]);
            assert_eq!(format!("{fields:?}"), "LoginFields([REDACTED])");
        }
    }

    mod integration {
        use super::super::*;
        use crate::http::security::csrf::{CsrfConfig, CsrfProtection, CsrfToken};
        use crate::http::security::session::SessionFixationStrategy;
        use actix_session::storage::CookieSessionStore;
        use actix_session::{Session, SessionMiddleware};
        use actix_web::cookie::{Cookie, Key};
        use actix_web::dev::ServiceResponse;
        use actix_web::http::StatusCode;
        use actix_web::test::{call_service, init_service, read_body, TestRequest};
        use actix_web::{web, App, HttpMessage, HttpResponse};
        use serde::Deserialize;

        #[derive(Deserialize)]
        struct Next {
            next: Option<String>,
        }

        fn handler() -> FormLoginHandler {
            handler_with(SessionConfig::new())
        }

        fn handler_with(session_config: SessionConfig) -> FormLoginHandler {
            FormLoginHandler::new(
                FormLoginConfig::new()
                    .default_success_url("/home")
                    .failure_url("/login?error")
                    .logout_success_url("/login?logout")
                    .remember_me_cookie_name("remember-me")
                    .remember_me_cookie_secure(false),
                session_config,
            )
        }

        async fn login_page(req: HttpRequest) -> HttpResponse {
            let token = req
                .extensions()
                .get::<CsrfToken>()
                .map(|t| t.value().to_string())
                .unwrap_or_default();
            HttpResponse::Ok().body(token)
        }

        async fn login(
            req: HttpRequest,
            query: web::Query<Next>,
            handler: web::Data<FormLoginHandler>,
        ) -> HttpResponse {
            let user = User::new("alice".to_string(), String::new());
            handler.on_authentication_success(&req, &user, query.next.clone())
        }

        async fn remember(
            session: Session,
            query: web::Query<Next>,
            handler: web::Data<FormLoginHandler>,
        ) -> HttpResponse {
            handler.save_request(&session, query.next.as_deref().unwrap_or(""));
            HttpResponse::Ok().finish()
        }

        async fn me(req: HttpRequest, handler: web::Data<FormLoginHandler>) -> HttpResponse {
            let session = req.get_session();
            let token = req
                .extensions()
                .get::<CsrfToken>()
                .map(|t| t.value().to_string())
                .unwrap_or_default();
            match SessionAuthenticator::get_session_user(&session, handler.session_config()) {
                Some(u) => HttpResponse::Ok().body(format!("{}|{}", u.get_username(), token)),
                None => HttpResponse::Unauthorized().finish(),
            }
        }

        async fn logout(session: Session, handler: web::Data<FormLoginHandler>) -> HttpResponse {
            handler.on_logout(&session)
        }

        macro_rules! app {
            () => {
                app!(handler())
            };
            ($handler:expr) => {
                init_service(
                    App::new()
                        .wrap(CsrfProtection::new(CsrfConfig::new()))
                        .wrap(
                            SessionMiddleware::builder(
                                CookieSessionStore::default(),
                                Key::generate(),
                            )
                            .cookie_secure(false)
                            .build(),
                        )
                        .app_data(web::Data::new($handler))
                        .route("/login", web::get().to(login_page))
                        .route("/login", web::post().to(login))
                        .route("/remember", web::get().to(remember))
                        .route("/me", web::get().to(me))
                        .route("/logout", web::post().to(logout)),
                )
                .await
            };
        }

        fn session_cookie<B>(resp: &ServiceResponse<B>) -> Option<Cookie<'static>> {
            resp.response()
                .cookies()
                .find(|c| c.name() == "id")
                .map(|c| c.into_owned())
        }

        fn location<B>(resp: &ServiceResponse<B>) -> String {
            resp.headers()
                .get(LOCATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_string()
        }

        macro_rules! fetch_token {
            ($app:expr) => {{
                let resp = call_service(&$app, TestRequest::get().uri("/login").to_request()).await;
                let cookie = session_cookie(&resp).expect("session cookie");
                let token = String::from_utf8(read_body(resp).await.to_vec()).unwrap();
                (cookie, token)
            }};
        }

        /// POST /login with the token and an optional `next`; evaluates to the response.
        macro_rules! do_login {
            ($app:expr, $cookie:expr, $token:expr, $next:expr) => {{
                let next: Option<&str> = $next;
                let uri = match next {
                    Some(n) => format!("/login?next={}", urlencoding::encode(n)),
                    None => "/login".to_string(),
                };
                let req = TestRequest::post()
                    .uri(&uri)
                    .cookie($cookie.clone())
                    .insert_header(("X-CSRF-TOKEN", $token.to_string()))
                    .to_request();
                call_service(&$app, req).await
            }};
        }

        #[actix_web::test]
        async fn success_redirects_to_default_and_stores_user() {
            let app = app!();
            let (cookie, token) = fetch_token!(app);
            let resp = do_login!(app, cookie, token, None);
            assert_eq!(resp.status(), StatusCode::FOUND);
            assert_eq!(location(&resp), "/home");
            let cookie = session_cookie(&resp).expect("login cookie");

            let resp = call_service(
                &app,
                TestRequest::get().uri("/me").cookie(cookie).to_request(),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK);
            let body = String::from_utf8(read_body(resp).await.to_vec()).unwrap();
            let (name, new_token) = body.split_once('|').unwrap();
            assert_eq!(name, "alice");
            assert_eq!(new_token.len(), 64);
            assert_ne!(new_token, token, "CSRF token must be regenerated on login");
        }

        #[actix_web::test]
        async fn success_follows_safe_saved_url_only() {
            let app = app!();
            let (cookie, token) = fetch_token!(app);
            let resp = do_login!(app, cookie, token, Some("/orders/42?tab=x"));
            assert_eq!(location(&resp), "/orders/42?tab=x");

            for unsafe_url in [
                "//evil.example",
                "/\\evil.example",
                "https://evil.example",
                "javascript:alert(1)",
            ] {
                let (cookie, token) = fetch_token!(app);
                let resp = do_login!(app, cookie, token, Some(unsafe_url));
                assert_eq!(resp.status(), StatusCode::FOUND);
                assert_eq!(
                    location(&resp),
                    "/home",
                    "{:?} must not be followed",
                    unsafe_url
                );
            }
        }

        #[actix_web::test]
        async fn saved_request_in_session_is_validated() {
            for strategy in [
                SessionFixationStrategy::MigrateSession,
                SessionFixationStrategy::NewSession,
            ] {
                let app = app!(handler_with(
                    SessionConfig::new().fixation_strategy(strategy)
                ));
                for (saved, expected) in [("/reports", "/reports"), ("//evil.example", "/home")] {
                    let (cookie, _) = fetch_token!(app);
                    let uri = format!("/remember?next={}", urlencoding::encode(saved));
                    let resp = call_service(
                        &app,
                        TestRequest::get()
                            .uri(&uri)
                            .cookie(cookie.clone())
                            .to_request(),
                    )
                    .await;
                    assert_eq!(resp.status(), StatusCode::OK);
                    let cookie = session_cookie(&resp).unwrap_or(cookie);

                    let resp = call_service(
                        &app,
                        TestRequest::get()
                            .uri("/login")
                            .cookie(cookie.clone())
                            .to_request(),
                    )
                    .await;
                    let token = String::from_utf8(read_body(resp).await.to_vec()).unwrap();
                    let resp = do_login!(app, cookie, token, None);
                    assert_eq!(
                        location(&resp),
                        expected,
                        "saved {:?} with {:?}",
                        saved,
                        strategy
                    );
                }
            }
        }

        #[actix_web::test]
        async fn login_without_csrf_token_is_rejected() {
            let app = app!();
            let (cookie, _) = fetch_token!(app);
            let resp = call_service(
                &app,
                TestRequest::post()
                    .uri("/login")
                    .cookie(cookie)
                    .to_request(),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        }

        #[actix_web::test]
        async fn logout_purges_session_and_clears_remember_me_cookie() {
            let app = app!();
            let (cookie, token) = fetch_token!(app);
            let resp = do_login!(app, cookie, token, None);
            let cookie = session_cookie(&resp).expect("login cookie");

            let resp = call_service(
                &app,
                TestRequest::get()
                    .uri("/me")
                    .cookie(cookie.clone())
                    .to_request(),
            )
            .await;
            let body = String::from_utf8(read_body(resp).await.to_vec()).unwrap();
            let token = body.split_once('|').unwrap().1.to_string();

            let req = TestRequest::post()
                .uri("/logout")
                .cookie(cookie.clone())
                .insert_header(("X-CSRF-TOKEN", token))
                .to_request();
            let resp = call_service(&app, req).await;
            assert_eq!(resp.status(), StatusCode::FOUND);
            assert_eq!(location(&resp), "/login?logout");

            let cleared: Vec<Cookie<'static>> =
                resp.response().cookies().map(|c| c.into_owned()).collect();
            let remember = cleared
                .iter()
                .find(|c| c.name() == "remember-me")
                .expect("remember-me clearing cookie");
            assert_eq!(remember.value(), "");
            assert_eq!(remember.path(), Some("/"));
            assert!(remember
                .max_age()
                .map(|a| a.is_zero() || a.is_negative())
                .unwrap_or(false));
            // With CookieSessionStore the state lives in the cookie itself, so
            // only the removal cookie can be checked here; a server-side store
            // also drops the state.
            let session = cleared
                .iter()
                .find(|c| c.name() == "id")
                .expect("session clearing cookie");
            assert_eq!(session.value(), "");
        }
    }
}
