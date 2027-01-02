# Default Login Page

`LoginPage` is a login page ready to serve: one HTML page and one stylesheet, about 4 KB together, light and dark, without a script. It has the CSRF field, the field names of your `FormLoginConfig` and the messages after a refused login and after a logout. It works under `SecurityHeaders::strict()`.

The library writes the page. Your application registers the routes.

## Feature Flag

```toml
[dependencies]
actix-security = { version = "0.10", features = ["form-login", "argon2"] }
actix-session = { version = "0.12", features = ["cookie-session"] }
```

`form-login` turns on `session` and `csrf`.

## Handlers

```rust
use actix_security::http::security::{
    FormLoginHandler, LoginFields, LoginPage, MemoryAuthenticator, PasswordCheckError,
};
use actix_web::{get, post, web, HttpRequest, HttpResponse};

#[get("/login")]
async fn login_page(req: HttpRequest, page: web::Data<LoginPage>) -> HttpResponse {
    page.render(&req)
}

#[get("/login.css")]
async fn login_css(page: web::Data<LoginPage>) -> HttpResponse {
    page.stylesheet()
}

#[post("/login")]
async fn login(
    req: HttpRequest,
    fields: web::Form<LoginFields>,
    handler: web::Data<FormLoginHandler>,
    users: web::Data<MemoryAuthenticator>,
) -> actix_web::Result<HttpResponse> {
    let form = handler.config().read_form(fields.into_inner())?;

    Ok(match users.authenticate(&form.username, &form.password).await {
        Ok(Some(user)) => handler.on_authentication_success(&req, &user, None),
        Err(PasswordCheckError::Overloaded) => HttpResponse::ServiceUnavailable()
            .insert_header(("Retry-After", "1"))
            .finish(),
        Ok(None) | Err(_) => handler.on_authentication_failure(),
    })
}
```

`read_form` reads the names the page writes, renamed or not: see [Form Field Names](./session-auth.md#form-field-names).

## Routes

The stylesheet has to load without a login. `RequestMatcherAuthorizer` lets one URL through, the login URL, and answers any other anonymous request with a redirect to it. Register the stylesheet outside the scope that `SecurityTransform` wraps, and before it. The same goes for the logo.

Behind this authorizer, `login_processing_url` must be the path given to `login_url`, as `/login` is by default for both. An anonymous POST to any other path gets a 302 to `/login` before it reaches your handler, and nobody can log in.

```rust
let config = FormLoginConfig::new();
let page = web::Data::new(LoginPage::new(&config)?.application_name("Riverside Library"));
let form_login = web::Data::new(FormLoginHandler::new(config, SESSION_CONFIG.clone()));

App::new()
    .app_data(page.clone())
    .app_data(form_login.clone())
    .app_data(users.clone())
    // Public: no login needed
    .service(login_css)
    .service(
        web::scope("")
            .wrap(CsrfProtection::new(CsrfConfig::new()))
            .wrap(
                SecurityTransform::new()
                    .config_authenticator(authenticator)
                    .config_authorizer(|| {
                        AuthorizationManager::request_matcher().login_url("/login")
                    }),
            )
            .wrap(session_middleware)
            .service(login_page)
            .service(login)
            .service(home),
    )
    .wrap(SecurityHeaders::strict())
```

The page itself is behind `CsrfProtection`. Without a `CsrfToken` in the request, `render` answers an empty 500: a form without the token would never be accepted. This also happens when the path of the login page matches `CsrfConfig::ignore_path`, which leaves the token out. With the `audit` feature, the cause is logged as an error, `LOGIN_PAGE_WITHOUT_CSRF_TOKEN`.

The page is sent with `Cache-Control: no-store`, since it holds the CSRF token of one session. `SecurityHeaders::cache_control(..)` replaces that value on every response. `strict()` keeps `no-store`; do not set a value such as `public, max-age=3600` on a scope that contains the page.

If the login page shows up without its style, open `/login.css` in a private window. A redirect to `/login` means that the route is inside the scope, or registered after it.

The [`form_login`](https://github.com/tbounsiar/actix-security/tree/main/examples/src/form_login) example is a complete application with this page.

## Messages

| Key in the URL | Message |
|----------------|---------|
| none | none |
| `error` | Sign-in failed. Check your username and password. After several failed attempts, wait a while before you try again. |
| `logout` | You have signed out. |

Only the key counts, whatever its value, and `error` wins over `logout`. Nothing from the query string is written into the page. The default `failure_url` (`/login?error`) and `logout_success_url` (`/login?logout`) have these keys: keep them if you change the URLs.

A locked account has no message of its own. It would tell that the account is locked, and often that it exists. Answer an unknown user, a wrong password and a locked account the same way, with `on_authentication_failure()`.

## Customization

```rust
use actix_security::http::security::{
    FormLoginConfig, LoginPage, LoginPageColors, LoginPageError, LoginPageTexts,
};

fn login_page() -> Result<LoginPage, LoginPageError> {
    let config = FormLoginConfig::new().remember_me_parameter("remember-me");

    Ok(LoginPage::new(&config)?
        .application_name("Bibliothèque")
        .logo("/logo.svg", "Bibliothèque")?
        .lang("fr")
        .texts(
            LoginPageTexts::new()
                .heading("Connexion")
                .username("Identifiant")
                .password("Mot de passe")
                .remember_me("Rester connecté sur cet appareil")
                .submit("Se connecter")
                .error_title("Connexion refusée")
                .error_message(
                    "Vérifiez l'identifiant et le mot de passe. Après plusieurs échecs, \
                     attendez un peu avant de réessayer.",
                )
                .logout_title("Déconnecté")
                .logout_message("Vous êtes déconnecté."),
        )
        // Accent, accent under the pointer, text on them
        .light_colors(LoginPageColors::new("#1f7a45", "#175c34", "#ffffff")?)
        .dark_colors(LoginPageColors::new("#6cc08b", "#8dd0a5", "#10202f")?))
}
```

- The remember-me checkbox is there when `remember_me_parameter` is set. The cookie is still yours to add: see [Remember-Me](../features/remember-me.md).
- `logo` takes the text to use when there is no application name. With one, the logo is decorative and screen readers skip it.
- `direction(TextDirection::RightToLeft)` is for languages written from right to left.
- `stylesheet_url("/static/login.css")?` changes the link in the page. Register the route at the same URL.
- Texts are escaped: markup in them is shown as it is.
- Colours are written `#rrggbb`. Anything else is an error. The contrast is not checked: keep at least 4.5:1 between the text and both accents.
- The logo, the stylesheet and `login_processing_url` are paths of the same origin, such as `/logo.svg`. Another URL is an error. `login_processing_url` also has to match the authorizer: see [Routes](#routes).

Build the page at startup, as above, so that a wrong value stops the application there.

To rename the CSRF field, give the name to the repository, which names the field in the page, and to the configuration, which reads it:

```rust
CsrfConfig::new()
    .parameter_name("my_csrf")
    .repository(SessionCsrfTokenRepository::new().parameter_name("my_csrf"))
```

## Spring Security Comparison

| Spring Security | Actix Security |
|-----------------|----------------|
| `formLogin(Customizer.withDefaults())` | `LoginPage` and its two routes |
| `DefaultLoginPageGeneratingFilter` | `LoginPage::render` |
| `DefaultResourcesFilter` | `LoginPage::stylesheet` |
