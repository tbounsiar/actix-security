# One-Time Token Login

A one-time token logs a user in without a password. The user gives a username, the application sends a link to the address it holds for that account, and the link logs in once, for a few minutes.

`OneTimeTokenService` issues the tokens and consumes them. As with form login, the library adds no route: your handlers call the service, and the session code you already have does the login.

## Feature Flag

```toml
[dependencies]
actix-security = { version = "0.10", features = ["one-time-token", "form-login", "rate-limit"] }
actix-session = { version = "0.12", features = ["cookie-session"] }
async-trait = "0.1"
```

`one-time-token` turns on `user-details`. `form-login` brings the session and the CSRF protection used below, `rate-limit` the limiter of the two routes.

## How It Works

1. `POST /ott/generate` with a username. The handler calls `request`, which returns at once, and answers the same page for every name.
2. In the background, the service looks the user up, saves the SHA-256 hash of a new token, and calls your `OneTimeTokenDelivery`, which sends the link.
3. `GET /login/ott?token=...`, the link. The page shows a button and spends nothing.
4. `POST /login/ott`, the button, with the token and the CSRF token. The handler calls `consume`, which gives the user back once, and stores that user in the session.

## The Service

The service takes three parts: the user store, a token store and a delivery.

```rust
use std::time::Duration;

use actix_security::http::security::one_time_token::{
    InMemoryOneTimeTokenStore, OneTimeTokenService,
};
use actix_web::web;

// Once, before `HttpServer::new`
let service = web::Data::new(
    OneTimeTokenService::new(
        users,                            // your UserDetailsService
        InMemoryOneTimeTokenStore::new(), // one instance: see "A Store of Your Own"
        MailDelivery::new(public_url, mailer),
    )
    .lifetime(Duration::from_secs(5 * 60))
    .max_live_per_user(3),
);

HttpServer::new(move || App::new().app_data(service.clone()) /* ... */)
```

Build one service and clone the `web::Data` into every worker. A service built inside the `HttpServer::new` closure exists once per worker, each with its own in-memory store: a link would work on one worker in N.

A `CachingUserDetailsService` in front of the user store is fine. The user is loaded again when the link is used, so that an account disabled in between does not log in, and `consume` asks the store itself for it, with `UserDetailsService::load_user_fresh`. A wrapper of your own around the user store, whether it caches or only traces or counts the calls, must forward `load_user_fresh` to the service it wraps: the default calls the wrapper's own `load_user_by_username`, and `consume` then gets the account as a cache has it.

## The Delivery

The delivery is yours: a mail, a text message, whatever reaches that user and nobody else. The service calls it for an account that exists, once the token is saved.

```rust
use actix_security::http::security::one_time_token::{
    OneTimeToken, OneTimeTokenDelivery, OneTimeTokenError,
};
use actix_security::http::security::User;
use async_trait::async_trait;

struct MailDelivery {
    // "https://example.com", from the configuration
    public_url: String,
    mailer: Mailer,
}

#[async_trait]
impl OneTimeTokenDelivery for MailDelivery {
    async fn deliver(&self, user: &User, token: &OneTimeToken) -> Result<(), OneTimeTokenError> {
        let link = format!("{}/login/ott?token={}", self.public_url, token.value());
        self.mailer
            .send(self.address_of(user), "Your login link", &link)
            .await
            // No token and no link in the text: it goes to the logs
            .map_err(|_| OneTimeTokenError::Delivery("mail relay refused the message".into()))
    }
}
```

- Build the link from a configured URL, never from the `Host` header of the request. That header is written by the client: a link built from it leads to a server the client chose, and the user who follows it hands the token over.
- Send to the address the user store holds, not to one the request gave.
- Give the send a timeout, or hand the message to a queue. The service gives up after `request_timeout` and removes the token.
- When `deliver` returns an error or panics, the token is removed too, and the failure is reported. The client that asked is not told.

## Routes

```rust
use actix_security::http::security::one_time_token::OneTimeTokenService;
use actix_security::http::security::{client_address, FormLoginHandler};
use actix_web::http::header::{CACHE_CONTROL, REFERRER_POLICY};
use actix_web::{get, web, HttpRequest, HttpResponse};
use serde::Deserialize;

#[derive(Deserialize)]
struct RequestForm {
    username: String,
}

#[derive(Deserialize)]
struct TokenQuery {
    #[serde(default)]
    token: String,
}

#[derive(Deserialize)]
struct TokenForm {
    token: String,
}

// POST /ott/generate
async fn request_link(
    service: web::Data<OneTimeTokenService>,
    form: web::Form<RequestForm>,
) -> HttpResponse {
    // Returns at once and says nothing
    service.request(&form.username);
    HttpResponse::Ok().body("If the account exists, a link has been sent")
}

// GET /login/ott?token=...
#[get("/login/ott")]
async fn link_page(req: HttpRequest, query: web::Query<TokenQuery>) -> HttpResponse {
    HttpResponse::Ok()
        .content_type("text/html; charset=utf-8")
        .insert_header((REFERRER_POLICY, "no-referrer"))
        .insert_header((CACHE_CONTROL, "no-store"))
        // Yours: a form with the button and two hidden fields, the CSRF
        // token and the token, both escaped
        .body(button_page(&csrf_token(&req), &query.token))
}

// POST /login/ott
async fn login_with_link(
    req: HttpRequest,
    service: web::Data<OneTimeTokenService>,
    form_login: web::Data<FormLoginHandler>,
    form: web::Form<TokenForm>,
) -> HttpResponse {
    match service.consume(&form.token, client_address(&req)).await {
        // New session id, new CSRF token, redirect
        Ok(user) => form_login.on_authentication_success(&req, &user, None),
        // One answer for every refusal
        Err(_) => form_login.on_authentication_failure(),
    }
}
```

`request` takes the name as it was typed. The service saves the token under the name the user store returned, so one account is counted once whatever spelling was used.

`consume` answers `OneTimeTokenError::Refused` for every refusal: a token never issued, used, expired, an account disabled or locked, a store that failed. Show one message for all of them. The cause is in the [audit log](#audit-log-and-counters).

`RequestMatcherAuthorizer` lets an anonymous request reach one URL, the login URL, and redirects every other one to it. The three routes above are for a visitor who is not logged in: register them before the scope that `SecurityTransform` wraps, inside a scope that has the session and the CSRF protection.

```rust
// Made once, outside the closure: the workers share the counters
let request_limiter = RateLimiter::new(RateLimitConfig::new().requests_per_minute(5));
let login_limiter = RateLimiter::new(RateLimitConfig::new().requests_per_minute(10));

App::new()
    .app_data(service.clone())
    .app_data(form_login.clone())
    .service(
        // Reverse registration order: the session is loaded, then the CSRF
        // token of a POST is checked
        web::scope("")
            .wrap(CsrfProtection::new(CsrfConfig::new()))
            .wrap(session_middleware)
            .service(
                web::resource("/ott/generate")
                    .guard(guard::Post())
                    .wrap(request_limiter.clone())
                    .to(request_link),
            )
            .service(link_page)
            .service(
                web::resource("/login/ott")
                    .guard(guard::Post())
                    .wrap(login_limiter.clone())
                    .to(login_with_link),
            )
            .service(
                web::scope("")
                    .wrap(
                        SecurityTransform::new()
                            .config_authenticator(session_authenticator)
                            .config_authorizer(|| {
                                AuthorizationManager::request_matcher().login_url("/login")
                            }),
                    )
                    // The form that asks for a link, and the rest of the application
                    .service(login_page)
                    .service(home),
            ),
    )
    .wrap(SecurityHeaders::strict())
```

Outside `SecurityTransform`, `client_address` gives the socket peer. Behind a reverse proxy that is the proxy: call `resolve_client_address(&req, &proxies)` with the addresses of your proxies instead.

### Back to the Page Asked For

`on_authentication_success` redirects to the `default_success_url` of the `FormLoginConfig`. The library does not keep the page an anonymous visitor asked for: the authorizer redirects to the login page and saves nothing. To land on that page after the login, save it in the session before the redirect, with `FormLoginHandler::save_request`, from a small middleware:

```rust
use actix_security::http::security::FormLoginHandler;
use actix_session::SessionExt;
use actix_web::body::MessageBody;
use actix_web::dev::{ServiceRequest, ServiceResponse};
use actix_web::http::header::{ACCEPT, LOCATION};
use actix_web::http::{Method, StatusCode};
use actix_web::middleware::Next;
use actix_web::{web, Error};

async fn remember_target(
    req: ServiceRequest,
    next: Next<impl MessageBody>,
) -> Result<ServiceResponse<impl MessageBody>, Error> {
    let session = req.get_session();
    let form_login = req.app_data::<web::Data<FormLoginHandler>>().cloned();
    // Only a page a browser asked for. The redirect after the login is a
    // `GET`, and the request for an image must not replace the page
    let is_page = req.method() == Method::GET
        && req
            .headers()
            .get(ACCEPT)
            .and_then(|accept| accept.to_str().ok())
            .is_some_and(|accept| accept.contains("text/html"));
    let target = req
        .uri()
        .path_and_query()
        .filter(|_| is_page)
        .map(|target| target.as_str().to_string());

    let response = next.call(req).await?;

    // The authorizer sent an anonymous visitor to the login page
    let to_login = response.status() == StatusCode::FOUND
        && response.headers().get(LOCATION).is_some_and(|url| url == "/login");
    if let (true, Some(form_login), Some(target)) = (to_login, form_login, target) {
        form_login.save_request(&session, &target);
    }
    Ok(response)
}
```

Register it on the scope of `SecurityTransform`, after it, so that it sees the redirect. The session middleware is further out, so the session is there:

```rust
web::scope("")
    .wrap(
        SecurityTransform::new()
            .config_authenticator(session_authenticator)
            .config_authorizer(|| AuthorizationManager::request_matcher().login_url("/login")),
    )
    .wrap(actix_web::middleware::from_fn(remember_target))
```

The middleware keeps a `GET` whose `Accept` header has `text/html`, which is what a browser sends for a page. Anything else is left out: a form sent with `POST` would come back as a `GET`, and the request for an icon would replace the page.

`on_authentication_success(&req, &user, None)` then reads the page from the session, removes it and redirects to it. `save_request` and the login both check the target with `is_safe_redirect`: one that leads off the site is dropped. `always_use_default_success_url(true)` ignores the saved page.

The page is kept in the session of the browser that asked. A link opened in another browser logs in there and lands on the default page.

The [`one_time_token`](https://github.com/tbounsiar/actix-security/tree/main/examples/src/one_time_token) example is a complete application with these routes. It has one page, and does not save the request.

## The Page With the Button

The link is a `GET`, and a `GET` must never log in. Mail scanners, link previews and antivirus gateways open the links of a message before its reader does. If the `GET` consumed the token, the user would find a link that is already used.

So the page of the link does not call the service. It shows a form with the token in a hidden field, the CSRF token and a button, and the button sends the `POST`. No script that submits the form: some scanners run scripts.

The address of that page holds the token. Send the page with:

- `Referrer-Policy: no-referrer`, so that the address does not leave in the `Referer` header of a request the page makes or a link it holds;
- `Cache-Control: no-store`, so that no cache keeps the page.

`SecurityHeaders` writes its headers over the ones a handler set. `SecurityHeaders::strict()` sends both on every response, `no-cache, no-store, must-revalidate` for the second. `SecurityHeaders::default()` sends `Referrer-Policy: strict-origin-when-cross-origin`, which replaces the `no-referrer` of the handler, and no `Cache-Control`. With it, give the policy to the middleware, `SecurityHeaders::default().referrer_policy(ReferrerPolicy::NoReferrer)` (`ReferrerPolicy` is in `actix_security::http::security::headers`), and keep `Cache-Control` in the handler. Without the middleware, the handler above sends both.

Escape the token when you write it into the page: it comes from the query string.

The token still reaches the access logs and the browser history. Its short life and its single use limit what they give.

Someone can send a victim a link to their own account, and hope the victim then works in it. The page should say that a login is about to happen, and to which application. It cannot name the account: only `consume` reads an entry, and it spends it.

## Rate Limiting

Put a `RateLimiter` by client address on both `POST` routes, as in the code above.

- On the request route, it bounds the messages one client can cause. `max_live_per_user` bounds what one account receives, not what one client sends to many accounts.
- On the login route, it bounds the tokens one client can try. A token is 256 random bits, so guessing is hopeless; the limit keeps the store from being asked for nothing.

Register each limiter on its route, so that it runs after `CsrfProtection`: a request without CSRF token is refused before it is counted. Behind a reverse proxy, give the limiters its addresses with `trusted_proxies`: see [Client IP and proxies](../features/rate-limiting.md#client-ip-and-proxies).

## Configuration Options

| Method | Default | Description |
|--------|---------|-------------|
| `lifetime(Duration)` | 5 minutes | How long a token is accepted. Counted in whole seconds; panics under one second |
| `max_live_per_user(usize)` | 3 | Unexpired tokens one user may have. Past it a request is dropped and the earlier links stay valid |
| `max_pending_requests(usize)` | 64 | Requests handled at once in the background. Past it a request is dropped |
| `request_timeout(Duration)` | 30 seconds | Time the lookup, the save and the delivery of one request may take together |
| `login_attempt_guard(guard)` | none | Refuses the link of a locked account: see [Limits](#limits) |

The defaults are also constants: `OneTimeTokenService::DEFAULT_LIFETIME`, `DEFAULT_MAX_LIVE_PER_USER`, `DEFAULT_MAX_PENDING_REQUESTS` and `DEFAULT_REQUEST_TIMEOUT`.

`InMemoryOneTimeTokenStore::new()` holds 100,000 entries at most; `maximum_entries(n)` changes it. A full store refuses a new token. It never drops a live one to make room: whoever fills the store would cancel the links of other users.

`request` needs a Tokio runtime, which every Actix handler has. When a request runs out of time, the service takes its token back, and gives that removal as long again.

## A Store of Your Own

Several instances need a store they share. A store keeps entries and nothing else: the SHA-256 hash of the token, the username and the expiry in seconds since the Unix epoch. It never sees a token.

A sketch over PostgreSQL with `sqlx`:

```rust
use actix_security::http::security::one_time_token::{
    OneTimeTokenEntry, OneTimeTokenError, OneTimeTokenStore,
};
use async_trait::async_trait;
use sqlx::PgPool;

// CREATE TABLE one_time_tokens (
//     token_hash TEXT PRIMARY KEY CHECK (token_hash ~ '^[0-9a-f]{64}$'),
//     username   TEXT NOT NULL,
//     expires_at BIGINT NOT NULL
// );
// CREATE INDEX one_time_tokens_username ON one_time_tokens (username);
struct SqlStore {
    pool: PgPool,
}

// The text of a driver error can hold values of the row, the hash included:
// keep it out of the message
fn failed(_: sqlx::Error) -> OneTimeTokenError {
    OneTimeTokenError::Store("database error".into())
}

#[async_trait]
impl OneTimeTokenStore for SqlStore {
    async fn save(
        &self,
        entry: OneTimeTokenEntry,
        max_live: usize,
    ) -> Result<bool, OneTimeTokenError> {
        let hash = entry.token_hash();
        if hash.len() != 64 || !hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(OneTimeTokenError::InvalidHash);
        }
        let now = unix_seconds()?; // OneTimeTokenError::ClockUnavailable
        if entry.is_expired_at(now) {
            return Err(OneTimeTokenError::AlreadyExpired);
        }

        let mut tx = self.pool.begin().await.map_err(failed)?;
        // One save at a time for a name: two requests in parallel would
        // both count 2 and both insert. The lock is held until the
        // transaction ends
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(entry.username())
            .execute(&mut *tx)
            .await
            .map_err(failed)?;
        let live: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM one_time_tokens WHERE username = $1 AND expires_at > $2",
        )
        .bind(entry.username())
        .bind(now as i64)
        .fetch_one(&mut *tx)
        .await
        .map_err(failed)?;
        if live >= max_live as i64 {
            return Ok(false);
        }
        sqlx::query("INSERT INTO one_time_tokens (token_hash, username, expires_at) VALUES ($1, $2, $3)")
            .bind(hash)
            .bind(entry.username())
            .bind(entry.expires_at() as i64)
            .execute(&mut *tx)
            .await
            .map_err(failed)?;
        tx.commit().await.map_err(failed)?;
        Ok(true)
    }

    async fn take(&self, hash: &str) -> Result<Option<OneTimeTokenEntry>, OneTimeTokenError> {
        let row: Option<(String, String, i64)> = sqlx::query_as(
            "DELETE FROM one_time_tokens WHERE token_hash = $1 \
             RETURNING token_hash, username, expires_at",
        )
        .bind(hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(failed)?;
        Ok(row.map(|(hash, username, expires_at)| {
            OneTimeTokenEntry::new(hash, username, expires_at as u64)
        }))
    }

    async fn remove_user(&self, username: &str) -> Result<(), OneTimeTokenError> {
        sqlx::query("DELETE FROM one_time_tokens WHERE username = $1")
            .bind(username)
            .execute(&self.pool)
            .await
            .map_err(failed)?;
        Ok(())
    }
}
```

What the service relies on:

- `take` is one statement. `DELETE ... RETURNING` removes the row and returns it: of any number of requests that present one token, one gets the entry and the others get `None`. A `SELECT` followed by a `DELETE` lets two requests log in with one link.
- `take` returns an expired entry like any other, and the entry is gone afterwards. The service checks the expiry.
- `save` answers `Ok(true)` once the token can log in: the link is sent on that answer and on no other.
- `save` answers `Ok(false)` when the user already has `max_live` unexpired entries. Nothing is saved and the earlier entries stay. Expired entries do not count. The count and the insert are one step for a user. The sketch takes an advisory lock on the name (`hashtextextended` needs PostgreSQL 11), and holds at the default isolation level, `READ COMMITTED`: the count is a new statement, so it sees what the previous holder of the lock committed. Under `REPEATABLE READ` the count would read the snapshot taken before the wait and miss it. Other ways: the row of the user locked with `SELECT ... FOR UPDATE`, when the store can reach the table of the users, or a serializable transaction that is run again when it fails.
- `save` answers `Err(OneTimeTokenError::AlreadyExpired)` for an entry that is already expired at the time of the store: a link to it would be dead.
- `save` answers `Err(OneTimeTokenError::InvalidHash)` for a hash that is not 64 lowercase hex characters, as the text of a token passed by mistake. Refuse it before it reaches the table.
- A hash already in the table is an error, here the primary key violation mapped to `OneTimeTokenError::Store`. Never replace the row.
- `remove_user` removes every entry of a name. None to remove is not an error.

Delete the expired rows from time to time (`DELETE FROM one_time_tokens WHERE expires_at <= $1`). Never delete live rows to make room.

## Audit Log and Counters

With the `audit` feature, the service reports under `credential=one_time_token`:

| Event | When |
|-------|------|
| `AUTHENTICATION_SUCCESS` | `consume` returned the user |
| `AUTHENTICATION_FAILURE` | `consume` refused. `reason` is `invalid_token` (never issued, already used, or not the text of a token), `expired_token`, `account_locked`, `account_disabled`, `account_expired`, `credentials_expired`, `bad_credentials` (the account is gone) or `abandoned` (the call was dropped before its answer) |
| `AUTHENTICATION_UNAVAILABLE` | `request` dropped a request and sent nothing: `reason=overloaded` past `max_pending_requests`, `reason=token_limit` past `max_live_per_user` |
| `AUTHENTICATION_BACKEND_ERROR` | The user store, the token store or the clock failed, or a request took longer than `request_timeout`. `reason=delivery_failed` when the delivery failed, panicked or did not end in time |

A request for a name the user store does not have is not reported: nothing was presented. No event holds the token, its hash or the link, and an error text of a store or a delivery that holds one of them is withheld.

With the `metrics` feature, the same events are counted in `actix_security_events_total`, with the labels `event`, `credential` and `reason`.

The full tables are in [Audit Logging](../features/audit-logging.md#authentication) and [Metrics](../features/metrics.md#labels).

## Limits

- **One service for all workers.** See [The Service](#the-service). With several instances, the in-memory store does not do: a link would work on the instance that issued it only.
- **A wrapper of your own around the user store.** `consume` reloads the user to refuse an account disabled since the link was sent, and asks the store itself, with `load_user_fresh`. `CachingUserDetailsService` answers that from the store it wraps. Behind a wrapper of your own, cache or not, that does not forward `load_user_fresh` to the service it wraps, `consume` gets the cached account.
- **What the guard costs.** With `login_attempt_guard`, the link of a locked account is refused. So whoever fails passwords on purpose on an account also blocks its links, for as long as the lock lasts. Without the guard, a lock of that kind does not touch this login. A link never counts as a failed login, and a login by link neither lifts a lock nor clears its count. The guard is asked once the token is spent: `AccountLockManager` makes the login wait, for a minute at most, while password checks hold all the attempts the account has left, and a client that gives up during that wait has burnt its link.
- **A link opened on another device logs in there.** The token is not bound to the browser that asked for it. Whoever reads the mailbox, or the message on its way, logs in. The mailbox is the credential: this login is as strong as its mail.
- **A refused token is spent.** `consume` removes the entry before it checks anything else. A link used while the account is locked, or when the user store fails, does not work afterwards.
- **What the bound on requests still tells.** A request for an account that exists keeps its place among the `max_pending_requests` for the time of the delivery. Whoever fills the places could learn from it whether a name exists. Keep the delivery short and limit the requests of one address.
- **A login removes the other links of the user.** A user who asked twice and uses the first link finds the second one dead.

## Spring Security Comparison

| Spring Security | Actix Security |
|-----------------|----------------|
| `oneTimeTokenLogin()` | `OneTimeTokenService` and three routes of yours |
| `OneTimeTokenService` (`generate`, `consume`) | `OneTimeTokenService` (`request`, `consume`) |
| `OneTimeTokenGenerationSuccessHandler` | `OneTimeTokenDelivery` |
| `GenerateOneTimeTokenFilter` on `POST /ott/generate` | a handler that calls `request` |
| `DefaultOneTimeTokenSubmitPageGeneratingFilter` on `GET /login/ott` | a page of yours with the button |
| `OneTimeTokenAuthenticationFilter` on `POST /login/ott` | a handler that calls `consume` |
| `InMemoryOneTimeTokenService` | `InMemoryOneTimeTokenStore` |
| `JdbcOneTimeTokenService` | an implementation of `OneTimeTokenStore` over SQL |

Differences:

- Spring generates a UUID and `JdbcOneTimeTokenService` stores it as it is. Here a token is 256 random bits and a store only gets its SHA-256 hash.
- Spring generates the token in the request and gives it to the handler that sends it. Here the lookup and the send run in the background, so that the answer takes the same time for every name.
- Spring has no bound on the tokens of one user. Here `max_live_per_user` is one.
