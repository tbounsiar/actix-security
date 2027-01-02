//! One-time token login: a link sent to the user instead of a password.
//!
//! # Overview
//!
//! A one-time token logs a user in without a password: the application sends
//! it, in a link, to an address the user owns, and whoever presents it once,
//! before it expires, is that user.
//!
//! [`OneTimeTokenService`] issues the tokens and consumes them. The
//! application gives it a user store, a [`OneTimeTokenDelivery`] that sends
//! the link, and a [`OneTimeTokenStore`]. As with form login, the crate adds
//! no route: two handlers call the service, and the session code that exists
//! does the login.
//!
//! The parts:
//!
//! - [`OneTimeTokenService`]: [`request`] sends a token to a user, in the
//!   background, and says nothing of whether the user exists; [`consume`]
//!   takes a token back and returns the [`User`](crate::http::security::User)
//!   it was sent to.
//! - [`OneTimeTokenDelivery`], how the token reaches the user: a mail, an
//!   SMS. The application writes it.
//! - [`OneTimeToken`], the secret that is sent: 32 bytes from the thread
//!   CSPRNG, as 43 base64url characters. Its `Debug` output is redacted and
//!   it has no `Display`.
//! - [`OneTimeTokenEntry`], what is kept of a token: its SHA-256 hash, the
//!   username and the expiry. Never the token, so a leaked table or a memory
//!   dump of the store gives nothing that logs in.
//! - [`OneTimeTokenStore`], where the entries live. [`take`] removes an entry
//!   and returns it in one step: of any number of requests that present one
//!   token, one gets the entry.
//! - [`InMemoryOneTimeTokenStore`], for one instance. It is bounded and
//!   refuses a new entry when it is full.
//!
//! [`take`]: OneTimeTokenStore::take
//! [`request`]: OneTimeTokenService::request
//! [`consume`]: OneTimeTokenService::consume
//!
//! # Usage
//!
//! ## The service and its two handlers
//!
//! ```ignore
//! use actix_security::http::security::client_address;
//! use actix_security::http::security::one_time_token::{
//!     InMemoryOneTimeTokenStore, OneTimeTokenService,
//! };
//!
//! // Once, before `HttpServer::new`, then `.app_data(service.clone())`
//! let service = web::Data::new(
//!     OneTimeTokenService::new(users, InMemoryOneTimeTokenStore::new(), MailDelivery::new())
//!         .lifetime(Duration::from_secs(300))
//!         .max_live_per_user(3)
//!         .login_attempt_guard(LOCKS.clone()),
//! );
//!
//! #[post("/ott/generate")]
//! async fn generate(
//!     service: web::Data<OneTimeTokenService>,
//!     form: web::Form<GenerateForm>,
//! ) -> HttpResponse {
//!     // Returns at once and says nothing
//!     service.request(&form.username);
//!     HttpResponse::Ok().body("If the account exists, a link has been sent")
//! }
//!
//! #[post("/login/ott")]
//! async fn login(
//!     req: HttpRequest,
//!     service: web::Data<OneTimeTokenService>,
//!     form_login: web::Data<FormLoginHandler>,
//!     form: web::Form<TokenForm>,
//! ) -> HttpResponse {
//!     match service.consume(&form.token, client_address(&req)).await {
//!         Ok(user) => form_login.on_authentication_success(&req, &user, None),
//!         Err(_) => form_login.on_authentication_failure(),
//!     }
//! }
//! ```
//!
//! The link of the mail leads to a `GET` page that shows a button, and the
//! button sends the `POST` above with the CSRF token. Put a `RateLimiter` by
//! address on both routes.
//!
//! ## Without the service
//!
//! The token and the store can be used on their own:
//!
//! ```ignore
//! use actix_security::http::security::one_time_token::{
//!     InMemoryOneTimeTokenStore, OneTimeToken, OneTimeTokenEntry, OneTimeTokenStore,
//! };
//!
//! let store = InMemoryOneTimeTokenStore::new();
//!
//! let token = OneTimeToken::generate();
//! // Seconds since the Unix epoch: here, five minutes from now
//! let expires_at = now + 300;
//! let entry = OneTimeTokenEntry::for_token(&token, "alice", expires_at);
//!
//! // `false`: alice already has 3 tokens that have not expired
//! if store.save(entry, 3).await? {
//!     send_link(format!("https://example.com/login/ott?token={}", token.value()));
//! }
//! ```
//!
//! Build the link from a configured URL, never from the `Host` header of the
//! request: whoever sets that header would receive the token.
//!
//! ## A store of your own
//!
//! Several instances need a shared store. What has to hold is that
//! [`take`] is one atomic operation, and that the store is given the hash
//! only:
//!
//! ```ignore
//! use actix_security::http::security::one_time_token::{
//!     OneTimeTokenEntry, OneTimeTokenError, OneTimeTokenStore,
//! };
//! use async_trait::async_trait;
//!
//! #[async_trait]
//! impl OneTimeTokenStore for SqlStore {
//!     async fn take(&self, hash: &str) -> Result<Option<OneTimeTokenEntry>, OneTimeTokenError> {
//!         // DELETE FROM one_time_tokens WHERE token_hash = $1
//!         // RETURNING token_hash, username, expires_at
//!         let row = self.delete_returning(hash).await.map_err(|_| {
//!             // No value of the row in the message
//!             OneTimeTokenError::Store("delete failed".into())
//!         })?;
//!         Ok(row.map(|r| OneTimeTokenEntry::new(r.token_hash, r.username, r.expires_at)))
//!     }
//!
//!     // save: count the unexpired rows of the user and insert, in one
//!     // serializable transaction or with the row of the user locked
//!     // remove_user: DELETE FROM one_time_tokens WHERE username = $1
//! }
//! ```
//!
//! # Security Considerations
//!
//! - **Enumeration.** The store write and the send only happen for a name
//!   that exists, and would make its answer slower. [`request`] does them
//!   in a background task, with the lookup, and returns at once. The tasks
//!   are bounded, and the bound is judged before the lookup.
//! - **What the bound still tells.** A request for a name that exists keeps
//!   its place longer, for the time of the send. Whoever fills the places
//!   with requests for accounts of their own could see, by which of their
//!   mails arrive, whether another name took a place for long. Keep the
//!   delivery short, by handing the mail to a queue, and limit the requests
//!   of one address.
//! - **One answer.** [`consume`] gives [`OneTimeTokenError::Refused`] for
//!   every refusal: unknown, used, expired, account disabled or locked, a
//!   store that failed. The cause goes to the audit log and to the `metrics`
//!   counters, under the credential `one_time_token`. The token, its hash
//!   and the link are never written there.
//! - **Fail closed.** A store error, a user store error, an unreadable
//!   clock: refused. At [`consume`] the token is spent all the same, and
//!   also when the call is dropped before its answer.
//! - **Account state.** The user is loaded again at [`consume`]: an account
//!   disabled since the link was sent does not log in. The reload asks the
//!   store itself (`UserDetailsService::load_user_fresh`), also behind a
//!   `CachingUserDetailsService`; a wrapper of the application's own around
//!   the store, cache or not, must forward that method. A login removes the
//!   other tokens of the user.
//! - **A backend that hangs.** The background work of a request has a
//!   `request_timeout`. Without it, a user store or a delivery that never
//!   answers would keep its place, and the places would run out.
//! - **A token nobody received.** When the delivery fails, panics or does
//!   not end in time, the entry is removed: it would count against the
//!   user until it expires.
//! - **Account locking.** With `login_attempt_guard`, the link of a locked
//!   account is refused. A token never counts as a failed login, and a login
//!   by link neither lifts a lock nor clears its count.
//! - **Flooding.** `max_live_per_user` bounds what one account is sent.
//!   Past it a request is dropped and the earlier links stay valid: a third
//!   party cannot cancel them.
//! - **Mail scanners.** They open links, so a `GET` must never consume the
//!   token: it shows a button that sends a `POST`. No automatic submit, some
//!   scanners run scripts.
//! - **Token in the URL.** It reaches access logs and the browser history.
//!   The short life and the single use limit the damage. Give the page
//!   `Referrer-Policy: no-referrer` and `Cache-Control: no-store`.
//! - **The link of someone else.** An attacker can send a victim a link to
//!   the account of the attacker. The page should say which login is about
//!   to happen.
//! - **The link.** Build it from a configured URL, never from the `Host`
//!   header: see [`OneTimeTokenDelivery`].
//! - **Entropy.** A token is 256 random bits. At that size a fast hash is
//!   enough for storage, unlike for a password: there is nothing to guess.
//! - **Single use.** Only [`take`] reads an entry, and it removes it. An
//!   expired entry is returned like any other and is spent too; the caller
//!   checks the expiry.
//! - **A full store refuses.** It never drops a live entry to make room:
//!   otherwise whoever fills the store would cancel the links of other users.
//! - **Errors.** No [`OneTimeTokenError`] message of the crate holds a token
//!   or a hash. A store or a delivery writes the text of its own errors: one
//!   that holds the token or its hash is not written to the audit log.
//!
//! # Spring Security Comparison
//!
//! | Spring Security | Actix Security |
//! |-----------------|----------------|
//! | `OneTimeTokenService` (`generate`, `consume`) | [`OneTimeTokenService`] (`request`, `consume`) |
//! | `OneTimeTokenGenerationSuccessHandler` | [`OneTimeTokenDelivery`] |
//! | `GenerateOneTimeTokenFilter` on `POST /ott/generate` | a handler of yours that calls [`request`] |
//! | `OneTimeTokenAuthenticationFilter` on `POST /login/ott` | a handler of yours that calls [`consume`] |
//! | `OneTimeToken`, `DefaultOneTimeToken` | [`OneTimeToken`] (the value), [`OneTimeTokenEntry`] (username and expiry, with the hash) |
//! | `InMemoryOneTimeTokenService` (its storage) | [`InMemoryOneTimeTokenStore`] |
//! | `JdbcOneTimeTokenService` (its storage) | an implementation of [`OneTimeTokenStore`] over SQL |
//!
//! Differences: a Spring `OneTimeTokenService` generates, stores and
//! consumes; a store here only keeps entries, and returns an expired one for
//! the service to refuse. Spring generates a UUID and
//! `JdbcOneTimeTokenService` stores it as it is; here a token is 256 bits
//! and a store only ever gets its SHA-256 hash. Spring generates the token
//! in the request and gives it to the handler that sends it; here the
//! lookup and the send run in the background, so that the answer takes the
//! same time for every name. Spring has no bound on the tokens of one user.

mod clock;
mod delivery;
mod entry;
mod error;
mod service;
mod store;
mod token;

pub use delivery::OneTimeTokenDelivery;
pub use entry::OneTimeTokenEntry;
pub use error::OneTimeTokenError;
pub use service::OneTimeTokenService;
pub use store::{InMemoryOneTimeTokenStore, OneTimeTokenStore};
pub use token::OneTimeToken;
