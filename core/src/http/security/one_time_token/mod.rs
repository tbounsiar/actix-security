//! One-time token login: the token and its store.
//!
//! # Overview
//!
//! A one-time token logs a user in without a password: the application sends
//! it, in a link, to an address the user owns, and whoever presents it once,
//! before it expires, is that user. This module holds the parts such a login
//! is built from:
//!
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
//!
//! # Usage
//!
//! ## Issuing a token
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
//! - **Entropy.** A token is 256 random bits. At that size a fast hash is
//!   enough for storage, unlike for a password: there is nothing to guess.
//! - **Single use.** Only [`take`] reads an entry, and it removes it. An
//!   expired entry is returned like any other and is spent too; the caller
//!   checks the expiry.
//! - **A full store refuses.** It never drops a live entry to make room:
//!   otherwise whoever fills the store would cancel the links of other users.
//! - **Errors.** No [`OneTimeTokenError`] message holds a token or a hash.
//!
//! # Spring Security Comparison
//!
//! | Spring Security | Actix Security |
//! |-----------------|----------------|
//! | `OneTimeToken`, `DefaultOneTimeToken` | [`OneTimeToken`] (the value), [`OneTimeTokenEntry`] (username and expiry, with the hash) |
//! | `InMemoryOneTimeTokenService` (its storage) | [`InMemoryOneTimeTokenStore`] |
//! | `JdbcOneTimeTokenService` (its storage) | an implementation of [`OneTimeTokenStore`] over SQL |
//!
//! Differences: a Spring `OneTimeTokenService` generates, stores and
//! consumes; a store here only keeps entries, and returns an expired one for
//! its caller to refuse. Spring generates a UUID and
//! `JdbcOneTimeTokenService` stores it as it is; here a token is 256 bits
//! and a store only ever gets its SHA-256 hash.

mod clock;
mod entry;
mod error;
mod store;
mod token;

pub use entry::OneTimeTokenEntry;
pub use error::OneTimeTokenError;
pub use store::{InMemoryOneTimeTokenStore, OneTimeTokenStore};
pub use token::OneTimeToken;
