//! How a one-time token reaches its user.

use async_trait::async_trait;

use super::{OneTimeToken, OneTimeTokenError};
use crate::http::security::User;

/// Sends a one-time token to the user it logs in: by mail, by text message,
/// or through whatever channel the application trusts to reach that user
/// and nobody else.
///
/// [`OneTimeTokenService`](super::OneTimeTokenService) calls it from a
/// background task, once the entry of the token is saved. It is never
/// called for a name the user store does not know.
///
/// # Implementing
///
/// - Build the link from a URL of the configuration, never from the `Host`
///   header or any other part of a request: whoever sets that header would
///   receive a link that points to their own server, token included.
/// - Send to the address the user store holds for `user`, not to one the
///   request gave.
/// - The link opens a page with a button that sends the token in a `POST`.
///   A `GET` must never log in: mail scanners open links.
/// - Give the send a timeout. A delivery that never returns keeps its place
///   among the requests the service runs at once.
/// - An error text ends up in logs: no token, no link.
///
/// ```ignore
/// use actix_security::http::security::one_time_token::{
///     OneTimeToken, OneTimeTokenDelivery, OneTimeTokenError,
/// };
/// use actix_security::http::security::User;
/// use async_trait::async_trait;
///
/// struct MailDelivery {
///     // "https://example.com", from the configuration
///     base_url: String,
///     mailer: Mailer,
/// }
///
/// #[async_trait]
/// impl OneTimeTokenDelivery for MailDelivery {
///     async fn deliver(&self, user: &User, token: &OneTimeToken) -> Result<(), OneTimeTokenError> {
///         let link = format!("{}/login/ott?token={}", self.base_url, token.value());
///         self.mailer
///             .send(self.address_of(user), "Your login link", &link)
///             .await
///             .map_err(|_| OneTimeTokenError::Delivery("mail relay refused the message".into()))
///     }
/// }
/// ```
#[async_trait]
pub trait OneTimeTokenDelivery: Send + Sync {
    /// Send `token` to `user`.
    ///
    /// # Errors
    /// When the token was not sent. The service then removes its entry, so
    /// that it does not count against the user, and reports the failure;
    /// the client that asked is not told.
    async fn deliver(&self, user: &User, token: &OneTimeToken) -> Result<(), OneTimeTokenError>;
}
