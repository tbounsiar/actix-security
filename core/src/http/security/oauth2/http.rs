//! HTTP client shared by the authorization code flow and the client
//! credentials manager.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use oauth2::{AsyncHttpClient, HttpRequest, HttpResponse};

use super::OAuth2Error;

/// The request failed, or its response is larger than allowed. Carries no
/// detail: the messages of `reqwest` name the URL.
#[derive(Debug)]
pub(super) struct TransportError;

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HTTP request failed")
    }
}

impl std::error::Error for TransportError {}

/// A `reqwest` client with a time limit, and a limit on the size of the
/// responses.
#[derive(Clone, Debug)]
pub(super) struct HttpClient {
    client: reqwest::Client,
    max_response_bytes: usize,
}

impl HttpClient {
    /// `timeout` covers a whole request, from the connection to the last
    /// byte of the body.
    pub(super) fn new(timeout: Duration, max_response_bytes: usize) -> Result<Self, OAuth2Error> {
        let client = reqwest::ClientBuilder::new()
            // GitHub refuses a request without a user agent.
            .user_agent(concat!("actix-security/", env!("CARGO_PKG_VERSION")))
            // Following a redirect would send the client credentials, or the
            // access token, to a host the configuration never named.
            .redirect(reqwest::redirect::Policy::none())
            .timeout(timeout)
            // The client is shared by Actix workers, each with its own
            // runtime; a pooled connection is bound to the runtime that
            // opened it, so don't keep any.
            .pool_max_idle_per_host(0)
            .build()
            .map_err(|_| OAuth2Error::Configuration("failed to build HTTP client".to_string()))?;
        Ok(Self {
            client,
            max_response_bytes,
        })
    }

    pub(super) fn get(&self, url: &str) -> reqwest::RequestBuilder {
        self.client.get(url)
    }

    /// Reads the body in chunks, so that an oversized or endless one is cut
    /// off instead of being buffered whole.
    pub(super) async fn read_body(
        &self,
        response: &mut reqwest::Response,
    ) -> Result<Vec<u8>, TransportError> {
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| TransportError)? {
            if body.len() + chunk.len() > self.max_response_bytes {
                return Err(TransportError);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }

    async fn execute(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        let request = reqwest::Request::try_from(request).map_err(|_| TransportError)?;
        let mut response = self
            .client
            .execute(request)
            .await
            .map_err(|_| TransportError)?;
        let status = response.status();
        let headers = std::mem::take(response.headers_mut());
        let mut out = HttpResponse::new(self.read_body(&mut response).await?);
        *out.status_mut() = status;
        *out.headers_mut() = headers;
        Ok(out)
    }
}

/// What the `oauth2` and `openidconnect` crates send their requests with.
impl<'c> AsyncHttpClient<'c> for HttpClient {
    type Error = TransportError;
    type Future = Pin<Box<dyn Future<Output = Result<HttpResponse, TransportError>> + Send + 'c>>;

    fn call(&'c self, request: HttpRequest) -> Self::Future {
        Box::pin(self.execute(request))
    }
}
