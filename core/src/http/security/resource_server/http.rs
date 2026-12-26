//! HTTP client settings shared by the JWK Set fetcher and the token
//! introspector.

use std::time::Duration;

use super::error::ResourceServerError;

/// Parses `uri` and requires HTTPS unless `allow_http` is set.
pub(crate) fn endpoint_url(
    uri: &str,
    allow_http: bool,
    what: &str,
) -> Result<reqwest::Url, ResourceServerError> {
    let url = reqwest::Url::parse(uri)
        .map_err(|_| ResourceServerError::Configuration(format!("invalid {what}")))?;
    match url.scheme() {
        "https" => Ok(url),
        "http" if allow_http => Ok(url),
        _ => Err(ResourceServerError::Configuration(format!(
            "the {what} must use https"
        ))),
    }
}

pub(crate) fn client(timeout: Duration) -> Result<reqwest::Client, ResourceServerError> {
    reqwest::ClientBuilder::new()
        // Some providers refuse a request without a user agent.
        .user_agent(concat!("actix-security/", env!("CARGO_PKG_VERSION")))
        // Redirects are not followed: a redirect could send the request (and
        // the client credentials of an introspection call) to a host the
        // configuration never named.
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        // Each Actix worker runs its own runtime; a pooled connection is
        // bound to the runtime that opened it, so don't share any.
        .pool_max_idle_per_host(0)
        .build()
        .map_err(|_| ResourceServerError::Configuration("failed to build HTTP client".into()))
}

/// Reads a `200 OK` body of at most `max` bytes; anything else is `Err(())`.
pub(crate) async fn read_ok_body(
    response: Result<reqwest::Response, reqwest::Error>,
    max: usize,
) -> Result<Vec<u8>, ()> {
    let mut response = response.map_err(|_| ())?;
    if response.status() != reqwest::StatusCode::OK {
        return Err(());
    }
    // Read in chunks so an oversized (or endless) response is cut off
    // instead of being buffered whole.
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| ())? {
        if body.len() + chunk.len() > max {
            return Err(());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}
