//! Marks the answers that `ErrorPages` may replace (internal).
//!
//! The mark is a private type in the extensions of the response, so an
//! application cannot set it and its own answers are never taken for ours.

use actix_web::HttpResponse;

/// The answers that have a page.
// Without the feature this enum is not exported, and a build without `csrf`
// or `rate-limit` never names some of its variants.
#[cfg_attr(not(feature = "error-pages"), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorPage {
    /// 403: the user lacks a role or an authority
    AccessDenied,
    /// 403: the CSRF token is missing or wrong
    PageExpired,
    /// 429: too many requests
    TooManyRequests,
    /// 503: the service cannot answer for now
    Unavailable,
}

#[cfg(feature = "error-pages")]
struct Mark(ErrorPage);

/// Leaves the status, the headers and the body as they are.
#[cfg(feature = "error-pages")]
pub(super) fn mark(mut response: HttpResponse, page: ErrorPage) -> HttpResponse {
    response.extensions_mut().insert(Mark(page));
    response
}

#[cfg(not(feature = "error-pages"))]
pub(super) fn mark(response: HttpResponse, _page: ErrorPage) -> HttpResponse {
    response
}

#[cfg(feature = "error-pages")]
pub(super) fn marked<B>(response: &HttpResponse<B>) -> Option<ErrorPage> {
    response.extensions().get::<Mark>().map(|mark| mark.0)
}
