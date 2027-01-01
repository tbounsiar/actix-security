//! The HTML frame and the stylesheet that the pages of the examples share.
//!
//! They follow the default login page of the library, `LoginPage`.

use actix_web::{get, HttpResponse, Responder};

/// A page of an example. `content` is HTML and is written as it is: escape
/// the names and addresses in it. The other two are `&'static str`, so that
/// nothing a visitor sent can get there.
pub fn page(application: &'static str, heading: &'static str, content: &str) -> HttpResponse {
    HttpResponse::Ok()
        .content_type("text/html; charset=utf-8")
        .body(format!(
            r#"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="color-scheme" content="light dark">
    <title>{heading} - {application}</title>
    <link rel="stylesheet" href="/style.css">
</head>
<body>
<main>
    <p class="app">{application}</p>
    <h1>{heading}</h1>
    {content}
</main>
</body>
</html>
"#
        ))
}

/// Stylesheet of the pages. It has its own URL, because
/// `SecurityHeaders::strict()` refuses inline styles. Register it outside the
/// scope that asks for a login, and before it.
#[get("/style.css")]
pub async fn style() -> impl Responder {
    HttpResponse::Ok()
        .content_type("text/css; charset=utf-8")
        .body(include_str!("style.css"))
}
