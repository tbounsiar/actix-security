//! A browser for the login examples: keeps the cookies, does not follow the
//! redirects.

// Each test file uses its part of it.
#![allow(dead_code)]

use actix_http::Request;
use actix_web::body::MessageBody;
use actix_web::cookie::Cookie;
use actix_web::dev::{Service, ServiceResponse};
use actix_web::http::header::LOCATION;
use actix_web::http::StatusCode;
use actix_web::test::{self, TestRequest};

pub struct Browser<'a, S> {
    app: &'a S,
    cookies: Vec<Cookie<'static>>,
}

#[derive(Debug)]
pub struct Answer {
    pub status: StatusCode,
    pub location: String,
    pub body: String,
}

impl<'a, S, B> Browser<'a, S>
where
    S: Service<Request, Response = ServiceResponse<B>, Error = actix_web::Error>,
    B: MessageBody,
{
    pub fn new(app: &'a S) -> Self {
        Self {
            app,
            cookies: Vec::new(),
        }
    }

    pub async fn get(&mut self, uri: &str) -> Answer {
        self.send(TestRequest::get().uri(uri)).await
    }

    pub async fn post(&mut self, uri: &str, form: &[(&str, &str)]) -> Answer {
        self.send(TestRequest::post().uri(uri).set_form(form)).await
    }

    /// Submits a form of the home page, with the CSRF token it holds.
    pub async fn submit(&mut self, action: &str) -> Answer {
        let home = self.get("/").await.body;
        assert!(home.contains(&format!(r#"action="{action}""#)), "{home}");
        let token = csrf_token(&home);
        self.post(action, &[("_csrf", &token)]).await
    }

    pub fn cookie(&self, name: &str) -> Option<&str> {
        self.cookies
            .iter()
            .find(|cookie| cookie.name() == name)
            .map(|cookie| cookie.value())
    }

    async fn send(&mut self, mut request: TestRequest) -> Answer {
        for cookie in &self.cookies {
            request = request.cookie(cookie.clone());
        }
        let response = test::call_service(self.app, request.to_request()).await;
        for cookie in response.response().cookies() {
            self.cookies.retain(|kept| kept.name() != cookie.name());
            if cookie.max_age().is_none_or(|age| age.is_positive()) {
                self.cookies.push(cookie.into_owned());
            }
        }
        let location = response
            .headers()
            .get(LOCATION)
            .map(|value| value.to_str().unwrap().to_string())
            .unwrap_or_default();
        Answer {
            status: response.status(),
            location,
            body: String::from_utf8(test::read_body(response).await.to_vec()).unwrap(),
        }
    }
}

pub fn csrf_token(page: &str) -> String {
    let (_, rest) = page.split_once(r#"name="_csrf" value=""#).unwrap();
    rest.split('"').next().unwrap().to_string()
}

/// Starts an example without the variables given, checks that it refuses to
/// run and returns what it says.
pub fn refusal_to_start(binary: &str, removed: &[&str], set: &[(&str, &str)]) -> String {
    let mut command = std::process::Command::new(binary);
    for name in removed {
        command.env_remove(name);
    }
    let output = command.envs(set.iter().copied()).output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    String::from_utf8(output.stderr).unwrap()
}
