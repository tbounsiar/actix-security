//! Metrics Example
//!
//! This example counts the logins, the refusals and the locks of an
//! application, and serves the counters to Prometheus on a port of their own.
//!
//! # Run
//! ```bash
//! cargo run -p actix-security-examples --bin metrics
//! ```
//!
//! # Test
//! ```bash
//! # A login, a wrong password, a page without the role
//! curl -u user:user http://127.0.0.1:8080/
//! curl -i -u user:wrong http://127.0.0.1:8080/
//! curl -i -u user:user http://127.0.0.1:8080/admin
//!
//! # The counters
//! curl http://127.0.0.1:9000/metrics
//! ```

use actix_security::http::security::middleware::SecurityTransform;
use actix_security::http::security::web::{Access, MemoryAuthenticator, RequestMatcherAuthorizer};
use actix_security::http::security::{
    metrics, AccountLockManager, Argon2PasswordEncoder, AuthenticatedUser, AuthenticationManager,
    AuthorizationManager, LockConfig, PasswordEncoder, User,
};
use actix_web::{dev::Server, get, web, App, HttpResponse, HttpServer, Responder};
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
use std::net::TcpListener;
use std::sync::LazyLock;
use std::time::Duration;

#[get("/")]
async fn index(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().body(format!("Hello, {}!\n", user.get_username()))
}

#[get("/admin")]
async fn admin() -> impl Responder {
    HttpResponse::Ok().body("Admin page\n")
}

/// One manager for all the worker threads: each calls `authenticator`.
static LOCKS: LazyLock<AccountLockManager> =
    LazyLock::new(|| AccountLockManager::new(LockConfig::new().max_attempts(3)));

/// Demo accounts: a real application loads its users from a store.
fn authenticator() -> MemoryAuthenticator {
    let encoder = Argon2PasswordEncoder::new();
    AuthenticationManager::in_memory_authentication()
        .password_encoder(encoder.clone())
        .with_user(
            User::with_encoded_password("admin", encoder.encode("admin"))
                .roles(&["ADMIN".into(), "USER".into()]),
        )
        .with_user(
            User::with_encoded_password("user", encoder.encode("user")).roles(&["USER".into()]),
        )
        .login_attempt_guard(LOCKS.clone())
}

fn authorizer() -> RequestMatcherAuthorizer {
    AuthorizationManager::request_matcher()
        .http_basic()
        .add_matcher("/admin(/.*)?", Access::new().roles(vec!["ADMIN"]))
}

/// Installs the recorder of the process. Once, before the servers start: what
/// happens before is not counted.
pub fn install_recorder() -> PrometheusHandle {
    let handle = PrometheusBuilder::new()
        .install_recorder()
        .expect("the metrics recorder is set once");
    metrics::describe();
    handle
}

/// The application. It has no route to the counters.
///
/// Takes a listener, so that the tests can pick a free port.
pub fn run(listener: TcpListener) -> std::io::Result<Server> {
    let server = HttpServer::new(|| {
        App::new()
            .wrap(
                SecurityTransform::new()
                    .config_authenticator(authenticator)
                    .config_authorizer(authorizer),
            )
            .service(index)
            .service(admin)
    })
    .listen(listener)?
    .run();
    Ok(server)
}

#[get("/metrics")]
async fn counters(handle: web::Data<PrometheusHandle>) -> impl Responder {
    HttpResponse::Ok()
        .content_type("text/plain; version=0.0.4; charset=utf-8")
        .body(handle.render())
}

/// The server that Prometheus reads, on a listener of its own.
///
/// Nothing asks who reads: whoever sends one login and then reads the
/// counters sees whether the account is locked, which the answer to the login
/// does not tell. Give it an address that only Prometheus can reach.
pub fn run_metrics(listener: TcpListener, handle: PrometheusHandle) -> std::io::Result<Server> {
    // The exporter leaves this to the application. It matters for the
    // histograms, which grow without it, if the application records some.
    let upkeep = handle.clone();
    actix_web::rt::spawn(async move {
        loop {
            actix_web::rt::time::sleep(Duration::from_secs(5)).await;
            upkeep.run_upkeep();
        }
    });

    let handle = web::Data::new(handle);
    let server = HttpServer::new(move || App::new().app_data(handle.clone()).service(counters))
        .workers(1)
        .listen(listener)?
        .run();
    Ok(server)
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    env_logger::init_from_env(env_logger::Env::default().default_filter_or("info"));

    let handle = install_recorder();
    let application = run(TcpListener::bind("127.0.0.1:8080")?)?;
    let metrics = run_metrics(TcpListener::bind("127.0.0.1:9000")?, handle)?;

    println!("=== Metrics Example ===");
    println!("Server running at http://127.0.0.1:8080");
    println!("Counters at http://127.0.0.1:9000/metrics");
    println!();
    println!("Test users: admin:admin, user:user");
    println!("3 wrong passwords lock an account for 15 minutes");
    println!();
    println!("Try:");
    println!("  curl -u user:user http://127.0.0.1:8080/");
    println!("  curl -i -u user:wrong http://127.0.0.1:8080/");
    println!("  curl -i -u user:user http://127.0.0.1:8080/admin");
    println!("  curl http://127.0.0.1:9000/metrics");
    println!();

    futures_util::future::try_join(application, metrics).await?;
    Ok(())
}
