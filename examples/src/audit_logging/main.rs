//! Audit Logging Example
//!
//! The library reports logins, refusals and locks by itself. This example
//! shows what is left to the application: a global logger with a handler that
//! does not block the requests, a minimum severity, and an event that only the
//! application can know.
//!
//! ## Running the example
//!
//! ```bash
//! cargo run -p actix-security-examples --bin audit_logging
//! ```
//!
//! ## Testing with curl
//!
//! ```bash
//! # Public endpoint (outside the middleware: no event)
//! curl http://127.0.0.1:8080/public
//!
//! # No credentials (a DEBUG event: under the minimum severity, not written)
//! curl http://127.0.0.1:8080/api/data
//!
//! # Successful authentication
//! curl -u admin:admin http://127.0.0.1:8080/api/data
//!
//! # Wrong password
//! curl -u admin:wrong http://127.0.0.1:8080/api/data
//!
//! # Unknown account: the event does not have the name
//! curl -u nobody:wrong http://127.0.0.1:8080/api/data
//!
//! # Access denied
//! curl -u user:user http://127.0.0.1:8080/admin
//!
//! # The event of the application
//! curl -u admin:admin http://127.0.0.1:8080/api/export
//! ```

use actix_security::http::security::middleware::SecurityTransform;
use actix_security::http::security::web::{Access, MemoryAuthenticator, RequestMatcherAuthorizer};
use actix_security::http::security::{
    audit_log, client_address, init_global_logger, Argon2PasswordEncoder, AuditLogger,
    AuthenticatedUser, AuthenticationManager, AuthorizationManager, PasswordEncoder, SecurityEvent,
    SecurityEventHandler, SecurityEventSeverity, SecurityEventType, User,
};
use actix_web::{dev::Server, get, web, App, HttpRequest, HttpResponse, HttpServer, Responder};
use std::io::Write;
use std::net::TcpListener;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::Arc;
use tracing_subscriber::EnvFilter;

/// Hands the events to the thread that writes them.
///
/// The library calls `handle` on the thread that serves the request, before
/// the response is sent, so it must not wait for a disk or a database.
pub struct ChannelHandler {
    events: SyncSender<SecurityEvent>,
    lost: Arc<AtomicU64>,
}

impl SecurityEventHandler for ChannelHandler {
    fn handle(&self, event: &SecurityEvent) {
        // Clients decide how many events there are. When the writer cannot
        // follow, an event is lost and counted: a channel without a bound
        // would fill the memory, and waiting would stop the application.
        if self.events.try_send(event.clone()).is_err() {
            self.lost.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// The other end of the channel.
pub struct AuditTrail {
    events: Receiver<SecurityEvent>,
    lost: Arc<AtomicU64>,
}

impl AuditTrail {
    /// Writes the events until the handler is gone.
    pub fn write_to(self, mut out: impl Write) {
        for event in self.events {
            let lost = self.lost.swap(0, Ordering::Relaxed);
            let written = if lost > 0 {
                writeln!(out, "{} {lost} audit events lost", event.timestamp)
            } else {
                Ok(())
            }
            // `to_log_line` quotes and escapes what came from the client
            .and_then(|()| writeln!(out, "{} {}", event.timestamp, event.to_log_line()));
            if let Err(error) = written {
                tracing::error!("audit event not written: {error}");
            }
        }
    }
}

/// A handler, and what it hands over: at most `capacity` events wait.
pub fn channel(capacity: usize) -> (ChannelHandler, AuditTrail) {
    let (sender, receiver) = sync_channel(capacity);
    let lost = Arc::new(AtomicU64::new(0));
    let handler = ChannelHandler {
        events: sender,
        lost: lost.clone(),
    };
    let trail = AuditTrail {
        events: receiver,
        lost,
    };
    (handler, trail)
}

/// Sends the events of the library and of the application to `out`. Call it
/// once, before the server starts.
pub fn init_audit(out: impl Write + Send + 'static) {
    let (handler, trail) = channel(1024);
    std::thread::spawn(move || trail.write_to(out));

    init_global_logger(
        AuditLogger::new()
            // Without the events of the ordinary requests, which are `Debug`
            .min_severity(SecurityEventSeverity::Info)
            .add_handler(handler),
    )
    .expect("the global audit logger is set once");
}

/// Public endpoint - no authentication required
#[get("/public")]
async fn public_endpoint() -> impl Responder {
    HttpResponse::Ok().json(serde_json::json!({
        "message": "This is a public endpoint",
        "authenticated": false
    }))
}

/// Protected API endpoint - requires USER role
#[get("/api/data")]
async fn api_data(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().json(serde_json::json!({
        "message": "API data retrieved successfully",
        "user": user.get_username(),
        "roles": user.get_roles()
    }))
}

/// Admin endpoint - requires ADMIN role
#[get("/admin")]
async fn admin_endpoint(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().json(serde_json::json!({
        "message": "Admin endpoint",
        "user": user.get_username(),
        "is_admin": true
    }))
}

/// An export of data: the library knows who sent the request, not what the
/// answer gives away.
#[get("/api/export")]
async fn export(req: HttpRequest, user: AuthenticatedUser) -> impl Responder {
    let customers = ["Alice", "Bob"];

    let mut event = SecurityEvent::new(SecurityEventType::Custom("DATA_EXPORTED".to_string()))
        .username(user.get_username())
        .method(req.method().as_str())
        .path(req.path())
        .detail("data", "customers")
        .detail("rows", customers.len().to_string());
    if let Some(address) = client_address(&req) {
        event = event.ip_address(address.to_string());
    }
    audit_log(event);

    HttpResponse::Ok().json(customers)
}

/// Health check
#[get("/health")]
async fn health() -> impl Responder {
    HttpResponse::Ok().json(serde_json::json!({
        "status": "healthy"
    }))
}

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
}

fn authorizer() -> RequestMatcherAuthorizer {
    AuthorizationManager::request_matcher()
        .http_basic()
        .add_matcher("/admin(/.*)?", Access::new().roles(vec!["ADMIN"]))
        .add_matcher("/api/.*", Access::new().roles(vec!["USER"]))
}

/// Builds the server on a listener, so that the tests can pick a free port.
pub fn run(listener: TcpListener) -> std::io::Result<Server> {
    let server = HttpServer::new(|| {
        App::new()
            // Public routes: outside the scope below, and before it
            .service(public_endpoint)
            .service(health)
            .service(
                web::scope("")
                    .wrap(
                        SecurityTransform::new()
                            .config_authenticator(authenticator)
                            .config_authorizer(authorizer),
                    )
                    .service(api_data)
                    .service(admin_endpoint)
                    .service(export),
            )
    })
    .listen(listener)?
    .run();
    Ok(server)
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    // Every event of the library is also in the `tracing` target
    // `actix_security::audit`, at WARN at most. The trail has them already:
    // the one ERROR of this target says that a handler panicked. RUST_LOG
    // replaces this filter.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("info,actix_security::audit=error")),
        )
        .init();

    // A real application writes to a file, a database or a log collector
    init_audit(std::io::stdout());

    let server = run(TcpListener::bind("127.0.0.1:8080")?)?;

    println!("=== Audit Logging Example ===");
    println!("Server running at http://127.0.0.1:8080");
    println!();
    println!("Users:");
    println!("  admin:admin - Roles: [ADMIN, USER]");
    println!("  user:user   - Roles: [USER]");
    println!();
    println!("The audit events are written below, one per line.");
    println!();
    println!("Try:");
    println!("  curl http://127.0.0.1:8080/public              # Public (no auth)");
    println!("  curl -u admin:admin http://127.0.0.1:8080/api/data  # Success");
    println!("  curl -u admin:wrong http://127.0.0.1:8080/api/data  # Auth failure");
    println!("  curl -u user:user http://127.0.0.1:8080/admin       # Access denied");
    println!("  curl -u admin:admin http://127.0.0.1:8080/api/export # Event of the application");
    println!();

    server.await
}
