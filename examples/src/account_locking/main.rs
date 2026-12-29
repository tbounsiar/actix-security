//! Account Locking Example
//!
//! This example demonstrates a login handler that locks an account after
//! repeated wrong passwords, and tells the client so.
//!
//! # Run
//! ```bash
//! cargo run -p actix-security-examples --bin account_locking
//! ```
//!
//! # Test
//! ```bash
//! # The 3rd wrong password locks the account (403)
//! for i in {1..3}; do
//!   curl -s -o /dev/null -w '%{http_code}\n' http://localhost:8080/login \
//!     -H "Content-Type: application/json" \
//!     -d '{"username":"user","password":"wrong"}'
//! done
//!
//! # The right password is refused too, until the lock ends (403)
//! curl -i http://localhost:8080/login \
//!   -H "Content-Type: application/json" \
//!   -d '{"username":"user","password":"user"}'
//! ```

use actix_security::http::security::{
    client_address, AccountLockManager, Argon2PasswordEncoder, AuthenticationManager, LockConfig,
    MemoryAuthenticator, PasswordCheckError, PasswordEncoder, User,
};
use actix_web::{dev::Server, post, web, App, HttpRequest, HttpResponse, HttpServer, Responder};
use serde::Deserialize;
use std::collections::HashSet;
use std::net::TcpListener;
use std::time::Duration;

/// Login credentials
#[derive(Deserialize)]
struct LoginRequest {
    username: String,
    password: String,
}

/// The users and the check of their passwords.
///
/// No `login_attempt_guard` here, because `login` counts the attempts. With
/// both, the authenticator would wait for the attempt that the handler
/// holds, and the request would never end.
pub struct Users {
    /// `MemoryAuthenticator` does not tell a wrong password from an unknown
    /// name.
    names: HashSet<String>,
    passwords: MemoryAuthenticator,
}

impl Users {
    pub fn new(encoder: impl PasswordEncoder + 'static, users: Vec<User>) -> Self {
        let mut passwords =
            AuthenticationManager::in_memory_authentication().password_encoder(encoder);
        let mut names = HashSet::new();
        for user in users {
            names.insert(user.get_username().to_string());
            passwords = passwords.with_user(user);
        }
        Self { names, passwords }
    }
}

/// Demo accounts: a real application loads its users from a store.
pub fn users() -> Users {
    let encoder = Argon2PasswordEncoder::new();
    let users = vec![
        User::with_encoded_password("admin", encoder.encode("admin"))
            .roles(&["ADMIN".into(), "USER".into()]),
        User::with_encoded_password("user", encoder.encode("user")).roles(&["USER".into()]),
    ];
    Users::new(encoder, users)
}

/// 3 attempts within an hour, then a lock of 15 minutes
pub fn lock_config() -> LockConfig {
    LockConfig::new()
        .max_attempts(3)
        .lockout_duration(Duration::from_secs(15 * 60))
        // Each lock of an account lasts twice as long as the one before: 15
        // minutes, 30 minutes, then an hour. Anyone who knows a username can
        // lock its account: this is the outage accepted for one user.
        .progressive_lockout(true)
        .max_lockout_duration(Duration::from_secs(60 * 60))
        // `cleanup` forgets an account, and how long its last lock was, two
        // windows after its last failure or the end of that lock.
        .attempt_window(Duration::from_secs(60 * 60))
}

/// The one answer for a locked account. Another one after a right password
/// would tell the client which password to send again once the lock ends.
fn locked() -> HttpResponse {
    HttpResponse::Forbidden().json(serde_json::json!({
        "error": "Too many failed login attempts. Try again later."
    }))
}

/// Login endpoint
#[post("/login")]
async fn login(
    req: HttpRequest,
    users: web::Data<Users>,
    locks: web::Data<AccountLockManager>,
    credentials: web::Json<LoginRequest>,
) -> impl Responder {
    // The socket peer. Behind a reverse proxy that is the proxy for every
    // client: call `resolve_client_address` there.
    let address = client_address(&req).map(|address| address.to_string());

    // Counts from here on, before the password is checked: requests sent
    // together share the 3 attempts.
    let Ok(attempt) = locks
        .begin_attempt(&credentials.username, address.as_deref())
        .await
    else {
        return locked();
    };

    // Asked for every login: a query made for some of them only would show in
    // the time of the answer.
    let known = users.names.contains(&credentials.username);

    // Each branch ends the attempt, with one of its methods or by dropping it.
    match users
        .passwords
        .authenticate(&credentials.username, &credentials.password)
        .await
    {
        Ok(Some(user)) => {
            // The account may have been locked during the password check
            if !attempt.succeed() {
                return locked();
            }
            // An application opens its session here: see session_auth
            HttpResponse::Ok().json(serde_json::json!({
                "message": "Login successful",
                "username": user.get_username()
            }))
        }
        // Too many checks at once: this password was not looked at, which is
        // neither a failure nor a success. Dropping the attempt gives it back.
        Err(PasswordCheckError::Overloaded) => {
            drop(attempt);
            HttpResponse::ServiceUnavailable()
                .insert_header(("Retry-After", "1"))
                .finish()
        }
        // A wrong password, an unknown name, or a check that broke off:
        // counted and answered alike. The check may break off for one account
        // alone, because of its stored hash: without a lock like the others,
        // it would show that the account exists.
        outcome => {
            if let Err(error) = outcome {
                log::error!("the password check of a login did not finish: {error}");
            }
            // The name goes to the audit log for an account only. It may be a
            // password typed in the wrong field.
            let status = if known {
                attempt.fail()
            } else {
                attempt.fail_unknown_user()
            };
            if status.is_locked() {
                return locked();
            }
            HttpResponse::Unauthorized().json(serde_json::json!({
                "error": "Invalid credentials"
            }))
        }
    }
}

/// Builds the server on a listener, so that the tests can pick a free port.
pub fn run(listener: TcpListener, users: Users, config: LockConfig) -> std::io::Result<Server> {
    // One manager for the process: made inside the closure below, there would
    // be one for each worker thread, and as many times the 3 attempts.
    let locks = AccountLockManager::new(config);
    let shared_locks = web::Data::new(locks.clone());
    let users = web::Data::new(users);

    // Forgets the accounts that have been quiet for a while
    actix_web::rt::spawn(async move {
        loop {
            actix_web::rt::time::sleep(Duration::from_secs(60 * 60)).await;
            locks.cleanup().await;
        }
    });

    let server = HttpServer::new(move || {
        App::new()
            .app_data(users.clone())
            .app_data(shared_locks.clone())
            .service(login)
    })
    .listen(listener)?
    .run();
    Ok(server)
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    env_logger::init_from_env(env_logger::Env::default().default_filter_or("info"));

    let server = run(TcpListener::bind("127.0.0.1:8080")?, users(), lock_config())?;

    println!("=== Account Locking Example ===");
    println!("Server running at http://localhost:8080");
    println!();
    println!("3 wrong passwords lock an account for 15 minutes");
    println!();
    println!("Test users: admin:admin, user:user");
    println!();
    println!("Try, 3 times, then with the right password:");
    println!("  curl -i http://localhost:8080/login \\");
    println!("    -H 'Content-Type: application/json' \\");
    println!("    -d '{{\"username\":\"user\",\"password\":\"wrong\"}}'");
    println!();

    server.await
}
