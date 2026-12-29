//! LDAP Authentication Example
//!
//! This example demonstrates how to configure LDAP authentication.
//!
//! No LDAP server is involved: `MockLdapClient` stands in for one, with test
//! users in memory. The library ships no LDAP client. The README outlines the
//! `LdapOperations` implementation a real directory needs.
//!
//! ## Running the example
//!
//! ```bash
//! cargo run -p actix-security-examples --bin ldap_auth
//! ```
//!
//! ## Testing with curl
//!
//! ```bash
//! # Test users (mock LDAP)
//! curl -u john.doe:password http://127.0.0.1:8080/
//! curl -u jane.smith:secret http://127.0.0.1:8080/
//! curl -u admin:admin123 http://127.0.0.1:8080/admin
//!
//! # Invalid credentials
//! curl -u invalid:wrong http://127.0.0.1:8080/
//!
//! # Public health check
//! curl http://127.0.0.1:8080/health
//! ```

use actix_security::http::security::middleware::SecurityTransform;
use actix_security::http::security::web::{Access, RequestMatcherAuthorizer};
use actix_security::http::security::{
    AuthorizationManager, LdapAuthenticator, LdapConfig, MockLdapClient,
};
use actix_web::{get, web, App, HttpResponse, HttpServer, Responder};
use std::collections::HashMap;
use std::net::TcpListener;

/// Home page - requires authentication
#[get("/")]
async fn index(user: actix_security::http::security::AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().json(serde_json::json!({
        "message": "Welcome to LDAP Auth Example",
        "user": user.get_username(),
        "roles": user.get_roles(),
        "authorities": user.get_authorities()
    }))
}

/// Admin endpoint - requires ADMINS role
#[get("/admin")]
async fn admin(user: actix_security::http::security::AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().json(serde_json::json!({
        "message": "Admin Dashboard",
        "user": user.get_username(),
        "admin_access": true
    }))
}

/// User profile endpoint
#[get("/profile")]
async fn profile(user: actix_security::http::security::AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().json(serde_json::json!({
        "username": user.get_username(),
        "roles": user.get_roles(),
        "authorities": user.get_authorities()
    }))
}

/// Health check endpoint - public: registered outside the secured scope
#[get("/health")]
async fn health() -> impl Responder {
    HttpResponse::Ok().json(serde_json::json!({
        "status": "healthy"
    }))
}

// =============================================================================
// Authenticator
// =============================================================================

/// Not for production: a mock directory with test users and passwords in the
/// source. Replace it with your implementation of `LdapOperations`.
fn mock_client() -> MockLdapClient {
    let mock = MockLdapClient::new();

    // Add user: john.doe (regular user)
    let mut john_attrs = HashMap::new();
    john_attrs.insert("cn".to_string(), vec!["John Doe".to_string()]);
    john_attrs.insert("mail".to_string(), vec!["john.doe@example.com".to_string()]);
    mock.add_user(
        "john.doe",
        "password",
        john_attrs,
        vec!["cn=users,ou=groups,dc=example,dc=com".to_string()],
    );

    // Add user: jane.smith (manager)
    let mut jane_attrs = HashMap::new();
    jane_attrs.insert("cn".to_string(), vec!["Jane Smith".to_string()]);
    jane_attrs.insert(
        "mail".to_string(),
        vec!["jane.smith@example.com".to_string()],
    );
    mock.add_user(
        "jane.smith",
        "secret",
        jane_attrs,
        vec![
            "cn=users,ou=groups,dc=example,dc=com".to_string(),
            "cn=managers,ou=groups,dc=example,dc=com".to_string(),
        ],
    );

    // Add user: admin (administrator)
    let mut admin_attrs = HashMap::new();
    admin_attrs.insert("cn".to_string(), vec!["Administrator".to_string()]);
    admin_attrs.insert("mail".to_string(), vec!["admin@example.com".to_string()]);
    mock.add_user(
        "admin",
        "admin123",
        admin_attrs,
        vec![
            "cn=users,ou=groups,dc=example,dc=com".to_string(),
            "cn=admins,ou=groups,dc=example,dc=com".to_string(),
        ],
    );

    mock
}

fn ldap_config() -> LdapConfig {
    // Never contacted by the mock client.
    LdapConfig::new("ldaps://ldap.example.com")
        .base_dn("dc=example,dc=com")
        .user_search_base("ou=users")
        .user_search_filter("(uid={0})")
        .group_search_base("ou=groups")
        .group_search_filter("(member={0})")
        .role_prefix("ROLE_")
        .convert_to_uppercase(true)
}

/// Binds `Authorization: Basic` credentials against the directory. The
/// middleware awaits the bind, so no blocking call is needed.
fn authenticator() -> LdapAuthenticator {
    LdapAuthenticator::new(ldap_config(), mock_client()).expect("valid LDAP configuration")
}

fn authorizer() -> RequestMatcherAuthorizer {
    AuthorizationManager::request_matcher()
        .http_basic()
        .add_matcher("/admin.*", Access::new().roles(vec!["ROLE_ADMINS"]))
        .add_matcher("/profile.*", Access::new().roles(vec!["ROLE_USERS"]))
}

/// The routes with their middleware.
pub fn routes(cfg: &mut web::ServiceConfig) {
    // The authorizer answers 401 to every anonymous request, so a public
    // route has to be registered before the secured scope.
    cfg.service(health).service(
        web::scope("")
            .wrap(
                SecurityTransform::new()
                    .config_authenticator(authenticator)
                    .config_authorizer(authorizer),
            )
            .service(index)
            .service(admin)
            .service(profile),
    );
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    env_logger::init_from_env(env_logger::Env::default().default_filter_or("info"));

    let listener = TcpListener::bind("127.0.0.1:8080")?;

    println!("=== LDAP Authentication Example ===");
    println!("Server running at http://127.0.0.1:8080");
    println!();
    println!("Using MOCK LDAP with test users:");
    println!("  john.doe:password   - Roles: [ROLE_USERS]");
    println!("  jane.smith:secret   - Roles: [ROLE_USERS, ROLE_MANAGERS]");
    println!("  admin:admin123      - Roles: [ROLE_USERS, ROLE_ADMINS]");
    println!();
    println!("Endpoints:");
    println!("  GET /          - Home (requires auth)");
    println!("  GET /admin     - Admin only (requires ROLE_ADMINS)");
    println!("  GET /profile   - User profile (requires ROLE_USERS)");
    println!("  GET /health    - Health check (public)");
    println!();
    println!("Try:");
    println!("  curl -u john.doe:password http://127.0.0.1:8080/");
    println!("  curl -u admin:admin123 http://127.0.0.1:8080/admin");
    println!();

    HttpServer::new(|| App::new().configure(routes))
        // Not for production: Basic credentials need HTTPS.
        .listen(listener)?
        .run()
        .await
}
