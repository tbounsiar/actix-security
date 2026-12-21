//! Integration tests for the jwt_auth example.
//!
//! These tests verify JWT token generation, validation, and refresh token flow.

use actix_security::http::security::jwt::{Claims, JwtError, TOKEN_TYPE_REFRESH};
use actix_security::http::security::{
    InMemoryRefreshTokenStore, JwtAuthenticator, JwtConfig, JwtTokenService,
};
use actix_security_examples::TestUsers;
use std::sync::Arc;
use std::time::Duration;

fn jwt_config() -> JwtConfig {
    JwtConfig::new("test-secret-key-for-jwt-at-least-32-bytes")
        .issuer("test-issuer")
        .audience("test-audience")
        .expiration_secs(3600)
}

/// Create JWT service for tests.
fn create_jwt_service() -> JwtTokenService {
    JwtTokenService::new(jwt_config()).refresh_expiration_days(1)
}

/// The sessions of the example: refresh tokens of seven days, renewed at
/// each refresh for thirty days at most, and recorded in a store.
fn create_jwt_service_with_store() -> JwtTokenService {
    JwtTokenService::new(jwt_config())
        .refresh_expiration_days(7)
        .max_session_lifetime(Duration::from_secs(30 * 24 * 3600))
        .refresh_token_store(Arc::new(InMemoryRefreshTokenStore::new()))
}

#[actix_web::test]
async fn test_generate_token_for_valid_user() {
    let users = TestUsers::new();
    let jwt_service = create_jwt_service();

    let result = jwt_service.generate_token(&users.admin);
    assert!(result.is_ok());

    let token = result.unwrap();
    assert!(!token.is_empty());
}

#[actix_web::test]
async fn test_generate_token_pair() {
    let users = TestUsers::new();
    let jwt_service = create_jwt_service();

    let result = jwt_service.generate_token_pair(&users.admin);
    assert!(result.is_ok());

    let pair = result.unwrap();
    assert!(!pair.access_token.is_empty());
    assert!(pair.refresh_token.is_some());
    assert_eq!(pair.token_type, "Bearer");
    assert!(pair.expires_in > 0);
}

#[actix_web::test]
async fn test_validate_token() {
    let users = TestUsers::new();
    let jwt_service = create_jwt_service();

    // Generate token
    let token = jwt_service.generate_token(&users.admin).unwrap();

    // Validate token
    let jwt_config = JwtConfig::new("test-secret-key-for-jwt-at-least-32-bytes")
        .issuer("test-issuer")
        .audience("test-audience");
    let authenticator = JwtAuthenticator::new(jwt_config);

    let result = authenticator.validate_token(&token);
    assert!(result.is_ok());

    let token_data = result.unwrap();
    assert_eq!(token_data.claims.sub, "admin");
    assert!(token_data.claims.roles.contains(&"ADMIN".to_string()));
    assert!(token_data.claims.roles.contains(&"USER".to_string()));
}

#[actix_web::test]
async fn test_validate_token_with_wrong_secret() {
    let users = TestUsers::new();
    let jwt_service = create_jwt_service();

    // Generate token
    let token = jwt_service.generate_token(&users.admin).unwrap();

    // Try to validate with wrong secret
    let jwt_config = JwtConfig::new("wrong-secret-key-that-is-also-32-bytes-long")
        .issuer("test-issuer")
        .audience("test-audience");
    let authenticator = JwtAuthenticator::new(jwt_config);

    let result = authenticator.validate_token(&token);
    assert!(result.is_err());
}

#[actix_web::test]
async fn test_refresh_token_flow() {
    let users = TestUsers::new();
    let jwt_service = create_jwt_service();

    // Generate initial token pair
    let pair = jwt_service.generate_token_pair(&users.admin).unwrap();
    let refresh_token = pair.refresh_token.unwrap();

    // Refresh tokens
    let result = jwt_service.refresh_tokens_for(&refresh_token, &users.admin);
    assert!(result.is_ok());

    let new_pair = result.unwrap();
    assert!(!new_pair.access_token.is_empty());
    assert!(new_pair.refresh_token.is_some());
    // The new access token is a valid access token for the same user
    let claims = jwt_service.validate_token(&new_pair.access_token).unwrap();
    assert_eq!(claims.sub, "admin");
}

#[actix_web::test]
async fn test_invalid_refresh_token() {
    let jwt_service = create_jwt_service();

    let users = TestUsers::new();
    let result = jwt_service.refresh_tokens_for("invalid-refresh-token", &users.admin);
    assert!(result.is_err());
}

#[actix_web::test]
async fn test_refresh_token_works_once() {
    let users = TestUsers::new();
    let jwt_service = create_jwt_service_with_store();

    let pair = jwt_service.generate_token_pair(&users.admin).unwrap();
    let refresh_token = pair.refresh_token.unwrap();
    let new_pair = jwt_service
        .refresh_tokens_for(&refresh_token, &users.admin)
        .unwrap();

    // Presented again, the token ends the session: its successor is refused
    // as well.
    assert!(matches!(
        jwt_service.refresh_tokens_for(&refresh_token, &users.admin),
        Err(JwtError::Reused)
    ));
    assert!(matches!(
        jwt_service.refresh_tokens_for(&new_pair.refresh_token.unwrap(), &users.admin),
        Err(JwtError::Revoked)
    ));
}

#[actix_web::test]
async fn test_logout_revokes_the_refresh_token() {
    let users = TestUsers::new();
    let jwt_service = create_jwt_service_with_store();

    let pair = jwt_service.generate_token_pair(&users.admin).unwrap();
    let refresh_token = pair.refresh_token.unwrap();

    jwt_service.revoke_refresh_token(&refresh_token).unwrap();

    assert!(matches!(
        jwt_service.refresh_tokens_for(&refresh_token, &users.admin),
        Err(JwtError::Revoked)
    ));
}

/// A session of thirty days outlives a refresh token of seven. The token
/// that comes back after its expiry ends the session someone kept alive.
#[actix_web::test]
async fn test_expired_refresh_token_ends_its_session() {
    let users = TestUsers::new();
    let jwt_service = create_jwt_service_with_store();

    let pair = jwt_service.generate_token_pair(&users.admin).unwrap();
    let current = pair.refresh_token.unwrap();
    let issued = jwt_service.validate_refresh_token(&current).unwrap();

    // The same session, eight days later for a token that lasted seven.
    let mut claims = Claims::from_user(&users.admin, 0)
        .token_type(TOKEN_TYPE_REFRESH)
        .custom(serde_json::json!({
            "sid": issued.session_id().unwrap(),
            "auth_time": issued.iat - 8 * 24 * 3600,
        }));
    claims.jti = Some("an earlier token".to_string());
    claims.iat = issued.iat - 8 * 24 * 3600;
    claims.exp = issued.iat - 24 * 3600;
    let expired = JwtAuthenticator::new(jwt_config())
        .generate_token_with_claims(&claims)
        .unwrap();

    assert!(matches!(
        jwt_service.refresh_tokens_for(&expired, &users.admin),
        Err(JwtError::Expired)
    ));
    assert!(matches!(
        jwt_service.refresh_tokens_for(&current, &users.admin),
        Err(JwtError::Revoked)
    ));
}

#[actix_web::test]
async fn test_refresh_token_of_another_user_is_refused() {
    let users = TestUsers::new();
    let jwt_service = create_jwt_service();

    let pair = jwt_service.generate_token_pair(&users.user).unwrap();

    assert!(matches!(
        jwt_service.refresh_tokens_for(&pair.refresh_token.unwrap(), &users.admin),
        Err(JwtError::SubjectMismatch)
    ));
}

#[actix_web::test]
async fn test_token_contains_user_info() {
    let users = TestUsers::new();
    let jwt_service = create_jwt_service();

    let pair = jwt_service.generate_token_pair(&users.user).unwrap();

    let jwt_config = JwtConfig::new("test-secret-key-for-jwt-at-least-32-bytes")
        .issuer("test-issuer")
        .audience("test-audience");
    let authenticator = JwtAuthenticator::new(jwt_config);

    let token_data = authenticator.validate_token(&pair.access_token).unwrap();

    assert_eq!(token_data.claims.sub, "user");
    assert!(token_data.claims.roles.contains(&"USER".to_string()));
    assert!(!token_data.claims.roles.contains(&"ADMIN".to_string()));
    assert!(token_data
        .claims
        .authorities
        .contains(&"users:read".to_string()));
}

#[actix_web::test]
async fn test_refresh_token_rejected_as_access_token() {
    let users = TestUsers::new();
    let jwt_service = create_jwt_service();

    let pair = jwt_service.generate_token_pair(&users.admin).unwrap();
    let refresh_token = pair.refresh_token.unwrap();

    let jwt_config = JwtConfig::new("test-secret-key-for-jwt-at-least-32-bytes")
        .issuer("test-issuer")
        .audience("test-audience");
    let authenticator = JwtAuthenticator::new(jwt_config);

    assert!(authenticator.validate_token(&refresh_token).is_err());
    assert!(jwt_service.validate_token(&refresh_token).is_err());
}

#[actix_web::test]
async fn test_access_token_rejected_by_refresh() {
    let users = TestUsers::new();
    let jwt_service = create_jwt_service();

    let pair = jwt_service.generate_token_pair(&users.admin).unwrap();

    assert!(jwt_service
        .refresh_tokens_for(&pair.access_token, &users.admin)
        .is_err());
}

#[actix_web::test]
async fn test_refreshed_access_token_has_the_roles_of_the_user() {
    let users = TestUsers::new();
    let jwt_service = create_jwt_service();

    let pair = jwt_service.generate_token_pair(&users.admin).unwrap();
    let new_pair = jwt_service
        .refresh_tokens_for(&pair.refresh_token.unwrap(), &users.admin)
        .unwrap();

    let claims = jwt_service.validate_token(&new_pair.access_token).unwrap();
    assert_eq!(claims.sub, "admin");
    assert!(claims.roles.contains(&"ADMIN".to_string()));
    assert_eq!(claims.iss.as_deref(), Some("test-issuer"));
}
