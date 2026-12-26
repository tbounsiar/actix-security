//! API Key authenticator implementation.

use super::config::{ApiKeyConfig, ApiKeyLocation};
use super::error::ApiKeyError;
use super::key::ApiKey;
use super::repository::{ApiKeyRepository, AsyncApiKeyRepository};
use crate::http::security::report::{credential, Refusals, Report};
use crate::http::security::{AsyncAuthenticator, Authenticator, User};
use actix_web::dev::ServiceRequest;
use futures_util::future::LocalBoxFuture;
use std::sync::Arc;

/// Authenticator that validates API keys from requests.
///
/// This authenticator extracts API keys from configured locations (header, query parameter,
/// or Authorization header) and validates them against a repository.
///
/// # Example
///
/// ```ignore
/// use actix_security::http::security::api_key::{
///     ApiKeyAuthenticator, ApiKeyConfig, ApiKey, InMemoryApiKeyRepository,
/// };
///
/// let repository = InMemoryApiKeyRepository::new()
///     .with_key(ApiKey::new("sk_live_abc123")
///         .roles(vec!["API_USER".into()])
///         .authorities(vec!["api:read".into()]));
///
/// let authenticator = ApiKeyAuthenticator::new(repository)
///     .config(ApiKeyConfig::header("X-API-Key"));
/// ```
pub struct ApiKeyAuthenticator<R: ApiKeyRepository> {
    repository: Arc<R>,
    config: ApiKeyConfig,
}

impl<R: ApiKeyRepository> ApiKeyAuthenticator<R> {
    /// Creates a new API key authenticator with the given repository.
    pub fn new(repository: R) -> Self {
        Self {
            repository: Arc::new(repository),
            config: ApiKeyConfig::default(),
        }
    }

    /// Creates a new API key authenticator with a shared repository.
    pub fn with_shared_repository(repository: Arc<R>) -> Self {
        Self {
            repository,
            config: ApiKeyConfig::default(),
        }
    }

    /// Sets the configuration for this authenticator.
    pub fn config(mut self, config: ApiKeyConfig) -> Self {
        self.config = config;
        self
    }

    /// Validates an API key and returns a User if valid.
    fn validate_key(&self, key_value: &str) -> Result<User, ApiKeyError> {
        let api_key = self.repository.find_by_key(key_value);
        check_key(&self.config, api_key)
    }
}

impl<R: ApiKeyRepository + 'static> Authenticator for ApiKeyAuthenticator<R> {
    fn get_user(&self, req: &ServiceRequest) -> Option<User> {
        let key_value = extract_key(&self.config, req)?;
        self.validate_key(&key_value)
            .map_err(|error| refusal(&error).defer(req))
            .ok()
    }
}

impl<R: ApiKeyRepository> Clone for ApiKeyAuthenticator<R> {
    fn clone(&self) -> Self {
        Self {
            repository: Arc::clone(&self.repository),
            config: self.config.clone(),
        }
    }
}

/// Authenticator that validates API keys against an [`AsyncApiKeyRepository`].
///
/// Same extraction and checks as [`ApiKeyAuthenticator`], for repositories
/// that need to await their storage. Give it to `SecurityTransform` directly.
///
/// # Example
///
/// ```ignore
/// use actix_security::http::security::api_key::{ApiKeyConfig, AsyncApiKeyAuthenticator};
///
/// let authenticator = AsyncApiKeyAuthenticator::new(PgApiKeyRepository { pool })
///     .config(ApiKeyConfig::header("X-API-Key"));
/// ```
pub struct AsyncApiKeyAuthenticator<R: AsyncApiKeyRepository> {
    repository: Arc<R>,
    config: Arc<ApiKeyConfig>,
}

impl<R: AsyncApiKeyRepository> AsyncApiKeyAuthenticator<R> {
    /// Creates a new API key authenticator with the given repository.
    pub fn new(repository: R) -> Self {
        Self::with_shared_repository(Arc::new(repository))
    }

    /// Creates a new API key authenticator with a shared repository.
    pub fn with_shared_repository(repository: Arc<R>) -> Self {
        Self {
            repository,
            config: Arc::new(ApiKeyConfig::default()),
        }
    }

    /// Sets the configuration for this authenticator.
    pub fn config(mut self, config: ApiKeyConfig) -> Self {
        self.config = Arc::new(config);
        self
    }

    /// Validates an API key and returns a User if valid.
    async fn validate_key(&self, key_value: &str) -> Result<User, ApiKeyError> {
        let api_key = self.repository.find_by_key(key_value).await;
        check_key(&self.config, api_key)
    }
}

impl<R: AsyncApiKeyRepository + 'static> AsyncAuthenticator for AsyncApiKeyAuthenticator<R> {
    fn authenticate_request(&self, req: &ServiceRequest) -> LocalBoxFuture<'static, Option<User>> {
        let key_value = extract_key(&self.config, req);
        let authenticator = self.clone();
        let refusals = Refusals::of(req);
        Box::pin(async move {
            authenticator
                .validate_key(&key_value?)
                .await
                .map_err(|error| refusals.add(refusal(&error)))
                .ok()
        })
    }
}

impl<R: AsyncApiKeyRepository> Clone for AsyncApiKeyAuthenticator<R> {
    fn clone(&self) -> Self {
        Self {
            repository: Arc::clone(&self.repository),
            config: Arc::clone(&self.config),
        }
    }
}

/// What the audit log says of a key that was not accepted.
fn refusal(error: &ApiKeyError) -> Report {
    let reason = match error {
        ApiKeyError::Expired => "expired_api_key",
        ApiKeyError::Disabled => "disabled_api_key",
        _ => "invalid_api_key",
    };
    Report::failure(credential::API_KEY, reason)
}

/// Extracts the API key from the request based on configured locations.
fn extract_key(config: &ApiKeyConfig, req: &ServiceRequest) -> Option<String> {
    config.get_locations().iter().find_map(|location| {
        // A header or parameter that is present but blank is not a
        // credential. Passing it on would authenticate against a key that
        // was configured empty by mistake (an unset environment variable,
        // for instance).
        extract_from_location(req, location).filter(|key| !key.trim().is_empty())
    })
}

/// Extracts the API key from a specific location.
fn extract_from_location(req: &ServiceRequest, location: &ApiKeyLocation) -> Option<String> {
    match location {
        ApiKeyLocation::Header(name) => req
            .headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(String::from),
        ApiKeyLocation::Query(name) => req.query_string().split('&').find_map(|pair| {
            let (key, value) = pair.split_once('=')?;
            if key == name {
                Some(urlencoding::decode(value).ok()?.into_owned())
            } else {
                None
            }
        }),
        ApiKeyLocation::AuthorizationHeader(scheme) => req
            .headers()
            .get("Authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|auth| {
                let (auth_scheme, token) = auth.split_once(' ')?;
                if auth_scheme.eq_ignore_ascii_case(scheme) {
                    Some(token.to_string())
                } else {
                    None
                }
            }),
    }
}

/// Checks a key returned by the repository and builds the user for it.
fn check_key(config: &ApiKeyConfig, api_key: Option<ApiKey>) -> Result<User, ApiKeyError> {
    let api_key = api_key.ok_or(ApiKeyError::Invalid)?;

    // Fail closed on a stored key with a blank secret, whatever the
    // repository matched it against: it can never be a valid credential.
    if api_key.get_key().trim().is_empty() {
        return Err(ApiKeyError::Invalid);
    }

    // Check if key is enabled
    if config.should_validate_enabled() && !api_key.is_enabled() {
        return Err(ApiKeyError::Disabled);
    }

    // Check if key has expired
    if config.should_validate_expiration() && api_key.is_expired() {
        return Err(ApiKeyError::Expired);
    }

    // The principal is the owner or the opaque id, never the key itself.
    let mut user = User::new(
        api_key.principal_name().to_string(),
        String::new(), // No password for API keys
    );

    // Add roles
    for role in api_key.get_roles() {
        user = user.roles(std::slice::from_ref(role));
    }

    // Add authorities
    for authority in api_key.get_authorities() {
        user = user.authorities(std::slice::from_ref(authority));
    }

    Ok(user)
}

#[cfg(test)]
mod tests {
    use super::super::key::ApiKey;
    use super::super::repository::InMemoryApiKeyRepository;
    use super::*;
    use actix_web::test::TestRequest;
    use std::time::SystemTime;

    fn create_test_repository() -> InMemoryApiKeyRepository {
        InMemoryApiKeyRepository::new()
            .with_key(
                ApiKey::new("valid_key")
                    .name("Test Key")
                    .owner("alice")
                    .roles(vec!["API_USER".into()])
                    .authorities(vec!["api:read".into()]),
            )
            .with_key(
                ApiKey::new("disabled_key")
                    .name("Disabled Key")
                    .enabled(false),
            )
            .with_key(
                ApiKey::new("expired_key")
                    .name("Expired Key")
                    .expires_at(SystemTime::UNIX_EPOCH),
            )
    }

    #[test]
    fn test_extract_from_header() {
        let repo = create_test_repository();
        let auth = ApiKeyAuthenticator::new(repo).config(ApiKeyConfig::header("X-API-Key"));

        let req = TestRequest::default()
            .insert_header(("X-API-Key", "valid_key"))
            .to_srv_request();

        let user = auth.get_user(&req);
        assert!(user.is_some());
        assert_eq!(user.unwrap().get_username(), "alice");
    }

    #[test]
    fn test_extract_from_query() {
        let repo = create_test_repository();
        let auth = ApiKeyAuthenticator::new(repo).config(ApiKeyConfig::query("api_key"));

        let req = TestRequest::with_uri("/?api_key=valid_key").to_srv_request();

        let user = auth.get_user(&req);
        assert!(user.is_some());
    }

    #[test]
    fn test_extract_from_authorization_header() {
        let repo = create_test_repository();
        let auth = ApiKeyAuthenticator::new(repo).config(ApiKeyConfig::authorization("ApiKey"));

        let req = TestRequest::default()
            .insert_header(("Authorization", "ApiKey valid_key"))
            .to_srv_request();

        let user = auth.get_user(&req);
        assert!(user.is_some());
    }

    #[test]
    fn test_invalid_key() {
        let repo = create_test_repository();
        let auth = ApiKeyAuthenticator::new(repo);

        let req = TestRequest::default()
            .insert_header(("X-API-Key", "invalid_key"))
            .to_srv_request();

        let user = auth.get_user(&req);
        assert!(user.is_none());
    }

    #[test]
    fn test_disabled_key() {
        let repo = create_test_repository();
        let auth = ApiKeyAuthenticator::new(repo);

        let req = TestRequest::default()
            .insert_header(("X-API-Key", "disabled_key"))
            .to_srv_request();

        let user = auth.get_user(&req);
        assert!(user.is_none());
    }

    #[test]
    fn test_expired_key() {
        let repo = create_test_repository();
        let auth = ApiKeyAuthenticator::new(repo);

        let req = TestRequest::default()
            .insert_header(("X-API-Key", "expired_key"))
            .to_srv_request();

        let user = auth.get_user(&req);
        assert!(user.is_none());
    }

    #[test]
    fn test_missing_key() {
        let repo = create_test_repository();
        let auth = ApiKeyAuthenticator::new(repo);

        let req = TestRequest::default().to_srv_request();

        let user = auth.get_user(&req);
        assert!(user.is_none());
    }

    #[test]
    fn blank_key_never_authenticates() {
        // A key left empty by a configuration mistake must not turn a blank
        // header into a credential.
        let repo = InMemoryApiKeyRepository::new()
            .with_key(
                ApiKey::new("")
                    .name("unset-key")
                    .roles(vec!["ADMIN".into()]),
            )
            .with_key(ApiKey::new("   ").name("blank-key"));
        let auth = ApiKeyAuthenticator::new(repo).config(
            ApiKeyConfig::header("X-API-Key")
                .add_location(ApiKeyLocation::query("api_key"))
                .add_location(ApiKeyLocation::authorization("ApiKey")),
        );

        for value in ["", " ", "   "] {
            let req = TestRequest::default()
                .insert_header(("X-API-Key", value))
                .to_srv_request();
            assert!(auth.get_user(&req).is_none(), "header {value:?} accepted");
        }

        let req = TestRequest::default().uri("/?api_key=").to_srv_request();
        assert!(auth.get_user(&req).is_none());

        let req = TestRequest::default()
            .insert_header(("Authorization", "ApiKey "))
            .to_srv_request();
        assert!(auth.get_user(&req).is_none());

        assert!(matches!(auth.validate_key(""), Err(ApiKeyError::Invalid)));
        assert!(matches!(
            auth.validate_key("   "),
            Err(ApiKeyError::Invalid)
        ));
    }

    #[test]
    fn blank_location_is_treated_as_absent() {
        let auth = ApiKeyAuthenticator::new(create_test_repository()).config(
            ApiKeyConfig::header("X-API-Key").add_location(ApiKeyLocation::query("api_key")),
        );
        let req = TestRequest::default()
            .uri("/?api_key=valid_key")
            .insert_header(("X-API-Key", ""))
            .to_srv_request();
        assert_eq!(auth.get_user(&req).unwrap().get_username(), "alice");
    }

    #[test]
    fn test_multiple_locations() {
        let repo = create_test_repository();
        let auth = ApiKeyAuthenticator::new(repo).config(ApiKeyConfig::new().locations(vec![
            ApiKeyLocation::header("X-API-Key"),
            ApiKeyLocation::query("api_key"),
        ]));

        // Test header
        let req = TestRequest::default()
            .insert_header(("X-API-Key", "valid_key"))
            .to_srv_request();
        assert!(auth.get_user(&req).is_some());

        // Test query
        let req = TestRequest::with_uri("/?api_key=valid_key").to_srv_request();
        assert!(auth.get_user(&req).is_some());
    }

    #[test]
    fn test_user_has_roles_and_authorities() {
        let repo = InMemoryApiKeyRepository::new().with_key(
            ApiKey::new("full_key")
                .name("Full Key")
                .roles(vec!["ADMIN".into(), "USER".into()])
                .authorities(vec!["api:read".into(), "api:write".into()]),
        );

        let auth = ApiKeyAuthenticator::new(repo);

        let req = TestRequest::default()
            .insert_header(("X-API-Key", "full_key"))
            .to_srv_request();

        let user = auth.get_user(&req).unwrap();
        assert!(user.has_role("ADMIN"));
        assert!(user.has_role("USER"));
        assert!(user.has_authority("api:read"));
        assert!(user.has_authority("api:write"));
    }

    #[test]
    fn test_skip_expiration_validation() {
        let repo = create_test_repository();
        let auth = ApiKeyAuthenticator::new(repo)
            .config(ApiKeyConfig::default().validate_expiration(false));

        let req = TestRequest::default()
            .insert_header(("X-API-Key", "expired_key"))
            .to_srv_request();

        // Should succeed because expiration validation is disabled
        let user = auth.get_user(&req);
        assert!(user.is_some());
    }

    #[test]
    fn test_skip_enabled_validation() {
        let repo = create_test_repository();
        let auth =
            ApiKeyAuthenticator::new(repo).config(ApiKeyConfig::default().validate_enabled(false));

        let req = TestRequest::default()
            .insert_header(("X-API-Key", "disabled_key"))
            .to_srv_request();

        // Should succeed because enabled validation is disabled
        let user = auth.get_user(&req);
        assert!(user.is_some());
    }

    #[test]
    fn label_of_a_key_does_not_impersonate_a_user() {
        let repo = InMemoryApiKeyRepository::new()
            .with_key(ApiKey::new("sk_owned").owner("mallory").name("admin"))
            .with_key(ApiKey::new("sk_unowned").id("key-42").name("admin"));
        let auth = ApiKeyAuthenticator::new(repo);

        for (key, principal) in [("sk_owned", "mallory"), ("sk_unowned", "key-42")] {
            let req = TestRequest::default()
                .insert_header(("X-API-Key", key))
                .to_srv_request();
            assert_eq!(auth.get_user(&req).unwrap().get_username(), principal);
        }
    }

    #[test]
    fn username_never_equals_the_key() {
        let repo = InMemoryApiKeyRepository::new()
            .with_key(ApiKey::new("sk_bare_key"))
            .with_key(ApiKey::new("sk_owned_key").owner("svc@example.com"));
        let auth = ApiKeyAuthenticator::new(repo);

        let req = TestRequest::default()
            .insert_header(("X-API-Key", "sk_bare_key"))
            .to_srv_request();
        let user = auth.get_user(&req).unwrap();
        assert_ne!(user.get_username(), "sk_bare_key");
        assert!(user.get_username().starts_with("api-key-"));

        let req = TestRequest::default()
            .insert_header(("X-API-Key", "sk_owned_key"))
            .to_srv_request();
        let user = auth.get_user(&req).unwrap();
        assert_eq!(user.get_username(), "svc@example.com");
    }

    #[test]
    fn test_url_encoded_query_param() {
        let repo = InMemoryApiKeyRepository::new().with_key(ApiKey::new("key+with+spaces"));

        let auth = ApiKeyAuthenticator::new(repo).config(ApiKeyConfig::query("api_key"));

        let req = TestRequest::with_uri("/?api_key=key%2Bwith%2Bspaces").to_srv_request();

        let user = auth.get_user(&req);
        assert!(user.is_some());
    }
}

#[cfg(test)]
mod async_tests {
    use super::*;
    use std::collections::HashMap;
    use std::time::SystemTime;

    /// Yields before answering, like a database round trip.
    struct SlowRepository(HashMap<String, ApiKey>);

    impl AsyncApiKeyRepository for SlowRepository {
        async fn find_by_key(&self, key: &str) -> Option<ApiKey> {
            tokio::task::yield_now().await;
            self.0.get(key).cloned()
        }
    }

    fn authenticator() -> AsyncApiKeyAuthenticator<SlowRepository> {
        let keys = [
            ApiKey::new("valid_key")
                .name("Test Key")
                .owner("alice")
                .roles(vec!["API_USER".into()]),
            ApiKey::new("disabled_key").enabled(false),
            ApiKey::new("expired_key").expires_at(SystemTime::UNIX_EPOCH),
        ];
        let repository = SlowRepository(
            keys.into_iter()
                .map(|k| (k.get_key().to_string(), k))
                .collect(),
        );
        AsyncApiKeyAuthenticator::new(repository).config(ApiKeyConfig::header("X-API-Key"))
    }

    async fn authenticate(key: Option<&str>) -> Option<User> {
        let mut req = actix_web::test::TestRequest::default();
        if let Some(key) = key {
            req = req.insert_header(("X-API-Key", key));
        }
        authenticator()
            .authenticate_request(&req.to_srv_request())
            .await
    }

    #[tokio::test]
    async fn valid_key_resolves_to_its_principal() {
        let user = authenticate(Some("valid_key"))
            .await
            .expect("authenticated");

        assert_eq!(user.get_username(), "alice");
        assert!(user.has_role("API_USER"));
    }

    #[tokio::test]
    async fn unknown_disabled_expired_or_missing_key_is_anonymous() {
        for key in [
            Some("unknown"),
            Some("disabled_key"),
            Some("expired_key"),
            None,
        ] {
            assert!(authenticate(key).await.is_none(), "key {key:?}");
        }
    }

    /// Answers every lookup with the same key, as a repository that matches
    /// on something other than the value (a digest, a loose collation) does.
    struct AnswersWith(ApiKey, Arc<std::sync::atomic::AtomicUsize>);

    impl AsyncApiKeyRepository for AnswersWith {
        async fn find_by_key(&self, _key: &str) -> Option<ApiKey> {
            self.1.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Some(self.0.clone())
        }
    }

    fn header_request(value: &str) -> ServiceRequest {
        actix_web::test::TestRequest::default()
            .insert_header(("X-API-Key", value))
            .to_srv_request()
    }

    #[tokio::test]
    async fn blank_key_never_authenticates() {
        let lookups = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = || lookups.load(std::sync::atomic::Ordering::SeqCst);
        let auth = AsyncApiKeyAuthenticator::new(AnswersWith(
            ApiKey::new("")
                .name("unset-key")
                .roles(vec!["ADMIN".into()]),
            lookups.clone(),
        ))
        .config(ApiKeyConfig::header("X-API-Key"));

        // A blank header is not a credential: nothing is looked up.
        for value in ["", " ", "   "] {
            assert!(
                auth.authenticate_request(&header_request(value))
                    .await
                    .is_none(),
                "header {value:?} accepted"
            );
        }
        assert_eq!(count(), 0);

        // A stored key without a value is refused, whatever matched it.
        assert!(auth
            .authenticate_request(&header_request("anything"))
            .await
            .is_none());
        assert!(matches!(
            auth.validate_key("anything").await,
            Err(ApiKeyError::Invalid)
        ));
        assert_eq!(count(), 2);

        let with_value = AsyncApiKeyAuthenticator::new(AnswersWith(
            ApiKey::new("stored-value").owner("set-key"),
            lookups.clone(),
        ))
        .config(ApiKeyConfig::header("X-API-Key"));
        let user = with_value
            .authenticate_request(&header_request("anything"))
            .await
            .expect("a key with a value authenticates");
        assert_eq!(user.get_username(), "set-key");
    }

    #[tokio::test]
    async fn validate_key_reports_why_a_key_was_refused() {
        let auth = authenticator();

        assert!(matches!(
            auth.validate_key("unknown").await,
            Err(ApiKeyError::Invalid)
        ));
        assert!(matches!(
            auth.validate_key("disabled_key").await,
            Err(ApiKeyError::Disabled)
        ));
        assert!(matches!(
            auth.validate_key("expired_key").await,
            Err(ApiKeyError::Expired)
        ));
    }
}
