//! User model for authentication and authorization.
//!
//! # Spring Equivalent
//! `UserDetails` interface

use std::any::Any;
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use crate::http::security::ip_address::{IpAddressError, IpAddressMatcher};
use crate::http::security::permission::{self, PermissionError, PermissionEvaluator};
use crate::http::security::role_hierarchy::RoleHierarchy;

/// Represents an authenticated user with roles and authorities.
///
/// # Spring Equivalent
/// `UserDetails` / `User`
///
/// # Example
/// ```
/// use actix_security_core::http::security::User;
///
/// let user = User::new("admin".into(), "password".into())
///     .roles(&["ADMIN".into(), "USER".into()])
///     .authorities(&["users:read".into(), "users:write".into()]);
///
/// assert!(user.has_role("ADMIN"));
/// assert!(user.has_authority("users:read"));
/// ```
#[derive(Clone)]
pub struct User {
    username: String,
    password: String,
    roles: Vec<String>,
    authorities: Vec<String>,
    /// Applied by every role check; `roles` keeps only the granted roles.
    role_hierarchy: Option<RoleHierarchy>,
    /// Answers `hasPermission`; `None` denies every permission.
    permission_evaluator: Option<Arc<dyn PermissionEvaluator>>,
    /// Client address of the current request, set by the middleware.
    remote_address: Option<IpAddr>,
    /// Authenticated from a remember-me cookie rather than credentials.
    remember_me: bool,
}

impl fmt::Debug for User {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("User")
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("roles", &self.roles)
            .field("authorities", &self.authorities)
            .field("remote_address", &self.remote_address)
            .field("remember_me", &self.remember_me)
            .finish()
    }
}

impl User {
    /// Creates a new user with username and plain-text password.
    ///
    /// # Note
    /// For production use, prefer `with_encoded_password` with a proper
    /// password encoder like Argon2.
    pub fn new(username: String, password: String) -> Self {
        User {
            username,
            password,
            roles: Vec::new(),
            authorities: Vec::new(),
            role_hierarchy: None,
            permission_evaluator: None,
            remote_address: None,
            remember_me: false,
        }
    }

    /// Creates a new user with username and pre-encoded password.
    ///
    /// # Spring Security Equivalent
    /// `User.withUsername().password("{bcrypt}$2a$...").build()`
    ///
    /// # Example
    /// ```
    /// use actix_security_core::http::security::{User, Argon2PasswordEncoder, PasswordEncoder};
    ///
    /// let encoder = Argon2PasswordEncoder::new();
    /// let encoded = encoder.encode("secret");
    ///
    /// let user = User::with_encoded_password("admin", encoded)
    ///     .roles(&["ADMIN".into()]);
    /// ```
    pub fn with_encoded_password(username: &str, encoded_password: String) -> Self {
        User {
            username: username.to_string(),
            password: encoded_password,
            roles: Vec::new(),
            authorities: Vec::new(),
            role_hierarchy: None,
            permission_evaluator: None,
            remote_address: None,
            remember_me: false,
        }
    }

    /// Returns the username.
    pub fn get_username(&self) -> &str {
        &self.username
    }

    /// Returns the password (for authentication checks).
    pub fn get_password(&self) -> &str {
        &self.password
    }

    /// Returns the roles the user was granted.
    ///
    /// Roles implied by a [`RoleHierarchy`] are not included; see
    /// [`User::get_reachable_roles`].
    pub fn get_roles(&self) -> &[String] {
        &self.roles
    }

    /// Returns the granted roles followed by the roles they imply through the
    /// attached [`RoleHierarchy`] (the granted roles alone without one).
    pub fn get_reachable_roles(&self) -> Vec<String> {
        match &self.role_hierarchy {
            Some(hierarchy) => hierarchy.reachable_roles(&self.roles),
            None => self.roles.clone(),
        }
    }

    /// Attaches a role hierarchy: from now on [`User::has_role`] and the
    /// other role checks also accept roles implied by the granted ones.
    ///
    /// `SecurityTransform::role_hierarchy` calls this on every authenticated
    /// user; call it yourself only for users that do not come from the
    /// middleware.
    pub fn with_role_hierarchy(mut self, hierarchy: &RoleHierarchy) -> Self {
        self.role_hierarchy = Some(hierarchy.clone());
        self
    }

    /// Attaches the [`PermissionEvaluator`] that answers
    /// [`User::has_permission`] and [`User::has_permission_by_id`].
    ///
    /// `SecurityTransform::permission_evaluator` calls this on every
    /// authenticated user; call it yourself only for users that do not come
    /// from the middleware. Without one, every permission check fails.
    pub fn with_permission_evaluator(mut self, evaluator: Arc<dyn PermissionEvaluator>) -> Self {
        self.permission_evaluator = Some(evaluator);
        self
    }

    /// Records the client address of the current request, read by
    /// `hasIpAddress(...)`.
    ///
    /// `SecurityTransform` calls this on every authenticated user, with the
    /// socket peer address or, behind a trusted proxy, the address from
    /// `X-Forwarded-For` (see [`crate::http::security::ip_address`]). It
    /// replaces any address the authenticator set, so a user restored from a
    /// session never carries the address of an earlier request.
    pub fn with_remote_address(mut self, address: Option<IpAddr>) -> Self {
        self.remote_address = address;
        self
    }

    /// Returns the client address recorded by [`User::with_remote_address`],
    /// `None` when it is unknown.
    ///
    /// # Spring Security Equivalent
    /// `WebAuthenticationDetails.getRemoteAddress()`
    pub fn get_remote_address(&self) -> Option<IpAddr> {
        self.remote_address
    }

    /// `hasIpAddress(spec)`: whether the client address is inside `spec`, an
    /// IPv4 or IPv6 network in CIDR notation or a single address.
    ///
    /// Returns `false` when the address is unknown or `spec` is invalid. Do
    /// not negate the result; use [`User::check_ip_address`] for that.
    pub fn has_ip_address(&self, spec: &str) -> bool {
        matches!(self.check_ip_address(spec), Ok(true))
    }

    /// Like [`User::has_ip_address`], but an invalid `spec` or an unknown
    /// client address is an error instead of `false`.
    ///
    /// `#[pre_authorize]` uses this so that `not hasIpAddress(...)` cannot
    /// grant access when the address is unknown.
    pub fn check_ip_address(&self, spec: &str) -> Result<bool, IpAddressError> {
        let matcher = IpAddressMatcher::new(spec)?;
        let address = self
            .remote_address
            .ok_or(IpAddressError::UnknownRemoteAddress)?;
        Ok(matcher.matches(address))
    }

    /// Marks the user as authenticated from a remember-me cookie (`true`) or
    /// from credentials (`false`, the default).
    ///
    /// `RememberMeServices::auto_login` marks the users it returns. An
    /// authenticator that restores remember-me logins by other means should
    /// call this, so that `isFullyAuthenticated()` denies them.
    ///
    /// # Spring Security Equivalent
    /// `RememberMeAuthenticationToken`
    pub fn with_remember_me(mut self, remember_me: bool) -> Self {
        self.remember_me = remember_me;
        self
    }

    /// `isRememberMe()`: the user was authenticated from a remember-me
    /// cookie.
    ///
    /// # Spring Security Equivalent
    /// `AuthenticationTrustResolver.isRememberMe(authentication)`
    pub fn is_remember_me(&self) -> bool {
        self.remember_me
    }

    /// `isFullyAuthenticated()`: the user was authenticated from credentials,
    /// not from a remember-me cookie.
    ///
    /// # Spring Security Equivalent
    /// `AuthenticationTrustResolver.isFullyAuthenticated(authentication)`
    pub fn is_fully_authenticated(&self) -> bool {
        !self.remember_me
    }

    /// `hasPermission(target, permission)`: asks the attached
    /// [`PermissionEvaluator`] whether this user holds `permission` on
    /// `target`.
    ///
    /// Returns `true` only when the evaluator answers `Ok(true)`: no
    /// evaluator, an evaluator error or an unknown target deny. Do not negate
    /// the result (`!user.has_permission(..)`), since that turns those
    /// denials into grants; use [`User::check_permission`] for that.
    pub async fn has_permission<T>(&self, target: &T, permission: &str) -> bool
    where
        T: Any + Send + Sync,
    {
        matches!(self.check_permission(target, permission).await, Ok(true))
    }

    /// `hasPermission(targetId, targetType, permission)`: asks the attached
    /// [`PermissionEvaluator`] whether this user holds `permission` on the
    /// object of type `target_type` identified by `target_id`.
    ///
    /// The id is passed to the evaluator in its `Display` form. Returns `true`
    /// only when the evaluator answers `Ok(true)`; see
    /// [`User::has_permission`] about negation.
    pub async fn has_permission_by_id<I>(
        &self,
        target_id: I,
        target_type: &str,
        permission: &str,
    ) -> bool
    where
        I: fmt::Display,
    {
        matches!(
            self.check_permission_by_id(target_id, target_type, permission)
                .await,
            Ok(true)
        )
    }

    /// Like [`User::has_permission`], but keeps the evaluator's error, and
    /// returns an error when no evaluator is attached.
    ///
    /// `#[pre_authorize]` uses this so that an error denies the whole
    /// expression, including under `not`.
    pub async fn check_permission<T>(
        &self,
        target: &T,
        permission: &str,
    ) -> Result<bool, PermissionError>
    where
        T: Any + Send + Sync,
    {
        let result = match &self.permission_evaluator {
            Some(evaluator) => evaluator.has_permission(self, target, permission).await,
            None => Err(PermissionError::not_configured()),
        };
        permission::log_failure(self, &result);
        result
    }

    /// Like [`User::has_permission_by_id`], but keeps the evaluator's error,
    /// and returns an error when no evaluator is attached.
    pub async fn check_permission_by_id<I>(
        &self,
        target_id: I,
        target_type: &str,
        permission: &str,
    ) -> Result<bool, PermissionError>
    where
        I: fmt::Display,
    {
        let target_id = target_id.to_string();
        let result = match &self.permission_evaluator {
            Some(evaluator) => {
                evaluator
                    .has_permission_by_id(self, &target_id, target_type, permission)
                    .await
            }
            None => Err(PermissionError::not_configured()),
        };
        permission::log_failure(self, &result);
        result
    }

    /// Returns the user's authorities.
    pub fn get_authorities(&self) -> &[String] {
        &self.authorities
    }

    /// Adds roles to the user (builder pattern).
    pub fn roles(mut self, roles: &[String]) -> Self {
        for role in roles {
            if !self.roles.contains(role) {
                self.roles.push(role.clone());
            }
        }
        self
    }

    /// Adds authorities to the user (builder pattern).
    pub fn authorities(mut self, authorities: &[String]) -> Self {
        for authority in authorities {
            if !self.authorities.contains(authority) {
                self.authorities.push(authority.clone());
            }
        }
        self
    }

    /// Checks if the user has a specific role, granted or implied by the
    /// attached [`RoleHierarchy`].
    pub fn has_role(&self, role: &str) -> bool {
        // Every role check (`has_any_role`, `has_all_roles`, `has_roles`, the
        // URL rules, the macros and the expression language) goes through
        // here, so the hierarchy cannot be skipped by one of them.
        match &self.role_hierarchy {
            Some(hierarchy) => self.roles.iter().any(|r| hierarchy.reaches(r, role)),
            None => self.roles.iter().any(|r| r == role),
        }
    }

    /// Checks if the user has ANY of the specified roles (OR logic).
    pub fn has_any_role(&self, roles: &[&str]) -> bool {
        roles.iter().any(|role| self.has_role(role))
    }

    /// Checks if the user has ALL of the specified roles (AND logic).
    pub fn has_all_roles(&self, roles: &[&str]) -> bool {
        roles.iter().all(|role| self.has_role(role))
    }

    /// Checks if the user has a specific authority.
    pub fn has_authority(&self, authority: &str) -> bool {
        self.authorities.iter().any(|a| a == authority)
    }

    /// Checks if the user has ANY of the specified authorities (OR logic).
    pub fn has_any_authority(&self, authorities: &[&str]) -> bool {
        authorities.iter().any(|auth| self.has_authority(auth))
    }

    /// Checks if the user has ALL of the specified authorities (AND logic).
    pub fn has_all_authorities(&self, authorities: &[&str]) -> bool {
        authorities.iter().all(|auth| self.has_authority(auth))
    }

    // Legacy methods for backward compatibility with Vec<String> parameters

    /// Checks if the user has ANY of the specified roles (legacy).
    pub fn has_roles(&self, roles: &[String]) -> bool {
        roles.iter().any(|role| self.has_role(role))
    }

    /// Checks if the user has ANY of the specified authorities (legacy).
    #[doc(hidden)]
    pub fn has_authorities(&self, authorities: &[String]) -> bool {
        authorities
            .iter()
            .any(|auth| self.authorities.contains(auth))
    }
}

impl fmt::Display for User {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "User {{ username: {}, roles: {:?}, authorities: {:?} }}",
            self.username, self.roles, self.authorities
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_address_and_ip_checks() {
        let user = User::new("alice".into(), String::new());
        assert_eq!(user.get_remote_address(), None);
        assert!(!user.has_ip_address("0.0.0.0/0"));
        assert_eq!(
            user.check_ip_address("0.0.0.0/0"),
            Err(IpAddressError::UnknownRemoteAddress)
        );

        let user = user.with_remote_address(Some("192.168.1.20".parse().unwrap()));
        assert!(user.has_ip_address("192.168.1.0/24"));
        assert!(!user.has_ip_address("192.168.2.0/24"));
        assert!(!user.has_ip_address("not-a-network"));
        assert!(matches!(
            user.check_ip_address("not-a-network"),
            Err(IpAddressError::InvalidAddress { .. })
        ));

        let user = user.with_remote_address(None);
        assert!(!user.has_ip_address("192.168.1.0/24"));
    }

    #[test]
    fn remember_me_flag() {
        let user = User::new("alice".into(), String::new());
        assert!(user.is_fully_authenticated());
        assert!(!user.is_remember_me());
        let user = user.with_remember_me(true);
        assert!(!user.is_fully_authenticated());
        assert!(user.is_remember_me());
        assert!(user
            .clone()
            .with_remember_me(false)
            .is_fully_authenticated());
    }

    #[test]
    fn debug_output_redacts_password() {
        let user = User::new("alice".to_string(), "s3cret-hash".to_string());
        let out = format!("{user:?}");
        assert!(out.contains("alice"));
        assert!(out.contains("REDACTED"));
        assert!(!out.contains("s3cret-hash"));
    }

    // =============================================================================
    // User Creation Tests
    // =============================================================================

    #[test]
    fn test_user_new() {
        let user = User::new("alice".to_string(), "secret".to_string());
        assert_eq!(user.get_username(), "alice");
        assert_eq!(user.get_password(), "secret");
        assert!(user.get_roles().is_empty());
        assert!(user.get_authorities().is_empty());
    }

    #[test]
    fn test_user_with_encoded_password() {
        let user = User::with_encoded_password("bob", "encoded_hash".to_string());
        assert_eq!(user.get_username(), "bob");
        assert_eq!(user.get_password(), "encoded_hash");
    }

    // =============================================================================
    // Builder Pattern Tests
    // =============================================================================

    #[test]
    fn test_user_roles_builder() {
        let user = User::new("admin".to_string(), "pass".to_string())
            .roles(&["ADMIN".into(), "USER".into()]);

        assert_eq!(user.get_roles().len(), 2);
        assert!(user.get_roles().contains(&"ADMIN".to_string()));
        assert!(user.get_roles().contains(&"USER".to_string()));
    }

    #[test]
    fn test_user_authorities_builder() {
        let user = User::new("admin".to_string(), "pass".to_string())
            .authorities(&["users:read".into(), "users:write".into()]);

        assert_eq!(user.get_authorities().len(), 2);
        assert!(user.get_authorities().contains(&"users:read".to_string()));
        assert!(user.get_authorities().contains(&"users:write".to_string()));
    }

    #[test]
    fn test_user_chained_builder() {
        let user = User::new("admin".to_string(), "pass".to_string())
            .roles(&["ADMIN".into()])
            .authorities(&["api:read".into()]);

        assert_eq!(user.get_roles().len(), 1);
        assert_eq!(user.get_authorities().len(), 1);
    }

    #[test]
    fn test_user_roles_no_duplicates() {
        let user = User::new("admin".to_string(), "pass".to_string())
            .roles(&["ADMIN".into(), "USER".into()])
            .roles(&["ADMIN".into(), "MANAGER".into()]);

        // Should have 3 unique roles: ADMIN, USER, MANAGER (no duplicate ADMIN)
        assert_eq!(user.get_roles().len(), 3);
    }

    #[test]
    fn test_user_authorities_no_duplicates() {
        let user = User::new("admin".to_string(), "pass".to_string())
            .authorities(&["read".into(), "write".into()])
            .authorities(&["read".into(), "delete".into()]);

        // Should have 3 unique authorities
        assert_eq!(user.get_authorities().len(), 3);
    }

    // =============================================================================
    // Role Check Tests
    // =============================================================================

    #[test]
    fn test_has_role() {
        let user = User::new("admin".to_string(), "pass".to_string())
            .roles(&["ADMIN".into(), "USER".into()]);

        assert!(user.has_role("ADMIN"));
        assert!(user.has_role("USER"));
        assert!(!user.has_role("MANAGER"));
    }

    #[test]
    fn test_has_any_role() {
        let user = User::new("user".to_string(), "pass".to_string()).roles(&["USER".into()]);

        assert!(user.has_any_role(&["ADMIN", "USER"]));
        assert!(user.has_any_role(&["USER", "GUEST"]));
        assert!(!user.has_any_role(&["ADMIN", "MANAGER"]));
    }

    #[test]
    fn test_has_all_roles() {
        let user = User::new("admin".to_string(), "pass".to_string()).roles(&[
            "ADMIN".into(),
            "USER".into(),
            "MANAGER".into(),
        ]);

        assert!(user.has_all_roles(&["ADMIN", "USER"]));
        assert!(user.has_all_roles(&["ADMIN", "USER", "MANAGER"]));
        assert!(!user.has_all_roles(&["ADMIN", "SUPERADMIN"]));
    }

    #[test]
    fn test_has_any_role_empty() {
        let user = User::new("guest".to_string(), "pass".to_string());

        assert!(!user.has_any_role(&["ADMIN", "USER"]));
    }

    #[test]
    fn test_has_all_roles_empty_requirement() {
        let user = User::new("user".to_string(), "pass".to_string()).roles(&["USER".into()]);

        // Empty requirement should return true (vacuously true)
        assert!(user.has_all_roles(&[]));
    }

    // =============================================================================
    // Authority Check Tests
    // =============================================================================

    #[test]
    fn test_has_authority() {
        let user = User::new("admin".to_string(), "pass".to_string())
            .authorities(&["users:read".into(), "users:write".into()]);

        assert!(user.has_authority("users:read"));
        assert!(user.has_authority("users:write"));
        assert!(!user.has_authority("users:delete"));
    }

    #[test]
    fn test_has_any_authority() {
        let user =
            User::new("reader".to_string(), "pass".to_string()).authorities(&["read".into()]);

        assert!(user.has_any_authority(&["read", "write"]));
        assert!(!user.has_any_authority(&["write", "delete"]));
    }

    #[test]
    fn test_has_all_authorities() {
        let user = User::new("admin".to_string(), "pass".to_string()).authorities(&[
            "read".into(),
            "write".into(),
            "delete".into(),
        ]);

        assert!(user.has_all_authorities(&["read", "write"]));
        assert!(user.has_all_authorities(&["read", "write", "delete"]));
        assert!(!user.has_all_authorities(&["read", "admin"]));
    }

    // =============================================================================
    // Legacy Method Tests
    // =============================================================================

    #[test]
    fn test_has_roles_legacy() {
        let user = User::new("user".to_string(), "pass".to_string())
            .roles(&["USER".into(), "READER".into()]);

        assert!(user.has_roles(&["USER".to_string()]));
        assert!(user.has_roles(&["ADMIN".to_string(), "USER".to_string()]));
        assert!(!user.has_roles(&["ADMIN".to_string()]));
    }

    #[test]
    fn test_has_authorities_legacy() {
        let user =
            User::new("user".to_string(), "pass".to_string()).authorities(&["api:read".into()]);

        assert!(user.has_authorities(&["api:read".to_string()]));
        assert!(user.has_authorities(&["api:write".to_string(), "api:read".to_string()]));
        assert!(!user.has_authorities(&["api:write".to_string()]));
    }

    // =============================================================================
    // Display Tests
    // =============================================================================

    #[test]
    fn test_display() {
        let user = User::new("admin".to_string(), "secret".to_string())
            .roles(&["ADMIN".into()])
            .authorities(&["read".into()]);

        let display = format!("{}", user);
        assert!(display.contains("admin"));
        assert!(display.contains("ADMIN"));
        assert!(display.contains("read"));
        // Should not contain password
        assert!(!display.contains("secret"));
    }

    // =============================================================================
    // Clone Tests
    // =============================================================================

    #[test]
    fn test_user_clone() {
        let original = User::new("admin".to_string(), "pass".to_string())
            .roles(&["ADMIN".into()])
            .authorities(&["read".into()]);

        let cloned = original.clone();

        assert_eq!(cloned.get_username(), original.get_username());
        assert_eq!(cloned.get_password(), original.get_password());
        assert_eq!(cloned.get_roles(), original.get_roles());
        assert_eq!(cloned.get_authorities(), original.get_authorities());
    }

    // =============================================================================
    // Edge Case Tests
    // =============================================================================

    #[test]
    fn test_empty_username() {
        let user = User::new("".to_string(), "pass".to_string());
        assert_eq!(user.get_username(), "");
    }

    #[test]
    fn test_special_characters_in_role() {
        let user = User::new("user".to_string(), "pass".to_string())
            .roles(&["ROLE:ADMIN".into(), "users:write".into()]);

        assert!(user.has_role("ROLE:ADMIN"));
        assert!(user.has_role("users:write"));
    }

    #[test]
    fn test_case_sensitive_roles() {
        let user = User::new("user".to_string(), "pass".to_string()).roles(&["ADMIN".into()]);

        assert!(user.has_role("ADMIN"));
        assert!(!user.has_role("admin")); // Case sensitive
        assert!(!user.has_role("Admin")); // Case sensitive
    }

    #[test]
    fn test_case_sensitive_authorities() {
        let user =
            User::new("user".to_string(), "pass".to_string()).authorities(&["users:read".into()]);

        assert!(user.has_authority("users:read"));
        assert!(!user.has_authority("USERS:READ")); // Case sensitive
    }

    fn staff_hierarchy() -> RoleHierarchy {
        RoleHierarchy::from_hierarchy("ADMIN > STAFF > USER").unwrap()
    }

    #[test]
    fn hierarchy_grants_implied_roles_to_higher_role() {
        let staff = User::new("s".into(), String::new())
            .roles(&["STAFF".into()])
            .with_role_hierarchy(&staff_hierarchy());

        assert!(staff.has_role("STAFF"));
        assert!(staff.has_role("USER"));
        assert!(staff.has_any_role(&["GUEST", "USER"]));
        assert!(staff.has_all_roles(&["STAFF", "USER"]));
        assert!(staff.has_roles(&["USER".into()]));
    }

    #[test]
    fn hierarchy_does_not_leak_higher_roles_to_lower_role() {
        let user = User::new("u".into(), String::new())
            .roles(&["USER".into()])
            .with_role_hierarchy(&staff_hierarchy());

        assert!(user.has_role("USER"));
        assert!(!user.has_role("STAFF"));
        assert!(!user.has_role("ADMIN"));
        assert!(!user.has_any_role(&["ADMIN", "STAFF"]));
        assert!(!user.has_all_roles(&["USER", "ADMIN"]));
        assert!(!user.has_roles(&["ADMIN".into(), "STAFF".into()]));
    }

    #[test]
    fn hierarchy_does_not_turn_roles_into_authorities() {
        let admin = User::new("a".into(), String::new())
            .roles(&["ADMIN".into()])
            .with_role_hierarchy(&staff_hierarchy());

        assert!(admin.has_role("USER"));
        assert!(!admin.has_authority("USER"));
        assert!(!admin.has_authority("ADMIN"));
        assert!(!admin.has_authority("ROLE_USER"));

        // An authority named like a role in the hierarchy grants no role.
        let holder = User::new("h".into(), String::new())
            .authorities(&["ADMIN".into()])
            .with_role_hierarchy(&staff_hierarchy());
        assert!(!holder.has_role("ADMIN"));
        assert!(!holder.has_role("USER"));
    }

    #[test]
    fn hierarchy_keeps_granted_roles_separate_from_reachable() {
        let admin = User::new("a".into(), String::new())
            .roles(&["ADMIN".into()])
            .with_role_hierarchy(&staff_hierarchy());

        assert_eq!(admin.get_roles(), ["ADMIN".to_string()]);
        assert_eq!(admin.get_reachable_roles(), ["ADMIN", "STAFF", "USER"]);
    }

    #[test]
    fn roles_added_after_hierarchy_are_expanded_too() {
        let user = User::new("u".into(), String::new())
            .with_role_hierarchy(&staff_hierarchy())
            .roles(&["STAFF".into()]);

        assert!(user.has_role("USER"));
        assert!(!user.has_role("ADMIN"));
    }

    #[test]
    fn without_hierarchy_roles_are_exact() {
        let admin = User::new("a".into(), String::new()).roles(&["ADMIN".into()]);

        assert!(!admin.has_role("USER"));
        assert_eq!(admin.get_reachable_roles(), ["ADMIN".to_string()]);
    }
}
