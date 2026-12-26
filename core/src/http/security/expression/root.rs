//! Expression root trait for extensible security expressions.
//!
//! # Spring Security Equivalent
//! `org.springframework.security.access.expression.SecurityExpressionRoot`

use crate::http::security::User;

/// The arguments the built-in function `name` takes, worded for an error
/// message, when `count` is not a number it accepts. `None` when it is, or
/// when `name` is not built in.
///
/// Leaving an extra argument out decides on something else than what was
/// written: `not hasRole('BANNED', 'SUSPENDED')` is not
/// `not hasRole('BANNED')`.
pub(super) fn expected_arguments(name: &str, count: usize) -> Option<&'static str> {
    let (accepted, expected) = match name {
        "hasRole" | "hasAuthority" | "hasIpAddress" => (count == 1, "exactly one"),
        "hasAnyRole" | "hasAnyAuthority" => (count >= 1, "at least one"),
        "hasPermission" => (count == 2 || count == 3, "two or three"),
        "isAuthenticated"
        | "isAnonymous"
        | "isRememberMe"
        | "isFullyAuthenticated"
        | "permitAll"
        | "denyAll" => (count == 0, "none"),
        _ => return None,
    };
    (!accepted).then_some(expected)
}

/// Trait for evaluating security expression functions.
///
/// # Spring Security Equivalent
/// `SecurityExpressionRoot` + `MethodSecurityExpressionOperations`
///
/// Implement this trait to add custom security expressions.
///
/// The arguments of a function of your own are passed as written: check them
/// here, and return `None` when they are not what the function takes. The
/// number of arguments of a built-in function is checked when the expression
/// is parsed, even if the root answers a function of that name itself: give
/// a function that takes others a name of its own.
///
/// # Example
/// ```ignore
/// use actix_security_core::http::security::expression::{ExpressionRoot, DefaultExpressionRoot};
/// use actix_security_core::http::security::User;
///
/// struct CustomExpressionRoot {
///     default: DefaultExpressionRoot,
///     allowed_departments: Vec<String>,
/// }
///
/// impl ExpressionRoot for CustomExpressionRoot {
///     fn evaluate_function(&self, name: &str, args: &[String], user: Option<&User>) -> Option<bool> {
///         match name {
///             "inDepartment" => {
///                 let dept = args.first()?;
///                 Some(self.allowed_departments.contains(dept))
///             }
///             _ => self.default.evaluate_function(name, args, user),
///         }
///     }
/// }
/// ```
pub trait ExpressionRoot: Send + Sync {
    /// Evaluates a function expression.
    ///
    /// # Arguments
    /// * `name` - The function name (e.g., "hasRole", "hasAuthority")
    /// * `args` - The function arguments (e.g., ["ADMIN"])
    /// * `user` - The authenticated user, if any
    ///
    /// # Returns
    /// * `Some(true)` - Function evaluated to true
    /// * `Some(false)` - Function evaluated to false
    /// * `None` - Unknown function or arguments it cannot use (will result in
    ///   an error)
    fn evaluate_function(&self, name: &str, args: &[String], user: Option<&User>) -> Option<bool>;
}

/// Default implementation of security expression functions.
///
/// # Spring Security Equivalent
/// `SecurityExpressionRoot`
///
/// Provides the standard Spring Security-like functions:
/// - `hasRole(role)` - Check single role
/// - `hasAnyRole(role1, role2, ...)` - Check any of multiple roles
/// - `hasAuthority(authority)` - Check single authority
/// - `hasAnyAuthority(auth1, auth2, ...)` - Check any of multiple authorities
/// - `isAuthenticated()` - Check if authenticated
/// - `isAnonymous()` - Check if anonymous (not authenticated)
/// - `isRememberMe()` - Check if authenticated from a remember-me cookie
/// - `isFullyAuthenticated()` - Check if authenticated, not from a
///   remember-me cookie
/// - `permitAll()` - Always true
/// - `denyAll()` - Always false
///
/// A function called with a wrong number of arguments is not evaluated: the
/// answer is `None`, an error for the evaluator.
#[derive(Debug, Clone, Default)]
pub struct DefaultExpressionRoot;

impl DefaultExpressionRoot {
    /// Creates a new default expression root.
    pub fn new() -> Self {
        DefaultExpressionRoot
    }
}

impl ExpressionRoot for DefaultExpressionRoot {
    fn evaluate_function(&self, name: &str, args: &[String], user: Option<&User>) -> Option<bool> {
        if expected_arguments(name, args.len()).is_some() {
            return None;
        }
        match name {
            // Role-based functions
            "hasRole" => {
                let role = args.first()?;
                Some(user.is_some_and(|u| u.has_role(role)))
            }
            "hasAnyRole" => Some(user.is_some_and(|u| args.iter().any(|role| u.has_role(role)))),

            // Authority-based functions
            "hasAuthority" => {
                let authority = args.first()?;
                Some(user.is_some_and(|u| u.has_authority(authority)))
            }
            "hasAnyAuthority" => {
                Some(user.is_some_and(|u| args.iter().any(|auth| u.has_authority(auth))))
            }

            // Authentication state functions
            "isAuthenticated" => Some(user.is_some()),
            "isAnonymous" => Some(user.is_none()),
            "isRememberMe" => Some(user.is_some_and(|u| u.is_remember_me())),
            "isFullyAuthenticated" => Some(user.is_some_and(|u| u.is_fully_authenticated())),

            // Permission functions
            "permitAll" => Some(true),
            "denyAll" => Some(false),

            // Unknown function
            _ => None,
        }
    }
}
