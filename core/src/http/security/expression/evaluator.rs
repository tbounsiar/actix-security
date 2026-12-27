//! Expression evaluator.
//!
//! Evaluates a security expression AST against a user.

use std::sync::Arc;

use futures_util::future::BoxFuture;

use super::ast::{BinaryOp, ComparisonOp, Expression, Operand, UnaryOp};
use super::root::{expected_arguments, DefaultExpressionRoot, ExpressionRoot};
use super::ParseError;
use crate::http::security::{IpAddressError, PermissionError, User};

/// Error type for expression evaluation.
#[derive(Debug, Clone)]
pub enum EvaluationError {
    /// Unknown function in the expression
    UnknownFunction(String),
    /// A built-in function called with the wrong number of arguments.
    ///
    /// [`SecurityExpression::parse`](super::SecurityExpression::parse)
    /// already refuses such a call, so this one comes from an
    /// [`Expression`] built by hand.
    InvalidArguments(String),
    /// A function that needs [`ExpressionEvaluator::evaluate_async`]
    /// (`hasPermission`) was evaluated synchronously
    RequiresAsync(String),
    /// A permission check could not be decided: the permission evaluator
    /// failed or none is configured
    Permission(PermissionError),
    /// `hasIpAddress` got an invalid network, or the client address is
    /// unknown (no user, or no address recorded on it)
    IpAddress(IpAddressError),
    /// A property that does not exist, e.g. `principal.password`
    UnknownProperty(String),
    /// A property of the authentication was read without an authenticated
    /// user
    Unauthenticated(String),
}

impl std::fmt::Display for EvaluationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EvaluationError::UnknownFunction(name) => {
                write!(f, "unknown function: '{}'", name)
            }
            EvaluationError::InvalidArguments(name) => {
                write!(f, "wrong number of arguments for '{}'", name)
            }
            EvaluationError::RequiresAsync(name) => {
                write!(f, "'{}' must be evaluated with evaluate_async", name)
            }
            EvaluationError::Permission(err) => write!(f, "{}", err),
            EvaluationError::IpAddress(err) => write!(f, "{}", err),
            EvaluationError::UnknownProperty(name) => {
                write!(f, "unknown property: '{}'", name)
            }
            EvaluationError::Unauthenticated(name) => {
                write!(f, "'{}' needs an authenticated user", name)
            }
        }
    }
}

impl std::error::Error for EvaluationError {}

/// Name of the built-in permission function, answered by the user's
/// `PermissionEvaluator` in [`ExpressionEvaluator::evaluate_async`].
const HAS_PERMISSION: &str = "hasPermission";

/// Name of the built-in IP address function, answered from the client
/// address recorded on the user.
const HAS_IP_ADDRESS: &str = "hasIpAddress";

/// The value of a property of the current authentication.
///
/// `authentication.name` and `principal.username` are both the username, as
/// in Spring where the principal is the `UserDetails`.
fn property_value<'a>(path: &[String], user: Option<&'a User>) -> Result<&'a str, EvaluationError> {
    let name = path.join(".");
    match name.as_str() {
        "authentication.name" | "principal.username" => user
            .map(User::get_username)
            .ok_or(EvaluationError::Unauthenticated(name)),
        _ => Err(EvaluationError::UnknownProperty(name)),
    }
}

fn operand_value<'a>(
    operand: &'a Operand,
    user: Option<&'a User>,
) -> Result<&'a str, EvaluationError> {
    match operand {
        Operand::Literal(value) => Ok(value),
        Operand::Property(path) => property_value(path, user),
    }
}

/// Evaluates security expressions against a user.
///
/// # Spring Security Equivalent
/// `MethodSecurityExpressionHandler`
///
/// # Example
/// ```ignore
/// use actix_security_core::http::security::expression::{
///     ExpressionEvaluator, SecurityExpression, DefaultExpressionRoot
/// };
///
/// let evaluator = ExpressionEvaluator::new();
/// let expr = SecurityExpression::parse("hasRole('ADMIN')")?;
/// let result = evaluator.evaluate(expr.ast(), Some(&user))?;
/// ```
pub struct ExpressionEvaluator {
    root: Arc<dyn ExpressionRoot>,
}

impl ExpressionEvaluator {
    /// Creates a new evaluator with the default expression root.
    pub fn new() -> Self {
        ExpressionEvaluator {
            root: Arc::new(DefaultExpressionRoot::new()),
        }
    }

    /// Creates a new evaluator with a custom expression root.
    ///
    /// # Example
    /// ```ignore
    /// let custom_root = MyCustomExpressionRoot::new();
    /// let evaluator = ExpressionEvaluator::with_root(custom_root);
    /// ```
    pub fn with_root<R: ExpressionRoot + 'static>(root: R) -> Self {
        ExpressionEvaluator {
            root: Arc::new(root),
        }
    }

    /// Evaluates an expression against a user.
    ///
    /// # Arguments
    /// * `expr` - The expression AST to evaluate
    /// * `user` - The authenticated user, if any
    ///
    /// # Returns
    /// * `Ok(true)` - Access granted
    /// * `Ok(false)` - Access denied
    /// * `Err(EvaluationError)` - Evaluation failed (unknown function, etc.)
    pub fn evaluate(
        &self,
        expr: &Expression,
        user: Option<&User>,
    ) -> Result<bool, EvaluationError> {
        match expr {
            Expression::Boolean(value) => Ok(*value),

            Expression::Function { name, args } => {
                match self.root.evaluate_function(name, args, user) {
                    Some(result) => Ok(result),
                    None if expected_arguments(name, args.len()).is_some() => {
                        Err(EvaluationError::InvalidArguments(name.clone()))
                    }
                    // Permission checks await the evaluator: refuse (and so
                    // deny) rather than answer without asking it.
                    None if name == HAS_PERMISSION => {
                        Err(EvaluationError::RequiresAsync(name.clone()))
                    }
                    // An unknown address or a bad network is an error, not
                    // `false`, so that `not hasIpAddress(...)` cannot grant.
                    None if name == HAS_IP_ADDRESS => match (args.as_slice(), user) {
                        ([spec], Some(user)) => user
                            .check_ip_address(spec)
                            .map_err(EvaluationError::IpAddress),
                        ([_], None) => Err(EvaluationError::IpAddress(
                            IpAddressError::UnknownRemoteAddress,
                        )),
                        _ => Err(EvaluationError::InvalidArguments(name.clone())),
                    },
                    None => Err(EvaluationError::UnknownFunction(name.clone())),
                }
            }

            Expression::Binary { left, op, right } => {
                let left_result = self.evaluate(left, user)?;

                match op {
                    BinaryOp::And => {
                        // Short-circuit: if left is false, don't evaluate right
                        if !left_result {
                            return Ok(false);
                        }
                        self.evaluate(right, user)
                    }
                    BinaryOp::Or => {
                        // Short-circuit: if left is true, don't evaluate right
                        if left_result {
                            return Ok(true);
                        }
                        self.evaluate(right, user)
                    }
                }
            }

            Expression::Unary { op, expr } => {
                let result = self.evaluate(expr, user)?;
                match op {
                    UnaryOp::Not => Ok(!result),
                }
            }

            Expression::Comparison { left, op, right } => {
                let left = operand_value(left, user)?;
                let right = operand_value(right, user)?;
                Ok(match op {
                    ComparisonOp::Eq => left == right,
                    ComparisonOp::Ne => left != right,
                })
            }

            Expression::Group(inner) => self.evaluate(inner, user),
        }
    }

    /// Evaluates an expression that may call `hasPermission`.
    ///
    /// `hasPermission('target', 'permission')` and
    /// `hasPermission('targetId', 'TargetType', 'permission')` are answered by
    /// the [`PermissionEvaluator`](crate::http::security::PermissionEvaluator)
    /// attached to the user (see `SecurityTransform::permission_evaluator`);
    /// the target of the two-argument form is passed as a `String`. No user, an
    /// evaluator error, a missing evaluator or any other number of arguments
    /// is an error, which must be read as a
    /// denial of the whole expression. In this method `hasPermission` is always the
    /// built-in one, even if the expression root defines a function with that
    /// name; every other function goes to the root as in [`Self::evaluate`].
    ///
    /// # Returns
    /// * `Ok(true)` - Access granted
    /// * `Ok(false)` - Access denied
    /// * `Err(EvaluationError)` - Evaluation failed; treat it as a denial
    pub fn evaluate_async<'a>(
        &'a self,
        expr: &'a Expression,
        user: Option<&'a User>,
    ) -> BoxFuture<'a, Result<bool, EvaluationError>> {
        Box::pin(async move {
            match expr {
                Expression::Function { name, args } if name == HAS_PERMISSION => {
                    // An evaluator error (or no evaluator) aborts the whole
                    // expression instead of reading as `false`, so that
                    // `not hasPermission(...)` cannot turn it into a grant.
                    let result = match (args.as_slice(), user) {
                        ([target, permission], Some(user)) => {
                            user.check_permission(target, permission).await
                        }
                        ([target_id, target_type, permission], Some(user)) => {
                            user.check_permission_by_id(target_id, target_type, permission)
                                .await
                        }
                        // No user means no evaluator to ask: an error, so
                        // that `not hasPermission(...)` cannot grant.
                        ([_, _] | [_, _, _], None) => Err(PermissionError::anonymous()),
                        _ => return Err(EvaluationError::InvalidArguments(name.clone())),
                    };
                    result.map_err(EvaluationError::Permission)
                }

                Expression::Boolean(_)
                | Expression::Function { .. }
                | Expression::Comparison { .. } => self.evaluate(expr, user),

                Expression::Binary { left, op, right } => {
                    let left_result = self.evaluate_async(left, user).await?;
                    match op {
                        BinaryOp::And if !left_result => Ok(false),
                        BinaryOp::Or if left_result => Ok(true),
                        _ => self.evaluate_async(right, user).await,
                    }
                }

                Expression::Unary { op, expr } => {
                    let result = self.evaluate_async(expr, user).await?;
                    match op {
                        UnaryOp::Not => Ok(!result),
                    }
                }

                Expression::Group(inner) => self.evaluate_async(inner, user).await,
            }
        })
    }

    /// Parses and evaluates an expression string.
    ///
    /// Convenience method that combines parsing and evaluation.
    ///
    /// # Arguments
    /// * `expr` - The expression string
    /// * `user` - The authenticated user, if any
    ///
    /// # Returns
    /// * `Ok(true)` - Access granted
    /// * `Ok(false)` - Access denied
    /// * `Err` - Parse or evaluation error
    pub fn evaluate_str(&self, expr: &str, user: Option<&User>) -> Result<bool, ExpressionError> {
        let parsed = super::SecurityExpression::parse(expr)?;
        self.evaluate(parsed.ast(), user)
            .map_err(ExpressionError::Evaluation)
    }
}

impl Default for ExpressionEvaluator {
    fn default() -> Self {
        Self::new()
    }
}

impl Clone for ExpressionEvaluator {
    fn clone(&self) -> Self {
        ExpressionEvaluator {
            root: Arc::clone(&self.root),
        }
    }
}

/// Combined error type for parsing and evaluation.
#[derive(Debug)]
pub enum ExpressionError {
    /// Parse error
    Parse(ParseError),
    /// Evaluation error
    Evaluation(EvaluationError),
}

impl std::fmt::Display for ExpressionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ExpressionError::Parse(e) => write!(f, "parse error: {}", e),
            ExpressionError::Evaluation(e) => write!(f, "evaluation error: {}", e),
        }
    }
}

impl std::error::Error for ExpressionError {}

impl From<ParseError> for ExpressionError {
    fn from(err: ParseError) -> Self {
        ExpressionError::Parse(err)
    }
}

impl From<EvaluationError> for ExpressionError {
    fn from(err: EvaluationError) -> Self {
        ExpressionError::Evaluation(err)
    }
}
