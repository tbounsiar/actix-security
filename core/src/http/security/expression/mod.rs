//! Security Expression Language (SpEL-like) for authorization.
//!
//! # Spring Security Equivalent
//! `org.springframework.security.access.expression`
//!
//! # Overview
//! This module provides a Spring Security-like expression language for
//! defining complex authorization rules.
//!
//! # Supported Expressions
//!
//! ## Built-in Functions
//! - `hasRole('ROLE')` - Check if user has the specified role
//! - `hasAnyRole('ROLE1', 'ROLE2')` - Check if user has any of the roles
//! - `hasAuthority('AUTH')` - Check if user has the specified authority
//! - `hasAnyAuthority('AUTH1', 'AUTH2')` - Check if user has any authority
//! - `isAuthenticated()` - Check if user is authenticated
//! - `isAnonymous()` - Check if there is no authenticated user
//! - `isFullyAuthenticated()` - Check if user is authenticated, not from a
//!   remember-me cookie
//! - `isRememberMe()` - Check if user was authenticated from a remember-me
//!   cookie
//! - `hasIpAddress('10.0.0.0/8')` - Check if the client address is in an IPv4
//!   or IPv6 network (see [`super::ip_address`]); an unknown address is an
//!   error, so the expression is denied even under `not`
//! - `permitAll()` - Always returns true
//! - `denyAll()` - Always returns false
//! - `hasPermission('target', 'perm')` / `hasPermission('id', 'Type', 'perm')` -
//!   Asks the user's [`PermissionEvaluator`](super::PermissionEvaluator); only
//!   with [`ExpressionEvaluator::evaluate_async`] (see [`super::permission`])
//!
//! A call with another number of arguments does not parse.
//!
//! ## Principal
//! - `authentication.name` / `principal.username` - The username, compared
//!   with `==` or `!=` to a quoted string, e.g.
//!   `authentication.name == 'alice'`. Without a user the comparison is an
//!   error. In `#[pre_authorize]` the other side can also be a handler
//!   parameter (`#username`, `#post.owner`).
//!
//! ## Operators
//! - `AND` / `and` / `&&` - Logical AND
//! - `OR` / `or` / `||` - Logical OR
//! - `NOT` / `not` / `!` - Logical NOT
//! - `(` `)` - Grouping
//!
//! An expression parsed at run time holds at most 128 operators and opening
//! parentheses, those of function calls left out. A longer one does not parse
//! ([`ParseError::TooComplex`]). An [`Expression`] built by hand has no limit:
//! one nested too deep overflows the stack when it is evaluated or dropped.
//!
//! # Examples
//! ```ignore
//! use actix_security_core::http::security::expression::SecurityExpression;
//!
//! let expr = SecurityExpression::parse("hasRole('ADMIN') OR hasAuthority('users:write')")?;
//! let result = expr.evaluate(&user);
//! ```
//!
//! # Extensibility
//! Custom expressions can be added by implementing the `ExpressionRoot` trait:
//!
//! ```ignore
//! use actix_security_core::http::security::expression::{ExpressionRoot, DefaultExpressionRoot};
//! use actix_security_core::http::security::User;
//!
//! struct CustomExpressionRoot {
//!     default: DefaultExpressionRoot,
//! }
//!
//! impl ExpressionRoot for CustomExpressionRoot {
//!     fn evaluate_function(&self, name: &str, args: &[String], user: Option<&User>) -> Option<bool> {
//!         match name {
//!             "isAdmin" => Some(user.map_or(false, |u| u.has_role("ADMIN"))),
//!             _ => self.default.evaluate_function(name, args, user),
//!         }
//!     }
//! }
//! ```

mod ast;
mod evaluator;
mod parser;
mod root;

pub use ast::{BinaryOp, ComparisonOp, Expression, Operand, UnaryOp};
pub use evaluator::{EvaluationError, ExpressionError, ExpressionEvaluator};
pub use parser::{ParseError, SecurityExpression};
pub use root::{DefaultExpressionRoot, ExpressionRoot};

#[cfg(test)]
mod tests;
