//! Unit tests for the expression module.

use super::*;
use crate::http::security::User;

// =============================================================================
// Parser Tests
// =============================================================================

#[test]
fn test_parse_simple_function() {
    let expr = SecurityExpression::parse("hasRole('ADMIN')").unwrap();
    match expr.ast() {
        Expression::Function { name, args } => {
            assert_eq!(name, "hasRole");
            assert_eq!(args, &["ADMIN"]);
        }
        _ => panic!("Expected function expression"),
    }
}

#[test]
fn test_parse_function_with_multiple_args() {
    let expr = SecurityExpression::parse("hasAnyRole('ADMIN', 'USER', 'MANAGER')").unwrap();
    match expr.ast() {
        Expression::Function { name, args } => {
            assert_eq!(name, "hasAnyRole");
            assert_eq!(args, &["ADMIN", "USER", "MANAGER"]);
        }
        _ => panic!("Expected function expression"),
    }
}

#[test]
fn test_parse_function_no_args() {
    let expr = SecurityExpression::parse("isAuthenticated()").unwrap();
    match expr.ast() {
        Expression::Function { name, args } => {
            assert_eq!(name, "isAuthenticated");
            assert!(args.is_empty());
        }
        _ => panic!("Expected function expression"),
    }
}

#[test]
fn test_parse_and_expression() {
    let expr = SecurityExpression::parse("hasRole('ADMIN') AND hasAuthority('write')").unwrap();
    match expr.ast() {
        Expression::Binary { left, op, right } => {
            assert_eq!(*op, BinaryOp::And);
            assert!(
                matches!(left.as_ref(), Expression::Function { name, .. } if name == "hasRole")
            );
            assert!(
                matches!(right.as_ref(), Expression::Function { name, .. } if name == "hasAuthority")
            );
        }
        _ => panic!("Expected binary expression"),
    }
}

#[test]
fn test_parse_or_expression() {
    let expr = SecurityExpression::parse("hasRole('ADMIN') OR hasRole('MANAGER')").unwrap();
    match expr.ast() {
        Expression::Binary { left, op, right } => {
            assert_eq!(*op, BinaryOp::Or);
            assert!(matches!(left.as_ref(), Expression::Function { .. }));
            assert!(matches!(right.as_ref(), Expression::Function { .. }));
        }
        _ => panic!("Expected binary expression"),
    }
}

#[test]
fn test_parse_not_expression() {
    let expr = SecurityExpression::parse("NOT hasRole('GUEST')").unwrap();
    match expr.ast() {
        Expression::Unary { op, expr } => {
            assert_eq!(*op, UnaryOp::Not);
            assert!(
                matches!(expr.as_ref(), Expression::Function { name, .. } if name == "hasRole")
            );
        }
        _ => panic!("Expected unary expression"),
    }
}

#[test]
fn test_parse_grouped_expression() {
    let expr =
        SecurityExpression::parse("(hasRole('ADMIN') OR hasRole('USER')) AND isAuthenticated()")
            .unwrap();
    match expr.ast() {
        Expression::Binary { left, op, right } => {
            assert_eq!(*op, BinaryOp::And);
            assert!(matches!(left.as_ref(), Expression::Group(_)));
            assert!(
                matches!(right.as_ref(), Expression::Function { name, .. } if name == "isAuthenticated")
            );
        }
        _ => panic!("Expected binary expression"),
    }
}

#[test]
fn test_parse_complex_expression() {
    let expr = SecurityExpression::parse(
        "hasRole('ADMIN') OR (hasRole('USER') AND hasAuthority('users:write'))",
    )
    .unwrap();

    // Should parse as: ADMIN OR (USER AND write)
    match expr.ast() {
        Expression::Binary { op, .. } => {
            assert_eq!(*op, BinaryOp::Or);
        }
        _ => panic!("Expected OR at top level"),
    }
}

#[test]
fn test_parse_operator_precedence() {
    // AND has higher precedence than OR
    // "A OR B AND C" should parse as "A OR (B AND C)"
    let expr = SecurityExpression::parse("hasRole('A') OR hasRole('B') AND hasRole('C')").unwrap();

    match expr.ast() {
        Expression::Binary { left, op, right } => {
            assert_eq!(*op, BinaryOp::Or);
            // Left should be just hasRole('A')
            assert!(
                matches!(left.as_ref(), Expression::Function { name, .. } if name == "hasRole")
            );
            // Right should be (B AND C)
            assert!(matches!(
                right.as_ref(),
                Expression::Binary {
                    op: BinaryOp::And,
                    ..
                }
            ));
        }
        _ => panic!("Expected OR at top level"),
    }
}

#[test]
fn test_parse_symbol_operators() {
    // Test && and || operators
    let expr = SecurityExpression::parse("hasRole('ADMIN') && hasRole('USER')").unwrap();
    assert!(matches!(
        expr.ast(),
        Expression::Binary {
            op: BinaryOp::And,
            ..
        }
    ));

    let expr = SecurityExpression::parse("hasRole('ADMIN') || hasRole('USER')").unwrap();
    assert!(matches!(
        expr.ast(),
        Expression::Binary {
            op: BinaryOp::Or,
            ..
        }
    ));
}

#[test]
fn test_parse_not_symbol() {
    let expr = SecurityExpression::parse("!hasRole('GUEST')").unwrap();
    assert!(matches!(
        expr.ast(),
        Expression::Unary {
            op: UnaryOp::Not,
            ..
        }
    ));
}

#[test]
fn test_parse_boolean_literals() {
    let expr = SecurityExpression::parse("true").unwrap();
    assert!(matches!(expr.ast(), Expression::Boolean(true)));

    let expr = SecurityExpression::parse("false").unwrap();
    assert!(matches!(expr.ast(), Expression::Boolean(false)));
}

#[test]
fn test_parse_double_quoted_strings() {
    let expr = SecurityExpression::parse("hasRole(\"ADMIN\")").unwrap();
    match expr.ast() {
        Expression::Function { args, .. } => {
            assert_eq!(args, &["ADMIN"]);
        }
        _ => panic!("Expected function"),
    }
}

#[test]
fn test_parse_error_unclosed_paren() {
    let result = SecurityExpression::parse("hasRole('ADMIN'");
    assert!(matches!(result, Err(ParseError::UnclosedParen)));
}

#[test]
fn test_parse_error_unclosed_string() {
    let result = SecurityExpression::parse("hasRole('ADMIN)");
    assert!(matches!(result, Err(ParseError::UnclosedString)));
}

#[test]
fn test_parse_error_empty_expression() {
    let result = SecurityExpression::parse("");
    assert!(matches!(result, Err(ParseError::EmptyExpression)));
}

/// The deepest and longest texts that hold `operators` of the counted tokens.
fn nested_and_chained(operators: usize) -> [String; 4] {
    [
        format!("{}permitAll()", "NOT ".repeat(operators)),
        format!(
            "{}permitAll(){}",
            "(".repeat(operators),
            ")".repeat(operators)
        ),
        vec!["permitAll()"; operators + 1].join(" AND "),
        vec!["denyAll()"; operators + 1].join(" OR "),
    ]
}

#[actix_web::test]
async fn test_largest_expressions_parse_and_evaluate() {
    let evaluator = ExpressionEvaluator::new();
    // `NOT` is there an even number of times.
    for (text, expected) in nested_and_chained(parser::MAX_OPERATORS)
        .iter()
        .zip([true, true, true, false])
    {
        let expr = SecurityExpression::parse(text).unwrap();
        assert_eq!(evaluator.evaluate(expr.ast(), None).unwrap(), expected);
        assert_eq!(
            evaluator.evaluate_async(expr.ast(), None).await.unwrap(),
            expected
        );
    }
}

#[test]
fn test_parse_error_one_operator_too_many() {
    for text in nested_and_chained(parser::MAX_OPERATORS + 1) {
        assert!(matches!(
            SecurityExpression::parse(&text),
            Err(ParseError::TooComplex)
        ));
    }
}

// Each of these overflowed the stack, in the parser or in the evaluator,
// before the limit: the test process would stop instead of failing.
#[test]
fn test_parse_error_instead_of_a_stack_overflow() {
    const DEPTH: usize = 100_000;
    let unclosed_groups = "(".repeat(DEPTH);

    for text in nested_and_chained(DEPTH)
        .into_iter()
        .chain([unclosed_groups])
    {
        assert!(matches!(
            SecurityExpression::parse(&text),
            Err(ParseError::TooComplex)
        ));
        assert!(matches!(
            ExpressionEvaluator::new().evaluate_str(&text, None),
            Err(ExpressionError::Parse(ParseError::TooComplex))
        ));
    }
}

// =============================================================================
// Evaluator Tests
// =============================================================================

fn create_admin_user() -> User {
    User::new("admin".to_string(), "password".to_string())
        .roles(&["ADMIN".to_string(), "USER".to_string()])
        .authorities(&["users:read".to_string(), "users:write".to_string()])
}

fn create_user() -> User {
    User::new("user".to_string(), "password".to_string())
        .roles(&["USER".to_string()])
        .authorities(&["users:read".to_string()])
}

fn create_guest() -> User {
    User::new("guest".to_string(), "password".to_string()).roles(&["GUEST".to_string()])
}

#[test]
fn test_evaluate_has_role_success() {
    let evaluator = ExpressionEvaluator::new();
    let user = create_admin_user();

    let result = evaluator
        .evaluate_str("hasRole('ADMIN')", Some(&user))
        .unwrap();
    assert!(result);
}

#[test]
fn test_evaluate_has_role_with_hierarchy() {
    let evaluator = ExpressionEvaluator::new();
    let hierarchy =
        crate::http::security::RoleHierarchy::from_hierarchy("ADMIN > STAFF > USER").unwrap();
    let staff = User::new("staff".to_string(), "password".to_string())
        .roles(&["STAFF".to_string()])
        .with_role_hierarchy(&hierarchy);

    for (expr, expected) in [
        ("hasRole('USER')", true),
        ("hasRole('STAFF')", true),
        ("hasRole('ADMIN')", false),
        ("hasAnyRole('ADMIN', 'USER')", true),
        ("hasAnyRole('ADMIN', 'GUEST')", false),
        ("hasAuthority('USER')", false),
    ] {
        assert_eq!(
            evaluator.evaluate_str(expr, Some(&staff)).unwrap(),
            expected,
            "{expr}"
        );
    }
}

#[test]
fn test_evaluate_has_role_failure() {
    let evaluator = ExpressionEvaluator::new();
    let user = create_user();

    let result = evaluator
        .evaluate_str("hasRole('ADMIN')", Some(&user))
        .unwrap();
    assert!(!result);
}

#[test]
fn test_evaluate_has_any_role_success() {
    let evaluator = ExpressionEvaluator::new();
    let user = create_user();

    let result = evaluator
        .evaluate_str("hasAnyRole('ADMIN', 'USER')", Some(&user))
        .unwrap();
    assert!(result);
}

#[test]
fn test_evaluate_has_any_role_failure() {
    let evaluator = ExpressionEvaluator::new();
    let user = create_guest();

    let result = evaluator
        .evaluate_str("hasAnyRole('ADMIN', 'USER')", Some(&user))
        .unwrap();
    assert!(!result);
}

#[test]
fn test_evaluate_has_authority_success() {
    let evaluator = ExpressionEvaluator::new();
    let user = create_admin_user();

    let result = evaluator
        .evaluate_str("hasAuthority('users:write')", Some(&user))
        .unwrap();
    assert!(result);
}

#[test]
fn test_evaluate_has_authority_failure() {
    let evaluator = ExpressionEvaluator::new();
    let user = create_user();

    let result = evaluator
        .evaluate_str("hasAuthority('users:write')", Some(&user))
        .unwrap();
    assert!(!result);
}

#[test]
fn test_evaluate_is_authenticated() {
    let evaluator = ExpressionEvaluator::new();
    let user = create_user();

    let result = evaluator
        .evaluate_str("isAuthenticated()", Some(&user))
        .unwrap();
    assert!(result);

    let result = evaluator.evaluate_str("isAuthenticated()", None).unwrap();
    assert!(!result);
}

#[test]
fn test_evaluate_is_anonymous() {
    let evaluator = ExpressionEvaluator::new();
    let user = create_user();

    let result = evaluator
        .evaluate_str("isAnonymous()", Some(&user))
        .unwrap();
    assert!(!result);

    let result = evaluator.evaluate_str("isAnonymous()", None).unwrap();
    assert!(result);
}

#[test]
fn test_evaluate_permit_all() {
    let evaluator = ExpressionEvaluator::new();

    let result = evaluator.evaluate_str("permitAll()", None).unwrap();
    assert!(result);
}

#[test]
fn test_evaluate_deny_all() {
    let evaluator = ExpressionEvaluator::new();
    let user = create_admin_user();

    let result = evaluator.evaluate_str("denyAll()", Some(&user)).unwrap();
    assert!(!result);
}

#[test]
fn test_evaluate_and_expression() {
    let evaluator = ExpressionEvaluator::new();
    let admin = create_admin_user();
    let user = create_user();

    // Admin has both ADMIN role and write authority
    let result = evaluator
        .evaluate_str(
            "hasRole('ADMIN') AND hasAuthority('users:write')",
            Some(&admin),
        )
        .unwrap();
    assert!(result);

    // User has USER role but not write authority
    let result = evaluator
        .evaluate_str(
            "hasRole('USER') AND hasAuthority('users:write')",
            Some(&user),
        )
        .unwrap();
    assert!(!result);
}

#[test]
fn test_evaluate_or_expression() {
    let evaluator = ExpressionEvaluator::new();
    let user = create_user();

    // User doesn't have ADMIN but has users:read
    let result = evaluator
        .evaluate_str(
            "hasRole('ADMIN') OR hasAuthority('users:read')",
            Some(&user),
        )
        .unwrap();
    assert!(result);
}

#[test]
fn test_evaluate_not_expression() {
    let evaluator = ExpressionEvaluator::new();
    let user = create_user();

    // User is not ADMIN
    let result = evaluator
        .evaluate_str("NOT hasRole('ADMIN')", Some(&user))
        .unwrap();
    assert!(result);

    // User is USER
    let result = evaluator
        .evaluate_str("NOT hasRole('USER')", Some(&user))
        .unwrap();
    assert!(!result);
}

#[test]
fn test_evaluate_complex_expression() {
    let evaluator = ExpressionEvaluator::new();
    let admin = create_admin_user();
    let user = create_user();

    // (ADMIN OR USER) AND authenticated
    let expr = "(hasRole('ADMIN') OR hasRole('USER')) AND isAuthenticated()";

    let result = evaluator.evaluate_str(expr, Some(&admin)).unwrap();
    assert!(result);

    let result = evaluator.evaluate_str(expr, Some(&user)).unwrap();
    assert!(result);

    let result = evaluator.evaluate_str(expr, None).unwrap();
    assert!(!result);
}

#[test]
fn test_evaluate_spring_like_expression() {
    let evaluator = ExpressionEvaluator::new();
    let admin = create_admin_user();
    let user = create_user();

    // Spring-like: hasRole('ADMIN') or hasAuthority('users:write')
    let expr = "hasRole('ADMIN') or hasAuthority('users:write')";

    let result = evaluator.evaluate_str(expr, Some(&admin)).unwrap();
    assert!(result); // Admin has both

    let result = evaluator.evaluate_str(expr, Some(&user)).unwrap();
    assert!(!result); // User has neither ADMIN nor write
}

#[test]
fn test_evaluate_unknown_function_error() {
    let evaluator = ExpressionEvaluator::new();
    let user = create_user();

    let result = evaluator.evaluate_str("unknownFunction()", Some(&user));
    assert!(result.is_err());
}

#[test]
fn test_evaluate_boolean_literals() {
    let evaluator = ExpressionEvaluator::new();

    let result = evaluator.evaluate_str("true", None).unwrap();
    assert!(result);

    let result = evaluator.evaluate_str("false", None).unwrap();
    assert!(!result);
}

#[test]
fn test_evaluate_short_circuit_and() {
    let evaluator = ExpressionEvaluator::new();

    // false AND <anything> should short-circuit to false
    // even if the right side would error
    let result = evaluator
        .evaluate_str("false AND unknownFunction()", None)
        .unwrap();
    assert!(!result);
}

#[test]
fn test_evaluate_short_circuit_or() {
    let evaluator = ExpressionEvaluator::new();

    // true OR <anything> should short-circuit to true
    // even if the right side would error
    let result = evaluator
        .evaluate_str("true OR unknownFunction()", None)
        .unwrap();
    assert!(result);
}

// =============================================================================
// Argument Count Tests
// =============================================================================

mod argument_count {
    use super::*;

    /// Every built-in function with argument counts it does not take.
    const WRONG_CALLS: [(&str, &[&str]); 18] = [
        ("hasRole", &[]),
        ("hasRole", &["BANNED", "SUSPENDED"]),
        ("hasAuthority", &[]),
        ("hasAuthority", &["read", "write"]),
        ("hasAnyRole", &[]),
        ("hasAnyAuthority", &[]),
        ("isAuthenticated", &["x"]),
        ("isAnonymous", &["x"]),
        ("isRememberMe", &["x"]),
        ("isFullyAuthenticated", &["x"]),
        ("permitAll", &["x"]),
        ("denyAll", &["x"]),
        ("hasIpAddress", &[]),
        ("hasIpAddress", &["10.0.0.0/8", "::1"]),
        ("hasPermission", &[]),
        ("hasPermission", &["read"]),
        ("hasPermission", &["1", "Post", "read", "x"]),
        ("hasRole", &["", ""]),
    ];

    #[test]
    fn wrong_count_does_not_parse() {
        for (name, args) in WRONG_CALLS {
            let quoted: Vec<String> = args.iter().map(|arg| format!("'{arg}'")).collect();
            let call = format!("{name}({})", quoted.join(", "));
            for expr in [
                call.clone(),
                format!("not {call}"),
                // Not evaluated, refused all the same.
                format!("permitAll() or {call}"),
            ] {
                match SecurityExpression::parse(&expr) {
                    Err(ParseError::InvalidArguments {
                        function, found, ..
                    }) => {
                        assert_eq!((function.as_str(), found), (name, args.len()), "{expr}");
                    }
                    other => panic!("{expr}: {other:?}"),
                }
            }
        }
        assert_eq!(
            SecurityExpression::parse("not hasRole('BANNED', 'SUSPENDED')")
                .unwrap_err()
                .to_string(),
            "wrong number of arguments for 'hasRole': expected exactly one, found 2"
        );
    }

    /// An expression built by hand has not been through the parser.
    #[test]
    fn wrong_count_is_never_a_decision() {
        let suspended =
            User::new("mallory".to_string(), "".to_string()).roles(&["SUSPENDED".into()]);
        let custom_root = CustomExpressionRoot::new(vec![]);
        for evaluator in [
            ExpressionEvaluator::new(),
            ExpressionEvaluator::with_root(custom_root),
        ] {
            for (name, args) in WRONG_CALLS {
                let args = args.iter().map(|arg| arg.to_string()).collect();
                let call = Expression::function(name, args);
                for expr in [call.clone(), Expression::not(call)] {
                    for user in [Some(&suspended), None] {
                        assert!(
                            matches!(
                                evaluator.evaluate(&expr, user),
                                Err(EvaluationError::InvalidArguments(_))
                            ),
                            "{expr:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn accepted_counts_still_parse() {
        for expr in [
            "hasRole('A')",
            "hasAnyRole('A')",
            "hasAnyRole('A', 'B', 'C')",
            "hasAuthority('a')",
            "hasAnyAuthority('a')",
            "hasAnyAuthority('a', 'b')",
            "isAuthenticated() and isAnonymous() and isRememberMe()",
            "isFullyAuthenticated() or permitAll() or denyAll()",
            "hasIpAddress('::1')",
            "hasPermission('1', 'read')",
            "hasPermission('1', 'Post', 'read')",
        ] {
            assert!(SecurityExpression::parse(expr).is_ok(), "{expr}");
        }
    }

    /// Records what it is given.
    struct EchoRoot(std::sync::Mutex<Vec<Vec<String>>>);

    impl ExpressionRoot for EchoRoot {
        fn evaluate_function(&self, _: &str, args: &[String], _: Option<&User>) -> Option<bool> {
            self.0.lock().unwrap().push(args.to_vec());
            Some(true)
        }
    }

    #[test]
    fn functions_of_a_custom_root_get_their_arguments_untouched() {
        let root = std::sync::Arc::new(EchoRoot(Default::default()));
        struct Shared(std::sync::Arc<EchoRoot>);
        impl ExpressionRoot for Shared {
            fn evaluate_function(
                &self,
                name: &str,
                args: &[String],
                user: Option<&User>,
            ) -> Option<bool> {
                self.0.evaluate_function(name, args, user)
            }
        }

        let evaluator = ExpressionEvaluator::with_root(Shared(root.clone()));
        for expr in ["inGroup()", "inGroup('a')", "inGroup('a', 'b', 'c')"] {
            assert!(evaluator.evaluate_str(expr, None).unwrap(), "{expr}");
        }
        assert_eq!(
            *root.0.lock().unwrap(),
            [vec![], vec!["a"], vec!["a", "b", "c"]]
        );
    }
}

// =============================================================================
// Custom Expression Root Tests
// =============================================================================

struct CustomExpressionRoot {
    default: DefaultExpressionRoot,
    premium_users: Vec<String>,
}

impl CustomExpressionRoot {
    fn new(premium_users: Vec<String>) -> Self {
        CustomExpressionRoot {
            default: DefaultExpressionRoot::new(),
            premium_users,
        }
    }
}

impl ExpressionRoot for CustomExpressionRoot {
    fn evaluate_function(&self, name: &str, args: &[String], user: Option<&User>) -> Option<bool> {
        match name {
            // Custom function: isPremium()
            "isPremium" => {
                let username = user.map(|u| u.get_username())?;
                Some(self.premium_users.contains(&username.to_string()))
            }
            // Custom function: hasMinRoles(count)
            "hasMinRoles" => {
                let count: usize = args.first()?.parse().ok()?;
                Some(user.is_some_and(|u| u.get_roles().len() >= count))
            }
            // Delegate to default
            _ => self.default.evaluate_function(name, args, user),
        }
    }
}

#[test]
fn test_custom_expression_root() {
    let root = CustomExpressionRoot::new(vec!["admin".to_string()]);
    let evaluator = ExpressionEvaluator::with_root(root);

    let admin = create_admin_user();
    let user = create_user();

    // Test custom isPremium function
    let result = evaluator.evaluate_str("isPremium()", Some(&admin)).unwrap();
    assert!(result);

    let result = evaluator.evaluate_str("isPremium()", Some(&user)).unwrap();
    assert!(!result);
}

#[test]
fn test_custom_expression_with_args() {
    let root = CustomExpressionRoot::new(vec![]);
    let evaluator = ExpressionEvaluator::with_root(root);

    let admin = create_admin_user(); // Has 2 roles: ADMIN, USER
    let user = create_user(); // Has 1 role: USER

    let result = evaluator
        .evaluate_str("hasMinRoles('2')", Some(&admin))
        .unwrap();
    assert!(result);

    let result = evaluator
        .evaluate_str("hasMinRoles('2')", Some(&user))
        .unwrap();
    assert!(!result);
}

#[test]
fn test_custom_expression_combined_with_builtin() {
    let root = CustomExpressionRoot::new(vec!["admin".to_string()]);
    let evaluator = ExpressionEvaluator::with_root(root);

    let admin = create_admin_user();

    // Combine custom and built-in functions
    let result = evaluator
        .evaluate_str("isPremium() AND hasRole('ADMIN')", Some(&admin))
        .unwrap();
    assert!(result);
}

// =============================================================================
// hasPermission (evaluate_async)
// =============================================================================

mod has_permission {
    use std::any::Any;
    use std::sync::Arc;

    use futures_util::future::BoxFuture;

    use super::super::*;
    use crate::http::security::{
        DenyAllPermissionEvaluator, PermissionError, PermissionEvaluator, User,
    };

    /// Grants `read` on `Post` 1 and on the literal target `"public"` to
    /// `alice`; fails on `Post` 500.
    struct PostEvaluator;

    impl PermissionEvaluator for PostEvaluator {
        fn has_permission<'a>(
            &'a self,
            user: &'a User,
            target: &'a (dyn Any + Send + Sync),
            permission: &'a str,
        ) -> BoxFuture<'a, Result<bool, PermissionError>> {
            Box::pin(async move {
                let Some(name) = target.downcast_ref::<String>() else {
                    return Ok(false);
                };
                Ok(name == "public" && permission == "read" && user.get_username() == "alice")
            })
        }

        fn has_permission_by_id<'a>(
            &'a self,
            user: &'a User,
            target_id: &'a str,
            target_type: &'a str,
            permission: &'a str,
        ) -> BoxFuture<'a, Result<bool, PermissionError>> {
            Box::pin(async move {
                match (target_type, target_id) {
                    ("Post", "1") => Ok(permission == "read" && user.get_username() == "alice"),
                    ("Post", "500") => Err(PermissionError::new("storage unavailable")),
                    _ => Ok(false),
                }
            })
        }
    }

    fn user(name: &str) -> User {
        User::new(name.into(), "".into())
            .roles(&["USER".into()])
            .with_permission_evaluator(Arc::new(PostEvaluator))
    }

    async fn eval(expr: &str, user: Option<&User>) -> Result<bool, EvaluationError> {
        let parsed = SecurityExpression::parse(expr).expect("expression parses");
        ExpressionEvaluator::new()
            .evaluate_async(parsed.ast(), user)
            .await
    }

    #[test]
    fn parses_both_forms() {
        let expr = SecurityExpression::parse("hasPermission('1', 'Post', 'read')").unwrap();
        assert_eq!(
            expr.ast(),
            &Expression::function(
                "hasPermission",
                vec!["1".into(), "Post".into(), "read".into()]
            )
        );
        assert!(SecurityExpression::parse("hasPermission('public', 'read')").is_ok());
    }

    #[actix_web::test]
    async fn owner_granted_other_user_denied() {
        let alice = user("alice");
        let bob = user("bob");
        assert!(eval("hasPermission('1', 'Post', 'read')", Some(&alice))
            .await
            .unwrap());
        assert!(!eval("hasPermission('1', 'Post', 'read')", Some(&bob))
            .await
            .unwrap());
        assert!(eval("hasPermission('public', 'read')", Some(&alice))
            .await
            .unwrap());
        assert!(!eval("hasPermission('public', 'read')", Some(&bob))
            .await
            .unwrap());
    }

    #[actix_web::test]
    async fn unknown_target_denied() {
        let alice = user("alice");
        assert!(!eval("hasPermission('2', 'Post', 'read')", Some(&alice))
            .await
            .unwrap());
        assert!(!eval("hasPermission('1', 'Comment', 'read')", Some(&alice))
            .await
            .unwrap());
        assert!(!eval("hasPermission('private', 'read')", Some(&alice))
            .await
            .unwrap());
    }

    #[actix_web::test]
    async fn anonymous_denied_even_when_negated() {
        for expr in [
            "hasPermission('1', 'Post', 'read')",
            "NOT hasPermission('1', 'Post', 'read')",
            "NOT hasPermission('public', 'read')",
        ] {
            assert!(
                matches!(eval(expr, None).await, Err(EvaluationError::Permission(_))),
                "{expr}"
            );
        }
    }

    #[actix_web::test]
    async fn evaluator_error_fails_even_when_negated() {
        let alice = user("alice");
        let err = eval("hasPermission('500', 'Post', 'read')", Some(&alice))
            .await
            .unwrap_err();
        assert!(matches!(err, EvaluationError::Permission(_)));
        assert!(
            eval("NOT hasPermission('500', 'Post', 'read')", Some(&alice))
                .await
                .is_err()
        );
        assert!(eval(
            "hasRole('USER') AND !hasPermission('500', 'Post', 'read')",
            Some(&alice)
        )
        .await
        .is_err());
    }

    #[actix_web::test]
    async fn no_evaluator_fails_even_when_negated() {
        let plain = User::new("alice".into(), "".into());
        assert!(matches!(
            eval("hasPermission('1', 'Post', 'read')", Some(&plain)).await,
            Err(EvaluationError::Permission(_))
        ));
        assert!(eval("NOT hasPermission('1', 'Post', 'read')", Some(&plain))
            .await
            .is_err());
    }

    #[actix_web::test]
    async fn deny_all_evaluator_is_a_plain_denial() {
        let alice = User::new("alice".into(), "".into())
            .with_permission_evaluator(Arc::new(DenyAllPermissionEvaluator));
        assert!(!eval("hasPermission('1', 'Post', 'read')", Some(&alice))
            .await
            .unwrap());
        assert!(eval("NOT hasPermission('1', 'Post', 'read')", Some(&alice))
            .await
            .unwrap());
    }

    #[actix_web::test]
    async fn wrong_arity_is_an_error() {
        let alice = user("alice");
        for args in [&[][..], &["read"], &["1", "Post", "read", "extra"]] {
            let args = args.iter().map(|arg| arg.to_string()).collect();
            let expr = Expression::not(Expression::function("hasPermission", args));
            let evaluator = ExpressionEvaluator::new();
            assert!(
                matches!(
                    evaluator.evaluate_async(&expr, Some(&alice)).await,
                    Err(EvaluationError::InvalidArguments(_))
                ),
                "{expr:?}"
            );
            assert!(
                matches!(
                    evaluator.evaluate(&expr, Some(&alice)),
                    Err(EvaluationError::InvalidArguments(_))
                ),
                "{expr:?}"
            );
        }
    }

    #[actix_web::test]
    async fn combines_with_other_functions_and_short_circuits() {
        let bob = user("bob");
        // OR short-circuits before the failing check.
        assert!(eval(
            "hasRole('USER') OR hasPermission('500', 'Post', 'read')",
            Some(&bob)
        )
        .await
        .unwrap());
        // AND short-circuits before the failing check.
        assert!(!eval(
            "hasRole('ADMIN') AND hasPermission('500', 'Post', 'read')",
            Some(&bob)
        )
        .await
        .unwrap());
        assert!(!eval(
            "hasRole('USER') AND hasPermission('1', 'Post', 'read')",
            Some(&bob)
        )
        .await
        .unwrap());
    }

    #[test]
    fn sync_evaluate_refuses_has_permission() {
        let alice = user("alice");
        let parsed = SecurityExpression::parse("hasPermission('1', 'Post', 'read')").unwrap();
        assert!(matches!(
            ExpressionEvaluator::new().evaluate(parsed.ast(), Some(&alice)),
            Err(EvaluationError::RequiresAsync(_))
        ));
        let parsed = SecurityExpression::parse("NOT hasPermission('1', 'Post', 'read')").unwrap();
        assert!(ExpressionEvaluator::new()
            .evaluate(parsed.ast(), Some(&alice))
            .is_err());
    }
}

// =============================================================================
// hasIpAddress, isFullyAuthenticated, isRememberMe, principal comparisons
// =============================================================================

mod request_and_principal {
    use super::*;
    use crate::http::security::IpAddressError;

    fn eval(expr: &str, user: Option<&User>) -> Result<bool, ExpressionError> {
        ExpressionEvaluator::new().evaluate_str(expr, user)
    }

    fn alice_from(address: &str) -> User {
        User::new("alice".into(), String::new()).with_remote_address(Some(address.parse().unwrap()))
    }

    #[test]
    fn has_ip_address_matches_ipv4_and_ipv6() {
        let alice = alice_from("10.1.2.3");
        assert!(eval("hasIpAddress('10.0.0.0/8')", Some(&alice)).unwrap());
        assert!(!eval("hasIpAddress('192.168.0.0/16')", Some(&alice)).unwrap());
        assert!(eval("NOT hasIpAddress('192.168.0.0/16')", Some(&alice)).unwrap());

        let alice = alice_from("2001:db8::7");
        assert!(eval("hasIpAddress('2001:db8::/32')", Some(&alice)).unwrap());
        assert!(!eval("hasIpAddress('10.0.0.0/8')", Some(&alice)).unwrap());
    }

    #[test]
    fn has_ip_address_without_address_is_an_error_even_negated() {
        let alice = User::new("alice".into(), String::new());
        for expr in [
            "hasIpAddress('10.0.0.0/8')",
            "NOT hasIpAddress('10.0.0.0/8')",
            "!hasIpAddress('10.0.0.0/8') OR denyAll()",
        ] {
            assert!(
                matches!(
                    eval(expr, Some(&alice)),
                    Err(ExpressionError::Evaluation(EvaluationError::IpAddress(
                        IpAddressError::UnknownRemoteAddress
                    )))
                ),
                "{expr}"
            );
            assert!(eval(expr, None).is_err(), "{expr}");
        }
    }

    #[test]
    fn has_ip_address_with_bad_arguments_is_an_error() {
        let alice = alice_from("10.1.2.3");
        assert!(matches!(
            eval("NOT hasIpAddress('10.0.0.0/33')", Some(&alice)),
            Err(ExpressionError::Evaluation(EvaluationError::IpAddress(
                IpAddressError::InvalidPrefix { .. }
            )))
        ));
        for expr in ["hasIpAddress()", "hasIpAddress('10.0.0.0/8', '::1')"] {
            assert!(
                matches!(
                    eval(expr, Some(&alice)),
                    Err(ExpressionError::Parse(ParseError::InvalidArguments { .. }))
                ),
                "{expr}"
            );
        }
    }

    #[tokio::test]
    async fn has_ip_address_in_evaluate_async() {
        let alice = alice_from("10.1.2.3");
        let parsed = SecurityExpression::parse("hasIpAddress('10.0.0.0/8')").unwrap();
        assert!(ExpressionEvaluator::new()
            .evaluate_async(parsed.ast(), Some(&alice))
            .await
            .unwrap());
    }

    #[test]
    fn remember_me_and_fully_authenticated() {
        let interactive = User::new("alice".into(), String::new());
        let remembered = User::new("alice".into(), String::new()).with_remember_me(true);

        assert!(eval("isFullyAuthenticated()", Some(&interactive)).unwrap());
        assert!(!eval("isRememberMe()", Some(&interactive)).unwrap());
        assert!(!eval("isFullyAuthenticated()", Some(&remembered)).unwrap());
        assert!(eval("isRememberMe()", Some(&remembered)).unwrap());
        assert!(eval("isAuthenticated()", Some(&remembered)).unwrap());

        assert!(!eval("isFullyAuthenticated()", None).unwrap());
        assert!(!eval("isRememberMe()", None).unwrap());
    }

    #[test]
    fn principal_comparisons() {
        let alice = User::new("alice".into(), String::new());
        assert!(eval("authentication.name == 'alice'", Some(&alice)).unwrap());
        assert!(eval("principal.username == 'alice'", Some(&alice)).unwrap());
        assert!(eval("'alice' == authentication.name", Some(&alice)).unwrap());
        assert!(!eval("authentication.name == 'bob'", Some(&alice)).unwrap());
        assert!(eval("authentication.name != 'bob'", Some(&alice)).unwrap());
        assert!(eval("principal.username == authentication.name", Some(&alice)).unwrap());
        assert!(eval(
            "hasRole('ADMIN') OR authentication.name == 'alice'",
            Some(&alice)
        )
        .unwrap());
        assert!(!eval("NOT authentication.name == 'alice'", Some(&alice)).unwrap());
        // Comparison is exact.
        assert!(!eval("authentication.name == 'Alice'", Some(&alice)).unwrap());
        assert!(!eval("authentication.name == 'alice '", Some(&alice)).unwrap());
    }

    #[test]
    fn principal_without_user_is_an_error_even_negated() {
        for expr in [
            "authentication.name == 'alice'",
            "authentication.name != 'alice'",
            "NOT principal.username == 'alice'",
        ] {
            assert!(
                matches!(
                    eval(expr, None),
                    Err(ExpressionError::Evaluation(
                        EvaluationError::Unauthenticated(_)
                    ))
                ),
                "{expr}"
            );
        }
    }

    #[test]
    fn unknown_properties_are_errors() {
        let alice = User::new("alice".into(), String::new());
        for expr in [
            "authentication.password != 'x'",
            "principal != 'x'",
            "principal.username.length == '5'",
            "name == 'alice'",
        ] {
            assert!(
                matches!(
                    eval(expr, Some(&alice)),
                    Err(ExpressionError::Evaluation(
                        EvaluationError::UnknownProperty(_)
                    ))
                ),
                "{expr}"
            );
        }
    }

    #[test]
    fn malformed_comparisons_do_not_parse() {
        for expr in [
            "authentication.name",
            "authentication.name ==",
            "authentication.name = 'alice'",
            "authentication. == 'alice'",
            "'alice'",
            "hasRole('A') == 'x'",
            "authentication.name == hasRole('A')",
            "#name == 'alice'",
        ] {
            assert!(SecurityExpression::parse(expr).is_err(), "{expr}");
        }
        assert_eq!(
            SecurityExpression::parse("hasRole").unwrap_err(),
            ParseError::InvalidFunction("hasRole".into())
        );
    }

    #[test]
    fn comparison_ast() {
        let parsed = SecurityExpression::parse("authentication.name != 'bob'").unwrap();
        assert_eq!(
            parsed.ast(),
            &Expression::Comparison {
                left: Operand::Property(vec!["authentication".into(), "name".into()]),
                op: ComparisonOp::Ne,
                right: Operand::Literal("bob".into()),
            }
        );
    }
}
