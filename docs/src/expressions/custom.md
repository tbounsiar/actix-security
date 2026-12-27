# Custom Expressions

Extend the security expression language with your own functions.

## Custom Functions with Parameter References (v0.2.2+)

The most powerful way to implement custom authorization is using async functions with parameter references. This approach allows you to reference handler parameters directly in your expressions, similar to Spring Security's SpEL:

### Defining Custom Authorization Functions

Create an async function that takes a user reference and any parameters you need:

```rust
use actix_security::http::security::User;

/// Check if user is admin of a specific tenant
pub async fn is_tenant_admin(user: &User, tenant_id: i64) -> bool {
    // Admin users can access all tenants
    if user.has_role("ADMIN") {
        return true;
    }
    // Check tenant-specific authority
    user.has_authority(&format!("tenant:{}:admin", tenant_id))
}

/// Check if user can access a specific resource
pub async fn can_access_resource(user: &User, resource_id: String) -> bool {
    // Your authorization logic here
    if user.has_role("ADMIN") {
        return true;
    }
    // Regular users can only access public resources
    resource_id.starts_with("public-")
}
```

### Using Parameter References

Use `#param_name` to reference handler parameters in your expressions:

```rust
use actix_web::{get, web::Path, HttpResponse, Responder};
use actix_security::pre_authorize;
use actix_security::http::security::AuthenticatedUser;

// Reference the tenant_id path parameter
#[pre_authorize("is_tenant_admin(#tenant_id)")]
#[get("/tenants/{tenant_id}")]
async fn get_tenant(
    tenant_id: Path<i64>,
    user: AuthenticatedUser,
) -> impl Responder {
    HttpResponse::Ok().body(format!("Tenant {}", tenant_id.into_inner()))
}

// Reference a string path parameter
#[pre_authorize("can_access_resource(#resource_id)")]
#[get("/resources/{resource_id}")]
async fn get_resource(
    resource_id: Path<String>,
    user: AuthenticatedUser,
) -> impl Responder {
    HttpResponse::Ok().body("Resource data")
}

// Combine with built-in functions
#[pre_authorize("hasRole('ADMIN') OR is_tenant_admin(#tenant_id)")]
#[get("/tenants/{tenant_id}/settings")]
async fn get_tenant_settings(
    tenant_id: Path<i64>,
    user: AuthenticatedUser,
) -> impl Responder {
    HttpResponse::Ok().body("Settings")
}
```

### Supported Extractor Types

Parameter references work with these Actix Web extractors:

| Extractor | Example | Description |
|-----------|---------|-------------|
| `Path<T>` | `tenant_id: Path<i64>` | URL path parameters |
| `Query<T>` | `params: Query<SearchParams>` | Query string parameters |
| `Json<T>` | `body: Json<CreateRequest>` | JSON request body |
| `Form<T>` | `form: Form<LoginForm>` | Form data |

**Important:** For `Query<T>`, `Json<T>`, and `Form<T>`, the parameter reference must be the extractor parameter name, not individual fields within the struct. Your custom function should accept the full struct type:

```rust
use serde::Deserialize;
use actix_web::{get, post, web};
use actix_security::pre_authorize;
use actix_security::http::security::{AuthenticatedUser, User};

// DTOs must implement Clone for parameter references
#[derive(Debug, Clone, Deserialize)]
pub struct SearchQuery {
    pub min_price: i32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateOrderRequest {
    pub amount: i64,
}

// Custom function accepts the full struct
pub async fn can_search_premium(user: &User, query: SearchQuery) -> bool {
    if user.has_role("ADMIN") {
        return true;
    }
    query.min_price <= 100
}

pub async fn can_create_order(user: &User, order: CreateOrderRequest) -> bool {
    if user.has_role("ADMIN") {
        return true;
    }
    order.amount <= 1000
}

// Reference the extractor parameter name (#query, not #min_price)
#[pre_authorize("can_search_premium(#query)")]
#[get("/products/search")]
async fn search_products(
    query: web::Query<SearchQuery>,
    user: AuthenticatedUser,
) -> impl actix_web::Responder {
    actix_web::HttpResponse::Ok().body("Search results")
}

// Reference the extractor parameter name (#body, not #amount)
#[pre_authorize("can_create_order(#body)")]
#[post("/orders")]
async fn create_order(
    body: web::Json<CreateOrderRequest>,
    user: AuthenticatedUser,
) -> impl actix_web::Responder {
    actix_web::HttpResponse::Created().body("Order created")
}
```

### Function Signature Requirements

Custom authorization functions must:

1. Be `async`
2. Return `bool`
3. Take `&User` as the first parameter
4. Be in scope where the handler is defined

```rust
// ✓ Valid function signature
pub async fn my_check(user: &User, param1: i64, param2: String) -> bool {
    // ...
    true
}

// ✗ Invalid - not async
pub fn my_check(user: &User, param: i64) -> bool { true }

// ✗ Invalid - wrong return type
pub async fn my_check(user: &User) -> Result<bool, Error> { Ok(true) }

// ✗ Invalid - no user parameter
pub async fn my_check(param: i64) -> bool { true }
```

### Spring Security Comparison

**Spring Security (Java):**
```java
@Service
public class TenantService {
    public boolean isTenantAdmin(Long tenantId) {
        // Uses SecurityContextHolder internally
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        return checkTenantAdmin(auth, tenantId);
    }
}

@PreAuthorize("@tenantService.isTenantAdmin(#tenantId)")
@GetMapping("/tenants/{tenantId}")
public Tenant getTenant(@PathVariable Long tenantId) { }
```

**Actix Security (Rust):**
```rust
pub async fn is_tenant_admin(user: &User, tenant_id: i64) -> bool {
    user.has_authority(&format!("tenant:{}:admin", tenant_id))
}

#[pre_authorize("is_tenant_admin(#tenant_id)")]
#[get("/tenants/{tenant_id}")]
async fn get_tenant(tenant_id: Path<i64>, user: AuthenticatedUser) -> impl Responder { }
```

Key differences:
- In Rust, the user is passed explicitly (no thread-local storage)
- Function name is used directly (no `@` prefix or bean reference)
- Compile-time verification of parameter references

---

## The ExpressionRoot Trait

`#[pre_authorize]` does not use this trait. The macro compiles its expression, and a function that is not built in becomes a call to the Rust function of that name, as described above.

`ExpressionRoot` adds functions to `ExpressionEvaluator`, which evaluates an expression given as text at run time, such as a rule read from a configuration file:

```rust
use actix_security::http::security::expression::ExpressionRoot;
use actix_security::http::security::User;

pub trait ExpressionRoot: Send + Sync {
    /// Evaluate a function.
    ///
    /// Returns:
    /// - `Some(true)` - Function matched and returned true
    /// - `Some(false)` - Function matched and returned false
    /// - `None` - Function not recognized: the evaluation fails
    fn evaluate_function(
        &self,
        name: &str,
        args: &[String],
        user: Option<&User>,
    ) -> Option<bool>;
}
```

A custom root replaces the default one. `hasRole`, `hasAuthority` and the other functions that `DefaultExpressionRoot` answers become unknown functions unless your root calls it for the names it does not define. `hasIpAddress` and `hasPermission` are not among them: the evaluator handles both itself, whatever the root.

The arguments of your own functions reach the root as written, whatever their number. The names of the built-in functions keep their number of arguments, even in a root that answers them itself: `hasRole('A', 'B')` does not parse. Give a function that takes other arguments another name.

## Creating a Custom ExpressionRoot

```rust
use actix_security::http::security::expression::{DefaultExpressionRoot, ExpressionRoot};
use actix_security::http::security::User;
use std::collections::HashSet;

#[derive(Clone)]
pub struct CustomExpressionRoot {
    premium_users: HashSet<String>,
    beta_features: HashSet<String>,
}

impl ExpressionRoot for CustomExpressionRoot {
    fn evaluate_function(
        &self,
        name: &str,
        args: &[String],
        user: Option<&User>,
    ) -> Option<bool> {
        match name {
            // isPremium() - check if user has premium subscription
            "isPremium" => {
                let username = user?.get_username();
                Some(self.premium_users.contains(username))
            }

            // hasBetaAccess('feature') - check beta feature access
            "hasBetaAccess" => {
                let feature = args.get(0)?;
                let user = user?;

                // Admins always have beta access
                if user.has_role("ADMIN") {
                    return Some(true);
                }

                // Check if feature is in beta and user has beta role
                Some(
                    self.beta_features.contains(feature)
                        && user.has_role("BETA_TESTER"),
                )
            }

            // isOwner('resource_id') - check resource ownership
            "isOwner" => {
                let resource_id = args.get(0)?;
                let user = user?;
                // Your ownership logic
                Some(self.check_ownership(user.get_username(), resource_id))
            }

            // Not one of ours: the built-in functions
            _ => DefaultExpressionRoot::new().evaluate_function(name, args, user),
        }
    }
}

impl CustomExpressionRoot {
    fn check_ownership(&self, username: &str, resource_id: &str) -> bool {
        // Your database lookup logic
        true
    }
}
```

## Evaluating an Expression

Give the root to an `ExpressionEvaluator`:

```rust
use actix_security::http::security::expression::ExpressionEvaluator;

let custom_root = CustomExpressionRoot {
    premium_users: vec!["vip_user".to_string()].into_iter().collect(),
    beta_features: vec!["new_dashboard".to_string()].into_iter().collect(),
};

// Create evaluator with custom root
let evaluator = ExpressionEvaluator::with_root(custom_root);
```

## Using Custom Functions

Share the evaluator through the application data and call it where the decision is made. `evaluate_str` returns an error for an expression that does not parse and for a function the root does not know: read it as a refusal. For expressions that come from a configuration, call `SecurityExpression::parse` on each at startup: a syntax error or a built-in function with a wrong number of arguments is found there, not on a request.

```rust
use actix_security::http::security::expression::ExpressionEvaluator;

// Combine with built-in functions
#[get("/premium/profile")]
async fn premium_profile(
    user: AuthenticatedUser,
    evaluator: web::Data<ExpressionEvaluator>,
) -> impl Responder {
    match evaluator.evaluate_str("hasRole('USER') AND isPremium()", Some(&user)) {
        Ok(true) => HttpResponse::Ok().body("Premium profile"),
        // `false`, or an expression that could not be evaluated
        _ => HttpResponse::Forbidden().finish(),
    }
}
```

For a rule that is fixed in the source, write a function and name it in `#[pre_authorize]` instead: the expression is then checked when the application is compiled.

```rust
pub async fn is_premium(user: &User) -> bool {
    user.has_authority("subscription:premium")
}

pub async fn has_beta_access(user: &User, name: &str) -> bool {
    user.has_role("ADMIN") || user.has_authority(&format!("beta:{}", name))
}

// Check premium status
#[pre_authorize("is_premium()")]
#[get("/premium/content")]
async fn premium_content(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().body("Premium content")
}

// Complex custom expression
#[pre_authorize("hasRole('ADMIN') OR (hasRole('USER') AND has_beta_access('feature'))")]
#[get("/feature")]
async fn feature(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().body("Feature")
}
```

## Spring Security Comparison

**Spring Security:**
```java
// Custom SecurityExpressionRoot
public class CustomSecurityExpressionRoot
    extends SecurityExpressionRoot
    implements MethodSecurityExpressionOperations {

    public boolean isPremium() {
        return premiumService.isPremium(getAuthentication().getName());
    }

    public boolean hasBetaAccess(String feature) {
        return betaService.hasAccess(getAuthentication(), feature);
    }
}

// Usage
@PreAuthorize("isPremium()")
public void premiumContent() {}

@PreAuthorize("hasBetaAccess('new_feature')")
public void betaFeature() {}
```

**Actix Security:**
```rust
// A function per check, with the user as first parameter
pub async fn is_premium(user: &User) -> bool {
    user.has_authority("subscription:premium")
}

pub async fn has_beta_access(user: &User, feature: &str) -> bool {
    user.has_authority(&format!("beta:{}", feature))
}

// Usage
#[pre_authorize("is_premium()")]
async fn premium_content(user: AuthenticatedUser) -> impl Responder { /* ... */ }

#[pre_authorize("has_beta_access('new_feature')")]
async fn beta_feature(user: AuthenticatedUser) -> impl Responder { /* ... */ }
```

An `ExpressionRoot` is the counterpart of `SecurityExpressionRoot` only for expressions evaluated at run time with `ExpressionEvaluator`.

## Example: Organization-Based Access

```rust
#[derive(Clone)]
pub struct OrgExpressionRoot {
    org_service: OrgService,
}

impl ExpressionRoot for OrgExpressionRoot {
    fn evaluate_function(
        &self,
        name: &str,
        args: &[String],
        user: Option<&User>,
    ) -> Option<bool> {
        match name {
            // belongsToOrg('org_id') - user belongs to organization
            "belongsToOrg" => {
                let org_id = args.get(0)?;
                let user = user?;
                Some(self.org_service.user_belongs_to(user.get_username(), org_id))
            }

            // isOrgAdmin('org_id') - user is admin of organization
            "isOrgAdmin" => {
                let org_id = args.get(0)?;
                let user = user?;
                Some(self.org_service.is_org_admin(user.get_username(), org_id))
            }

            // hasOrgPermission('org_id', 'permission')
            "hasOrgPermission" => {
                let org_id = args.get(0)?;
                let permission = args.get(1)?;
                let user = user?;
                Some(self.org_service.has_permission(user.get_username(), org_id, permission))
            }

            _ => DefaultExpressionRoot::new().evaluate_function(name, args, user),
        }
    }
}

// Usage: `user` is an `Option<&User>`, and an error is a refusal
let evaluator = ExpressionEvaluator::with_root(OrgExpressionRoot { org_service });

let dashboard = evaluator.evaluate_str("belongsToOrg('acme-corp')", user);
let settings = evaluator.evaluate_str("isOrgAdmin('acme-corp') OR hasRole('SUPER_ADMIN')", user);
let billing = evaluator.evaluate_str("hasOrgPermission('acme-corp', 'billing:manage')", user);
```

## Best Practices

### 1. Delegate the Built-in Functions

`None` means that the function is unknown, and the evaluation fails. Send the names you do not define to `DefaultExpressionRoot`:

```rust
fn evaluate_function(&self, name: &str, args: &[String], user: Option<&User>) -> Option<bool> {
    match name {
        "myFunction" => Some(/* ... */),
        // Without this arm, hasRole() and the others are unknown functions
        _ => DefaultExpressionRoot::new().evaluate_function(name, args, user),
    }
}
```

### 2. Handle Missing User

Return `false` or `None` when user is required but missing. `None` fails the evaluation, which the caller reads as a refusal:

```rust
"isPremium" => {
    let user = user?;  // Returns None if no user
    Some(self.check_premium(user.get_username()))
}
```

### 3. Validate Arguments

Accept the number of arguments the function takes and no other. An extra argument that is ignored turns into a wrong grant under `not`:

```rust
"hasFeature" => {
    // `None`, an error, for any other number of arguments
    let [feature] = args else { return None };
    Some(self.check_feature(feature))
}
```

### 4. Keep Functions Simple

Complex logic should live in services:

```rust
// Good
"isPremium" => Some(self.premium_service.is_premium(user?))

// Bad - too much logic in expression root
"isPremium" => {
    let user = user?;
    let subscription = db.query_subscription(&user.id)?;
    Some(subscription.tier == "premium" && subscription.expires > now())
}
```

### 5. Document Your Functions

```rust
/// Custom expression functions for MyApp.
///
/// Available functions:
/// - `isPremium()` - Returns true if user has premium subscription
/// - `hasBetaAccess('feature')` - Returns true if user can access beta feature
/// - `isOrgMember('org_id')` - Returns true if user belongs to organization
impl ExpressionRoot for MyExpressionRoot { /* ... */ }
```
