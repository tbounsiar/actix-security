# Custom Expressions Example

This example demonstrates Spring Security-style custom expressions with parameter references (`#param` syntax) in `#[pre_authorize]`.

## Quick Start

Add these dependencies to your `Cargo.toml`:

```toml
[dependencies]
actix-web = "4"
actix-security = { version = "0.10", features = ["macros", "http-basic", "argon2"] }
serde = { version = "1", features = ["derive"] }
serde_json = "1"
env_logger = "0.11"
```

## Features

- Custom authorization functions
- Parameter references (`#tenant_id`, `#query`, `#body`)
- Combined expressions (`hasRole('ADMIN') OR is_tenant_admin(#tenant_id)`)
- Path, query, and JSON body parameters

## Running the Example

```bash
cargo run -p actix-security-examples --bin custom_expressions
```

The server will start at `http://localhost:8080`.

## Test Users

| Username | Password | Roles | Authorities | Can do |
|----------|----------|-------|-------------|--------|
| admin | admin | ADMIN, USER | users:read, users:write | Everything |
| user | user | USER | users:read | Tenant 1 |
| premium | premium | USER | users:read, premium:access | Search at any price |
| guest | guest | GUEST | - | Resources named `public-...`, search and orders under the limits |

## Endpoints and Access Rules

| Endpoint | Rule | Description |
|----------|------|-------------|
| `/tenants/{tenant_id}` | `is_tenant_admin(#tenant_id)` | Tenant access |
| `/tenants/{tenant_id}/settings` | `hasRole('ADMIN') OR is_tenant_admin(#tenant_id)` | Tenant settings |
| `/resources/{resource_id}` | `can_access_resource(#resource_id)` | Any resource for an admin, those whose id starts with `public-` for the others |
| `/products/search?min_price=N` | `can_search_premium(#query)` | Search filtering |
| `POST /orders` | `can_create_order(#body)` | Order creation |
| `POST /orders/bulk` | `hasRole('ADMIN') OR can_create_order(#body)` | Order creation |

A request without valid credentials gets `401`, one that its rule refuses `403`.

## Testing

### Tenant Access

```bash
# Admin can access any tenant
curl -u admin:admin http://localhost:8080/tenants/123

# User can only access tenant 1
curl -u user:user http://localhost:8080/tenants/1       # OK
curl -i -u user:user http://localhost:8080/tenants/2    # 403 Forbidden
```

### Resource Access

```bash
# Everyone can read a resource whose id starts with public-
curl -u guest:guest http://localhost:8080/resources/public-1    # OK

# The others are for the admin
curl -i -u guest:guest http://localhost:8080/resources/1        # 403 Forbidden
curl -u admin:admin http://localhost:8080/resources/1           # OK
```

### Combined Expressions

```bash
# Admin can access any tenant settings (hasRole)
curl -u admin:admin http://localhost:8080/tenants/999/settings

# User can access their tenant settings (is_tenant_admin)
curl -u user:user http://localhost:8080/tenants/1/settings      # OK
curl -i -u user:user http://localhost:8080/tenants/2/settings   # 403
```

### Query Parameter Extraction

```bash
# User can search with low prices
curl -u user:user "http://localhost:8080/products/search?min_price=50"

# High price search requires the premium:access authority
curl -i -u user:user "http://localhost:8080/products/search?min_price=500"     # 403
curl -u premium:premium "http://localhost:8080/products/search?min_price=500"  # OK
```

### JSON Body Extraction

```bash
# User can create orders up to 1000
curl -u user:user -X POST http://localhost:8080/orders \
     -H "Content-Type: application/json" \
     -d '{"amount": 100}'   # OK

# Large orders require ADMIN role
curl -i -u user:user -X POST http://localhost:8080/orders \
     -H "Content-Type: application/json" \
     -d '{"amount": 5000}'  # 403 Forbidden
```

## Code Overview

### Custom Authorization Function

An expression calls a function of the module: `async`, with the user first, then the values of the parameters.

```rust
/// Custom authorization function: checks if user is admin of a specific tenant.
pub async fn is_tenant_admin(user: &User, tenant_id: i64) -> bool {
    // Admin user can access all tenants
    if user.has_role("ADMIN") {
        return true;
    }
    // User "user" is admin of tenant 1 only
    user.get_username() == "user" && tenant_id == 1
}
```

### Using in Handler

The handler needs an `AuthenticatedUser` parameter.

```rust
#[pre_authorize("is_tenant_admin(#tenant_id)")]
#[get("/tenants/{tenant_id}")]
pub async fn get_tenant(tenant_id: web::Path<i64>, user: AuthenticatedUser) -> impl Responder {
    // Handler code
}
```

### Combined Expressions

```rust
#[pre_authorize("hasRole('ADMIN') OR is_tenant_admin(#tenant_id)")]
#[get("/tenants/{tenant_id}/settings")]
pub async fn get_tenant_settings(...) -> impl Responder {
    // Handler code
}
```

## Parameter Reference Syntax

`#name` is the handler parameter called `name`. The function receives a clone of what the extractor holds, so the type has to be `Clone`.

| Handler parameter | Reference | Argument of the function |
|-------------------|-----------|--------------------------|
| `tenant_id: web::Path<i64>` | `#tenant_id` | `i64` |
| `query: web::Query<SearchQuery>` | `#query` | `SearchQuery` |
| `body: web::Json<CreateOrderRequest>` | `#body` | `CreateOrderRequest` |

## Spring Security Comparison

| Spring Security | Actix Security |
|-----------------|----------------|
| `@PreAuthorize("hasRole('ADMIN')")` | `#[pre_authorize("hasRole('ADMIN')")]` |
| `@PreAuthorize("#id == principal.id")` | `#[pre_authorize("is_owner(#id)")]` |
| SpEL expressions | Expressions checked at compile time |
| Beans called with `@bean.method(...)` | Custom functions |

## Related Examples

- [HTTP Basic Authentication](../basic_auth/README.md) - Basic auth
- [Security Complete](../security_complete/README.md) - Full security setup
- [Audit Logging](../audit_logging/README.md) - Security events
