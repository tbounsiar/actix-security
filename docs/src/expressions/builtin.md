# Built-in Expression Functions

Reference for all built-in security expression functions.

## Role Functions

### hasRole

Checks if the user has a specific role.

```rust
#[pre_authorize("hasRole('ADMIN')")]
```

**Parameters:**
- `role` - The role name (string)

**Returns:** `true` if user has the role

**Example:**
```rust
#[pre_authorize("hasRole('ADMIN')")]
#[get("/admin")]
async fn admin(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().body("Admin")
}
```

### hasAnyRole

Checks if the user has any of the specified roles.

```rust
#[pre_authorize("hasAnyRole('ADMIN', 'MANAGER', 'SUPERVISOR')")]
```

**Parameters:**
- `roles` - Variable number of role names

**Returns:** `true` if user has at least one of the roles

**Example:**
```rust
#[pre_authorize("hasAnyRole('ADMIN', 'MANAGER')")]
#[get("/management")]
async fn management(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().body("Management")
}
```

## Authority Functions

### hasAuthority

Checks if the user has a specific authority.

```rust
#[pre_authorize("hasAuthority('users:write')")]
```

**Parameters:**
- `authority` - The authority name (string)

**Returns:** `true` if user has the authority

**Example:**
```rust
#[pre_authorize("hasAuthority('posts:write')")]
#[post("/posts")]
async fn create_post(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Created().body("Post created")
}
```

### hasAnyAuthority

Checks if the user has any of the specified authorities.

```rust
#[pre_authorize("hasAnyAuthority('read', 'write', 'admin')")]
```

**Parameters:**
- `authorities` - Variable number of authority names

**Returns:** `true` if user has at least one of the authorities

**Example:**
```rust
#[pre_authorize("hasAnyAuthority('posts:read', 'posts:write')")]
#[get("/posts")]
async fn list_posts(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().body("Posts")
}
```

## Authentication Functions

### isAuthenticated

Checks if the user is authenticated.

```rust
#[pre_authorize("isAuthenticated()")]
```

**Parameters:** None

**Returns:** `true` if user is authenticated

**Example:**
```rust
#[pre_authorize("isAuthenticated()")]
#[get("/profile")]
async fn profile(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().body(format!("Hello, {}!", user.get_username()))
}
```

### isAnonymous

`true` when there is no authenticated user. In `#[pre_authorize]` the
`AuthenticatedUser` parameter guarantees a user, so it is always `false`
there; it is useful with `ExpressionEvaluator`.

### isFullyAuthenticated

Checks that the user logged in with credentials, not from a remember-me
cookie.

```rust
#[pre_authorize("isFullyAuthenticated()")]
#[post("/account/password")]
async fn change_password(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok()
}
```

**Parameters:** None

**Returns:** `false` for users returned by `RememberMeServices::auto_login`
or marked with `User::with_remember_me(true)`, `true` for other users.

### isRememberMe

The opposite case: `true` only for a remember-me login.

```rust
#[pre_authorize("isRememberMe()")]
```

## Request Functions

### hasIpAddress

Checks that the client address is inside an IPv4 or IPv6 network, written in
CIDR notation or as a single address.

```rust
#[pre_authorize("hasIpAddress('192.168.1.0/24')")]
#[pre_authorize("hasRole('ADMIN') and hasIpAddress('2001:db8::/32')")]
#[pre_authorize("hasIpAddress('10.0.0.5')")]
```

**Parameters:**
- `network` - A quoted network. An invalid one is a compile error.

**Returns:** `true` if the client address is in the network.

The client address is the socket peer. `X-Forwarded-For` is ignored, because
any client can send it. Behind a reverse proxy, list the proxies that append
to that header:

```rust
use actix_security::http::security::IpAddressMatcher;

SecurityTransform::new()
    .config_authenticator(authenticator)
    .config_authorizer(authorizer)
    .trusted_proxies([IpAddressMatcher::new("10.0.0.5").unwrap()])
```

When the peer is one of them, the header is read from right to left and the
first address that is not a trusted proxy is the client. Addresses further
left are never read, since the client can write them.

List the addresses of the proxies, not the network they are in. Every
address of the list is believed: another host of a trusted network that
reaches the application directly chooses the address it is seen under.

A `SecurityTransform` nested in another one, on an inner scope for example,
keeps the address the outer one resolved. Give it `trusted_proxies` only if it
has to resolve the address itself, with a different list.

When the address is unknown (no socket peer, which is every request of a Unix
domain socket listener; a request from a trusted proxy without
`X-Forwarded-For`; an entry from a trusted proxy that is not an IP address),
the request is refused with 403, even under `not`. The socket peer's
address is never taken as the client address when the peer is a trusted proxy. IPv4-mapped IPv6 addresses (`::ffff:192.168.1.20`) are compared as
IPv4.

Spring only allows `hasIpAddress` in URL rules. Here the middleware records
the address on the user (`User::get_remote_address()`), so it works in
`#[pre_authorize]`.

## Principal

`authentication.name` and `principal.username` are the username of the
current user. Compare them with `==` or `!=` to a quoted string or a handler
parameter:

```rust
// Users can read their own profile; admins can read all of them.
#[pre_authorize("#username == authentication.name or hasRole('ADMIN')")]
#[get("/users/{username}")]
async fn profile(username: Path<String>, user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok()
}

// A field of a Json, Form, Query or Path parameter: here the owner that
// the client wrote in the body.
#[pre_authorize("#post.owner == principal.username")]
#[put("/posts")]
async fn save_post(post: Json<Post>, user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok()
}
```

A parameter holds what the client sent. The second rule stops a client from saving a post under another user's name. It does not show that the caller owns the post being replaced: the stored post is not read. To decide from the stored object, load it in the handler and compare there, or use [`hasPermission`](../authorization/permissions.md) with an evaluator that reads the storage.

Both sides are compared in their `Display` form, exactly (no case folding or
trimming). An unknown property such as `principal.password` is a compile
error. With `ExpressionEvaluator`, comparing without a user is an evaluation
error, so `not authentication.name == 'bob'` does not grant an anonymous
request.

## Access Control Functions

### permitAll

Always returns true. Allows all access.

```rust
#[pre_authorize("permitAll()")]
```

**Parameters:** None

**Returns:** Always `true`

**Example:**
```rust
#[pre_authorize("permitAll()")]
#[get("/public")]
async fn public_info(user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().body("Public")
}
```

> **Note:** `permitAll()` grants every authenticated user: the handler takes an `AuthenticatedUser`, which an anonymous request does not have. For a route that anonymous clients may reach, see [Public routes](../authorization/url-based.md#public-routes).

### denyAll

Always returns false. Denies all access.

```rust
#[pre_authorize("denyAll()")]
```

**Parameters:** None

**Returns:** Always `false`

**Example:**
```rust
#[pre_authorize("denyAll()")]
#[get("/disabled")]
async fn disabled(_user: AuthenticatedUser) -> impl Responder {
    HttpResponse::Ok().body("Never reached")
}
```

> **Note:** Consider using `#[deny_all]` macro instead for cleaner syntax.

## Permission Functions

### hasPermission

Asks the `PermissionEvaluator` configured on the middleware whether the user holds a permission on a domain object. Two forms, as in Spring:

```rust
#[pre_authorize("hasPermission(#post, 'edit')")]          // the object itself
#[pre_authorize("hasPermission(#id, 'Post', 'edit')")]    // an id and a type
```

**Parameters:** a target (`#param` naming a `Path`, `Query`, `Json` or `Form` handler parameter, or a quoted literal), an optional quoted target type, and a quoted permission.

**Returns:** what the evaluator answers. When the call is evaluated with no evaluator configured, or the evaluator returns an error, the request is refused with 403, even under `not`. `and` / `or` still short-circuit: in `hasRole('ADMIN') or hasPermission(...)` an admin gets in without the evaluator being asked.

See [Domain Object Permissions](../authorization/permissions.md) for the evaluator.

## Function Reference Table

| Function | Parameters | Returns | Description |
|----------|------------|---------|-------------|
| `hasRole(role)` | 1 string | bool | User has role |
| `hasAnyRole(r1, r2, ...)` | 1+ strings | bool | User has any role |
| `hasAuthority(auth)` | 1 string | bool | User has authority |
| `hasAnyAuthority(a1, a2, ...)` | 1+ strings | bool | User has any authority |
| `isAuthenticated()` | none | bool | User is authenticated |
| `isAnonymous()` | none | bool | No authenticated user |
| `isFullyAuthenticated()` | none | bool | Authenticated, not from a remember-me cookie |
| `isRememberMe()` | none | bool | Authenticated from a remember-me cookie |
| `hasIpAddress(network)` | 1 string | bool | Client address is in the network |
| `permitAll()` | none | bool | Always true |
| `denyAll()` | none | bool | Always false |
| `hasPermission(target, perm)` | `#param` or string, string | bool | Evaluator grants `perm` on the object |
| `hasPermission(id, type, perm)` | `#param` or string, 2 strings | bool | Evaluator grants `perm` on the object `type` / `id` |

A call with another number of arguments is refused, never evaluated without the extra ones: `not hasRole('BANNED', 'SUSPENDED')` would otherwise let a suspended user in. In `#[pre_authorize]` and `#[post_authorize]` it is a compile error. With `ExpressionEvaluator`, `SecurityExpression::parse` and `evaluate_str` return `ParseError::InvalidArguments`. For several roles, write `not hasAnyRole('BANNED', 'SUSPENDED')`.

## Combining Functions

### With AND

Both conditions must be true:

```rust
#[pre_authorize("hasRole('USER') AND hasAuthority('premium')")]
```

### With OR

Either condition can be true:

```rust
#[pre_authorize("hasRole('ADMIN') OR hasAuthority('users:manage')")]
```

### With NOT

Negates a condition:

```rust
#[pre_authorize("NOT hasRole('GUEST')")]
#[pre_authorize("isAuthenticated() AND NOT hasRole('SUSPENDED')")]
```

### With Comparisons

`==` and `!=` bind tighter than `NOT`, `AND` and `OR`:

```rust
#[pre_authorize("hasRole('ADMIN') OR authentication.name == 'ops'")]
#[pre_authorize("NOT authentication.name == 'guest'")]
```

### With Grouping

Use parentheses for complex logic:

```rust
#[pre_authorize("(hasRole('ADMIN') OR hasRole('MANAGER')) AND hasAuthority('reports:view')")]
```

## Case Sensitivity

- **Operators** are case-insensitive: `AND`, `and`, `And` all work
- **Function names** are case-sensitive: `hasRole` works, `HasRole` doesn't
- **Role/Authority names** are case-sensitive as stored in your user

## String Quoting

Use single quotes for string arguments:

```rust
// ✓ Correct
#[pre_authorize("hasRole('ADMIN')")]

// ✗ Wrong - double quotes cause parsing issues
#[pre_authorize("hasRole(\"ADMIN\")")]
```
