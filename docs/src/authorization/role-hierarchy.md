# Role Hierarchy

A role hierarchy says that a higher role implies the roles below it. With `ADMIN > STAFF > USER`, a user granted `ADMIN` passes checks for `STAFF` and `USER` without being given those roles explicitly. A user granted `USER` is still refused anything that requires `STAFF` or `ADMIN`: reach only goes down.

No Cargo feature is needed: `RoleHierarchy` is always available.

## Setup

Build the hierarchy and give it to the middleware:

```rust
use actix_security::http::security::middleware::SecurityTransform;
use actix_security::http::security::RoleHierarchy;

let hierarchy = RoleHierarchy::from_hierarchy(
    "ADMIN > STAFF > USER
     STAFF > GUEST",
)
.expect("valid role hierarchy");

App::new().wrap(
    SecurityTransform::new()
        .config_authenticator(authenticator)
        .config_authorizer(authorizer)
        .role_hierarchy(hierarchy),
)
```

The same hierarchy with the builder:

```rust
let hierarchy = RoleHierarchy::builder()
    .role("ADMIN").implies(&["STAFF"])
    .role("STAFF").implies(&["USER", "GUEST"])
    .build()
    .expect("valid role hierarchy");
```

The middleware attaches the hierarchy to every authenticated user before the authorizer runs. From then on every role check accepts implied roles:

- URL rules: `Access::new().roles(vec!["USER"])` in `RequestMatcherAuthorizer`
- `#[secured("USER")]` and `#[roles_allowed("USER")]`
- `#[pre_authorize(role = "USER")]`, `hasRole('USER')` and `hasAnyRole(...)` in expressions
- `User::has_role`, `has_any_role`, `has_all_roles`, `SecurityContext::has_role` and the WebSocket role checks

Without `role_hierarchy(...)`, roles are compared exactly, as before.

The hierarchy belongs to one `SecurityTransform`. If a nested scope wraps another `SecurityTransform` that authenticates again, the user it builds replaces the outer one, so give that transform the same `role_hierarchy(...)`.

## Rules

- **Exact names.** No `ROLE_` prefix is added or stripped and case matters. Write the relations with the strings your authenticator puts in the user's roles (`ROLE_ADMINS` with LDAP group mapping, `ADMIN` for most others).
- **Roles only.** Authorities are not affected: a user granted `ADMIN` does not get the authority `USER`, and an authority named `ADMIN` does not grant the role `ADMIN`.
- **Unknown roles** reach only themselves.
- **Granted roles are kept.** `User::get_roles()` still returns the roles the user was granted, so sessions and JWTs built from the user do not store implied roles. `User::get_reachable_roles()` returns the granted roles followed by the implied ones.

## Configuration errors

`from_hierarchy` and `build` return a `RoleHierarchyError` instead of guessing:

| Input | Error |
|-------|-------|
| `ADMIN > USER` and `USER > ADMIN`, or `A > A` | `Cycle` |
| `ADMIN >> USER`, `SUPER ADMIN > USER` | `InvalidRole` (empty name or whitespace) |
| `ADMIN`, `ADMIN - USER` | `InvalidRelation` (a line without `>`) |

Blank lines are ignored. Several lines may mention the same role; their relations add up, and a diamond (`A > B > D` with `A > C > D`) is allowed.

## Spring Security Comparison

| Spring Security | actix-security |
|-----------------|----------------|
| `RoleHierarchyImpl.fromHierarchy("ROLE_A > ROLE_B")` | `RoleHierarchy::from_hierarchy("ROLE_A > ROLE_B")` (names kept as written) |
| `RoleHierarchyImpl.withNoRolePrefix().role("A").implies("B").build()` | `RoleHierarchy::builder().role("A").implies(&["B"]).build()` |
| `@Bean RoleHierarchy` used by `authorizeHttpRequests` and method security | `SecurityTransform::role_hierarchy(...)` |
| `getReachableGrantedAuthorities` | `RoleHierarchy::reachable_roles`, `User::get_reachable_roles` |
| `CycleInRoleHierarchyException` | `RoleHierarchyError::Cycle` |

Spring applies the hierarchy to every `GrantedAuthority` and tells roles apart by the `ROLE_` prefix. actix-security keeps roles and authorities in separate lists, so the hierarchy covers roles only. Spring ignores a line holding a single role; actix-security rejects it.
