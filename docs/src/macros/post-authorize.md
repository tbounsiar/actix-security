# @post_authorize

`#[post_authorize]` runs the handler, then checks a security expression against the value it returned. The result is available as `returnObject`. When the expression is false the response is replaced by `403 Forbidden`.

```rust
use actix_security::http::security::AuthenticatedUser;
use actix_security::post_authorize;
use actix_web::{get, web::{Json, Path}};

#[post_authorize("returnObject.owner == authentication.name or hasRole('ADMIN')")]
#[get("/documents/{id}")]
async fn get_document(id: Path<u64>, user: AuthenticatedUser) -> Json<Document> {
    Json(load_document(*id).await)
}
```

Use it when the decision depends on data you only have after loading it, such as the owner of a record found by id.

## The handler has already run

The check happens after the handler returns. Anything the handler did is not undone when the result is denied: rows written, emails sent, calls made to other services. This is the same in Spring. Put `#[post_authorize]` on handlers that only read, and check what you can before with `#[pre_authorize]`:

```rust
#[post_authorize("returnObject.owner == authentication.name")]
#[pre_authorize("hasRole('USER')")]
#[get("/documents/{id}")]
async fn get_document(id: Path<u64>, user: AuthenticatedUser) -> Json<Document> {
    Json(load_document(*id).await)
}
```

Write `#[post_authorize]` above `#[pre_authorize]`. The `#[pre_authorize]` check runs before the handler, so a request it refuses never reaches it. In the other order `#[post_authorize]` sees the result wrapped by `#[pre_authorize]`, and a handler returning a `Result` no longer compiles.

## Expressions

Everything `#[pre_authorize]` accepts works, except `#param` references (see below), plus `returnObject`:

| Expression | Meaning |
|------------|---------|
| `returnObject.owner == authentication.name` | A field of the result equals the username |
| `returnObject.author.name != 'system'` | Nested fields |
| `returnObject == principal.username` | The result itself, converted with `Display` |
| `returnObject.owner == authentication.name or hasRole('ADMIN')` | Combined with built-in functions |

`returnObject.field` is Rust field access on a reference to the result, so it reaches through `Json<T>` and other `Deref` wrappers, and the compiler checks that the field exists. Both sides of `==` / `!=` are converted with `Display` and compared exactly.

## Return types

| Handler returns | What is checked |
|-----------------|-----------------|
| `Json<T>`, `String`, `HttpResponse`, any other type | The value |
| `Result<T, E>`, `actix_web::Result<T>` | The `Ok` value; an `Err` is returned unchanged, without a check |
| `impl Responder` | The concrete value the body returns |

A return type is treated as a `Result` when its last path segment is named `Result`. The `Ok` value is unwrapped only in that case: with a type alias, or a `Result` returned behind `impl Responder`, `returnObject` is the whole `Result` and `returnObject.field` does not compile.

With `impl Responder`, the type of the handler body is inferred, so a `?` inside it may need a type annotation.

## Restrictions

These are compile errors:

- `#param`: by the time the check runs, the handler has consumed its parameters. Check them with `#[pre_authorize]` on the same handler, written below `#[post_authorize]`.
- Passing `returnObject` to a function, such as `hasPermission(returnObject, 'read')` or a custom function. Compare its fields instead.
- `returnObject` in `#[pre_authorize]`.
- A handler that is not `async`, or that has no `AuthenticatedUser` parameter.

The handler body may consume the `AuthenticatedUser` parameter: the check uses a copy taken before the handler runs.

## Spring Security Comparison

| Spring Security | Actix Security |
|-----------------|----------------|
| `@PostAuthorize("returnObject.owner == authentication.name")` | `#[post_authorize("returnObject.owner == authentication.name")]` |
| `AccessDeniedException` after the method returned | `403 Forbidden` instead of the handler's response |
| `#param` in `@PostAuthorize` | Not supported; use `#[pre_authorize]` |
| `hasPermission(returnObject, 'read')` | Not supported; compare fields |
| `@PostFilter` | Not supported |
