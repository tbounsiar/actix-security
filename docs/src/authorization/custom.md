# Custom Authorizers

`RequestMatcherAuthorizer` decides from URL patterns, roles and authorities. Write your own authorizer when the decision depends on something else: the client address, the time, a policy service.

## The Authorizer Trait

```rust
pub trait Authorizer<B> {
    fn process(
        &self,
        req: ServiceRequest,
        user: Option<&User>,
        next: impl FnOnce(ServiceRequest) -> LocalBoxFuture<'static, Result<ServiceResponse<B>, Error>>
            + 'static,
    ) -> LocalBoxFuture<'static, Result<ServiceResponse<EitherBody<B>>, Error>>;
}
```

`process` answers the request. `user` is `None` for a request without valid credentials. There are three ways to answer:

| Outcome | Code |
|---------|------|
| Let the request through | `Ok(next(req).await?.map_into_left_body())` |
| Refuse it | `Ok(req.into_response(HttpResponse::Forbidden().finish().map_into_right_body()))` |
| Leave the decision to another authorizer | `self.inner.process(req, user, next)` |

The examples need `futures-util` for `LocalBoxFuture`:

```bash
cargo add futures-util
```

## The Path to Decide On

Read the path with `request_path(&req)`, never with `req.path()`.

`req.path()` is the path as the client sent it, and a client may percent-encode any character. Actix Web decodes the path before it picks the handler, so `/%61dmin/secret` is served by the `/admin/secret` handler, but as a string it does not start with `/admin/`. An authorizer that tests `req.path().starts_with("/admin/")` lets that request through. `request_path` returns the decoded path, the one the router reads.

Behind `SecurityTransform`, the firewall has already answered 400 to the encodings the router does not decode (`%2F`, `%2E`, `%5C`, `%25`), to control characters and to `//`, `/./` and `/../`. The decoded path is therefore the only spelling to check, with one exception: `%2B`. The router does not decode it, the firewall lets it through because it is common in e-mail addresses, and `web::Path` gives the handler a `+`. An authorizer that names a resource containing a `+` compares with the `%2B` and `%2b` spellings too, or leaves it to `RequestMatcherAuthorizer`, which does it for its patterns.

A prefix has its own trap: `starts_with("/admin")` also matches `/administrators`. Compare with `/admin` and `/admin/` as below, or use a pattern.

## Wrapping the URL Rules

The usual case adds one condition to the URL rules. This authorizer serves `/admin` to a list of addresses only, then applies the rules of `RequestMatcherAuthorizer`:

```rust
use std::net::IpAddr;

use actix_security::http::security::{
    request_path, Access, Authorizer, RequestMatcherAuthorizer, User,
};
use actix_web::body::EitherBody;
use actix_web::dev::{ServiceRequest, ServiceResponse};
use actix_web::{Error, HttpResponse};
use futures_util::future::LocalBoxFuture;

/// Serves `/admin` to the listed addresses only, then applies the URL rules
/// of `inner`.
pub struct AdminNetworkAuthorizer {
    inner: RequestMatcherAuthorizer,
    admin_addresses: Vec<IpAddr>,
}

impl<B: 'static> Authorizer<B> for AdminNetworkAuthorizer {
    fn process(
        &self,
        req: ServiceRequest,
        user: Option<&User>,
        next: impl FnOnce(ServiceRequest) -> LocalBoxFuture<'static, Result<ServiceResponse<B>, Error>>
            + 'static,
    ) -> LocalBoxFuture<'static, Result<ServiceResponse<EitherBody<B>>, Error>> {
        let path = request_path(&req);
        if path == "/admin" || path.starts_with("/admin/") {
            let from_admin_network = req
                .peer_addr()
                .is_some_and(|peer| self.admin_addresses.contains(&peer.ip()));
            if !from_admin_network {
                return Box::pin(async move {
                    Ok(req.into_response(HttpResponse::Forbidden().finish().map_into_right_body()))
                });
            }
        }
        self.inner.process(req, user, next)
    }
}

fn admin_network_authorizer() -> AdminNetworkAuthorizer {
    AdminNetworkAuthorizer {
        inner: RequestMatcherAuthorizer::new()
            .http_basic()
            .add_matcher("/admin(/.*)?", Access::new().roles(vec!["ADMIN"]))
            .any_request(Access::new().authenticated()),
        admin_addresses: vec![IpAddr::from([10, 0, 0, 1])],
    }
}
```

`req.peer_addr()` is the address of the TCP connection. Behind a reverse proxy it is the address of the proxy.

## Writing One From Scratch

Without an inner authorizer, `process` has to answer the anonymous request too: a 401 with a challenge, or a redirect to a login page. Here any authenticated user reads and only an `ADMIN` writes:

```rust
use actix_web::http::{header, Method};

/// Any authenticated user reads, only an `ADMIN` writes.
pub struct ReadOnlyUnlessAdmin;

impl<B: 'static> Authorizer<B> for ReadOnlyUnlessAdmin {
    fn process(
        &self,
        req: ServiceRequest,
        user: Option<&User>,
        next: impl FnOnce(ServiceRequest) -> LocalBoxFuture<'static, Result<ServiceResponse<B>, Error>>
            + 'static,
    ) -> LocalBoxFuture<'static, Result<ServiceResponse<EitherBody<B>>, Error>> {
        let Some(user) = user else {
            return Box::pin(async move {
                Ok(req.into_response(
                    HttpResponse::Unauthorized()
                        .append_header((header::WWW_AUTHENTICATE, "Basic realm=\"api\""))
                        .finish()
                        .map_into_right_body(),
                ))
            });
        };

        let reads = matches!(*req.method(), Method::GET | Method::HEAD);
        if reads || user.has_role("ADMIN") {
            Box::pin(async move { Ok(next(req).await?.map_into_left_body()) })
        } else {
            Box::pin(async move {
                Ok(req.into_response(HttpResponse::Forbidden().finish().map_into_right_body()))
            })
        }
    }
}
```

## Decisions That Need I/O

`process` returns a future, so the decision can wait for a database or a policy service. The future is `'static`: it cannot borrow `user`, and it owns the request it will answer. Copy what the decision needs before building it.

```rust
use std::sync::Arc;

/// Asks a policy service, and refuses when it does not answer.
pub struct PolicyAuthorizer {
    policies: Arc<PolicyClient>,
}

impl<B: 'static> Authorizer<B> for PolicyAuthorizer {
    fn process(
        &self,
        req: ServiceRequest,
        user: Option<&User>,
        next: impl FnOnce(ServiceRequest) -> LocalBoxFuture<'static, Result<ServiceResponse<B>, Error>>
            + 'static,
    ) -> LocalBoxFuture<'static, Result<ServiceResponse<EitherBody<B>>, Error>> {
        let Some(username) = user.map(|user| user.get_username().to_string()) else {
            return Box::pin(async move {
                Ok(req.into_response(
                    HttpResponse::Unauthorized()
                        .append_header((header::WWW_AUTHENTICATE, "Basic realm=\"api\""))
                        .finish()
                        .map_into_right_body(),
                ))
            });
        };
        let path = request_path(&req).to_string();
        let policies = Arc::clone(&self.policies);

        Box::pin(async move {
            let allowed = policies.allows(&username, &path).await.unwrap_or(false);
            if allowed {
                Ok(next(req).await?.map_into_left_body())
            } else {
                Ok(req.into_response(HttpResponse::Forbidden().finish().map_into_right_body()))
            }
        })
    }
}
```

`PolicyClient` stands for your own client, with an `async fn allows(&self, username: &str, path: &str) -> Result<bool, E>`. `unwrap_or(false)` is what makes an unreachable policy service refuse the request. The middleware applies no timeout: bound the call in the client.

## Using with SecurityTransform

`config_authorizer` takes a plain `fn`, called once per worker. It cannot capture a variable: build the authorizer inside the function, and keep shared state in a static (`std::sync::LazyLock`).

```rust
use actix_security::http::security::middleware::SecurityTransform;

App::new().wrap(
    SecurityTransform::new()
        .config_authenticator(authenticator)
        .config_authorizer(admin_network_authorizer),
)
```

## Best Practices

1. **Refuse what the code cannot decide.** An error, a missing address or an unknown path refuses the request. Let it through only on a positive answer.
2. **Decide on `request_path`.** See [The Path to Decide On](#the-path-to-decide-on).
3. **Answer the anonymous request.** With `user == None`, respond 401 or redirect, or delegate to `RequestMatcherAuthorizer`, which does both.
4. **Test the refusals.** For each rule, send a request that must be refused, including an encoded spelling of the path (`/%61dmin/secret`) and the path with a trailing slash.
5. **Log without trusting the request.** Format a path or a username taken from the request with `{:?}`, so a line break in it cannot forge a log line.

The three authorizers of this page are compiled and tested in `test/tests/custom_authorizer_tests.rs`.

## Spring Security Comparison

**Spring Security:**
```java
@Component
public class CustomAuthorizationManager implements AuthorizationManager<RequestAuthorizationContext> {
    @Override
    public AuthorizationDecision check(
        Supplier<Authentication> authentication,
        RequestAuthorizationContext context
    ) {
        // Your logic
        return new AuthorizationDecision(allowed);
    }
}
```

**Actix Security:** implement `Authorizer::process` as above. It returns the response instead of a decision, which is why the anonymous case and the refusal are written out.
