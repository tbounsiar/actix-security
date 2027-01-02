# Installation

## Cargo Dependencies

Add the following to your `Cargo.toml`:

```toml
[dependencies]
actix-security = "0.10"
```

## Feature Flags

| Feature | Default | Description |
|---------|---------|-------------|
| `macros` | ✓ | Procedural macros (`#[secured]`, `#[pre_authorize]`, etc.) |
| `argon2` | ✓ | Enables Argon2 password encoding |
| `bcrypt` | | Enables BCrypt password encoding |
| `pbkdf2` | | Enables PBKDF2 password encoding |
| `scrypt` | | Enables scrypt password encoding |
| `http-basic` | ✓ | Enables HTTP Basic authentication |
| `jwt` | | Enables JWT authentication |
| `session` | | Enables Session-based authentication |
| `oauth2` | | Enables OAuth2/OIDC authentication |
| `one-time-token` | | Enables one-time token login: the service, the delivery and store traits, the in-memory store |
| `full` | | All features enabled |

### Minimal Installation

For a minimal installation without optional features:

```toml
[dependencies]
actix-security = { version = "0.10", default-features = false }
```

This leaves out every password hash. `MemoryAuthenticator::new()`,
`AuthenticationManager::in_memory_authentication()` and
`DelegatingPasswordEncoder` then do not exist: there is no fallback to plain-text
passwords. Enable one hash to get them back, and new passwords are encoded with
it:

```toml
[dependencies]
actix-security = { version = "0.10", default-features = false, features = ["bcrypt", "http-basic"] }
```

With several, the first of Argon2, BCrypt, scrypt and PBKDF2 is the default. To
verify passwords with an encoder of your own, build the authenticator with
`MemoryAuthenticator::with_encoder(encoder)`, which needs no feature.

### Full Installation

For all features:

```toml
[dependencies]
actix-security = { version = "0.10", features = ["full"] }
```

## Compatibility

| Actix Security | Actix Web | Rust |
|----------------|-----------|------|
| 0.10.x | 4.15+ | 1.89+ |
| 0.9.x | 4.15+ | 1.89+ |
| 0.8.x | 4.15+ | 1.89+ |
| 0.7.x | 4.15+ | 1.89+ |
| 0.6.1 | 4.15+ | 1.89+ |
| 0.3.x to 0.6.0 | 4.x | 1.89+ |
| 0.2.3 | 4.x | 1.85+ |
| 0.2.0 to 0.2.2 | 4.x | 1.78+ |
| 0.1.x | 4.x | 1.70+ |

## Crate Overview

The `actix-security` crate provides:

**Core Features:**
- Security middleware (`SecurityTransform`)
- Authentication (`MemoryAuthenticator`, `Authenticator` and `AsyncAuthenticator` traits)
- Authorization (`RequestMatcherAuthorizer`, `Authorizer` trait)
- Password encoding (`Argon2PasswordEncoder`, `DelegatingPasswordEncoder`)
- User model (`User`, `AuthenticatedUser`)
- Security headers middleware (`SecurityHeaders`)
- Security context (`SecurityContext`)
- Expression evaluation

**Procedural Macros (with `macros` feature):**
- `#[secured]` - Role-based method security
- `#[pre_authorize]` - Expression-based method security
- `#[permit_all]` - Marker for public handlers (checks nothing)
- `#[deny_all]` - Block all access
- `#[roles_allowed]` - Java EE style role checks

## Verifying Installation

Create a simple test to verify everything is working:

```rust
use actix_security::http::security::{
    AuthenticationManager, Argon2PasswordEncoder, PasswordEncoder, User
};
use actix_security::secured;

#[test]
fn test_installation() {
    // Test password encoding
    let encoder = Argon2PasswordEncoder::new();
    let encoded = encoder.encode("test");
    assert!(encoder.matches("test", &encoded));

    // Test user creation
    let user = User::with_encoded_password("test", encoded)
        .roles(&["USER".into()]);
    assert_eq!(user.get_username(), "test");
    assert!(user.has_role("USER"));
}
```

Run with:

```bash
cargo test test_installation
```
