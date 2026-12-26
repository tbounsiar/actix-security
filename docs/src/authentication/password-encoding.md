# Password Encoding

Never store passwords in plain text. Actix Security provides secure password encoding out of the box.

## The PasswordEncoder Trait

```rust
pub trait PasswordEncoder: Send + Sync {
    /// Encode a raw password.
    fn encode(&self, raw_password: &str) -> String;

    /// Check if a raw password matches an encoded password.
    fn matches(&self, raw_password: &str, encoded_password: &str) -> bool;

    /// Whether the encoded password should be re-encoded. Defaults to `false`.
    fn upgrade_encoding(&self, _encoded_password: &str) -> bool {
        false
    }
}
```

## Available Encoders

### Argon2PasswordEncoder (Recommended)

Uses the Argon2id algorithm, winner of the Password Hashing Competition.

```rust
use actix_security::http::security::{Argon2PasswordEncoder, PasswordEncoder};

let encoder = Argon2PasswordEncoder::new();

// Encode a password
let encoded = encoder.encode("my_secure_password");
// Output: $argon2id$v=19$m=19456,t=2,p=1$...

// Verify a password
assert!(encoder.matches("my_secure_password", &encoded));
assert!(!encoder.matches("wrong_password", &encoded));
```

**Features:**
- Memory-hard (resistant to GPU attacks)
- Argon2id with 19 MiB of memory, 2 iterations and 1 lane by default, the minimum OWASP recommends
- Configurable parameters

```rust
// Memory in KiB, iterations, lanes
let stronger = Argon2PasswordEncoder::with_params(64 * 1024, 3, 4)?;
```

The defaults are the lowest memory and number of iterations accepted. The
highest are 256 MiB, 64 lanes, and a product of memory and iterations of 1 GiB
(4 iterations over 256 MiB, 16 over 64 MiB). Each password check takes that
much memory, and several run at once: see
[Every request costs a password check](./http-basic.md#every-request-costs-a-password-check).

> Requires the `argon2` feature flag (enabled by default).

### BCryptPasswordEncoder

bcrypt with a cost of 12, for stores shared with other frameworks. Prefer
Argon2 for a new application.

```rust
use actix_security::http::security::{BCryptPasswordEncoder, PasswordEncoder};

let encoder = BCryptPasswordEncoder::new();
let encoded = encoder.encode("my_secure_password");
// Output: $2b$12$...
assert!(encoder.matches("my_secure_password", &encoded));

// Each step doubles the time. Costs from 10 to 16 are accepted, any other
// panics
let stronger = BCryptPasswordEncoder::with_cost(13);
```

bcrypt reads the first 72 bytes of a password and ignores the rest. The
encoder ignores nothing: a password over 72 bytes (counted in UTF-8) is first
reduced with HMAC-SHA256 and stored as
`$bcrypt-sha256$v=2,t=2b,r=12$<salt>$<hash>`, the format of Python's passlib.
Such a hash takes 83 characters instead of 60, or 91 with the `{bcrypt}`
prefix of `DelegatingPasswordEncoder`, so check the width of the column, and other bcrypt implementations do not read it.

A `$2b$` hash never matches a password over 72 bytes. Hashes that 0.6 or
another framework made from a longer password hold its first 72 bytes only:
these users cannot log in with their password and have to reset it. Nothing in
the hash tells which users they are. A login page can point to the password
reset whenever it refuses a password over 72 bytes, whatever the account: a
different answer for these accounts alone would tell that they exist.

> Requires the `bcrypt` feature flag.

### Pbkdf2PasswordEncoder

PBKDF2-HMAC-SHA256 with 600,000 iterations (the OWASP minimum; Spring's
`SPRING_SECURITY_v5_8` defaults have 310,000), a 16-byte random salt and a
256-bit hash. Use it when a policy asks for the password hashing function that
NIST approves (SP 800-132); otherwise prefer Argon2. The implementation is the
`pbkdf2` crate, which is not a FIPS 140 validated module: this encoder alone
does not make an application FIPS 140 compliant.

```rust
use actix_security::http::security::{PasswordEncoder, Pbkdf2PasswordEncoder};

let encoder = Pbkdf2PasswordEncoder::new();
let encoded = encoder.encode("my_secure_password");
// Output: $pbkdf2-sha256$i=600000,l=32$<salt>$<hash>
assert!(encoder.matches("my_secure_password", &encoded));

// More iterations: 600,000 to 2,000,000 are accepted
let stronger = Pbkdf2PasswordEncoder::with_iterations(1_000_000)?;
```

`$pbkdf2-sha512$` hashes are verified as well.

> Requires the `pbkdf2` feature flag.

### SCryptPasswordEncoder

scrypt with a CPU cost N = 131072 (the OWASP recommendation; Spring's
`SPRING_SECURITY_v5_8` defaults have 65536), memory cost r = 8, parallelization
p = 1, a 32-byte key and a 16-byte random salt. Each password check uses 128 MiB
of memory (128 * r * N bytes).

```rust
use actix_security::http::security::{PasswordEncoder, SCryptPasswordEncoder};

let encoder = SCryptPasswordEncoder::new();
let encoded = encoder.encode("my_secure_password");
// Output: $scrypt$ln=17,r=8,p=1$<salt>$<hash>
assert!(encoder.matches("my_secure_password", &encoded));

// Custom costs: log2(N), r, p. Half the memory, for twice the passes
let custom = SCryptPasswordEncoder::with_params(16, 8, 2)?;
```

The lowest costs accepted are the ones OWASP lists as equivalent, with r = 8 or
more:

| log2(N) | p | Memory per check |
|---------|---|------------------|
| 17 | 1 | 128 MiB |
| 16 | 2 | 64 MiB |
| 15 | 3 | 32 MiB |
| 14 | 5 | 16 MiB |
| 13 | 10 | 8 MiB |

> Requires the `scrypt` feature flag.

Both encoders write PHC strings. Spring's `Pbkdf2PasswordEncoder` and
`SCryptPasswordEncoder` use their own formats, so hashes copied from a Spring
application cannot be verified and have to be reset or rehashed.

### Stored Hashes

Verification reads the cost from the stored hash, not from the encoder. Hashes
made with a lower cost than an encoder can be built with keep working, and
`upgrade_encoding` returns `true` for them.

A hash that asks for more than the highest cost of its encoder never matches
and is not computed: whoever can write into the user store could otherwise tie
up the server with one login. A hash that gives a parameter twice is refused as
well.

| Algorithm | Refused above |
|-----------|---------------|
| Argon2 | 256 MiB, 1 GiB of memory times iterations, 64 lanes |
| bcrypt | cost 16 |
| PBKDF2 | 2,000,000 iterations |
| scrypt | 256 MiB (128 * r * N), N * r * p = 2^22 (4 times the default), r = 64, p = 16 |

A stored value that an encoder does not evaluate (it cannot be read, or asks for
too much) still costs one hash made with the parameters of the encoder, and is
then refused. Refused at once, it would tell that the account exists, since the
check of an unknown user takes the time of a hash.

The time of a login follows the cost of the stored hash, and the check made for
an unknown user costs what a new hash does. While hashes with a lower cost
remain, the difference can tell which users exist: re-encode them as their
owners log in (see [Migrate Existing Passwords](#2-migrate-existing-passwords)).

### Encoders for Tests

The floors above would slow a test suite down. Each encoder has an
`insecure_for_tests()` constructor with costs far below them:

```rust
let encoder = Argon2PasswordEncoder::insecure_for_tests();
```

> ⚠️ **Warning**: Never use `insecure_for_tests()` in production! Its hashes are
> as easy to crack as a plain digest.

### NoOpPasswordEncoder

Stores passwords in plain text. **Only use for testing!**

```rust
use actix_security::http::security::{NoOpPasswordEncoder, PasswordEncoder};

let encoder = NoOpPasswordEncoder;

let encoded = encoder.encode("password");
assert_eq!(encoded, "password"); // No encoding!

assert!(encoder.matches("password", "password"));
```

> ⚠️ **Warning**: Never use `NoOpPasswordEncoder` in production!

### DelegatingPasswordEncoder

Verifies passwords stored in several formats, selected by an `{id}` prefix on
the stored hash, and encodes new passwords with Argon2 by default. It is the
default encoder of `MemoryAuthenticator`. Without the `argon2` feature, new
passwords are encoded with the first of bcrypt, scrypt and PBKDF2 whose feature
is enabled; with none of them the type does not exist.

```rust
use actix_security::http::security::{DelegatingPasswordEncoder, PasswordEncoder};

let encoder = DelegatingPasswordEncoder::new();

// New passwords are encoded with Argon2
let hash = encoder.encode("password");
assert!(hash.starts_with("{argon2}"));
assert!(encoder.matches("password", &hash));

// Hashes of the other algorithms are accepted
assert!(encoder.matches("password", "{bcrypt}$2b$12$..."));        // bcrypt feature
assert!(encoder.matches("password", "{pbkdf2}$pbkdf2-sha256$..."));  // pbkdf2 feature
assert!(encoder.matches("password", "{scrypt}$scrypt$..."));         // scrypt feature

// Anything else never matches: no plain-text fallback
assert!(!encoder.matches("password", "password"));
assert!(!encoder.matches("password", "{noop}password"));
assert!(!encoder.matches("{null}", "{null}"));
```

Supported prefixes: `{argon2}`, `{bcrypt}`, `{pbkdf2}` and `{scrypt}`, each with
the feature of the same name, and `{null}` (never matches, for accounts that
authenticate externally through SAML, OAuth2 or LDAP). Un-prefixed
`$argon2...`, `$2...`, `$bcrypt-sha256$...`, `$pbkdf2-...` and `$scrypt$...`
hashes are accepted to ease migration of existing stores. Any other stored
value is rejected, as Spring's `DelegatingPasswordEncoder` does for an unknown
id. A rejected value costs one hash of the default encoder.

`{noop}` marks a plain-text password. It is rejected like an unknown prefix
unless the encoder is told to accept it, which prints a warning:

```rust
// For tests and demos: whoever reads the store has the passwords
let encoder = DelegatingPasswordEncoder::new().allow_plain_text_passwords();
assert!(encoder.matches("password", "{noop}password"));
```

New passwords can be encoded with another algorithm, and the encoders can be
replaced to change their parameters.

```rust
let encoder = DelegatingPasswordEncoder::new()
    .pbkdf2_encoder(Pbkdf2PasswordEncoder::with_iterations(1_000_000)?)
    .use_pbkdf2(); // or .use_scrypt(), .use_bcrypt()

let hash = encoder.encode("password");
assert!(hash.starts_with("{pbkdf2}$pbkdf2-sha256$i=1000000"));

// true for hashes from another encoder or with weaker parameters
assert!(encoder.upgrade_encoding("{argon2}$argon2id$..."));
```

## Best Practices

### 1. Use Argon2 for New Applications

```rust
let encoder = Argon2PasswordEncoder::new();
```

### 2. Migrate Existing Passwords

Use `DelegatingPasswordEncoder` to gradually migrate. It reads the `{id}` prefix of each stored hash, so old `{bcrypt}` hashes keep working while new passwords use the default encoder (Argon2). `upgrade_encoding` tells you when a hash should be re-encoded after a successful login:

```rust
use actix_security::http::security::{DelegatingPasswordEncoder, PasswordEncoder};

let encoder = DelegatingPasswordEncoder::new(); // new passwords: {argon2}

if encoder.matches(raw_password, &stored_hash) && encoder.upgrade_encoding(&stored_hash) {
    let new_hash = encoder.encode(raw_password);
    // save new_hash for this user
}
```

It returns `true` for a hash of another encoder than the default one, and for a
hash that is weaker than what the default encoder makes: fewer iterations or
less memory, a lower bcrypt cost, Argon2i or Argon2d, an old version of Argon2.

It knows the built-in encoders only (`argon2`, `bcrypt`, `pbkdf2`, `scrypt`, each behind its feature). To pick another default, use `default_encoder(DefaultEncoder::BCrypt)` or `use_bcrypt()`, `use_pbkdf2()`, `use_scrypt()`: each exists with the feature of its encoder.

### 3. Never Log or Display Passwords

```rust
// Bad - logs the password
log::info!("User {} with password {}", username, password);

// Good - only log non-sensitive data
log::info!("User {} logged in", username);
```

## Spring Security Comparison

| Spring Security | Actix Security |
|-----------------|----------------|
| `PasswordEncoder` | `PasswordEncoder` trait |
| `BCryptPasswordEncoder` | `Argon2PasswordEncoder` |
| `Pbkdf2PasswordEncoder` | `Pbkdf2PasswordEncoder` (PHC format) |
| `SCryptPasswordEncoder` | `SCryptPasswordEncoder` (PHC format) |
| `NoOpPasswordEncoder` | `NoOpPasswordEncoder` |
| `DelegatingPasswordEncoder` | `DelegatingPasswordEncoder` |

**Spring Security:**
```java
@Bean
public PasswordEncoder passwordEncoder() {
    return new BCryptPasswordEncoder();
}
```

**Actix Security:**
```rust
let encoder = Argon2PasswordEncoder::new();
```

## Implementing Custom Encoders

```rust
use actix_security::http::security::PasswordEncoder;

#[derive(Clone)]
pub struct MyCustomEncoder;

impl PasswordEncoder for MyCustomEncoder {
    fn encode(&self, raw_password: &str) -> String {
        // Your encoding logic
        format!("{{custom}}{}", some_hash_function(raw_password))
    }

    fn matches(&self, raw_password: &str, encoded_password: &str) -> bool {
        // Your verification logic
        let expected = self.encode(raw_password);
        constant_time_eq(expected.as_bytes(), encoded_password.as_bytes())
    }
}
```

## Security Considerations

1. **Use strong algorithms** - Argon2id is currently recommended
2. **Use constant-time comparison** - Prevents timing attacks
3. **Salt passwords** - Argon2 does this automatically
4. **Tune the parameters** - `Argon2PasswordEncoder::with_params`, `BCryptPasswordEncoder::with_cost`, `Pbkdf2PasswordEncoder::with_iterations` and `SCryptPasswordEncoder::with_params`. The defaults are the OWASP minimums or above
5. **Re-hash on login** - Upgrade old hashes when users log in
