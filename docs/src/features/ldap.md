# LDAP Authentication

LDAP authentication allows you to authenticate users against an LDAP or Active Directory server.

## Enabling LDAP Authentication

Add the `ldap` feature to your `Cargo.toml`:

```toml
[dependencies]
actix-security = { version = "0.6", features = ["ldap"] }
```

## Basic Usage

With the `http-basic` feature (on by default), `LdapAuthenticator` implements `AsyncAuthenticator`: it reads the `Authorization: Basic` header and binds the credentials against the directory. Give it to `SecurityTransform` directly. The middleware awaits the bind, so it never blocks a worker thread.

```rust
use actix_security::http::security::middleware::SecurityTransform;
use actix_security::http::security::web::{Access, RequestMatcherAuthorizer};
use actix_security::http::security::{
    AuthorizationManager, LdapAuthenticator, LdapConfig, MockLdapClient,
};
use actix_web::{App, HttpServer};

fn authenticator() -> LdapAuthenticator {
    let config = LdapConfig::new("ldap://ldap.example.com:389")
        .base_dn("dc=example,dc=com")
        .user_search_filter("(uid={0})")
        .bind_dn("cn=admin,dc=example,dc=com")
        .bind_password(std::env::var("LDAP_BIND_PASSWORD").expect("LDAP_BIND_PASSWORD"));

    // Any client that implements LdapOperations.
    // For testing, use MockLdapClient; for production, use a real LDAP client
    LdapAuthenticator::new(config, MockLdapClient::new())
}

fn authorizer() -> RequestMatcherAuthorizer {
    AuthorizationManager::request_matcher()
        .http_basic()
        .add_matcher("/admin.*", Access::new().roles(vec!["ROLE_ADMINS"]))
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    HttpServer::new(|| {
        App::new().wrap(
            SecurityTransform::new()
                .config_authenticator(authenticator)
                .config_authorizer(authorizer),
        )
    })
    .bind("127.0.0.1:8080")?
    .run()
    .await
}
```

Wrong credentials, an unknown user and an unreachable server all leave the request anonymous, so the authorizer answers 401 where a user is required. Group memberships become roles as configured below. The `ldap_auth` example (`cargo run -p actix-security-examples --bin ldap_auth`) runs this setup against `MockLdapClient`.

`LdapAuthenticator::authenticate(username, password)` stays available for a login form or any other flow that has the credentials itself.

## Injection Protection

The `{0}` placeholder is escaped before it is substituted:

- `build_user_filter()` and `build_group_filter()` apply `escape_filter()` (RFC 4515): `\`, `*`, `(`, `)` and NUL become `\5c`, `\2a`, `\28`, `\29` and `\00`. A username of `*)(uid=*` yields `(uid=\2a\29\28uid=\2a)` and matches nothing.
- `build_user_dn()` applies `escape_dn()` (RFC 4514): `,`, `+`, `"`, `\`, `<`, `>`, `;`, `=`, a leading `#`, leading and trailing spaces and NUL are backslash-escaped, so `admin,ou=admins` cannot climb out of the configured RDN.

Both functions are public (`actix_security::http::security::ldap::{escape_filter, escape_dn}`) for custom `LdapOperations` implementations. They are the equivalents of Spring's `LdapEncoder.filterEncode` and `LdapEncoder.nameEncode`.

## Empty Passwords and Unknown Users

`LdapAuthenticator::authenticate()` rejects an empty username or password before calling the client. A simple bind with an empty password is an anonymous bind (RFC 4513, section 5.1.2) that most servers accept, which would log anyone in as any user. Implementations of `LdapOperations` must apply the same rule in `bind()` and `authenticate()`; `MockLdapClient` does.

An unknown user is reported as `LdapError::AuthenticationFailed` with the same message as a wrong password, so a login form cannot be used to enumerate accounts.

`LdapConfig` redacts `bind_password` in its `Debug` output.

## Account Lockout

`LdapAuthenticator` does not count failed binds and takes no login attempt guard. The directory decides which spellings name one entry (case, spaces, accents in Active Directory) and says nothing about the entry when a bind fails, so a count kept by the name the client sent could be escaped with another spelling. Turn on the lockout policy of the directory (the `ppolicy` overlay of OpenLDAP, the account lockout threshold of Active Directory), and put a [rate limiter](./rate-limiting.md) in front of the application.

## Configuration Options

```rust
LdapConfig::new("ldap://ldap.example.com:389")
    // Base DN for user searches
    .base_dn("dc=example,dc=com")

    // User search configuration
    .user_search_base("ou=users")
    .user_search_filter("(uid={0})")

    // Service account for binding
    .bind_dn("cn=admin,dc=example,dc=com")
    .bind_password("admin_password")

    // Group configuration
    .group_search_base("ou=groups")
    .group_search_filter("(member={0})")

    // Role configuration
    .role_prefix("ROLE_")
    .convert_to_uppercase(true)

    // Timeouts
    .connect_timeout(Duration::from_secs(5))
    .operation_timeout(Duration::from_secs(10))
```

## Active Directory Configuration

For Active Directory, use the preset configuration:

```rust
let config = LdapConfig::active_directory(
    "ldap://ad.company.com:389",
    // The domain name, not a DN: the base DN becomes dc=company,dc=com
    "company.com"
)
.bind_dn("cn=service,cn=users,dc=company,dc=com")
.bind_password("service_password");
```

This configures:
- Base DN: built from the domain name
- User search filter: `(sAMAccountName={0})`
- Group search filter: `(member:1.2.840.113556.1.4.1941:={0})`, which also finds the groups a user belongs to through other groups

## User Attributes

The attribute names are public fields of `LdapConfig`. Set them on the value the builder returns:

```rust
let mut config = LdapConfig::new("ldap://ldap.example.com:389")
    .base_dn("dc=example,dc=com");

config.email_attribute = "mail".to_string();       // Default: "mail"
config.group_role_attribute = "cn".to_string();    // Default: "cn"
```

The authenticated `User` gets one role per group (see below), an `email:<address>` authority when the entry has the email attribute, and a `dn:<entry DN>` authority. `LdapAuthenticator` does not read `username_attribute`, `display_name_attribute` or the pairs given to `map_attribute()`: they are kept in the configuration for your own `LdapOperations` client.

## Group to Role Mapping

Each group of the user becomes a role: the value of the leading `cn` of the group DN, in upper case, behind the role prefix. A member of `cn=admins,ou=groups,dc=example,dc=com` gets the role `ROLE_ADMINS`.

```rust
let config = LdapConfig::new("ldap://ldap.example.com:389")
    // ... base configuration
    .role_prefix("")                // Default: "ROLE_"
    .convert_to_uppercase(false);   // Default: true

// cn=admins,ou=groups,dc=example,dc=com now gives the role "admins"
```

There is no table from group names to role names: name the roles of your access rules after the groups. A group whose DN does not start with the `group_role_attribute` gives no role.

## Testing with MockLdapClient

For testing without a real LDAP server:

```rust
use actix_security::http::security::MockLdapClient;

let mut mock = MockLdapClient::new();

// Add test users
mock.add_user(
    "john",
    "password123",
    vec![
        ("cn".into(), vec!["John Doe".into()]),
        ("mail".into(), vec!["john@example.com".into()]),
    ],
    vec!["cn=users,ou=groups,dc=example,dc=com".into()],
);

let authenticator = LdapAuthenticator::new(config, mock);
```

## Error Handling

LDAP authentication can fail for various reasons:

```rust
use actix_security::http::security::LdapError;

match result {
    Err(LdapError::ConnectionFailed(_)) => // LDAP server unreachable
    Err(LdapError::BindFailed(_)) => // Invalid service account credentials
    Err(LdapError::AuthenticationFailed(_)) => // Invalid credentials (unknown user or wrong password)
    Err(LdapError::SearchFailed(_)) => // LDAP search error
}
```

`LdapError::UserNotFound` can be returned by an `LdapOperations` client but never by `LdapAuthenticator::authenticate()`, which maps it to `AuthenticationFailed`.

## Spring Security Comparison

| Spring Security | Actix Security |
|-----------------|----------------|
| `LdapAuthenticationProvider` | `LdapAuthenticator` |
| `BasicAuthenticationFilter` + LDAP provider | `LdapAuthenticator` in `SecurityTransform` |
| `LdapContextSource` | `LdapConfig` |
| `LdapUserSearch` | `.user_search_filter()` |
| `DefaultLdapAuthoritiesPopulator` | `.group_search_base()`, `.group_search_filter()`, `.role_prefix()` |
| `ActiveDirectoryLdapAuthenticationProvider` | `LdapConfig::active_directory()` |

## Best Practices

1. **Use TLS**: Connect using `ldaps://` or STARTTLS for production
2. **Service Account**: Use a dedicated service account for binding
3. **Principle of Least Privilege**: Service account should only have read access
4. **Connection Pooling**: Consider connection pooling for high-traffic applications
5. **Timeout Configuration**: Set appropriate timeouts for LDAP operations
