# LDAP Authentication

LDAP authentication allows you to authenticate users against an LDAP or Active Directory server.

## Enabling LDAP Authentication

Add the `ldap` feature to your `Cargo.toml`:

```toml
[dependencies]
actix-security = { version = "0.10", features = ["ldap"] }
```

The crate ships no LDAP client. Your application implements the `LdapOperations` trait over the client it uses, such as `ldap3`: see [Writing the Client](#writing-the-client).

## Basic Usage

With the `http-basic` feature (on by default), `LdapAuthenticator` implements `AsyncAuthenticator`: it reads the `Authorization: Basic` header and binds the credentials against the directory. Give it to `SecurityTransform` directly. The middleware awaits the bind, so it never blocks a worker thread.

```rust
use actix_security::http::security::middleware::SecurityTransform;
use actix_security::http::security::web::{Access, RequestMatcherAuthorizer};
use actix_security::http::security::{AuthorizationManager, LdapAuthenticator, LdapConfig};
use actix_web::{App, HttpServer};

fn authenticator() -> LdapAuthenticator {
    let config = LdapConfig::new("ldaps://ldap.example.com")
        .base_dn("dc=example,dc=com")
        .user_search_filter("(uid={0})")
        .bind_dn("cn=admin,dc=example,dc=com")
        .bind_password(std::env::var("LDAP_BIND_PASSWORD").expect("LDAP_BIND_PASSWORD"));

    // DirectoryClient is your implementation of LdapOperations, see below.
    // In tests, use MockLdapClient.
    LdapAuthenticator::new(config, DirectoryClient::default()).expect("valid LDAP configuration")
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

## TLS and Timeouts

Every login sends the password of the user to the directory. `LdapAuthenticator::new` returns `LdapError::ConfigurationError` for an `ldap://` URL, unless one of these is set:

- `use_starttls(true)`: the client upgrades the connection before it sends anything else;
- `dangerous_allow_cleartext()`: passwords cross the network readable. Only for a directory on the same host, or for tests.

`ldaps://` and `ldapi://` (a socket of the host) are accepted as they are, and any other scheme is refused.

A login may take `operation_timeout`, 10 seconds by default, connection included. The authenticator applies it around the client and returns `LdapError::Timeout`, so a directory that stops answering does not hold requests for ever. `connect_timeout` is for the client to apply.

## Writing the Client

`LdapAuthenticator::new` hands the configuration to the client once, through `configure`, then calls `authenticate` for each login. An outline:

```rust
use actix_security::http::security::ldap::{LdapAuthResult, LdapConfig, LdapError, LdapOperations};
use async_trait::async_trait;
use std::sync::Arc;

#[derive(Default)]
struct DirectoryClient {
    config: Arc<LdapConfig>,
}

#[async_trait]
impl LdapOperations for DirectoryClient {
    fn configure(&mut self, config: Arc<LdapConfig>) -> Result<(), LdapError> {
        // Refuse here what the client does not support.
        if config.use_starttls {
            return Err(LdapError::ConfigurationError("StartTLS is not supported".into()));
        }
        self.config = config;
        Ok(())
    }

    async fn authenticate(&self, username: &str, password: &str) -> Result<LdapAuthResult, LdapError> {
        // 1. connect to self.config.url within self.config.connect_timeout
        // 2. bind with the service account, search self.config.full_user_search_base()
        //    with self.config.build_user_filter(username), expect exactly one entry
        //    and read its attributes, self.config.username_attribute included
        // 3. bind as that entry with `password`
        // 4. search self.config.full_group_search_base()
        //    with self.config.build_group_filter(&user_dn)
        // 5. return LdapAuthResult::success(user_dn, attributes).with_groups(group_dns)
        todo!()
    }

    // connect, bind and search are for your own use: the authenticator does
    // not call them.
}
```

The library cannot check what happens on the connection. The client has to:

- verify the certificate of the server, for `ldaps://` and for StartTLS;
- complete StartTLS when `use_starttls` is set, and fail when the server refuses it instead of going on in clear text;
- return a result only after a successful bind with the password of the user, and refuse an empty password;
- refuse a user search that returns several entries;
- close a connection whose exchange was interrupted. When the time is up, the future of `authenticate` is dropped: put back in a pool, that connection would give the late answer to the next login.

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
LdapConfig::new("ldaps://ldap.example.com")
    // For an ldap:// URL
    .use_starttls(false)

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

    // Role configuration: named groups only...
    .group_role_mapping("cn=erp-admins,ou=apps,dc=example,dc=com", "ADMIN")
    // ...or, without any mapping, the names of the groups under the base
    .role_prefix("ROLE_")
    .convert_to_uppercase(true)

    // Timeouts
    .connect_timeout(Duration::from_secs(5))     // Applied by the client
    .operation_timeout(Duration::from_secs(10))  // Applied to the whole login
```

## Active Directory Configuration

For Active Directory, use the preset configuration:

```rust
let config = LdapConfig::active_directory(
    "ldaps://ad.company.com",
    // The domain name, not a DN: the base DN becomes dc=company,dc=com
    "company.com"
)
.bind_dn("cn=service,cn=users,dc=company,dc=com")
.bind_password("service_password");
```

This configures:
- Base DN: built from the domain name
- User search filter: `(sAMAccountName={0})`
- Username attribute: `sAMAccountName`
- Group search filter: `(member:1.2.840.113556.1.4.1941:={0})`, which also finds the groups a user belongs to through other groups

The group search base stays `ou=groups`. Groups are often elsewhere in Active Directory (`cn=Users`, or a unit per department): name them with `group_role_mapping`, or set `group_search_base`.

## User Attributes

The attribute names are public fields of `LdapConfig`. Set them on the value the builder returns:

```rust
let mut config = LdapConfig::new("ldaps://ldap.example.com")
    .base_dn("dc=example,dc=com");

config.username_attribute = "uid".to_string();     // Default: "uid", "sAMAccountName" with active_directory()
config.email_attribute = "mail".to_string();       // Default: "mail"
config.group_role_attribute = "cn".to_string();    // Default: "cn"
```

The username of the `User` is the value of `username_attribute` in the entry, not what the user typed. A directory accepts several spellings of one name (`Alice`, `alice`, an email address if the filter allows it), and an application that keys data or audit logs by username would see as many users. The login fails with `LdapError::SearchFailed` when the entry has no value for the attribute, or several. Pick an attribute that is unique and that users cannot change, and make sure your client asks for it in its search. The builder method `username_attribute()` sets it too.

The `User` also gets the roles of its groups (see below), an `email:<address>` authority when the entry has the email attribute, and a `dn:<entry DN>` authority. `LdapAuthenticator` does not read `display_name_attribute` or the pairs given to `map_attribute()`: they are kept in the configuration for your own `LdapOperations` client.

## Group to Role Mapping

Name the groups you trust, by their full DN, with the role each one gives:

```rust
let config = LdapConfig::new("ldaps://ldap.example.com")
    // ... base configuration
    .group_role_mapping("cn=erp-admins,ou=apps,dc=example,dc=com", "ADMIN")
    .group_role_mapping("cn=erp-users,ou=apps,dc=example,dc=com", "USER");
```

The whole DN is compared. Two spellings of one DN are equal: escapes (`\,` and `\2c`), spaces around the separators, the order of the parts of a multi-valued RDN and the case of ASCII letters do not count. The case of other letters does, so write them as the directory returns them. The role is used as written, without the role prefix. Call the method again for a group that gives several roles. Once one mapping is set, a group without a mapping gives no role.

Without a mapping, the roles come from the names of the groups under the group search base (`group_search_base` followed by `base_dn`): the value of the leading `cn`, in upper case, behind the role prefix. With `base_dn("dc=example,dc=com")` and the default `group_search_base` of `ou=groups`, a member of `cn=admins,ou=groups,dc=example,dc=com` gets the role `ROLE_ADMINS`.

```rust
let config = LdapConfig::new("ldaps://ldap.example.com")
    // ... base configuration
    .role_prefix("")                // Default: "ROLE_"
    .convert_to_uppercase(false);   // Default: true, ASCII letters only

// cn=admins,ou=groups,dc=example,dc=com now gives the role "admins"
```

These groups give no role:

- a group outside the base, and any group when neither `base_dn` nor `group_search_base` is set;
- a group whose DN does not start with the `group_role_attribute`, or starts with a multi-valued RDN such as `cn=admins+ou=sales`;
- a group whose DN cannot be parsed.

Groups in the units below the base count, so whoever may create a group named `admins` in one of them grants `ROLE_ADMINS`. Use the mapping when the administration of groups is delegated.

`LdapAuthenticator::new` refuses a mapping or a group search base that is not a valid DN.

## Testing with MockLdapClient

`MockLdapClient` answers from a list of users in memory. It is behind the `test-util` feature, which `full` does not include, so that it cannot end up in a production build by accident. Turn it on for your tests:

```toml
[dev-dependencies]
actix-security = { version = "0.10", features = ["ldap", "test-util"] }
```

```rust
use actix_security::http::security::MockLdapClient;
use std::collections::HashMap;

let mock = MockLdapClient::new();

// Add test users
mock.add_user(
    "john",
    "password123",
    HashMap::from([
        ("cn".to_string(), vec!["John Doe".to_string()]),
        ("mail".to_string(), vec!["john@example.com".to_string()]),
    ]),
    vec!["cn=users,ou=groups,dc=example,dc=com".to_string()],
);

let authenticator = LdapAuthenticator::new(config, mock)?;
```

The entry gets a `uid` with the name given to `add_user`. The mock opens no connection, so the URL of the configuration only has to be one that `LdapAuthenticator::new` accepts.

## Error Handling

LDAP authentication can fail for various reasons:

```rust
use actix_security::http::security::LdapError;

match result {
    Err(LdapError::ConnectionFailed(_)) => // LDAP server unreachable
    Err(LdapError::Timeout) => // No answer within operation_timeout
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
| `GrantedAuthoritiesMapper` | `.group_role_mapping()` |
| `ActiveDirectoryLdapAuthenticationProvider` | `LdapConfig::active_directory()` |

## Best Practices

1. **Use TLS**: Connect using `ldaps://` or StartTLS, and verify the certificate
2. **Service Account**: Use a dedicated service account for binding
3. **Principle of Least Privilege**: Service account should only have read access
4. **Connection Pooling**: Consider connection pooling for high-traffic applications
5. **Timeout Configuration**: Lower `operation_timeout` if your directory answers quickly: a login holds its request until then
