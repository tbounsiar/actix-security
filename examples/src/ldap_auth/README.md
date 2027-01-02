# LDAP Authentication Example

This example demonstrates LDAP authentication for enterprise directory integration.

It contacts no LDAP server. `MockLdapClient` answers in its place, from a list of test users in the source. The library ships no LDAP client: [Production Configuration](#production-configuration) shows what you have to write.

## Quick Start

Add these dependencies to your `Cargo.toml`:

```toml
[dependencies]
actix-web = "4"
actix-security = { version = "0.10", features = ["ldap", "test-util"] } # test-util: MockLdapClient, not for production
env_logger = "0.11"
serde_json = "1"
```

## Features

- HTTP Basic credentials checked by `LdapAuthenticator`
- Mock LDAP client in place of a directory
- Roles taken from the names of the groups

## Running the Example

```bash
# From the project root
cargo run --bin ldap_auth

# Or from the examples directory
cargo run -p actix-security-examples --bin ldap_auth
```

The server will start at `http://localhost:8080`.

## Endpoints

| Endpoint | Authorization | Description |
|----------|---------------|-------------|
| `/` | Authenticated | Home page |
| `/admin` | Role: ROLE_ADMINS | Admin dashboard |
| `/profile` | Role: ROLE_USERS | User profile |
| `/health` | None | Health check |

## Test Users (Mock LDAP)

| Username | Password | Groups | Roles |
|----------|----------|--------|-------|
| john.doe | password | users | ROLE_USERS |
| jane.smith | secret | users, managers | ROLE_USERS, ROLE_MANAGERS |
| admin | admin123 | users, admins | ROLE_USERS, ROLE_ADMINS |

## Testing

```bash
# Public health check (200 OK)
curl http://127.0.0.1:8080/health

# Authenticated user
curl -u john.doe:password http://127.0.0.1:8080/

# User profile
curl -u jane.smith:secret http://127.0.0.1:8080/profile

# Admin access
curl -u admin:admin123 http://127.0.0.1:8080/admin

# Non-admin accessing admin (403 Forbidden)
curl -i -u john.doe:password http://127.0.0.1:8080/admin

# Invalid credentials (401 Unauthorized)
curl -i -u invalid:wrong http://127.0.0.1:8080/
```

## Code Overview

```rust
fn ldap_config() -> LdapConfig {
    // Never contacted by the mock client.
    LdapConfig::new("ldaps://ldap.example.com")
        .base_dn("dc=example,dc=com")
        .user_search_base("ou=users")
        .user_search_filter("(uid={0})")
        .group_search_base("ou=groups")
        .group_search_filter("(member={0})")
        .role_prefix("ROLE_")
        .convert_to_uppercase(true)
}

// LdapAuthenticator reads the Basic credentials and binds them against the
// directory. The middleware awaits the bind.
fn authenticator() -> LdapAuthenticator {
    LdapAuthenticator::new(ldap_config(), mock_client()).expect("valid LDAP configuration")
}

App::new().wrap(
    SecurityTransform::new()
        .config_authenticator(authenticator)
        .config_authorizer(authorizer),
)
```

## LDAP Configuration Options

| Option | Description | Example |
|--------|-------------|---------|
| `url` | LDAP server URL | `ldaps://ldap.example.com` |
| `base_dn` | Base DN for searches | `dc=example,dc=com` |
| `user_search_base` | User search base, before the base DN | `ou=users` |
| `user_search_filter` | User search filter | `(uid={0})` |
| `group_search_base` | Group search base | `ou=groups` |
| `group_search_filter` | Group membership filter | `(member={0})` |
| `group_role_mapping` | Role of a group named by its full DN. Once set, the other groups give none | `cn=erp-admins,ou=apps,dc=example,dc=com`, `ADMIN` |
| `role_prefix` | Put before the role made from the name of a group | `ROLE_` |
| `convert_to_uppercase` | Upper case for that name | `true` |

## Spring Security Comparison

| Spring Security | Actix Security |
|-----------------|----------------|
| `LdapAuthenticationProvider` | `LdapAuthenticator` |
| `LdapAuthoritiesPopulator` | Group-to-role mapping |
| `DefaultSpringSecurityContextSource` | `LdapConfig` |
| `LdapTemplate` | Your implementation of `LdapOperations` |

## Production Configuration

Replace the mock with your implementation of `LdapOperations` over an LDAP client such as `ldap3`, and drop the `test-util` feature. An outline (it also needs the `async-trait` crate):

```rust
use actix_security::http::security::{
    LdapAuthResult, LdapAuthenticator, LdapConfig, LdapError, LdapOperations,
};
use async_trait::async_trait;
use std::sync::Arc;

#[derive(Default)]
struct DirectoryClient {
    config: Arc<LdapConfig>,
}

#[async_trait]
impl LdapOperations for DirectoryClient {
    // Called once, by LdapAuthenticator::new. Refuse what you do not support.
    fn configure(&mut self, config: Arc<LdapConfig>) -> Result<(), LdapError> {
        if config.use_starttls {
            return Err(LdapError::ConfigurationError("StartTLS is not supported".into()));
        }
        self.config = config;
        Ok(())
    }

    // Called for each login.
    async fn authenticate(&self, username: &str, password: &str) -> Result<LdapAuthResult, LdapError> {
        // 1. Refuse an empty password: the directory would accept it as an
        //    anonymous bind.
        // 2. Connect to self.config.url and verify the certificate.
        // 3. Bind with self.config.bind_dn and self.config.bind_password.
        // 4. Search self.config.full_user_search_base() with
        //    self.config.build_user_filter(username), which escapes the name.
        //    Expect exactly one entry; read self.config.username_attribute.
        // 5. Bind as that entry with `password`.
        // 6. Search self.config.full_group_search_base() with
        //    self.config.build_group_filter(&user_dn).
        // 7. LdapAuthResult::success(user_dn, attributes).with_groups(group_dns)
        todo!()
    }

    // For your own use: the authenticator does not call these.
    async fn connect(&self) -> Result<(), LdapError> {
        todo!()
    }
    async fn bind(&self, dn: &str, password: &str) -> Result<(), LdapError> {
        todo!()
    }
    async fn search(
        &self,
        base: &str,
        filter: &str,
        attrs: &[&str],
    ) -> Result<Vec<LdapAuthResult>, LdapError> {
        todo!()
    }
}

fn authenticator() -> LdapAuthenticator {
    let config = LdapConfig::new("ldaps://ldap.example.com")
        .base_dn("dc=example,dc=com")
        .user_search_base("ou=users")
        .user_search_filter("(uid={0})")
        .bind_dn("cn=service,ou=apps,dc=example,dc=com")
        .bind_password(std::env::var("LDAP_BIND_PASSWORD").expect("LDAP_BIND_PASSWORD"))
        .group_role_mapping("cn=erp-admins,ou=apps,dc=example,dc=com", "ADMIN");
    LdapAuthenticator::new(config, DirectoryClient::default()).expect("valid LDAP configuration")
}
```

`LdapAuthenticator::new` refuses an `ldap://` URL unless `use_starttls(true)` is set. The [LDAP page of the guide](../../../docs/src/features/ldap.md) lists what the client has to guarantee.

This example also serves plain HTTP on the loopback interface. HTTP Basic sends the directory password with every request: serve the application over HTTPS.

## Related Examples

- [HTTP Basic Authentication](../basic_auth/README.md) - Basic auth
- [SAML Authentication](../saml_auth/README.md) - Enterprise SSO
- [Security Complete](../security_complete/README.md) - Full security setup
