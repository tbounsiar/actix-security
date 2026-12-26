//! LDAP Authentication module.
//!
//! Provides LDAP/Active Directory authentication support.
//!
//! # Spring Security Equivalent
//! `org.springframework.security.ldap` package including:
//! - `LdapAuthenticationProvider`
//! - `LdapUserDetailsService`
//! - `ActiveDirectoryLdapAuthenticationProvider`
//!
//! # Example
//!
//! ```ignore
//! use actix_security::http::security::ldap::{LdapConfig, LdapAuthenticator};
//!
//! let ldap = LdapConfig::new("ldaps://ldap.example.com")
//!     .base_dn("dc=example,dc=com")
//!     .user_search_filter("(uid={0})")
//!     .bind_dn("cn=admin,dc=example,dc=com")
//!     .bind_password("secret");
//!
//! // `my_ldap_client` implements `LdapOperations`: the crate has no client.
//! let authenticator = LdapAuthenticator::new(ldap, my_ldap_client)?;
//! ```
//!
//! # Transport
//!
//! Every login sends a password to the directory.
//! [`LdapAuthenticator::new`] refuses an `ldap://` URL unless
//! [`LdapConfig::use_starttls`] is on or
//! [`LdapConfig::dangerous_allow_cleartext`] is called. The client gets the
//! configuration through [`LdapOperations::configure`] and is the one that
//! opens the connection: see the contract on [`LdapOperations`].
//!
//! # Injection Protection
//!
//! The `{0}` placeholder is escaped before substitution: [`escape_filter`]
//! (RFC 4515) for search filters and [`escape_dn`] (RFC 4514) for the user DN
//! pattern. A username such as `*)(uid=*` therefore cannot widen a search or
//! bind as another entry. Implementations of [`LdapOperations`] must build
//! filters and DNs through [`LdapConfig::build_user_filter`],
//! [`LdapConfig::build_group_filter`] and [`LdapConfig::build_user_dn`] rather
//! than formatting raw input themselves.
//!
//! [`LdapAuthenticator::authenticate`] rejects empty usernames and passwords
//! before contacting the server: a simple bind with an empty password is an
//! anonymous bind (RFC 4513, section 5.1.2) that most servers accept, which
//! would let anyone log in as any user. It also reports an unknown user as
//! `AuthenticationFailed` so that callers cannot enumerate accounts.

#[cfg(any(test, feature = "test-util"))]
use crate::http::security::constant_time::constant_time_eq_str;
use crate::http::security::report::{credential, reason, Event, Report};
use crate::http::security::user::User;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

/// Type alias for mock LDAP user store: (password, attributes, groups)
#[cfg(any(test, feature = "test-util"))]
type MockUserEntry = (String, HashMap<String, Vec<String>>, Vec<String>);

/// Message returned for every credential failure, whatever its cause.
const INVALID_CREDENTIALS: &str = "invalid credentials";

/// Escape a value for substitution into an LDAP search filter (RFC 4515).
///
/// Replaces `\`, `*`, `(`, `)` and NUL with their `\xx` hex escapes so that
/// user-controlled input cannot change the structure of the filter.
///
/// # Spring Security Equivalent
/// `LdapEncoder.filterEncode`
///
/// # Example
///
/// ```ignore
/// assert_eq!(escape_filter("*)(uid=*"), "\\2a\\29\\28uid=\\2a");
/// ```
pub fn escape_filter(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\5c"),
            '*' => out.push_str("\\2a"),
            '(' => out.push_str("\\28"),
            ')' => out.push_str("\\29"),
            '\0' => out.push_str("\\00"),
            _ => out.push(c),
        }
    }
    out
}

/// Escape a value for use as an attribute value inside a distinguished name
/// (RFC 4514).
///
/// Escapes `,`, `+`, `"`, `\`, `<`, `>`, `;` and `=` anywhere, `#` at the
/// start, a space at the start or end, and NUL.
///
/// # Spring Security Equivalent
/// `LdapEncoder.nameEncode`
///
/// # Example
///
/// ```ignore
/// assert_eq!(escape_dn("john,ou=admins"), "john\\,ou\\=admins");
/// ```
pub fn escape_dn(value: &str) -> String {
    let len = value.chars().count();
    let mut out = String::with_capacity(value.len() + 2);
    for (i, c) in value.chars().enumerate() {
        match c {
            ',' | '+' | '"' | '\\' | '<' | '>' | ';' | '=' => {
                out.push('\\');
                out.push(c);
            }
            '#' if i == 0 => out.push_str("\\#"),
            ' ' if i == 0 || i + 1 == len => out.push_str("\\ "),
            '\0' => out.push_str("\\00"),
            _ => out.push(c),
        }
    }
    out
}

/// Attribute type (in lower case) and value (unescaped) of an RDN.
type Ava = (String, String);

/// Parse a DN (RFC 4514) into its RDNs, escapes resolved and spaces around the
/// separators dropped.
///
/// Returns `None` for anything it is not sure to read as the directory does:
/// quoted values, `#` hexadecimal values, unknown escapes, bytes that are not
/// UTF-8. A DN that cannot be read must not match one that can.
fn parse_dn(dn: &str) -> Option<Vec<Vec<Ava>>> {
    let bytes = dn.as_bytes();
    let mut rdns = Vec::new();
    let mut rdn = Vec::new();
    let mut i = 0;
    loop {
        let equals = i + dn[i..].find('=')?;
        let attribute = dn[i..equals].trim_matches(' ');
        if attribute.is_empty()
            || !attribute
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        {
            return None;
        }

        i = equals + 1;
        while bytes.get(i) == Some(&b' ') {
            i += 1;
        }
        if bytes.get(i) == Some(&b'#') {
            return None;
        }
        let mut value = Vec::new();
        // Length without the trailing spaces that are not escaped.
        let mut end = 0;
        while let Some(&byte) = bytes.get(i) {
            match byte {
                b',' | b'+' => break,
                b'"' | b';' | b'<' | b'>' | 0 => return None,
                b'\\' => {
                    let escaped = *bytes.get(i + 1)?;
                    if b" \"#+,;<=>\\".contains(&escaped) {
                        value.push(escaped);
                        i += 1;
                    } else {
                        let hex = |b: u8| (b as char).to_digit(16);
                        let byte = hex(escaped)? * 16 + hex(*bytes.get(i + 2)?)?;
                        value.push(byte as u8);
                        i += 2;
                    }
                    end = value.len();
                }
                _ => {
                    value.push(byte);
                    if byte != b' ' {
                        end = value.len();
                    }
                }
            }
            i += 1;
        }
        value.truncate(end);
        let value = String::from_utf8(value).ok()?;
        rdn.push((attribute.to_ascii_lowercase(), value));

        let separator = bytes.get(i);
        if separator != Some(&b'+') {
            rdns.push(std::mem::take(&mut rdn));
        }
        if separator.is_none() {
            return Some(rdns);
        }
        i += 1;
    }
}

/// Two DNs name the same entry when their keys are equal: ASCII letters in
/// lower case, the parts of a multi-valued RDN sorted.
fn dn_key(rdns: &[Vec<Ava>]) -> Vec<Vec<Ava>> {
    rdns.iter()
        .map(|rdn| {
            let mut rdn: Vec<Ava> = rdn
                .iter()
                .map(|(attribute, value)| (attribute.clone(), value.to_ascii_lowercase()))
                .collect();
            rdn.sort();
            rdn
        })
        .collect()
}

/// Map group DNs to role names: through the mapping when there is one, else
/// from the name of the groups under the group search base.
fn roles_from_groups(groups: &[String], config: &LdapConfig) -> Vec<String> {
    let groups = groups.iter().filter_map(|group| parse_dn(group));

    if !config.group_role_mappings.is_empty() {
        let groups: Vec<_> = groups.map(|group| dn_key(&group)).collect();
        let mut roles = Vec::new();
        for (group, role) in &config.group_role_mappings {
            let mapped = parse_dn(group).is_some_and(|group| groups.contains(&dn_key(&group)));
            if mapped && !roles.contains(role) {
                roles.push(role.clone());
            }
        }
        return roles;
    }

    // Without a base, a group named `admins` anywhere in the directory would
    // give the role.
    let Some(base) = parse_dn(&config.full_group_search_base()) else {
        return Vec::new();
    };
    let base = dn_key(&base);
    let mut roles = Vec::new();
    for group in groups {
        if group.len() <= base.len() || !dn_key(&group).ends_with(&base) {
            continue;
        }
        // `cn=admins+ou=x` is another group than `cn=admins`.
        let [(attribute, name)] = group[0].as_slice() else {
            continue;
        };
        if !attribute.eq_ignore_ascii_case(&config.group_role_attribute) || name.is_empty() {
            continue;
        }
        let name = if config.convert_to_uppercase {
            // Unicode rules would merge names the directory keeps apart,
            // such as `ß` and `ss`.
            name.to_ascii_uppercase()
        } else {
            name.clone()
        };
        let role = format!("{}{}", config.role_prefix, name);
        if !roles.contains(&role) {
            roles.push(role);
        }
    }
    roles
}

/// LDAP connection configuration.
///
/// The `Debug` output redacts `bind_password`.
#[derive(Clone)]
pub struct LdapConfig {
    /// LDAP server URL (e.g., "ldaps://ldap.example.com:636"). `ldap://`
    /// needs `use_starttls` or `dangerous_allow_cleartext`.
    pub url: String,
    /// Base DN for searches (e.g., "dc=example,dc=com")
    pub base_dn: String,
    /// User search base (relative to base_dn)
    pub user_search_base: String,
    /// User search filter (use {0} for username placeholder)
    pub user_search_filter: String,
    /// Group search base (relative to base_dn). Without a group mapping,
    /// only the groups under it give a role.
    pub group_search_base: String,
    /// Group search filter (use {0} for user DN placeholder)
    pub group_search_filter: String,
    /// Group role attribute (e.g., "cn")
    pub group_role_attribute: String,
    /// Pairs of group DN and role. See [`LdapConfig::group_role_mapping`].
    pub group_role_mappings: Vec<(String, String)>,
    /// Bind DN for searching (optional, for bind-then-search)
    pub bind_dn: Option<String>,
    /// Bind password
    pub bind_password: Option<String>,
    /// User DN pattern for direct bind (use {0} for username)
    pub user_dn_pattern: Option<String>,
    /// Connection timeout, applied by the client
    pub connect_timeout: Duration,
    /// Longest time a login may take. See [`LdapConfig::operation_timeout`].
    pub operation_timeout: Duration,
    /// Use StartTLS, applied by the client. See [`LdapConfig::use_starttls`].
    pub use_starttls: bool,
    /// Accept an `ldap://` URL without StartTLS. See
    /// [`LdapConfig::dangerous_allow_cleartext`].
    pub allow_cleartext: bool,
    /// Role prefix (e.g., "ROLE_")
    pub role_prefix: String,
    /// Convert roles to uppercase
    pub convert_to_uppercase: bool,
    /// Attribute whose value names the user. See
    /// [`LdapConfig::username_attribute`].
    pub username_attribute: String,
    /// Email attribute in LDAP
    pub email_attribute: String,
    /// Display name attribute in LDAP
    pub display_name_attribute: String,
    /// Custom attribute mappings
    pub attribute_mappings: HashMap<String, String>,
}

impl std::fmt::Debug for LdapConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LdapConfig")
            .field("url", &self.url)
            .field("base_dn", &self.base_dn)
            .field("user_search_base", &self.user_search_base)
            .field("user_search_filter", &self.user_search_filter)
            .field("group_search_base", &self.group_search_base)
            .field("group_search_filter", &self.group_search_filter)
            .field("group_role_attribute", &self.group_role_attribute)
            .field("group_role_mappings", &self.group_role_mappings)
            .field("bind_dn", &self.bind_dn)
            .field(
                "bind_password",
                &self.bind_password.as_ref().map(|_| "[REDACTED]"),
            )
            .field("user_dn_pattern", &self.user_dn_pattern)
            .field("connect_timeout", &self.connect_timeout)
            .field("operation_timeout", &self.operation_timeout)
            .field("use_starttls", &self.use_starttls)
            .field("allow_cleartext", &self.allow_cleartext)
            .field("role_prefix", &self.role_prefix)
            .field("convert_to_uppercase", &self.convert_to_uppercase)
            .field("username_attribute", &self.username_attribute)
            .field("email_attribute", &self.email_attribute)
            .field("display_name_attribute", &self.display_name_attribute)
            .field("attribute_mappings", &self.attribute_mappings)
            .finish()
    }
}

impl Default for LdapConfig {
    fn default() -> Self {
        Self {
            url: "ldap://localhost:389".to_string(),
            base_dn: String::new(),
            user_search_base: "ou=users".to_string(),
            user_search_filter: "(uid={0})".to_string(),
            group_search_base: "ou=groups".to_string(),
            group_search_filter: "(member={0})".to_string(),
            group_role_attribute: "cn".to_string(),
            group_role_mappings: Vec::new(),
            bind_dn: None,
            bind_password: None,
            user_dn_pattern: None,
            connect_timeout: Duration::from_secs(5),
            operation_timeout: Duration::from_secs(10),
            use_starttls: false,
            allow_cleartext: false,
            role_prefix: "ROLE_".to_string(),
            convert_to_uppercase: true,
            username_attribute: "uid".to_string(),
            email_attribute: "mail".to_string(),
            display_name_attribute: "cn".to_string(),
            attribute_mappings: HashMap::new(),
        }
    }
}

impl LdapConfig {
    /// Create a new LDAP configuration with the server URL.
    ///
    /// Use `ldaps://`, or `ldap://` with
    /// [`use_starttls`](Self::use_starttls).
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            ..Default::default()
        }
    }

    /// Create configuration for Active Directory.
    pub fn active_directory(url: impl Into<String>, domain: impl Into<String>) -> Self {
        let domain = domain.into();
        let base_dn = domain
            .split('.')
            .map(|part| format!("dc={}", part))
            .collect::<Vec<_>>()
            .join(",");

        Self {
            url: url.into(),
            base_dn,
            user_search_filter: "(sAMAccountName={0})".to_string(),
            group_search_filter: "(member:1.2.840.113556.1.4.1941:={0})".to_string(),
            username_attribute: "sAMAccountName".to_string(),
            display_name_attribute: "displayName".to_string(),
            ..Default::default()
        }
    }

    /// Set the base DN.
    pub fn base_dn(mut self, dn: impl Into<String>) -> Self {
        self.base_dn = dn.into();
        self
    }

    /// Set the user search base (relative to base DN).
    pub fn user_search_base(mut self, base: impl Into<String>) -> Self {
        self.user_search_base = base.into();
        self
    }

    /// Set the user search filter.
    pub fn user_search_filter(mut self, filter: impl Into<String>) -> Self {
        self.user_search_filter = filter.into();
        self
    }

    /// Set the group search base (relative to base DN).
    ///
    /// Without [`group_role_mapping`](Self::group_role_mapping), a role is
    /// derived only from the groups under this base. The names of those
    /// groups are then the roles of the application: whoever may create one
    /// there, in a sub-unit included, grants the role.
    pub fn group_search_base(mut self, base: impl Into<String>) -> Self {
        self.group_search_base = base.into();
        self
    }

    /// Set the group search filter.
    pub fn group_search_filter(mut self, filter: impl Into<String>) -> Self {
        self.group_search_filter = filter.into();
        self
    }

    /// Set the attribute of the entry whose value becomes the username, `uid`
    /// by default and `sAMAccountName` with
    /// [`active_directory`](Self::active_directory).
    ///
    /// The client must return it with the entry. A login fails when the entry
    /// has no value for it, or several. Pick one that is unique in the
    /// directory and that users cannot change.
    pub fn username_attribute(mut self, attribute: impl Into<String>) -> Self {
        self.username_attribute = attribute.into();
        self
    }

    /// Give `role` to the members of the group whose DN is `group_dn`.
    ///
    /// Call it once per pair; a group may give several roles. The whole DN
    /// is compared, after normalization: escapes, spaces around the
    /// separators and the case of ASCII letters do not count. `role` is used
    /// as written, without the role prefix.
    ///
    /// Once a mapping is set, a group without one gives no role, wherever it
    /// is. A DN that cannot be parsed is refused by
    /// [`validate`](Self::validate).
    pub fn group_role_mapping(
        mut self,
        group_dn: impl Into<String>,
        role: impl Into<String>,
    ) -> Self {
        self.group_role_mappings
            .push((group_dn.into(), role.into()));
        self
    }

    /// Set the bind DN for searching.
    pub fn bind_dn(mut self, dn: impl Into<String>) -> Self {
        self.bind_dn = Some(dn.into());
        self
    }

    /// Set the bind password.
    pub fn bind_password(mut self, password: impl Into<String>) -> Self {
        self.bind_password = Some(password.into());
        self
    }

    /// Set the user DN pattern for direct bind authentication.
    pub fn user_dn_pattern(mut self, pattern: impl Into<String>) -> Self {
        self.user_dn_pattern = Some(pattern.into());
        self
    }

    /// Set connection timeout.
    ///
    /// The client applies it ([`LdapOperations::configure`]). Whatever the
    /// client does, [`operation_timeout`](Self::operation_timeout) bounds
    /// the login, connection included.
    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Set the longest time a login may take, 10 seconds by default.
    ///
    /// [`LdapAuthenticator`] applies it to the whole call to
    /// [`LdapOperations::authenticate`] and then returns
    /// [`LdapError::Timeout`]. Zero is refused by
    /// [`validate`](Self::validate).
    pub fn operation_timeout(mut self, timeout: Duration) -> Self {
        self.operation_timeout = timeout;
        self
    }

    /// Upgrade the `ldap://` connection with StartTLS.
    ///
    /// The client does the upgrade: this crate only passes the choice on. A
    /// client that cannot must refuse the configuration in
    /// [`LdapOperations::configure`].
    pub fn use_starttls(mut self, use_tls: bool) -> Self {
        self.use_starttls = use_tls;
        self
    }

    /// Accept an `ldap://` URL without StartTLS.
    ///
    /// # Security
    /// The password of every user and the one of the service account cross
    /// the network readable, and whoever can alter the traffic picks who is
    /// logged in and in which groups. Only for a directory on the same host
    /// or for tests.
    pub fn dangerous_allow_cleartext(mut self) -> Self {
        self.allow_cleartext = true;
        self
    }

    /// Checks the configuration. [`LdapAuthenticator::new`] calls it.
    ///
    /// # Errors
    /// [`LdapError::ConfigurationError`] when:
    /// - the URL is not `ldaps://`, `ldapi://` or `ldap://`;
    /// - it is `ldap://` without [`use_starttls`](Self::use_starttls) or
    ///   [`dangerous_allow_cleartext`](Self::dangerous_allow_cleartext);
    /// - [`operation_timeout`](Self::operation_timeout) is zero;
    /// - [`username_attribute`](Self::username_attribute) is empty;
    /// - a DN of [`group_role_mapping`](Self::group_role_mapping), or the
    ///   group search base when there is no mapping, is not a valid DN.
    pub fn validate(&self) -> Result<(), LdapError> {
        let scheme = self.url.split_once("://").map(|(scheme, _)| scheme);
        match scheme.map(str::to_ascii_lowercase).as_deref() {
            // `ldapi` is a socket of this host.
            Some("ldaps" | "ldapi") => {}
            Some("ldap") if self.use_starttls || self.allow_cleartext => {}
            Some("ldap") => {
                return Err(LdapError::ConfigurationError(
                    "an ldap:// URL sends passwords in clear text: use ldaps://, \
                     use_starttls(true) or dangerous_allow_cleartext()"
                        .into(),
                ))
            }
            _ => {
                return Err(LdapError::ConfigurationError(
                    "the URL must start with ldaps://, ldap:// or ldapi://".into(),
                ))
            }
        }
        if self.operation_timeout.is_zero() {
            return Err(LdapError::ConfigurationError(
                "operation_timeout must not be zero".into(),
            ));
        }
        if self.username_attribute.is_empty() {
            return Err(LdapError::ConfigurationError(
                "username_attribute must not be empty".into(),
            ));
        }
        for (group, _) in &self.group_role_mappings {
            if parse_dn(group).is_none() {
                return Err(LdapError::ConfigurationError(format!(
                    "group_role_mapping: {group:?} is not a valid DN"
                )));
            }
        }
        let group_base = self.full_group_search_base();
        if self.group_role_mappings.is_empty()
            && !group_base.is_empty()
            && parse_dn(&group_base).is_none()
        {
            return Err(LdapError::ConfigurationError(format!(
                "the group search base {group_base:?} is not a valid DN"
            )));
        }
        Ok(())
    }

    /// Set the prefix of the roles derived from group names. The roles of
    /// [`group_role_mapping`](Self::group_role_mapping) do not get it.
    pub fn role_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.role_prefix = prefix.into();
        self
    }

    /// Set whether the roles derived from group names are in upper case.
    ///
    /// Only ASCII letters are converted, so that two names the directory
    /// tells apart do not become one role.
    pub fn convert_to_uppercase(mut self, convert: bool) -> Self {
        self.convert_to_uppercase = convert;
        self
    }

    /// Add a custom attribute mapping.
    pub fn map_attribute(
        mut self,
        ldap_attr: impl Into<String>,
        user_attr: impl Into<String>,
    ) -> Self {
        self.attribute_mappings
            .insert(ldap_attr.into(), user_attr.into());
        self
    }

    /// Get the full user search base DN.
    pub fn full_user_search_base(&self) -> String {
        if self.user_search_base.is_empty() {
            self.base_dn.clone()
        } else if self.base_dn.is_empty() {
            self.user_search_base.clone()
        } else {
            format!("{},{}", self.user_search_base, self.base_dn)
        }
    }

    /// Get the full group search base DN.
    pub fn full_group_search_base(&self) -> String {
        if self.group_search_base.is_empty() {
            self.base_dn.clone()
        } else if self.base_dn.is_empty() {
            self.group_search_base.clone()
        } else {
            format!("{},{}", self.group_search_base, self.base_dn)
        }
    }

    /// Build the user search filter with the username substituted for `{0}`.
    ///
    /// The username is escaped with [`escape_filter`] (RFC 4515) first.
    pub fn build_user_filter(&self, username: &str) -> String {
        self.user_search_filter
            .replace("{0}", &escape_filter(username))
    }

    /// Build the group search filter with the user DN substituted for `{0}`.
    ///
    /// The DN is escaped with [`escape_filter`] (RFC 4515) first.
    pub fn build_group_filter(&self, user_dn: &str) -> String {
        self.group_search_filter
            .replace("{0}", &escape_filter(user_dn))
    }

    /// Build the user DN from the pattern with the username substituted for `{0}`.
    ///
    /// The username is escaped with [`escape_dn`] (RFC 4514) first.
    pub fn build_user_dn(&self, username: &str) -> Option<String> {
        self.user_dn_pattern
            .as_ref()
            .map(|pattern| pattern.replace("{0}", &escape_dn(username)))
    }
}

/// LDAP authentication result.
#[derive(Debug, Clone)]
pub struct LdapAuthResult {
    /// Whether authentication succeeded
    pub success: bool,
    /// User DN (if found)
    pub user_dn: Option<String>,
    /// User attributes
    pub attributes: HashMap<String, Vec<String>>,
    /// Group DNs
    pub groups: Vec<String>,
    /// Error message (if failed)
    pub error: Option<String>,
}

impl LdapAuthResult {
    /// Create a successful result.
    pub fn success(user_dn: String, attributes: HashMap<String, Vec<String>>) -> Self {
        Self {
            success: true,
            user_dn: Some(user_dn),
            attributes,
            groups: Vec::new(),
            error: None,
        }
    }

    /// Create a failed result.
    pub fn failure(error: impl Into<String>) -> Self {
        Self {
            success: false,
            user_dn: None,
            attributes: HashMap::new(),
            groups: Vec::new(),
            error: Some(error.into()),
        }
    }

    /// Add groups to the result.
    pub fn with_groups(mut self, groups: Vec<String>) -> Self {
        self.groups = groups;
        self
    }

    /// Get a single attribute value.
    pub fn get_attribute(&self, name: &str) -> Option<&str> {
        self.attributes
            .get(name)
            .and_then(|values| values.first())
            .map(|s| s.as_str())
    }

    /// The name the directory gives to the user: the value of
    /// [`LdapConfig::username_attribute`], whose name is compared without
    /// case, as directories do.
    ///
    /// # Errors
    /// [`LdapError::SearchFailed`] when the entry has no value for it, an
    /// empty one, or several.
    pub fn username(&self, config: &LdapConfig) -> Result<&str, LdapError> {
        let mut values = self
            .attributes
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case(&config.username_attribute))
            .flat_map(|(_, values)| values);
        match (values.next(), values.next()) {
            (Some(username), None) if !username.is_empty() => Ok(username),
            _ => Err(LdapError::SearchFailed(format!(
                "the entry does not have exactly one value for {}",
                config.username_attribute
            ))),
        }
    }

    /// Get all values for an attribute.
    pub fn get_attribute_values(&self, name: &str) -> Option<&Vec<String>> {
        self.attributes.get(name)
    }
}

/// LDAP authentication error.
#[derive(Debug, Clone)]
pub enum LdapError {
    /// Connection failed
    ConnectionFailed(String),
    /// Bind failed (invalid credentials for service account)
    BindFailed(String),
    /// User not found
    UserNotFound(String),
    /// Authentication failed (invalid password)
    AuthenticationFailed(String),
    /// Search failed
    SearchFailed(String),
    /// Configuration error
    ConfigurationError(String),
    /// Timeout
    Timeout,
    /// TLS error
    TlsError(String),
}

impl std::fmt::Display for LdapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LdapError::ConnectionFailed(msg) => write!(f, "LDAP connection failed: {}", msg),
            LdapError::BindFailed(msg) => write!(f, "LDAP bind failed: {}", msg),
            LdapError::UserNotFound(msg) => write!(f, "User not found: {}", msg),
            LdapError::AuthenticationFailed(msg) => write!(f, "Authentication failed: {}", msg),
            LdapError::SearchFailed(msg) => write!(f, "LDAP search failed: {}", msg),
            LdapError::ConfigurationError(msg) => write!(f, "Configuration error: {}", msg),
            LdapError::Timeout => write!(f, "LDAP operation timed out"),
            LdapError::TlsError(msg) => write!(f, "TLS error: {}", msg),
        }
    }
}

impl std::error::Error for LdapError {}

/// Trait for LDAP operations.
///
/// The crate ships no LDAP client: the application implements this trait over
/// the one it uses. [`LdapAuthenticator`] calls [`configure`](Self::configure)
/// once and [`authenticate`](Self::authenticate) for each login; the other
/// methods are there for the implementation and for direct use.
///
/// # What the implementation has to do
///
/// [`LdapAuthenticator`] checks the URL, refuses empty credentials, stops a
/// login after [`LdapConfig::operation_timeout`] and maps the entry to a user.
/// The connection belongs to the implementation, which must:
///
/// - connect to [`LdapConfig::url`], verify the certificate of the server for
///   `ldaps://`, and give up after [`LdapConfig::connect_timeout`];
/// - when [`LdapConfig::use_starttls`] is set, complete StartTLS before
///   sending anything else, and fail with [`LdapError::TlsError`] when the
///   server refuses it, rather than go on in clear text;
/// - bind as the entry of the user with the password given, and return a
///   result only when that bind succeeds;
/// - find the entry with the filter of the configuration and refuse a search
///   that returns several;
/// - return the attributes of the entry with
///   [`LdapConfig::username_attribute`] among them, as read from the
///   directory and never filled in from the name the user typed;
/// - expect the future of `authenticate` to be dropped when the time is up:
///   a connection in the middle of an exchange must be closed, not returned
///   to a pool, where the late answer would be read as the one of the next
///   login.
///
/// # Security
///
/// Implementations must reject an empty `password` in [`bind`](Self::bind)
/// and [`authenticate`](Self::authenticate) instead of sending it: a simple
/// bind with an empty password is an anonymous bind (RFC 4513, section 5.1.2)
/// and succeeds on most servers whatever the DN. [`LdapAuthenticator`] already
/// filters empty passwords, but the client is the last line of defence when
/// it is called directly.
///
/// Filters and DNs built from user input must go through
/// [`LdapConfig::build_user_filter`], [`LdapConfig::build_group_filter`] and
/// [`LdapConfig::build_user_dn`], which escape the placeholder.
#[cfg_attr(feature = "ldap", async_trait::async_trait)]
pub trait LdapOperations: Send + Sync {
    /// Receives the configuration, once, when the authenticator is built.
    ///
    /// Keep what the client needs: the URL, StartTLS, the timeouts, the
    /// service account, the search bases and filters. There is no default
    /// implementation, so that none of them is ignored by mistake.
    ///
    /// # Errors
    /// Return [`LdapError::ConfigurationError`] for an option the client
    /// does not support. [`LdapAuthenticator::new`] returns it.
    fn configure(&mut self, config: Arc<LdapConfig>) -> Result<(), LdapError>;

    /// Connect to the LDAP server.
    async fn connect(&self) -> Result<(), LdapError>;

    /// Bind with credentials.
    ///
    /// Must fail for an empty `password` (see the trait-level security note).
    async fn bind(&self, dn: &str, password: &str) -> Result<(), LdapError>;

    /// Search for entries.
    async fn search(
        &self,
        base: &str,
        filter: &str,
        attrs: &[&str],
    ) -> Result<Vec<LdapAuthResult>, LdapError>;

    /// Authenticate a user and return their info.
    ///
    /// Must fail for an empty `password` (see the trait-level security note).
    async fn authenticate(
        &self,
        username: &str,
        password: &str,
    ) -> Result<LdapAuthResult, LdapError>;
}

/// LDAP Authenticator for actix-security.
///
/// With the `http-basic` feature it implements
/// [`AsyncAuthenticator`](crate::http::security::AsyncAuthenticator) and can
/// be given to `SecurityTransform` directly. Without it, call
/// [`authenticate`](Self::authenticate) from your own login flow.
///
/// # Spring Security Equivalent
/// `LdapAuthenticationProvider`
#[derive(Clone)]
pub struct LdapAuthenticator {
    config: Arc<LdapConfig>,
    #[cfg(feature = "ldap")]
    client: Arc<dyn LdapOperations>,
}

impl LdapAuthenticator {
    /// Create a new LDAP authenticator with configuration and an LDAP client.
    ///
    /// The client receives the configuration through
    /// [`LdapOperations::configure`].
    ///
    /// # Errors
    /// The error of [`LdapConfig::validate`], or the one of the client when
    /// it refuses the configuration.
    #[cfg(feature = "ldap")]
    pub fn new<C: LdapOperations + 'static>(
        config: LdapConfig,
        mut client: C,
    ) -> Result<Self, LdapError> {
        config.validate()?;
        let config = Arc::new(config);
        client.configure(Arc::clone(&config))?;
        Ok(Self {
            config,
            client: Arc::new(client),
        })
    }

    /// Get the configuration.
    pub fn config(&self) -> &LdapConfig {
        &self.config
    }

    /// Authenticate a user and return a User object.
    ///
    /// The username of the `User` is the one of the directory
    /// ([`LdapConfig::username_attribute`]), not `username`: a directory
    /// accepts several spellings of one name, and each would otherwise be
    /// another user for the application.
    ///
    /// Empty usernames and passwords are rejected before the client is called,
    /// and an unknown user is reported as [`LdapError::AuthenticationFailed`]
    /// so that the response does not reveal whether the account exists.
    ///
    /// Must run in a Tokio runtime with its timer enabled, as in Actix Web:
    /// a login longer than [`LdapConfig::operation_timeout`] fails with
    /// [`LdapError::Timeout`].
    #[cfg(feature = "ldap")]
    pub async fn authenticate(&self, username: &str, password: &str) -> Result<User, LdapError> {
        // No middleware sees this login: it is reported here.
        match self.check(username, password).await {
            Ok(user) => {
                Report::new(Event::AuthenticationSuccess)
                    .credential(credential::PASSWORD)
                    .user(user.get_username())
                    .emit();
                Ok(user)
            }
            Err((error, report)) => {
                report.emit();
                Err(error)
            }
        }
    }

    /// The check, with what the audit log is to say when there is no user.
    ///
    /// The name is never in a report: a directory that refuses a bind does
    /// not tell a wrong password from a name it does not have.
    async fn check(&self, username: &str, password: &str) -> Result<User, (LdapError, Report)> {
        let refused = || {
            (
                LdapError::AuthenticationFailed(INVALID_CREDENTIALS.to_string()),
                Report::failure(credential::PASSWORD, reason::BAD_CREDENTIALS).regardless(),
            )
        };
        let failed = |error: LdapError| {
            let report = Report::new(Event::AuthenticationBackendError)
                .credential(credential::PASSWORD)
                .error(&error)
                .regardless();
            (error, report)
        };

        // An empty password would turn the user bind into an anonymous bind
        // (RFC 4513, section 5.1.2), which most servers accept.
        if username.is_empty() || password.is_empty() {
            return Err(refused());
        }

        let login = self.client.authenticate(username, password);
        let result = match actix_web::rt::time::timeout(self.config.operation_timeout, login)
            .await
            .unwrap_or(Err(LdapError::Timeout))
        {
            Ok(result) => result,
            Err(LdapError::UserNotFound(_)) => return Err(refused()),
            // The text of the client goes to the caller, not to the log.
            Err(e @ LdapError::AuthenticationFailed(_)) => return Err((e, refused().1)),
            Err(e) => return Err(failed(e)),
        };

        if !result.success {
            return Err(refused());
        }

        let username = result.username(&self.config).map_err(failed)?;
        Ok(self.build_user_from_result(username, &result))
    }

    /// Build a User from LDAP authentication result.
    fn build_user_from_result(&self, username: &str, result: &LdapAuthResult) -> User {
        let roles = roles_from_groups(&result.groups, &self.config);

        // No local password; `{null}` never matches under `DelegatingPasswordEncoder`.
        let mut user = User::with_encoded_password(username, "{null}".to_string());

        if !roles.is_empty() {
            user = user.roles(&roles);
        }

        if let Some(email) = result.get_attribute(&self.config.email_attribute) {
            user = user.authorities(&[format!("email:{}", email)]);
        }

        if let Some(ref dn) = result.user_dn {
            user = user.authorities(&[format!("dn:{}", dn)]);
        }

        user
    }
}

/// Authenticates `Authorization: Basic` credentials against the directory,
/// so `LdapAuthenticator` can be given directly to `SecurityTransform`.
///
/// Any failure, including an unreachable server, leaves the request
/// anonymous. With the `audit` feature, failures other than wrong
/// credentials are logged as `AUTHENTICATION_BACKEND_ERROR` warnings.
#[cfg(feature = "http-basic")]
impl crate::http::security::AsyncAuthenticator for LdapAuthenticator {
    fn authenticate_request(
        &self,
        req: &actix_web::dev::ServiceRequest,
    ) -> futures_util::future::LocalBoxFuture<'static, Option<User>> {
        let credentials = crate::http::security::http_basic::basic_credentials(req);
        let refusals = crate::http::security::report::Refusals::of(req);
        let authenticator = self.clone();
        Box::pin(async move {
            let (username, password) = credentials?;
            match authenticator.check(&username, &password).await {
                Ok(user) => Some(user),
                Err((_, report)) => {
                    refusals.add(report);
                    None
                }
            }
        })
    }
}

/// Mock LDAP client for testing.
///
/// It keeps the passwords it is given in clear text and opens no connection.
/// It needs the `test-util` feature, which `full` does not turn on: enable
/// it from `[dev-dependencies]` only.
#[cfg(any(test, feature = "test-util"))]
#[derive(Default)]
pub struct MockLdapClient {
    users: std::sync::RwLock<HashMap<String, MockUserEntry>>,
}

#[cfg(any(test, feature = "test-util"))]
impl MockLdapClient {
    /// Create a new mock client.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a test user.
    ///
    /// The entry gets `username` as its `uid`, as its DN says, unless
    /// `attributes` has one. The name is looked up without case, as in a
    /// directory.
    pub fn add_user(
        &self,
        username: &str,
        password: &str,
        attributes: HashMap<String, Vec<String>>,
        groups: Vec<String>,
    ) {
        let mut attributes = attributes;
        attributes
            .entry("uid".to_string())
            .or_insert_with(|| vec![username.to_string()]);
        let mut users = self.users.write().unwrap();
        users.insert(
            username.to_lowercase(),
            (password.to_string(), attributes, groups),
        );
    }
}

#[cfg(any(test, feature = "test-util"))]
#[async_trait::async_trait]
impl LdapOperations for MockLdapClient {
    fn configure(&mut self, _config: Arc<LdapConfig>) -> Result<(), LdapError> {
        Ok(())
    }

    async fn connect(&self) -> Result<(), LdapError> {
        Ok(())
    }

    async fn bind(&self, _dn: &str, password: &str) -> Result<(), LdapError> {
        if password.is_empty() {
            return Err(LdapError::BindFailed(INVALID_CREDENTIALS.to_string()));
        }
        Ok(())
    }

    async fn search(
        &self,
        _base: &str,
        _filter: &str,
        _attrs: &[&str],
    ) -> Result<Vec<LdapAuthResult>, LdapError> {
        Ok(Vec::new())
    }

    async fn authenticate(
        &self,
        username: &str,
        password: &str,
    ) -> Result<LdapAuthResult, LdapError> {
        if password.is_empty() {
            return Err(LdapError::AuthenticationFailed(
                INVALID_CREDENTIALS.to_string(),
            ));
        }

        let users = self.users.read().unwrap();

        match users.get(&username.to_lowercase()) {
            Some((stored_password, attributes, groups))
                if constant_time_eq_str(stored_password, password) =>
            {
                let uid = attributes
                    .get("uid")
                    .and_then(|values| values.first())
                    .map_or(username, String::as_str);
                Ok(LdapAuthResult::success(
                    format!("uid={},ou=users,dc=example,dc=com", escape_dn(uid)),
                    attributes.clone(),
                )
                .with_groups(groups.clone()))
            }
            Some(_) => Err(LdapError::AuthenticationFailed(
                INVALID_CREDENTIALS.to_string(),
            )),
            None => Err(LdapError::UserNotFound(username.to_string())),
        }
    }
}

/// LDAP context mapper for custom user creation.
pub trait LdapContextMapper: Send + Sync {
    /// Map LDAP result to a User. Pass the name of
    /// [`LdapAuthResult::username`], not the one the user typed.
    fn map_user(&self, username: &str, result: &LdapAuthResult, config: &LdapConfig) -> User;
}

/// Default context mapper.
#[derive(Default)]
pub struct DefaultLdapContextMapper;

impl LdapContextMapper for DefaultLdapContextMapper {
    fn map_user(&self, username: &str, result: &LdapAuthResult, config: &LdapConfig) -> User {
        let roles = roles_from_groups(&result.groups, config);
        User::with_encoded_password(username, "{null}".to_string()).roles(&roles)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mock_with_user(username: &str, password: &str, groups: &[&str]) -> MockLdapClient {
        let client = MockLdapClient::new();
        let mut attrs = HashMap::new();
        attrs.insert("cn".to_string(), vec!["Test User".to_string()]);
        attrs.insert("mail".to_string(), vec!["test@example.com".to_string()]);
        client.add_user(
            username,
            password,
            attrs,
            groups.iter().map(|g| g.to_string()).collect(),
        );
        client
    }

    #[test]
    fn test_ldap_config_builder() {
        let config = LdapConfig::new("ldap://localhost:389")
            .base_dn("dc=example,dc=com")
            .user_search_filter("(uid={0})")
            .bind_dn("cn=admin,dc=example,dc=com")
            .bind_password("secret");

        assert_eq!(config.url, "ldap://localhost:389");
        assert_eq!(config.base_dn, "dc=example,dc=com");
        assert_eq!(
            config.bind_dn,
            Some("cn=admin,dc=example,dc=com".to_string())
        );
    }

    #[test]
    fn test_debug_redacts_bind_password() {
        let config = LdapConfig::new("ldap://localhost:389")
            .bind_dn("cn=admin,dc=example,dc=com")
            .bind_password("hunter2-bind");

        let debug = format!("{:?}", config);
        assert!(!debug.contains("hunter2-bind"));
        assert!(debug.contains("bind_password: Some(\"[REDACTED]\")"));
        assert!(debug.contains("cn=admin,dc=example,dc=com"));

        let debug = format!("{:?}", LdapConfig::new("ldap://localhost:389"));
        assert!(debug.contains("bind_password: None"));
    }

    #[test]
    fn test_active_directory_config() {
        let config = LdapConfig::active_directory("ldap://dc.example.com", "example.com");

        assert_eq!(config.base_dn, "dc=example,dc=com");
        assert_eq!(config.user_search_filter, "(sAMAccountName={0})");
        assert_eq!(config.username_attribute, "sAMAccountName");
    }

    #[test]
    fn test_escape_filter() {
        assert_eq!(escape_filter("john"), "john");
        assert_eq!(escape_filter("*)(uid=*"), "\\2a\\29\\28uid=\\2a");
        assert_eq!(escape_filter("a\\b"), "a\\5cb");
        assert_eq!(escape_filter("a\0b"), "a\\00b");
        assert_eq!(escape_filter("Jöhn Dœ"), "Jöhn Dœ");
    }

    #[test]
    fn test_escape_dn() {
        assert_eq!(escape_dn("john"), "john");
        assert_eq!(
            escape_dn("a,b+c\"d\\e<f>g;h=i"),
            "a\\,b\\+c\\\"d\\\\e\\<f\\>g\\;h\\=i"
        );
        assert_eq!(escape_dn("#john"), "\\#john");
        assert_eq!(escape_dn("jo#hn"), "jo#hn");
        assert_eq!(escape_dn(" john "), "\\ john\\ ");
        assert_eq!(escape_dn("jo hn"), "jo hn");
        assert_eq!(escape_dn("a\0b"), "a\\00b");
        assert_eq!(escape_dn(" "), "\\ ");
        assert_eq!(escape_dn(""), "");
    }

    #[test]
    fn test_build_user_filter() {
        let config = LdapConfig::new("ldap://localhost").user_search_filter("(uid={0})");

        assert_eq!(config.build_user_filter("john"), "(uid=john)");
    }

    #[test]
    fn test_build_user_filter_escapes_injection() {
        let config = LdapConfig::new("ldap://localhost").user_search_filter("(uid={0})");

        assert_eq!(
            config.build_user_filter("*)(uid=*))(|(uid=*"),
            "(uid=\\2a\\29\\28uid=\\2a\\29\\29\\28|\\28uid=\\2a)"
        );
        assert_eq!(config.build_user_filter("*"), "(uid=\\2a)");
    }

    #[test]
    fn test_build_group_filter_escapes_dn() {
        let config = LdapConfig::new("ldap://localhost").group_search_filter("(member={0})");

        assert_eq!(
            config.build_group_filter("uid=john,ou=users,dc=example,dc=com"),
            "(member=uid=john,ou=users,dc=example,dc=com)"
        );
        assert_eq!(
            config.build_group_filter("uid=a\\,b,ou=users"),
            "(member=uid=a\\5c,b,ou=users)"
        );
        assert_eq!(
            config.build_group_filter("uid=*,ou=users"),
            "(member=uid=\\2a,ou=users)"
        );
    }

    #[test]
    fn test_build_user_dn() {
        let config = LdapConfig::new("ldap://localhost")
            .user_dn_pattern("uid={0},ou=users,dc=example,dc=com");

        assert_eq!(
            config.build_user_dn("john"),
            Some("uid=john,ou=users,dc=example,dc=com".to_string())
        );
    }

    #[test]
    fn test_build_user_dn_escapes_injection() {
        let config = LdapConfig::new("ldap://localhost")
            .user_dn_pattern("uid={0},ou=users,dc=example,dc=com");

        assert_eq!(
            config.build_user_dn("admin,ou=admins"),
            Some("uid=admin\\,ou\\=admins,ou=users,dc=example,dc=com".to_string())
        );
        assert_eq!(
            LdapConfig::new("ldap://localhost").build_user_dn("john"),
            None
        );
    }

    #[test]
    fn test_ldap_auth_result() {
        let mut attrs = HashMap::new();
        attrs.insert("cn".to_string(), vec!["John Doe".to_string()]);
        attrs.insert("mail".to_string(), vec!["john@example.com".to_string()]);

        let result = LdapAuthResult::success("uid=john,dc=example,dc=com".to_string(), attrs)
            .with_groups(vec!["cn=admins,ou=groups,dc=example,dc=com".to_string()]);

        assert!(result.success);
        assert_eq!(result.get_attribute("cn"), Some("John Doe"));
        assert_eq!(result.get_attribute("mail"), Some("john@example.com"));
        assert_eq!(result.groups.len(), 1);
    }

    #[tokio::test]
    async fn test_mock_ldap_client() {
        let client = MockLdapClient::new();

        let mut attrs = HashMap::new();
        attrs.insert("cn".to_string(), vec!["Test User".to_string()]);

        client.add_user(
            "testuser",
            "password123",
            attrs,
            vec!["cn=users,ou=groups,dc=example,dc=com".to_string()],
        );

        let result = client.authenticate("testuser", "password123").await;
        assert!(result.is_ok());

        let result = client.authenticate("testuser", "wrongpass").await;
        assert!(result.is_err());

        let result = client.authenticate("unknown", "password").await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_mock_client_rejects_empty_password() {
        let client = mock_with_user("empty", "", &[]);

        assert!(matches!(
            client.authenticate("empty", "").await,
            Err(LdapError::AuthenticationFailed(_))
        ));
        assert!(matches!(
            client
                .bind("uid=empty,ou=users,dc=example,dc=com", "")
                .await,
            Err(LdapError::BindFailed(_))
        ));
    }

    #[tokio::test]
    async fn test_authenticator_success_maps_roles() {
        let client = mock_with_user(
            "john",
            "password123",
            &[
                "cn=users,ou=groups,dc=example,dc=com",
                "CN=Admins,OU=Groups,DC=example,DC=com",
                "ou=not-a-group,dc=example,dc=com",
            ],
        );
        let authenticator = LdapAuthenticator::new(
            LdapConfig::new("ldaps://localhost").base_dn("dc=example,dc=com"),
            client,
        )
        .unwrap();

        let user = authenticator
            .authenticate("john", "password123")
            .await
            .unwrap();
        assert_eq!(user.get_username(), "john");
        assert!(user.has_role("ROLE_USERS"));
        assert!(user.has_role("ROLE_ADMINS"));
        assert_eq!(user.get_roles().len(), 2);
        assert!(user.has_authority("email:test@example.com"));
        assert!(user.has_authority("dn:uid=john,ou=users,dc=example,dc=com"));
    }

    #[tokio::test]
    async fn test_principal_is_the_name_of_the_directory() {
        let login = |attribute: &str, values: &[&str], config_attribute: &str| {
            let client = MockLdapClient::new();
            let values = values.iter().map(|value| value.to_string()).collect();
            client.add_user(
                "john",
                "password123",
                HashMap::from([(attribute.to_string(), values)]),
                Vec::new(),
            );
            let config = LdapConfig::new("ldaps://localhost").username_attribute(config_attribute);
            let authenticator = LdapAuthenticator::new(config, client).unwrap();
            async move { authenticator.authenticate("JOHN", "password123").await }
        };

        for (attribute, config_attribute) in [("uid", "uid"), ("employeeNumber", "employeenumber")]
        {
            let user = login(attribute, &["John"], config_attribute).await;
            let user = user.unwrap();
            assert_eq!(user.get_username(), "John");
            assert!(!format!("{:?}", user.get_authorities()).contains("JOHN"));
        }
        // One attribute under two spellings has two values.
        let twice = login("UID", &["John"], "uid").await;
        assert!(matches!(twice, Err(LdapError::SearchFailed(_))));

        for values in [&[][..], &[""][..], &["john", "jsmith"][..]] {
            let result = login("employeeNumber", values, "employeeNumber").await;
            assert!(
                matches!(result, Err(LdapError::SearchFailed(ref message))
                    if !message.to_lowercase().contains("john")),
                "{values:?}"
            );
        }
        let missing = login("mail", &["john@example.com"], "employeeNumber").await;
        assert!(matches!(missing, Err(LdapError::SearchFailed(_))));

        let unset = LdapConfig::new("ldaps://localhost").username_attribute("");
        assert!(unset.validate().is_err());
    }

    #[tokio::test]
    async fn test_authenticator_rejects_empty_password_before_client() {
        struct PanickingClient;

        #[async_trait::async_trait]
        impl LdapOperations for PanickingClient {
            fn configure(&mut self, _config: Arc<LdapConfig>) -> Result<(), LdapError> {
                Ok(())
            }

            async fn connect(&self) -> Result<(), LdapError> {
                Ok(())
            }
            async fn bind(&self, _dn: &str, _password: &str) -> Result<(), LdapError> {
                panic!("bind must not be reached");
            }
            async fn search(
                &self,
                _base: &str,
                _filter: &str,
                _attrs: &[&str],
            ) -> Result<Vec<LdapAuthResult>, LdapError> {
                panic!("search must not be reached");
            }
            async fn authenticate(
                &self,
                _username: &str,
                _password: &str,
            ) -> Result<LdapAuthResult, LdapError> {
                panic!("authenticate must not be reached");
            }
        }

        let authenticator =
            LdapAuthenticator::new(LdapConfig::new("ldaps://localhost"), PanickingClient).unwrap();

        assert!(matches!(
            authenticator.authenticate("john", "").await,
            Err(LdapError::AuthenticationFailed(_))
        ));
        assert!(matches!(
            authenticator.authenticate("", "password").await,
            Err(LdapError::AuthenticationFailed(_))
        ));
    }

    #[tokio::test]
    async fn test_authenticator_hides_unknown_user() {
        let client = mock_with_user("john", "password123", &[]);
        let authenticator =
            LdapAuthenticator::new(LdapConfig::new("ldaps://localhost"), client).unwrap();

        let unknown = authenticator.authenticate("nobody", "password123").await;
        let wrong_password = authenticator.authenticate("john", "wrong").await;

        let unknown_msg = match unknown {
            Err(LdapError::AuthenticationFailed(msg)) => msg,
            other => panic!("expected AuthenticationFailed, got {:?}", other),
        };
        let wrong_msg = match wrong_password {
            Err(LdapError::AuthenticationFailed(msg)) => msg,
            other => panic!("expected AuthenticationFailed, got {:?}", other),
        };
        assert_eq!(unknown_msg, wrong_msg);
        assert!(!unknown_msg.contains("nobody"));
    }

    #[tokio::test]
    async fn test_authenticator_propagates_other_errors() {
        struct DownClient;

        #[async_trait::async_trait]
        impl LdapOperations for DownClient {
            fn configure(&mut self, _config: Arc<LdapConfig>) -> Result<(), LdapError> {
                Ok(())
            }

            async fn connect(&self) -> Result<(), LdapError> {
                Err(LdapError::ConnectionFailed("refused".into()))
            }
            async fn bind(&self, _dn: &str, _password: &str) -> Result<(), LdapError> {
                Err(LdapError::ConnectionFailed("refused".into()))
            }
            async fn search(
                &self,
                _base: &str,
                _filter: &str,
                _attrs: &[&str],
            ) -> Result<Vec<LdapAuthResult>, LdapError> {
                Err(LdapError::ConnectionFailed("refused".into()))
            }
            async fn authenticate(
                &self,
                _username: &str,
                _password: &str,
            ) -> Result<LdapAuthResult, LdapError> {
                Err(LdapError::ConnectionFailed("refused".into()))
            }
        }

        let authenticator =
            LdapAuthenticator::new(LdapConfig::new("ldaps://localhost"), DownClient).unwrap();
        assert!(matches!(
            authenticator.authenticate("john", "password").await,
            Err(LdapError::ConnectionFailed(_))
        ));
    }

    #[test]
    fn test_cleartext_url_is_refused() {
        let refused = |config: LdapConfig| {
            matches!(
                LdapAuthenticator::new(config, MockLdapClient::new()),
                Err(LdapError::ConfigurationError(_))
            )
        };

        assert!(refused(LdapConfig::default()));
        assert!(refused(LdapConfig::new("ldap://ldap.example.com")));
        assert!(refused(LdapConfig::new("LDAP://ldap.example.com")));
        assert!(refused(LdapConfig::active_directory(
            "ldap://dc.example.com",
            "example.com"
        )));
        assert!(!refused(
            LdapConfig::new("ldap://ldap.example.com").use_starttls(true)
        ));
        assert!(!refused(
            LdapConfig::new("ldap://localhost").dangerous_allow_cleartext()
        ));
        assert!(!refused(LdapConfig::new("ldaps://ldap.example.com")));
        assert!(!refused(LdapConfig::new("LDAPS://ldap.example.com")));
        assert!(!refused(LdapConfig::new("ldapi://%2Frun%2Fslapd.sock")));

        // The opt-out is about TLS, not about any scheme.
        for url in ["", "ldap.example.com:389", "http://ldap.example.com"] {
            assert!(
                refused(LdapConfig::new(url).dangerous_allow_cleartext()),
                "{url}"
            );
        }
        assert!(refused(
            LdapConfig::new("ldaps://ldap.example.com").operation_timeout(Duration::ZERO)
        ));
    }

    /// Client without StartTLS that never answers.
    struct StuckClient(Option<Arc<LdapConfig>>);

    #[async_trait::async_trait]
    impl LdapOperations for StuckClient {
        fn configure(&mut self, config: Arc<LdapConfig>) -> Result<(), LdapError> {
            if config.use_starttls {
                return Err(LdapError::ConfigurationError("no StartTLS".into()));
            }
            self.0 = Some(config);
            Ok(())
        }
        async fn connect(&self) -> Result<(), LdapError> {
            Ok(())
        }
        async fn bind(&self, _dn: &str, _password: &str) -> Result<(), LdapError> {
            Ok(())
        }
        async fn search(
            &self,
            _base: &str,
            _filter: &str,
            _attrs: &[&str],
        ) -> Result<Vec<LdapAuthResult>, LdapError> {
            Ok(Vec::new())
        }
        async fn authenticate(
            &self,
            _username: &str,
            _password: &str,
        ) -> Result<LdapAuthResult, LdapError> {
            assert_eq!(self.0.as_ref().unwrap().url, "ldaps://localhost");
            std::future::pending().await
        }
    }

    #[tokio::test]
    async fn test_client_gets_the_configuration_and_a_deadline() {
        let refused = LdapAuthenticator::new(
            LdapConfig::new("ldap://localhost").use_starttls(true),
            StuckClient(None),
        );
        assert!(matches!(refused, Err(LdapError::ConfigurationError(_))));

        let authenticator = LdapAuthenticator::new(
            LdapConfig::new("ldaps://localhost").operation_timeout(Duration::from_millis(20)),
            StuckClient(None),
        )
        .unwrap();
        let login = authenticator.authenticate("john", "password");
        let result = actix_web::rt::time::timeout(Duration::from_secs(10), login)
            .await
            .expect("the authenticator stops waiting by itself");
        assert!(matches!(result, Err(LdapError::Timeout)));
    }

    fn same_entry(a: &str, b: &str) -> bool {
        match (parse_dn(a), parse_dn(b)) {
            (Some(a), Some(b)) => dn_key(&a) == dn_key(&b),
            _ => false,
        }
    }

    #[test]
    fn test_parse_dn() {
        let ava = |attribute: &str, value: &str| (attribute.to_string(), value.to_string());

        assert_eq!(
            parse_dn("CN = Sales\\, EMEA , ou=a\\2cb+l=x\\ ,dc=com").unwrap(),
            vec![
                vec![ava("cn", "Sales, EMEA")],
                vec![ava("ou", "a,b"), ava("l", "x ")],
                vec![ava("dc", "com")],
            ]
        );
        assert_eq!(
            parse_dn("cn=J\\c3\\b6\\+rn").unwrap(),
            vec![vec![ava("cn", "J\u{f6}+rn")]]
        );
        assert_eq!(
            parse_dn("cn=a\\,ou\\=groups").unwrap(),
            vec![vec![ava("cn", "a,ou=groups")]]
        );

        for bad in [
            "",
            "admins",
            "cn=a,",
            "cn=a,,dc=com",
            "=a",
            "c n=a",
            "cn=a+",
            "cn=trailing\\",
            "cn=a\\2",
            "cn=a\\zz",
            "cn=a\\ff",
            "cn=\"a,ou=groups\"",
            "cn=#0403616263",
            "cn=a;ou=b",
            "cn=\u{e9}\\",
        ] {
            assert!(parse_dn(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn test_dn_comparison() {
        let group = "cn=Sales\\, EMEA,ou=groups,dc=example,dc=com";
        assert!(same_entry(
            group,
            "CN=sales\\2C emea, OU=Groups, DC=Example, DC=com"
        ));
        assert!(same_entry("cn=a+uid=b,dc=com", "UID=b + cn=A,dc=com"));

        assert!(!same_entry(group, "cn=Sales\\, EMEA,dc=example,dc=com"));
        // The separators of one are text in the other.
        assert!(!same_entry("cn=a\\,ou\\=b,dc=com", "cn=a,ou=b,dc=com"));
        assert!(!same_entry("cn=a\\+uid\\=b,dc=com", "cn=a+uid=b,dc=com"));
        // Two entries of a directory: only ASCII case is folded.
        assert!(!same_entry("cn=gro\u{df}", "cn=gross"));
        assert!(!same_entry("cn=\u{c9}t\u{e9}", "cn=\u{e9}t\u{e9}"));
        assert!(!same_entry("cn=a\\ ", "cn=a"));
    }

    fn roles(config: &LdapConfig, groups: &[&str]) -> Vec<String> {
        let groups: Vec<String> = groups.iter().map(|group| group.to_string()).collect();
        roles_from_groups(&groups, config)
    }

    #[test]
    fn test_roles_from_group_names() {
        let config = LdapConfig::new("ldaps://localhost").base_dn("dc=example,dc=com");
        let groups = [
            "cn=Sales\\, EMEA,ou=groups,dc=example,dc=com",
            "cn=dev\\2cops,ou=groups,dc=example,dc=com",
            "cn=gro\u{df},ou=groups,dc=example,dc=com",
            "ou=groups,dc=example,dc=com",
            "ou=unit,ou=groups,dc=example,dc=com",
            "garbage",
        ];

        assert_eq!(
            roles(&config, &groups),
            ["ROLE_SALES, EMEA", "ROLE_DEV,OPS", "ROLE_GRO\u{df}"]
        );
        let config = config.role_prefix("").convert_to_uppercase(false);
        assert_eq!(
            roles(&config, &groups),
            ["Sales, EMEA", "dev,ops", "gro\u{df}"]
        );
    }

    #[test]
    fn test_only_groups_under_the_base_give_a_role() {
        let config = LdapConfig::new("ldaps://localhost").base_dn("dc=example,dc=com");
        assert_eq!(
            roles(&config, &["CN=Admins, OU=Groups, DC=example, DC=com"]),
            ["ROLE_ADMINS"]
        );
        for elsewhere in [
            "cn=admins,ou=self-service,dc=example,dc=com",
            "cn=admins,dc=example,dc=com",
            "cn=admins,ou=groups,dc=evil,dc=com",
            // The base is part of a value.
            "cn=admins\\,ou\\=groups\\,dc\\=example\\,dc\\=com",
            "cn=admins,ou=x\\,ou\\=groups,dc=example,dc=com",
            // Another entry than cn=admins, under the base.
            "cn=admins+uid=mallory,ou=groups,dc=example,dc=com",
        ] {
            assert!(roles(&config, &[elsewhere]).is_empty(), "{elsewhere}");
        }

        // No base DN, then no base at all.
        let config = LdapConfig::new("ldaps://localhost");
        let group = ["cn=admins,ou=groups,dc=example,dc=com"];
        assert!(roles(&config, &group).is_empty());
        assert!(roles(&config.clone().group_search_base(""), &group).is_empty());
        assert_eq!(
            roles(
                &config.group_search_base("ou=groups,dc=example,dc=com"),
                &group
            ),
            ["ROLE_ADMINS"]
        );
    }

    #[test]
    fn test_group_role_mapping() {
        let config = LdapConfig::new("ldaps://localhost")
            .base_dn("dc=example,dc=com")
            .group_role_mapping("cn=erp-admins,ou=apps,dc=example,dc=com", "ADMIN")
            .group_role_mapping("cn=erp-admins,ou=apps,dc=example,dc=com", "Auditor")
            .group_role_mapping("cn=staff,ou=groups,dc=example,dc=com", "ADMIN");
        assert!(config.validate().is_ok());

        assert_eq!(
            roles(
                &config,
                &[
                    "CN=ERP-Admins, OU=Apps, DC=example, DC=com",
                    "cn=staff,ou=groups,dc=example,dc=com",
                ]
            ),
            ["ADMIN", "Auditor"]
        );
        // Unmapped groups give nothing, under the base or not.
        assert!(roles(
            &config,
            &[
                "cn=admin,ou=groups,dc=example,dc=com",
                "cn=erp-admins,ou=groups,dc=example,dc=com",
                "cn=erp-admins+uid=mallory,ou=apps,dc=example,dc=com",
            ]
        )
        .is_empty());
    }

    #[test]
    fn test_invalid_group_dns_are_refused() {
        let config = LdapConfig::new("ldaps://localhost");
        let refused =
            |config: LdapConfig| matches!(config.validate(), Err(LdapError::ConfigurationError(_)));

        assert!(refused(
            config.clone().group_role_mapping("erp-admins", "ADMIN")
        ));
        assert!(refused(config.clone().base_dn("example.com")));
        assert!(!refused(config.clone()));
        assert!(!refused(config.group_search_base("")));
    }

    #[test]
    fn test_default_context_mapper() {
        let config = LdapConfig::new("ldaps://localhost").base_dn("dc=example,dc=com");
        let result = LdapAuthResult::success("uid=john,dc=example,dc=com".into(), HashMap::new())
            .with_groups(vec!["cn=admins,ou=groups,dc=example,dc=com".into()]);

        let user = DefaultLdapContextMapper.map_user("john", &result, &config);
        assert!(user.has_role("ROLE_ADMINS"));
        assert_eq!(user.get_password(), "{null}");
    }

    #[test]
    fn test_ldap_error_display() {
        let err = LdapError::ConnectionFailed("Connection refused".to_string());
        assert!(err.to_string().contains("Connection refused"));

        let err = LdapError::UserNotFound("john".to_string());
        assert!(err.to_string().contains("john"));
    }
}

#[cfg(all(test, feature = "http-basic"))]
mod async_authenticator_tests {
    use super::*;
    use crate::http::security::AsyncAuthenticator;
    use actix_web::test::TestRequest;
    use base64::prelude::*;

    fn authenticator() -> LdapAuthenticator {
        let client = MockLdapClient::new();
        client.add_user(
            "alice",
            "secret",
            HashMap::new(),
            vec!["cn=admins,ou=groups,dc=example,dc=com".to_string()],
        );
        LdapAuthenticator::new(
            LdapConfig::new("ldaps://localhost").base_dn("dc=example,dc=com"),
            client,
        )
        .unwrap()
    }

    async fn authenticate(auth: &LdapAuthenticator, header: Option<String>) -> Option<User> {
        let mut req = TestRequest::default();
        if let Some(header) = header {
            req = req.insert_header(("Authorization", header));
        }
        auth.authenticate_request(&req.to_srv_request()).await
    }

    fn basic(username: &str, password: &str) -> String {
        format!(
            "Basic {}",
            BASE64_STANDARD.encode(format!("{username}:{password}"))
        )
    }

    #[tokio::test]
    async fn valid_basic_credentials_bind_and_map_groups() {
        let user = authenticate(&authenticator(), Some(basic("alice", "secret")))
            .await
            .expect("authenticated");

        assert_eq!(user.get_username(), "alice");
        assert_eq!(user.get_roles(), ["ROLE_ADMINS".to_string()]);
    }

    #[tokio::test]
    async fn bad_or_missing_credentials_are_anonymous() {
        let auth = authenticator();

        assert!(authenticate(&auth, Some(basic("alice", "wrong")))
            .await
            .is_none());
        assert!(authenticate(&auth, Some(basic("mallory", "secret")))
            .await
            .is_none());
        assert!(authenticate(&auth, Some(basic("alice", "")))
            .await
            .is_none());
        assert!(authenticate(&auth, Some(basic("", ""))).await.is_none());
        assert!(authenticate(&auth, None).await.is_none());
    }

    /// Directory that cannot be reached.
    struct UnreachableLdapClient;

    #[async_trait::async_trait]
    impl LdapOperations for UnreachableLdapClient {
        fn configure(&mut self, _config: Arc<LdapConfig>) -> Result<(), LdapError> {
            Ok(())
        }

        async fn connect(&self) -> Result<(), LdapError> {
            Err(LdapError::ConnectionFailed("connection refused".into()))
        }

        async fn bind(&self, _dn: &str, _password: &str) -> Result<(), LdapError> {
            Err(LdapError::ConnectionFailed("connection refused".into()))
        }

        async fn search(
            &self,
            _base: &str,
            _filter: &str,
            _attrs: &[&str],
        ) -> Result<Vec<LdapAuthResult>, LdapError> {
            Err(LdapError::ConnectionFailed("connection refused".into()))
        }

        async fn authenticate(
            &self,
            _username: &str,
            _password: &str,
        ) -> Result<LdapAuthResult, LdapError> {
            Err(LdapError::ConnectionFailed("connection refused".into()))
        }
    }

    #[tokio::test]
    async fn unreachable_directory_is_anonymous() {
        let auth = LdapAuthenticator::new(
            LdapConfig::new("ldaps://localhost").base_dn("dc=example,dc=com"),
            UnreachableLdapClient,
        )
        .unwrap();

        assert!(authenticate(&auth, Some(basic("alice", "secret")))
            .await
            .is_none());
    }
}
