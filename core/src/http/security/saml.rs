//! SAML 2.0 Authentication Module
//!
//! Provides SAML 2.0 Single Sign-On (SSO) authentication support.
//! This module implements the Service Provider (SP) side of SAML authentication.
//!
//! # Status: experimental, not for production
//!
//! **XML signature verification is not implemented.** The module cannot
//! check that a response or assertion was issued by the configured IdP, so
//! every response is rejected while `want_assertions_signed` is `true` (the
//! default). An application that sets `want_assertions_signed(false)` accepts
//! assertions whose content is entirely controlled by whoever posts them to
//! the ACS URL. Do not use this module in production until signature
//! verification exists.
//!
//! The response parser is a string scanner, not an XML parser. It tolerates
//! namespace prefixes (`<samlp:Response>`, `<saml:Issuer>`) but does not
//! resolve namespaces, decode entities or handle CDATA sections and
//! comments, and it reads only the first `Assertion` element.
//!
//! A complete implementation needs a namespace-aware XML parser, exclusive
//! canonicalisation (C14N), XML-DSig verification against `idp_certificate`,
//! a check that the signed `Reference` covers the assertion that is actually
//! consumed (signature wrapping), and decryption of `EncryptedAssertion`.
//!
//! # Features
//!
//! - **SAML AuthnRequest Generation**: Create authentication requests to IdP
//! - **SAML Response Validation**: Parse and validate IdP responses (status,
//!   `InResponseTo`, `Destination`, issuer, time conditions, audience, replay)
//! - **Assertion Processing**: Extract user information from SAML assertions
//! - **Metadata Support**: Generate SP metadata
//!
//! # Example
//!
//! ```rust,ignore
//! use actix_security::http::security::saml::{SamlConfig, SamlAuthenticator};
//!
//! let config = SamlConfig::new()
//!     .entity_id("https://myapp.example.com/saml/metadata")
//!     .idp_sso_url("https://idp.example.com/saml/sso")
//!     .idp_certificate(include_str!("../idp-cert.pem"))
//!     .sp_private_key(include_str!("../sp-key.pem"))
//!     .assertion_consumer_service_url("https://myapp.example.com/saml/acs");
//!
//! let authenticator = SamlAuthenticator::new(config);
//! ```
//!
//! # SAML Flow
//!
//! 1. User accesses protected resource
//! 2. SP generates AuthnRequest and redirects to IdP
//! 3. User authenticates at IdP
//! 4. IdP sends SAML Response back to SP's ACS URL
//! 5. SP validates response and creates session
//!
//! # Spring Security Comparison
//!
//! `SamlConfig` plays the role of `RelyingPartyRegistration`,
//! `SamlAuthenticator` the role of `OpenSaml4AuthenticationProvider` plus
//! `Saml2AuthenticationRequestResolver`. Spring verifies signatures through
//! OpenSAML; this module does not.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use rand::RngCore;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::http::security::User;

/// How long a stored AuthnRequest may wait for its response.
const PENDING_REQUEST_TTL: Duration = Duration::from_secs(600);

/// Number of consumed response and assertion IDs kept for replay detection.
const CONSUMED_ID_CAPACITY: usize = 10_000;

/// SAML 2.0 name ID formats
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum NameIdFormat {
    /// Unspecified format
    #[default]
    Unspecified,
    /// Email address format
    EmailAddress,
    /// X.509 subject name format
    X509SubjectName,
    /// Windows domain qualified name
    WindowsDomainQualifiedName,
    /// Kerberos principal name
    Kerberos,
    /// Persistent identifier
    Persistent,
    /// Transient identifier
    Transient,
    /// Custom format
    Custom(String),
}

impl NameIdFormat {
    /// Get the URN for this name ID format
    pub fn as_urn(&self) -> &str {
        match self {
            NameIdFormat::Unspecified => "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
            NameIdFormat::EmailAddress => "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
            NameIdFormat::X509SubjectName => {
                "urn:oasis:names:tc:SAML:1.1:nameid-format:X509SubjectName"
            }
            NameIdFormat::WindowsDomainQualifiedName => {
                "urn:oasis:names:tc:SAML:1.1:nameid-format:WindowsDomainQualifiedName"
            }
            NameIdFormat::Kerberos => "urn:oasis:names:tc:SAML:2.0:nameid-format:kerberos",
            NameIdFormat::Persistent => "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
            NameIdFormat::Transient => "urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
            NameIdFormat::Custom(urn) => urn,
        }
    }

    /// Parse a name ID format from URN
    pub fn from_urn(urn: &str) -> Self {
        match urn {
            "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified" => NameIdFormat::Unspecified,
            "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress" => NameIdFormat::EmailAddress,
            "urn:oasis:names:tc:SAML:1.1:nameid-format:X509SubjectName" => {
                NameIdFormat::X509SubjectName
            }
            "urn:oasis:names:tc:SAML:1.1:nameid-format:WindowsDomainQualifiedName" => {
                NameIdFormat::WindowsDomainQualifiedName
            }
            "urn:oasis:names:tc:SAML:2.0:nameid-format:kerberos" => NameIdFormat::Kerberos,
            "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent" => NameIdFormat::Persistent,
            "urn:oasis:names:tc:SAML:2.0:nameid-format:transient" => NameIdFormat::Transient,
            other => NameIdFormat::Custom(other.to_string()),
        }
    }
}

/// SAML 2.0 binding types
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SamlBinding {
    /// HTTP Redirect binding (GET with query parameters)
    #[default]
    HttpRedirect,
    /// HTTP POST binding (form submission)
    HttpPost,
    /// HTTP Artifact binding
    HttpArtifact,
    /// SOAP binding
    Soap,
}

impl SamlBinding {
    /// Get the URN for this binding
    pub fn as_urn(&self) -> &str {
        match self {
            SamlBinding::HttpRedirect => "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect",
            SamlBinding::HttpPost => "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
            SamlBinding::HttpArtifact => "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact",
            SamlBinding::Soap => "urn:oasis:names:tc:SAML:2.0:bindings:SOAP",
        }
    }
}

/// SAML 2.0 authentication context classes
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum AuthnContextClass {
    /// Unspecified authentication
    #[default]
    Unspecified,
    /// Password authentication
    Password,
    /// Password protected transport
    PasswordProtectedTransport,
    /// X.509 certificate
    X509,
    /// Kerberos authentication
    Kerberos,
    /// Multi-factor authentication
    MultiFactor,
    /// Custom authentication context
    Custom(String),
}

impl AuthnContextClass {
    /// Get the URN for this authentication context
    pub fn as_urn(&self) -> &str {
        match self {
            AuthnContextClass::Unspecified => "urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified",
            AuthnContextClass::Password => "urn:oasis:names:tc:SAML:2.0:ac:classes:Password",
            AuthnContextClass::PasswordProtectedTransport => {
                "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"
            }
            AuthnContextClass::X509 => "urn:oasis:names:tc:SAML:2.0:ac:classes:X509",
            AuthnContextClass::Kerberos => "urn:oasis:names:tc:SAML:2.0:ac:classes:Kerberos",
            AuthnContextClass::MultiFactor => "urn:oasis:names:tc:SAML:2.0:ac:classes:MultiFactor",
            AuthnContextClass::Custom(urn) => urn,
        }
    }
}

/// SAML Status codes
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SamlStatusCode {
    /// Authentication succeeded
    Success,
    /// Request could not be performed due to an error
    Requester,
    /// Request could not be performed due to an error on the responding provider
    Responder,
    /// SAML responder or SAML authority is able to process the request but has chosen not to respond
    VersionMismatch,
    /// The SAML responder cannot properly authenticate the requesting party
    AuthnFailed,
    /// The responding provider cannot or will not support the requested name identifier policy
    InvalidNameIdPolicy,
    /// The specified authentication context requirements cannot be met
    NoAuthnContext,
    /// Unknown status code
    Unknown(String),
}

impl SamlStatusCode {
    /// Parse status code from URN
    pub fn from_urn(urn: &str) -> Self {
        match urn {
            "urn:oasis:names:tc:SAML:2.0:status:Success" => SamlStatusCode::Success,
            "urn:oasis:names:tc:SAML:2.0:status:Requester" => SamlStatusCode::Requester,
            "urn:oasis:names:tc:SAML:2.0:status:Responder" => SamlStatusCode::Responder,
            "urn:oasis:names:tc:SAML:2.0:status:VersionMismatch" => SamlStatusCode::VersionMismatch,
            "urn:oasis:names:tc:SAML:2.0:status:AuthnFailed" => SamlStatusCode::AuthnFailed,
            "urn:oasis:names:tc:SAML:2.0:status:InvalidNameIDPolicy" => {
                SamlStatusCode::InvalidNameIdPolicy
            }
            "urn:oasis:names:tc:SAML:2.0:status:NoAuthnContext" => SamlStatusCode::NoAuthnContext,
            other => SamlStatusCode::Unknown(other.to_string()),
        }
    }

    /// Check if this status indicates success
    pub fn is_success(&self) -> bool {
        matches!(self, SamlStatusCode::Success)
    }
}

/// SAML Service Provider configuration
#[derive(Debug, Clone)]
pub struct SamlConfig {
    /// SP Entity ID (unique identifier)
    pub entity_id: String,
    /// IdP SSO URL (where to send AuthnRequest)
    pub idp_sso_url: String,
    /// IdP Single Logout URL (optional)
    pub idp_slo_url: Option<String>,
    /// IdP Entity ID
    pub idp_entity_id: Option<String>,
    /// IdP certificate for signature verification (PEM format).
    ///
    /// Only checked for presence: signature verification is not implemented.
    pub idp_certificate: Option<String>,
    /// SP private key for signing requests (PEM format)
    pub sp_private_key: Option<String>,
    /// SP certificate (PEM format)
    pub sp_certificate: Option<String>,
    /// Assertion Consumer Service URL
    pub acs_url: String,
    /// Single Logout Service URL
    pub sls_url: Option<String>,
    /// Preferred binding for SSO
    pub sso_binding: SamlBinding,
    /// Preferred binding for SLO
    pub slo_binding: SamlBinding,
    /// Name ID format to request
    pub name_id_format: NameIdFormat,
    /// Authentication context class to request
    pub authn_context_class: Option<AuthnContextClass>,
    /// Whether to sign AuthnRequest
    pub sign_authn_request: bool,
    /// Whether to require signed assertions.
    ///
    /// While `true` (the default) every response is rejected, because
    /// signature verification is not implemented. See
    /// [`SamlConfig::want_assertions_signed`].
    pub want_assertions_signed: bool,
    /// Whether to require encrypted assertions
    pub want_assertions_encrypted: bool,
    /// Maximum allowed clock skew
    pub max_clock_skew: Duration,
    /// Attribute mapping (SAML attribute name -> User field)
    pub attribute_mapping: HashMap<String, String>,
    /// Role attribute name
    pub role_attribute: Option<String>,
    /// Authority attribute name
    pub authority_attribute: Option<String>,
    /// Default roles for authenticated users
    pub default_roles: Vec<String>,
    /// Allow unsolicited responses (IdP-initiated SSO)
    pub allow_unsolicited_responses: bool,
    /// Session timeout
    pub session_timeout: Duration,
}

impl SamlConfig {
    /// Create a new SAML configuration with minimal required fields
    pub fn new() -> Self {
        Self {
            entity_id: String::new(),
            idp_sso_url: String::new(),
            idp_slo_url: None,
            idp_entity_id: None,
            idp_certificate: None,
            sp_private_key: None,
            sp_certificate: None,
            acs_url: String::new(),
            sls_url: None,
            sso_binding: SamlBinding::HttpRedirect,
            slo_binding: SamlBinding::HttpRedirect,
            name_id_format: NameIdFormat::Unspecified,
            authn_context_class: None,
            sign_authn_request: false,
            want_assertions_signed: true,
            want_assertions_encrypted: false,
            max_clock_skew: Duration::from_secs(120),
            attribute_mapping: HashMap::new(),
            role_attribute: None,
            authority_attribute: None,
            default_roles: vec!["USER".to_string()],
            allow_unsolicited_responses: false,
            session_timeout: Duration::from_secs(3600),
        }
    }

    /// Set the SP entity ID
    pub fn entity_id(mut self, entity_id: impl Into<String>) -> Self {
        self.entity_id = entity_id.into();
        self
    }

    /// Set the IdP SSO URL
    pub fn idp_sso_url(mut self, url: impl Into<String>) -> Self {
        self.idp_sso_url = url.into();
        self
    }

    /// Set the IdP SLO URL
    pub fn idp_slo_url(mut self, url: impl Into<String>) -> Self {
        self.idp_slo_url = Some(url.into());
        self
    }

    /// Set the IdP entity ID
    pub fn idp_entity_id(mut self, entity_id: impl Into<String>) -> Self {
        self.idp_entity_id = Some(entity_id.into());
        self
    }

    /// Set the IdP certificate (PEM format)
    pub fn idp_certificate(mut self, cert: impl Into<String>) -> Self {
        self.idp_certificate = Some(cert.into());
        self
    }

    /// Set the SP private key (PEM format)
    pub fn sp_private_key(mut self, key: impl Into<String>) -> Self {
        self.sp_private_key = Some(key.into());
        self
    }

    /// Set the SP certificate (PEM format)
    pub fn sp_certificate(mut self, cert: impl Into<String>) -> Self {
        self.sp_certificate = Some(cert.into());
        self
    }

    /// Set the Assertion Consumer Service URL
    pub fn acs_url(mut self, url: impl Into<String>) -> Self {
        self.acs_url = url.into();
        self
    }

    /// Alias for acs_url
    pub fn assertion_consumer_service_url(self, url: impl Into<String>) -> Self {
        self.acs_url(url)
    }

    /// Set the Single Logout Service URL
    pub fn sls_url(mut self, url: impl Into<String>) -> Self {
        self.sls_url = Some(url.into());
        self
    }

    /// Set the SSO binding
    pub fn sso_binding(mut self, binding: SamlBinding) -> Self {
        self.sso_binding = binding;
        self
    }

    /// Set the SLO binding
    pub fn slo_binding(mut self, binding: SamlBinding) -> Self {
        self.slo_binding = binding;
        self
    }

    /// Set the Name ID format
    pub fn name_id_format(mut self, format: NameIdFormat) -> Self {
        self.name_id_format = format;
        self
    }

    /// Set the authentication context class
    pub fn authn_context_class(mut self, class: AuthnContextClass) -> Self {
        self.authn_context_class = Some(class);
        self
    }

    /// Set whether to sign AuthnRequest
    pub fn sign_authn_request(mut self, sign: bool) -> Self {
        self.sign_authn_request = sign;
        self
    }

    /// Set whether assertions must be signed.
    ///
    /// # Security
    ///
    /// XML signature verification is not implemented. With the default
    /// (`true`), [`SamlAuthenticator::process_response`] rejects every
    /// response with [`SamlError::SignatureVerificationFailed`], so no
    /// unverified assertion can authenticate a user.
    ///
    /// Setting this to `false` makes the authenticator accept unsigned
    /// responses. Nothing then ties a response to the IdP: anyone who can
    /// post a form to the ACS URL chooses the `NameID`, the roles and every
    /// attribute of the resulting [`User`]. Only do this in a development
    /// setup that is unreachable from untrusted networks.
    pub fn want_assertions_signed(mut self, signed: bool) -> Self {
        self.want_assertions_signed = signed;
        self
    }

    /// Set whether assertions must be encrypted
    pub fn want_assertions_encrypted(mut self, encrypted: bool) -> Self {
        self.want_assertions_encrypted = encrypted;
        self
    }

    /// Set maximum clock skew tolerance
    pub fn max_clock_skew(mut self, skew: Duration) -> Self {
        self.max_clock_skew = skew;
        self
    }

    /// Add an attribute mapping
    pub fn map_attribute(
        mut self,
        saml_attribute: impl Into<String>,
        user_field: impl Into<String>,
    ) -> Self {
        self.attribute_mapping
            .insert(saml_attribute.into(), user_field.into());
        self
    }

    /// Set the role attribute name
    pub fn role_attribute(mut self, attr: impl Into<String>) -> Self {
        self.role_attribute = Some(attr.into());
        self
    }

    /// Set the authority attribute name
    pub fn authority_attribute(mut self, attr: impl Into<String>) -> Self {
        self.authority_attribute = Some(attr.into());
        self
    }

    /// Set default roles for authenticated users
    pub fn default_roles(mut self, roles: Vec<String>) -> Self {
        self.default_roles = roles;
        self
    }

    /// Set whether to allow unsolicited responses
    pub fn allow_unsolicited_responses(mut self, allow: bool) -> Self {
        self.allow_unsolicited_responses = allow;
        self
    }

    /// Set session timeout
    pub fn session_timeout(mut self, timeout: Duration) -> Self {
        self.session_timeout = timeout;
        self
    }

    /// Create configuration preset for Okta
    pub fn okta(
        okta_domain: impl Into<String>,
        app_id: impl Into<String>,
        sp_entity_id: impl Into<String>,
    ) -> Self {
        let domain = okta_domain.into();
        let app = app_id.into();
        Self::new()
            .entity_id(sp_entity_id)
            .idp_sso_url(format!("https://{}/app/{}/sso/saml", domain, app))
            .idp_entity_id(format!("http://www.okta.com/{}", app))
            .name_id_format(NameIdFormat::EmailAddress)
            .sso_binding(SamlBinding::HttpPost)
    }

    /// Create configuration preset for Azure AD
    pub fn azure_ad(
        tenant_id: impl Into<String>,
        _app_id: impl Into<String>,
        sp_entity_id: impl Into<String>,
    ) -> Self {
        let tenant = tenant_id.into();
        Self::new()
            .entity_id(sp_entity_id)
            .idp_sso_url(format!(
                "https://login.microsoftonline.com/{}/saml2",
                tenant
            ))
            .idp_entity_id(format!("https://sts.windows.net/{}/", tenant))
            .name_id_format(NameIdFormat::EmailAddress)
            .sso_binding(SamlBinding::HttpRedirect)
            .map_attribute(
                "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
                "email",
            )
            .map_attribute(
                "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups",
                "groups",
            )
    }

    /// Create configuration preset for Google Workspace
    pub fn google_workspace(sp_entity_id: impl Into<String>, acs_url: impl Into<String>) -> Self {
        Self::new()
            .entity_id(sp_entity_id)
            .idp_sso_url("https://accounts.google.com/o/saml2/idp")
            .acs_url(acs_url)
            .name_id_format(NameIdFormat::EmailAddress)
            .sso_binding(SamlBinding::HttpRedirect)
    }

    /// Create configuration preset for ADFS
    pub fn adfs(adfs_host: impl Into<String>, sp_entity_id: impl Into<String>) -> Self {
        let host = adfs_host.into();
        Self::new()
            .entity_id(sp_entity_id)
            .idp_sso_url(format!("https://{}/adfs/ls/", host))
            .idp_entity_id(format!("http://{}/adfs/services/trust", host))
            .name_id_format(NameIdFormat::Unspecified)
            .sso_binding(SamlBinding::HttpPost)
    }

    /// Validate the configuration
    pub fn validate(&self) -> Result<(), SamlError> {
        if self.entity_id.is_empty() {
            return Err(SamlError::Configuration("entity_id is required".into()));
        }
        if self.idp_sso_url.is_empty() {
            return Err(SamlError::Configuration("idp_sso_url is required".into()));
        }
        if self.acs_url.is_empty() {
            return Err(SamlError::Configuration("acs_url is required".into()));
        }
        if self.sign_authn_request && self.sp_private_key.is_none() {
            return Err(SamlError::Configuration(
                "sp_private_key is required when sign_authn_request is true".into(),
            ));
        }
        if self.want_assertions_signed && self.idp_certificate.is_none() {
            return Err(SamlError::Configuration(
                "idp_certificate is required when want_assertions_signed is true".into(),
            ));
        }
        Ok(())
    }
}

impl Default for SamlConfig {
    fn default() -> Self {
        Self::new()
    }
}

/// SAML authentication error.
///
/// The payload strings are fixed descriptions chosen by this module; the
/// `Display` output never contains text taken from the response, so it can
/// be logged. Do not send it to the client: it names the check that failed.
#[derive(Debug, Clone)]
pub enum SamlError {
    /// Configuration error
    Configuration(String),
    /// Invalid SAML response
    InvalidResponse(String),
    /// Signature verification failed
    SignatureVerificationFailed(String),
    /// Assertion validation failed
    AssertionValidationFailed(String),
    /// Time condition not met
    TimeConditionNotMet(String),
    /// A timestamp attribute (named in the payload) is not a valid `xs:dateTime`
    InvalidTimestamp(String),
    /// Audience restriction not met
    AudienceRestrictionNotMet(String),
    /// Required attribute missing
    MissingAttribute(String),
    /// IdP returned an error status, with the IdP's `StatusMessage` if any
    IdpError(SamlStatusCode, Option<String>),
    /// Decryption failed
    DecryptionFailed(String),
    /// XML parsing error
    XmlParsingError(String),
    /// Network error
    NetworkError(String),
}

impl std::fmt::Display for SamlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SamlError::Configuration(msg) => write!(f, "SAML configuration error: {}", msg),
            SamlError::InvalidResponse(msg) => write!(f, "Invalid SAML response: {}", msg),
            SamlError::SignatureVerificationFailed(msg) => {
                write!(f, "SAML signature verification failed: {}", msg)
            }
            SamlError::AssertionValidationFailed(msg) => {
                write!(f, "SAML assertion validation failed: {}", msg)
            }
            SamlError::TimeConditionNotMet(msg) => {
                write!(f, "SAML time condition not met: {}", msg)
            }
            SamlError::InvalidTimestamp(attr) => {
                write!(f, "SAML attribute {} is not a valid timestamp", attr)
            }
            SamlError::AudienceRestrictionNotMet(msg) => {
                write!(f, "SAML audience restriction not met: {}", msg)
            }
            SamlError::MissingAttribute(attr) => {
                write!(f, "Required SAML attribute missing: {}", attr)
            }
            // The status code and message come from the response body.
            SamlError::IdpError(_, _) => write!(f, "IdP returned an error status"),
            SamlError::DecryptionFailed(msg) => write!(f, "SAML decryption failed: {}", msg),
            SamlError::XmlParsingError(msg) => write!(f, "XML parsing error: {}", msg),
            SamlError::NetworkError(msg) => write!(f, "Network error: {}", msg),
        }
    }
}

impl std::error::Error for SamlError {}

/// SAML AuthnRequest
#[derive(Debug, Clone)]
pub struct AuthnRequest {
    /// Request ID
    pub id: String,
    /// Issue instant (ISO 8601)
    pub issue_instant: String,
    /// SP Entity ID
    pub issuer: String,
    /// Destination (IdP SSO URL)
    pub destination: String,
    /// Assertion Consumer Service URL
    pub acs_url: String,
    /// Protocol binding for response
    pub protocol_binding: SamlBinding,
    /// Name ID policy format
    pub name_id_format: NameIdFormat,
    /// Requested authentication context
    pub authn_context: Option<AuthnContextClass>,
    /// Force re-authentication
    pub force_authn: bool,
    /// Passive authentication (no user interaction)
    pub is_passive: bool,
}

impl AuthnRequest {
    /// Create a new AuthnRequest with generated ID
    pub fn new(config: &SamlConfig) -> Self {
        Self {
            id: generate_id(),
            issue_instant: saml_instant_now(),
            issuer: config.entity_id.clone(),
            destination: config.idp_sso_url.clone(),
            acs_url: config.acs_url.clone(),
            protocol_binding: SamlBinding::HttpPost,
            name_id_format: config.name_id_format.clone(),
            authn_context: config.authn_context_class.clone(),
            force_authn: false,
            is_passive: false,
        }
    }

    /// Set force re-authentication
    pub fn force_authn(mut self, force: bool) -> Self {
        self.force_authn = force;
        self
    }

    /// Set passive authentication
    pub fn is_passive(mut self, passive: bool) -> Self {
        self.is_passive = passive;
        self
    }

    /// Generate XML for this AuthnRequest
    pub fn to_xml(&self) -> String {
        let mut xml = String::new();
        xml.push_str(r#"<?xml version="1.0" encoding="UTF-8"?>"#);
        xml.push_str(&format!(
            r#"<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{}" Version="2.0" IssueInstant="{}" Destination="{}" AssertionConsumerServiceURL="{}" ProtocolBinding="{}""#,
            escape_xml(&self.id),
            escape_xml(&self.issue_instant),
            escape_xml(&self.destination),
            escape_xml(&self.acs_url),
            self.protocol_binding.as_urn()
        ));

        if self.force_authn {
            xml.push_str(r#" ForceAuthn="true""#);
        }
        if self.is_passive {
            xml.push_str(r#" IsPassive="true""#);
        }

        xml.push('>');

        // Issuer
        xml.push_str(&format!(
            r#"<saml:Issuer>{}</saml:Issuer>"#,
            escape_xml(&self.issuer)
        ));

        // NameIDPolicy
        xml.push_str(&format!(
            r#"<samlp:NameIDPolicy Format="{}" AllowCreate="true"/>"#,
            escape_xml(self.name_id_format.as_urn())
        ));

        // RequestedAuthnContext
        if let Some(ref authn_context) = self.authn_context {
            xml.push_str(r#"<samlp:RequestedAuthnContext Comparison="exact">"#);
            xml.push_str(&format!(
                r#"<saml:AuthnContextClassRef>{}</saml:AuthnContextClassRef>"#,
                escape_xml(authn_context.as_urn())
            ));
            xml.push_str(r#"</samlp:RequestedAuthnContext>"#);
        }

        xml.push_str(r#"</samlp:AuthnRequest>"#);
        xml
    }

    /// Get the URL for HTTP Redirect binding (deflated and base64-encoded)
    pub fn to_redirect_url(&self, relay_state: Option<&str>) -> String {
        let xml = self.to_xml();
        let deflated = deflate_and_encode(&xml);

        let mut url = format!(
            "{}?SAMLRequest={}",
            self.destination,
            urlencoding::encode(&deflated)
        );

        if let Some(state) = relay_state {
            url.push_str(&format!("&RelayState={}", urlencoding::encode(state)));
        }

        url
    }
}

/// SAML Assertion
#[derive(Debug, Clone)]
pub struct SamlAssertion {
    /// Assertion ID
    pub id: String,
    /// Issue instant
    pub issue_instant: String,
    /// Issuer (IdP Entity ID)
    pub issuer: String,
    /// Subject NameID
    pub name_id: String,
    /// Subject NameID format
    pub name_id_format: NameIdFormat,
    /// Session index
    pub session_index: Option<String>,
    /// Session not on or after
    pub session_not_on_or_after: Option<String>,
    /// Not before condition
    pub not_before: Option<String>,
    /// Not on or after condition
    pub not_on_or_after: Option<String>,
    /// Audience restrictions
    pub audiences: Vec<String>,
    /// Authentication context class
    pub authn_context_class: Option<String>,
    /// Attributes
    pub attributes: HashMap<String, Vec<String>>,
}

impl SamlAssertion {
    /// Get a single-valued attribute
    pub fn get_attribute(&self, name: &str) -> Option<&str> {
        self.attributes
            .get(name)
            .and_then(|values| values.first())
            .map(|s| s.as_str())
    }

    /// Get a multi-valued attribute
    pub fn get_attribute_values(&self, name: &str) -> Option<&Vec<String>> {
        self.attributes.get(name)
    }

    /// Validate the assertion against configuration.
    ///
    /// Fails closed: `NotOnOrAfter` is required, every timestamp present
    /// must parse as an RFC 3339 / `xs:dateTime` value, and the assertion
    /// must name `config.entity_id` as an audience when one is configured.
    pub fn validate(&self, config: &SamlConfig) -> Result<(), SamlError> {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let skew = i64::try_from(config.max_clock_skew.as_secs()).unwrap_or(i64::MAX);

        if let Some(ref not_before) = self.not_before {
            let nb_time = parse_saml_instant(not_before, "NotBefore")?.unix_timestamp();
            if now.saturating_add(skew) < nb_time {
                return Err(SamlError::TimeConditionNotMet(
                    "assertion is not yet valid".into(),
                ));
            }
        }

        let not_on_or_after = self.not_on_or_after.as_deref().ok_or_else(|| {
            SamlError::AssertionValidationFailed("Conditions/NotOnOrAfter is missing".into())
        })?;
        let noa_time = parse_saml_instant(not_on_or_after, "NotOnOrAfter")?.unix_timestamp();
        if now.saturating_sub(skew) >= noa_time {
            return Err(SamlError::TimeConditionNotMet(
                "assertion has expired".into(),
            ));
        }

        if let Some(ref session_end) = self.session_not_on_or_after {
            let end_time = parse_saml_instant(session_end, "SessionNotOnOrAfter")?.unix_timestamp();
            if now.saturating_sub(skew) >= end_time {
                return Err(SamlError::TimeConditionNotMet("session has expired".into()));
            }
        }

        if !config.entity_id.is_empty() {
            if self.audiences.is_empty() {
                return Err(SamlError::AudienceRestrictionNotMet(
                    "assertion has no AudienceRestriction".into(),
                ));
            }
            if !self.audiences.contains(&config.entity_id) {
                return Err(SamlError::AudienceRestrictionNotMet(
                    "SP entity ID is not an allowed audience".into(),
                ));
            }
        }

        if let Some(ref expected_issuer) = config.idp_entity_id {
            if &self.issuer != expected_issuer {
                return Err(SamlError::AssertionValidationFailed(
                    "assertion issuer does not match idp_entity_id".into(),
                ));
            }
        }

        if self.name_id.is_empty() {
            return Err(SamlError::AssertionValidationFailed(
                "Subject/NameID is missing".into(),
            ));
        }

        Ok(())
    }
}

/// SAML Response
#[derive(Debug, Clone)]
pub struct SamlResponse {
    /// Response ID
    pub id: String,
    /// In response to (AuthnRequest ID)
    pub in_response_to: Option<String>,
    /// Issue instant
    pub issue_instant: String,
    /// Destination
    pub destination: Option<String>,
    /// Issuer (IdP Entity ID)
    pub issuer: String,
    /// Status code
    pub status_code: SamlStatusCode,
    /// Status message
    pub status_message: Option<String>,
    /// Assertion(s)
    pub assertions: Vec<SamlAssertion>,
}

impl SamlResponse {
    /// Parse a SAML Response from base64-encoded XML.
    ///
    /// Parsing does not verify anything; see the module documentation for
    /// the parser's limits.
    pub fn from_base64(encoded: &str) -> Result<Self, SamlError> {
        use base64::{engine::general_purpose::STANDARD, Engine as _};

        let decoded = STANDARD
            .decode(encoded)
            .map_err(|_| SamlError::InvalidResponse("response is not valid base64".into()))?;

        let xml = String::from_utf8(decoded)
            .map_err(|_| SamlError::InvalidResponse("response is not valid UTF-8".into()))?;

        Self::from_xml(&xml)
    }

    /// Parse a SAML Response from an XML string.
    ///
    /// Parsing does not verify anything; see the module documentation for
    /// the parser's limits.
    pub fn from_xml(xml: &str) -> Result<Self, SamlError> {
        let id = extract_attribute(xml, "Response", "ID")
            .ok_or_else(|| SamlError::XmlParsingError("Missing Response ID".into()))?;

        let in_response_to = extract_attribute(xml, "Response", "InResponseTo");
        let issue_instant = extract_attribute(xml, "Response", "IssueInstant")
            .ok_or_else(|| SamlError::XmlParsingError("Missing IssueInstant".into()))?;
        let destination = extract_attribute(xml, "Response", "Destination");
        let issuer = extract_element_text(xml, "Issuer")
            .ok_or_else(|| SamlError::XmlParsingError("Missing Issuer".into()))?;

        let status_code =
            extract_status_code(xml).unwrap_or(SamlStatusCode::Unknown(String::new()));
        let status_message = extract_element_text(xml, "StatusMessage");

        let assertions = parse_assertions(xml)?;

        Ok(Self {
            id,
            in_response_to,
            issue_instant,
            destination,
            issuer,
            status_code,
            status_message,
            assertions,
        })
    }

    /// Check if the response indicates success
    pub fn is_success(&self) -> bool {
        self.status_code.is_success()
    }

    /// Get the first assertion (most common case)
    pub fn assertion(&self) -> Option<&SamlAssertion> {
        self.assertions.first()
    }
}

/// SAML Authenticator for actix-web
#[derive(Clone)]
pub struct SamlAuthenticator {
    config: Arc<SamlConfig>,
    pending_requests: Arc<RwLock<HashMap<String, PendingRequest>>>,
    consumed_ids: Arc<Mutex<ConsumedIds>>,
}

/// A pending authentication request
#[derive(Debug, Clone)]
struct PendingRequest {
    /// When the request was stored
    created_at: Instant,
    /// Relay state (redirect path after auth)
    relay_state: Option<String>,
}

/// Bounded, insertion-ordered set of consumed response and assertion IDs.
#[derive(Debug, Default)]
struct ConsumedIds {
    order: VecDeque<String>,
    set: HashSet<String>,
}

impl ConsumedIds {
    /// Records `ids`; returns `false` without recording anything when one of
    /// them was already consumed.
    fn consume(&mut self, ids: &[&str]) -> bool {
        if ids.iter().any(|id| self.set.contains(*id)) {
            return false;
        }
        for id in ids {
            if self.set.insert((*id).to_string()) {
                if self.order.len() >= CONSUMED_ID_CAPACITY {
                    if let Some(oldest) = self.order.pop_front() {
                        self.set.remove(&oldest);
                    }
                }
                self.order.push_back((*id).to_string());
            }
        }
        true
    }
}

impl SamlAuthenticator {
    /// Create a new SAML authenticator.
    ///
    /// Read the module documentation first: signature verification is not
    /// implemented, so with the default configuration every response is
    /// rejected.
    pub fn new(config: SamlConfig) -> Result<Self, SamlError> {
        config.validate()?;
        Ok(Self {
            config: Arc::new(config),
            pending_requests: Arc::new(RwLock::new(HashMap::new())),
            consumed_ids: Arc::new(Mutex::new(ConsumedIds::default())),
        })
    }

    /// Get the configuration
    pub fn config(&self) -> &SamlConfig {
        &self.config
    }

    /// Create a new AuthnRequest
    pub fn create_authn_request(&self) -> AuthnRequest {
        AuthnRequest::new(&self.config)
    }

    /// Store a pending request.
    ///
    /// `relay_state` is handed back by [`process_response`] for the matching
    /// response. It must be a relative path on this SP (such as
    /// `/dashboard`); never store a value taken from the request without
    /// checking it, or the ACS becomes an open redirect.
    ///
    /// [`process_response`]: SamlAuthenticator::process_response
    pub fn store_pending_request(&self, request: &AuthnRequest, relay_state: Option<String>) {
        let mut pending = self
            .pending_requests
            .write()
            .unwrap_or_else(|e| e.into_inner());
        pending.retain(|_, req| req.created_at.elapsed() <= PENDING_REQUEST_TTL);
        pending.insert(
            request.id.clone(),
            PendingRequest {
                created_at: Instant::now(),
                relay_state,
            },
        );
    }

    /// Initiate SAML login (returns redirect URL).
    ///
    /// See [`store_pending_request`] for the constraints on `relay_state`.
    ///
    /// [`store_pending_request`]: SamlAuthenticator::store_pending_request
    pub fn initiate_login(&self, relay_state: Option<&str>) -> String {
        let request = self.create_authn_request();
        self.store_pending_request(&request, relay_state.map(|s| s.to_string()));
        request.to_redirect_url(relay_state)
    }

    /// Process a SAML Response posted to the ACS URL and extract the user.
    ///
    /// Checks, in order: `want_assertions_signed` (always fails, see the
    /// module documentation), base64 and XML parsing, `InResponseTo` against
    /// the pending requests (the matching request is removed whatever the
    /// outcome), status, `Destination`, issuer, the assertion's conditions,
    /// and finally that neither the response ID nor the assertion ID was
    /// consumed before.
    ///
    /// The returned [`SamlAuthResult::relay_state`] is the value stored by
    /// [`store_pending_request`], not the `RelayState` form field posted by
    /// the IdP.
    ///
    /// [`store_pending_request`]: SamlAuthenticator::store_pending_request
    pub fn process_response(&self, encoded_response: &str) -> Result<SamlAuthResult, SamlError> {
        // Parsing an unverifiable response has no use, so the gate comes first.
        if self.config.want_assertions_signed {
            return Err(SamlError::SignatureVerificationFailed(
                "XML signature verification is not implemented in this version; \
                 responses are rejected unless want_assertions_signed(false) is set explicitly"
                    .into(),
            ));
        }

        let response = SamlResponse::from_base64(encoded_response)?;

        let pending = self.take_pending_request(&response)?;

        self.validate_response(&response)?;

        let assertion = response
            .assertion()
            .ok_or_else(|| SamlError::InvalidResponse("No assertion in response".into()))?;

        assertion.validate(&self.config)?;

        let consumed = self
            .consumed_ids
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .consume(&[response.id.as_str(), assertion.id.as_str()]);
        if !consumed {
            return Err(SamlError::InvalidResponse(
                "response or assertion ID was already consumed".into(),
            ));
        }

        let user = self.map_assertion_to_user(assertion)?;

        Ok(SamlAuthResult {
            user,
            session_index: assertion.session_index.clone(),
            name_id: assertion.name_id.clone(),
            name_id_format: assertion.name_id_format.clone(),
            attributes: assertion.attributes.clone(),
            relay_state: pending.and_then(|p| p.relay_state),
        })
    }

    /// Removes and returns the pending request named by `InResponseTo`.
    ///
    /// The request is removed before any other check so that a rejected
    /// response cannot be retried against the same request ID.
    fn take_pending_request(
        &self,
        response: &SamlResponse,
    ) -> Result<Option<PendingRequest>, SamlError> {
        let Some(in_response_to) = response.in_response_to.as_deref() else {
            if self.config.allow_unsolicited_responses {
                return Ok(None);
            }
            return Err(SamlError::InvalidResponse(
                "Unsolicited responses are not allowed".into(),
            ));
        };

        let removed = self
            .pending_requests
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(in_response_to);

        match removed {
            Some(request) if request.created_at.elapsed() <= PENDING_REQUEST_TTL => {
                Ok(Some(request))
            }
            Some(_) => Err(SamlError::InvalidResponse(
                "InResponseTo refers to an expired request".into(),
            )),
            None => Err(SamlError::InvalidResponse(
                "InResponseTo does not match any pending request".into(),
            )),
        }
    }

    /// Validate the response envelope: status, destination and issuer.
    fn validate_response(&self, response: &SamlResponse) -> Result<(), SamlError> {
        if !response.is_success() {
            return Err(SamlError::IdpError(
                response.status_code.clone(),
                response.status_message.clone(),
            ));
        }

        match response.destination.as_deref() {
            Some(destination) if destination == self.config.acs_url => {}
            Some(_) => {
                return Err(SamlError::InvalidResponse(
                    "Destination does not match acs_url".into(),
                ));
            }
            None => {
                return Err(SamlError::InvalidResponse("Destination is missing".into()));
            }
        }

        if let Some(ref expected_issuer) = self.config.idp_entity_id {
            if &response.issuer != expected_issuer {
                return Err(SamlError::InvalidResponse(
                    "response issuer does not match idp_entity_id".into(),
                ));
            }
        }

        Ok(())
    }

    /// Map SAML assertion to User
    fn map_assertion_to_user(&self, assertion: &SamlAssertion) -> Result<User, SamlError> {
        let username = assertion.name_id.clone();

        // SAML users have no local password; `{null}` never matches.
        let mut user = User::with_encoded_password(&username, "{null}".to_string());

        // Map attributes
        for (saml_attr, user_field) in &self.config.attribute_mapping {
            if let Some(values) = assertion.attributes.get(saml_attr) {
                if let Some(value) = values.first() {
                    match user_field.as_str() {
                        "email" => {
                            // Store email in attributes (User doesn't have email field directly)
                            user = user.authorities(&[format!("email:{}", value)]);
                        }
                        "display_name" | "name" => {
                            // Could extend User model for this
                        }
                        _ => {}
                    }
                }
            }
        }

        // Extract roles
        let mut roles: Vec<String> = self.config.default_roles.clone();
        if let Some(ref role_attr) = self.config.role_attribute {
            if let Some(values) = assertion.attributes.get(role_attr) {
                roles.extend(values.iter().map(|r| r.to_uppercase()));
            }
        }
        user = user.roles(&roles);

        // Extract authorities
        if let Some(ref auth_attr) = self.config.authority_attribute {
            if let Some(values) = assertion.attributes.get(auth_attr) {
                user = user.authorities(values);
            }
        }

        Ok(user)
    }

    /// Generate SP metadata XML
    pub fn generate_metadata(&self) -> String {
        let mut xml = String::new();
        xml.push_str(r#"<?xml version="1.0" encoding="UTF-8"?>"#);
        xml.push_str(&format!(
            r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{}">"#,
            escape_xml(&self.config.entity_id)
        ));

        xml.push_str(r#"<md:SPSSODescriptor AuthnRequestsSigned=""#);
        xml.push_str(if self.config.sign_authn_request {
            "true"
        } else {
            "false"
        });
        xml.push_str(r#"" WantAssertionsSigned=""#);
        xml.push_str(if self.config.want_assertions_signed {
            "true"
        } else {
            "false"
        });
        xml.push_str(r#"" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">"#);

        // NameIDFormat
        xml.push_str(&format!(
            r#"<md:NameIDFormat>{}</md:NameIDFormat>"#,
            escape_xml(self.config.name_id_format.as_urn())
        ));

        // ACS
        xml.push_str(&format!(
            r#"<md:AssertionConsumerService Binding="{}" Location="{}" index="0"/>"#,
            SamlBinding::HttpPost.as_urn(),
            escape_xml(&self.config.acs_url)
        ));

        // SLS (if configured)
        if let Some(ref sls_url) = self.config.sls_url {
            xml.push_str(&format!(
                r#"<md:SingleLogoutService Binding="{}" Location="{}"/>"#,
                self.config.slo_binding.as_urn(),
                escape_xml(sls_url)
            ));
        }

        xml.push_str(r#"</md:SPSSODescriptor></md:EntityDescriptor>"#);
        xml
    }

    /// Create logout request URL
    pub fn create_logout_request(
        &self,
        name_id: &str,
        session_index: Option<&str>,
    ) -> Option<String> {
        let slo_url = self.config.idp_slo_url.as_ref()?;

        let id = generate_id();
        let issue_instant = saml_instant_now();

        let mut xml = String::new();
        xml.push_str(r#"<?xml version="1.0" encoding="UTF-8"?>"#);
        xml.push_str(&format!(
            r#"<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{}" Version="2.0" IssueInstant="{}" Destination="{}">"#,
            id,
            issue_instant,
            escape_xml(slo_url)
        ));

        xml.push_str(&format!(
            r#"<saml:Issuer>{}</saml:Issuer>"#,
            escape_xml(&self.config.entity_id)
        ));

        xml.push_str(&format!(
            r#"<saml:NameID Format="{}">{}</saml:NameID>"#,
            escape_xml(self.config.name_id_format.as_urn()),
            escape_xml(name_id)
        ));

        if let Some(session_idx) = session_index {
            xml.push_str(&format!(
                r#"<samlp:SessionIndex>{}</samlp:SessionIndex>"#,
                escape_xml(session_idx)
            ));
        }

        xml.push_str(r#"</samlp:LogoutRequest>"#);

        let deflated = deflate_and_encode(&xml);
        Some(format!(
            "{}?SAMLRequest={}",
            slo_url,
            urlencoding::encode(&deflated)
        ))
    }
}

/// Result of successful SAML authentication
#[derive(Debug, Clone)]
pub struct SamlAuthResult {
    /// Authenticated user
    pub user: User,
    /// Session index from IdP
    pub session_index: Option<String>,
    /// Name ID from assertion
    pub name_id: String,
    /// Name ID format
    pub name_id_format: NameIdFormat,
    /// All attributes from assertion
    pub attributes: HashMap<String, Vec<String>>,
    /// Relay state stored with the AuthnRequest this response answers.
    ///
    /// This is the application's own value, not the `RelayState` form field
    /// posted back by the IdP. Still, only redirect to it after checking it
    /// is a relative path.
    pub relay_state: Option<String>,
}

// ============================================================================
// Helper functions
// ============================================================================

/// Generate a random XML ID: `_` followed by 32 hex characters.
fn generate_id() -> String {
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);

    // An xs:ID must not start with a digit, hence the underscore.
    let mut id = String::with_capacity(33);
    id.push('_');
    for byte in bytes {
        let _ = write!(id, "{:02x}", byte);
    }
    id
}

/// Current UTC time as an `xs:dateTime` with second precision.
fn saml_instant_now() -> String {
    let now = OffsetDateTime::now_utc();
    now.replace_nanosecond(0)
        .unwrap_or(now)
        .format(&Rfc3339)
        .unwrap_or_default()
}

/// Parse an `xs:dateTime` attribute value.
fn parse_saml_instant(value: &str, attribute: &str) -> Result<OffsetDateTime, SamlError> {
    OffsetDateTime::parse(value, &Rfc3339)
        .map_err(|_| SamlError::InvalidTimestamp(attribute.to_string()))
}

/// Escape text for use as XML character data or attribute value.
fn escape_xml(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}

/// Deflate and base64-encode XML for HTTP Redirect binding
fn deflate_and_encode(xml: &str) -> String {
    use base64::{engine::general_purpose::STANDARD, Engine as _};

    // In production, use flate2 crate for proper DEFLATE compression
    // For now, just base64 encode (many IdPs accept this)
    STANDARD.encode(xml)
}

// Every offset below comes from `find` or `match_indices` on the same string
// and every added constant is the length of an ASCII token, so slicing stays
// on char boundaries whatever the input.

/// Whether `tag` (the text right after `<` or `</`) names `name`, ignoring
/// any namespace prefix.
fn tag_matches(tag: &str, name: &str) -> bool {
    let end = tag
        .find(|c: char| c.is_ascii_whitespace() || c == '/' || c == '>')
        .unwrap_or(tag.len());
    let qualified = &tag[..end];
    let local = qualified.rsplit(':').next().unwrap_or(qualified);
    local == name
}

/// Byte offset of the `<` opening the first `name` element at or after `from`.
fn find_open_tag(xml: &str, name: &str, from: usize) -> Option<usize> {
    let hay = xml.get(from..)?;
    hay.match_indices('<').find_map(|(i, _)| {
        let tag = &hay[i + 1..];
        let is_start_tag = !tag.starts_with(['/', '?', '!']);
        (is_start_tag && tag_matches(tag, name)).then_some(from + i)
    })
}

/// Byte offset of the `</` closing the first `name` element at or after `from`.
fn find_close_tag(xml: &str, name: &str, from: usize) -> Option<usize> {
    let hay = xml.get(from..)?;
    hay.match_indices("</")
        .find_map(|(i, _)| tag_matches(&hay[i + 2..], name).then_some(from + i))
}

/// Value of attribute `attr` inside a start tag (`tag` runs from `<` to `>`).
fn attribute_value(tag: &str, attr: &str) -> Option<String> {
    let pattern = format!("{}=", attr);
    tag.match_indices(&pattern).find_map(|(i, _)| {
        // Require a separator before the name so `ID=` does not match `FooID=`.
        if !tag[..i].ends_with(|c: char| c.is_ascii_whitespace()) {
            return None;
        }
        let rest = &tag[i + pattern.len()..];
        let quote = rest.chars().next().filter(|c| *c == '"' || *c == '\'')?;
        let value = &rest[1..];
        value.find(quote).map(|end| value[..end].to_string())
    })
}

/// Extract an attribute from the first `element` start tag (simplified parser)
fn extract_attribute(xml: &str, element: &str, attr: &str) -> Option<String> {
    let start = find_open_tag(xml, element, 0)?;
    let tag = &xml[start..];
    let end = tag.find('>')?;
    attribute_value(&tag[..end], attr)
}

/// Text content of the first `element` at or after `from`, with the offset
/// just past its end tag.
fn element_text_at(xml: &str, element: &str, from: usize) -> Option<(String, usize)> {
    let start = find_open_tag(xml, element, from)?;
    let open_end = start + xml[start..].find('>')?;
    if xml[start..open_end].ends_with('/') {
        return Some((String::new(), open_end + 1));
    }
    let content_start = open_end + 1;
    let close = find_close_tag(xml, element, content_start)?;
    Some((xml[content_start..close].trim().to_string(), close + 2))
}

/// Extract element text content (simplified parser)
fn extract_element_text(xml: &str, element: &str) -> Option<String> {
    element_text_at(xml, element, 0).map(|(text, _)| text)
}

/// Text content of every `element` in document order (simplified parser)
fn extract_all_element_text(xml: &str, element: &str) -> Vec<String> {
    let mut values = Vec::new();
    let mut from = 0;
    while let Some((text, next)) = element_text_at(xml, element, from) {
        values.push(text);
        from = next;
    }
    values
}

/// Extract SAML status code (simplified parser)
fn extract_status_code(xml: &str) -> Option<SamlStatusCode> {
    extract_attribute(xml, "StatusCode", "Value").map(|value| SamlStatusCode::from_urn(&value))
}

/// Parse the first assertion of a SAML response (simplified parser)
fn parse_assertions(xml: &str) -> Result<Vec<SamlAssertion>, SamlError> {
    let Some(start) = find_open_tag(xml, "Assertion", 0) else {
        return Ok(Vec::new());
    };
    let end = find_close_tag(xml, "Assertion", start)
        .ok_or_else(|| SamlError::XmlParsingError("Assertion element is not closed".into()))?;
    let assertion_xml = &xml[start..end];

    let id = extract_attribute(assertion_xml, "Assertion", "ID")
        .ok_or_else(|| SamlError::XmlParsingError("Missing Assertion ID".into()))?;
    let issue_instant =
        extract_attribute(assertion_xml, "Assertion", "IssueInstant").unwrap_or_default();
    let issuer = extract_element_text(assertion_xml, "Issuer").unwrap_or_default();

    let name_id = extract_element_text(assertion_xml, "NameID")
        .filter(|id| !id.is_empty())
        .ok_or_else(|| SamlError::XmlParsingError("Missing Subject/NameID".into()))?;
    let name_id_format = extract_attribute(assertion_xml, "NameID", "Format")
        .map(|f| NameIdFormat::from_urn(&f))
        .unwrap_or_default();

    let not_before = extract_attribute(assertion_xml, "Conditions", "NotBefore");
    let not_on_or_after = extract_attribute(assertion_xml, "Conditions", "NotOnOrAfter");

    let session_index = extract_attribute(assertion_xml, "AuthnStatement", "SessionIndex");
    let session_not_on_or_after =
        extract_attribute(assertion_xml, "AuthnStatement", "SessionNotOnOrAfter");

    let audiences = extract_all_element_text(assertion_xml, "Audience");

    let authn_context_class = extract_element_text(assertion_xml, "AuthnContextClassRef");

    let attributes = parse_attributes(assertion_xml);

    Ok(vec![SamlAssertion {
        id,
        issue_instant,
        issuer,
        name_id,
        name_id_format,
        session_index,
        session_not_on_or_after,
        not_before,
        not_on_or_after,
        audiences,
        authn_context_class,
        attributes,
    }])
}

/// Parse SAML attributes (simplified parser)
fn parse_attributes(xml: &str) -> HashMap<String, Vec<String>> {
    let mut attributes: HashMap<String, Vec<String>> = HashMap::new();

    let Some(start) = find_open_tag(xml, "AttributeStatement", 0) else {
        return attributes;
    };
    let end = find_close_tag(xml, "AttributeStatement", start).unwrap_or(xml.len());
    let statement_xml = &xml[start..end];

    let mut from = 0;
    while let Some(attr_start) = find_open_tag(statement_xml, "Attribute", from) {
        let attr_end =
            find_close_tag(statement_xml, "Attribute", attr_start).unwrap_or(statement_xml.len());
        let attr_xml = &statement_xml[attr_start..attr_end];

        if let Some(name) = extract_attribute(attr_xml, "Attribute", "Name") {
            let values = extract_all_element_text(attr_xml, "AttributeValue");
            if !values.is_empty() {
                attributes.entry(name).or_default().extend(values);
            }
        }

        from = attr_end.max(attr_start + 1);
    }

    attributes
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine as _};

    const SP: &str = "https://sp.example.com";
    const ACS: &str = "https://sp.example.com/acs";
    const IDP: &str = "https://idp.example.com";

    /// RFC 3339 timestamp `offset_secs` from now.
    fn instant(offset_secs: i64) -> String {
        (OffsetDateTime::now_utc() + time::Duration::seconds(offset_secs))
            .replace_nanosecond(0)
            .unwrap()
            .format(&Rfc3339)
            .unwrap()
    }

    fn unsigned_config() -> SamlConfig {
        SamlConfig::new()
            .entity_id(SP)
            .idp_sso_url("https://idp.example.com/sso")
            .idp_entity_id(IDP)
            .acs_url(ACS)
            .want_assertions_signed(false)
    }

    struct ResponseBuilder {
        response_id: String,
        assertion_id: String,
        in_response_to: Option<String>,
        destination: Option<String>,
        not_on_or_after: Option<String>,
        audience: Option<String>,
        status: String,
        prefixed: bool,
    }

    impl ResponseBuilder {
        fn new(in_response_to: Option<&str>) -> Self {
            Self {
                response_id: "_resp1".into(),
                assertion_id: "_assert1".into(),
                in_response_to: in_response_to.map(String::from),
                destination: Some(ACS.into()),
                not_on_or_after: Some(instant(300)),
                audience: Some(SP.into()),
                status: "urn:oasis:names:tc:SAML:2.0:status:Success".into(),
                prefixed: false,
            }
        }

        fn xml(&self) -> String {
            let (p, s) = if self.prefixed {
                ("samlp:", "saml:")
            } else {
                ("", "")
            };
            let attr = |name: &str, value: &Option<String>| {
                value
                    .as_ref()
                    .map(|v| format!(r#" {}="{}""#, name, v))
                    .unwrap_or_default()
            };
            let audience = self
                .audience
                .as_ref()
                .map(|a| {
                    format!(
                        "<{s}AudienceRestriction><{s}Audience>{}</{s}Audience></{s}AudienceRestriction>",
                        a
                    )
                })
                .unwrap_or_default();
            format!(
                r#"<{p}Response ID="{rid}"{irt} Version="2.0" IssueInstant="{now}"{dest}>
<{s}Issuer>{idp}</{s}Issuer>
<{p}Status><{p}StatusCode Value="{status}"/><{p}StatusMessage>idp says hi</{p}StatusMessage></{p}Status>
<{s}Assertion ID="{aid}" IssueInstant="{now}" Version="2.0">
<{s}Issuer>{idp}</{s}Issuer>
<{s}Subject><{s}NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">user@example.com</{s}NameID></{s}Subject>
<{s}Conditions NotBefore="{nb}"{noa}>{audience}</{s}Conditions>
<{s}AuthnStatement SessionIndex="_sess1"/>
<{s}AttributeStatement>
<{s}Attribute Name="groups"><{s}AttributeValue>admins</{s}AttributeValue><{s}AttributeValue>devs</{s}AttributeValue></{s}Attribute>
</{s}AttributeStatement>
</{s}Assertion>
</{p}Response>"#,
                rid = self.response_id,
                irt = attr("InResponseTo", &self.in_response_to),
                now = instant(0),
                dest = attr("Destination", &self.destination),
                idp = IDP,
                status = self.status,
                aid = self.assertion_id,
                nb = instant(-60),
                noa = attr("NotOnOrAfter", &self.not_on_or_after),
            )
        }

        fn encoded(&self) -> String {
            STANDARD.encode(self.xml())
        }
    }

    /// Authenticator with one stored request; returns its ID.
    fn authenticator_with_request(config: SamlConfig) -> (SamlAuthenticator, String) {
        let authenticator = SamlAuthenticator::new(config).unwrap();
        let request = authenticator.create_authn_request();
        authenticator.store_pending_request(&request, Some("/dashboard".into()));
        (authenticator, request.id)
    }

    #[test]
    fn test_name_id_format() {
        assert_eq!(
            NameIdFormat::EmailAddress.as_urn(),
            "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
        );

        let parsed = NameIdFormat::from_urn("urn:oasis:names:tc:SAML:2.0:nameid-format:persistent");
        assert_eq!(parsed, NameIdFormat::Persistent);
    }

    #[test]
    fn test_saml_binding() {
        assert_eq!(
            SamlBinding::HttpPost.as_urn(),
            "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
        );
    }

    #[test]
    fn test_status_code() {
        let success = SamlStatusCode::from_urn("urn:oasis:names:tc:SAML:2.0:status:Success");
        assert!(success.is_success());

        let failure = SamlStatusCode::from_urn("urn:oasis:names:tc:SAML:2.0:status:AuthnFailed");
        assert!(!failure.is_success());
    }

    #[test]
    fn test_config_builder() {
        let config = SamlConfig::new()
            .entity_id("https://sp.example.com/saml/metadata")
            .idp_sso_url("https://idp.example.com/saml/sso")
            .acs_url("https://sp.example.com/saml/acs")
            .name_id_format(NameIdFormat::EmailAddress)
            .want_assertions_signed(true);

        assert_eq!(config.entity_id, "https://sp.example.com/saml/metadata");
        assert_eq!(config.name_id_format, NameIdFormat::EmailAddress);
    }

    #[test]
    fn test_config_validation() {
        let incomplete = SamlConfig::new();
        assert!(incomplete.validate().is_err());

        let valid = SamlConfig::new()
            .entity_id("https://sp.example.com")
            .idp_sso_url("https://idp.example.com/sso")
            .acs_url("https://sp.example.com/acs")
            .want_assertions_signed(false);

        assert!(valid.validate().is_ok());
    }

    #[test]
    fn test_config_presets() {
        let okta = SamlConfig::okta("myorg.okta.com", "app123", "https://myapp.com");
        assert!(okta.idp_sso_url.contains("okta.com"));

        let azure = SamlConfig::azure_ad("tenant-id", "app-id", "https://myapp.com");
        assert!(azure.idp_sso_url.contains("microsoftonline.com"));

        let adfs = SamlConfig::adfs("adfs.company.com", "https://myapp.com");
        assert!(adfs.idp_sso_url.contains("adfs"));
    }

    #[test]
    fn test_authn_request_generation() {
        let config = SamlConfig::new()
            .entity_id("https://sp.example.com")
            .idp_sso_url("https://idp.example.com/sso")
            .acs_url("https://sp.example.com/acs")
            .name_id_format(NameIdFormat::EmailAddress);

        let request = AuthnRequest::new(&config);
        let xml = request.to_xml();

        assert!(xml.contains("AuthnRequest"));
        assert!(xml.contains("https://sp.example.com"));
        assert!(xml.contains("emailAddress"));
    }

    #[test]
    fn test_authn_request_url() {
        let config = SamlConfig::new()
            .entity_id("https://sp.example.com")
            .idp_sso_url("https://idp.example.com/sso")
            .acs_url("https://sp.example.com/acs");

        let request = AuthnRequest::new(&config);
        let url = request.to_redirect_url(Some("/dashboard"));

        assert!(url.starts_with("https://idp.example.com/sso?"));
        assert!(url.contains("SAMLRequest="));
        assert!(url.contains("RelayState="));
    }

    #[test]
    fn test_generated_ids_are_random_xml_ids() {
        let a = generate_id();
        let b = generate_id();
        assert_ne!(a, b);
        assert_eq!(a.len(), 33);
        assert!(a.starts_with('_'));
        assert!(a[1..].chars().all(|c| c.is_ascii_hexdigit()));
    }

    fn assertion(not_before: Option<String>, not_on_or_after: Option<String>) -> SamlAssertion {
        SamlAssertion {
            id: "_test".to_string(),
            issue_instant: saml_instant_now(),
            issuer: IDP.to_string(),
            name_id: "user@example.com".to_string(),
            name_id_format: NameIdFormat::EmailAddress,
            session_index: Some("_session123".to_string()),
            session_not_on_or_after: None,
            not_before,
            not_on_or_after,
            audiences: vec![SP.to_string()],
            authn_context_class: None,
            attributes: HashMap::new(),
        }
    }

    #[test]
    fn test_assertion_validation() {
        let config = unsigned_config().max_clock_skew(Duration::from_secs(300));
        let assertion = assertion(Some(instant(-30)), Some(instant(300)));
        assert!(assertion.validate(&config).is_ok());
    }

    #[test]
    fn test_assertion_audience_validation() {
        let config = unsigned_config();

        let mut wrong = assertion(None, Some(instant(300)));
        wrong.audiences = vec!["https://other-sp.example.com".to_string()];
        assert!(matches!(
            wrong.validate(&config),
            Err(SamlError::AudienceRestrictionNotMet(_))
        ));

        let mut none = assertion(None, Some(instant(300)));
        none.audiences.clear();
        assert!(matches!(
            none.validate(&config),
            Err(SamlError::AudienceRestrictionNotMet(_))
        ));
    }

    #[test]
    fn test_assertion_missing_not_on_or_after_rejected() {
        let result = assertion(None, None).validate(&unsigned_config());
        assert!(matches!(
            result,
            Err(SamlError::AssertionValidationFailed(_))
        ));
    }

    #[test]
    fn test_assertion_expired_rejected() {
        let config = unsigned_config().max_clock_skew(Duration::from_secs(0));
        let result = assertion(None, Some(instant(-10))).validate(&config);
        assert!(matches!(result, Err(SamlError::TimeConditionNotMet(_))));
    }

    #[test]
    fn test_assertion_not_yet_valid_rejected() {
        let config = unsigned_config().max_clock_skew(Duration::from_secs(0));
        let result = assertion(Some(instant(600)), Some(instant(900))).validate(&config);
        assert!(matches!(result, Err(SamlError::TimeConditionNotMet(_))));
    }

    #[test]
    fn test_unparseable_timestamps_rejected() {
        let config = unsigned_config();
        for bad in [
            "not a date",
            "2024-00-00T00:00:00Z",
            "2024-01-15",
            "",
            "é€𝄞-01-15T10:30:00Z",
        ] {
            let result = assertion(None, Some(bad.to_string())).validate(&config);
            assert!(
                matches!(result, Err(SamlError::InvalidTimestamp(ref a)) if a == "NotOnOrAfter"),
                "{bad:?}: {result:?}"
            );

            let result = assertion(Some(bad.to_string()), Some(instant(300))).validate(&config);
            assert!(
                matches!(result, Err(SamlError::InvalidTimestamp(ref a)) if a == "NotBefore"),
                "{bad:?}: {result:?}"
            );
        }
    }

    #[test]
    fn test_authenticator_creation() {
        let config = SamlConfig::new()
            .entity_id("https://sp.example.com")
            .idp_sso_url("https://idp.example.com/sso")
            .acs_url("https://sp.example.com/acs")
            .want_assertions_signed(false);

        let authenticator = SamlAuthenticator::new(config);
        assert!(authenticator.is_ok());
    }

    #[test]
    fn test_unsigned_response_rejected_by_default() {
        let config = unsigned_config()
            .want_assertions_signed(true)
            .idp_certificate("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----");
        let (authenticator, request_id) = authenticator_with_request(config);

        let result =
            authenticator.process_response(&ResponseBuilder::new(Some(&request_id)).encoded());
        assert!(matches!(
            result,
            Err(SamlError::SignatureVerificationFailed(_))
        ));
    }

    #[test]
    fn test_unsigned_flow_returns_user_and_relay_state() {
        let (authenticator, request_id) =
            authenticator_with_request(unsigned_config().role_attribute("groups"));

        let result = authenticator
            .process_response(&ResponseBuilder::new(Some(&request_id)).encoded())
            .unwrap();

        assert_eq!(result.name_id, "user@example.com");
        assert_eq!(result.user.get_username(), "user@example.com");
        assert_eq!(result.user.get_password(), "{null}");
        assert!(result.user.get_roles().contains(&"ADMINS".to_string()));
        assert_eq!(result.session_index.as_deref(), Some("_sess1"));
        assert_eq!(result.relay_state.as_deref(), Some("/dashboard"));
    }

    #[test]
    fn test_prefixed_response_is_parsed() {
        let (authenticator, request_id) = authenticator_with_request(unsigned_config());
        let mut builder = ResponseBuilder::new(Some(&request_id));
        builder.prefixed = true;

        let result = authenticator.process_response(&builder.encoded()).unwrap();
        assert_eq!(result.name_id, "user@example.com");
        assert_eq!(
            result.attributes.get("groups"),
            Some(&vec!["admins".to_string(), "devs".to_string()])
        );
    }

    #[test]
    fn test_replayed_in_response_to_rejected() {
        let (authenticator, request_id) = authenticator_with_request(unsigned_config());
        let encoded = ResponseBuilder::new(Some(&request_id)).encoded();

        assert!(authenticator.process_response(&encoded).is_ok());
        assert!(matches!(
            authenticator.process_response(&encoded),
            Err(SamlError::InvalidResponse(_))
        ));
    }

    #[test]
    fn test_failed_response_consumes_pending_request() {
        let (authenticator, request_id) = authenticator_with_request(unsigned_config());

        let mut bad = ResponseBuilder::new(Some(&request_id));
        bad.destination = None;
        assert!(authenticator.process_response(&bad.encoded()).is_err());

        let good = ResponseBuilder::new(Some(&request_id));
        assert!(matches!(
            authenticator.process_response(&good.encoded()),
            Err(SamlError::InvalidResponse(_))
        ));
    }

    #[test]
    fn test_replayed_assertion_id_rejected() {
        let (authenticator, first_id) = authenticator_with_request(unsigned_config());
        let second = authenticator.create_authn_request();
        authenticator.store_pending_request(&second, None);

        assert!(authenticator
            .process_response(&ResponseBuilder::new(Some(&first_id)).encoded())
            .is_ok());

        let mut replay = ResponseBuilder::new(Some(&second.id));
        replay.response_id = "_resp2".into();
        assert!(matches!(
            authenticator.process_response(&replay.encoded()),
            Err(SamlError::InvalidResponse(_))
        ));
    }

    #[test]
    fn test_consumed_ids_are_bounded() {
        let mut consumed = ConsumedIds::default();
        for i in 0..(CONSUMED_ID_CAPACITY + 5) {
            assert!(consumed.consume(&[&format!("_{i}")]));
        }
        assert_eq!(consumed.order.len(), CONSUMED_ID_CAPACITY);
        assert_eq!(consumed.set.len(), CONSUMED_ID_CAPACITY);
        assert!(!consumed.consume(&[&format!("_{}", CONSUMED_ID_CAPACITY + 4)]));
        assert!(consumed.consume(&["_0"]));
    }

    #[test]
    fn test_expired_pending_request_rejected() {
        let authenticator = SamlAuthenticator::new(unsigned_config()).unwrap();
        let Some(created_at) =
            Instant::now().checked_sub(PENDING_REQUEST_TTL + Duration::from_secs(1))
        else {
            return;
        };
        authenticator.pending_requests.write().unwrap().insert(
            "_old".into(),
            PendingRequest {
                created_at,
                relay_state: None,
            },
        );

        let result = authenticator.process_response(&ResponseBuilder::new(Some("_old")).encoded());
        assert!(matches!(result, Err(SamlError::InvalidResponse(_))));
        assert!(authenticator.pending_requests.read().unwrap().is_empty());
    }

    #[test]
    fn test_unknown_in_response_to_rejected() {
        let authenticator = SamlAuthenticator::new(unsigned_config()).unwrap();
        let result =
            authenticator.process_response(&ResponseBuilder::new(Some("_unknown")).encoded());
        assert!(matches!(result, Err(SamlError::InvalidResponse(_))));
    }

    #[test]
    fn test_unsolicited_response_rejected_by_default() {
        let authenticator = SamlAuthenticator::new(unsigned_config()).unwrap();
        let result = authenticator.process_response(&ResponseBuilder::new(None).encoded());
        assert!(matches!(result, Err(SamlError::InvalidResponse(_))));

        let allowing =
            SamlAuthenticator::new(unsigned_config().allow_unsolicited_responses(true)).unwrap();
        let result = allowing.process_response(&ResponseBuilder::new(None).encoded());
        assert!(result.is_ok());
        assert!(result.unwrap().relay_state.is_none());
    }

    #[test]
    fn test_missing_destination_rejected() {
        let (authenticator, request_id) = authenticator_with_request(unsigned_config());
        let mut builder = ResponseBuilder::new(Some(&request_id));
        builder.destination = None;
        let result = authenticator.process_response(&builder.encoded());
        assert!(matches!(result, Err(SamlError::InvalidResponse(_))));
    }

    #[test]
    fn test_wrong_destination_rejected() {
        let (authenticator, request_id) = authenticator_with_request(unsigned_config());
        let mut builder = ResponseBuilder::new(Some(&request_id));
        builder.destination = Some("https://evil.example.com/acs".into());
        let result = authenticator.process_response(&builder.encoded());
        assert!(matches!(result, Err(SamlError::InvalidResponse(_))));
    }

    #[test]
    fn test_unparseable_not_on_or_after_in_response_rejected() {
        let (authenticator, request_id) = authenticator_with_request(unsigned_config());
        let mut builder = ResponseBuilder::new(Some(&request_id));
        builder.not_on_or_after = Some("2024-13-99T99:99:99Z".into());
        let result = authenticator.process_response(&builder.encoded());
        assert!(matches!(result, Err(SamlError::InvalidTimestamp(_))));
    }

    #[test]
    fn test_multibyte_timestamp_does_not_panic() {
        let (authenticator, request_id) = authenticator_with_request(unsigned_config());
        let mut builder = ResponseBuilder::new(Some(&request_id));
        builder.not_on_or_after = Some("日本語の日付です".into());
        let result = authenticator.process_response(&builder.encoded());
        assert!(matches!(result, Err(SamlError::InvalidTimestamp(_))));
    }

    #[test]
    fn test_missing_not_on_or_after_in_response_rejected() {
        let (authenticator, request_id) = authenticator_with_request(unsigned_config());
        let mut builder = ResponseBuilder::new(Some(&request_id));
        builder.not_on_or_after = None;
        let result = authenticator.process_response(&builder.encoded());
        assert!(matches!(
            result,
            Err(SamlError::AssertionValidationFailed(_))
        ));
    }

    #[test]
    fn test_missing_audience_in_response_rejected() {
        let (authenticator, request_id) = authenticator_with_request(unsigned_config());
        let mut builder = ResponseBuilder::new(Some(&request_id));
        builder.audience = None;
        let result = authenticator.process_response(&builder.encoded());
        assert!(matches!(
            result,
            Err(SamlError::AudienceRestrictionNotMet(_))
        ));
    }

    #[test]
    fn test_idp_error_status_rejected_and_display_is_generic() {
        let (authenticator, request_id) = authenticator_with_request(unsigned_config());
        let mut builder = ResponseBuilder::new(Some(&request_id));
        builder.status = "urn:oasis:names:tc:SAML:2.0:status:AuthnFailed".into();
        let err = authenticator
            .process_response(&builder.encoded())
            .unwrap_err();
        assert!(matches!(
            err,
            SamlError::IdpError(SamlStatusCode::AuthnFailed, _)
        ));
        assert!(!err.to_string().contains("idp says hi"));
    }

    #[test]
    fn test_missing_assertion_id_rejected() {
        let (authenticator, request_id) = authenticator_with_request(unsigned_config());
        let xml = ResponseBuilder::new(Some(&request_id))
            .xml()
            .replace(r#"<Assertion ID="_assert1""#, "<Assertion");
        let result = authenticator.process_response(&STANDARD.encode(xml));
        assert!(matches!(result, Err(SamlError::XmlParsingError(_))));
    }

    #[test]
    fn test_garbage_input_does_not_panic() {
        let authenticator = SamlAuthenticator::new(unsigned_config()).unwrap();
        let inputs = [
            "",
            "not base64!",
            &STANDARD.encode("<"),
            &STANDARD.encode("<Response"),
            &STANDARD.encode("<Response ID=\""),
            &STANDARD.encode("<Response ID=\"x\" IssueInstant=\"y\"><Issuer>z</Issuer><Assertion"),
            &STANDARD.encode("<Response ID=\"é\" IssueInstant=\"€\"><Issuer>𝄞</Issuer><Assertion ID=\"日\"><NameID>本</NameID></Assertion></Response>"),
            &STANDARD.encode("<Response ID=\"x\"></Response><Response>"),
            &STANDARD.encode(vec![0xffu8, 0xfe, 0x3c]),
        ];
        for input in inputs {
            assert!(authenticator.process_response(input).is_err());
        }
    }

    #[test]
    fn test_metadata_generation() {
        let config = SamlConfig::new()
            .entity_id("https://sp.example.com")
            .idp_sso_url("https://idp.example.com/sso")
            .acs_url("https://sp.example.com/acs")
            .sls_url("https://sp.example.com/sls")
            .want_assertions_signed(false);

        let authenticator = SamlAuthenticator::new(config).unwrap();
        let metadata = authenticator.generate_metadata();

        assert!(metadata.contains("EntityDescriptor"));
        assert!(metadata.contains("https://sp.example.com"));
        assert!(metadata.contains("AssertionConsumerService"));
        assert!(metadata.contains("SingleLogoutService"));
    }

    #[test]
    fn test_iso8601_generation() {
        let now = saml_instant_now();
        assert!(now.contains("T"));
        assert!(now.ends_with("Z"));
        assert_eq!(now.len(), 20);
        assert!(parse_saml_instant(&now, "now").is_ok());
    }

    #[test]
    fn test_iso8601_parsing() {
        assert!(parse_saml_instant("2024-01-15T10:30:00Z", "t").is_ok());
        assert!(parse_saml_instant("2024-01-15T10:30:00.123Z", "t").is_ok());
        assert!(parse_saml_instant("2024-01-15T10:30:00+02:00", "t").is_ok());
        assert!(parse_saml_instant("invalid", "t").is_err());
    }

    #[test]
    fn test_xml_attribute_extraction() {
        let xml = r#"<Response ID="resp123" Version="2.0">"#;
        assert_eq!(
            extract_attribute(xml, "Response", "ID"),
            Some("resp123".to_string())
        );

        let prefixed = r#"<samlp:Response xmlns:samlp="x" ID='resp456' ResponseID="other">"#;
        assert_eq!(
            extract_attribute(prefixed, "Response", "ID"),
            Some("resp456".to_string())
        );
        assert_eq!(extract_attribute(prefixed, "LogoutResponse", "ID"), None);
        assert_eq!(
            extract_element_text("<a><saml:Issuer> idp </saml:Issuer></a>", "Issuer"),
            Some("idp".to_string())
        );
    }

    #[test]
    fn test_attribute_parsing() {
        let xml = r#"
        <AttributeStatement>
            <Attribute Name="email">
                <AttributeValue>user@example.com</AttributeValue>
            </Attribute>
            <Attribute Name="roles">
                <AttributeValue>admin</AttributeValue>
                <AttributeValue>user</AttributeValue>
            </Attribute>
        </AttributeStatement>
        "#;

        let attrs = parse_attributes(xml);
        assert_eq!(
            attrs.get("email"),
            Some(&vec!["user@example.com".to_string()])
        );
        assert_eq!(
            attrs.get("roles"),
            Some(&vec!["admin".to_string(), "user".to_string()])
        );
    }

    #[test]
    fn test_saml_error_display() {
        let err = SamlError::Configuration("test error".to_string());
        let display = format!("{}", err);
        assert!(display.contains("test error"));

        let idp = SamlError::IdpError(
            SamlStatusCode::Unknown("urn:attacker".into()),
            Some("<script>".into()),
        );
        let display = idp.to_string();
        assert!(!display.contains("attacker"));
        assert!(!display.contains("script"));
    }

    #[test]
    fn test_escape_xml() {
        assert_eq!(escape_xml(r#"a&b<c>"d'"#), "a&amp;b&lt;c&gt;&quot;d&apos;");
    }

    #[test]
    fn test_logout_request() {
        let config = SamlConfig::new()
            .entity_id("https://sp.example.com")
            .idp_sso_url("https://idp.example.com/sso")
            .idp_slo_url("https://idp.example.com/slo")
            .acs_url("https://sp.example.com/acs")
            .want_assertions_signed(false);

        let authenticator = SamlAuthenticator::new(config).unwrap();
        let logout_url =
            authenticator.create_logout_request("user@example.com", Some("_session123"));

        assert!(logout_url.is_some());
        let url = logout_url.unwrap();
        assert!(url.contains("SAMLRequest="));
    }
}
