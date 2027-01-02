//! SAML 2.0 Authentication Module
//!
//! Provides SAML 2.0 Single Sign-On (SSO) authentication support.
//! This module implements the Service Provider (SP) side of SAML authentication.
//!
//! # Features
//!
//! - **SAML AuthnRequest Generation**: Create authentication requests to IdP
//!   (HTTP-Redirect binding with DEFLATE, not signed)
//! - **SAML Response Validation**: namespace-aware parsing, XML signature
//!   verification against the configured IdP certificate, status,
//!   `InResponseTo`, `Destination`, issuer, time conditions, audience,
//!   authentication context class, subject confirmation and replay checks
//! - **Assertion Processing**: Extract user information from SAML assertions
//! - **Metadata Support**: Generate SP metadata
//!
//! # Signature verification
//!
//! Responses are parsed with a namespace-aware XML parser (no DTD, no
//! entity expansion) and signatures are verified as XML-DSig enveloped
//! signatures with the key from [`SamlConfig::idp_certificate`] only; an
//! embedded `ds:KeyInfo` is ignored. Supported algorithms are
//! `rsa-sha256` / `sha256` (and `rsa-sha1` / `sha1` only with
//! [`SamlConfig::allow_sha1`]), Exclusive XML Canonicalization 1.0 (with
//! `InclusiveNamespaces`) and inclusive Canonical XML 1.0, both without
//! comments. RSA keys must be at least 2048 bits. Everything else is
//! rejected.
//!
//! A signature only counts for the element that directly contains it: the
//! single `ds:Reference` must name that element's own `ID`, and the
//! `Assertion` that is consumed must be the only one in the document and a
//! direct child of the `Response`. This is what defeats XML signature
//! wrapping. `EncryptedAssertion` and non-RSA keys are not supported and
//! are rejected.
//!
//! By default ([`SamlConfig::want_assertions_signed`] `true`) the assertion
//! must be signed; a signed response is verified too when present.
//! [`SamlConfig::want_response_signed`] accepts a response-level signature
//! alone. Disabling both is an explicit, insecure opt-out for development.
//!
//! # Limits
//!
//! A response is decoded and parsed before its signature can be checked, so
//! whoever posts to the ACS URL decides how much work that is. It is
//! bounded by [`SamlConfig::max_response_size`] (256 KiB of base64 by
//! default) and by fixed limits on the XML: 64 levels of nesting, 64
//! namespace declarations in scope, 64 attributes on an element, 512 bytes
//! for a namespace URI and 64 for a namespace prefix. The canonical form of
//! a signed element may reach 16 times the size of the response. Limiting
//! the rate of requests is left to the application.
//!
//! Anyone can start logins too. At most 100 000 of them wait for their
//! response at a time: see [`SamlAuthenticator::store_pending_request`].
//!
//! # Example
//!
//! ```rust,ignore
//! use actix_security::http::security::saml::{SamlConfig, SamlAuthenticator};
//!
//! let config = SamlConfig::new()
//!     .entity_id("https://myapp.example.com/saml/metadata")
//!     .idp_entity_id("https://idp.example.com")
//!     .idp_sso_url("https://idp.example.com/saml/sso")
//!     .idp_certificate(include_str!("../idp-cert.pem"))
//!     .assertion_consumer_service_url("https://myapp.example.com/saml/acs");
//!
//! let authenticator = SamlAuthenticator::new(config)?;
//! ```
//!
//! # SAML Flow
//!
//! 1. User accesses protected resource
//! 2. SP generates AuthnRequest ([`SamlAuthenticator::start_login`]), keeps
//!    its ID for this browser and redirects to IdP
//! 3. User authenticates at IdP
//! 4. IdP sends SAML Response back to SP's ACS URL
//! 5. SP validates response ([`SamlAuthenticator::process_response_for`],
//!    which takes that ID and rejects a response to another request) and
//!    creates session
//!
//! # Spring Security Comparison
//!
//! `SamlConfig` plays the role of `RelyingPartyRegistration`,
//! `SamlAuthenticator` the role of `OpenSaml4AuthenticationProvider` plus
//! `Saml2AuthenticationRequestResolver`. Spring verifies signatures through
//! OpenSAML with the registration's verification credentials; this module
//! does the same with `idp_certificate`.

mod c14n;
mod signature;
mod xml;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::io::Write as _;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime};

use rand::RngCore;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::http::security::constant_time::constant_time_eq_str;
use crate::http::security::report::{credential, Event, Report};
use crate::http::security::User;
use signature::IdpVerifyingKey;

/// How long a stored AuthnRequest may wait for its response.
const PENDING_REQUEST_TTL: Duration = Duration::from_secs(600);

/// Maximum number of AuthnRequests waiting for their response; when it is
/// reached, a new one replaces the oldest.
const PENDING_REQUEST_CAPACITY: usize = 100_000;

/// Longest relay state stored with a request, in bytes.
///
/// The bindings specification allows 80 bytes on the wire, less than many
/// return paths with a query string, and IdPs carry longer ones. The value
/// the application gets back is the stored one, so what has to be bounded is
/// the memory of a full table: about 100 MB with this limit.
const MAX_RELAY_STATE_LEN: usize = 1024;

/// Maximum number of unexpired response and assertion IDs kept for replay
/// detection; when it is reached, responses are rejected until entries
/// expire.
const CONSUMED_ID_CAPACITY: usize = 100_000;

/// Default of [`SamlConfig::max_response_size`], in bytes.
const DEFAULT_MAX_RESPONSE_SIZE: usize = 256 * 1024;

/// `SubjectConfirmation/@Method` of the Web Browser SSO profile.
const BEARER_METHOD: &str = "urn:oasis:names:tc:SAML:2.0:cm:bearer";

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

    /// The URN, unless it is `unspecified`: that one asks for nothing.
    fn asked_for(&self) -> Option<&str> {
        Some(self.as_urn()).filter(|urn| *urn != NameIdFormat::Unspecified.as_urn())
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
#[derive(Clone)]
pub struct SamlConfig {
    /// SP Entity ID (unique identifier)
    pub entity_id: String,
    /// IdP SSO URL (where to send AuthnRequest)
    pub idp_sso_url: String,
    /// IdP Single Logout URL (optional)
    pub idp_slo_url: Option<String>,
    /// IdP Entity ID (required), the issuer every response must carry
    pub idp_entity_id: String,
    /// IdP certificate or public key used to verify signatures.
    ///
    /// PEM (`CERTIFICATE`, `PUBLIC KEY` or `RSA PUBLIC KEY`) or the bare
    /// base64 DER found in IdP metadata. Must hold an RSA key of at least
    /// 2048 bits; see [`SamlConfig::idp_certificate`].
    pub idp_certificate: Option<String>,
    /// Assertion Consumer Service URL
    pub acs_url: String,
    /// Single Logout Service URL
    pub sls_url: Option<String>,
    /// Binding of the Single Logout Service in the SP metadata
    pub slo_binding: SamlBinding,
    /// Name ID format to request, and to find in the assertion. See
    /// [`SamlConfig::name_id_format`].
    pub name_id_format: NameIdFormat,
    /// Other formats accepted in the assertion. See
    /// [`SamlConfig::accept_name_id_format`].
    pub accepted_name_id_formats: Vec<NameIdFormat>,
    /// Authentication context class to request, and to find in the assertion.
    /// See [`SamlConfig::authn_context_class`].
    pub authn_context_class: Option<AuthnContextClass>,
    /// Other classes accepted in the assertion. See
    /// [`SamlConfig::accept_authn_context_class`].
    pub accepted_authn_context_classes: Vec<AuthnContextClass>,
    /// Whether the assertion must carry a valid signature (default `true`).
    /// See [`SamlConfig::want_assertions_signed`].
    pub want_assertions_signed: bool,
    /// Whether the response must carry a valid signature (default `false`).
    /// See [`SamlConfig::want_response_signed`].
    pub want_response_signed: bool,
    /// Whether `rsa-sha1` signatures and `sha1` digests are accepted
    /// (default `false`). See [`SamlConfig::allow_sha1`].
    pub allow_sha1: bool,
    /// Whether to require encrypted assertions. Encrypted assertions are not
    /// supported: `true` makes [`SamlConfig::validate`] fail.
    pub want_assertions_encrypted: bool,
    /// Maximum allowed clock skew
    pub max_clock_skew: Duration,
    /// Largest base64-encoded `SAMLResponse` accepted, in bytes (default
    /// 262 144). See [`SamlConfig::max_response_size`].
    pub max_response_size: usize,
    /// Attribute mapping (SAML attribute name -> User field). See
    /// [`SamlConfig::map_attribute`].
    pub attribute_mapping: HashMap<String, String>,
    /// Role attribute name
    pub role_attribute: Option<String>,
    /// Pairs of role attribute value and role. See
    /// [`SamlConfig::role_mapping`].
    pub role_mappings: Vec<(String, String)>,
    /// Authority attribute name
    pub authority_attribute: Option<String>,
    /// Default roles for authenticated users
    pub default_roles: Vec<String>,
    /// Allow unsolicited responses (IdP-initiated SSO)
    pub allow_unsolicited_responses: bool,
}

impl std::fmt::Debug for SamlConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Destructured without `..`: a new field has to be considered here.
        let Self {
            entity_id,
            idp_sso_url,
            idp_slo_url,
            idp_entity_id,
            idp_certificate,
            acs_url,
            sls_url,
            slo_binding,
            name_id_format,
            accepted_name_id_formats,
            authn_context_class,
            accepted_authn_context_classes,
            want_assertions_signed,
            want_response_signed,
            allow_sha1,
            want_assertions_encrypted,
            max_clock_skew,
            max_response_size,
            attribute_mapping,
            role_attribute,
            role_mappings,
            authority_attribute,
            default_roles,
            allow_unsolicited_responses,
        } = self;
        f.debug_struct("SamlConfig")
            .field("entity_id", entity_id)
            .field("idp_sso_url", idp_sso_url)
            .field("idp_slo_url", idp_slo_url)
            .field("idp_entity_id", idp_entity_id)
            .field("idp_certificate", idp_certificate)
            .field("acs_url", acs_url)
            .field("sls_url", sls_url)
            .field("slo_binding", slo_binding)
            .field("name_id_format", name_id_format)
            .field("accepted_name_id_formats", accepted_name_id_formats)
            .field("authn_context_class", authn_context_class)
            .field(
                "accepted_authn_context_classes",
                accepted_authn_context_classes,
            )
            .field("want_assertions_signed", want_assertions_signed)
            .field("want_response_signed", want_response_signed)
            .field("allow_sha1", allow_sha1)
            .field("want_assertions_encrypted", want_assertions_encrypted)
            .field("max_clock_skew", max_clock_skew)
            .field("max_response_size", max_response_size)
            .field("attribute_mapping", attribute_mapping)
            .field("role_attribute", role_attribute)
            .field("role_mappings", role_mappings)
            .field("authority_attribute", authority_attribute)
            .field("default_roles", default_roles)
            .field("allow_unsolicited_responses", allow_unsolicited_responses)
            .finish()
    }
}

impl SamlConfig {
    /// Create a new SAML configuration with minimal required fields
    pub fn new() -> Self {
        Self {
            entity_id: String::new(),
            idp_sso_url: String::new(),
            idp_slo_url: None,
            idp_entity_id: String::new(),
            idp_certificate: None,
            acs_url: String::new(),
            sls_url: None,
            slo_binding: SamlBinding::HttpRedirect,
            name_id_format: NameIdFormat::Unspecified,
            accepted_name_id_formats: Vec::new(),
            authn_context_class: None,
            accepted_authn_context_classes: Vec::new(),
            want_assertions_signed: true,
            want_response_signed: false,
            allow_sha1: false,
            want_assertions_encrypted: false,
            max_clock_skew: Duration::from_secs(120),
            max_response_size: DEFAULT_MAX_RESPONSE_SIZE,
            attribute_mapping: HashMap::new(),
            role_attribute: None,
            role_mappings: Vec::new(),
            authority_attribute: None,
            default_roles: vec!["USER".to_string()],
            allow_unsolicited_responses: false,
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

    /// Set the IdP entity ID.
    ///
    /// Required. The issuer of the response and of the assertion must equal
    /// it: a certificate shared by several tenants or realms of one IdP does
    /// not say which of them issued the assertion.
    pub fn idp_entity_id(mut self, entity_id: impl Into<String>) -> Self {
        self.idp_entity_id = entity_id.into();
        self
    }

    /// Set the IdP certificate or public key used to verify signatures.
    ///
    /// Accepts a PEM `CERTIFICATE` block (with or without the `BEGIN`/`END`
    /// lines, so the `X509Certificate` value of the IdP metadata can be
    /// pasted as is), or a PEM `PUBLIC KEY` / `RSA PUBLIC KEY` block. The
    /// value is parsed by [`SamlConfig::validate`], which fails when it is
    /// unreadable, not RSA or shorter than 2048 bits.
    pub fn idp_certificate(mut self, cert: impl Into<String>) -> Self {
        self.idp_certificate = Some(cert.into());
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

    /// Set the binding announced for the Single Logout Service in the SP
    /// metadata
    pub fn slo_binding(mut self, binding: SamlBinding) -> Self {
        self.slo_binding = binding;
        self
    }

    /// Set the Name ID format to require.
    ///
    /// It is sent in the `NameIDPolicy` of the request, and the `Format` of
    /// the assertion's `NameID` must be the same: an assertion with another
    /// format is rejected. So is one without a `Format`, which SAML reads as
    /// `unspecified`. Some IdPs leave it out or answer `unspecified` until
    /// the format is set on their side; when that is not possible, allow
    /// each other format with
    /// [`accept_name_id_format`](Self::accept_name_id_format).
    ///
    /// With [`NameIdFormat::Unspecified`], the default, any format passes.
    ///
    /// A request can ask for another format
    /// ([`AuthnRequest::name_id_format`]). Its response must then carry that
    /// format exactly.
    pub fn name_id_format(mut self, format: NameIdFormat) -> Self {
        self.name_id_format = format;
        self
    }

    /// Accept this format for the `NameID`, in place of the
    /// [configured one](Self::name_id_format). Can be called several times.
    ///
    /// With `Unspecified` as the configured format nothing is asked of the
    /// IdP, and only the accepted formats pass.
    ///
    /// It has no effect on a request that asks for a format of its own with
    /// [`AuthnRequest::name_id_format`].
    ///
    /// # Security
    /// The `NameID` is the username. Accepting
    /// [`NameIdFormat::Unspecified`] accepts whatever the IdP puts there,
    /// such as a login name that is reused or that the user can change.
    pub fn accept_name_id_format(mut self, format: NameIdFormat) -> Self {
        self.accepted_name_id_formats.push(format);
        self
    }

    /// Set the authentication context class to require.
    ///
    /// It is sent as `RequestedAuthnContext` with `Comparison="exact"`, and
    /// the `AuthnContextClassRef` of the assertion must be the same: an
    /// assertion with another class, or none, is rejected. Some IdPs report
    /// `unspecified` or a stronger class than the one asked for; allow each
    /// one with
    /// [`accept_authn_context_class`](Self::accept_authn_context_class).
    ///
    /// A request can ask for another class
    /// ([`AuthnRequest::authn_context`]). Its response must then carry that
    /// class exactly: the accepted ones stand in for the configured class
    /// only.
    pub fn authn_context_class(mut self, class: AuthnContextClass) -> Self {
        self.authn_context_class = Some(class);
        self
    }

    /// Accept this class in the assertion in place of the
    /// [configured one](Self::authn_context_class). Can be called several
    /// times.
    ///
    /// Without a configured class nothing is asked of the IdP, and only the
    /// accepted classes pass.
    ///
    /// It has no effect on a request that asks for a class of its own with
    /// [`AuthnRequest::authn_context`].
    ///
    /// # Security
    /// Accepting [`AuthnContextClass::Unspecified`] accepts any kind of
    /// authentication the IdP does not describe.
    pub fn accept_authn_context_class(mut self, class: AuthnContextClass) -> Self {
        self.accepted_authn_context_classes.push(class);
        self
    }

    /// Set whether the assertion must carry a valid signature.
    ///
    /// With the default (`true`), [`SamlAuthenticator::process_response`]
    /// rejects a response whose assertion is unsigned or whose signature
    /// does not verify with [`idp_certificate`]. A signature on the
    /// response itself is verified as well whenever it is present.
    ///
    /// # Security
    ///
    /// Setting this to `false` without [`want_response_signed`]`(true)`
    /// makes the authenticator accept unsigned responses. Nothing then ties
    /// a response to the IdP: anyone who can post a form to the ACS URL
    /// chooses the `NameID`, the roles and every attribute of the resulting
    /// [`User`]. Only do this in a development setup that is unreachable
    /// from untrusted networks.
    ///
    /// [`idp_certificate`]: SamlConfig::idp_certificate
    /// [`want_response_signed`]: SamlConfig::want_response_signed
    pub fn want_assertions_signed(mut self, signed: bool) -> Self {
        self.want_assertions_signed = signed;
        self
    }

    /// Set whether the response must carry a valid signature.
    ///
    /// Default `false`. Combined with [`want_assertions_signed`]`(false)`
    /// this accepts IdPs that sign only the `Response` element (the
    /// signature then covers the assertion as part of the response).
    /// Combined with `want_assertions_signed(true)` both signatures are
    /// required.
    ///
    /// [`want_assertions_signed`]: SamlConfig::want_assertions_signed
    pub fn want_response_signed(mut self, signed: bool) -> Self {
        self.want_response_signed = signed;
        self
    }

    /// Set whether `rsa-sha1` signatures and `sha1` digests are accepted.
    ///
    /// Default `false`: only `rsa-sha256` and `sha256` verify. Enable it
    /// only for an IdP that cannot be moved off SHA-1.
    pub fn allow_sha1(mut self, allow: bool) -> Self {
        self.allow_sha1 = allow;
        self
    }

    /// Set whether assertions must be encrypted.
    ///
    /// Encrypted assertions (`EncryptedAssertion`) are not supported and are
    /// always rejected, so `true` is a configuration error:
    /// [`SamlConfig::validate`] and [`SamlAuthenticator::new`] fail with
    /// [`SamlError::Configuration`] rather than silently accepting plain
    /// assertions. Keep the default `false`.
    pub fn want_assertions_encrypted(mut self, encrypted: bool) -> Self {
        self.want_assertions_encrypted = encrypted;
        self
    }

    /// Set maximum clock skew tolerance
    pub fn max_clock_skew(mut self, skew: Duration) -> Self {
        self.max_clock_skew = skew;
        self
    }

    /// Set the largest base64-encoded `SAMLResponse`, in bytes, that
    /// [`SamlAuthenticator::process_response`] accepts.
    ///
    /// Default 262 144 (256 KiB), enough for an assertion with hundreds of
    /// attribute values. A larger value is rejected with
    /// [`SamlError::InvalidResponse`] before it is decoded.
    ///
    /// Anyone can post to the ACS URL, and a response has to be parsed
    /// before its signature can be checked. That work grows with this size,
    /// in proportion for the most expensive responses we know how to
    /// build, so raise it only as far as the IdP needs.
    pub fn max_response_size(mut self, bytes: usize) -> Self {
        self.max_response_size = bytes;
        self
    }

    /// Add an attribute mapping
    ///
    /// The only `user_field` is `email`: the first value of the attribute
    /// becomes the authority `email:<value>`. [`SamlConfig::validate`]
    /// refuses any other name. Every attribute is available in
    /// [`SamlAuthResult::attributes`].
    pub fn map_attribute(
        mut self,
        saml_attribute: impl Into<String>,
        user_field: impl Into<String>,
    ) -> Self {
        self.attribute_mapping
            .insert(saml_attribute.into(), user_field.into());
        self
    }

    /// Set the role attribute name.
    ///
    /// Without [`role_mapping`](Self::role_mapping), each value of the
    /// attribute becomes a role, with its ASCII letters in upper case.
    pub fn role_attribute(mut self, attr: impl Into<String>) -> Self {
        self.role_attribute = Some(attr.into());
        self
    }

    /// Give `role` to the users whose role attribute has the value `value`.
    ///
    /// Call it once per pair; a value may give several roles. `value` is
    /// compared exactly, case included, and `role` is used as written. Once
    /// a mapping is set, a value without one gives no role: a group created
    /// later at the IdP does not become a role by its name alone.
    ///
    /// Requires [`role_attribute`](Self::role_attribute).
    pub fn role_mapping(mut self, value: impl Into<String>, role: impl Into<String>) -> Self {
        self.role_mappings.push((value.into(), role.into()));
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

    /// Set whether to allow unsolicited responses.
    ///
    /// Default `false`: a response must answer a pending request, and a
    /// signature has to cover the request it names. Either the response is
    /// signed, or the signed assertion repeats `InResponseTo` on a
    /// `SubjectConfirmationData`, as the Web Browser SSO profile requires of
    /// the IdP. On an unsigned response the attribute alone proves nothing:
    /// anyone can add it to an assertion issued without a request.
    ///
    /// With `true`, a response that names no request is held to none of what
    /// a request asks for, such as [`AuthnRequest::force_authn`]: look at
    /// [`SamlAuthResult::in_response_to`] and
    /// [`SamlAuthResult::authn_instant`] before a sensitive operation.
    pub fn allow_unsolicited_responses(mut self, allow: bool) -> Self {
        self.allow_unsolicited_responses = allow;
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
            .map_attribute(
                "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
                "email",
            )
    }

    /// Create configuration preset for Google Workspace
    ///
    /// Google gives each application its own SSO URL and entity ID, which end
    /// with the same `idpid`: set both with
    /// [`idp_sso_url`](Self::idp_sso_url) and
    /// [`idp_entity_id`](Self::idp_entity_id).
    pub fn google_workspace(sp_entity_id: impl Into<String>, acs_url: impl Into<String>) -> Self {
        Self::new()
            .entity_id(sp_entity_id)
            .idp_sso_url("https://accounts.google.com/o/saml2/idp")
            .acs_url(acs_url)
            .name_id_format(NameIdFormat::EmailAddress)
    }

    /// Create configuration preset for ADFS
    pub fn adfs(adfs_host: impl Into<String>, sp_entity_id: impl Into<String>) -> Self {
        let host = adfs_host.into();
        Self::new()
            .entity_id(sp_entity_id)
            .idp_sso_url(format!("https://{}/adfs/ls/", host))
            .idp_entity_id(format!("http://{}/adfs/services/trust", host))
            .name_id_format(NameIdFormat::Unspecified)
    }

    /// Validate the configuration
    pub fn validate(&self) -> Result<(), SamlError> {
        if self.entity_id.is_empty() {
            return Err(SamlError::Configuration("entity_id is required".into()));
        }
        if self.idp_sso_url.is_empty() {
            return Err(SamlError::Configuration("idp_sso_url is required".into()));
        }
        if self.idp_entity_id.is_empty() {
            return Err(SamlError::Configuration("idp_entity_id is required".into()));
        }
        if self.acs_url.is_empty() {
            return Err(SamlError::Configuration("acs_url is required".into()));
        }
        if !self.role_mappings.is_empty() && self.role_attribute.is_none() {
            return Err(SamlError::Configuration(
                "role_mapping requires role_attribute".into(),
            ));
        }
        if self
            .attribute_mapping
            .values()
            .any(|field| field != "email")
        {
            return Err(SamlError::Configuration(
                "map_attribute only supports the user field `email`; \
                 read the others from SamlAuthResult::attributes"
                    .into(),
            ));
        }
        if self.want_assertions_encrypted {
            return Err(SamlError::Configuration(
                "encrypted assertions are not supported; want_assertions_encrypted must be false"
                    .into(),
            ));
        }
        match self.idp_certificate.as_deref() {
            Some(certificate) => {
                IdpVerifyingKey::parse(certificate)?;
            }
            None if self.wants_signature() => {
                return Err(SamlError::Configuration(
                    "idp_certificate is required when want_assertions_signed or \
                     want_response_signed is true"
                        .into(),
                ));
            }
            None => {}
        }
        Ok(())
    }

    /// The clock skew in whole seconds.
    fn skew_secs(&self) -> i64 {
        i64::try_from(self.max_clock_skew.as_secs()).unwrap_or(i64::MAX)
    }

    /// Whether at least one signature is required.
    fn wants_signature(&self) -> bool {
        self.want_assertions_signed || self.want_response_signed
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
    /// The relay state given to a login is too long
    RelayStateTooLong,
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
            SamlError::RelayStateTooLong => write!(
                f,
                "SAML relay state is longer than {} bytes",
                MAX_RELAY_STATE_LEN
            ),
        }
    }
}

impl std::error::Error for SamlError {}

impl SamlError {
    /// The reason written in the audit log. The messages are left out: some
    /// quote the response.
    fn audit_reason(&self) -> &'static str {
        match self {
            SamlError::Configuration(_) => "misconfigured",
            SamlError::InvalidResponse(_)
            | SamlError::InvalidTimestamp(_)
            | SamlError::XmlParsingError(_)
            | SamlError::NetworkError(_)
            | SamlError::RelayStateTooLong => "invalid_response",
            SamlError::SignatureVerificationFailed(_) => "invalid_signature",
            SamlError::AssertionValidationFailed(_) => "invalid_assertion",
            SamlError::TimeConditionNotMet(_) => "time_condition_not_met",
            SamlError::AudienceRestrictionNotMet(_) => "wrong_audience",
            SamlError::MissingAttribute(_) => "missing_attribute",
            SamlError::IdpError(_, _) => "refused_by_idp",
            SamlError::DecryptionFailed(_) => "decryption_failed",
        }
    }
}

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
    /// Name ID policy format.
    ///
    /// When it is not the [configured one](SamlConfig::name_id_format), the
    /// assertion must carry this very format, whatever
    /// [`SamlConfig::accept_name_id_format`] allows. `Unspecified` asks for
    /// nothing, and does not lift what the configuration requires of the
    /// response.
    pub name_id_format: NameIdFormat,
    /// Requested authentication context.
    ///
    /// When it is not the [configured one](SamlConfig::authn_context_class),
    /// the assertion must carry this very class, whatever
    /// [`SamlConfig::accept_authn_context_class`] allows. `None` leaves the
    /// class out of the request, not what the configuration requires of the
    /// response.
    pub authn_context: Option<AuthnContextClass>,
    /// Force re-authentication. See
    /// [`force_authn`](Self::force_authn()).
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

    /// Ask the IdP to authenticate the user again, rather than reuse the
    /// session it has with them.
    ///
    /// Set it before [`SamlAuthenticator::store_pending_request`], which
    /// records it. The response must then have an `AuthnInstant` no older
    /// than the request, within [`SamlConfig::max_clock_skew`], and not in
    /// the future. Asking proves nothing by itself: the request is not
    /// signed, and the browser it goes through can take `ForceAuthn` out.
    ///
    /// The check is worth what the IdP writes there. One that puts the time
    /// of the response, whenever the user signed in, defeats it: Keycloak
    /// 26.4 does. A response to no request, which
    /// [`SamlConfig::allow_unsolicited_responses`] accepts, is not checked.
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

    /// Get the URL for HTTP Redirect binding (deflated and base64-encoded).
    ///
    /// The query of [`destination`](Self::destination), if it has one, is
    /// kept.
    pub fn to_redirect_url(&self, relay_state: Option<&str>) -> String {
        let xml = self.to_xml();
        let deflated = deflate_and_encode(&xml);

        let mut query = format!("SAMLRequest={}", urlencoding::encode(&deflated));
        if let Some(state) = relay_state {
            query.push_str(&format!("&RelayState={}", urlencoding::encode(state)));
        }

        append_query(&self.destination, &query)
    }
}

/// A `SubjectConfirmation` with the attributes of its
/// `SubjectConfirmationData`, each `None` when absent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SubjectConfirmationData {
    /// `SubjectConfirmation/@Method`
    pub method: Option<String>,
    /// `Recipient`: the ACS URL the assertion was issued for
    pub recipient: Option<String>,
    /// `NotBefore`
    pub not_before: Option<String>,
    /// `NotOnOrAfter`
    pub not_on_or_after: Option<String>,
    /// `InResponseTo`: the ID of the `AuthnRequest`
    pub in_response_to: Option<String>,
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
    /// Subject NameID format, `Unspecified` when the assertion gives none
    pub name_id_format: NameIdFormat,
    /// `SubjectConfirmation` elements, in document order
    pub subject_confirmations: Vec<SubjectConfirmationData>,
    /// Session index
    pub session_index: Option<String>,
    /// When the IdP authenticated the user (`AuthnInstant`)
    pub authn_instant: Option<String>,
    /// Session not on or after
    pub session_not_on_or_after: Option<String>,
    /// Not before condition
    pub not_before: Option<String>,
    /// Not on or after condition
    pub not_on_or_after: Option<String>,
    /// The audiences of each `AudienceRestriction`. Every restriction has to
    /// be met, by any one of its audiences.
    pub audience_restrictions: Vec<Vec<String>>,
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
    /// must parse as an RFC 3339 / `xs:dateTime` value, the assertion must
    /// have an `AudienceRestriction` and name `config.entity_id` in each one
    /// when an entity ID is configured, and
    /// at least one `SubjectConfirmation` must use the bearer method
    /// (`urn:oasis:names:tc:SAML:2.0:cm:bearer`) with a
    /// `SubjectConfirmationData` whose `Recipient` is `config.acs_url` and
    /// whose `NotOnOrAfter` (required) and `NotBefore` (optional) hold.
    /// Other confirmations are ignored. When no bearer confirmation is
    /// valid, the error of the first one that failed is returned. Its
    /// `InResponseTo` is checked by [`SamlAuthenticator::process_response`].
    /// The authentication context class must be one the configuration allows.
    pub fn validate(&self, config: &SamlConfig) -> Result<(), SamlError> {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        self.validate_at(config, now)?;
        self.check_requested(&Requested::default(), config, now)
    }

    /// Checks what the request asked the IdP for, and what the configuration
    /// requires when it asked for nothing.
    ///
    /// The request goes through the browser unsigned, so its user can change
    /// what it asks for. Only the signed assertion says what was granted.
    fn check_requested(
        &self,
        requested: &Requested,
        config: &SamlConfig,
        now: i64,
    ) -> Result<(), SamlError> {
        let classes = allowed_urns(
            requested.authn_context.as_ref().map(|class| class.as_urn()),
            config
                .authn_context_class
                .as_ref()
                .map(|class| class.as_urn()),
            config
                .accepted_authn_context_classes
                .iter()
                .map(|class| class.as_urn()),
        );
        if !classes.is_empty()
            && !self
                .authn_context_class
                .as_deref()
                .is_some_and(|class| classes.contains(&class))
        {
            return Err(SamlError::AssertionValidationFailed(
                "AuthnContextClassRef is not the class asked for, nor one accepted in its place"
                    .into(),
            ));
        }

        let formats = allowed_urns(
            requested.name_id_format.asked_for(),
            config.name_id_format.asked_for(),
            config
                .accepted_name_id_formats
                .iter()
                .map(|format| format.as_urn()),
        );
        if !formats.is_empty() && !formats.contains(&self.name_id_format.as_urn()) {
            return Err(SamlError::AssertionValidationFailed(
                if self.name_id_format.asked_for().is_none() {
                    "the NameID has no Format, or an unspecified one; set the format at the \
                     IdP, or allow it with \
                     SamlConfig::accept_name_id_format(NameIdFormat::Unspecified)"
                } else {
                    "the Format of the NameID is not the one asked for; set the format at the \
                     IdP, or allow the one it sends with SamlConfig::accept_name_id_format"
                }
                .into(),
            ));
        }

        if let Some(forced_at) = requested.forced_at {
            let instant = self.authn_instant.as_deref().ok_or_else(|| {
                SamlError::AssertionValidationFailed(
                    "AuthnInstant is missing, and the request asked for a new authentication"
                        .into(),
                )
            })?;
            let instant = parse_saml_instant(instant, "AuthnInstant")?.unix_timestamp();
            let skew = config.skew_secs();
            if instant < forced_at.saturating_sub(skew) {
                return Err(SamlError::TimeConditionNotMet(
                    "the authentication is older than the request, which asked for a new one"
                        .into(),
                ));
            }
            if instant > now.saturating_add(skew) {
                return Err(SamlError::TimeConditionNotMet(
                    "AuthnInstant is in the future".into(),
                ));
            }
        }
        Ok(())
    }

    /// [`SamlAssertion::validate`] at `now` (Unix seconds). Returns the Unix
    /// time after which the assertion can no longer pass this check, clock
    /// skew included: the replay cache must remember its ID until then.
    fn validate_at(&self, config: &SamlConfig, now: i64) -> Result<i64, SamlError> {
        let skew = config.skew_secs();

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
            if self.audience_restrictions.is_empty() {
                return Err(SamlError::AudienceRestrictionNotMet(
                    "assertion has no AudienceRestriction".into(),
                ));
            }
            if !self
                .audience_restrictions
                .iter()
                .all(|audiences| audiences.contains(&config.entity_id))
            {
                return Err(SamlError::AudienceRestrictionNotMet(
                    "SP entity ID is not an audience of every AudienceRestriction".into(),
                ));
            }
        }

        if self.issuer != config.idp_entity_id {
            return Err(SamlError::AssertionValidationFailed(
                "assertion issuer does not match idp_entity_id".into(),
            ));
        }

        if self.name_id.is_empty() {
            return Err(SamlError::AssertionValidationFailed(
                "Subject/NameID is missing".into(),
            ));
        }

        let mut first_error = None;
        let mut confirmed = false;
        for confirmation in self
            .subject_confirmations
            .iter()
            .filter(|c| c.method.as_deref() == Some(BEARER_METHOD))
        {
            match confirmation.validate_bearer(config, now, skew) {
                Ok(()) => {
                    confirmed = true;
                    break;
                }
                Err(e) => {
                    first_error.get_or_insert(e);
                }
            }
        }
        if !confirmed {
            return Err(first_error.unwrap_or_else(|| {
                SamlError::AssertionValidationFailed(
                    "no bearer SubjectConfirmation in the assertion".into(),
                )
            }));
        }

        // Conditions/NotOnOrAfter bounds every acceptance of this assertion,
        // whichever bearer confirmation is used, so it bounds replays too.
        Ok(noa_time.saturating_add(skew))
    }
}

impl SubjectConfirmationData {
    /// Checks a bearer confirmation as SAML 2.0 Profiles 4.1.4.2 requires:
    /// `Recipient` equal to the ACS URL, `NotOnOrAfter` present and not
    /// passed, `NotBefore` (if any) reached.
    fn validate_bearer(&self, config: &SamlConfig, now: i64, skew: i64) -> Result<(), SamlError> {
        match self.recipient.as_deref() {
            Some(recipient) if recipient == config.acs_url => {}
            Some(_) => {
                return Err(SamlError::AssertionValidationFailed(
                    "SubjectConfirmationData/Recipient does not match acs_url".into(),
                ));
            }
            None => {
                return Err(SamlError::AssertionValidationFailed(
                    "SubjectConfirmationData/Recipient is missing".into(),
                ));
            }
        }
        if let Some(ref not_before) = self.not_before {
            let nb_time = parse_saml_instant(not_before, "SubjectConfirmationData/NotBefore")?
                .unix_timestamp();
            if now.saturating_add(skew) < nb_time {
                return Err(SamlError::TimeConditionNotMet(
                    "subject confirmation is not yet valid".into(),
                ));
            }
        }
        let not_on_or_after = self.not_on_or_after.as_deref().ok_or_else(|| {
            SamlError::AssertionValidationFailed(
                "SubjectConfirmationData/NotOnOrAfter is missing".into(),
            )
        })?;
        let noa_time = parse_saml_instant(not_on_or_after, "SubjectConfirmationData/NotOnOrAfter")?
            .unix_timestamp();
        if now.saturating_sub(skew) >= noa_time {
            return Err(SamlError::TimeConditionNotMet(
                "subject confirmation has expired".into(),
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
    /// Parsing verifies no signature; use
    /// [`SamlAuthenticator::process_response`] to authenticate a response.
    /// Input larger than 262 144 bytes is rejected.
    pub fn from_base64(encoded: &str) -> Result<Self, SamlError> {
        check_response_size(encoded, DEFAULT_MAX_RESPONSE_SIZE)?;
        let xml = decode_base64_xml(encoded)?;
        Self::from_xml(&xml)
    }

    /// Parse a SAML Response from an XML string.
    ///
    /// Parsing verifies no signature but enforces the document structure
    /// described in the module documentation (single assertion, direct
    /// child of the response, no `EncryptedAssertion`). Input larger than
    /// 262 144 bytes is rejected.
    pub fn from_xml(xml: &str) -> Result<Self, SamlError> {
        check_response_size(xml, DEFAULT_MAX_RESPONSE_SIZE)?;
        let doc = xml::parse_document(xml)?;
        Ok(xml::ParsedResponse::from_document(&doc)?.data)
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
    idp_key: Option<IdpVerifyingKey>,
    pending_requests: Arc<RwLock<PendingRequests>>,
    consumed_ids: Arc<Mutex<ConsumedIds>>,
}

/// What a request asks of the IdP and its response has to show.
#[derive(Debug, Clone, Default)]
struct Requested {
    /// Authentication context class, `None` when the request names none
    authn_context: Option<AuthnContextClass>,
    /// `NameID` format, `Unspecified` when any will do
    name_id_format: NameIdFormat,
    /// When the request was stored (Unix seconds), if it asked for a new
    /// authentication
    forced_at: Option<i64>,
}

impl Requested {
    /// What `request`, stored now, asks for.
    fn by(request: &AuthnRequest) -> Self {
        Self {
            authn_context: request.authn_context.clone(),
            name_id_format: request.name_id_format.clone(),
            forced_at: request
                .force_authn
                .then(|| OffsetDateTime::now_utc().unix_timestamp()),
        }
    }
}

/// A pending authentication request
#[derive(Debug, Clone)]
struct PendingRequest {
    /// When the request was stored
    created_at: Instant,
    /// Relay state (redirect path after auth)
    relay_state: Option<String>,
    /// What its response is checked against
    requested: Requested,
    /// Key of the request in [`PendingRequests::by_arrival`]
    arrival: u64,
}

impl PendingRequest {
    fn is_expired(&self) -> bool {
        self.created_at.elapsed() > PENDING_REQUEST_TTL
    }
}

/// Requests waiting for their response, with the order they were stored in.
/// They all wait for the same time, so it is also the order they expire in:
/// expired ones are found without going through the others.
#[derive(Debug)]
struct PendingRequests {
    capacity: usize,
    by_id: HashMap<String, PendingRequest>,
    by_arrival: BTreeMap<u64, String>,
    next_arrival: u64,
}

impl Default for PendingRequests {
    fn default() -> Self {
        Self::with_capacity(PENDING_REQUEST_CAPACITY)
    }
}

impl PendingRequests {
    fn with_capacity(capacity: usize) -> Self {
        Self {
            capacity,
            by_id: HashMap::new(),
            by_arrival: BTreeMap::new(),
            next_arrival: 0,
        }
    }

    /// Stores a request created at `created_at`, no earlier than the ones
    /// already there.
    fn insert(
        &mut self,
        id: String,
        created_at: Instant,
        relay_state: Option<String>,
        requested: Requested,
    ) {
        self.remove(&id);
        while self.oldest().is_some_and(PendingRequest::is_expired) {
            self.remove_oldest();
        }
        // Refusing the new request instead would let whoever fills the table
        // once block every login until the entries expire. This way they
        // have to fill it again in the time a user takes to sign in.
        while self.by_id.len() >= self.capacity && self.remove_oldest() {}

        let arrival = self.next_arrival;
        self.next_arrival += 1;
        self.by_arrival.insert(arrival, id.clone());
        self.by_id.insert(
            id,
            PendingRequest {
                created_at,
                relay_state,
                requested,
                arrival,
            },
        );
    }

    fn get(&self, id: &str) -> Option<&PendingRequest> {
        self.by_id.get(id)
    }

    fn remove(&mut self, id: &str) -> Option<PendingRequest> {
        let request = self.by_id.remove(id)?;
        self.by_arrival.remove(&request.arrival);
        Some(request)
    }

    fn oldest(&self) -> Option<&PendingRequest> {
        let (_, id) = self.by_arrival.first_key_value()?;
        self.by_id.get(id)
    }

    fn remove_oldest(&mut self) -> bool {
        match self.by_arrival.pop_first() {
            Some((_, id)) => self.by_id.remove(&id).is_some(),
            None => false,
        }
    }
}

/// Consumed response and assertion IDs, each kept until the Unix time after
/// which its assertion fails validation anyway.
#[derive(Debug)]
struct ConsumedIds {
    capacity: usize,
    expiry_by_id: HashMap<String, i64>,
    by_expiry: BTreeSet<(i64, String)>,
}

impl Default for ConsumedIds {
    fn default() -> Self {
        Self::with_capacity(CONSUMED_ID_CAPACITY)
    }
}

impl ConsumedIds {
    fn with_capacity(capacity: usize) -> Self {
        Self {
            capacity,
            expiry_by_id: HashMap::new(),
            by_expiry: BTreeSet::new(),
        }
    }

    /// Records `ids` until `expires_at`, after dropping the entries expired
    /// at `now`. Records nothing and fails when one of them is already
    /// recorded, or when there is no room left.
    fn consume(&mut self, ids: &[&str], expires_at: i64, now: i64) -> Result<(), SamlError> {
        self.purge(now);
        if ids.iter().any(|id| self.expiry_by_id.contains_key(*id)) {
            return Err(SamlError::InvalidResponse(
                "response or assertion ID was already consumed".into(),
            ));
        }
        let new_ids: HashSet<&str> = ids.iter().copied().collect();
        // Evicting an unexpired ID would make its assertion replayable, so a
        // full cache rejects instead.
        if self.expiry_by_id.len().saturating_add(new_ids.len()) > self.capacity {
            return Err(SamlError::InvalidResponse("replay cache is full".into()));
        }
        for id in new_ids {
            self.expiry_by_id.insert(id.to_string(), expires_at);
            self.by_expiry.insert((expires_at, id.to_string()));
        }
        Ok(())
    }

    fn purge(&mut self, now: i64) {
        while let Some((expires_at, _)) = self.by_expiry.first() {
            if *expires_at > now {
                break;
            }
            if let Some((_, id)) = self.by_expiry.pop_first() {
                self.expiry_by_id.remove(&id);
            }
        }
    }
}

impl SamlAuthenticator {
    /// Create a new SAML authenticator.
    ///
    /// Fails with [`SamlError::Configuration`] when the configuration is
    /// incomplete or `idp_certificate` cannot be parsed.
    pub fn new(config: SamlConfig) -> Result<Self, SamlError> {
        config.validate()?;
        let idp_key = config
            .idp_certificate
            .as_deref()
            .map(IdpVerifyingKey::parse)
            .transpose()?;
        Ok(Self {
            config: Arc::new(config),
            idp_key,
            pending_requests: Arc::new(RwLock::new(PendingRequests::default())),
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
    /// What the request asks for is recorded here and required of the
    /// response: [`AuthnRequest::authn_context`],
    /// [`AuthnRequest::name_id_format`] and
    /// [`AuthnRequest::force_authn`](AuthnRequest::force_authn()). Change the
    /// request before this call.
    ///
    /// A request waits 10 minutes for its response. At most 100 000 wait at
    /// a time, in memory with their relay state: past that, the oldest is
    /// dropped, its response is rejected and the user has to log in again.
    /// Whoever sends requests to the login endpoint fast enough can cause
    /// this, so limit their rate.
    ///
    /// # Errors
    /// [`SamlError::RelayStateTooLong`] when `relay_state` is over 1024
    /// bytes: nothing is stored. The bindings specification sets the limit at
    /// 80 bytes, and an IdP may refuse more.
    ///
    /// [`process_response`]: SamlAuthenticator::process_response
    pub fn store_pending_request(
        &self,
        request: &AuthnRequest,
        relay_state: Option<String>,
    ) -> Result<(), SamlError> {
        if relay_state
            .as_ref()
            .is_some_and(|state| state.len() > MAX_RELAY_STATE_LEN)
        {
            return Err(SamlError::RelayStateTooLong);
        }
        let mut pending = self
            .pending_requests
            .write()
            .unwrap_or_else(|e| e.into_inner());
        // Read under the lock, so that requests are stored in the order of
        // their dates.
        pending.insert(
            request.id.clone(),
            Instant::now(),
            relay_state,
            Requested::by(request),
        );
        Ok(())
    }

    /// Starts a login: creates an `AuthnRequest`, stores it as pending and
    /// returns its ID with the IdP URL to redirect the browser to.
    ///
    /// Keep [`SamlLogin::request_id`] where only this browser sends it back
    /// (its session, or a cookie) and pass it to [`process_response_for`]
    /// when the response arrives. That is what ties a response to the
    /// browser that asked for it.
    ///
    /// See [`store_pending_request`] for the constraints on `relay_state` and
    /// the error of a value that is too long.
    ///
    /// [`process_response_for`]: SamlAuthenticator::process_response_for
    /// [`store_pending_request`]: SamlAuthenticator::store_pending_request
    pub fn start_login(&self, relay_state: Option<&str>) -> Result<SamlLogin, SamlError> {
        let request = self.create_authn_request();
        self.store_pending_request(&request, relay_state.map(|s| s.to_string()))?;
        Ok(SamlLogin {
            redirect_url: request.to_redirect_url(relay_state),
            request_id: request.id,
        })
    }

    /// Initiate SAML login (returns redirect URL).
    ///
    /// See [`store_pending_request`] for the constraints on `relay_state` and
    /// the error of a value that is too long.
    ///
    /// [`store_pending_request`]: SamlAuthenticator::store_pending_request
    #[deprecated(
        note = "does not return the request ID, so the response cannot be tied to the browser that started the login; use start_login with process_response_for"
    )]
    pub fn initiate_login(&self, relay_state: Option<&str>) -> Result<String, SamlError> {
        self.start_login(relay_state)
            .map(|login| login.redirect_url)
    }

    /// Process a SAML Response posted to the ACS URL and extract the user,
    /// accepting only the response to the request this browser started.
    ///
    /// `expected_request_id` is the [`SamlLogin::request_id`] (or the
    /// [`AuthnRequest::id`]) the application kept for this browser when the
    /// login started, `None` when it kept none. A response whose
    /// `InResponseTo` names another request is rejected, even a pending one.
    /// Without that, someone could sign in at the IdP, hold the response
    /// back and have another user's browser post it: that user would be
    /// signed in to the attacker's account (login CSRF).
    ///
    /// A response without `InResponseTo` is accepted only with
    /// [`SamlConfig::allow_unsolicited_responses`], whatever
    /// `expected_request_id` is. Nothing ties such a response to a browser.
    ///
    /// Checks, in order: the size of the encoded response
    /// ([`SamlConfig::max_response_size`]), base64 and XML parsing (limits
    /// and structure rules included), `InResponseTo` against the pending
    /// requests (looked up, not yet removed), status, presence of an
    /// assertion, the signatures required by
    /// [`SamlConfig::want_assertions_signed`] and
    /// [`SamlConfig::want_response_signed`] (every signature present is
    /// verified). Once the signatures verify, the pending request is removed
    /// whatever the outcome of the remaining checks: `Destination`, issuer,
    /// the assertion's conditions, bearer subject confirmation,
    /// authentication context class, `NameID` format and, for a
    /// [forced](AuthnRequest::force_authn()) request, `AuthnInstant`, that a
    /// signature covers `InResponseTo` (see
    /// [`SamlConfig::allow_unsolicited_responses`]), and that
    /// neither the response ID nor the assertion ID was consumed before. A
    /// forged or unsigned response therefore cannot use up a user's pending
    /// request, and a signed response that fails cannot be retried.
    ///
    /// Replay protection is per process: consumed IDs live in memory in
    /// this authenticator (shared by its clones) until the assertion's
    /// `Conditions/NotOnOrAfter` plus the clock skew. Several instances
    /// behind a load balancer each keep their own cache, so a response
    /// could be replayed against another instance; such deployments need
    /// sticky sessions on the ACS URL or a shared store. When the cache
    /// holds 100 000 unexpired IDs, responses are rejected
    /// until entries expire.
    ///
    /// The returned [`SamlAuthResult::relay_state`] is the value stored by
    /// [`store_pending_request`], not the `RelayState` form field posted by
    /// the IdP.
    ///
    /// [`store_pending_request`]: SamlAuthenticator::store_pending_request
    pub fn process_response_for(
        &self,
        encoded_response: &str,
        expected_request_id: Option<&str>,
    ) -> Result<SamlAuthResult, SamlError> {
        self.process_encoded(
            encoded_response,
            ExpectedRequest::OfBrowser(expected_request_id),
        )
    }

    /// Process a SAML Response posted to the ACS URL, whichever pending
    /// request it answers.
    ///
    /// Runs the checks of [`process_response_for`] except the one on the
    /// expected request: any pending request will do, whoever started it. A
    /// response obtained by one user is therefore accepted from another
    /// user's browser.
    ///
    /// [`process_response_for`]: SamlAuthenticator::process_response_for
    #[deprecated(
        note = "accepts the response to any pending request, whichever browser started it (login CSRF); use process_response_for with the request ID kept for this browser"
    )]
    pub fn process_response(&self, encoded_response: &str) -> Result<SamlAuthResult, SamlError> {
        self.process_encoded(encoded_response, ExpectedRequest::Any)
    }

    fn process_encoded(
        &self,
        encoded_response: &str,
        expected: ExpectedRequest<'_>,
    ) -> Result<SamlAuthResult, SamlError> {
        let result = self.check_encoded(encoded_response, expected);
        match &result {
            Ok(login) => Report::new(Event::AuthenticationSuccess)
                .credential(credential::SAML_RESPONSE)
                .user(login.user.get_username())
                .emit(),
            Err(error) => {
                Report::failure(credential::SAML_RESPONSE, error.audit_reason()).emit();
            }
        }
        result
    }

    fn check_encoded(
        &self,
        encoded_response: &str,
        expected: ExpectedRequest<'_>,
    ) -> Result<SamlAuthResult, SamlError> {
        check_response_size(encoded_response, self.config.max_response_size)?;
        let xml_text = decode_base64_xml(encoded_response)?;
        let doc = xml::parse_document(&xml_text)?;
        let parsed = xml::ParsedResponse::from_document(&doc)?;
        let response = &parsed.data;

        // Before the pending requests are looked at: a response meant for
        // another browser must not use up, or even probe, a request.
        if let (ExpectedRequest::OfBrowser(expected), Some(in_response_to)) =
            (expected, response.in_response_to.as_deref())
        {
            let started_here =
                expected.is_some_and(|expected| constant_time_eq_str(in_response_to, expected));
            if !started_here {
                return Err(SamlError::InvalidResponse(
                    "InResponseTo does not match the request started by this browser".into(),
                ));
            }
        }

        self.check_pending_request(response)?;

        if !response.is_success() {
            return Err(SamlError::IdpError(
                response.status_code.clone(),
                response.status_message.clone(),
            ));
        }

        let assertion = response
            .assertion()
            .ok_or_else(|| SamlError::InvalidResponse("No assertion in response".into()))?;

        self.verify_signatures(&doc, &parsed)?;

        let pending = self.take_pending_request(response)?;

        self.validate_response(response)?;

        let now = OffsetDateTime::now_utc().unix_timestamp();
        let replay_expiry = assertion.validate_at(&self.config, now)?;
        // An unsolicited response answers no request: the configuration alone
        // decides.
        let requested = pending
            .as_ref()
            .map(|request| request.requested.clone())
            .unwrap_or_default();
        assertion.check_requested(&requested, &self.config, now)?;

        for confirmation in &assertion.subject_confirmations {
            if confirmation.in_response_to.is_some()
                && confirmation.in_response_to != response.in_response_to
            {
                return Err(SamlError::AssertionValidationFailed(
                    "SubjectConfirmationData/InResponseTo does not match the response".into(),
                ));
            }
        }

        // `Response/@InResponseTo` is outside the assertion's signature. If
        // nothing signed names the request, any fresh assertion could be
        // passed off as the answer to a pending one. The loop above made
        // sure that a confirmation that names a request names this one.
        let request_is_signed = parsed.response_signature.is_some()
            || assertion
                .subject_confirmations
                .iter()
                .any(|confirmation| confirmation.in_response_to.is_some());
        if self.config.wants_signature()
            && !self.config.allow_unsolicited_responses
            && !request_is_signed
        {
            return Err(SamlError::AssertionValidationFailed(
                "SubjectConfirmationData/InResponseTo is missing and the response is not signed"
                    .into(),
            ));
        }

        self.consumed_ids
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .consume(
                &[response.id.as_str(), assertion.id.as_str()],
                replay_expiry,
                now,
            )?;

        let user = self.map_assertion_to_user(assertion)?;
        let session_not_on_or_after = assertion
            .session_not_on_or_after
            .as_deref()
            .map(|end| parse_saml_instant(end, "SessionNotOnOrAfter"))
            .transpose()?
            .map(SystemTime::from);

        Ok(SamlAuthResult {
            user,
            session_index: assertion.session_index.clone(),
            session_not_on_or_after,
            authn_context_class: assertion.authn_context_class.clone(),
            authn_instant: assertion
                .authn_instant
                .as_deref()
                .and_then(|instant| parse_saml_instant(instant, "AuthnInstant").ok())
                .and_then(to_system_time),
            name_id: assertion.name_id.clone(),
            name_id_format: assertion.name_id_format.clone(),
            attributes: assertion.attributes.clone(),
            relay_state: pending.and_then(|p| p.relay_state),
            in_response_to: response.in_response_to.clone(),
        })
    }

    /// Verifies the signatures the policy requires and every signature
    /// present, each against the element that directly contains it.
    fn verify_signatures(
        &self,
        doc: &roxmltree::Document<'_>,
        parsed: &xml::ParsedResponse<'_, '_>,
    ) -> Result<(), SamlError> {
        let fail = |msg: &str| SamlError::SignatureVerificationFailed(msg.to_string());

        if self.config.want_assertions_signed && parsed.assertion_signature.is_none() {
            return Err(fail("assertion is not signed"));
        }
        if self.config.want_response_signed && parsed.response_signature.is_none() {
            return Err(fail("response is not signed"));
        }
        // Without a key nothing can be verified; this is only reachable
        // through the explicit opt-out, which trusts the sender entirely.
        let Some(key) = self.idp_key.as_ref() else {
            return Ok(());
        };

        if let (Some(assertion), Some(signature)) = (parsed.assertion, parsed.assertion_signature) {
            signature::verify_enveloped_signature(
                doc,
                assertion,
                signature,
                key,
                self.config.allow_sha1,
            )?;
        }
        if let Some(signature) = parsed.response_signature {
            signature::verify_enveloped_signature(
                doc,
                parsed.response,
                signature,
                key,
                self.config.allow_sha1,
            )?;
        }
        Ok(())
    }

    /// Checks, without removing it, that `InResponseTo` names a live pending
    /// request (or that the response is an allowed unsolicited one).
    ///
    /// This runs before signature verification, so it must not consume the
    /// request: an unauthenticated response would otherwise cancel a user's
    /// login. Only an expired entry is removed.
    fn check_pending_request(&self, response: &SamlResponse) -> Result<(), SamlError> {
        let Some(in_response_to) = response.in_response_to.as_deref() else {
            if self.config.allow_unsolicited_responses {
                return Ok(());
            }
            return Err(SamlError::InvalidResponse(
                "Unsolicited responses are not allowed".into(),
            ));
        };

        let expired = self
            .pending_requests
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(in_response_to)
            .map(PendingRequest::is_expired);

        match expired {
            Some(false) => Ok(()),
            Some(true) => {
                self.pending_requests
                    .write()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(in_response_to);
                Err(SamlError::InvalidResponse(
                    "InResponseTo refers to an expired request".into(),
                ))
            }
            None => Err(SamlError::InvalidResponse(
                "InResponseTo does not match any pending request".into(),
            )),
        }
    }

    /// Removes and returns the pending request named by `InResponseTo`.
    ///
    /// Called once the signatures have verified, before the remaining
    /// checks, so that a rejected response cannot be retried against the
    /// same request ID. A request removed in the meantime (two responses
    /// racing for it) is an error.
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
            Some(request) if !request.is_expired() => Ok(Some(request)),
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

        if response.issuer != self.config.idp_entity_id {
            return Err(SamlError::InvalidResponse(
                "response issuer does not match idp_entity_id".into(),
            ));
        }

        Ok(())
    }

    /// Map SAML assertion to User
    fn map_assertion_to_user(&self, assertion: &SamlAssertion) -> Result<User, SamlError> {
        let username = assertion.name_id.clone();

        // SAML users have no local password; `{null}` never matches.
        let mut user = User::with_encoded_password(&username, "{null}".to_string());

        // `email` is the only field `SamlConfig::validate` lets through.
        for saml_attr in self.config.attribute_mapping.keys() {
            if let Some(value) = assertion.get_attribute(saml_attr) {
                user = user.authorities(&[format!("email:{}", value)]);
            }
        }

        // Extract roles
        let mut roles: Vec<String> = self.config.default_roles.clone();
        if let Some(ref role_attr) = self.config.role_attribute {
            if let Some(values) = assertion.attributes.get(role_attr) {
                if self.config.role_mappings.is_empty() {
                    // Unicode rules would merge names the IdP keeps apart,
                    // such as `ß` and `ss`.
                    roles.extend(values.iter().map(|r| r.to_ascii_uppercase()));
                } else {
                    for (value, role) in &self.config.role_mappings {
                        if values.contains(value) && !roles.contains(role) {
                            roles.push(role.clone());
                        }
                    }
                }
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

        // No request is signed, and an IdP told otherwise refuses them.
        xml.push_str(r#"<md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned=""#);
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
        Some(append_query(
            slo_url,
            &format!("SAMLRequest={}", urlencoding::encode(&deflated)),
        ))
    }
}

/// Result of successful SAML authentication
#[derive(Debug, Clone)]
pub struct SamlAuthResult {
    /// Authenticated user. The username is the bare [`name_id`]: with several
    /// IdPs, or other logins next to SAML, two people can have the same one.
    ///
    /// [`name_id`]: Self::name_id
    pub user: User,
    /// Session index from IdP
    pub session_index: Option<String>,
    /// When the IdP wants the session to end (`SessionNotOnOrAfter`), if it
    /// says so.
    ///
    /// It is in the future, within the clock skew, when the response is
    /// accepted. Ending the session of the application by then is up to the
    /// application.
    pub session_not_on_or_after: Option<SystemTime>,
    /// Authentication context class the IdP reports (the URN in
    /// `AuthnContextClassRef`), if any. Compare it with
    /// [`AuthnContextClass::as_urn`].
    pub authn_context_class: Option<String>,
    /// When the user authenticated, according to the IdP (`AuthnInstant`).
    ///
    /// It can be long before the login: the IdP reuses its own session.
    /// `None` when the assertion has none that can be read, which only the
    /// response to a [forced](AuthnRequest::force_authn()) request is
    /// refused for.
    pub authn_instant: Option<SystemTime>,
    /// Name ID from assertion
    pub name_id: String,
    /// Name ID format, `Unspecified` when the assertion gives none
    pub name_id_format: NameIdFormat,
    /// All attributes from assertion
    pub attributes: HashMap<String, Vec<String>>,
    /// Relay state stored with the AuthnRequest this response answers.
    ///
    /// This is the application's own value, not the `RelayState` form field
    /// posted back by the IdP. Still, only redirect to it after checking it
    /// is a relative path.
    pub relay_state: Option<String>,
    /// ID of the request the response answers, `None` for an unsolicited
    /// response.
    pub in_response_to: Option<String>,
}

/// A login started by [`SamlAuthenticator::start_login`].
#[derive(Debug, Clone)]
pub struct SamlLogin {
    /// ID of the `AuthnRequest`. Keep it where only this browser sends it
    /// back and pass it to [`SamlAuthenticator::process_response_for`].
    pub request_id: String,
    /// IdP URL to redirect the browser to.
    pub redirect_url: String,
}

/// Which request a response may answer.
#[derive(Clone, Copy)]
enum ExpectedRequest<'a> {
    /// Any pending request.
    Any,
    /// The request the browser posting the response started, if it started
    /// one.
    OfBrowser(Option<&'a str>),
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

/// The values accepted in an assertion for something a request can ask for.
/// An empty list accepts anything.
///
/// The accepted values were chosen as substitutes for the configured one. A
/// request that asks for something else gets exactly that: with them, a login
/// that asks for a stronger authentication would settle for the usual one.
fn allowed_urns<'a>(
    requested: Option<&'a str>,
    configured: Option<&'a str>,
    accepted: impl Iterator<Item = &'a str>,
) -> Vec<&'a str> {
    match requested {
        Some(requested) if configured != Some(requested) => vec![requested],
        _ => configured.into_iter().chain(accepted).collect(),
    }
}

/// Adds `query` to an IdP URL, which may have a query of its own (the SSO URL
/// of Google does) or a fragment.
fn append_query(url: &str, query: &str) -> String {
    let (target, fragment) = url.split_at(url.find('#').unwrap_or(url.len()));
    let separator = match target.split_once('?') {
        None => "?",
        Some((_, existing)) if existing.is_empty() || existing.ends_with('&') => "",
        Some(_) => "&",
    };
    format!("{target}{separator}{query}{fragment}")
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

/// `None` for a date `SystemTime` cannot hold: the conversion of the `time`
/// crate panics on a date before 1601 on Windows.
fn to_system_time(instant: OffsetDateTime) -> Option<SystemTime> {
    let since_epoch = instant - OffsetDateTime::UNIX_EPOCH;
    if since_epoch.is_negative() {
        SystemTime::UNIX_EPOCH.checked_sub(since_epoch.unsigned_abs())
    } else {
        SystemTime::UNIX_EPOCH.checked_add(since_epoch.unsigned_abs())
    }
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

/// Refuses a response of more than `limit` bytes.
///
/// Every later step, decoding included, costs time and memory in proportion
/// to the size of a body that is not authenticated yet.
fn check_response_size(response: &str, limit: usize) -> Result<(), SamlError> {
    if response.len() > limit {
        return Err(SamlError::InvalidResponse("response is too large".into()));
    }
    Ok(())
}

/// Decodes the base64 `SAMLResponse` form field, ignoring embedded
/// whitespace, into the XML text.
fn decode_base64_xml(encoded: &str) -> Result<String, SamlError> {
    use base64::{engine::general_purpose::STANDARD, Engine as _};

    let compact: String = encoded.chars().filter(|c| !c.is_whitespace()).collect();
    let decoded = STANDARD
        .decode(compact)
        .map_err(|_| SamlError::InvalidResponse("response is not valid base64".into()))?;
    String::from_utf8(decoded)
        .map_err(|_| SamlError::InvalidResponse("response is not valid UTF-8".into()))
}

/// DEFLATE (raw, no zlib header) and base64-encode XML for the
/// HTTP-Redirect binding.
fn deflate_and_encode(xml: &str) -> String {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use flate2::write::DeflateEncoder;
    use flate2::Compression;

    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
    // Writing to a Vec cannot fail; an error would only leave an empty
    // payload that the IdP rejects.
    let _ = encoder.write_all(xml.as_bytes());
    let deflated = encoder.finish().unwrap_or_default();
    STANDARD.encode(deflated)
}

// ============================================================================
// Tests
// ============================================================================

// Most tests reach the checks through `process_response`, deprecated for
// accepting the response to any pending request: the checks are shared with
// `process_response_for`, which the helpers and the binding tests call.
#[cfg(test)]
#[allow(deprecated)]
mod tests {
    use super::signature::test_signer::{sign_document, SignOptions};
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use rsa::pkcs8::EncodePublicKey;
    use rsa::PrivateKey;
    use std::sync::OnceLock;

    const SP: &str = "https://sp.example.com";
    const ACS: &str = "https://sp.example.com/acs";
    const IDP: &str = "https://idp.example.com";

    const ASSERTION_MARKER: &str = "<!--assertion-signature-->";
    const RESPONSE_MARKER: &str = "<!--response-signature-->";

    static IDP_KEY: OnceLock<PrivateKey> = OnceLock::new();
    static ATTACKER_KEY: OnceLock<PrivateKey> = OnceLock::new();

    /// The test IdP's signing key, generated once per test binary.
    fn idp_key() -> &'static PrivateKey {
        IDP_KEY.get_or_init(|| PrivateKey::new(&mut getrandom::SysRng, 2048).unwrap())
    }

    /// A key the SP does not trust.
    fn attacker_key() -> &'static PrivateKey {
        ATTACKER_KEY.get_or_init(|| PrivateKey::new(&mut getrandom::SysRng, 2048).unwrap())
    }

    /// SPKI PEM of a key's public half.
    fn public_key_pem(key: &PrivateKey) -> String {
        key.to_public_key()
            .to_public_key_pem(rsa::pkcs8::LineEnding::LF)
            .unwrap()
    }

    /// DER X.509 certificate (base64) for `key` with a placeholder
    /// self-signature; the verifier never checks the certificate's own
    /// signature, only the key it carries.
    fn certificate_base64(key: &PrivateKey) -> String {
        let spki = key.to_public_key().to_public_key_der().unwrap();
        STANDARD.encode(certificate_der(spki.as_bytes()))
    }

    /// DER X.509 certificate around the DER `SubjectPublicKeyInfo` `spki`,
    /// with the same placeholder self-signature.
    fn certificate_der(spki: &[u8]) -> Vec<u8> {
        use x509_cert::der::asn1::{AnyRef, BitString, ContextSpecific, UtcTime};
        use x509_cert::der::oid::ObjectIdentifier;
        use x509_cert::der::{Decode, Encode, Tag, TagMode, TagNumber};
        use x509_cert::name::Name;
        use x509_cert::serial_number::SerialNumber;
        use x509_cert::spki::AlgorithmIdentifierOwned;
        use x509_cert::time::{Time, Validity};
        use x509_cert::{Certificate, Version};

        fn sequence(fields: &[&[u8]]) -> Vec<u8> {
            AnyRef::new(Tag::Sequence, &fields.concat())
                .unwrap()
                .to_der()
                .unwrap()
        }

        let version = ContextSpecific {
            tag_number: TagNumber(0),
            tag_mode: TagMode::Explicit,
            value: Version::V3,
        }
        .to_der()
        .unwrap();
        let serial_number: SerialNumber = SerialNumber::new(&[1]).unwrap();
        let serial_number = serial_number.to_der().unwrap();
        let algorithm = AlgorithmIdentifierOwned {
            oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11"),
            parameters: None,
        }
        .to_der()
        .unwrap();
        let name = "CN=Test IdP".parse::<Name>().unwrap().to_der().unwrap();
        let validity: Validity = Validity::new(
            Time::UtcTime(UtcTime::from_unix_duration(Duration::from_secs(1_700_000_000)).unwrap()),
            Time::UtcTime(UtcTime::from_unix_duration(Duration::from_secs(2_000_000_000)).unwrap()),
        );
        let validity = validity.to_der().unwrap();
        let signature = BitString::from_bytes(&[0u8; 256])
            .unwrap()
            .to_der()
            .unwrap();

        let tbs_certificate = sequence(&[
            &version,
            &serial_number,
            &algorithm,
            &name,
            &validity,
            &name,
            spki,
        ]);
        let der = sequence(&[&tbs_certificate, &algorithm, &signature]);

        // `x509-cert` only builds a `Certificate` by decoding one or through
        // its `builder` feature, so the fields are assembled by hand. Decoding
        // the result proves that it is a certificate carrying `spki`, and not
        // bytes the verifier would refuse for being malformed.
        let certificate = Certificate::from_der(&der).unwrap();
        let carried = certificate.tbs_certificate().subject_public_key_info();
        assert_eq!(carried.to_der().unwrap(), spki);
        der
    }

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

    fn signed_config() -> SamlConfig {
        unsigned_config()
            .want_assertions_signed(true)
            .idp_certificate(public_key_pem(idp_key()))
    }

    /// Namespace layout of the generated response.
    #[derive(Clone, Copy)]
    enum Namespaces {
        /// `samlp:` / `saml:` (ADFS, Keycloak)
        Adfs,
        /// `saml2p:` / `saml2:` (Okta, Azure AD)
        Okta,
        /// Default namespaces on `Response` and `Assertion`
        Default,
    }

    struct ResponseBuilder {
        response_id: String,
        assertion_id: String,
        in_response_to: Option<String>,
        destination: Option<String>,
        not_on_or_after: Option<String>,
        audience: Option<String>,
        status: String,
        namespaces: Namespaces,
        name_id: String,
        subject_confirmation: Option<SubjectConfirmationData>,
        /// Raw XML inserted after the response `Status`
        extra_response_content: String,
        /// Raw XML inserted at the end of the assertion
        extra_assertion_content: String,
        authn_instant: Option<String>,
        sign_assertion: bool,
        sign_response: bool,
        signing_key: &'static PrivateKey,
        sign_options: SignOptions<'static>,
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
                namespaces: Namespaces::Adfs,
                name_id: "user@example.com".into(),
                subject_confirmation: Some(bearer_confirmation(in_response_to)),
                extra_response_content: String::new(),
                extra_assertion_content: String::new(),
                authn_instant: Some(instant(0)),
                sign_assertion: false,
                sign_response: false,
                signing_key: idp_key(),
                sign_options: SignOptions::default(),
            }
        }

        /// A builder whose assertion is signed by the test IdP.
        fn signed(in_response_to: &str) -> Self {
            let mut builder = Self::new(Some(in_response_to));
            builder.sign_assertion = true;
            builder
        }

        /// The XML before signing, with the signature markers in place.
        fn xml(&self) -> String {
            let (p, s, xmlns_response, xmlns_assertion) = match self.namespaces {
                Namespaces::Adfs => (
                    "samlp:",
                    "saml:",
                    r#" xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion""#,
                    "",
                ),
                Namespaces::Okta => (
                    "saml2p:",
                    "saml2:",
                    r#" xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol""#,
                    r#" xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion""#,
                ),
                Namespaces::Default => (
                    "",
                    "",
                    r#" xmlns="urn:oasis:names:tc:SAML:2.0:protocol""#,
                    r#" xmlns="urn:oasis:names:tc:SAML:2.0:assertion""#,
                ),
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
            let subject_confirmation = self
                .subject_confirmation
                .as_ref()
                .map(|c| {
                    format!(
                        r#"<{s}SubjectConfirmation{}><{s}SubjectConfirmationData{}{}{}{}/></{s}SubjectConfirmation>"#,
                        attr("Method", &c.method),
                        attr("Recipient", &c.recipient),
                        attr("NotBefore", &c.not_before),
                        attr("NotOnOrAfter", &c.not_on_or_after),
                        attr("InResponseTo", &c.in_response_to),
                    )
                })
                .unwrap_or_default();
            // The Issuer under the Response declares the assertion namespace
            // itself in the Okta and default layouts, as Okta does.
            let issuer_ns = match self.namespaces {
                Namespaces::Adfs => "",
                Namespaces::Okta => r#" xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion""#,
                Namespaces::Default => r#" xmlns="urn:oasis:names:tc:SAML:2.0:assertion""#,
            };
            format!(
                r#"<{p}Response{xmlns_response} ID="{rid}"{irt} Version="2.0" IssueInstant="{now}"{dest}>
<{s}Issuer{issuer_ns}>{idp}</{s}Issuer>{response_marker}
<{p}Status><{p}StatusCode Value="{status}"/><{p}StatusMessage>idp says hi</{p}StatusMessage></{p}Status>{extra_response}
<{s}Assertion{xmlns_assertion} ID="{aid}" IssueInstant="{now}" Version="2.0">
<{s}Issuer>{idp}</{s}Issuer>{assertion_marker}
<{s}Subject><{s}NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">{name_id}</{s}NameID>{subject_confirmation}</{s}Subject>
<{s}Conditions NotBefore="{nb}"{noa}>{audience}</{s}Conditions>
<{s}AuthnStatement{authn_instant} SessionIndex="_sess1"><{s}AuthnContext><{s}AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password</{s}AuthnContextClassRef></{s}AuthnContext></{s}AuthnStatement>
<{s}AttributeStatement>
<{s}Attribute Name="groups"><{s}AttributeValue>admins</{s}AttributeValue><{s}AttributeValue>devs</{s}AttributeValue></{s}Attribute>
</{s}AttributeStatement>{extra_assertion}
</{s}Assertion>
</{p}Response>"#,
                rid = self.response_id,
                irt = attr("InResponseTo", &self.in_response_to),
                now = instant(0),
                dest = attr("Destination", &self.destination),
                idp = IDP,
                response_marker = RESPONSE_MARKER,
                status = self.status,
                extra_response = self.extra_response_content,
                aid = self.assertion_id,
                assertion_marker = ASSERTION_MARKER,
                name_id = self.name_id,
                nb = instant(-60),
                authn_instant = attr("AuthnInstant", &self.authn_instant),
                noa = attr("NotOnOrAfter", &self.not_on_or_after),
                extra_assertion = self.extra_assertion_content,
            )
        }

        /// The XML with the requested signatures in place of the markers.
        fn signed_xml(&self) -> String {
            let mut xml = self.xml();
            if self.sign_assertion {
                xml = sign_document(
                    &xml,
                    ASSERTION_MARKER,
                    &self.assertion_id,
                    self.signing_key,
                    &self.sign_options,
                );
            }
            if self.sign_response {
                xml = sign_document(
                    &xml,
                    RESPONSE_MARKER,
                    &self.response_id,
                    self.signing_key,
                    &self.sign_options,
                );
            }
            xml
        }

        fn encoded(&self) -> String {
            STANDARD.encode(self.signed_xml())
        }
    }

    /// A bearer confirmation that passes every check.
    fn bearer_confirmation(in_response_to: Option<&str>) -> SubjectConfirmationData {
        SubjectConfirmationData {
            method: Some(BEARER_METHOD.into()),
            recipient: Some(ACS.into()),
            not_before: None,
            not_on_or_after: Some(instant(300)),
            in_response_to: in_response_to.map(String::from),
        }
    }

    /// Authenticator with one stored request; returns its ID.
    fn authenticator_with_request(config: SamlConfig) -> (SamlAuthenticator, String) {
        let authenticator = SamlAuthenticator::new(config).unwrap();
        let request = authenticator.create_authn_request();
        authenticator
            .store_pending_request(&request, Some("/dashboard".into()))
            .unwrap();
        (authenticator, request.id)
    }

    /// Runs a signed builder against `config`.
    fn process(
        config: SamlConfig,
        build: impl FnOnce(&str) -> ResponseBuilder,
    ) -> Result<SamlAuthResult, SamlError> {
        let (authenticator, request_id) = authenticator_with_request(config);
        let builder = build(&request_id);
        authenticator.process_response_for(&builder.encoded(), Some(&request_id))
    }

    /// Runs already-built XML against `config` with `request_id` pending.
    fn process_xml(config: SamlConfig, xml: &str) -> Result<SamlAuthResult, SamlError> {
        let authenticator = SamlAuthenticator::new(config).unwrap();
        let request_id = xml
            .split("InResponseTo=\"")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .unwrap();
        authenticator.pending_requests.write().unwrap().insert(
            request_id.to_string(),
            Instant::now(),
            None,
            Requested::default(),
        );
        authenticator.process_response_for(&STANDARD.encode(xml), Some(request_id))
    }

    /// The `<open ... </close>` slice of `xml` (first occurrence).
    fn extract(xml: &str, open: &str, close: &str) -> String {
        let start = xml.find(open).unwrap();
        let end = xml[start..].find(close).unwrap() + start + close.len();
        xml[start..end].to_string()
    }

    fn assert_signature_failure(result: Result<SamlAuthResult, SamlError>) {
        assert!(
            matches!(result, Err(SamlError::SignatureVerificationFailed(_))),
            "{:?}",
            result.map(|r| r.name_id)
        );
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
            .want_assertions_signed(true)
            .want_response_signed(true)
            .allow_sha1(true);

        assert_eq!(config.entity_id, "https://sp.example.com/saml/metadata");
        assert_eq!(config.name_id_format, NameIdFormat::EmailAddress);
        assert!(config.want_response_signed);
        assert!(config.allow_sha1);
        assert_eq!(config.max_response_size, 256 * 1024);
        assert_eq!(config.max_response_size(4096).max_response_size, 4096);
    }

    #[test]
    fn test_config_validation() {
        let incomplete = SamlConfig::new();
        assert!(incomplete.validate().is_err());

        let valid = SamlConfig::new()
            .entity_id("https://sp.example.com")
            .idp_entity_id(IDP)
            .idp_sso_url("https://idp.example.com/sso")
            .acs_url("https://sp.example.com/acs")
            .want_assertions_signed(false);
        assert!(valid.validate().is_ok());

        let missing_issuer = valid.clone().idp_entity_id("");
        assert!(matches!(
            missing_issuer.validate(),
            Err(SamlError::Configuration(ref message)) if message.contains("idp_entity_id")
        ));

        let missing_certificate = valid.clone().want_assertions_signed(true);
        assert!(matches!(
            missing_certificate.validate(),
            Err(SamlError::Configuration(_))
        ));
        let missing_certificate = valid.clone().want_response_signed(true);
        assert!(matches!(
            missing_certificate.validate(),
            Err(SamlError::Configuration(_))
        ));

        let garbage = valid
            .clone()
            .want_assertions_signed(true)
            .idp_certificate("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----");
        assert!(matches!(
            garbage.validate(),
            Err(SamlError::Configuration(_))
        ));

        // A configured certificate must parse even when no signature is wanted.
        let garbage_unwanted = valid.clone().idp_certificate("not a certificate");
        assert!(matches!(
            garbage_unwanted.validate(),
            Err(SamlError::Configuration(_))
        ));

        let short_key = PrivateKey::new(&mut getrandom::SysRng, 1024).unwrap();
        let too_short = valid
            .clone()
            .want_assertions_signed(true)
            .idp_certificate(public_key_pem(&short_key));
        assert!(matches!(
            too_short.validate(),
            Err(SamlError::Configuration(_))
        ));

        assert!(signed_config().validate().is_ok());
    }

    #[test]
    fn test_certificate_formats_accepted() {
        let certificate = certificate_base64(idp_key());
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            certificate
                .as_bytes()
                .chunks(64)
                .map(|c| std::str::from_utf8(c).unwrap())
                .collect::<Vec<_>>()
                .join("\n")
        );
        for text in [certificate.clone(), pem, format!("  {}\n", certificate)] {
            let config = signed_config().idp_certificate(text);
            let result = process(config, ResponseBuilder::signed).unwrap();
            assert_eq!(result.name_id, "user@example.com");
        }

        let attacker = signed_config().idp_certificate(certificate_base64(attacker_key()));
        assert_signature_failure(process(attacker, ResponseBuilder::signed));
    }

    /// A key marked for RSA-PSS must not verify PKCS#1 v1.5 signatures.
    #[test]
    fn test_pss_only_key_is_refused() {
        use rsa::pkcs8::DecodePublicKey;
        use x509_cert::der::oid::ObjectIdentifier;
        use x509_cert::der::{Decode, Encode};
        use x509_cert::spki::SubjectPublicKeyInfoOwned;

        let spki = idp_key().to_public_key().to_public_key_der().unwrap();
        let mut spki = SubjectPublicKeyInfoOwned::from_der(spki.as_bytes()).unwrap();
        spki.algorithm.oid = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10");
        spki.algorithm.parameters = None;
        let spki = spki.to_der().unwrap();
        // The key is refused for its algorithm, not because it is malformed.
        assert!(rsa::PublicKey::from_public_key_der(&spki).is_ok());
        let certificate = certificate_der(&spki);

        for der in [spki, certificate] {
            let config = signed_config().idp_certificate(STANDARD.encode(der));
            assert!(matches!(
                config.validate(),
                Err(SamlError::Configuration(_))
            ));
        }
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
            .idp_entity_id(IDP)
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
            .idp_entity_id(IDP)
            .idp_sso_url("https://idp.example.com/sso")
            .acs_url("https://sp.example.com/acs");

        let request = AuthnRequest::new(&config);
        let url = request.to_redirect_url(Some("/dashboard"));

        assert!(url.starts_with("https://idp.example.com/sso?"));
        assert!(url.contains("SAMLRequest="));
        assert!(url.contains("RelayState="));
    }

    #[test]
    fn test_redirect_binding_uses_raw_deflate() {
        use flate2::read::DeflateDecoder;
        use std::io::Read;

        let xml = AuthnRequest::new(&unsigned_config()).to_xml();
        let encoded = deflate_and_encode(&xml);
        let deflated = STANDARD.decode(&encoded).unwrap();
        assert!(deflated.len() < xml.len());

        let mut inflated = String::new();
        DeflateDecoder::new(&deflated[..])
            .take(1024 * 1024)
            .read_to_string(&mut inflated)
            .unwrap();
        assert_eq!(inflated, xml);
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
            subject_confirmations: vec![bearer_confirmation(None)],
            session_index: Some("_session123".to_string()),
            authn_instant: None,
            session_not_on_or_after: None,
            not_before,
            not_on_or_after,
            audience_restrictions: vec![vec![SP.to_string()]],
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
        wrong.audience_restrictions = vec![vec!["https://other-sp.example.com".to_string()]];
        assert!(matches!(
            wrong.validate(&config),
            Err(SamlError::AudienceRestrictionNotMet(_))
        ));

        let mut none = assertion(None, Some(instant(300)));
        none.audience_restrictions.clear();
        assert!(matches!(
            none.validate(&config),
            Err(SamlError::AudienceRestrictionNotMet(_))
        ));
    }

    #[test]
    fn test_every_audience_restriction_must_be_met() {
        let respond = |restrictions: &[&[&str]]| {
            let xml = ResponseBuilder::new(Some("_req")).xml();
            let restrictions: String = restrictions
                .iter()
                .map(|audiences| {
                    let audiences: String = audiences
                        .iter()
                        .map(|audience| format!("<saml:Audience>{audience}</saml:Audience>"))
                        .collect();
                    format!("<saml:AudienceRestriction>{audiences}</saml:AudienceRestriction>")
                })
                .collect();
            let single = extract(
                &xml,
                "<saml:AudienceRestriction>",
                "</saml:AudienceRestriction>",
            );
            process_xml(unsigned_config(), &xml.replace(&single, &restrictions))
        };
        let other = "https://other-sp.example.com";

        for met in [&[&[SP][..]][..], &[&[other, SP]], &[&[SP], &[other, SP]]] {
            assert!(respond(met).is_ok(), "{met:?}");
        }
        for unmet in [
            &[&[SP][..], &[other]][..],
            &[&[other], &[SP]],
            &[&[SP], &[]],
            &[&[]],
        ] {
            let result = respond(unmet);
            assert!(
                matches!(result, Err(SamlError::AudienceRestrictionNotMet(_))),
                "{unmet:?}: {result:?}"
            );
        }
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
    fn test_attribute_mapping_supports_only_the_email() {
        let result = process(signed_config().map_attribute("groups", "email"), |id| {
            ResponseBuilder::signed(id)
        })
        .unwrap();
        assert!(result.user.has_authority("email:admins"));

        for field in ["name", "display_name", "groups", "Email"] {
            let config = signed_config().map_attribute("groups", field);
            assert!(
                matches!(config.validate(), Err(SamlError::Configuration(_))),
                "{field}"
            );
        }
    }

    #[test]
    fn test_authenticator_creation() {
        let config = SamlConfig::new()
            .entity_id("https://sp.example.com")
            .idp_entity_id(IDP)
            .idp_sso_url("https://idp.example.com/sso")
            .acs_url("https://sp.example.com/acs")
            .want_assertions_signed(false);

        let authenticator = SamlAuthenticator::new(config);
        assert!(authenticator.is_ok());
    }

    #[test]
    fn test_unsigned_assertion_rejected_by_default() {
        let result = process(signed_config(), |id| ResponseBuilder::new(Some(id)));
        assert_signature_failure(result);
    }

    #[test]
    fn test_signed_assertion_accepted_with_each_namespace_layout() {
        for namespaces in [Namespaces::Adfs, Namespaces::Okta, Namespaces::Default] {
            let result = process(signed_config().role_attribute("groups"), |id| {
                let mut builder = ResponseBuilder::signed(id);
                builder.namespaces = namespaces;
                builder
            })
            .unwrap();
            assert_eq!(result.name_id, "user@example.com");
            assert_eq!(result.user.get_username(), "user@example.com");
            assert_eq!(result.user.get_password(), "{null}");
            assert!(result.user.get_roles().contains(&"ADMINS".to_string()));
            assert_eq!(
                result.attributes.get("groups"),
                Some(&vec!["admins".to_string(), "devs".to_string()])
            );
            assert_eq!(result.session_index.as_deref(), Some("_sess1"));
            assert_eq!(result.relay_state.as_deref(), Some("/dashboard"));
        }
    }

    #[cfg(feature = "audit")]
    #[test]
    fn responses_are_reported_without_their_content() {
        use crate::http::security::audit::testing::Captured;

        let captured = Captured::start();
        let secrets = ["user@example.com", "Assertion", "_sess1"];

        assert!(process(signed_config(), |id| ResponseBuilder::new(Some(id))).is_err());
        let (event, _) = captured.only("AUTHENTICATION_FAILURE", "invalid_signature", &secrets);
        assert_eq!(event.field("credential"), "saml_response");
        captured.clear();

        let (authenticator, request_id) = authenticator_with_request(signed_config());
        let garbage = authenticator.process_response_for("<Assertion>", Some(&request_id));
        assert!(garbage.is_err());
        captured.only("AUTHENTICATION_FAILURE", "invalid_response", &secrets);
        captured.clear();

        assert!(process(signed_config(), ResponseBuilder::signed).is_ok());
        let (event, _) = captured.only("AUTHENTICATION_SUCCESS", "", &["_sess1"]);
        assert_eq!(event.field("user"), "\"user@example.com\"");
    }

    #[test]
    fn test_signature_with_default_ds_namespace_accepted() {
        let result = process(signed_config(), |id| {
            let mut builder = ResponseBuilder::signed(id);
            builder.sign_options.ds_prefix = "";
            builder
        });
        assert_eq!(result.unwrap().name_id, "user@example.com");
    }

    #[test]
    fn test_signature_with_inclusive_c14n_accepted() {
        for namespaces in [Namespaces::Adfs, Namespaces::Okta] {
            let result = process(signed_config(), |id| {
                let mut builder = ResponseBuilder::signed(id);
                builder.namespaces = namespaces;
                builder.sign_options.inclusive_c14n = true;
                builder
            });
            assert_eq!(result.unwrap().name_id, "user@example.com");
        }
    }

    #[test]
    fn test_signature_with_inclusive_namespaces_prefix_list_accepted() {
        let result = process(signed_config(), |id| {
            let mut builder = ResponseBuilder::signed(id);
            builder.namespaces = Namespaces::Okta;
            builder.sign_options.prefix_list = Some("xs saml2p");
            builder
        });
        assert_eq!(result.unwrap().name_id, "user@example.com");
    }

    #[test]
    fn test_both_signatures_accepted_and_required() {
        let both = |id: &str| {
            let mut builder = ResponseBuilder::signed(id);
            builder.sign_response = true;
            builder
        };
        let config = signed_config().want_response_signed(true);
        assert_eq!(
            process(config.clone(), both).unwrap().name_id,
            "user@example.com"
        );

        // Response signature wanted but only the assertion is signed.
        assert_signature_failure(process(config, ResponseBuilder::signed));
    }

    #[test]
    fn test_response_signature_only_needs_want_response_signed() {
        let response_only = |id: &str| {
            let mut builder = ResponseBuilder::new(Some(id));
            builder.sign_response = true;
            builder
        };
        assert_signature_failure(process(signed_config(), response_only));

        let config = signed_config()
            .want_assertions_signed(false)
            .want_response_signed(true);
        let result = process(config, response_only).unwrap();
        assert_eq!(result.name_id, "user@example.com");

        // A response-level signature by the wrong key is still rejected.
        let config = signed_config()
            .want_assertions_signed(false)
            .want_response_signed(true);
        assert_signature_failure(process(config, |id| {
            let mut builder = response_only(id);
            builder.signing_key = attacker_key();
            builder
        }));
    }

    #[test]
    fn test_present_signature_verified_even_when_not_required() {
        // Opt-out with a certificate: a bad signature is still a failure.
        let config = signed_config().want_assertions_signed(false);
        assert_signature_failure(process(config, |id| {
            let mut builder = ResponseBuilder::signed(id);
            builder.signing_key = attacker_key();
            builder
        }));

        // Opt-out without a certificate: nothing can be verified.
        let result = process(unsigned_config(), |id| {
            let mut builder = ResponseBuilder::signed(id);
            builder.signing_key = attacker_key();
            builder
        });
        assert!(result.is_ok());
    }

    #[test]
    fn test_wrong_key_rejected() {
        assert_signature_failure(process(signed_config(), |id| {
            let mut builder = ResponseBuilder::signed(id);
            builder.signing_key = attacker_key();
            builder
        }));
    }

    #[test]
    fn test_tampered_name_id_rejected() {
        let (authenticator, request_id) = authenticator_with_request(signed_config());
        let xml = ResponseBuilder::signed(&request_id)
            .signed_xml()
            .replace("user@example.com", "admin@example.com");
        assert!(xml.contains("admin@example.com"));
        assert_signature_failure(authenticator.process_response(&STANDARD.encode(xml)));
    }

    #[test]
    fn test_tampered_attribute_rejected() {
        let (authenticator, request_id) = authenticator_with_request(signed_config());
        let xml = ResponseBuilder::signed(&request_id)
            .signed_xml()
            .replace("<saml:AttributeValue>devs<", "<saml:AttributeValue>root<");
        assert!(xml.contains("root"));
        assert_signature_failure(authenticator.process_response(&STANDARD.encode(xml)));
    }

    #[test]
    fn test_reference_to_other_id_rejected() {
        assert_signature_failure(process(signed_config(), |id| {
            let mut builder = ResponseBuilder::signed(id);
            builder.sign_options.reference_uri = Some("#_resp1");
            builder
        }));
        assert_signature_failure(process(signed_config(), |id| {
            let mut builder = ResponseBuilder::signed(id);
            builder.sign_options.reference_uri = Some("");
            builder
        }));
    }

    #[test]
    fn test_signature_wrapping_rejected() {
        let (_, request_id) = authenticator_with_request(signed_config());
        let genuine = ResponseBuilder::signed(&request_id).signed_xml();
        let signed_assertion = extract(&genuine, "<saml:Assertion", "</saml:Assertion>");
        let evil_assertion = ResponseBuilder::new(Some(&request_id));
        let evil_assertion = {
            let mut builder = evil_assertion;
            builder.assertion_id = "_evil".into();
            builder.name_id = "admin@example.com".into();
            extract(&builder.xml(), "<saml:Assertion", "</saml:Assertion>")
        };

        // Signed assertion moved into Extensions, attacker assertion in its place.
        let wrapped = genuine.replace(
            &signed_assertion,
            &format!(
                "<samlp:Extensions>{}</samlp:Extensions>{}",
                signed_assertion, evil_assertion
            ),
        );
        let result = process_xml(signed_config(), &wrapped);
        assert!(
            matches!(result, Err(SamlError::InvalidResponse(_))),
            "{result:?}"
        );

        // Signed assertion nested inside the attacker assertion.
        let nested_evil = evil_assertion.replace(
            "</saml:Assertion>",
            &format!(
                "<saml:Advice>{}</saml:Advice></saml:Assertion>",
                signed_assertion
            ),
        );
        let wrapped = genuine.replace(&signed_assertion, &nested_evil);
        let result = process_xml(signed_config(), &wrapped);
        assert!(
            matches!(result, Err(SamlError::InvalidResponse(_))),
            "{result:?}"
        );

        // Both assertions as siblings.
        let wrapped = genuine.replace(
            &signed_assertion,
            &format!("{}{}", evil_assertion, signed_assertion),
        );
        let result = process_xml(signed_config(), &wrapped);
        assert!(
            matches!(result, Err(SamlError::InvalidResponse(_))),
            "{result:?}"
        );

        // Genuine signature copied into the attacker assertion.
        let signature = extract(&signed_assertion, "<ds:Signature", "</ds:Signature>");
        let evil_with_signature = evil_assertion.replace(ASSERTION_MARKER, &signature);
        let wrapped = genuine.replace(&signed_assertion, &evil_with_signature);
        assert_signature_failure(process_xml(signed_config(), &wrapped));

        // Same, with the attacker assertion reusing the signed ID.
        let wrapped = genuine.replace(
            &signed_assertion,
            &evil_with_signature.replace("ID=\"_evil\"", "ID=\"_assert1\""),
        );
        assert_signature_failure(process_xml(signed_config(), &wrapped));
    }

    #[test]
    fn test_two_signatures_on_assertion_rejected() {
        let (_, request_id) = authenticator_with_request(signed_config());
        let genuine = ResponseBuilder::signed(&request_id).signed_xml();
        let signature = extract(&genuine, "<ds:Signature", "</ds:Signature>");
        let doubled = genuine.replacen(&signature, &format!("{0}{0}", signature), 1);
        assert_signature_failure(process_xml(signed_config(), &doubled));
    }

    #[test]
    fn test_two_assertions_rejected() {
        let result = process(signed_config(), |id| {
            let mut builder = ResponseBuilder::signed(id);
            builder.extra_response_content = format!(
                r#"<saml:Assertion ID="_second" IssueInstant="{}" Version="2.0"><saml:Issuer>{}</saml:Issuer><saml:Subject><saml:NameID>admin@example.com</saml:NameID></saml:Subject></saml:Assertion>"#,
                instant(0),
                IDP
            );
            builder
        });
        assert!(
            matches!(result, Err(SamlError::InvalidResponse(_))),
            "{result:?}"
        );
    }

    #[test]
    fn test_encrypted_assertion_rejected() {
        let result = process(signed_config(), |id| {
            let mut builder = ResponseBuilder::signed(id);
            builder.extra_response_content =
                r#"<saml:EncryptedAssertion><xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"/></saml:EncryptedAssertion>"#.into();
            builder
        });
        assert!(
            matches!(result, Err(SamlError::DecryptionFailed(_))),
            "{result:?}"
        );
    }

    #[test]
    fn test_sha1_rejected_unless_allowed() {
        let sha1 = |id: &str| {
            let mut builder = ResponseBuilder::signed(id);
            builder.sign_options.sha1 = true;
            builder
        };
        assert_signature_failure(process(signed_config(), sha1));
        let result = process(signed_config().allow_sha1(true), sha1);
        assert_eq!(result.unwrap().name_id, "user@example.com");
    }

    #[test]
    fn test_unsupported_algorithms_rejected() {
        let (_, request_id) = authenticator_with_request(signed_config());
        let genuine = ResponseBuilder::signed(&request_id).signed_xml();
        for (from, to) in [
            (
                "http://www.w3.org/2001/10/xml-exc-c14n#\"",
                "http://www.w3.org/2001/10/xml-exc-c14n#WithComments\"",
            ),
            (
                "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
                "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512",
            ),
            (
                "http://www.w3.org/2001/04/xmlenc#sha256",
                "http://www.w3.org/2001/04/xmlenc#sha512",
            ),
            (
                "http://www.w3.org/2000/09/xmldsig#enveloped-signature",
                "http://www.w3.org/TR/1999/REC-xpath-19991116",
            ),
        ] {
            assert!(genuine.contains(from), "{from}");
            assert_signature_failure(process_xml(signed_config(), &genuine.replace(from, to)));
        }
    }

    #[test]
    fn test_key_info_is_ignored() {
        let attacker_certificate = certificate_base64(attacker_key());

        // Genuine signature with a foreign certificate attached: still valid.
        let result = process(signed_config(), |id| {
            let mut builder = ResponseBuilder::signed(id);
            builder.sign_options.key_info_certificate = Some(attacker_certificate.clone());
            builder
        });
        assert_eq!(result.unwrap().name_id, "user@example.com");

        // Attacker signature with the attacker's certificate attached: rejected.
        assert_signature_failure(process(signed_config(), |id| {
            let mut builder = ResponseBuilder::signed(id);
            builder.signing_key = attacker_key();
            builder.sign_options.key_info_certificate = Some(attacker_certificate.clone());
            builder
        }));
    }

    #[test]
    fn test_comment_in_name_id_yields_full_text() {
        let result = process(signed_config(), |id| {
            let mut builder = ResponseBuilder::signed(id);
            builder.name_id = "alice<!--x-->@evil.com".into();
            builder
        })
        .unwrap();
        assert_eq!(result.name_id, "alice@evil.com");
    }

    #[test]
    fn test_name_id_with_child_element_rejected() {
        let result = process(signed_config(), |id| {
            let mut builder = ResponseBuilder::signed(id);
            builder.name_id = "alice<saml:X/>@evil.com".into();
            builder
        });
        assert!(
            matches!(result, Err(SamlError::XmlParsingError(_))),
            "{result:?}"
        );
    }

    #[test]
    fn test_entities_and_cdata_in_values() {
        let result = process(signed_config().role_attribute("groups"), |id| {
            let mut builder = ResponseBuilder::signed(id);
            builder.name_id = "a&amp;b&lt;c".into();
            builder.extra_assertion_content =
                r#"<saml:AttributeStatement><saml:Attribute Name="display"><saml:AttributeValue><![CDATA[<b>Bob</b>]]></saml:AttributeValue></saml:Attribute></saml:AttributeStatement>"#.into();
            builder
        })
        .unwrap();
        assert_eq!(result.name_id, "a&b<c");
        assert_eq!(
            result.attributes.get("display"),
            Some(&vec!["<b>Bob</b>".to_string()])
        );
    }

    #[test]
    fn test_elements_in_foreign_namespace_are_ignored() {
        let (_, request_id) = authenticator_with_request(signed_config());
        let xml = ResponseBuilder::signed(&request_id).signed_xml().replace(
            r#"xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion""#,
            r#"xmlns:saml="urn:example:not-saml""#,
        );
        let result = process_xml(signed_config(), &xml);
        assert!(
            matches!(result, Err(SamlError::XmlParsingError(_))),
            "{result:?}"
        );
    }

    #[test]
    fn test_subject_confirmation_data_checks() {
        let with = |id: &str, data: SubjectConfirmationData| {
            let mut builder = ResponseBuilder::signed(id);
            builder.subject_confirmation = Some(data);
            builder
        };

        let valid = |id: &str| bearer_confirmation(Some(id));
        let result = process(signed_config(), |id| with(id, valid(id))).unwrap();
        assert_eq!(result.name_id, "user@example.com");

        let result = process(signed_config(), |id| {
            with(
                id,
                SubjectConfirmationData {
                    recipient: Some("https://evil.example.com/acs".into()),
                    ..valid(id)
                },
            )
        });
        assert!(
            matches!(result, Err(SamlError::AssertionValidationFailed(_))),
            "{result:?}"
        );

        let result = process(signed_config().max_clock_skew(Duration::ZERO), |id| {
            with(
                id,
                SubjectConfirmationData {
                    not_on_or_after: Some(instant(-5)),
                    ..valid(id)
                },
            )
        });
        assert!(
            matches!(result, Err(SamlError::TimeConditionNotMet(_))),
            "{result:?}"
        );

        let result = process(signed_config(), |id| {
            with(
                id,
                SubjectConfirmationData {
                    not_on_or_after: Some("yesterday".into()),
                    ..valid(id)
                },
            )
        });
        assert!(
            matches!(result, Err(SamlError::InvalidTimestamp(_))),
            "{result:?}"
        );

        let result = process(signed_config(), |id| {
            with(
                id,
                SubjectConfirmationData {
                    in_response_to: Some("_other".into()),
                    ..valid(id)
                },
            )
        });
        assert!(
            matches!(result, Err(SamlError::AssertionValidationFailed(_))),
            "{result:?}"
        );
    }

    #[test]
    fn test_bearer_subject_confirmation_required() {
        let with = |id: &str, confirmation: Option<SubjectConfirmationData>| {
            let mut builder = ResponseBuilder::signed(id);
            builder.subject_confirmation = confirmation;
            builder
        };
        let expect_assertion_failure = |result: Result<SamlAuthResult, SamlError>| {
            assert!(
                matches!(result, Err(SamlError::AssertionValidationFailed(_))),
                "{result:?}"
            );
        };

        expect_assertion_failure(process(signed_config(), |id| with(id, None)));

        expect_assertion_failure(process(signed_config(), |id| {
            with(
                id,
                Some(SubjectConfirmationData {
                    method: Some("urn:oasis:names:tc:SAML:2.0:cm:holder-of-key".into()),
                    ..bearer_confirmation(Some(id))
                }),
            )
        }));

        expect_assertion_failure(process(signed_config(), |id| {
            with(
                id,
                Some(SubjectConfirmationData {
                    method: None,
                    ..bearer_confirmation(Some(id))
                }),
            )
        }));

        expect_assertion_failure(process(signed_config(), |id| {
            with(
                id,
                Some(SubjectConfirmationData {
                    recipient: None,
                    ..bearer_confirmation(Some(id))
                }),
            )
        }));

        expect_assertion_failure(process(signed_config(), |id| {
            with(
                id,
                Some(SubjectConfirmationData {
                    not_on_or_after: None,
                    ..bearer_confirmation(Some(id))
                }),
            )
        }));

        let result = process(signed_config().max_clock_skew(Duration::ZERO), |id| {
            with(
                id,
                Some(SubjectConfirmationData {
                    not_before: Some(instant(600)),
                    ..bearer_confirmation(Some(id))
                }),
            )
        });
        assert!(
            matches!(result, Err(SamlError::TimeConditionNotMet(_))),
            "{result:?}"
        );
    }

    #[test]
    fn test_any_valid_bearer_confirmation_is_enough() {
        let config = unsigned_config();
        let wrong_recipient = SubjectConfirmationData {
            recipient: Some("https://evil.example.com/acs".into()),
            ..bearer_confirmation(None)
        };
        let holder_of_key = SubjectConfirmationData {
            method: Some("urn:oasis:names:tc:SAML:2.0:cm:holder-of-key".into()),
            ..bearer_confirmation(None)
        };

        let mut assertion = assertion(None, Some(instant(300)));
        assertion.subject_confirmations = vec![
            holder_of_key.clone(),
            wrong_recipient.clone(),
            bearer_confirmation(None),
        ];
        assert!(assertion.validate(&config).is_ok());

        assertion.subject_confirmations = vec![holder_of_key, wrong_recipient];
        assert!(matches!(
            assertion.validate(&config),
            Err(SamlError::AssertionValidationFailed(_))
        ));
    }

    #[test]
    fn test_want_assertions_encrypted_is_a_configuration_error() {
        let config = signed_config().want_assertions_encrypted(true);
        assert!(matches!(
            config.validate(),
            Err(SamlError::Configuration(_))
        ));
        assert!(matches!(
            SamlAuthenticator::new(config),
            Err(SamlError::Configuration(_))
        ));
    }

    #[test]
    fn test_deeply_nested_response_rejected_without_crashing() {
        // The size limit is raised so that the nesting limit is what answers.
        let (authenticator, request_id) =
            authenticator_with_request(signed_config().max_response_size(1 << 20));
        let signed = ResponseBuilder::signed(&request_id).signed_xml();
        let depth = 10_000;
        let nested = format!("{}{}", "<x>".repeat(depth), "</x>".repeat(depth));
        let xml = signed.replace("</saml:Assertion>", &format!("{nested}</saml:Assertion>"));
        let result = authenticator.process_response(&STANDARD.encode(&xml));
        assert!(
            matches!(result, Err(SamlError::XmlParsingError(_))),
            "{result:?}"
        );

        // Attribute values that look like empty-element tags do not hide
        // the nesting from the pre-scan.
        let nested = format!(
            "{}{}",
            r#"<x a="/>" b='/>'>"#.repeat(depth),
            "</x>".repeat(depth)
        );
        let xml = signed.replace("</saml:Assertion>", &format!("{nested}</saml:Assertion>"));
        let result = authenticator.process_response(&STANDARD.encode(&xml));
        assert!(
            matches!(result, Err(SamlError::XmlParsingError(_))),
            "{result:?}"
        );

        // The pending request survived both attempts.
        assert!(authenticator
            .process_response(&ResponseBuilder::signed(&request_id).encoded())
            .is_ok());
    }

    #[test]
    fn test_response_size_limit() {
        let too_large = |result: Result<(), SamlError>| matches!(result, Err(SamlError::InvalidResponse(reason)) if reason == "response is too large");

        // The limit is on the encoded value and is checked first: this one
        // is neither valid base64 padding-wise nor XML.
        let authenticator = SamlAuthenticator::new(signed_config()).unwrap();
        let oversized = "A".repeat(DEFAULT_MAX_RESPONSE_SIZE + 1);
        assert!(too_large(
            authenticator.process_response(&oversized).map(|_| ())
        ));
        assert!(too_large(SamlResponse::from_base64(&oversized).map(|_| ())));
        assert!(too_large(SamlResponse::from_xml(&oversized).map(|_| ())));

        let xml = ResponseBuilder::signed("_request1").signed_xml();
        let size = STANDARD.encode(&xml).len();
        assert!(process_xml(signed_config().max_response_size(size), &xml).is_ok());
        assert!(too_large(
            process_xml(signed_config().max_response_size(size - 1), &xml).map(|_| ())
        ));
    }

    #[test]
    fn test_namespace_and_attribute_floods_rejected_by_the_parser_limits() {
        // No request is pending: a document that got past the XML limits
        // would be refused as unsolicited instead.
        let authenticator = SamlAuthenticator::new(signed_config()).unwrap();
        let declarations = |count: usize| -> String {
            (0..count)
                .map(|i| format!(r#" xmlns:n{i}="urn:n{i}""#))
                .collect()
        };
        let floods = [
            // Hundreds of namespaces in scope of every element.
            format!("<x{}>{}</x>", declarations(250), "<y/>".repeat(400)),
            // Children that each get a copy of the scope.
            format!(
                "<x{}>{}</x>",
                declarations(60),
                r#"<y xmlns:a="b"/>"#.repeat(2_000)
            ),
            // Attributes compared with each other, in a long namespace.
            format!(
                r#"<x xmlns:p="{}"><y{}/></x>"#,
                "u".repeat(60_000),
                (0..60)
                    .map(|i| format!(r#" p:a{i}="""#))
                    .collect::<String>()
            ),
            format!(
                "<x{}/>",
                (0..2_000)
                    .map(|i| format!(r#" a{i}="""#))
                    .collect::<String>()
            ),
            // Long prefixes that differ at their end, compared with each
            // other on every child.
            format!(
                "<x{}>{}</x>",
                (0..18)
                    .map(|i| format!(r#" xmlns:{}{i:02}="urn:n{i}""#, "p".repeat(2_000)))
                    .collect::<String>(),
                r#"<y xmlns:a="b"/>"#.repeat(2_000)
            ),
        ];
        for flood in floods {
            let mut builder = ResponseBuilder::new(Some("_request1"));
            builder.extra_assertion_content = flood;
            let result = authenticator.process_response(&builder.encoded());
            assert!(
                matches!(result, Err(SamlError::XmlParsingError(_))),
                "{result:?}"
            );
        }
    }

    #[test]
    fn test_oversized_canonical_form_rejected() {
        let (authenticator, request_id) = authenticator_with_request(signed_config());
        let signed = ResponseBuilder::signed(&request_id).signed_xml();
        // `w` declares `p` without using it, so exclusive C14N writes the
        // declaration on each of its children.
        let expanding = format!(
            r#"<w xmlns:p="{}">{}</w>"#,
            "u".repeat(400),
            "<p:b/>".repeat(1_000)
        );
        let xml = signed.replace(
            "</saml:Assertion>",
            &format!("{expanding}</saml:Assertion>"),
        );
        let result = authenticator.process_response(&STANDARD.encode(&xml));
        assert!(
            matches!(
                result,
                Err(SamlError::SignatureVerificationFailed(ref reason))
                    if reason == "canonical form of the signed element is too large"
            ),
            "{result:?}"
        );

        // The pending request survived the attempt.
        assert!(authenticator
            .process_response(&ResponseBuilder::signed(&request_id).encoded())
            .is_ok());
    }

    #[test]
    fn test_oversized_signed_info_rejected() {
        let (authenticator, request_id) = authenticator_with_request(signed_config());
        let signed = ResponseBuilder::signed(&request_id).signed_xml();
        // The digest does not cover the signature, so `SignedInfo` can be
        // padded while the digest of the assertion still matches: the
        // canonical form that grows is the one of `SignedInfo`.
        let expanding = format!(
            r#"<w xmlns:p="{}">{}</w>"#,
            "u".repeat(400),
            "<p:b/>".repeat(1_000)
        );
        assert_eq!(signed.matches("</ds:SignedInfo>").count(), 1);
        let xml = signed.replace("</ds:SignedInfo>", &format!("{expanding}</ds:SignedInfo>"));
        let result = authenticator.process_response(&STANDARD.encode(&xml));
        assert!(
            matches!(
                result,
                Err(SamlError::SignatureVerificationFailed(ref reason))
                    if reason == "canonical form of SignedInfo is too large"
            ),
            "{result:?}"
        );

        // The pending request survived the attempt.
        assert!(authenticator
            .process_response(&ResponseBuilder::signed(&request_id).encoded())
            .is_ok());
    }

    #[test]
    fn test_oversized_attribute_name_rejected_without_crashing() {
        let (authenticator, request_id) = authenticator_with_request(signed_config());
        let signed = ResponseBuilder::signed(&request_id).signed_xml();
        // Two-byte characters: the 16-bit length that the parser kept for an
        // attribute name before roxmltree 0.21.3 ends inside one of them.
        let name = "\u{e9}".repeat(40_000);
        let xml = signed.replace(
            "</saml:Assertion>",
            &format!(r#"<x {name}="1"/></saml:Assertion>"#),
        );
        assert_signature_failure(authenticator.process_response(&STANDARD.encode(&xml)));

        // The pending request survived the attempt.
        assert!(authenticator
            .process_response(&ResponseBuilder::signed(&request_id).encoded())
            .is_ok());
    }

    #[test]
    fn test_qualified_attribute_is_not_read_as_a_saml_attribute() {
        // The response element is not signed here, so it can be edited:
        // `x:Destination` must not count as its `Destination`.
        let xml = ResponseBuilder::signed("_request1").signed_xml();
        assert!(process_xml(signed_config(), &xml).is_ok());
        let qualified = xml.replacen(
            r#" Destination=""#,
            r#" xmlns:x="urn:x" x:Destination=""#,
            1,
        );
        assert_ne!(qualified, xml);
        let result = process_xml(signed_config(), &qualified);
        assert!(
            matches!(result, Err(SamlError::InvalidResponse(ref reason)) if reason == "Destination is missing"),
            "{:?}",
            result.map(|r| r.name_id)
        );
    }

    #[test]
    fn test_unsigned_response_does_not_consume_pending_request() {
        let (authenticator, request_id) = authenticator_with_request(signed_config());

        let unsigned = ResponseBuilder::new(Some(&request_id));
        assert_signature_failure(authenticator.process_response(&unsigned.encoded()));

        let mut forged = ResponseBuilder::signed(&request_id);
        forged.signing_key = attacker_key();
        assert_signature_failure(authenticator.process_response(&forged.encoded()));

        let result = authenticator
            .process_response(&ResponseBuilder::signed(&request_id).encoded())
            .unwrap();
        assert_eq!(result.relay_state.as_deref(), Some("/dashboard"));
    }

    #[test]
    fn test_signed_response_failing_later_consumes_pending_request() {
        let (authenticator, request_id) = authenticator_with_request(signed_config());

        let mut bad = ResponseBuilder::signed(&request_id);
        bad.destination = Some("https://evil.example.com/acs".into());
        assert!(matches!(
            authenticator.process_response(&bad.encoded()),
            Err(SamlError::InvalidResponse(_))
        ));

        let mut good = ResponseBuilder::signed(&request_id);
        good.response_id = "_resp2".into();
        good.assertion_id = "_assert2".into();
        let result = authenticator.process_response(&good.encoded());
        assert!(
            matches!(result, Err(SamlError::InvalidResponse(_))),
            "{result:?}"
        );
    }

    #[test]
    fn test_tampered_name_id_in_signed_response_rejected() {
        let config = signed_config()
            .want_assertions_signed(false)
            .want_response_signed(true);
        let (authenticator, request_id) = authenticator_with_request(config);
        let mut builder = ResponseBuilder::new(Some(&request_id));
        builder.sign_response = true;
        let xml = builder
            .signed_xml()
            .replace(">user@example.com<", ">admin@example.com<");
        assert_signature_failure(authenticator.process_response(&STANDARD.encode(xml)));
    }

    #[test]
    fn test_signed_but_expired_assertion_rejected() {
        let result = process(signed_config().max_clock_skew(Duration::ZERO), |id| {
            let mut builder = ResponseBuilder::signed(id);
            builder.not_on_or_after = Some(instant(-10));
            builder
        });
        assert!(
            matches!(result, Err(SamlError::TimeConditionNotMet(_))),
            "{result:?}"
        );
    }

    #[test]
    fn test_base64_with_whitespace_accepted() {
        let (authenticator, request_id) = authenticator_with_request(signed_config());
        let encoded = ResponseBuilder::signed(&request_id).encoded();
        let wrapped: String = encoded
            .as_bytes()
            .chunks(76)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join("\r\n");
        assert!(authenticator.process_response(&wrapped).is_ok());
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
    fn test_replayed_in_response_to_rejected() {
        let (authenticator, request_id) = authenticator_with_request(signed_config());
        let encoded = ResponseBuilder::signed(&request_id).encoded();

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
        let (authenticator, first_id) = authenticator_with_request(signed_config());
        let second = authenticator.create_authn_request();
        authenticator.store_pending_request(&second, None).unwrap();

        assert!(authenticator
            .process_response(&ResponseBuilder::signed(&first_id).encoded())
            .is_ok());

        let mut replay = ResponseBuilder::signed(&second.id);
        replay.response_id = "_resp2".into();
        assert!(matches!(
            authenticator.process_response(&replay.encoded()),
            Err(SamlError::InvalidResponse(_))
        ));
    }

    #[test]
    fn test_consumed_ids_expire_and_never_evict_unexpired() {
        let mut consumed = ConsumedIds::with_capacity(4);
        assert!(consumed.consume(&["_r1", "_a1"], 100, 0).is_ok());
        assert!(matches!(
            consumed.consume(&["_r2", "_a1"], 100, 50),
            Err(SamlError::InvalidResponse(_))
        ));
        assert!(consumed.consume(&["_r3", "_a3"], 200, 50).is_ok());

        // Full of unexpired entries: rejected, nothing evicted or recorded.
        assert!(matches!(
            consumed.consume(&["_r4", "_a4"], 300, 99),
            Err(SamlError::InvalidResponse(_))
        ));
        assert_eq!(consumed.expiry_by_id.len(), 4);
        assert!(consumed.consume(&["_a1"], 300, 99).is_err());

        // At its expiry an entry is dropped and room is made.
        assert!(consumed.consume(&["_r4", "_a4"], 300, 100).is_ok());
        assert!(!consumed.expiry_by_id.contains_key("_a1"));
        assert_eq!(consumed.expiry_by_id.len(), 4);
        assert_eq!(consumed.by_expiry.len(), 4);
    }

    #[test]
    fn test_full_replay_cache_rejects_response() {
        let (mut authenticator, request_id) = authenticator_with_request(signed_config());
        let mut full = ConsumedIds::with_capacity(2);
        let far = OffsetDateTime::now_utc().unix_timestamp() + 3600;
        full.consume(&["_x", "_y"], far, 0).unwrap();
        authenticator.consumed_ids = Arc::new(Mutex::new(full));

        let result =
            authenticator.process_response(&ResponseBuilder::signed(&request_id).encoded());
        assert!(
            matches!(result, Err(SamlError::InvalidResponse(_))),
            "{result:?}"
        );
    }

    #[test]
    fn test_replay_entry_lasts_until_assertion_expiry() {
        let (authenticator, request_id) =
            authenticator_with_request(signed_config().max_clock_skew(Duration::from_secs(60)));
        let mut builder = ResponseBuilder::signed(&request_id);
        builder.not_on_or_after = Some(instant(120));
        authenticator.process_response(&builder.encoded()).unwrap();

        let consumed = authenticator.consumed_ids.lock().unwrap();
        let expiry = consumed.expiry_by_id["_assert1"];
        let expected = OffsetDateTime::now_utc().unix_timestamp() + 180;
        assert!((expected - 5..=expected + 5).contains(&expiry), "{expiry}");
        assert_eq!(consumed.expiry_by_id["_resp1"], expiry);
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
            created_at,
            None,
            Requested::default(),
        );

        let result = authenticator.process_response(&ResponseBuilder::new(Some("_old")).encoded());
        assert!(matches!(result, Err(SamlError::InvalidResponse(_))));
        let pending = authenticator.pending_requests.read().unwrap();
        assert!(pending.by_id.is_empty());
        assert!(pending.by_arrival.is_empty());
    }

    #[test]
    fn test_full_pending_table_drops_the_oldest_request() {
        let mut authenticator = SamlAuthenticator::new(signed_config()).unwrap();
        authenticator.pending_requests = Arc::new(RwLock::new(PendingRequests::with_capacity(3)));

        let logins: Vec<_> = (0..5)
            .map(|_| authenticator.start_login(None).unwrap())
            .collect();
        {
            let pending = authenticator.pending_requests.read().unwrap();
            assert_eq!(pending.by_id.len(), 3);
            assert_eq!(pending.by_arrival.len(), 3);
        }

        let respond = |login: &SamlLogin| {
            let mut builder = ResponseBuilder::signed(&login.request_id);
            builder.response_id = format!("_r{}", login.request_id);
            builder.assertion_id = format!("_a{}", login.request_id);
            authenticator.process_response_for(&builder.encoded(), Some(&login.request_id))
        };
        for dropped in &logins[..2] {
            assert!(matches!(
                respond(dropped),
                Err(SamlError::InvalidResponse(_))
            ));
        }
        for kept in &logins[2..] {
            assert!(respond(kept).is_ok());
        }
    }

    #[test]
    fn test_default_pending_table_is_bounded() {
        let authenticator = SamlAuthenticator::new(unsigned_config()).unwrap();
        let mut pending = authenticator.pending_requests.write().unwrap();
        let now = Instant::now();
        for i in 0..PENDING_REQUEST_CAPACITY + 10 {
            pending.insert(format!("_{i}"), now, None, Requested::default());
        }
        assert_eq!(pending.by_id.len(), PENDING_REQUEST_CAPACITY);
        assert_eq!(pending.by_arrival.len(), PENDING_REQUEST_CAPACITY);
        assert!(pending.get("_9").is_none());
        assert!(pending.get("_10").is_some());
    }

    #[test]
    fn test_pending_table_makes_room_for_new_requests_only_when_needed() {
        let mut pending = PendingRequests::with_capacity(3);
        let now = Instant::now();
        let ids = |pending: &PendingRequests| {
            // Both views hold the same requests.
            assert_eq!(pending.by_id.len(), pending.by_arrival.len());
            pending.by_arrival.values().cloned().collect::<Vec<_>>()
        };

        for id in ["_a", "_b", "_c"] {
            pending.insert(id.into(), now, None, Requested::default());
        }
        // An answered request leaves its place to the next one.
        assert!(pending.remove("_b").is_some());
        assert!(pending.remove("_b").is_none());
        pending.insert("_d".into(), now, None, Requested::default());
        assert_eq!(ids(&pending), ["_a", "_c", "_d"]);

        // A request stored again counts from then, and takes no other place.
        pending.insert(
            "_a".into(),
            now,
            Some("/again".into()),
            Requested::default(),
        );
        assert_eq!(ids(&pending), ["_c", "_d", "_a"]);
        assert_eq!(
            pending.get("_a").unwrap().relay_state.as_deref(),
            Some("/again")
        );

        let Some(long_ago) = now.checked_sub(PENDING_REQUEST_TTL + Duration::from_secs(1)) else {
            return;
        };
        let mut pending = PendingRequests::with_capacity(10);
        for id in ["_a", "_b"] {
            pending.insert(id.into(), long_ago, None, Requested::default());
        }
        pending.insert("_c".into(), now, None, Requested::default());
        assert_eq!(ids(&pending), ["_c"]);
    }

    /// Login CSRF: a response the attacker obtained for their own request,
    /// posted from the browser of someone else.
    #[test]
    fn test_response_to_the_request_of_another_browser_rejected() {
        let authenticator = SamlAuthenticator::new(signed_config()).unwrap();
        let victim = authenticator.start_login(Some("/dashboard")).unwrap();
        let attacker = authenticator.start_login(Some("/")).unwrap();
        assert_ne!(victim.request_id, attacker.request_id);

        let attacker_response = ResponseBuilder::signed(&attacker.request_id).encoded();
        for expected in [Some(victim.request_id.as_str()), Some(""), None] {
            let result = authenticator.process_response_for(&attacker_response, expected);
            assert!(
                matches!(&result, Err(SamlError::InvalidResponse(msg)) if msg.contains("this browser")),
                "{expected:?}: {result:?}"
            );
        }

        // Neither request was used up: each browser still completes its own
        // login.
        let mut victim_response = ResponseBuilder::signed(&victim.request_id);
        victim_response.response_id = "_resp2".into();
        victim_response.assertion_id = "_assert2".into();
        let result = authenticator
            .process_response_for(&victim_response.encoded(), Some(&victim.request_id))
            .unwrap();
        assert_eq!(
            result.in_response_to.as_deref(),
            Some(victim.request_id.as_str())
        );
        assert_eq!(result.relay_state.as_deref(), Some("/dashboard"));
        assert!(authenticator
            .process_response_for(&attacker_response, Some(&attacker.request_id))
            .is_ok());
    }

    /// An application that also accepts IdP-initiated logins passes `None`
    /// for a browser that started nothing. A response that names a request
    /// is then someone else's.
    #[test]
    fn test_solicited_response_rejected_when_the_browser_started_no_login() {
        let config = signed_config().allow_unsolicited_responses(true);
        let (authenticator, request_id) = authenticator_with_request(config);
        let encoded = ResponseBuilder::signed(&request_id).encoded();

        assert!(matches!(
            authenticator.process_response_for(&encoded, None),
            Err(SamlError::InvalidResponse(_))
        ));
        assert!(authenticator
            .pending_requests
            .read()
            .unwrap()
            .get(&request_id)
            .is_some());
        assert!(authenticator
            .process_response_for(&encoded, Some(&request_id))
            .is_ok());
    }

    #[test]
    fn test_unsolicited_response_follows_the_configuration_whatever_is_expected() {
        let mut unsolicited = ResponseBuilder::new(None);
        unsolicited.sign_assertion = true;
        let encoded = unsolicited.encoded();

        let (authenticator, request_id) = authenticator_with_request(signed_config());
        for expected in [Some(request_id.as_str()), None] {
            assert!(
                matches!(
                    authenticator.process_response_for(&encoded, expected),
                    Err(SamlError::InvalidResponse(_))
                ),
                "{expected:?}"
            );
        }

        for expected_a_request in [true, false] {
            let config = signed_config().allow_unsolicited_responses(true);
            let (authenticator, request_id) = authenticator_with_request(config);
            let expected = expected_a_request.then_some(request_id.as_str());
            let result = authenticator
                .process_response_for(&encoded, expected)
                .unwrap();
            assert!(result.in_response_to.is_none());
            assert!(result.relay_state.is_none());
            // The pending request is not the one answered: it stays.
            assert!(authenticator
                .pending_requests
                .read()
                .unwrap()
                .get(&request_id)
                .is_some());
        }
    }

    /// With only the assertion signed, `InResponseTo` on the response is not
    /// covered by the signature. Rewriting it to the victim's request does
    /// not help: the signed confirmation still names the attacker's.
    #[test]
    fn test_rewritten_in_response_to_does_not_pass_for_the_expected_request() {
        let authenticator = SamlAuthenticator::new(signed_config()).unwrap();
        let victim = authenticator.start_login(None).unwrap();
        let attacker = authenticator.start_login(None).unwrap();

        let xml = ResponseBuilder::signed(&attacker.request_id).signed_xml();
        let response_attribute = format!("InResponseTo=\"{}\"", attacker.request_id);
        let rewritten = xml.replacen(
            &response_attribute,
            &format!("InResponseTo=\"{}\"", victim.request_id),
            1,
        );
        assert_ne!(rewritten, xml);
        assert_eq!(rewritten.matches(&response_attribute).count(), 1);

        let result = authenticator
            .process_response_for(&STANDARD.encode(&rewritten), Some(&victim.request_id));
        assert!(
            matches!(result, Err(SamlError::AssertionValidationFailed(_))),
            "{result:?}"
        );
    }

    /// An assertion the IdP issued without a request, in an envelope made up
    /// to answer a pending one.
    #[test]
    fn test_in_response_to_must_be_covered_by_a_signature() {
        let unbound = |id: &str| {
            let mut builder = ResponseBuilder::signed(id);
            builder.subject_confirmation = Some(bearer_confirmation(None));
            builder
        };
        let result = process(signed_config(), unbound);
        assert!(
            matches!(
                &result,
                Err(SamlError::AssertionValidationFailed(msg)) if msg.contains("InResponseTo is missing")
            ),
            "{result:?}"
        );

        // The signature of the response covers the attribute.
        let result = process(signed_config(), |id| {
            let mut builder = unbound(id);
            builder.sign_response = true;
            builder
        });
        assert!(result.is_ok(), "{result:?}");
        let response_only = signed_config()
            .want_assertions_signed(false)
            .want_response_signed(true);
        let result = process(response_only, |id| {
            let mut builder = unbound(id);
            builder.sign_assertion = false;
            builder.sign_response = true;
            builder
        });
        assert!(result.is_ok(), "{result:?}");

        // With unsolicited responses allowed, the same assertion is accepted
        // without the attribute anyway.
        let result = process(signed_config().allow_unsolicited_responses(true), unbound);
        assert!(result.is_ok(), "{result:?}");

        // Nothing is authenticated once signatures are turned off.
        let result = process(unsigned_config(), |id| {
            let mut builder = unbound(id);
            builder.sign_assertion = false;
            builder
        });
        assert!(result.is_ok(), "{result:?}");
    }

    #[test]
    fn test_start_login_returns_the_id_of_the_request_it_sends() {
        use flate2::read::DeflateDecoder;
        use std::io::Read;

        let authenticator = SamlAuthenticator::new(unsigned_config()).unwrap();
        let login = authenticator.start_login(Some("/dashboard")).unwrap();

        // Scoped: `initiate_login` below takes the write lock.
        {
            let pending = authenticator.pending_requests.read().unwrap();
            assert_eq!(pending.by_id.len(), 1);
            assert_eq!(
                pending.by_id[&login.request_id].relay_state.as_deref(),
                Some("/dashboard")
            );
        }

        let query = login
            .redirect_url
            .strip_prefix("https://idp.example.com/sso?SAMLRequest=")
            .unwrap();
        let saml_request = query.split('&').next().unwrap();
        let deflated = STANDARD
            .decode(urlencoding::decode(saml_request).unwrap().as_bytes())
            .unwrap();
        let mut xml = String::new();
        DeflateDecoder::new(&deflated[..])
            .take(1024 * 1024)
            .read_to_string(&mut xml)
            .unwrap();
        assert!(
            xml.contains(&format!("ID=\"{}\"", login.request_id)),
            "{xml}"
        );
        assert!(query.contains("RelayState=%2Fdashboard"));

        // The deprecated entry point sends a request of the same kind.
        let url = authenticator.initiate_login(None).unwrap();
        assert!(url.starts_with("https://idp.example.com/sso?SAMLRequest="));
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
            .replace(r#"<saml:Assertion ID="_assert1""#, "<saml:Assertion");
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
            &STANDARD.encode("<!DOCTYPE r [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><Response>&x;</Response>"),
            &STANDARD.encode(vec![0xffu8, 0xfe, 0x3c]),
        ];
        for input in inputs {
            assert!(authenticator.process_response(input).is_err());
        }
    }

    /// The builder's assertions carry the `Password` class.
    #[test]
    fn test_authn_context_class_is_enforced() {
        use AuthnContextClass::{MultiFactor, Password, Unspecified};

        let accepted = |config| process(config, ResponseBuilder::signed).is_ok();
        assert!(accepted(signed_config()));
        assert!(accepted(signed_config().authn_context_class(Password)));

        let mfa = signed_config().authn_context_class(MultiFactor);
        let result = process(mfa.clone(), ResponseBuilder::signed);
        assert!(
            matches!(result, Err(SamlError::AssertionValidationFailed(ref message))
                if message.contains("AuthnContextClassRef")),
            "{result:?}"
        );
        assert!(!accepted(
            mfa.clone().accept_authn_context_class(Unspecified)
        ));
        assert!(accepted(
            mfa.accept_authn_context_class(Unspecified)
                .accept_authn_context_class(Password)
        ));

        // Accepted classes are enforced even when none is requested.
        assert!(!accepted(
            signed_config().accept_authn_context_class(MultiFactor)
        ));

        let mut without_class = assertion(None, Some(instant(300)));
        assert!(without_class.validate(&unsigned_config()).is_ok());
        let config = unsigned_config().authn_context_class(Password);
        assert!(without_class.validate(&config).is_err());
        without_class.authn_context_class = Some(Password.as_urn().to_string());
        assert!(without_class.validate(&config).is_ok());
    }

    /// Signs in with a request changed by the application. The IdP reports
    /// the `Password` class, whatever it was asked for.
    fn respond_to(
        config: SamlConfig,
        change: impl FnOnce(&mut AuthnRequest),
    ) -> Result<SamlAuthResult, SamlError> {
        let authenticator = SamlAuthenticator::new(config).unwrap();
        let mut request = authenticator.create_authn_request();
        change(&mut request);
        authenticator.store_pending_request(&request, None).unwrap();
        let response = ResponseBuilder::signed(&request.id).encoded();
        authenticator.process_response_for(&response, Some(&request.id))
    }

    #[test]
    fn test_class_asked_by_one_request_is_enforced() {
        let respond = |config: SamlConfig, class: Option<AuthnContextClass>| {
            respond_to(config, |request| request.authn_context = class)
        };

        let step_up = Some(AuthnContextClass::MultiFactor);
        assert!(respond(signed_config(), step_up).is_err());
        assert!(respond(signed_config(), Some(AuthnContextClass::Password)).is_ok());

        // Clearing it on the request does not lift the configured one.
        let config = signed_config().authn_context_class(AuthnContextClass::MultiFactor);
        assert!(respond(config, None).is_err());
    }

    #[test]
    fn test_accepted_classes_do_not_answer_a_request_for_another_class() {
        use AuthnContextClass::{Custom, MultiFactor, Password, PasswordProtectedTransport};
        let respond = |config: &SamlConfig, class: AuthnContextClass| {
            respond_to(config.clone(), |request| {
                request.authn_context = Some(class);
            })
        };

        // The IdP reports `Password` for an ordinary login, and this
        // application is fine with it.
        let lenient = signed_config().accept_authn_context_class(Password);
        let config = lenient
            .clone()
            .authn_context_class(PasswordProtectedTransport);
        for config in [&lenient, &config] {
            assert!(respond(config, MultiFactor).is_err());
            assert!(respond(config, Password).is_ok());
        }
        assert!(respond(&config, PasswordProtectedTransport).is_ok());
        // The same class under another name is still the configured one.
        let urn = PasswordProtectedTransport.as_urn().to_string();
        assert!(respond(&config, Custom(urn)).is_ok());

        let result = process(config, ResponseBuilder::signed).unwrap();
        assert_eq!(
            result.authn_context_class.as_deref(),
            Some(Password.as_urn())
        );
    }

    /// The builder's assertions carry the `EmailAddress` format.
    #[test]
    fn test_name_id_format_is_enforced() {
        use NameIdFormat::{Custom, EmailAddress, Persistent, Transient, Unspecified};
        const FORMAT: &str = r#" Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress""#;

        let respond = |config: SamlConfig, format: Option<&str>| {
            let format = format
                .map(|urn| format!(r#" Format="{urn}""#))
                .unwrap_or_default();
            let xml = ResponseBuilder::new(Some("_req")).xml();
            assert!(xml.contains(FORMAT));
            process_xml(config, &xml.replace(FORMAT, &format))
        };
        let email = Some(EmailAddress.as_urn());
        let unspecified = Some(Unspecified.as_urn());

        let any = unsigned_config();
        for format in [email, unspecified, Some(Persistent.as_urn()), None] {
            assert!(respond(any.clone(), format).is_ok(), "{format:?}");
        }

        let configured = unsigned_config().name_id_format(EmailAddress);
        assert!(respond(configured.clone(), email).is_ok());
        for format in [unspecified, None, Some(Persistent.as_urn()), Some("")] {
            let result = respond(configured.clone(), format);
            assert!(
                matches!(result, Err(SamlError::AssertionValidationFailed(ref message))
                    if message.contains("SamlConfig::accept_name_id_format")),
                "{format:?}: {result:?}"
            );
        }

        let lenient = configured.clone().accept_name_id_format(Unspecified);
        for format in [email, unspecified, None] {
            assert!(respond(lenient.clone(), format).is_ok(), "{format:?}");
        }
        assert!(respond(lenient, Some(Persistent.as_urn())).is_err());

        // Accepted formats are enforced even when none is configured.
        let accepted = unsigned_config().accept_name_id_format(Persistent);
        assert!(respond(accepted.clone(), Some(Persistent.as_urn())).is_ok());
        assert!(respond(accepted, email).is_err());

        let custom = unsigned_config().name_id_format(Custom(EmailAddress.as_urn().into()));
        assert!(respond(custom.clone(), email).is_ok());
        assert!(respond(custom, None).is_err());

        let direct = assertion(None, Some(instant(300)));
        assert!(direct.validate(&configured).is_ok());
        assert!(direct
            .validate(&unsigned_config().name_id_format(Transient))
            .is_err());
    }

    #[test]
    fn test_name_id_format_asked_by_one_request_is_enforced() {
        use NameIdFormat::{EmailAddress, Persistent, Unspecified};
        let respond = |config: &SamlConfig, format: NameIdFormat| {
            respond_to(config.clone(), |request| request.name_id_format = format)
        };

        let any = signed_config();
        assert!(respond(&any, Persistent).is_err());
        assert!(respond(&any, EmailAddress).is_ok());

        // The accepted format stands in for the configured one only.
        let lenient = signed_config().accept_name_id_format(EmailAddress);
        assert!(respond(&lenient, Persistent).is_err());

        // Asking for nothing does not lift the configured one.
        let config = signed_config().name_id_format(Persistent);
        assert!(respond(&config, Unspecified).is_err());
    }

    #[test]
    fn test_forced_request_needs_a_new_authentication() {
        // Generated now: it can take longer than the margins below.
        idp_key();
        let respond = |skew: u64, force: bool, authn_instant: Option<String>| {
            let config = signed_config().max_clock_skew(Duration::from_secs(skew));
            let authenticator = SamlAuthenticator::new(config).unwrap();
            let request = authenticator.create_authn_request().force_authn(force);
            authenticator.store_pending_request(&request, None).unwrap();
            let mut builder = ResponseBuilder::signed(&request.id);
            builder.authn_instant = authn_instant;
            authenticator.process_response_for(&builder.encoded(), Some(&request.id))
        };

        assert!(respond(30, true, Some(instant(0))).is_ok());
        assert!(respond(120, true, Some(instant(-60))).is_ok());
        assert!(respond(120, true, Some(instant(60))).is_ok());
        for (skew, offset) in [(0, -10), (120, -130), (120, 200)] {
            let result = respond(skew, true, Some(instant(offset)));
            assert!(
                matches!(result, Err(SamlError::TimeConditionNotMet(_))),
                "{offset}: {result:?}"
            );
        }
        let result = respond(120, true, None);
        assert!(
            matches!(result, Err(SamlError::AssertionValidationFailed(ref message))
                if message.contains("AuthnInstant")),
            "{result:?}"
        );
        let date_only = instant(0)[..10].to_string();
        for unreadable in ["", "yesterday", &date_only] {
            let result = respond(120, true, Some(unreadable.to_string()));
            assert!(
                matches!(result, Err(SamlError::InvalidTimestamp(ref name)) if name == "AuthnInstant"),
                "{result:?}"
            );
        }

        // Without `force_authn` the IdP may reuse its session. The time is
        // only reported.
        let earlier = instant(-7200);
        let expected = SystemTime::from(parse_saml_instant(&earlier, "t").unwrap());
        let result = respond(120, false, Some(earlier)).unwrap();
        assert_eq!(result.authn_instant, Some(expected));
        for unreadable in [None, Some("yesterday".to_string())] {
            assert_eq!(respond(120, false, unreadable).unwrap().authn_instant, None);
        }
        // The date of an uninitialised field, before what `SystemTime` can
        // hold on some systems.
        let first = Some("0001-01-01T00:00:00Z".to_string());
        assert!(respond(120, false, first).is_ok());
    }

    /// The user may take a while to sign in: the authentication has to be
    /// newer than the request, not than the response.
    #[test]
    fn test_forced_authentication_is_compared_with_the_date_of_the_request() {
        let config = signed_config().max_clock_skew(Duration::from_secs(0));
        let respond = |offset: i64| {
            let authenticator = SamlAuthenticator::new(config.clone()).unwrap();
            let requested = Requested {
                forced_at: Some(OffsetDateTime::now_utc().unix_timestamp() - 300),
                ..Requested::default()
            };
            authenticator.pending_requests.write().unwrap().insert(
                "_req".into(),
                Instant::now(),
                None,
                requested,
            );
            let mut builder = ResponseBuilder::signed("_req");
            builder.authn_instant = Some(instant(offset));
            authenticator.process_response_for(&builder.encoded(), Some("_req"))
        };
        assert!(respond(-290).is_ok());
        assert!(respond(-310).is_err());
    }

    #[test]
    fn test_relay_state_is_bounded() {
        let authenticator = SamlAuthenticator::new(unsigned_config()).unwrap();
        let longest = format!("/{}", "a".repeat(MAX_RELAY_STATE_LEN - 1));
        let too_long = format!("{longest}a");

        assert!(matches!(
            authenticator.start_login(Some(&too_long)),
            Err(SamlError::RelayStateTooLong)
        ));
        assert!(authenticator.initiate_login(Some(&too_long)).is_err());
        let request = authenticator.create_authn_request();
        assert!(authenticator
            .store_pending_request(&request, Some(too_long))
            .is_err());
        assert_eq!(
            authenticator.pending_requests.read().unwrap().by_id.len(),
            0
        );

        assert!(authenticator.start_login(Some(&longest)).is_ok());
    }

    fn roles_for(config: SamlConfig, values: &[&str]) -> Vec<String> {
        let mut signed_in = assertion(None, Some(instant(300)));
        signed_in.attributes.insert(
            "groups".to_string(),
            values.iter().map(|value| value.to_string()).collect(),
        );
        let config = config.role_attribute("groups").default_roles(Vec::new());
        SamlAuthenticator::new(config)
            .unwrap()
            .map_assertion_to_user(&signed_in)
            .unwrap()
            .get_roles()
            .to_vec()
    }

    #[test]
    fn test_role_values_keep_distinct_names_apart() {
        assert_eq!(
            roles_for(unsigned_config(), &["admins", "gro\u{df}", "\u{131}t"]),
            ["ADMINS", "GRO\u{df}", "\u{131}T"]
        );
    }

    #[test]
    fn test_role_mapping() {
        let config = unsigned_config()
            .role_mapping("g-42", "ADMIN")
            .role_mapping("g-42", "Auditor")
            .role_mapping("staff", "ADMIN");
        assert_eq!(
            roles_for(config.clone(), &["staff", "g-42"]),
            ["ADMIN", "Auditor"]
        );
        // Neither an unmapped value, another case nor the role name itself.
        assert!(roles_for(config.clone(), &["G-42", "ADMIN", "g-42 "]).is_empty());

        assert!(matches!(
            config.validate(),
            Err(SamlError::Configuration(ref message)) if message.contains("role_attribute")
        ));
    }

    #[test]
    fn test_session_end_is_exposed() {
        let respond = |session_end: Option<String>| {
            let authenticator = SamlAuthenticator::new(unsigned_config()).unwrap();
            let request = authenticator.create_authn_request();
            authenticator.store_pending_request(&request, None).unwrap();
            let mut xml = ResponseBuilder::new(Some(&request.id)).xml();
            if let Some(end) = session_end {
                xml = xml.replace(
                    r#"SessionIndex="_sess1""#,
                    &format!(r#"SessionIndex="_sess1" SessionNotOnOrAfter="{end}""#),
                );
            }
            authenticator.process_response_for(&STANDARD.encode(xml), Some(&request.id))
        };

        let end = instant(3600);
        let expected = SystemTime::from(parse_saml_instant(&end, "t").unwrap());
        let result = respond(Some(end)).unwrap();
        assert_eq!(result.session_not_on_or_after, Some(expected));

        assert_eq!(respond(None).unwrap().session_not_on_or_after, None);
        assert!(respond(Some(instant(-3600))).is_err());
        assert!(respond(Some("tomorrow".into())).is_err());
    }

    #[test]
    fn test_metadata_generation() {
        let config = SamlConfig::new()
            .entity_id("https://sp.example.com")
            .idp_entity_id(IDP)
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
    fn test_metadata_does_not_announce_signed_requests() {
        let authenticator = SamlAuthenticator::new(unsigned_config()).unwrap();

        // To be changed together, once requests are signed.
        let login = authenticator.start_login(None).unwrap();
        assert!(!login.redirect_url.contains("Signature="));
        assert!(authenticator
            .generate_metadata()
            .contains(r#"AuthnRequestsSigned="false""#));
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
    fn test_response_parsing_from_xml() {
        let mut builder = ResponseBuilder::new(Some("_req"));
        builder.namespaces = Namespaces::Okta;
        let response = SamlResponse::from_xml(&builder.xml()).unwrap();
        assert_eq!(response.id, "_resp1");
        assert_eq!(response.in_response_to.as_deref(), Some("_req"));
        assert_eq!(response.issuer, IDP);
        assert_eq!(response.status_message.as_deref(), Some("idp says hi"));
        assert!(response.is_success());

        let assertion = response.assertion().unwrap();
        assert_eq!(assertion.id, "_assert1");
        assert_eq!(assertion.issuer, IDP);
        assert_eq!(assertion.name_id_format, NameIdFormat::EmailAddress);
        assert_eq!(assertion.audience_restrictions, [[SP]]);
        assert_eq!(
            assertion.authn_context_class.as_deref(),
            Some("urn:oasis:names:tc:SAML:2.0:ac:classes:Password")
        );
        assert_eq!(
            assertion.attributes.get("groups"),
            Some(&vec!["admins".to_string(), "devs".to_string()])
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
            .idp_entity_id(IDP)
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

    #[test]
    fn test_redirect_url_keeps_the_query_of_the_idp_url() {
        let google = "https://accounts.google.com/o/saml2/idp";
        for (configured, before, after) in [
            ("", "?", ""),
            ("?", "?", ""),
            ("?idpid=C01abc", "?idpid=C01abc&", ""),
            ("?idpid=C01abc&", "?idpid=C01abc&", ""),
            ("?a=1&b=2", "?a=1&b=2&", ""),
            ("#top", "?", "#top"),
            ("?idpid=C01abc#top?x", "?idpid=C01abc&", "#top?x"),
        ] {
            let url = format!("{google}{configured}");
            let config = unsigned_config().idp_sso_url(&url).idp_slo_url(&url);
            let authenticator = SamlAuthenticator::new(config).unwrap();
            let logins = [
                authenticator
                    .start_login(Some("/a?b=c#d"))
                    .unwrap()
                    .redirect_url,
                authenticator.create_logout_request("alice", None).unwrap(),
            ];
            for (redirect, relay_state) in logins.iter().zip(["&RelayState=%2Fa%3Fb%3Dc%23d", ""]) {
                let request = redirect
                    .strip_prefix(&format!("{google}{before}SAMLRequest="))
                    .and_then(|rest| rest.strip_suffix(&format!("{relay_state}{after}")))
                    .unwrap_or_else(|| panic!("{configured}: {redirect}"));
                assert!(
                    !request.is_empty() && !request.contains(['?', '&', '#', '=']),
                    "{redirect}"
                );
            }
        }
    }
}
