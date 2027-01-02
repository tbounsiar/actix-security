//! XML-DSig verification for SAML responses and assertions.
//!
//! Verifies an enveloped `ds:Signature` (RFC 3275 / xmldsig-core) with the
//! IdP key configured in [`SamlConfig::idp_certificate`]: the signed
//! element's digest, then the RSA PKCS#1 v1.5 signature over the
//! canonicalized `ds:SignedInfo`. `ds:KeyInfo` is never consulted.
//!
//! ```ignore
//! let key = IdpVerifyingKey::parse(&config.idp_certificate)?;
//! verify_enveloped_signature(&doc, assertion, signature, &key, config.allow_sha1)?;
//! ```
//!
//! # Spring Security Comparison
//! Equivalent to the signature validation `OpenSaml4AuthenticationProvider`
//! performs with the `RelyingPartyRegistration`'s verification credentials.
//!
//! [`SamlConfig::idp_certificate`]: super::SamlConfig::idp_certificate

use base64::{engine::general_purpose::STANDARD, Engine as _};
use roxmltree::{Document, Node};
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::pkcs1v15::Pkcs1v15Sign;
use rsa::pkcs8::DecodePublicKey;
use rsa::traits::PublicKeyParts;
use rsa::PublicKey;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use x509_cert::der::oid::ObjectIdentifier;
use x509_cert::der::{Decode, Encode};
use x509_cert::spki::SubjectPublicKeyInfoRef;
use x509_cert::Certificate;

use super::c14n::{self, Method};
use super::xml::{children, text_content, unqualified_attribute, NS_DSIG};
use super::SamlError;
use crate::http::security::constant_time::constant_time_eq;

/// Smallest RSA modulus accepted for signature verification.
const MIN_RSA_BITS: u32 = 2048;

/// `rsaEncryption`, the algorithm of a key that may sign with PKCS#1 v1.5.
const RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");

const ALG_RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const ALG_RSA_SHA1: &str = "http://www.w3.org/2000/09/xmldsig#rsa-sha1";
const ALG_SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
const ALG_SHA1: &str = "http://www.w3.org/2000/09/xmldsig#sha1";
const ALG_EXC_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const ALG_C14N: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
const ALG_ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";

/// DigestInfo prefix for SHA-1 (RFC 8017 section 9.2, note 1).
const SHA1_DIGEST_INFO_PREFIX: [u8; 15] = [
    0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14,
];

/// Hash algorithms accepted in `DigestMethod` and `SignatureMethod`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HashAlgorithm {
    Sha256,
    Sha1,
}

impl HashAlgorithm {
    fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            HashAlgorithm::Sha256 => Sha256::digest(data).to_vec(),
            HashAlgorithm::Sha1 => Sha1::digest(data).to_vec(),
        }
    }

    fn pkcs1v15(self) -> Pkcs1v15Sign {
        match self {
            HashAlgorithm::Sha256 => Pkcs1v15Sign::new::<Sha256>(),
            HashAlgorithm::Sha1 => Pkcs1v15Sign {
                hash_len: Some(20),
                prefix: Box::new(SHA1_DIGEST_INFO_PREFIX),
            },
        }
    }
}

/// The IdP's RSA public key, taken from its certificate.
#[derive(Debug, Clone)]
pub(super) struct IdpVerifyingKey {
    key: PublicKey,
}

impl IdpVerifyingKey {
    /// Parses an X.509 certificate or a public key.
    ///
    /// Accepts PEM (`CERTIFICATE`, `PUBLIC KEY` or `RSA PUBLIC KEY` blocks)
    /// and the bare base64 DER found in IdP metadata. Only RSA keys of at
    /// least 2048 bits are accepted.
    pub(super) fn parse(text: &str) -> Result<Self, SamlError> {
        let body: String = text
            .lines()
            .filter(|line| !line.trim_start().starts_with("-----"))
            .flat_map(|line| line.chars())
            .filter(|c| !c.is_whitespace())
            .collect();
        let der = STANDARD.decode(body).map_err(|_| {
            SamlError::Configuration("idp_certificate is not valid PEM or base64 DER".into())
        })?;

        let key = match Certificate::from_der(&der) {
            Ok(certificate) => {
                let spki = certificate
                    .tbs_certificate()
                    .subject_public_key_info()
                    .to_der()
                    .map_err(|_| {
                        SamlError::Configuration(
                            "idp_certificate has an unreadable public key".into(),
                        )
                    })?;
                public_key_from_spki(&spki).ok_or_else(|| {
                    SamlError::Configuration("idp_certificate does not hold an RSA key".into())
                })?
            }
            Err(_) => public_key_from_spki(&der)
                .or_else(|| PublicKey::from_pkcs1_der(&der).ok())
                .ok_or_else(|| {
                    SamlError::Configuration(
                        "idp_certificate is neither an X.509 certificate nor an RSA public key"
                            .into(),
                    )
                })?,
        };

        if key.n().bit_width() < MIN_RSA_BITS {
            return Err(SamlError::Configuration(format!(
                "idp_certificate RSA key is shorter than {} bits",
                MIN_RSA_BITS
            )));
        }
        Ok(Self { key })
    }

    fn verify(&self, algorithm: HashAlgorithm, data: &[u8], signature: &[u8]) -> bool {
        self.key
            .verify(algorithm.pkcs1v15(), &algorithm.digest(data), signature)
            .is_ok()
    }
}

/// The RSA key of a DER `SubjectPublicKeyInfo`.
fn public_key_from_spki(der: &[u8]) -> Option<PublicKey> {
    // `rsa` also decodes keys marked `id-RSASSA-PSS`. Their owner restricts
    // them to PSS, and the signatures verified here are PKCS#1 v1.5.
    let spki = SubjectPublicKeyInfoRef::try_from(der).ok()?;
    if spki.algorithm.oid != RSA_ENCRYPTION {
        return None;
    }
    PublicKey::from_public_key_der(der).ok()
}

/// Verifies that `signature`, a direct child of `signed`, is a valid
/// enveloped signature over `signed` made with `key`.
///
/// The single `ds:Reference` must point at `signed`'s own `ID`, so a
/// signature can only ever vouch for the element that contains it.
pub(super) fn verify_enveloped_signature(
    doc: &Document<'_>,
    signed: Node<'_, '_>,
    signature: Node<'_, '_>,
    key: &IdpVerifyingKey,
    allow_sha1: bool,
) -> Result<(), SamlError> {
    let fail = |msg: &str| SamlError::SignatureVerificationFailed(msg.to_string());

    if signature.parent() != Some(signed) {
        return Err(fail(
            "Signature is not a direct child of the signed element",
        ));
    }

    let signed_id = unqualified_attribute(signed, "ID")
        .filter(|id| !id.is_empty())
        .ok_or_else(|| fail("signed element has no ID attribute"))?;

    let signed_info = single_child(signature, "SignedInfo")?;

    let c14n_method = single_child(signed_info, "CanonicalizationMethod")?;
    let signed_info_c14n = parse_c14n_method(c14n_method)?;

    let signature_method = single_child(signed_info, "SignatureMethod")?;
    let signature_algorithm = match unqualified_attribute(signature_method, "Algorithm") {
        Some(ALG_RSA_SHA256) => HashAlgorithm::Sha256,
        Some(ALG_RSA_SHA1) if allow_sha1 => HashAlgorithm::Sha1,
        _ => return Err(fail("unsupported SignatureMethod")),
    };

    let mut references = children(signed_info, NS_DSIG, "Reference");
    let reference = references
        .next()
        .ok_or_else(|| fail("SignedInfo has no Reference"))?;
    if references.next().is_some() {
        return Err(fail("SignedInfo has more than one Reference"));
    }

    let expected_uri = format!("#{}", signed_id);
    if unqualified_attribute(reference, "URI") != Some(expected_uri.as_str()) {
        return Err(fail("Reference URI does not point at the signed element"));
    }

    let transforms = single_child(reference, "Transforms")?;
    let transform_list: Vec<Node<'_, '_>> = children(transforms, NS_DSIG, "Transform").collect();
    let [enveloped, canonical] = transform_list.as_slice() else {
        return Err(fail(
            "Reference must have exactly the enveloped-signature and canonicalization transforms",
        ));
    };
    if unqualified_attribute(*enveloped, "Algorithm") != Some(ALG_ENVELOPED) {
        return Err(fail("first Transform is not enveloped-signature"));
    }
    let reference_c14n = parse_c14n_method(*canonical)?;

    let digest_method = single_child(reference, "DigestMethod")?;
    let digest_algorithm = match unqualified_attribute(digest_method, "Algorithm") {
        Some(ALG_SHA256) => HashAlgorithm::Sha256,
        Some(ALG_SHA1) if allow_sha1 => HashAlgorithm::Sha1,
        _ => return Err(fail("unsupported DigestMethod")),
    };
    let digest_value = decode_base64_text(single_child(reference, "DigestValue")?)
        .ok_or_else(|| fail("DigestValue is not valid base64"))?;

    let canonical_signed =
        c14n::canonicalize(doc, signed, &reference_c14n, Some(signature.id()))
            .map_err(|_| fail("canonical form of the signed element is too large"))?;
    let computed = digest_algorithm.digest(&canonical_signed);
    if !constant_time_eq(&computed, &digest_value) {
        return Err(fail("digest of the signed element does not match"));
    }

    let signature_value = decode_base64_text(single_child(signature, "SignatureValue")?)
        .ok_or_else(|| fail("SignatureValue is not valid base64"))?;
    let canonical_signed_info = c14n::canonicalize(doc, signed_info, &signed_info_c14n, None)
        .map_err(|_| fail("canonical form of SignedInfo is too large"))?;
    if !key.verify(
        signature_algorithm,
        &canonical_signed_info,
        &signature_value,
    ) {
        return Err(fail("SignatureValue does not verify with the IdP key"));
    }

    Ok(())
}

/// Reads the algorithm of a `CanonicalizationMethod` or `Transform` element,
/// with its `InclusiveNamespaces/@PrefixList` for exclusive C14N.
fn parse_c14n_method(node: Node<'_, '_>) -> Result<Method, SamlError> {
    match unqualified_attribute(node, "Algorithm") {
        Some(ALG_EXC_C14N) => {
            let prefix_list: Vec<String> = node
                .children()
                .filter(|c| c.is_element() && c.tag_name().name() == "InclusiveNamespaces")
                .filter(|c| c.tag_name().namespace() == Some(ALG_EXC_C14N))
                .filter_map(|c| unqualified_attribute(c, "PrefixList"))
                .flat_map(|list| list.split_whitespace().map(String::from))
                .collect();
            Ok(Method::exclusive(&prefix_list))
        }
        Some(ALG_C14N) => Ok(Method::inclusive()),
        _ => Err(SamlError::SignatureVerificationFailed(
            "unsupported canonicalization algorithm".into(),
        )),
    }
}

/// The single `ds:<name>` child of `parent`; zero or several is an error.
fn single_child<'a, 'input>(
    parent: Node<'a, 'input>,
    name: &str,
) -> Result<Node<'a, 'input>, SamlError> {
    let mut found = children(parent, NS_DSIG, name);
    let first = found.next().ok_or_else(|| {
        SamlError::SignatureVerificationFailed(format!("Signature is missing {}", name))
    })?;
    if found.next().is_some() {
        return Err(SamlError::SignatureVerificationFailed(format!(
            "Signature has more than one {}",
            name
        )));
    }
    Ok(first)
}

/// Base64 content of an element, ignoring embedded whitespace.
fn decode_base64_text(node: Node<'_, '_>) -> Option<Vec<u8>> {
    let text: String = text_content(node)
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    STANDARD.decode(text).ok()
}

/// Test-only signer producing genuine enveloped signatures.
#[cfg(test)]
pub(super) mod test_signer {
    use super::*;
    use rsa::PrivateKey;

    /// How the test signer shapes the signature.
    pub(crate) struct SignOptions<'a> {
        pub sha1: bool,
        pub inclusive_c14n: bool,
        pub prefix_list: Option<&'a str>,
        /// Base64 blob to embed as `ds:X509Certificate` in a `ds:KeyInfo`.
        pub key_info_certificate: Option<String>,
        /// Reference URI override (defaults to `#<element ID>`).
        pub reference_uri: Option<&'a str>,
        /// Namespace prefix for the `ds` namespace; empty for a default namespace.
        pub ds_prefix: &'a str,
    }

    impl Default for SignOptions<'_> {
        fn default() -> Self {
            Self {
                sha1: false,
                inclusive_c14n: false,
                prefix_list: None,
                key_info_certificate: None,
                reference_uri: None,
                ds_prefix: "ds",
            }
        }
    }

    /// Replaces `marker` (an XML comment placed as a direct child of the
    /// element with `ID=element_id`) with a signature over that element.
    ///
    /// Comments do not take part in canonicalization, so the digest computed
    /// on `xml` is the digest of the final document minus the signature.
    pub(crate) fn sign_document(
        xml: &str,
        marker: &str,
        element_id: &str,
        key: &PrivateKey,
        options: &SignOptions<'_>,
    ) -> String {
        assert_eq!(xml.matches(marker).count(), 1, "marker must appear once");
        let doc = Document::parse(xml).unwrap();
        let element = doc
            .descendants()
            .find(|n| n.is_element() && unqualified_attribute(*n, "ID") == Some(element_id))
            .unwrap();

        let (hash, digest_alg, sig_alg) = if options.sha1 {
            (HashAlgorithm::Sha1, ALG_SHA1, ALG_RSA_SHA1)
        } else {
            (HashAlgorithm::Sha256, ALG_SHA256, ALG_RSA_SHA256)
        };
        let prefix_list: Vec<String> = options
            .prefix_list
            .map(|l| l.split_whitespace().map(String::from).collect())
            .unwrap_or_default();
        let (method, c14n_alg) = if options.inclusive_c14n {
            (Method::inclusive(), ALG_C14N)
        } else {
            (Method::exclusive(&prefix_list), ALG_EXC_C14N)
        };

        let canonical = c14n::canonicalize(&doc, element, &method, None).unwrap();
        let digest = STANDARD.encode(hash.digest(&canonical));

        let p = if options.ds_prefix.is_empty() {
            String::new()
        } else {
            format!("{}:", options.ds_prefix)
        };
        let xmlns = if options.ds_prefix.is_empty() {
            format!(r#"xmlns="{}""#, NS_DSIG)
        } else {
            format!(r#"xmlns:{}="{}""#, options.ds_prefix, NS_DSIG)
        };
        let inclusive_ns = match (options.inclusive_c14n, options.prefix_list) {
            (false, Some(list)) => format!(
                r#"<ec:InclusiveNamespaces xmlns:ec="{}" PrefixList="{}"/>"#,
                ALG_EXC_C14N, list
            ),
            _ => String::new(),
        };
        let uri = options
            .reference_uri
            .map(String::from)
            .unwrap_or_else(|| format!("#{}", element_id));
        let key_info = options
            .key_info_certificate
            .as_deref()
            .map(|cert| {
                format!(
                    "<{p}KeyInfo><{p}X509Data><{p}X509Certificate>{cert}</{p}X509Certificate></{p}X509Data></{p}KeyInfo>"
                )
            })
            .unwrap_or_default();

        const PLACEHOLDER: &str = "SIGNATURE-VALUE-PLACEHOLDER";
        let signature = format!(
            r#"<{p}Signature {xmlns}><{p}SignedInfo><{p}CanonicalizationMethod Algorithm="{c14n_alg}">{inclusive_ns}</{p}CanonicalizationMethod><{p}SignatureMethod Algorithm="{sig_alg}"/><{p}Reference URI="{uri}"><{p}Transforms><{p}Transform Algorithm="{ALG_ENVELOPED}"/><{p}Transform Algorithm="{c14n_alg}">{inclusive_ns}</{p}Transform></{p}Transforms><{p}DigestMethod Algorithm="{digest_alg}"/><{p}DigestValue>{digest}</{p}DigestValue></{p}Reference></{p}SignedInfo><{p}SignatureValue>{PLACEHOLDER}</{p}SignatureValue>{key_info}</{p}Signature>"#
        );
        let with_signature = xml.replacen(marker, &signature, 1);

        // SignedInfo is canonicalized in place: inclusive C14N renders the
        // namespaces inherited from the Response and Assertion.
        let signed_doc = Document::parse(&with_signature).unwrap();
        let signed_info = signed_doc
            .descendants()
            .find(|n| {
                n.is_element()
                    && n.tag_name().name() == "SignedInfo"
                    && n.parent()
                        .and_then(|s| s.parent())
                        .map(|e| unqualified_attribute(e, "ID"))
                        == Some(Some(element_id))
            })
            .unwrap();
        let canonical_signed_info =
            c14n::canonicalize(&signed_doc, signed_info, &method, None).unwrap();
        let signature_value = key
            .sign(hash.pkcs1v15(), &hash.digest(&canonical_signed_info))
            .unwrap();
        with_signature.replacen(PLACEHOLDER, &STANDARD.encode(signature_value), 1)
    }
}
