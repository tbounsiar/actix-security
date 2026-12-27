//! Namespace-aware parsing of `samlp:Response` documents.
//!
//! Elements are matched by namespace URI and local name, never by prefix,
//! so Okta (`saml2p:`/`saml2:`), ADFS (`samlp:`/`saml:`) and default
//! namespace layouts all parse the same way. The parser keeps the DOM nodes
//! of the response, the assertion and their `ds:Signature` children so the
//! verifier can bind each signature to the exact element that is consumed.
//!
//! ```ignore
//! let doc = parse_document(xml)?;
//! let parsed = ParsedResponse::from_document(&doc)?;
//! ```
//!
//! # Spring Security Comparison
//! Replaces the OpenSAML unmarshaller used by
//! `OpenSaml4AuthenticationProvider` to turn the posted XML into
//! `Response` and `Assertion` objects.

use std::collections::HashMap;

use roxmltree::{Document, Node, ParsingOptions};

use super::{
    NameIdFormat, SamlAssertion, SamlError, SamlResponse, SamlStatusCode, SubjectConfirmationData,
};

/// `urn:oasis:names:tc:SAML:2.0:protocol`
pub(super) const NS_PROTOCOL: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
/// `urn:oasis:names:tc:SAML:2.0:assertion`
pub(super) const NS_ASSERTION: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
/// `http://www.w3.org/2000/09/xmldsig#`
pub(super) const NS_DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";

/// Maximum element nesting depth accepted in a response. Real responses
/// stay below 15.
pub(super) const MAX_ELEMENT_DEPTH: usize = 64;

/// Maximum number of namespace declarations in scope on an element: its own
/// and those of its ancestors, a prefix declared again counting again. Real
/// responses stay below 20.
const MAX_NAMESPACES_IN_SCOPE: usize = 64;

/// Maximum number of attributes on one element, namespace declarations
/// included. Real responses stay below 20.
const MAX_ATTRIBUTES_PER_ELEMENT: usize = 64;

/// Maximum length in bytes of a namespace URI. Real ones stay below 100.
const MAX_NAMESPACE_URI_LENGTH: usize = 512;

/// Maximum length in bytes of a declared namespace prefix. Real ones stay
/// below 10.
const MAX_NAMESPACE_PREFIX_LENGTH: usize = 64;

/// Namespace bookkeeping accepted per byte of input. An element that
/// declares a namespace is charged the square of the declarations in scope,
/// the number of comparisons the canonicalizer may spend on it. Real
/// responses stay below 1 per byte.
const NAMESPACE_WORK_PER_BYTE: usize = 32;

/// Maximum number of DOM nodes (elements, text, comments and PIs) in a
/// response.
const MAX_NODES: u32 = 100_000;

/// Parses `xml` with DTDs and entity expansion disabled, at most `MAX_NODES`
/// nodes and the structural limits of this module.
pub(super) fn parse_document(xml: &str) -> Result<Document<'_>, SamlError> {
    // The limits are checked on the raw text because the parser is the
    // first thing to protect: it compares each attribute of an element
    // with the previous ones and copies the namespaces in scope into every
    // element that declares one, so its work is not linear in the size of
    // a body that anyone can send, long before a signature is looked at.
    // The canonicalizer relies on the limits too, and recurses once per
    // element level.
    prescan(xml.as_bytes(), MAX_ELEMENT_DEPTH)?;
    let options = ParsingOptions {
        allow_dtd: false,
        nodes_limit: MAX_NODES,
        entity_resolver: None,
    };
    let doc = Document::parse_with_options(xml, options)
        .map_err(|_| SamlError::XmlParsingError("response is not well-formed XML".into()))?;
    if max_element_depth(&doc) > MAX_ELEMENT_DEPTH {
        return Err(depth_error());
    }
    Ok(doc)
}

fn depth_error() -> SamlError {
    SamlError::XmlParsingError("response nests elements too deeply".into())
}

fn namespace_error() -> SamlError {
    SamlError::XmlParsingError("response declares too many XML namespaces".into())
}

/// Checks the structural limits of this module on the raw text, with a tag
/// scanner that never recurses: nesting no deeper than `max_depth`, and the
/// namespace and attribute limits.
///
/// It follows the same constructs as the tokenizer (comments, CDATA, PIs,
/// quoted attribute values, empty-element tags) so it cannot be fooled
/// into under-counting by `>` or `/>` inside those. Anything it cannot
/// classify (`<!DOCTYPE`, unterminated constructs) is left to the parser,
/// which stops there, on a document checked up to that point.
///
/// Attributes are counted by their `=` and namespace declarations by the
/// `xmlns` they start with, outside quoted values, and a declared prefix
/// is measured from there to the end of the name. A name that merely
/// contains `xmlns` is counted as a declaration too: counting too many
/// only rejects a document no IdP produces, counting too few would let the
/// work through.
fn prescan(xml: &[u8], max_depth: usize) -> Result<(), SamlError> {
    let namespace_budget = xml.len().saturating_mul(NAMESPACE_WORK_PER_BYTE);
    let mut namespace_work = 0usize;
    // Namespace declarations in scope for each open element.
    let mut scopes: Vec<usize> = Vec::new();
    let mut i = 0usize;
    let find = |from: usize, needle: &[u8]| -> Option<usize> {
        xml.get(from..)?
            .windows(needle.len())
            .position(|w| w == needle)
            .map(|p| from + p)
    };
    while let Some(offset) = xml
        .get(i..)
        .and_then(|rest| rest.iter().position(|&b| b == b'<'))
    {
        let start = i + offset;
        let rest = &xml[start..];
        if rest.starts_with(b"<!--") {
            match find(start + 4, b"-->") {
                Some(end) => i = end + 3,
                None => return Ok(()),
            }
        } else if rest.starts_with(b"<![CDATA[") {
            match find(start + 9, b"]]>") {
                Some(end) => i = end + 3,
                None => return Ok(()),
            }
        } else if rest.starts_with(b"<?") {
            match find(start + 2, b"?>") {
                Some(end) => i = end + 2,
                None => return Ok(()),
            }
        } else if rest.starts_with(b"<!") {
            // DOCTYPE and other declarations: the parser rejects them.
            return Ok(());
        } else if rest.starts_with(b"</") {
            scopes.pop();
            match find(start + 2, b">") {
                Some(end) => i = end + 1,
                None => return Ok(()),
            }
        } else {
            let inherited = scopes.last().copied().unwrap_or(0);
            let mut declarations = 0usize;
            let mut attributes = 0usize;
            // Start of the quoted value being read, and whether it is the
            // value of a namespace declaration.
            let mut quote: Option<(u8, usize)> = None;
            let mut value_is_namespace = false;
            let mut j = start + 1;
            let empty = loop {
                let Some(&b) = xml.get(j) else {
                    // Unterminated start tag: still count it, then stop.
                    if scopes.len() >= max_depth {
                        return Err(depth_error());
                    }
                    return Ok(());
                };
                match quote {
                    Some((q, value_start)) if b == q => {
                        if value_is_namespace && j - value_start > MAX_NAMESPACE_URI_LENGTH {
                            return Err(SamlError::XmlParsingError(
                                "response declares an XML namespace with an oversized URI".into(),
                            ));
                        }
                        value_is_namespace = false;
                        quote = None;
                    }
                    Some(_) => {}
                    None => match b {
                        b'"' | b'\'' => quote = Some((b, j + 1)),
                        b'>' => break j > start + 1 && xml[j - 1] == b'/',
                        b'=' => {
                            attributes += 1;
                            if attributes > MAX_ATTRIBUTES_PER_ELEMENT {
                                return Err(SamlError::XmlParsingError(
                                    "response has an element with too many attributes".into(),
                                ));
                            }
                        }
                        b'x' if xml[j..].starts_with(b"xmlns") => {
                            declarations += 1;
                            value_is_namespace = true;
                            if inherited + declarations > MAX_NAMESPACES_IN_SCOPE {
                                return Err(namespace_error());
                            }
                            // A prefix is written once and then compared
                            // with the others in scope on every element
                            // below, so its length multiplies that work.
                            let longest = "xmlns:".len() + MAX_NAMESPACE_PREFIX_LENGTH;
                            let name = &xml[j..];
                            if name.len() > longest && !name[..=longest].iter().any(ends_name) {
                                return Err(SamlError::XmlParsingError(
                                    "response declares an XML namespace with an oversized prefix"
                                        .into(),
                                ));
                            }
                        }
                        _ => {}
                    },
                }
                j += 1;
            };
            let scope = inherited + declarations;
            if declarations > 0 {
                namespace_work = namespace_work.saturating_add(scope * scope);
                if namespace_work > namespace_budget {
                    return Err(namespace_error());
                }
            }
            if !empty {
                if scopes.len() >= max_depth {
                    return Err(depth_error());
                }
                scopes.push(scope);
            }
            i = j + 1;
        }
    }
    Ok(())
}

/// Whether `byte` cannot be part of an attribute name.
fn ends_name(byte: &u8) -> bool {
    matches!(byte, b'=' | b'>' | b'/' | b'"' | b'\'') || byte.is_ascii_whitespace()
}

/// Deepest element nesting in `doc` (the root element is depth 1),
/// computed without recursion.
fn max_element_depth(doc: &Document<'_>) -> usize {
    doc.descendants()
        .filter(|n| n.is_element())
        .map(|n| n.ancestors().filter(|a| a.is_element()).count())
        .max()
        .unwrap_or(0)
}

/// The response document with the nodes signature verification binds to.
pub(super) struct ParsedResponse<'a, 'input> {
    /// The `samlp:Response` root element.
    pub response: Node<'a, 'input>,
    /// `ds:Signature` directly under the response, if any.
    pub response_signature: Option<Node<'a, 'input>>,
    /// The single `saml:Assertion` directly under the response, if any.
    pub assertion: Option<Node<'a, 'input>>,
    /// `ds:Signature` directly under the assertion, if any.
    pub assertion_signature: Option<Node<'a, 'input>>,
    /// The extracted values.
    pub data: SamlResponse,
}

impl<'a, 'input> ParsedResponse<'a, 'input> {
    /// Extracts the response, enforcing the structural rules that make
    /// signature binding sound: the root is a `samlp:Response`, at most one
    /// `saml:Assertion` exists and it is a direct child of the root, no
    /// `EncryptedAssertion` is present, and each of the response and the
    /// assertion carries at most one `ds:Signature`.
    pub(super) fn from_document(doc: &'a Document<'input>) -> Result<Self, SamlError> {
        let response = doc.root_element();
        if !is(response, NS_PROTOCOL, "Response") {
            return Err(SamlError::XmlParsingError(
                "root element is not a samlp:Response".into(),
            ));
        }

        let mut assertion = None;
        for node in doc.descendants().filter(|n| n.is_element()) {
            if is(node, NS_ASSERTION, "EncryptedAssertion") {
                return Err(SamlError::DecryptionFailed(
                    "EncryptedAssertion is not supported".into(),
                ));
            }
            if is(node, NS_ASSERTION, "Assertion") {
                if node.parent() != Some(response) {
                    return Err(SamlError::InvalidResponse(
                        "Assertion is not a direct child of the Response".into(),
                    ));
                }
                if assertion.replace(node).is_some() {
                    return Err(SamlError::InvalidResponse(
                        "Response contains more than one Assertion".into(),
                    ));
                }
            }
        }

        let response_signature = single_signature(response)?;
        let assertion_signature = match assertion {
            Some(node) => single_signature(node)?,
            None => None,
        };

        let id = required_attribute(response, "ID", "Response ID")?;
        let issue_instant = required_attribute(response, "IssueInstant", "IssueInstant")?;
        let issuer = child(response, NS_ASSERTION, "Issuer")
            .map(|n| text_content(n).trim().to_string())
            .ok_or_else(|| SamlError::XmlParsingError("Missing Issuer".into()))?;

        let status = child(response, NS_PROTOCOL, "Status");
        let status_code = status
            .and_then(|s| child(s, NS_PROTOCOL, "StatusCode"))
            .and_then(|c| unqualified_attribute(c, "Value"))
            .map(SamlStatusCode::from_urn)
            .unwrap_or(SamlStatusCode::Unknown(String::new()));
        let status_message = status
            .and_then(|s| child(s, NS_PROTOCOL, "StatusMessage"))
            .map(|m| text_content(m).trim().to_string());

        let assertions = match assertion {
            Some(node) => vec![parse_assertion(node)?],
            None => Vec::new(),
        };

        Ok(Self {
            response,
            response_signature,
            assertion,
            assertion_signature,
            data: SamlResponse {
                id,
                in_response_to: unqualified_attribute(response, "InResponseTo").map(String::from),
                issue_instant,
                destination: unqualified_attribute(response, "Destination").map(String::from),
                issuer,
                status_code,
                status_message,
                assertions,
            },
        })
    }
}

fn parse_assertion(node: Node<'_, '_>) -> Result<SamlAssertion, SamlError> {
    let id = required_attribute(node, "ID", "Assertion ID")?;
    let issue_instant = unqualified_attribute(node, "IssueInstant")
        .unwrap_or_default()
        .to_string();
    let issuer = child(node, NS_ASSERTION, "Issuer")
        .map(|n| text_content(n).trim().to_string())
        .unwrap_or_default();

    let subject = child(node, NS_ASSERTION, "Subject");
    let name_id_node = subject.and_then(|s| child(s, NS_ASSERTION, "NameID"));
    let name_id = match name_id_node {
        Some(n) if n.children().any(|c| c.is_element()) => {
            return Err(SamlError::XmlParsingError(
                "NameID must not contain child elements".into(),
            ));
        }
        Some(n) => text_content(n).trim().to_string(),
        None => String::new(),
    };
    if name_id.is_empty() {
        return Err(SamlError::XmlParsingError("Missing Subject/NameID".into()));
    }
    let name_id_format = name_id_node
        .and_then(|n| unqualified_attribute(n, "Format"))
        .map(NameIdFormat::from_urn)
        .unwrap_or_default();

    let subject_confirmations = subject
        .map(|s| {
            children(s, NS_ASSERTION, "SubjectConfirmation")
                .map(|sc| {
                    let data = child(sc, NS_ASSERTION, "SubjectConfirmationData");
                    let attr = |name: &str| {
                        data.and_then(|d| unqualified_attribute(d, name))
                            .map(String::from)
                    };
                    SubjectConfirmationData {
                        method: unqualified_attribute(sc, "Method").map(String::from),
                        recipient: attr("Recipient"),
                        not_before: attr("NotBefore"),
                        not_on_or_after: attr("NotOnOrAfter"),
                        in_response_to: attr("InResponseTo"),
                    }
                })
                .collect()
        })
        .unwrap_or_default();

    let conditions = child(node, NS_ASSERTION, "Conditions");
    let not_before = conditions
        .and_then(|c| unqualified_attribute(c, "NotBefore"))
        .map(String::from);
    let not_on_or_after = conditions
        .and_then(|c| unqualified_attribute(c, "NotOnOrAfter"))
        .map(String::from);
    let audience_restrictions = conditions
        .map(|c| {
            children(c, NS_ASSERTION, "AudienceRestriction")
                .map(|restriction| {
                    children(restriction, NS_ASSERTION, "Audience")
                        .map(|a| text_content(a).trim().to_string())
                        .collect()
                })
                .collect()
        })
        .unwrap_or_default();

    let authn_statement = child(node, NS_ASSERTION, "AuthnStatement");
    let session_index = authn_statement
        .and_then(|s| unqualified_attribute(s, "SessionIndex"))
        .map(String::from);
    let authn_instant = authn_statement
        .and_then(|s| unqualified_attribute(s, "AuthnInstant"))
        .map(String::from);
    let session_not_on_or_after = authn_statement
        .and_then(|s| unqualified_attribute(s, "SessionNotOnOrAfter"))
        .map(String::from);
    let authn_context_class = authn_statement
        .and_then(|s| child(s, NS_ASSERTION, "AuthnContext"))
        .and_then(|c| child(c, NS_ASSERTION, "AuthnContextClassRef"))
        .map(|r| text_content(r).trim().to_string());

    let mut attributes: HashMap<String, Vec<String>> = HashMap::new();
    for statement in children(node, NS_ASSERTION, "AttributeStatement") {
        for attribute in children(statement, NS_ASSERTION, "Attribute") {
            let Some(name) = unqualified_attribute(attribute, "Name") else {
                continue;
            };
            let values: Vec<String> = children(attribute, NS_ASSERTION, "AttributeValue")
                .map(|v| text_content(v).trim().to_string())
                .collect();
            if !values.is_empty() {
                attributes
                    .entry(name.to_string())
                    .or_default()
                    .extend(values);
            }
        }
    }

    Ok(SamlAssertion {
        id,
        issue_instant,
        issuer,
        name_id,
        name_id_format,
        subject_confirmations,
        session_index,
        authn_instant,
        session_not_on_or_after,
        not_before,
        not_on_or_after,
        audience_restrictions,
        authn_context_class,
        attributes,
    })
}

/// The single `ds:Signature` child of `node`, if any; two is an error.
fn single_signature<'a, 'input>(
    node: Node<'a, 'input>,
) -> Result<Option<Node<'a, 'input>>, SamlError> {
    let mut signatures = children(node, NS_DSIG, "Signature");
    let first = signatures.next();
    if signatures.next().is_some() {
        return Err(SamlError::SignatureVerificationFailed(
            "element carries more than one Signature".into(),
        ));
    }
    Ok(first)
}

/// Value of the attribute `name` of `node` that is in no namespace.
///
/// The attributes of SAML and XML-DSig are unqualified. `Node::attribute`
/// given a bare name matches on the local name alone, so it would read
/// `x:Destination` as `Destination`.
pub(super) fn unqualified_attribute<'a>(node: Node<'a, '_>, name: &str) -> Option<&'a str> {
    node.attributes()
        .find(|attribute| attribute.namespace().is_none() && attribute.name() == name)
        .map(|attribute| attribute.value())
}

fn required_attribute(node: Node<'_, '_>, name: &str, label: &str) -> Result<String, SamlError> {
    unqualified_attribute(node, name)
        .filter(|v| !v.is_empty())
        .map(String::from)
        .ok_or_else(|| SamlError::XmlParsingError(format!("Missing {}", label)))
}

/// Whether `node` is the element `{namespace}local`.
pub(super) fn is(node: Node<'_, '_>, namespace: &str, local: &str) -> bool {
    node.is_element()
        && node.tag_name().name() == local
        && node.tag_name().namespace() == Some(namespace)
}

/// First direct child element `{namespace}local` of `node`.
pub(super) fn child<'a, 'input>(
    node: Node<'a, 'input>,
    namespace: &str,
    local: &str,
) -> Option<Node<'a, 'input>> {
    children(node, namespace, local).next()
}

/// Direct child elements `{namespace}local` of `node`, in document order.
pub(super) fn children<'a, 'input, 'n>(
    node: Node<'a, 'input>,
    namespace: &'n str,
    local: &'n str,
) -> impl Iterator<Item = Node<'a, 'input>> + 'n
where
    'a: 'n,
    'input: 'n,
{
    node.children().filter(move |c| is(*c, namespace, local))
}

/// Concatenation of all descendant text, comments ignored.
pub(super) fn text_content(node: Node<'_, '_>) -> String {
    node.descendants()
        .filter(|n| n.is_text())
        .filter_map(|n| n.text())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nested(depth: usize, open: &str) -> String {
        format!(
            r#"<r xmlns="urn:x">{}{}</r>"#,
            open.repeat(depth - 1),
            "</a>".repeat(depth - 1)
        )
    }

    #[test]
    fn test_depth_limit_boundary() {
        assert!(parse_document(&nested(MAX_ELEMENT_DEPTH, "<a>")).is_ok());
        assert!(matches!(
            parse_document(&nested(MAX_ELEMENT_DEPTH + 1, "<a>")),
            Err(SamlError::XmlParsingError(_))
        ));
    }

    #[test]
    fn test_prescan_follows_quotes_comments_cdata_and_empty_tags() {
        // Empty-element tags and closed siblings do not add depth.
        let wide = format!(r#"<r>{}</r>"#, "<a/><b></b>".repeat(10_000));
        assert!(prescan(wide.as_bytes(), 2).is_ok());

        for open in [r#"<a x="/>">"#, "<a x='/>'>", "<a><!-- /> --></a><a>"] {
            let xml = nested(MAX_ELEMENT_DEPTH + 1, open);
            assert!(
                prescan(xml.as_bytes(), MAX_ELEMENT_DEPTH).is_err(),
                "{open}"
            );
        }

        // Markup inside comments, CDATA and PIs is not counted.
        let hidden = format!(
            "<r><!--{0}--><![CDATA[{0}]]><?pi {0}?></r>",
            "<a>".repeat(1_000)
        );
        assert!(prescan(hidden.as_bytes(), 2).is_ok());
        assert!(parse_document(&hidden).is_ok());
    }

    /// `<r>` declaring `count` namespaces around `children`.
    fn scoped(count: usize, children: &str) -> String {
        let declarations: String = (0..count)
            .map(|i| format!(r#" xmlns:n{i}="urn:n{i}""#))
            .collect();
        format!("<r{declarations}>{children}</r>")
    }

    fn rejected(xml: &str, reason: &str) -> bool {
        matches!(
            parse_document(xml),
            Err(SamlError::XmlParsingError(message)) if message.contains(reason)
        )
    }

    #[test]
    fn namespaces_in_scope_are_limited() {
        assert!(parse_document(&scoped(MAX_NAMESPACES_IN_SCOPE, "<a/>")).is_ok());
        assert!(rejected(
            &scoped(MAX_NAMESPACES_IN_SCOPE + 1, "<a/>"),
            "too many XML namespaces"
        ));

        // Declarations add up along the ancestors, not across siblings.
        let nested = r#"<a xmlns:x="urn:x"><b xmlns:y="urn:y"/></a>"#;
        assert!(parse_document(&scoped(MAX_NAMESPACES_IN_SCOPE - 2, nested)).is_ok());
        assert!(rejected(
            &scoped(MAX_NAMESPACES_IN_SCOPE - 1, nested),
            "too many XML namespaces"
        ));
        let siblings = r#"<a xmlns:x="urn:x"/><b xmlns:y="urn:y"/>"#;
        assert!(parse_document(&scoped(MAX_NAMESPACES_IN_SCOPE - 1, siblings)).is_ok());

        // The parser reads the declarations of a tag before it finds out
        // that the tag never ends.
        let unterminated = scoped(MAX_NAMESPACES_IN_SCOPE + 1, "");
        let unterminated = unterminated.split('>').next().unwrap();
        assert!(rejected(unterminated, "too many XML namespaces"));
    }

    #[test]
    fn namespace_work_is_bounded_by_the_input_size() {
        // Every child gets a copy of the 63 namespaces of the root, which
        // canonicalization then compares with each other: 64 x 64 steps
        // for 16 bytes.
        let copying = r#"<a xmlns:x="u"/>"#.repeat(2_000);
        assert!(rejected(
            &scoped(MAX_NAMESPACES_IN_SCOPE - 1, &copying),
            "too many XML namespaces"
        ));
        // The same children cost nothing when they declare nothing.
        let plain = "<a/>".repeat(2_000);
        assert!(parse_document(&scoped(MAX_NAMESPACES_IN_SCOPE - 1, &plain)).is_ok());

        // What IdPs send: many values that each declare `xs` and `xsi`
        // under a handful of namespaces.
        let value = concat!(
            r#"<v xmlns:xs="http://www.w3.org/2001/XMLSchema" "#,
            r#"xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" "#,
            r#"xsi:type="xs:string">group</v>"#
        );
        assert!(parse_document(&scoped(8, &value.repeat(2_000))).is_ok());
    }

    #[test]
    fn attributes_per_element_are_limited() {
        let element = |count: usize| {
            let attributes: String = (0..count).map(|i| format!(r#" a{i}="""#)).collect();
            format!("<r{attributes}/>")
        };
        assert!(parse_document(&element(MAX_ATTRIBUTES_PER_ELEMENT)).is_ok());
        assert!(rejected(
            &element(MAX_ATTRIBUTES_PER_ELEMENT + 1),
            "too many attributes"
        ));
    }

    #[test]
    fn namespace_uris_are_limited_in_length() {
        let uri = "u".repeat(MAX_NAMESPACE_URI_LENGTH);
        assert!(parse_document(&format!(r#"<r xmlns:p="{uri}"/>"#)).is_ok());
        assert!(rejected(
            &format!(r#"<r xmlns:p="{uri}u"/>"#),
            "oversized URI"
        ));
        assert!(rejected(&format!("<r xmlns='{uri}u'/>"), "oversized URI"));

        // The limit is on namespace URIs, not on other attribute values.
        let long = "v".repeat(100 * MAX_NAMESPACE_URI_LENGTH);
        assert!(parse_document(&format!(r#"<r xmlns:p="urn:p" a="{long}"/>"#)).is_ok());
    }

    #[test]
    fn namespace_prefixes_are_limited_in_length() {
        let prefix = "p".repeat(MAX_NAMESPACE_PREFIX_LENGTH);
        assert!(parse_document(&format!(r#"<r xmlns:{prefix}="urn:p"/>"#)).is_ok());
        assert!(parse_document(&format!(r#"<r xmlns:{prefix} = "urn:p"/>"#)).is_ok());
        assert!(rejected(
            &format!(r#"<r xmlns:{prefix}p="urn:p"/>"#),
            "oversized prefix"
        ));
        assert!(rejected(
            &format!(r#"<r><c xmlns:{prefix}p = 'urn:p'/></r>"#),
            "oversized prefix"
        ));

        // The limit is in bytes.
        let two_bytes_each = "\u{e9}".repeat(MAX_NAMESPACE_PREFIX_LENGTH / 2);
        assert!(parse_document(&format!(r#"<r xmlns:{two_bytes_each}="urn:p"/>"#)).is_ok());
        assert!(rejected(
            &format!(r#"<r xmlns:{two_bytes_each}p="urn:p"/>"#),
            "oversized prefix"
        ));

        // It is on declared prefixes, not on other names or on values.
        let long = "n".repeat(100 * MAX_NAMESPACE_PREFIX_LENGTH);
        assert!(parse_document(&format!(r#"<{long} {long}="{long}" xmlns="urn:d"/>"#)).is_ok());
    }

    #[test]
    fn truncated_documents_are_rejected() {
        // `prescan` stops at the first construct that is not terminated and
        // leaves the rejection to the parser.
        let xml = concat!(
            r#"<?xml version="1.0"?><!-- c --><?pi x?>"#,
            r#"<r a="1" xmlns:p="urn:p"><![CDATA[x]]><p:c b='2'/>text<!-- c --><d></d></r>"#
        );
        assert!(parse_document(xml).is_ok());
        for cut in 0..xml.len() {
            assert!(
                parse_document(&xml[..cut]).is_err(),
                "accepted when cut at {cut}: {}",
                &xml[..cut]
            );
        }
    }

    #[test]
    fn repeated_namespace_declarations_are_rejected() {
        // The canonical form is written from the namespace scope the parser
        // keeps. Before roxmltree 0.21.3 a second `xmlns` on one element was
        // accepted: the element took the first URI and its scope kept both,
        // so inclusive C14N wrote the two declarations, in the same order
        // whichever came first in the document.
        for xml in [
            r#"<r xmlns="urn:a" xmlns="urn:b"/>"#,
            r#"<r xmlns="urn:a" xmlns="urn:a"/>"#,
            r#"<r xmlns:p="urn:a" xmlns:p="urn:b"/>"#,
            r#"<r xmlns="urn:a"><e xmlns="urn:a" xmlns="urn:b"><c/></e></r>"#,
        ] {
            assert!(parse_document(xml).is_err(), "{xml}");
        }
    }

    #[test]
    fn document_type_declarations_are_rejected() {
        for xml in [
            "<!DOCTYPE r><r/>",
            "<!DOCTYPE r [<!ENTITY e 'x'>]><r>&e;</r>",
            "<r><!DOCTYPE r></r>",
            "<r><!ELEMENT r ANY></r>",
            "<r/><!DOCTYPE r>",
        ] {
            assert!(parse_document(xml).is_err(), "{xml}");
        }
    }

    #[test]
    fn quoted_values_and_text_are_not_counted_as_markup() {
        let noise = " xmlns:a='b' c='d'".repeat(1_000);
        let xml = format!(r#"<r a="{noise}">{noise}<![CDATA[<x{noise}>]]></r>"#);
        assert!(parse_document(&xml).is_ok());
    }

    #[test]
    fn attributes_are_read_only_when_unqualified() {
        let xml = r#"<r xmlns:x="urn:x" x:ID="qualified" ID="plain" x:Only="qualified"/>"#;
        let doc = Document::parse(xml).unwrap();
        let root = doc.root_element();
        assert_eq!(unqualified_attribute(root, "ID"), Some("plain"));
        assert_eq!(unqualified_attribute(root, "Only"), None);
        assert_eq!(unqualified_attribute(root, "Missing"), None);
    }

    #[test]
    fn test_node_limit() {
        let wide = format!("<r>{}</r>", "<a/>".repeat(MAX_NODES as usize));
        assert!(matches!(
            parse_document(&wide),
            Err(SamlError::XmlParsingError(_))
        ));
    }
}
