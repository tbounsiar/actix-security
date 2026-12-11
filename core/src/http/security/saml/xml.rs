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

/// Maximum number of DOM nodes (elements, text, comments and PIs) in a
/// response.
const MAX_NODES: u32 = 100_000;

/// Parses `xml` with DTDs and entity expansion disabled, at most
/// [`MAX_ELEMENT_DEPTH`] levels of elements and at most `MAX_NODES` nodes.
pub(super) fn parse_document(xml: &str) -> Result<Document<'_>, SamlError> {
    // roxmltree's tokenizer recurses once per element level and c14n
    // recurses over the tree, so the depth must be bounded before parsing:
    // a deeply nested unauthenticated body would otherwise overflow the
    // stack and abort the process.
    if prescan_depth_exceeds(xml.as_bytes(), MAX_ELEMENT_DEPTH) {
        return Err(depth_error());
    }
    let options = ParsingOptions {
        allow_dtd: false,
        nodes_limit: MAX_NODES,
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

/// Whether the element nesting of `xml` goes past `limit`, judged by a
/// tag scanner that never recurses.
///
/// It follows the same constructs as the tokenizer (comments, CDATA, PIs,
/// quoted attribute values, empty-element tags) so it cannot be fooled
/// into under-counting by `>` or `/>` inside those. Anything it cannot
/// classify (`<!DOCTYPE`, unterminated constructs) is left to the parser,
/// which rejects it without descending further than the depth counted so
/// far.
fn prescan_depth_exceeds(xml: &[u8], limit: usize) -> bool {
    let mut depth = 0usize;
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
                None => return false,
            }
        } else if rest.starts_with(b"<![CDATA[") {
            match find(start + 9, b"]]>") {
                Some(end) => i = end + 3,
                None => return false,
            }
        } else if rest.starts_with(b"<?") {
            match find(start + 2, b"?>") {
                Some(end) => i = end + 2,
                None => return false,
            }
        } else if rest.starts_with(b"<!") {
            // DOCTYPE and other declarations: the parser rejects them.
            return false;
        } else if rest.starts_with(b"</") {
            depth = depth.saturating_sub(1);
            match find(start + 2, b">") {
                Some(end) => i = end + 1,
                None => return false,
            }
        } else {
            let mut j = start + 1;
            let mut quote: Option<u8> = None;
            let empty = loop {
                let Some(&b) = xml.get(j) else {
                    // Unterminated start tag: still count it, then stop.
                    return depth + 1 > limit;
                };
                match quote {
                    Some(q) if b == q => quote = None,
                    Some(_) => {}
                    None if b == b'"' || b == b'\'' => quote = Some(b),
                    None if b == b'>' => break j > start + 1 && xml[j - 1] == b'/',
                    None => {}
                }
                j += 1;
            };
            if !empty {
                depth += 1;
                if depth > limit {
                    return true;
                }
            }
            i = j + 1;
        }
    }
    false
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
            .and_then(|c| c.attribute("Value"))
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
                in_response_to: response.attribute("InResponseTo").map(String::from),
                issue_instant,
                destination: response.attribute("Destination").map(String::from),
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
    let issue_instant = node
        .attribute("IssueInstant")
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
        .and_then(|n| n.attribute("Format"))
        .map(NameIdFormat::from_urn)
        .unwrap_or_default();

    let subject_confirmations = subject
        .map(|s| {
            children(s, NS_ASSERTION, "SubjectConfirmation")
                .map(|sc| {
                    let data = child(sc, NS_ASSERTION, "SubjectConfirmationData");
                    let attr = |name: &str| data.and_then(|d| d.attribute(name)).map(String::from);
                    SubjectConfirmationData {
                        method: sc.attribute("Method").map(String::from),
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
        .and_then(|c| c.attribute("NotBefore"))
        .map(String::from);
    let not_on_or_after = conditions
        .and_then(|c| c.attribute("NotOnOrAfter"))
        .map(String::from);
    let audiences = conditions
        .map(|c| {
            children(c, NS_ASSERTION, "AudienceRestriction")
                .flat_map(|r| children(r, NS_ASSERTION, "Audience"))
                .map(|a| text_content(a).trim().to_string())
                .collect()
        })
        .unwrap_or_default();

    let authn_statement = child(node, NS_ASSERTION, "AuthnStatement");
    let session_index = authn_statement
        .and_then(|s| s.attribute("SessionIndex"))
        .map(String::from);
    let session_not_on_or_after = authn_statement
        .and_then(|s| s.attribute("SessionNotOnOrAfter"))
        .map(String::from);
    let authn_context_class = authn_statement
        .and_then(|s| child(s, NS_ASSERTION, "AuthnContext"))
        .and_then(|c| child(c, NS_ASSERTION, "AuthnContextClassRef"))
        .map(|r| text_content(r).trim().to_string());

    let mut attributes: HashMap<String, Vec<String>> = HashMap::new();
    for statement in children(node, NS_ASSERTION, "AttributeStatement") {
        for attribute in children(statement, NS_ASSERTION, "Attribute") {
            let Some(name) = attribute.attribute("Name") else {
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
        session_not_on_or_after,
        not_before,
        not_on_or_after,
        audiences,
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

fn required_attribute(node: Node<'_, '_>, name: &str, label: &str) -> Result<String, SamlError> {
    node.attribute(name)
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
        assert!(!prescan_depth_exceeds(wide.as_bytes(), 2));

        for open in [r#"<a x="/>">"#, "<a x='/>'>", "<a><!-- /> --></a><a>"] {
            let xml = nested(MAX_ELEMENT_DEPTH + 1, open);
            assert!(
                prescan_depth_exceeds(xml.as_bytes(), MAX_ELEMENT_DEPTH),
                "{open}"
            );
        }

        // Markup inside comments, CDATA and PIs is not counted.
        let hidden = format!(
            "<r><!--{0}--><![CDATA[{0}]]><?pi {0}?></r>",
            "<a>".repeat(1_000)
        );
        assert!(!prescan_depth_exceeds(hidden.as_bytes(), 2));
        assert!(parse_document(&hidden).is_ok());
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
