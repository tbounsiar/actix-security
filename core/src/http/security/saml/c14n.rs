//! XML canonicalization for XML-DSig verification.
//!
//! Implements Exclusive XML Canonicalization 1.0 (`xml-exc-c14n`, with an
//! optional `InclusiveNamespaces` prefix list) and inclusive Canonical XML
//! 1.0 (`REC-xml-c14n-20010315`), both without comments, over a `roxmltree`
//! subtree. The verifier canonicalizes the signed element (minus its
//! enveloped `ds:Signature`) and the `ds:SignedInfo` element.
//!
//! ```ignore
//! let doc = roxmltree::Document::parse(xml)?;
//! let canonical = canonicalize(&doc, doc.root_element(), &Method::exclusive(vec![]), None);
//! ```
//!
//! # Spring Security Comparison
//! OpenSAML delegates this to Apache Santuario's `Canonicalizer`; this
//! module is the equivalent of its `ALGO_ID_C14N_EXCL_OMIT_COMMENTS` and
//! `ALGO_ID_C14N_OMIT_COMMENTS` implementations.

use roxmltree::{Document, Node, NodeId, NodeType};

/// Namespace of the reserved `xml` prefix, never rendered as a declaration.
const XML_NAMESPACE: &str = "http://www.w3.org/XML/1998/namespace";

/// Canonicalization algorithm selected by a `ds:CanonicalizationMethod` or
/// `ds:Transform` element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Method {
    /// `true` for exclusive C14N, `false` for inclusive C14N 1.0.
    exclusive: bool,
    /// Prefixes from `InclusiveNamespaces/@PrefixList`, `#default` mapped to
    /// the empty prefix. Only meaningful for exclusive C14N.
    inclusive_prefixes: Vec<String>,
}

impl Method {
    /// Exclusive C14N with the given `PrefixList` entries.
    pub(super) fn exclusive(prefix_list: &[String]) -> Self {
        let inclusive_prefixes = prefix_list
            .iter()
            .map(|p| {
                if p == "#default" {
                    String::new()
                } else {
                    p.clone()
                }
            })
            .collect();
        Self {
            exclusive: true,
            inclusive_prefixes,
        }
    }

    /// Inclusive C14N 1.0.
    pub(super) fn inclusive() -> Self {
        Self {
            exclusive: false,
            inclusive_prefixes: Vec::new(),
        }
    }
}

/// Canonical form of the subtree rooted at `root`, skipping the subtree
/// rooted at `exclude` (the enveloped signature) and all comments.
pub(super) fn canonicalize(
    doc: &Document<'_>,
    root: Node<'_, '_>,
    method: &Method,
    exclude: Option<NodeId>,
) -> Vec<u8> {
    let mut out = String::new();
    let mut rendered: Vec<(String, String)> = Vec::new();
    write_node(doc, root, method, exclude, true, &mut rendered, &mut out);
    out.into_bytes()
}

fn write_node(
    doc: &Document<'_>,
    node: Node<'_, '_>,
    method: &Method,
    exclude: Option<NodeId>,
    apex: bool,
    rendered: &mut Vec<(String, String)>,
    out: &mut String,
) {
    if Some(node.id()) == exclude {
        return;
    }
    match node.node_type() {
        NodeType::Element => write_element(doc, node, method, exclude, apex, rendered, out),
        NodeType::Text => escape_text(node.text().unwrap_or_default(), out),
        NodeType::PI => {
            if let Some(pi) = node.pi() {
                out.push_str("<?");
                out.push_str(pi.target);
                if let Some(value) = pi.value {
                    out.push(' ');
                    out.push_str(value);
                }
                out.push_str("?>");
            }
        }
        NodeType::Comment | NodeType::Root => {}
    }
}

fn write_element(
    doc: &Document<'_>,
    node: Node<'_, '_>,
    method: &Method,
    exclude: Option<NodeId>,
    apex: bool,
    rendered: &mut Vec<(String, String)>,
    out: &mut String,
) {
    let qname = element_qname(doc, node);
    let (elem_prefix, _) = split_qname(qname);

    let attributes: Vec<(&str, &str, &str, &str)> = node
        .attributes()
        .map(|attr| {
            let qname = &doc.input_text()[attr.range_qname()];
            (
                attr.namespace().unwrap_or(""),
                attr.name(),
                qname,
                attr.value(),
            )
        })
        .collect();

    let mut namespaces: Vec<(String, String)> = Vec::new();
    if method.exclusive {
        let mut utilized: Vec<&str> = vec![elem_prefix];
        for (_, _, attr_qname, _) in &attributes {
            let (prefix, _) = split_qname(attr_qname);
            if !prefix.is_empty() && prefix != "xml" {
                utilized.push(prefix);
            }
        }
        utilized.extend(method.inclusive_prefixes.iter().map(String::as_str));
        utilized.sort_unstable();
        utilized.dedup();
        for prefix in utilized {
            let in_scope = if prefix.is_empty() {
                Some(node.default_namespace().unwrap_or(""))
            } else {
                node.lookup_namespace_uri(Some(prefix))
            };
            if let Some(uri) = in_scope {
                if needs_rendering(rendered, prefix, uri) {
                    namespaces.push((prefix.to_string(), uri.to_string()));
                }
            }
        }
    } else {
        for ns in node.namespaces() {
            let prefix = ns.name().unwrap_or("");
            if prefix == "xml" {
                continue;
            }
            if needs_rendering(rendered, prefix, ns.uri()) {
                namespaces.push((prefix.to_string(), ns.uri().to_string()));
            }
        }
        // A default namespace that went out of scope must be undeclared.
        if node.default_namespace().is_none() && needs_rendering(rendered, "", "") {
            namespaces.push((String::new(), String::new()));
        }
        namespaces.sort();
        namespaces.dedup();
    }

    let mut sorted_attributes = attributes.clone();
    if apex && !method.exclusive {
        // Inclusive C14N renders inherited xml:* attributes on the apex.
        for ancestor in node.ancestors().skip(1) {
            for attr in ancestor.attributes() {
                if attr.namespace() != Some(XML_NAMESPACE) {
                    continue;
                }
                let already = sorted_attributes
                    .iter()
                    .any(|(ns, name, _, _)| *ns == XML_NAMESPACE && *name == attr.name());
                if !already {
                    let qname = &doc.input_text()[attr.range_qname()];
                    sorted_attributes.push((XML_NAMESPACE, attr.name(), qname, attr.value()));
                }
            }
        }
    }
    sorted_attributes.sort_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)));

    out.push('<');
    out.push_str(qname);
    for (prefix, uri) in &namespaces {
        out.push_str(" xmlns");
        if !prefix.is_empty() {
            out.push(':');
            out.push_str(prefix);
        }
        out.push_str("=\"");
        escape_attribute(uri, out);
        out.push('"');
    }
    for (_, _, attr_qname, value) in &sorted_attributes {
        out.push(' ');
        out.push_str(attr_qname);
        out.push_str("=\"");
        escape_attribute(value, out);
        out.push('"');
    }
    out.push('>');

    let pushed = namespaces.len();
    rendered.extend(namespaces);
    for child in node.children() {
        write_node(doc, child, method, exclude, false, rendered, out);
    }
    rendered.truncate(rendered.len() - pushed);

    out.push_str("</");
    out.push_str(qname);
    out.push('>');
}

/// Whether `prefix` bound to `uri` differs from what the nearest output
/// ancestor rendered. An unrendered default namespace counts as empty.
fn needs_rendering(rendered: &[(String, String)], prefix: &str, uri: &str) -> bool {
    match rendered.iter().rev().find(|(p, _)| p == prefix) {
        Some((_, current)) => current != uri,
        None => !uri.is_empty(),
    }
}

/// The element's qualified name as written in the document.
fn element_qname<'input>(doc: &Document<'input>, node: Node<'_, 'input>) -> &'input str {
    let text = doc.input_text();
    let start = node.range().start + 1;
    let rest = &text[start..];
    let end = rest
        .find(|c: char| c.is_ascii_whitespace() || c == '/' || c == '>')
        .unwrap_or(rest.len());
    &rest[..end]
}

/// Splits `prefix:local` into its two parts; the prefix is empty when absent.
fn split_qname(qname: &str) -> (&str, &str) {
    match qname.split_once(':') {
        Some((prefix, local)) => (prefix, local),
        None => ("", qname),
    }
}

fn escape_text(text: &str, out: &mut String) {
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#xD;"),
            _ => out.push(c),
        }
    }
}

fn escape_attribute(value: &str, out: &mut String) {
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '"' => out.push_str("&quot;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            _ => out.push(c),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exc(xml: &str) -> String {
        let doc = Document::parse(xml).unwrap();
        String::from_utf8(canonicalize(
            &doc,
            doc.root_element(),
            &Method::exclusive(&[]),
            None,
        ))
        .unwrap()
    }

    fn inc(xml: &str) -> String {
        let doc = Document::parse(xml).unwrap();
        String::from_utf8(canonicalize(
            &doc,
            doc.root_element(),
            &Method::inclusive(),
            None,
        ))
        .unwrap()
    }

    #[test]
    fn attributes_are_sorted_and_normalized() {
        let xml = r#"<a   z='1'  b="2" xmlns:n="urn:n" n:a="3" >t</a >"#;
        assert_eq!(exc(xml), r#"<a xmlns:n="urn:n" b="2" z="1" n:a="3">t</a>"#);
    }

    #[test]
    fn whitespace_and_text_are_preserved_and_escaped() {
        let xml = "<a>\n  <b>x &amp; y &lt; z \"q\"</b>  <c/>\n</a>";
        assert_eq!(
            exc(xml),
            "<a>\n  <b>x &amp; y &lt; z \"q\"</b>  <c></c>\n</a>"
        );
    }

    #[test]
    fn attribute_values_are_escaped() {
        let xml = "<a x=\"&lt;&amp;&quot;&#9;&#10;&#13;\"/>";
        assert_eq!(exc(xml), "<a x=\"&lt;&amp;&quot;&#x9;&#xA;&#xD;\"></a>");
    }

    #[test]
    fn comments_are_dropped_and_cdata_is_text() {
        let xml = "<a>x<!-- c -->y<![CDATA[<z>]]></a>";
        assert_eq!(exc(xml), "<a>xy&lt;z&gt;</a>");
    }

    #[test]
    fn exclusive_renders_only_visibly_utilized_namespaces() {
        let xml = r#"<p:a xmlns:p="urn:p" xmlns:u="urn:unused" xmlns:q="urn:q"><p:b q:x="1"/><c xmlns="urn:d"/></p:a>"#;
        assert_eq!(
            exc(xml),
            r#"<p:a xmlns:p="urn:p"><p:b xmlns:q="urn:q" q:x="1"></p:b><c xmlns="urn:d"></c></p:a>"#
        );
    }

    #[test]
    fn exclusive_subtree_rerenders_namespaces_declared_on_ancestors() {
        let xml = r#"<p:a xmlns:p="urn:p" xmlns:s="urn:s"><s:b><s:c p:x="1"/></s:b></p:a>"#;
        let doc = Document::parse(xml).unwrap();
        let b = doc.root_element().first_element_child().unwrap();
        let out = canonicalize(&doc, b, &Method::exclusive(&[]), None);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            r#"<s:b xmlns:s="urn:s"><s:c xmlns:p="urn:p" p:x="1"></s:c></s:b>"#
        );
    }

    #[test]
    fn exclusive_default_namespace_is_rendered_and_undeclared() {
        let xml = r#"<a xmlns="urn:a"><b xmlns=""><c/></b><d/></a>"#;
        assert_eq!(
            exc(xml),
            r#"<a xmlns="urn:a"><b xmlns=""><c></c></b><d></d></a>"#
        );
    }

    #[test]
    fn exclusive_inclusive_namespaces_prefix_list() {
        let xml =
            r#"<a xmlns:xs="urn:xs" xmlns:u="urn:u"><b xmlns:xs="urn:xs" t="xs:string"/></a>"#;
        let doc = Document::parse(xml).unwrap();
        let method = Method::exclusive(&["xs".to_string(), "missing".to_string()]);
        let out = String::from_utf8(canonicalize(&doc, doc.root_element(), &method, None)).unwrap();
        assert_eq!(out, r#"<a xmlns:xs="urn:xs"><b t="xs:string"></b></a>"#);

        let method = Method::exclusive(&["#default".to_string()]);
        let doc = Document::parse(r#"<p:a xmlns:p="urn:p" xmlns="urn:d"><p:b/></p:a>"#).unwrap();
        let out = String::from_utf8(canonicalize(&doc, doc.root_element(), &method, None)).unwrap();
        assert_eq!(
            out,
            r#"<p:a xmlns="urn:d" xmlns:p="urn:p"><p:b></p:b></p:a>"#
        );
    }

    #[test]
    fn inclusive_renders_all_in_scope_namespaces_once() {
        let xml = r#"<p:a xmlns:p="urn:p" xmlns:u="urn:u"><p:b xmlns:p="urn:p"><c xmlns:z="urn:z"/></p:b></p:a>"#;
        assert_eq!(
            inc(xml),
            r#"<p:a xmlns:p="urn:p" xmlns:u="urn:u"><p:b><c xmlns:z="urn:z"></c></p:b></p:a>"#
        );
    }

    #[test]
    fn inclusive_subtree_inherits_namespaces_and_xml_attributes() {
        let xml = r#"<a xmlns:p="urn:p" xml:lang="en"><b xml:space="preserve"><p:c/></b></a>"#;
        let doc = Document::parse(xml).unwrap();
        let b = doc.root_element().first_element_child().unwrap();
        let out = canonicalize(&doc, b, &Method::inclusive(), None);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            r#"<b xmlns:p="urn:p" xml:lang="en" xml:space="preserve"><p:c></p:c></b>"#
        );
    }

    #[test]
    fn excluded_subtree_is_skipped() {
        let xml = "<a><sig>drop</sig><b/></a>";
        let doc = Document::parse(xml).unwrap();
        let sig = doc.root_element().first_element_child().unwrap().id();
        let out = canonicalize(&doc, doc.root_element(), &Method::exclusive(&[]), Some(sig));
        assert_eq!(String::from_utf8(out).unwrap(), "<a><b></b></a>");
    }

    #[test]
    fn processing_instructions_are_rendered() {
        assert_eq!(exc("<a><?pi data?><?x?></a>"), "<a><?pi data?><?x?></a>");
    }

    #[test]
    fn carriage_returns_in_text_are_normalized_by_the_parser() {
        assert_eq!(exc("<a>x\r\ny</a>"), "<a>x\ny</a>");
    }
}
