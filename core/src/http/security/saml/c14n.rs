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
//! let canonical = canonicalize(&doc, doc.root_element(), &Method::exclusive(&[]), None)?;
//! ```
//!
//! # Spring Security Comparison
//! OpenSAML delegates this to Apache Santuario's `Canonicalizer`; this
//! module is the equivalent of its `ALGO_ID_C14N_EXCL_OMIT_COMMENTS` and
//! `ALGO_ID_C14N_OMIT_COMMENTS` implementations.

use roxmltree::{Attribute, Document, Node, NodeId, NodeType};

/// Namespace of the reserved `xml` prefix, never rendered as a declaration.
const XML_NAMESPACE: &str = "http://www.w3.org/XML/1998/namespace";

/// How many times the size of the document a canonical form may reach.
///
/// Exclusive C14N writes a namespace declaration on every element that uses
/// a prefix its parent did not render, so a document made of such elements
/// grows by one declaration per element. Real responses stay below 2.
const MAX_EXPANSION: usize = 16;

/// The canonical form went past [`MAX_EXPANSION`] times the document.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct TooLarge;

/// Canonical text under construction.
struct Output {
    text: String,
    limit: usize,
}

impl Output {
    fn check(&self) -> Result<(), TooLarge> {
        if self.text.len() > self.limit {
            return Err(TooLarge);
        }
        Ok(())
    }
}

/// Canonicalization algorithm selected by a `ds:CanonicalizationMethod` or
/// `ds:Transform` element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Method {
    /// `true` for exclusive C14N, `false` for inclusive C14N 1.0.
    exclusive: bool,
    /// Prefixes from `InclusiveNamespaces/@PrefixList`, `#default` mapped to
    /// the empty prefix, sorted and without duplicates. Only meaningful for
    /// exclusive C14N.
    inclusive_prefixes: Vec<String>,
}

impl Method {
    /// Exclusive C14N with the given `PrefixList` entries.
    pub(super) fn exclusive(prefix_list: &[String]) -> Self {
        let mut inclusive_prefixes: Vec<String> = prefix_list
            .iter()
            .map(|p| {
                if p == "#default" {
                    String::new()
                } else {
                    p.clone()
                }
            })
            .collect();
        inclusive_prefixes.sort_unstable();
        inclusive_prefixes.dedup();
        Self {
            exclusive: true,
            inclusive_prefixes,
        }
    }

    /// Whether `prefix` is in the `PrefixList`.
    fn lists(&self, prefix: &str) -> bool {
        self.inclusive_prefixes
            .binary_search_by(|listed| listed.as_str().cmp(prefix))
            .is_ok()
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
///
/// The work is linear in the size of the document as long as the document
/// went through [`parse_document`](super::xml::parse_document), whose
/// limits on namespaces and attributes this function relies on.
pub(super) fn canonicalize(
    doc: &Document<'_>,
    root: Node<'_, '_>,
    method: &Method,
    exclude: Option<NodeId>,
) -> Result<Vec<u8>, TooLarge> {
    let mut out = Output {
        text: String::new(),
        limit: doc.input_text().len().saturating_mul(MAX_EXPANSION),
    };
    let mut rendered: Vec<(String, String)> = Vec::new();
    write_node(doc, root, method, exclude, true, &mut rendered, &mut out)?;
    Ok(out.text.into_bytes())
}

fn write_node(
    doc: &Document<'_>,
    node: Node<'_, '_>,
    method: &Method,
    exclude: Option<NodeId>,
    apex: bool,
    rendered: &mut Vec<(String, String)>,
    out: &mut Output,
) -> Result<(), TooLarge> {
    if Some(node.id()) == exclude {
        return Ok(());
    }
    match node.node_type() {
        NodeType::Element => write_element(doc, node, method, exclude, apex, rendered, out)?,
        NodeType::Text => escape_text(node.text().unwrap_or_default(), &mut out.text),
        NodeType::PI => {
            if let Some(pi) = node.pi() {
                out.text.push_str("<?");
                out.text.push_str(pi.target);
                if let Some(value) = pi.value {
                    out.text.push(' ');
                    out.text.push_str(value);
                }
                out.text.push_str("?>");
            }
        }
        NodeType::Comment | NodeType::Root => {}
    }
    out.check()
}

/// Whether `node` has exactly the namespaces of its parent element in scope,
/// which is the case of every element that declares none.
fn has_parent_scope(node: Node<'_, '_>) -> bool {
    let Some(parent) = node.parent_element() else {
        return false;
    };
    let (own, inherited) = (node.namespaces(), parent.namespaces());
    own.len() == inherited.len() && own.zip(inherited).all(|(a, b)| std::ptr::eq(a, b))
}

fn write_element(
    doc: &Document<'_>,
    node: Node<'_, '_>,
    method: &Method,
    exclude: Option<NodeId>,
    apex: bool,
    rendered: &mut Vec<(String, String)>,
    out: &mut Output,
) -> Result<(), TooLarge> {
    let qname = element_qname(doc, node);
    let (elem_prefix, _) = split_qname(qname);

    let attributes: Vec<(&str, &str, &str, &str)> = node
        .attributes()
        .map(|attr| {
            (
                attr.namespace().unwrap_or(""),
                attr.name(),
                attribute_qname(doc, attr),
                attr.value(),
            )
        })
        .collect();

    // An element with the scope of its parent has nothing to render beyond
    // the prefixes it uses itself: its parent already dealt with every
    // other binding. Looking at all of them again on each element would
    // make the work grow with the product of elements and namespaces.
    let inherited_scope = !apex && has_parent_scope(node);

    let mut namespaces: Vec<(String, String)> = Vec::new();
    if method.exclusive {
        let mut utilized: Vec<&str> = vec![elem_prefix];
        for (_, _, attr_qname, _) in &attributes {
            let (prefix, _) = split_qname(attr_qname);
            if !prefix.is_empty() && prefix != "xml" {
                utilized.push(prefix);
            }
        }
        if !inherited_scope && !method.inclusive_prefixes.is_empty() {
            // The listed prefixes are found by walking the scope, which is
            // bounded, rather than the list, which is as long as its author
            // wanted. Their URI is taken from the same walk: looking each
            // prefix up again would be one more pass over the scope per
            // prefix.
            for ns in node.namespaces() {
                if let Some(prefix) = ns.name() {
                    if method.lists(prefix) && needs_rendering(rendered, prefix, ns.uri()) {
                        namespaces.push((prefix.to_string(), ns.uri().to_string()));
                    }
                }
            }
            if method.lists("") {
                utilized.push("");
            }
        }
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
        // A prefix that is both used and listed was added twice.
        namespaces.sort();
        namespaces.dedup();
    } else if !inherited_scope {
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
                    sorted_attributes.push((
                        XML_NAMESPACE,
                        attr.name(),
                        attribute_qname(doc, attr),
                        attr.value(),
                    ));
                }
            }
        }
    }
    sorted_attributes.sort_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)));

    let text = &mut out.text;
    text.push('<');
    text.push_str(qname);
    for (prefix, uri) in &namespaces {
        text.push_str(" xmlns");
        if !prefix.is_empty() {
            text.push(':');
            text.push_str(prefix);
        }
        text.push_str("=\"");
        escape_attribute(uri, text);
        text.push('"');
    }
    for (_, _, attr_qname, value) in &sorted_attributes {
        text.push(' ');
        text.push_str(attr_qname);
        text.push_str("=\"");
        escape_attribute(value, text);
        text.push('"');
    }
    text.push('>');
    out.check()?;

    let pushed = namespaces.len();
    rendered.extend(namespaces);
    for child in node.children() {
        write_node(doc, child, method, exclude, false, rendered, out)?;
    }
    rendered.truncate(rendered.len() - pushed);

    out.text.push_str("</");
    out.text.push_str(qname);
    out.text.push('>');
    Ok(())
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

/// The attribute's qualified name as written in the document.
///
/// Read from the text up to the `=` rather than with
/// `Attribute::range_qname`, which depends on how many bits the parser
/// keeps for the length of the name: 16 before roxmltree 0.21.3, where the
/// range of a longer name stopped inside it, possibly inside a character.
fn attribute_qname<'input>(doc: &Document<'input>, attr: Attribute<'_, 'input>) -> &'input str {
    let rest = &doc.input_text()[attr.range().start..];
    let end = rest
        .find(|c: char| c == '=' || c.is_ascii_whitespace())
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

    fn canonical(
        doc: &Document<'_>,
        root: Node<'_, '_>,
        method: &Method,
        exclude: Option<NodeId>,
    ) -> String {
        String::from_utf8(canonicalize(doc, root, method, exclude).unwrap()).unwrap()
    }

    fn exc(xml: &str) -> String {
        let doc = Document::parse(xml).unwrap();
        canonical(&doc, doc.root_element(), &Method::exclusive(&[]), None)
    }

    fn exc_with_prefix_list(xml: &str, prefix_list: &[&str]) -> String {
        let doc = Document::parse(xml).unwrap();
        let prefix_list: Vec<String> = prefix_list.iter().map(|p| p.to_string()).collect();
        canonical(
            &doc,
            doc.root_element(),
            &Method::exclusive(&prefix_list),
            None,
        )
    }

    fn inc(xml: &str) -> String {
        let doc = Document::parse(xml).unwrap();
        canonical(&doc, doc.root_element(), &Method::inclusive(), None)
    }

    #[test]
    fn attributes_are_sorted_and_normalized() {
        let xml = r#"<a   z='1'  b="2" xmlns:n="urn:n" n:a="3" >t</a >"#;
        assert_eq!(exc(xml), r#"<a xmlns:n="urn:n" b="2" z="1" n:a="3">t</a>"#);
    }

    #[test]
    fn attribute_names_of_64_kib_and_more_are_rendered_whole() {
        // Before roxmltree 0.21.3 the parser kept the length of an attribute
        // name in 16 bits. Each of these characters takes two bytes, so byte
        // 65 535 of the name is the second half of one.
        let long = "\u{e9}".repeat(40_000);
        let xml = format!(r#"<r z="1" {long}="2" xml:lang="en"><c/></r>"#);
        assert_eq!(
            exc(&xml),
            format!(r#"<r z="1" {long}="2" xml:lang="en"><c></c></r>"#)
        );

        // Inclusive C14N also copies the inherited `xml:*` attributes.
        let xml = format!(r#"<r xml:{long}="1"><c/></r>"#);
        let doc = Document::parse(&xml).unwrap();
        let c = doc.root_element().first_element_child().unwrap();
        assert_eq!(
            canonical(&doc, c, &Method::inclusive(), None),
            format!(r#"<c xml:{long}="1"></c>"#)
        );
    }

    #[test]
    fn attribute_names_end_before_the_equals_sign_and_its_whitespace() {
        let xml = "<r a = \"1\" p:b\n=\t'2' xmlns:p=\"urn:p\"\r\n c='3'/>";
        assert_eq!(exc(xml), r#"<r xmlns:p="urn:p" a="1" c="3" p:b="2"></r>"#);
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
        assert_eq!(
            canonical(&doc, b, &Method::exclusive(&[]), None),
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
        assert_eq!(
            exc_with_prefix_list(xml, &["xs", "missing"]),
            r#"<a xmlns:xs="urn:xs"><b t="xs:string"></b></a>"#
        );

        let xml = r#"<p:a xmlns:p="urn:p" xmlns="urn:d"><p:b/></p:a>"#;
        assert_eq!(
            exc_with_prefix_list(xml, &["#default"]),
            r#"<p:a xmlns="urn:d" xmlns:p="urn:p"><p:b></p:b></p:a>"#
        );
    }

    #[test]
    fn exclusive_prefix_list_follows_redeclarations() {
        // `xs` is listed: it is rendered on the apex, which does not use it,
        // and again on `c`, which rebinds it. `b`, `d` and `e` change
        // nothing; `u` is neither listed nor used.
        let xml = concat!(
            r#"<a xmlns:xs="urn:xs" xmlns:u="urn:u"><b>"#,
            r#"<c xmlns:xs="urn:xs2" xmlns:u="urn:u2"><d/></c>"#,
            r#"</b><e xmlns:xs="urn:xs"/></a>"#
        );
        assert_eq!(
            exc_with_prefix_list(xml, &["xs", "xs", "missing"]),
            r#"<a xmlns:xs="urn:xs"><b><c xmlns:xs="urn:xs2"><d></d></c></b><e></e></a>"#
        );

        // A listed default namespace is undeclared where it goes away.
        let xml = r#"<p:a xmlns:p="urn:p" xmlns="urn:d"><p:b xmlns=""><p:c/></p:b></p:a>"#;
        assert_eq!(
            exc_with_prefix_list(xml, &["#default"]),
            r#"<p:a xmlns="urn:d" xmlns:p="urn:p"><p:b xmlns=""><p:c></p:c></p:b></p:a>"#
        );
    }

    #[test]
    fn exclusive_prefix_that_is_used_and_listed_is_rendered_once() {
        // `p` is found twice on `p:a`, as the prefix of the element and as an
        // entry of the list; so is the default namespace on `a`.
        let xml = r#"<p:a xmlns:p="urn:p" xmlns:q="urn:q"><p:b q:c="1"/></p:a>"#;
        assert_eq!(
            exc_with_prefix_list(xml, &["p", "q"]),
            r#"<p:a xmlns:p="urn:p" xmlns:q="urn:q"><p:b q:c="1"></p:b></p:a>"#
        );

        let xml = r#"<a xmlns="urn:d"><b/></a>"#;
        assert_eq!(
            exc_with_prefix_list(xml, &["#default"]),
            r#"<a xmlns="urn:d"><b></b></a>"#
        );
    }

    #[test]
    fn only_an_element_that_declares_nothing_has_its_parent_scope() {
        // Canonicalization skips the namespace work for these elements. If
        // a parser upgrade stops sharing the scope of the parent, that
        // shortcut is lost without any change in the output.
        let xml = concat!(
            r#"<r xmlns:a="urn:a"><plain><deeper/></plain>"#,
            r#"<declares xmlns:b="urn:b"><inside/></declares>"#,
            r#"<rebinds xmlns:a="urn:other"/><undeclares xmlns=""/></r>"#
        );
        let doc = Document::parse(xml).unwrap();
        let element = |name: &str| {
            doc.descendants()
                .find(|n| n.has_tag_name(name))
                .unwrap_or_else(|| panic!("no element {name}"))
        };

        for name in ["plain", "deeper", "inside"] {
            assert!(has_parent_scope(element(name)), "{name}");
        }
        for name in ["r", "declares", "rebinds"] {
            assert!(!has_parent_scope(element(name)), "{name}");
        }
    }

    #[test]
    fn exclusive_prefix_list_of_any_length_only_adds_bound_prefixes() {
        let xml = r#"<p:a xmlns:p="urn:p" xmlns:q="urn:q"><p:b xmlns:r="urn:r"/></p:a>"#;
        let unbound: Vec<String> = (0..50_000).map(|i| format!("n{i}")).collect();
        let listed: Vec<&str> = unbound.iter().map(String::as_str).chain(["r"]).collect();
        assert_eq!(
            exc_with_prefix_list(xml, &listed),
            r#"<p:a xmlns:p="urn:p"><p:b xmlns:r="urn:r"></p:b></p:a>"#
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
    fn inclusive_renders_namespaces_where_they_change() {
        // `b`, `d` and `f` declare nothing, `e` repeats the binding in
        // force: none of them renders a declaration. `c` rebinds `p` and
        // `g` undeclares the default namespace.
        let xml = concat!(
            r#"<a xmlns="urn:d" xmlns:p="urn:p"><b>"#,
            r#"<c xmlns:p="urn:p2"><d><p:e xmlns:p="urn:p2"><f/></p:e></d></c>"#,
            r#"</b><g xmlns=""><h/></g></a>"#
        );
        assert_eq!(
            inc(xml),
            concat!(
                r#"<a xmlns="urn:d" xmlns:p="urn:p"><b>"#,
                r#"<c xmlns:p="urn:p2"><d><p:e><f></f></p:e></d></c>"#,
                r#"</b><g xmlns=""><h></h></g></a>"#
            )
        );
    }

    #[test]
    fn inclusive_subtree_inherits_namespaces_and_xml_attributes() {
        let xml = r#"<a xmlns:p="urn:p" xml:lang="en"><b xml:space="preserve"><p:c/></b></a>"#;
        let doc = Document::parse(xml).unwrap();
        let b = doc.root_element().first_element_child().unwrap();
        assert_eq!(
            canonical(&doc, b, &Method::inclusive(), None),
            r#"<b xmlns:p="urn:p" xml:lang="en" xml:space="preserve"><p:c></p:c></b>"#
        );
    }

    #[test]
    fn excluded_subtree_is_skipped() {
        let xml = "<a><sig>drop</sig><b/></a>";
        let doc = Document::parse(xml).unwrap();
        let sig = doc.root_element().first_element_child().unwrap().id();
        assert_eq!(
            canonical(&doc, doc.root_element(), &Method::exclusive(&[]), Some(sig)),
            "<a><b></b></a>"
        );
    }

    #[test]
    fn canonical_form_is_capped_in_size() {
        // Exclusive C14N writes the declaration of `p` on each child, since
        // their parent does not use the prefix: 400 bytes for 6 of input.
        let xml = format!(
            r#"<a xmlns:p="{}">{}</a>"#,
            "u".repeat(400),
            "<p:b/>".repeat(1_000)
        );
        let doc = Document::parse(&xml).unwrap();
        let root = doc.root_element();
        assert_eq!(
            canonicalize(&doc, root, &Method::exclusive(&[]), None),
            Err(TooLarge)
        );
        // Inclusive C14N renders it once, on the apex.
        assert!(canonicalize(&doc, root, &Method::inclusive(), None).is_ok());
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
