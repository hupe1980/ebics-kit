//! Canonical XML 1.0, inclusive, without comments.
//!
//! EBICS signs document subsets: every element with `authenticate="true"` and the
//! `ds:SignedInfo`, each canonicalised in the context of the whole document. An apex
//! element therefore carries every namespace in scope, and a descendant only the
//! declarations that differ from its parent's.

use std::collections::BTreeMap;

use super::write::{escape_attr, escape_text};
use super::{Element, NS_XML, Node};

type Scope = BTreeMap<String, String>;

/// Canonicalises, in document order, every element `select` picks, together with its
/// subtree. Selected elements inside a selected element are part of the outer one and
/// are not repeated. Returns the bytes and how many elements were selected.
pub(crate) fn selected(root: &Element, select: &dyn Fn(&Element) -> bool) -> (Vec<u8>, usize) {
    let mut out = String::new();
    let mut count = 0;
    walk(root, &Scope::new(), select, &mut out, &mut count);
    (out.into_bytes(), count)
}

fn scope_of(e: &Element, parent: &Scope) -> Scope {
    let mut s = parent.clone();
    for (p, u) in &e.ns_decls {
        s.insert(p.clone(), u.clone());
    }
    s
}

fn walk(e: &Element, parent: &Scope, select: &dyn Fn(&Element) -> bool, out: &mut String, count: &mut usize) {
    let scope = scope_of(e, parent);
    if select(e) {
        *count += 1;
        render(e, &scope, None, out);
        return;
    }
    for c in e.elements() {
        walk(c, &scope, select, out, count);
    }
}

/// Renders `e`, whose in-scope namespaces are `scope`. `rendered` is the parent's scope,
/// `None` for the apex.
fn render(e: &Element, scope: &Scope, rendered: Option<&Scope>, out: &mut String) {
    out.push('<');
    push_qname(e.prefix.as_deref(), &e.name, out);

    for (p, u) in scope {
        if p == "xml" && u == NS_XML {
            continue;
        }
        let emit = match rendered {
            None => !(p.is_empty() && u.is_empty()),
            Some(parent) => match parent.get(p) {
                Some(pu) => pu != u,
                None => !(p.is_empty() && u.is_empty()),
            },
        };
        if emit {
            out.push_str(" xmlns");
            if !p.is_empty() {
                out.push(':');
                out.push_str(p);
            }
            out.push_str("=\"");
            escape_attr(u, out);
            out.push('"');
        }
    }

    let mut attrs: Vec<_> = e.attrs.iter().collect();
    attrs.sort_by(|a, b| (a.ns.as_str(), a.name.as_str()).cmp(&(b.ns.as_str(), b.name.as_str())));
    for a in attrs {
        out.push(' ');
        push_qname(a.prefix.as_deref(), &a.name, out);
        out.push_str("=\"");
        escape_attr(&a.value, out);
        out.push('"');
    }
    out.push('>');

    for c in &e.children {
        match c {
            Node::Text(t) => escape_text(t, out),
            Node::Element(c) => {
                let child_scope = scope_of(c, scope);
                render(c, &child_scope, Some(scope), out);
            }
        }
    }
    out.push_str("</");
    push_qname(e.prefix.as_deref(), &e.name, out);
    out.push('>');
}

fn push_qname(prefix: Option<&str>, name: &str, out: &mut String) {
    if let Some(p) = prefix {
        out.push_str(p);
        out.push(':');
    }
    out.push_str(name);
}

#[cfg(test)]
mod tests {
    use super::super::parse;
    use super::*;
    use crate::Limits;

    fn c14n_all(doc: &str) -> String {
        let root = parse(doc.as_bytes(), &Limits::default()).unwrap();
        let (bytes, n) = selected(&root, &|e| std::ptr::eq(e, &root));
        assert_eq!(n, 1);
        String::from_utf8(bytes).unwrap()
    }

    #[test]
    fn sorts_attributes_and_expands_empty_elements() {
        let out = c14n_all(r#"<a xmlns:z="urn:z" xmlns:b="urn:b" z:k="1" y="2" b:k="3" x="4"><e/></a>"#);
        assert_eq!(out, r#"<a xmlns:b="urn:b" xmlns:z="urn:z" x="4" y="2" b:k="3" z:k="1"><e></e></a>"#);
    }

    #[test]
    fn apex_inherits_namespaces_and_children_only_render_changes() {
        let doc = r#"<r xmlns="urn:h" xmlns:ds="urn:ds"><h authenticate="true"><s xmlns:ds="urn:ds">x</s><t xmlns="">y</t></h></r>"#;
        let root = parse(doc.as_bytes(), &Limits::default()).unwrap();
        let (out, n) = selected(&root, &Element::is_authenticated);
        assert_eq!(n, 1);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            r#"<h xmlns="urn:h" xmlns:ds="urn:ds" authenticate="true"><s>x</s><t xmlns="">y</t></h>"#
        );
    }

    #[test]
    fn escapes_as_the_spec_says() {
        let out = c14n_all("<a x=\"&#x9;&#xA;&#xD;&quot;&lt;&gt;\">&amp;&lt;&gt;&#xD;\"</a>");
        assert_eq!(out, "<a x=\"&#x9;&#xA;&#xD;&quot;&lt;>\">&amp;&lt;&gt;&#xD;\"</a>");
    }

    #[test]
    fn concatenates_selected_elements_in_document_order() {
        let doc = r#"<r><a authenticate="true">1</a><b><c authenticate="true">2</c></b><d authenticate="1">3</d></r>"#;
        let root = parse(doc.as_bytes(), &Limits::default()).unwrap();
        let (out, n) = selected(&root, &Element::is_authenticated);
        assert_eq!(n, 2);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            r#"<a authenticate="true">1</a><c authenticate="true">2</c>"#
        );
    }
}
