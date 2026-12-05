//! Serialisation of the element tree: every value is escaped.

use super::{Element, Node};

/// The document with an XML declaration, UTF-8.
pub(crate) fn document(root: &Element) -> Vec<u8> {
    let mut out = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    element(root, &mut out);
    out.into_bytes()
}

fn qname(prefix: Option<&str>, name: &str, out: &mut String) {
    if let Some(p) = prefix {
        out.push_str(p);
        out.push(':');
    }
    out.push_str(name);
}

fn element(e: &Element, out: &mut String) {
    out.push('<');
    qname(e.prefix.as_deref(), &e.name, out);
    for (p, uri) in &e.ns_decls {
        out.push_str(" xmlns");
        if !p.is_empty() {
            out.push(':');
            out.push_str(p);
        }
        out.push_str("=\"");
        escape_attr(uri, out);
        out.push('"');
    }
    for a in &e.attrs {
        out.push(' ');
        qname(a.prefix.as_deref(), &a.name, out);
        out.push_str("=\"");
        escape_attr(&a.value, out);
        out.push('"');
    }
    if e.children.is_empty() {
        out.push_str("/>");
        return;
    }
    out.push('>');
    for c in &e.children {
        match c {
            Node::Element(c) => element(c, out),
            Node::Text(t) => escape_text(t, out),
        }
    }
    out.push_str("</");
    qname(e.prefix.as_deref(), &e.name, out);
    out.push('>');
}

/// Text escaping as C14N 1.0 defines it.
pub(crate) fn escape_text(s: &str, out: &mut String) {
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#xD;"),
            c => out.push(c),
        }
    }
}

/// Attribute escaping as C14N 1.0 defines it.
pub(crate) fn escape_attr(s: &str, out: &mut String) {
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '"' => out.push_str("&quot;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            c => out.push(c),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Element, parse};
    use super::*;
    use crate::Limits;

    #[test]
    fn roundtrips_with_escaping() {
        let e = Element::h005("a")
            .declare("", super::super::NS_H005)
            .attr("x", "<\"&\n\t>")
            .text("<&>\r\"'")
            .child(Element::h005("b"));
        let bytes = document(&e);
        let back = parse(&bytes, &Limits::default()).unwrap();
        assert_eq!(back.get_attr("x"), Some("<\"&\n\t>"));
        assert_eq!(back.text_content(), "<&>\r\"'");
        assert_eq!(back, e);
    }
}
