//! A small XML tree with resolved namespaces.
//!
//! The parser refuses DOCTYPE, processing instructions and CDATA, accepts and drops
//! comments, resolves only the predefined entities and character references, and enforces
//! [`Limits`]. The same tree type builds requests, so what is signed is exactly
//! what is sent.

pub(crate) mod c14n;
pub(crate) mod write;

use quick_xml::XmlVersion;
use quick_xml::events::Event;

use crate::error::{Error, Verification};
use crate::limits::Limits;

pub(crate) const NS_H005: &str = "urn:org:ebics:H005";
pub(crate) const NS_DS: &str = "http://www.w3.org/2000/09/xmldsig#";
pub(crate) const NS_S002: &str = "http://www.ebics.org/S002";
pub(crate) const NS_H000: &str = "http://www.ebics.org/H000";
pub(crate) const NS_XML: &str = "http://www.w3.org/XML/1998/namespace";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Attr {
    pub prefix: Option<String>,
    pub name: String,
    pub ns: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Node {
    Element(Element),
    Text(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Element {
    pub prefix: Option<String>,
    pub name: String,
    pub ns: String,
    /// Namespace declarations on this element: (prefix, URI); the default has prefix `""`.
    pub ns_decls: Vec<(String, String)>,
    pub attrs: Vec<Attr>,
    pub children: Vec<Node>,
}

impl Element {
    /// An element in namespace `ns`, written with `prefix` (`None` = default namespace).
    pub fn new(ns: &str, prefix: Option<&str>, name: &str) -> Self {
        Self {
            prefix: prefix.map(str::to_owned),
            name: name.to_owned(),
            ns: ns.to_owned(),
            ns_decls: Vec::new(),
            attrs: Vec::new(),
            children: Vec::new(),
        }
    }

    /// An element in the H005 namespace (the default namespace of EBICS documents).
    pub fn h005(name: &str) -> Self {
        Self::new(NS_H005, None, name)
    }

    /// A `ds:` element.
    pub fn ds(name: &str) -> Self {
        Self::new(NS_DS, Some("ds"), name)
    }

    pub fn declare(mut self, prefix: &str, uri: &str) -> Self {
        self.ns_decls.push((prefix.to_owned(), uri.to_owned()));
        self
    }

    pub fn attr(mut self, name: &str, value: impl Into<String>) -> Self {
        self.attrs.push(Attr { prefix: None, name: name.to_owned(), ns: String::new(), value: value.into() });
        self
    }

    pub fn text(mut self, text: impl Into<String>) -> Self {
        self.children.push(Node::Text(text.into()));
        self
    }

    pub fn child(mut self, child: Element) -> Self {
        self.children.push(Node::Element(child));
        self
    }

    pub fn opt_child(self, child: Option<Element>) -> Self {
        match child {
            Some(c) => self.child(c),
            None => self,
        }
    }

    pub fn push(&mut self, child: Element) {
        self.children.push(Node::Element(child));
    }

    pub fn is(&self, ns: &str, name: &str) -> bool {
        self.ns == ns && self.name == name
    }

    pub fn elements(&self) -> impl Iterator<Item = &Element> {
        self.children.iter().filter_map(|n| match n {
            Node::Element(e) => Some(e),
            Node::Text(_) => None,
        })
    }

    pub fn elements_mut(&mut self) -> impl Iterator<Item = &mut Element> {
        self.children.iter_mut().filter_map(|n| match n {
            Node::Element(e) => Some(e),
            Node::Text(_) => None,
        })
    }

    pub fn children_named<'a>(
        &'a self,
        ns: &'a str,
        name: &'a str,
    ) -> impl Iterator<Item = &'a Element> + 'a {
        self.elements().filter(move |e| e.is(ns, name))
    }

    /// The child `name` in `ns` if present; an error if it occurs more than once.
    pub fn opt(&self, ns: &str, name: &'static str) -> Result<Option<&Element>, Error> {
        let mut it = self.elements().filter(|e| e.is(ns, name));
        let first = it.next();
        if it.next().is_some() {
            return Err(Error::untrusted(Verification::Duplicate(name)));
        }
        Ok(first)
    }

    /// The single child `name` in `ns`.
    pub fn one(&self, ns: &str, name: &'static str) -> Result<&Element, Error> {
        self.opt(ns, name)?.ok_or_else(|| Error::untrusted(Verification::Missing(name)))
    }

    pub fn get_attr(&self, name: &str) -> Option<&str> {
        self.attrs.iter().find(|a| a.ns.is_empty() && a.name == name).map(|a| a.value.as_str())
    }

    /// The concatenated text children.
    pub fn text_content(&self) -> String {
        let mut s = String::new();
        for n in &self.children {
            if let Node::Text(t) = n {
                s.push_str(t);
            }
        }
        s
    }

    /// Text with `xs:token` whitespace collapsing applied.
    pub fn token(&self) -> String {
        self.text_content().split_whitespace().collect::<Vec<_>>().join(" ")
    }

    /// `authenticate="true"` exactly (the XPointer of [S Diagram 35] compares the string).
    pub fn is_authenticated(&self) -> bool {
        self.get_attr("authenticate") == Some("true")
    }
}

/// Parses `input` into an element tree.
pub(crate) fn parse(input: &[u8], limits: &Limits) -> Result<Element, Error> {
    if input.len() > limits.max_response_bytes {
        return Err(Error::limit("max_response_bytes", limits.max_response_bytes, input.len()));
    }
    read(input, limits, None)
}

/// Parses a document that repeats one element: every element `name` with `depth` ancestors
/// goes to `each` when it closes and is then forgotten. The element limit applies to each
/// record on its own and to everything outside the records. Returns the rest of the tree.
pub(crate) fn parse_records(
    input: &[u8],
    limits: &Limits,
    (depth, name): (usize, &str),
    each: &mut dyn FnMut(Element) -> Result<(), Error>,
) -> Result<Element, Error> {
    if input.len() > limits.max_order_data_bytes {
        return Err(Error::limit("max_order_data_bytes", limits.max_order_data_bytes, input.len()));
    }
    read(input, limits, Some(Records { depth, name, each, outside: 0 }))
}

struct Records<'a> {
    depth: usize,
    name: &'a str,
    each: &'a mut dyn FnMut(Element) -> Result<(), Error>,
    /// The elements counted before the open record.
    outside: usize,
}

fn read(input: &[u8], limits: &Limits, mut records: Option<Records<'_>>) -> Result<Element, Error> {
    let mut reader = quick_xml::Reader::from_reader(input);
    {
        let cfg = reader.config_mut();
        cfg.trim_text(false);
        cfg.expand_empty_elements = false;
        cfg.check_end_names = true;
    }

    let mut stack: Vec<Element> = Vec::new();
    let mut scopes: Vec<Vec<(String, String)>> = Vec::new();
    let mut root: Option<Element> = None;
    let mut text = String::new();
    let mut elements = 0usize;
    let mut buf = Vec::new();

    loop {
        buf.clear();
        let event = reader.read_event_into(&mut buf).map_err(|e| Error::malformed(e.to_string()))?;
        match event {
            Event::Start(ref s) | Event::Empty(ref s) => {
                let empty = matches!(event, Event::Empty(_));
                flush_text(&mut text, &mut stack, limits)?;
                if root.is_some() {
                    return Err(Error::malformed("content after the root element"));
                }
                let el = start_element(s, &mut scopes, limits)?;
                let opens_record = records.as_mut().filter(|r| stack.len() == r.depth && el.name == r.name);
                if let Some(r) = opens_record {
                    r.outside = elements;
                    elements = 0;
                }
                elements += 1;
                if elements > limits.max_xml_elements {
                    return Err(Error::limit("max_xml_elements", limits.max_xml_elements, elements));
                }
                if stack.len() >= limits.max_xml_depth {
                    return Err(Error::limit("max_xml_depth", limits.max_xml_depth, stack.len() + 1));
                }
                if empty {
                    scopes.pop();
                    close(el, &mut stack, &mut root, &mut records, &mut elements)?;
                } else {
                    stack.push(el);
                }
            }
            Event::End(_) => {
                flush_text(&mut text, &mut stack, limits)?;
                let el = stack.pop().ok_or_else(|| Error::malformed("unexpected end tag"))?;
                scopes.pop();
                close(el, &mut stack, &mut root, &mut records, &mut elements)?;
            }
            Event::Text(t) => {
                let s = t.xml_content(XmlVersion::Implicit1_0);
                push_text(&mut text, &s, &stack, limits)?;
            }
            Event::GeneralRef(r) => {
                let c = if r.is_char_ref() {
                    r.resolve_char_ref()
                        .map_err(|e| Error::malformed(e.to_string()))?
                        .ok_or_else(|| Error::malformed("bad character reference"))?
                } else {
                    match r.xml_content(XmlVersion::Implicit1_0).as_ref() {
                        "lt" => '<',
                        "gt" => '>',
                        "amp" => '&',
                        "apos" => '\'',
                        "quot" => '"',
                        _ => return Err(Error::malformed("undeclared entity")),
                    }
                };
                if !is_xml_char(c) {
                    return Err(Error::malformed("character reference to a character XML does not allow"));
                }
                let mut tmp = [0u8; 4];
                push_text(&mut text, c.encode_utf8(&mut tmp), &stack, limits)?;
            }
            Event::Comment(_) => {}
            Event::Decl(d) => {
                if let Some(enc) = d.encoding() {
                    let enc = enc.map_err(|e| Error::malformed(e.to_string()))?;
                    if !enc.eq_ignore_ascii_case("utf-8") {
                        return Err(Error::malformed("the encoding must be UTF-8"));
                    }
                }
            }
            Event::DocType(_) => return Err(Error::malformed("DOCTYPE is not allowed")),
            Event::PI(_) => return Err(Error::malformed("processing instructions are not allowed")),
            Event::CData(_) => return Err(Error::malformed("CDATA is not allowed")),
            Event::Eof => break,
        }
    }
    if !stack.is_empty() {
        return Err(Error::malformed("unexpected end of document"));
    }
    root.ok_or_else(|| Error::malformed("no root element"))
}

fn close(
    el: Element,
    stack: &mut [Element],
    root: &mut Option<Element>,
    records: &mut Option<Records<'_>>,
    elements: &mut usize,
) -> Result<(), Error> {
    if let Some(r) = records.as_mut().filter(|r| stack.len() == r.depth && el.name == r.name) {
        *elements = r.outside;
        return (r.each)(el);
    }
    match stack.last_mut() {
        Some(parent) => parent.children.push(Node::Element(el)),
        None => *root = Some(el),
    }
    Ok(())
}

fn push_text(text: &mut String, s: &str, stack: &[Element], limits: &Limits) -> Result<(), Error> {
    if stack.is_empty() {
        if s.chars().all(|c| matches!(c, ' ' | '\t' | '\n' | '\r')) {
            return Ok(());
        }
        return Err(Error::malformed("text outside the root element"));
    }
    text.push_str(s);
    if text.len() > limits.max_text_bytes {
        return Err(Error::limit("max_text_bytes", limits.max_text_bytes, text.len()));
    }
    Ok(())
}

fn flush_text(text: &mut String, stack: &mut [Element], _limits: &Limits) -> Result<(), Error> {
    if !text.is_empty() {
        if let Some(top) = stack.last_mut() {
            top.children.push(Node::Text(core::mem::take(text)));
        }
        text.clear();
    }
    Ok(())
}

fn is_xml_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..='\u{10FFFF}')
}

fn split_qname(s: &str) -> Result<(Option<String>, String), Error> {
    match s.split_once(':') {
        Some((p, l)) if !p.is_empty() && !l.is_empty() && !l.contains(':') => {
            Ok((Some(p.to_owned()), l.to_owned()))
        }
        Some(_) => Err(Error::malformed("bad qualified name")),
        None => Ok((None, s.to_owned())),
    }
}

fn resolve(scopes: &[Vec<(String, String)>], prefix: &str) -> Option<String> {
    if prefix == "xml" {
        return Some(NS_XML.to_owned());
    }
    for scope in scopes.iter().rev() {
        if let Some((_, uri)) = scope.iter().rev().find(|(p, _)| p == prefix) {
            return Some(uri.clone());
        }
    }
    if prefix.is_empty() { Some(String::new()) } else { None }
}

fn start_element(
    s: &quick_xml::events::BytesStart<'_>,
    scopes: &mut Vec<Vec<(String, String)>>,
    limits: &Limits,
) -> Result<Element, Error> {
    let (prefix, name) = split_qname(s.name().as_ref())?;
    let mut decls = Vec::new();
    let mut raw_attrs = Vec::new();
    let mut attrs_iter = s.attributes();
    attrs_iter.with_checks(true);
    for a in attrs_iter {
        let a = a.map_err(|e| Error::malformed(e.to_string()))?;
        if raw_attrs.len() + decls.len() >= limits.max_xml_attributes {
            return Err(Error::limit(
                "max_xml_attributes",
                limits.max_xml_attributes,
                raw_attrs.len() + decls.len() + 1,
            ));
        }
        let value = a
            .normalized_value(XmlVersion::Implicit1_0)
            .map_err(|e| Error::malformed(e.to_string()))?
            .into_owned();
        if value.chars().any(|c| !is_xml_char(c)) {
            return Err(Error::malformed("attribute value contains a character XML does not allow"));
        }
        let (ap, an) = split_qname(a.key.as_ref())?;
        match (ap.as_deref(), an.as_str()) {
            (None, "xmlns") => decls.push((String::new(), value)),
            (Some("xmlns"), p) => {
                if value.is_empty() {
                    return Err(Error::malformed("a prefix cannot be undeclared in XML 1.0"));
                }
                decls.push((p.to_owned(), value));
            }
            _ => raw_attrs.push((ap, an, value)),
        }
    }
    scopes.push(decls.clone());
    let ns = resolve(scopes, prefix.as_deref().unwrap_or(""))
        .ok_or_else(|| Error::malformed("unbound namespace prefix"))?;
    let mut attrs: Vec<Attr> = Vec::with_capacity(raw_attrs.len());
    for (ap, an, value) in raw_attrs {
        let ans = match &ap {
            Some(p) => resolve(scopes, p).ok_or_else(|| Error::malformed("unbound namespace prefix"))?,
            None => String::new(),
        };
        if attrs.iter().any(|x| x.ns == ans && x.name == an) {
            return Err(Error::malformed("duplicate attribute"));
        }
        attrs.push(Attr { prefix: ap, name: an, ns: ans, value });
    }
    Ok(Element { prefix, name, ns, ns_decls: decls, attrs, children: Vec::new() })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Result<Element, Error> {
        parse(s.as_bytes(), &Limits::default())
    }

    #[test]
    fn resolves_namespaces() {
        let e = p(r#"<?xml version="1.0" encoding="UTF-8"?><a xmlns="urn:x" xmlns:d="urn:d"><d:b c="1">t&amp;&#x41;</d:b></a>"#).unwrap();
        assert_eq!(e.ns, "urn:x");
        let b = e.one("urn:d", "b").unwrap();
        assert_eq!(b.prefix.as_deref(), Some("d"));
        assert_eq!(b.text_content(), "t&A");
        assert_eq!(b.get_attr("c"), Some("1"));
    }

    #[test]
    fn refuses_dangerous_constructs() {
        for doc in [
            r#"<!DOCTYPE a [<!ENTITY x "y">]><a/>"#,
            r#"<a><?pi x?></a>"#,
            r#"<a><![CDATA[x]]></a>"#,
            r#"<a>&x;</a>"#,
            r#"<a><b:c/></a>"#,
            r#"<a x="1" x="2"/>"#,
            r#"<a/><b/>"#,
            r#"<a>&#0;</a>"#,
            r#"<?xml version="1.0" encoding="ISO-8859-1"?><a/>"#,
            r#"<a xmlns:p="u" xmlns:q="u" p:x="1" q:x="2"/>"#,
        ] {
            assert!(p(doc).is_err(), "{doc}");
        }
    }

    #[test]
    fn drops_comments() {
        let e = p("<!-- c --><a><!-- c -->x</a>").unwrap();
        assert_eq!(e.children, vec![Node::Text("x".into())]);
    }

    #[test]
    fn enforces_limits() {
        let limits = Limits { max_xml_depth: 3, ..Limits::default() };
        assert!(parse(b"<a><b><c/></b></a>", &limits).is_ok());
        assert!(parse(b"<a><b><c><d/></c></b></a>", &limits).is_err());
        let limits = Limits { max_xml_elements: 2, ..Limits::default() };
        assert!(parse(b"<a><b/><c/></a>", &limits).is_err());
        let limits = Limits { max_text_bytes: 3, ..Limits::default() };
        assert!(parse(b"<a>abcd</a>", &limits).is_err());
        let limits = Limits { max_xml_attributes: 1, ..Limits::default() };
        assert!(parse(br#"<a x="1" y="2"/>"#, &limits).is_err());
    }

    #[test]
    fn normalises_line_ends_and_attributes() {
        let e = p("<a x=\"1\n2\">l1\r\nl2&#xD;</a>").unwrap();
        assert_eq!(e.get_attr("x"), Some("1 2"));
        assert_eq!(e.text_content(), "l1\nl2\r");
    }

    proptest::proptest! {
        #[test]
        fn never_panics(s in ".{0,200}") {
            let _ = p(&s);
        }
    }
}
