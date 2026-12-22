//! Independent evidence (SC-003): `xmllint` checks our C14N, `xmlsec1` verifies our X002
//! signature over several signed elements, `openssl` checks X002, A006, E002 and the
//! letter hash, Info-ZIP writes archives for our reader. A test whose tool is missing is skipped locally and fails in
//! CI (`CI` set).
#![allow(clippy::unwrap_used, clippy::panic)]

use std::io::Write;
use std::process::{Command, Stdio};

use crate::auth;
use crate::crypto::tests::{shared_decryption, shared_signing};
use crate::crypto::{self, DecryptionKey, Dek, PublicKey, SigningKey, SystemRng};
use crate::limits::Limits;
use crate::pipeline::{b64, unb64};
use crate::xml::{self, Element, NS_DS, NS_H005, c14n};

fn have(tool: &str) -> bool {
    let ok = Command::new(tool)
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
        || Command::new(tool)
            .arg("version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
    if !ok && std::env::var_os("CI").is_some() {
        panic!("{tool} is required in CI");
    }
    ok
}

fn run(cmd: &str, args: &[&str], stdin: &[u8]) -> Vec<u8> {
    let mut child = Command::new(cmd)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(stdin).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{cmd} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    out.stdout
}

fn tmp(name: &str, data: &[u8]) -> String {
    let dir = std::env::temp_dir().join(format!("ebics-kit-oracle-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join(name);
    std::fs::write(&p, data).unwrap();
    p.to_string_lossy().into_owned()
}

fn xmllint_c14n(doc: &[u8]) -> Vec<u8> {
    run("xmllint", &["--c14n", "-"], doc)
}

fn ours_whole(doc: &[u8]) -> Vec<u8> {
    let root = xml::parse(doc, &Limits::default()).unwrap();
    c14n::selected(&root, &|e| std::ptr::eq(e, &root)).0
}

#[test]
fn c14n_matches_xmllint_on_whole_documents() {
    if !have("xmllint") {
        return;
    }
    for doc in [
        r#"<a xmlns="urn:a" xmlns:z="urn:z" xmlns:b="urn:b" z:k="1" y="2" b:k="3" x="4"><e/><f  g = 'h'>t&amp;&lt;&gt;&#xD;"'</f></a>"#,
        "<r xmlns=\"urn:h\" xmlns:ds=\"urn:ds\"><h authenticate=\"true\"><s xmlns:ds=\"urn:ds\">x\r\ny</s><t xmlns=\"\">y</t></h></r>",
        "<a x=\"&#x9;&#xA;&#xD; 1\n2\">\t</a>",
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<a><b xmlns:p=\"urn:p\"><p:c p:d=\"1\"/></b></a>\n",
    ] {
        assert_eq!(
            String::from_utf8(ours_whole(doc.as_bytes())).unwrap(),
            String::from_utf8(xmllint_c14n(doc.as_bytes())).unwrap(),
            "{doc}"
        );
    }
}

/// Cuts `<tag ...>...</tag>` out of `doc` and gives it the root's namespace declarations,
/// which is what inclusive C14N of a subset does.
fn standalone(doc: &str, open: &str, close: &str) -> Vec<u8> {
    let start = doc.find(open).unwrap();
    let end = doc[start..].find(close).unwrap() + start + close.len();
    let el = &doc[start..end];
    let name_end = el.find([' ', '>']).unwrap();
    format!("{} xmlns=\"{NS_H005}\" xmlns:ds=\"{NS_DS}\"{}", &el[..name_end], &el[name_end..]).into_bytes()
}

#[test]
fn x002_signature_verifies_with_xmllint_and_openssl() {
    if !have("xmllint") || !have("openssl") {
        return;
    }
    let key = SigningKey::from_pkcs8(shared_signing()).unwrap();
    let mut doc = Element::h005("ebicsRequest")
        .declare("", NS_H005)
        .declare("ds", NS_DS)
        .attr("Version", "H005")
        .child(
            Element::h005("header")
                .attr("authenticate", "true")
                .child(Element::h005("static").child(Element::h005("HostID").text("H & <1>"))),
        )
        .child(Element::h005("AuthSignature"))
        .child(Element::h005("body"));
    auth::sign(&mut doc, &key).unwrap();
    let text = String::from_utf8(xml::write::document(&doc)).unwrap();

    // Digest over the header, canonicalised by xmllint.
    let header = xmllint_c14n(&standalone(&text, "<header", "</header>"));
    let digest = doc
        .one(NS_H005, "AuthSignature")
        .unwrap()
        .one(NS_DS, "SignedInfo")
        .unwrap()
        .one(NS_DS, "Reference")
        .unwrap()
        .one(NS_DS, "DigestValue")
        .unwrap()
        .text_content();
    assert_eq!(b64(&crypto::sha256(&header)), digest);

    // Signature over SignedInfo, canonicalised by xmllint, verified by openssl.
    let si = xmllint_c14n(&standalone(&text, "<ds:SignedInfo", "</ds:SignedInfo>"));
    let sig = unb64(
        &doc.one(NS_H005, "AuthSignature").unwrap().one(NS_DS, "SignatureValue").unwrap().text_content(),
    )
    .unwrap();
    let pkcs8 = tmp("x002.p8", &key.to_pkcs8().unwrap());
    let pubkey = run("openssl", &["pkey", "-inform", "DER", "-in", &pkcs8, "-pubout"], b"");
    let pub_path = tmp("x002.pub", &pubkey);
    let sig_path = tmp("x002.sig", &sig);
    let out = run("openssl", &["dgst", "-sha256", "-verify", &pub_path, "-signature", &sig_path], &si);
    assert!(String::from_utf8_lossy(&out).contains("Verified OK"));
}

#[test]
fn a006_verifies_with_openssl() {
    if !have("openssl") {
        return;
    }
    let key = SigningKey::from_pkcs8(shared_signing()).unwrap();
    let data = b"<Document>\r\n  <x>1</x>\n</Document>";
    let sig = key.sign_a006(data).unwrap();
    // openssl hashes its input once more: feed it HM = SHA-256(data without CR/LF).
    let hm = crypto::sha256(b"<Document>  <x>1</x></Document>");
    let pkcs8 = tmp("a006.p8", &key.to_pkcs8().unwrap());
    let pub_path =
        tmp("a006.pub", &run("openssl", &["pkey", "-inform", "DER", "-in", &pkcs8, "-pubout"], b""));
    let sig_path = tmp("a006.sig", &sig);
    let out = run(
        "openssl",
        &[
            "dgst",
            "-sha256",
            "-sigopt",
            "rsa_padding_mode:pss",
            "-sigopt",
            "rsa_pss_saltlen:32",
            "-verify",
            &pub_path,
            "-signature",
            &sig_path,
        ],
        &hm,
    );
    assert!(String::from_utf8_lossy(&out).contains("Verified OK"));
}

#[test]
fn e002_decrypts_with_openssl() {
    if !have("openssl") {
        return;
    }
    let key = DecryptionKey::from_pkcs8(shared_decryption()).unwrap();
    let pk = PublicKey::from_spki(&key.public_spki().unwrap()).unwrap();
    let dek = Dek::random(&mut SystemRng).unwrap();
    let wrapped = dek.wrap(&pk).unwrap();
    let ct = dek.encrypt(b"seventeen bytes!!".to_vec(), &mut SystemRng).unwrap();
    let pkcs8 = tmp("e002.p8", &key.to_pkcs8().unwrap());
    let key_pem = run("openssl", &["pkey", "-inform", "DER", "-in", &pkcs8], b"");
    let key_path = tmp("e002.pem", &key_pem);
    let raw = run(
        "openssl",
        &["pkeyutl", "-decrypt", "-inkey", &key_path, "-pkeyopt", "rsa_padding_mode:pkcs1"],
        &wrapped,
    );
    assert_eq!(raw.len(), 16);
    let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    let plain =
        run("openssl", &["enc", "-d", "-aes-128-cbc", "-K", &hex, "-iv", &"0".repeat(32), "-nopad"], &ct);
    let pad = usize::from(*plain.last().unwrap());
    assert!((1..=16).contains(&pad));
    assert_eq!(&plain[..plain.len() - pad], b"seventeen bytes!!");
}

#[test]
fn letter_hash_matches_openssl_fingerprint() {
    if !have("openssl") {
        return;
    }
    let sub = crate::Subscriber::new("https://bank.example", "HOST", "PARTNER", "USER").unwrap();
    let keys = crate::Keys::import(
        &sub,
        &crate::KeysPkcs8 {
            signature: zeroize::Zeroizing::new(shared_signing().clone()),
            authentication: zeroize::Zeroizing::new(shared_signing().clone()),
            encryption: zeroize::Zeroizing::new(shared_decryption().clone()),
        },
        crate::Timestamp::now(),
        &mut SystemRng,
    )
    .unwrap();
    let cert = keys.signature_certificate();
    let path = tmp("cert.der", cert.der());
    let out = String::from_utf8(run(
        "openssl",
        &["x509", "-inform", "DER", "-in", &path, "-noout", "-fingerprint", "-sha256", "-text"],
        b"",
    ))
    .unwrap();
    let fp = out.lines().next().unwrap().rsplit('=').next().unwrap().replace(':', "");
    assert_eq!(fp, cert.hash().to_string());
    // The certificate profile the letter hashes cover.
    assert!(out.contains("CN=USER") && out.contains("OU=PARTNER") && out.contains("O=HOST"), "{out}");
    assert!(out.contains("9999"), "{out}");
    assert!(out.contains("CA:FALSE"), "{out}");
    assert!(out.contains("Non Repudiation") && out.contains("Digital Signature"), "{out}");
    assert!(out.contains("sha256WithRSAEncryption"), "{out}");
}

/// xmlsec1 resolves `#xpointer(//*[@authenticate='true'])` itself, canonicalises the
/// whole selected node set (several elements, one nested in an unsigned parent, with
/// inherited namespaces) and checks digest and signature: an independent check of the
/// subset C14N as well as of X002 (SC-003).
#[test]
fn x002_signature_verifies_with_xmlsec1() {
    if !have("xmlsec1") || !have("openssl") {
        return;
    }
    let key = SigningKey::from_pkcs8(shared_signing()).unwrap();
    let mut doc = Element::h005("ebicsResponse")
        .declare("", NS_H005)
        .declare("ds", NS_DS)
        .attr("Version", "H005")
        .child(
            Element::h005("header")
                .attr("authenticate", "true")
                .child(Element::h005("static").child(Element::h005("TransactionID").text("A & <B> \"c\"\r"))),
        )
        .child(Element::h005("AuthSignature"))
        .child(
            Element::h005("body")
                .child(
                    Element::h005("DataTransfer").child(
                        Element::h005("DataEncryptionInfo")
                            .attr("authenticate", "true")
                            .child(Element::h005("TransactionKey").text("AAAA")),
                    ),
                )
                .child(Element::h005("ReturnCode").attr("authenticate", "true").text("000000")),
        );
    auth::sign(&mut doc, &key).unwrap();
    // xmlsec1 verifies only an element named ds:Signature. AuthSignature has the same
    // type (ds:SignatureType) and is outside the signed set, so renaming it in the copy
    // changes nothing that is signed.
    let text = String::from_utf8(xml::write::document(&doc)).unwrap();
    assert_eq!(text.matches("AuthSignature>").count(), 2);
    let text =
        text.replace("<AuthSignature>", "<ds:Signature>").replace("</AuthSignature>", "</ds:Signature>");
    let file = tmp("x002-xmlsec.xml", text.as_bytes());
    let pkcs8 = tmp("x002-xmlsec.p8", &key.to_pkcs8().unwrap());
    let pem = run("openssl", &["pkey", "-inform", "DER", "-in", &pkcs8, "-pubout"], b"");
    let pem = tmp("x002-xmlsec.pub.pem", &pem);
    // `--lax-key-search`: KeyInfo stays empty in EBICS, the key is given here.
    let verify = |file: &str| {
        Command::new("xmlsec1")
            .args(["--verify", "--lax-key-search", "--pubkey-pem", &pem])
            .args(["--enabled-reference-uris", "empty,same-doc", file])
            .output()
            .unwrap()
    };
    let ok = verify(&file);
    assert!(ok.status.success(), "{}", String::from_utf8_lossy(&ok.stderr));
    // The third signed element (nested in an unsigned body) is covered too.
    let tampered = tmp("x002-xmlsec-tampered.xml", text.replace(">000000<", ">000001<").as_bytes());
    let bad = verify(&tampered);
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("REFERENCE"));
}

/// 004-settle-and-unpack/SR-007: archives another tool wrote, including one written as a
/// stream, where the sizes follow the data and only the central directory has them.
#[test]
fn unpack_reads_what_info_zip_writes() {
    if !have("zip") {
        return;
    }
    let long = "<Ntry/>".repeat(20_000);
    tmp("one.xml", long.as_bytes());
    tmp("two.xml", b"x");
    let dir = std::env::temp_dir().join(format!("ebics-kit-oracle-{}", std::process::id()));
    let zip = |args: &[&str]| {
        let out = Command::new("zip").args(args).current_dir(&dir).output().unwrap();
        assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
        out.stdout
    };
    let names = ["one.xml", "two.xml"];
    zip(&["-q", "plain.zip", names[0], names[1]]);
    zip(&["-q", "-0", "stored.zip", names[0], names[1]]);
    zip(&["-q", "-z", "comment.zip", names[0], names[1]]);
    let streamed = zip(&["-q", "-", names[0], names[1]]);
    let mut archives: Vec<Vec<u8>> = vec![streamed];
    for f in ["plain.zip", "stored.zip", "comment.zip"] {
        archives.push(std::fs::read(dir.join(f)).unwrap());
    }
    for (n, a) in archives.iter().enumerate() {
        let files = crate::unpack(a, &Limits::default()).unwrap_or_else(|e| panic!("archive {n}: {e}"));
        let got: Vec<_> = files.iter().map(|f| (f.name.as_deref().unwrap(), &*f.data)).collect();
        assert_eq!(got, [("one.xml", long.as_bytes()), ("two.xml", b"x")], "archive {n}");
    }
}

/// The other direction: the test bank's archives pass Info-ZIP's own check.
#[test]
fn info_zip_accepts_the_test_banks_archives() {
    if !have("zip") {
        return;
    }
    let ours = crate::testbank::zip(&[("a.xml", b"<a/>"), ("empty", b"")]);
    run("zip", &["-q", "-T", &tmp("ours.zip", &ours)], b"");
}
