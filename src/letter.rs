//! The initialisation letter ([S §4.4.1.2]): the hashes of the subscriber's certificates,
//! printed, signed and sent to the bank. Text and HTML, German and English.

use core::fmt;

use crate::date::Timestamp;
use crate::keys::{CertHash, Keys};
use crate::session::Subscriber;

/// The letter's language.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    /// German.
    De,
    /// English.
    En,
}

/// The initialisation letter for INI (A006) and HIA (X002, E002).
///
/// `Display` prints the English text; [`to_text`](Self::to_text) and
/// [`to_html`](Self::to_html) take a language. Print the HTML from a browser.
#[derive(Debug, Clone)]
pub struct Letter {
    subscriber: Subscriber,
    created: Timestamp,
    hashes: [(&'static str, &'static str, CertHash); 3],
}

struct Words {
    title: &'static str,
    intro: &'static str,
    host: &'static str,
    partner: &'static str,
    user: &'static str,
    date: &'static str,
    version: &'static str,
    hash: &'static str,
    signature_key: &'static str,
    auth_key: &'static str,
    enc_key: &'static str,
    confirm: &'static str,
    place: &'static str,
    sign: &'static str,
}

const EN: Words = Words {
    title: "EBICS initialisation letter",
    intro: "I confirm that the following keys were sent to the bank with EBICS INI and HIA.",
    host: "Host ID",
    partner: "Partner ID",
    user: "User ID",
    date: "Created",
    version: "Version",
    hash: "Hash (SHA-256 of the certificate)",
    signature_key: "Signature key",
    auth_key: "Authentication key",
    enc_key: "Encryption key",
    confirm: "Please activate the subscriber.",
    place: "Place, date",
    sign: "Signature of the subscriber",
};

const DE: Words = Words {
    title: "EBICS-Initialisierungsbrief",
    intro: "Ich bestätige, dass die folgenden Schlüssel mit EBICS INI und HIA an die Bank übermittelt wurden.",
    host: "Host-ID",
    partner: "Kunden-ID",
    user: "Teilnehmer-ID",
    date: "Erstellt",
    version: "Version",
    hash: "Hashwert (SHA-256 des Zertifikats)",
    signature_key: "Signaturschlüssel",
    auth_key: "Authentifikationsschlüssel",
    enc_key: "Verschlüsselungsschlüssel",
    confirm: "Bitte schalten Sie den Teilnehmer frei.",
    place: "Ort, Datum",
    sign: "Unterschrift des Teilnehmers",
};

impl Letter {
    pub(crate) fn new(subscriber: &Subscriber, keys: &Keys, created: Timestamp) -> Self {
        Self {
            subscriber: subscriber.clone(),
            created,
            hashes: [
                ("signature", "A006", keys.signature_certificate().hash()),
                ("authentication", "X002", keys.authentication_certificate().hash()),
                ("encryption", "E002", keys.encryption_certificate().hash()),
            ],
        }
    }

    fn words(lang: Lang) -> &'static Words {
        match lang {
            Lang::De => &DE,
            Lang::En => &EN,
        }
    }

    fn key_name(w: &Words, which: &str) -> &'static str {
        match which {
            "signature" => w.signature_key,
            "authentication" => w.auth_key,
            _ => w.enc_key,
        }
    }

    fn created(&self) -> String {
        let s = self.created.to_string();
        format!("{} {} UTC", &s[..10], &s[11..16])
    }

    /// Plain text.
    #[must_use]
    pub fn to_text(&self, lang: Lang) -> String {
        let w = Self::words(lang);
        let s = &self.subscriber;
        let mut out = format!(
            "{}\n\n{}\n\n{:<14} {}\n{:<14} {}\n{:<14} {}\n{:<14} {}\n",
            w.title,
            w.intro,
            w.host,
            s.host(),
            w.partner,
            s.partner(),
            w.user,
            s.user(),
            w.date,
            self.created()
        );
        for (which, version, hash) in &self.hashes {
            let [a, b] = hash.letter_lines();
            out.push_str(&format!(
                "\n{} ({} {version})\n{}\n  {a}\n  {b}\n",
                Self::key_name(w, which),
                w.version,
                w.hash
            ));
        }
        out.push_str(&format!(
            "\n{}\n\n\n______________________    ______________________\n{:<26}{}\n",
            w.confirm, w.place, w.sign
        ));
        out
    }

    /// A printable HTML page; every value is escaped.
    #[must_use]
    pub fn to_html(&self, lang: Lang) -> String {
        fn h(s: &str) -> String {
            let mut out = String::new();
            crate::xml::write::escape_attr(s, &mut out);
            out.replace('>', "&gt;")
        }
        let w = Self::words(lang);
        let s = &self.subscriber;
        let lang_code = match lang {
            Lang::De => "de",
            Lang::En => "en",
        };
        let mut rows = String::new();
        for (which, version, hash) in &self.hashes {
            let [a, b] = hash.letter_lines();
            rows.push_str(&format!(
                "<section><h2>{} <small>{} {version}</small></h2><p>{}</p><pre>{a}\n{b}</pre></section>\n",
                h(Self::key_name(w, which)),
                h(w.version),
                h(w.hash)
            ));
        }
        format!(
            "<!DOCTYPE html>\n<html lang=\"{lang_code}\"><head><meta charset=\"utf-8\"><title>{title}</title>\n<style>body{{font:11pt/1.4 system-ui,sans-serif;max-width:42em;margin:2em auto}}pre{{font:13pt ui-monospace,monospace;letter-spacing:.05em}}table td{{padding:.1em 1em .1em 0}}.sign{{display:flex;gap:4em;margin-top:5em}}.sign div{{border-top:1px solid;flex:1;padding-top:.3em}}</style></head>\n<body><h1>{title}</h1><p>{intro}</p>\n<table><tr><td>{hl}</td><td>{host}</td></tr><tr><td>{pl}</td><td>{partner}</td></tr><tr><td>{ul}</td><td>{user}</td></tr><tr><td>{dl}</td><td>{date}</td></tr></table>\n{rows}<p>{confirm}</p><div class=\"sign\"><div>{place}</div><div>{sign}</div></div></body></html>\n",
            title = h(w.title),
            intro = h(w.intro),
            hl = h(w.host),
            host = h(s.host().as_str()),
            pl = h(w.partner),
            partner = h(s.partner().as_str()),
            ul = h(w.user),
            user = h(s.user().as_str()),
            dl = h(w.date),
            date = h(&self.created()),
            confirm = h(w.confirm),
            place = h(w.place),
            sign = h(w.sign),
        )
    }

    /// The certificate hashes: signature, authentication, encryption.
    #[must_use]
    pub fn hashes(&self) -> [CertHash; 3] {
        [self.hashes[0].2, self.hashes[1].2, self.hashes[2].2]
    }
}

impl fmt::Display for Letter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_text(Lang::En))
    }
}
