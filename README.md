# ebics-kit

**EBICS 3.0 (H005) for Rust: onboard with a bank, upload payment files, download
statements. A sans-I/O core with a blocking client on top.**

[![CI](https://github.com/hupe1980/ebics-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/hupe1980/ebics-kit/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#license)
[![unsafe](https://img.shields.io/badge/unsafe-forbidden-success)](https://github.com/hupe1980/ebics-kit/blob/main/src/lib.rs)

**[Documentation](https://hupe1980.github.io/ebics-kit/) · [API reference](https://docs.rs/ebics-kit)**

> 🧪 **Experimental.** Every exchange is tested end to end against an in-process bank,
> and the cryptography is checked against xmllint, xmlsec1 and OpenSSL. It has not yet talked to
> a production bank. The API is settled: a breaking change needs a new 0.x version.

EBICS is the channel German, Austrian, Swiss and French companies use to send SEPA
payment files (pain.001, pain.008) to their bank and fetch account statements (camt.052,
camt.053, camt.054) back. ebics-kit is the customer side.

```rust,no_run
use ebics_kit::{Client, Keyring, btf};

fn main() -> Result<(), ebics_kit::Error> {
    let keyring = Keyring::open("acme.ebics", "a long passphrase")?;
    let mut bank = Client::new(keyring.session()?)?;

    // Statements: store first, then acknowledge. Unacknowledged data stays at the bank.
    let mut n = 0;
    while let Some(statement) = bank.download(&btf::de::CAMT_053)? {
        for file in statement.files()? {
            n += 1;
            std::fs::write(format!("camt053-{n}.xml"), &file.data).expect("disk");
        }
        statement.acknowledge()?;
    }

    // A payment file. The order ID is the bank's receipt.
    let order = bank.upload(&btf::de::SCT, &std::fs::read("pain001.xml").expect("disk"))?;
    println!("the bank holds order {order}");
    Ok(())
}
```

The keyring comes from onboarding, once per subscriber: keys, INI, HIA, the signed
letter, then the bank's keys checked against the hashes the bank published.
[`examples/onboarding.rs`](https://github.com/hupe1980/ebics-kit/blob/main/examples/onboarding.rs) walks through it.

No Rust at hand? The [`ebics` command](https://hupe1980.github.io/ebics-kit/docs/cli/) does the same from the shell:

```console
$ brew install hupe1980/tap/ebics      # or: cargo install ebics-kit --features cli
$ ebics setup --url https://ebics.bank.example/ebicsweb --host BANKHOST --partner P1 --user U1
$ ebics accept
$ ebics download camt.053 --unpack --dir statements
$ ebics upload sct pain001.xml
$ ebics orders pain001.xml      # does the bank hold it?
$ ebics change-keys             # a year later: new keys, no letter
```

## What it does

| | |
|---|---|
| **Onboarding** | RSA 3072 keys with self-signed certificates; INI, HIA, HPB; the initialisation letter (text and HTML, German and English); bank keys accepted only after a hash check. Every step is idempotent and survives a restart. |
| **Uploads** (BTU) | A006 signature, E002 encryption, 1 MB segments. Three outcomes: the bank holds the order, it refused it, or nobody knows (`Error::outcome_unknown`). `client.hac(range)?.find(&file)` then tells whether the bank has it. |
| **Downloads** (BTD) | Every segment verified, then decrypted and inflated with strict checks. `acknowledge` or `reject`; nothing is acknowledged by itself. Date ranges. `files` unpacks ZIP containers within limits. |
| **Key changes** | HCS replaces all three keys without a new letter; SPR suspends compromised keys. A lost answer never locks you out: the keyring asks the bank which keys it holds before sending again. |
| **Customer protocol and info** | HAC, typed: accepted, waiting for signatures, rejected, cancelled, by order ID or by file. HTD, HKD, HAA, HPD, HEV (also before onboarding: `ebics_kit::hev`). `refresh_rights` makes an order the bank does not permit fail before anything is sent. |
| **BTF presets** | `btf::de` (SCT, SCT Inst, SDD Core, SDD B2B, camt.052/053/054, pain.002) and `btf::ch`; by name with `btf::preset("camt.053")` (also old order types such as `C53`); `"EOP/DE/-/ZIP/camt.053".parse::<Btf>()`. |
| **Keyring** | One file: AES-256-GCM over everything, PBKDF2-HMAC-SHA256 with 600 000 rounds, written atomically with mode 0600. |
| **Errors** | One line saying what happened and what to do, with the return code's name, the phase and the order ID. Bank text is escaped. |
| **Test bank** (feature `testbank`) | An in-process EBICS bank for your own tests: onboarding, uploads, downloads, fault injection. |

## Design

- **Sans-I/O core.** `ebics_kit::core` builds requests and reads responses; it opens no
  socket, reads no clock and draws no randomness on its own. Drive it from async code
  ([recipe](https://github.com/hupe1980/ebics-kit/blob/main/examples/README.md#recipe-async-with-reqwest)) or with the blocking
  `Client`.
- **Verify, then read.** A bank response is used only after its X002 signature over the
  exact signed elements checked out. Fields are read only from signed elements.
- **One crypto stack.** [aws-lc-rs](https://github.com/aws/aws-lc-rs) for EBICS and, via
  rustls, for TLS. No OpenSSL, no `ring`. HTTPS only, the platform's certificate store,
  no redirects.
- **Bounded.** Every response, segment count, XML depth, inflated size and archive has a limit
  (`Limits`); every parser of bank bytes is fuzzed.

## Features

| Feature | Default | Adds |
|---|---|---|
| `ureq` | yes | `Client::new` over HTTPS (ureq, rustls) |
| `serde` | no | `Serialize`/`Deserialize` for transaction states, IDs, `Btf`, dates, rights |
| `jiff` | no | conversions between `Date`/`Timestamp` and jiff |
| `time` | no | conversions between `Date`/`Timestamp` and time |
| `testbank` | no | `ebics_kit::testbank`, the in-process bank |
| `cli` | no | the `ebics` command (clap, rpassword); the library never builds them otherwise |

Rust 1.88 or newer.

## Scope

EBICS 3.0.2 (H005) only: every bank that offers EBICS offers 3.0, and Switzerland ended
2.5 in November 2026. Not included: distributed signatures (VEU), the bank side, and
reading or writing payment files and statements (ISO 20022).

## License

Dual-licensed under [MIT](https://github.com/hupe1980/ebics-kit/blob/main/LICENSE-MIT) or [Apache-2.0](https://github.com/hupe1980/ebics-kit/blob/main/LICENSE-APACHE).
