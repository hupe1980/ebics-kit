+++
title = "Getting started"
description = "Add ebics-kit, onboard once, then download statements and upload payment files."
weight = 10

[extra]
seo_title = "Getting started with EBICS 3.0 in Rust"
+++

EBICS 3.0 moves SEPA payment files to the bank and statements back, signed and
encrypted. New to it? Read [how EBICS works](@/docs/ebics.md) first.

What you need from the bank: an EBICS contract and its access letter with the **URL**,
the **host ID**, your **partner ID** and **user ID**.

## Add the crate

```toml
[dependencies]
ebics-kit = "0.2"
```

The default feature `ureq` brings the blocking HTTPS client. Rust 1.88 or newer.
No Rust? [The `ebics` command](@/docs/cli.md) does the same from the shell.

## Check the bank

HEV needs no keys. It tells whether the URL and host ID are right and whether the bank
speaks EBICS 3.0:

```rust
let mut https = ebics_kit::transport::Ureq::new(1 << 20)?;
let host = ebics_kit::HostId::new("BANKHOST")?;
let versions = ebics_kit::hev(&mut https, "https://ebics.bank.example/ebicsweb", &host)?;
assert!(versions.iter().any(|v| v.protocol == "H005"));
```

The answer is unsigned: it catches a typo, it proves nothing.

## Onboard once

Onboarding creates three key pairs, sends the public keys to the bank (INI, HIA), prints
a letter you sign and post, and, once the bank has activated you, fetches the bank's
keys (HPB). You accept them only after comparing their hashes with the ones the bank
published. The [onboarding guide](@/docs/onboarding.md) walks through it; the result is
one encrypted keyring file.

## Then, every day

```rust
use ebics_kit::{Client, Keyring, btf};

let keyring = Keyring::open("acme.ebics", passphrase)?;
let mut bank = Client::new(keyring.session()?)?;

while let Some(statement) = bank.download(&btf::de::CAMT_053)? {
    for file in statement.files()? {
        store(&file.data)?;
    }
    statement.acknowledge()?;
}

let order_id = bank.upload(&btf::de::SCT, &pain001)?;
```

`files()` unpacks the ZIP banks send statements in; `statement.data` is the download as the
bank sent it. If an upload ends with an unknown outcome,
[ask the customer protocol](@/docs/transfers.md#uploads) before sending it again. Reading and writing the ISO 20022 XML is not part of
this crate.

## Try it without a bank

The feature `testbank` brings an in-process EBICS bank. Both examples run against it:

```console
cargo run --example onboarding --features testbank
cargo run --example quickstart --features testbank
```
