+++
title = "Sans-I/O and async"
description = "Drive every EBICS exchange from your own HTTP client, sync or async, with ebics_kit::core."
weight = 50

[extra]
seo_title = "Async EBICS in Rust with a sans-I/O core"
+++

`Client` is a thin driver. Everything it does goes through `ebics_kit::core`, which
builds request bytes and reads response bytes and does nothing else: no socket, no
clock, no randomness of its own. Time and randomness come in through `Env`.

```rust
use ebics_kit::core::{download, Env};
use ebics_kit::{SystemRng, Timestamp, btf};

let mut rng = SystemRng;
let order = download::Order::btd(btf::de::CAMT_053.clone(), None);
let (mut request, mut step) = download::begin(&session, &order, &mut Env::new(Timestamp::now(), &mut rng))?;
let received = loop {
    let response = post(session.url(), request).await;
    match step.on_response(&session, &response)? {
        download::Next::Send(next, s) => (request, step) = (next, s),
        download::Next::Done(received) => break Some(received),
        download::Next::NoData => break None,
    }
};
```

The modules:

| Module | Exchanges |
|---|---|
| `core::download` | BTD, HAC (read it with `hac::Protocol::parse`), HTD, HKD, HAA, HPD; `Receipt` for the acknowledgement |
| `core::upload` | BTU, with `outcome_unknown()` on the state |
| `core::onboarding` | INI, HIA, HPB |
| `core::hev` | HEV |

States are plain values. With the feature `serde` they serialise, so a long transfer can
be persisted between steps. They hold ciphertext only, never decrypted data or keys.

A complete async driver with reqwest is in
[examples/README.md](https://github.com/hupe1980/ebics-kit/blob/main/examples/README.md#recipe-async-with-reqwest).
Whatever HTTP client you use, do what `transport::Ureq` does: HTTPS only, no redirects,
and a body limit of `session.limits().max_response_bytes`.
