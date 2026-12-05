+++
title = "Testing"
description = "An in-process EBICS bank for your own tests, with fault injection."
weight = 60
+++

The feature `testbank` brings `ebics_kit::testbank::TestBank`: an EBICS bank that lives in
your test process and implements `Transport`. It checks every signature, digest and nonce
the way a bank does, and it signs and encrypts its answers.

```toml
[dev-dependencies]
ebics-kit = { version = "0.1", features = ["testbank"] }
```

```rust
use ebics_kit::testbank::{Fault, TestBank};
use ebics_kit::{Client, btf};

let bank = TestBank::new();
let keyring = bank.onboard("PARTNER1", "USER1")?; // INI, HIA, activation, HPB, hash check
let mut client = Client::with_transport(keyring.session()?, bank.clone());

bank.add_download(&btf::de::CAMT_053, statement_bytes);
bank.inject_after(1, Fault::AnswerLost);          // the bank takes the segment, the answer is lost
let e = client.upload(&btf::de::SCT, &pain001).unwrap_err();
assert!(e.outcome_unknown());                     // the client cannot know …
assert_eq!(bank.uploads().len(), 1);              // … but the bank does hold the order
```

| Method | For |
|---|---|
| `onboard`, `onboard_with` | a ready keyring in one call |
| `activate`, `auto_activate` | the bank clerk's step |
| `add_download`, `permit_upload` | data and permissions |
| `set_segment_chars` | multi-segment transfers with small data |
| `inject`, `inject_after` | `ConnectionLost`, `AnswerLost`, `Technical`, `Business`, `Http`, `Tamper`, `ForeignSignature` |
| `uploads`, `pending_downloads`, `requests`, `is_active`, `key_changes` | assertions |

Test keys are generated once per process and shared, so a test suite stays fast.
