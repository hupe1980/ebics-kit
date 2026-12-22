+++
title = "Testing"
description = "An in-process EBICS bank for your own tests, with fault injection."
weight = 60

[extra]
seo_title = "Test EBICS code without a bank"
+++

The feature `testbank` brings `ebics_kit::testbank::TestBank`: an EBICS bank that lives in
your test process and implements `Transport`. It checks every signature, digest and nonce
the way a bank does, and it signs and encrypts its answers.

```toml
[dev-dependencies]
ebics-kit = { version = "0.2", features = ["testbank"] }
```

```rust
use ebics_kit::testbank::{Fault, TestBank};
use ebics_kit::{Client, DateRange, btf};

let bank = TestBank::new();
let keyring = bank.onboard("PARTNER1", "USER1")?; // INI, HIA, activation, HPB, hash check
let mut client = Client::with_transport(keyring.session()?, bank.clone());

bank.add_download(&btf::de::CAMT_053, statement_bytes);
bank.inject_after(1, Fault::AnswerLost);          // the bank takes the segment, the answer is lost
let e = client.upload(&btf::de::SCT, &pain001).unwrap_err();
assert!(e.outcome_unknown());                     // the client cannot know …
let protocol = client.hac(DateRange::last_days(1))?;
assert!(protocol.find(&pain001).is_some());       // … until it asks the bank
```

| Method | For |
|---|---|
| `onboard`, `onboard_with` | a ready keyring in one call |
| `activate`, `auto_activate` | the bank clerk's step |
| `add_download`, `permit_upload` | data and permissions |
| `set_status` | what the customer protocol says about an upload |
| `testbank::zip` | a ZIP container to add as a download |
| `set_segment_chars` | multi-segment transfers with small data |
| `inject`, `inject_after` | `ConnectionLost`, `AnswerLost`, `Technical`, `Business`, `Http`, `Tamper`, `ForeignSignature` |
| `uploads`, `pending_downloads`, `requests`, `is_active`, `key_changes` | assertions |

Test keys are generated once per process and shared, so a test suite stays fast.
