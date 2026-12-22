+++
title = "Onboarding"
description = "Keys, INI and HIA, the initialisation letter, the bank's keys and the hash check, resumable at every step."
weight = 20

[extra]
seo_title = "EBICS onboarding: INI, HIA, letter and HPB"
+++

## The steps

| State | What happened | Next step |
|---|---|---|
| `KeysCreated` | Three RSA 3072 keys with self-signed certificates: A006 (orders), X002 (requests), E002 (encryption) | `send_ini`, `send_hia` |
| `IniSent` / `HiaSent` | One of the two was sent | the other one |
| `LetterPending` | Both sent | print `letter()`, sign it, send it to the bank; wait for activation |
| `BankKeysOffered` | HPB returned the bank's keys, not yet trusted | compare the hashes, `confirm`, `accept` |
| `Ready` | The bank's keys are accepted | `session()` |
| `KeyChangePending` | New keys prepared, the change not yet confirmed | `send_key_change` |
| `Suspended` | The keys were suspended | `restart`, then onboard again |

The last two belong to [key changes and suspension](@/docs/key-management.md).

`Keyring::state().next_step()` says the same in one sentence. Every send is idempotent:
a second `send_ini` sends nothing and returns the order ID of the first.

```rust
use ebics_kit::{ExpectedHashes, Keyring, Lang, Subscriber};

let sub = Subscriber::new("https://ebics.bank.example/ebicsweb", "BANKHOST", "PARTNER1", "USER1")?;
let mut keyring = Keyring::create(sub)?;
keyring.send_ini(&mut transport)?;
keyring.send_hia(&mut transport)?;
std::fs::write("letter.html", keyring.letter().to_html(Lang::De))?;
keyring.save("acme.ebics", passphrase)?;

// Days later, after the bank activated the subscriber:
let mut keyring = Keyring::open("acme.ebics", passphrase)?;
let offered = keyring.fetch_bank_keys(&mut transport)?.clone();
println!("{offered}"); // the hashes, grouped as on the bank's letter
let typed = ExpectedHashes::parse(authentication_hash, encryption_hash)?;
keyring.accept(offered.confirm(&typed)?)?;
keyring.save("acme.ebics", passphrase)?;
```

`transport` is anything that implements `Transport`; `ebics_kit::transport::Ureq` is the
default.

## The hash check

The bank's keys arrive over the same connection an attacker would use, so they prove
nothing by themselves. The bank publishes their SHA-256 hashes on a second channel: its
letter, its portal or its EBICS documentation. `confirm` compares them; a mismatch names
both values and nothing is accepted. There is no way to skip the check.

## Before activation

Until the bank has activated the subscriber, HPB returns `091002` or `091004`.
`fetch_bank_keys` turns both into `ErrorKind::AwaitingActivation` and changes nothing,
so it is safe to call on a schedule.

## When the bank changes its keys

A request answered with `091008` fails with `ErrorKind::BankKeysChanged`. Call
`forget_bank_keys`, then `fetch_bank_keys` and confirm the new hashes from the bank's new
letter.

## When your keys expire

Replace them with HCS, signed by the current keys: no new letter. See
[key changes and suspension](@/docs/key-management.md).

## Existing keys

`Keys::import` takes three PKCS#8 keys from another EBICS client and issues fresh
certificates for them; `Keyring::with_keys` starts onboarding from there.
