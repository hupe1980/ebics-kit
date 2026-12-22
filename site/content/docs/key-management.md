+++
title = "Key changes and suspension"
description = "Replace all three subscriber keys with HCS without a new letter, suspend compromised keys with SPR, and start over. Safe when the connection breaks."
weight = 25

[extra]
seo_title = "EBICS key change (HCS) and suspension (SPR)"
+++

Keys do not last forever. Certificates expire, staff leave, a laptop goes missing.
EBICS has two answers: **change** the keys while the old ones are still trusted, or
**suspend** the subscriber when they may not be.

| Situation | Do | Order | Letter needed |
|---|---|---|---|
| Keys near expiry, routine rotation | change the keys | HCS | no |
| Keys may be compromised | suspend, then onboard again | SPR, then INI and HIA | yes |
| The bank changed *its* keys | accept its new keys | HPB | the bank's |

## Changing the keys

HCS (EBICS 3.0.2, chapter 4.6.1) sends three new public keys in one ordinary upload,
signed with the current signature key and authenticated with the current
authentication key. The bank trusts the new keys because the old ones vouched for them,
so there is no letter and no waiting for activation.

```rust
let mut keyring = Keyring::open("acme.ebics", passphrase)?;
keyring.prepare_key_change()?;            // new keys, held next to the current ones
keyring.save("acme.ebics", passphrase)?;  // on disk before anything is sent
match keyring.send_key_change(&mut transport)? {
    KeyChange::Changed(order_id) => println!("the bank holds the new keys ({order_id})"),
    KeyChange::AlreadyActive => println!("an earlier attempt had already reached the bank"),
    _ => {}
}
keyring.save("acme.ebics", passphrase)?;
```

```console
$ ebics change-keys
```

### When the answer is lost

If the bank applied the change but you kept the old keys, you would be locked out.
ebics-kit prevents that:

- The new keys are saved **before** HCS is sent, so a crash never loses them.
- After an unknown outcome the keyring refuses orders. The next `send_key_change` first
  asks the bank which keys it holds (an HAA signed with the new keys): if it accepts
  them, the change is done (`KeyChange::AlreadyActive`); if not, HCS goes out again.
- If the bank refuses the change, the new keys are discarded.

## Suspending

SPR (chapter 4.5.2) tells the bank to stop accepting the current keys. It cannot be
undone: the subscriber onboards again with new keys and a new letter.

```rust
let order_id = keyring.suspend(&mut transport)?;
keyring.save("acme.ebics", passphrase)?;
// Later, to come back:
keyring.restart()?;                       // new keys, same subscriber, state KeysCreated
```

```console
$ ebics suspend                 # asks you to type the user ID
$ ebics setup --new-keys        # new keys, INI, HIA, a new letter
```

If the answer is lost, suspending again is harmless.

The keyring passphrase is local and unrelated: change it with
`keyring.save(path, new_passphrase)` or `ebics passphrase`.
