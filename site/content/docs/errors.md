+++
title = "Errors"
description = "One actionable line per failure: the return code, the phase, the order ID and the next step."
weight = 40

[extra]
seo_title = "EBICS return codes and errors, and what to do"
+++

Every failure is one `ebics_kit::Error`. Its `Display` is one line: the operation, the
phase, what happened and what to do.

```text
upload SCT/-/-/pain.001, transfer segment 2/3: bank returned 091103 EBICS_TX_MESSAGE_REPLAY — the timestamp is outside the bank's tolerance; check the system clock (NTP). Order ID A0X7
```

## Reading an error in code

| Method | Gives |
|---|---|
| `kind()` | `ErrorKind`, to match on |
| `return_code()` | the bank's `ReturnCode` (six digits, name, meaning), if any |
| `phase()` | initialisation, transfer segment n of m, receipt, key management, HEV |
| `order_id()` | the order ID, once the bank assigned one |
| `outcome_unknown()` | whether the order may have reached the bank: an upload, a key change (HCS) or a suspension (SPR) |
| `is_retryable()` | whether sending the same request again is safe |

## The common ones

| What you see | Meaning | What to do |
|---|---|---|
| `061001 EBICS_AUTHENTICATION_FAILED` | The bank could not verify the request signature | Check that the bank activated the subscriber and that the keyring's X002 key is the one sent with HIA |
| `091002 EBICS_INVALID_USER_OR_USER_STATE` | Unknown, not yet activated or blocked subscriber | Send the signed letter; ask the bank to activate the user |
| `091005 EBICS_INVALID_ORDER_IDENTIFIER` | The BTF is not permitted for this subscriber | Compare with `haa()` and `htd()` |
| `BankKeysChanged` (`091008`) | The bank changed its keys | `forget_bank_keys`, fetch and confirm the new ones |
| `091103 EBICS_TX_MESSAGE_REPLAY` | Timestamp outside the tolerance, or a nonce reused | Check the system clock (NTP) |
| `091115 EBICS_ORDERID_ALREADY_EXISTS` | The bank already has this content; an earlier attempt arrived | Look it up with `hac(range)`; do not send it again |
| `090005` | No data | Not an error: `download` returns `Ok(None)` |
| `AwaitingActivation` | HPB before the bank activated the subscriber | Wait; send the letter if you have not |
| `NotReady` | The keyring cannot place orders yet: onboarding unfinished, or a key change unresolved | Do what the message says (`state().next_step()`) |
| `Suspended` | The keys were suspended with SPR | `restart`, then onboard again |
| `NotEbics` | The server answered with something else: a login page, a proxy error | Check the URL |
| `Untrusted` | A response failed verification; nothing in it was used | If it repeats, ask the bank whether its keys changed |
| `Limit` | A response exceeded a `Limits` bound | Raise the limit if the bank is right |
| `Container` | A ZIP container is damaged or uses something banks do not | `data` still holds the archive: store it, and ask the bank |
| `Integrity` | Downloaded data failed a check (zlib, padding, segment order) | Nothing was acknowledged; download again |

After an unknown outcome, what to do depends on the order: look an upload up with
`hac(range)` before sending it again; call `send_key_change` again after HCS, which asks the bank first; send
SPR again, which is harmless. The message says which.

Text the bank sends (`ReportText`) is quoted with control characters and bidirectional
overrides escaped, so it cannot forge lines in a log.
