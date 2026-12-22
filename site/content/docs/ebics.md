+++
title = "How EBICS works"
description = "EBICS in ten minutes: subscribers, partner and host IDs, the three keys, the initialisation letter, BTFs, transactions, receipts and return codes."
weight = 15

[extra]
seo_title = "How EBICS works: keys, letter, BTF, order types, HAC"
+++

EBICS (Electronic Banking Internet Communication Standard) is how companies in Germany,
Austria, Switzerland and France exchange files with their banks. It is a file transfer
protocol with strong signatures, not a payment format: what travels are ISO 20022
documents such as pain.001 (credit transfers) and camt.053 (statements). The standard
belongs to EBICS SCRL; version 3.0 uses the XML schema **H005**.

## Who is who

| Term | Meaning | Where it comes from |
|---|---|---|
| **Host ID** | the bank's EBICS system | the bank's access letter |
| **Partner ID** (Kunden-ID) | the customer, usually a company | the access letter |
| **User ID** (Teilnehmer-ID) | a person or system acting for the partner | the access letter |
| **Subscriber** | one user of one partner at one host, with its own keys | you, at onboarding |
| **URL** | where requests go; HTTPS, one POST per message | the access letter |

A partner may have several users, each with their own keys and permissions. ebics-kit
calls the four identifiers together a `Subscriber`.

## Three keys

Each subscriber holds three RSA key pairs, each for one job:

| Key | Version | Signs or protects |
|---|---|---|
| Signature | A006 | the order itself: "I want this payment executed" |
| Authentication | X002 | every request: "this message comes from me" |
| Encryption | E002 | the bank encrypts downloads for it |

The bank has an authentication and an encryption key too. Every request carries an X002
signature, every response carries the bank's, and all order data is encrypted, on top of
TLS.

## Onboarding and the letter

The bank must learn your public keys, and you must learn the bank's, without trusting
the network:

1. **INI** sends your signature key, **HIA** your authentication and encryption keys.
2. You print the **initialisation letter**: the SHA-256 hashes of your keys. You sign it
   and send it to the bank by post or upload it to its portal.
3. The bank compares the hashes with what arrived and **activates** you.
4. **HPB** fetches the bank's keys. You compare their hashes with the ones the bank
   published on a second channel before trusting them.

The letter is the second channel in one direction, the bank's published hashes in the
other. An attacker on the network can swap keys, but not the paper.

## Orders and BTFs

Every exchange is an **order**. Administrative orders have short names (INI, HPB, HAC).
Files are described by a **BTF**, a business transaction format with five parts:

```text
SCT / DE / - / - / pain.001       a SEPA credit transfer, German scope
EOP / DE / - / ZIP / camt.053     end-of-period statements, zipped
```

BTFs replace the three-letter order types of EBICS 2.5 (CCT, C53, …). Uploads are
**BTU**, downloads **BTD**.

## Transactions

A transfer is a transaction of several requests:

1. **Initialisation**: the order, its signature, the encrypted transaction key. The bank
   answers with a transaction ID and, for uploads, an order ID.
2. **Transfer**: the data in segments of up to one megabyte each.
3. **Receipt** (downloads only): you tell the bank whether you stored the data. Until it
   gets a positive receipt, the bank offers the same data again.

The **order ID** is the bank's receipt for an upload. HAC, the customer protocol,
reports what the bank did with it later.

## Return codes

Every answer carries two six-digit codes: a technical one for the message and a business
one for the order, and the same digits can mean different things in each. `000000` is
success, `01…` and `03…` are notes and warnings, `06…` and `09…` are errors: `091002`
(subscriber not activated), `091103` (timestamp outside the bank's tolerance). `090005`
just means "no data". ebics-kit names each
code and, where it can, says what to do; see [errors](@/docs/errors.md).

## Versions

| Version | Schema | Status |
|---|---|---|
| 2.4 | H003 | superseded |
| 2.5 | H004 | being phased out; Switzerland ended it in November 2026 |
| 3.0 | H005 | current; the only one ebics-kit speaks |

**HEV** asks a bank which versions it speaks, without keys or onboarding.
