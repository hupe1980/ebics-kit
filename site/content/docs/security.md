+++
title = "Security"
description = "What ebics-kit verifies, how it keeps keys, and what it relies on you for."
weight = 70

[extra]
seo_title = "Security: how EBICS responses and keys are protected"
+++

## What is verified

- **Every bank response** carries an X002 signature over the elements marked
  `authenticate="true"`. ebics-kit canonicalises exactly those (C14N 1.0), checks the
  digest and the signature against the accepted bank key, and only then reads anything.
  Fields are read only from signed elements; a second signed copy of an element is
  refused.
- **The encryption key digest** in a response must name your key.
- **One gap in EBICS itself:** a response's order data is not under the bank's
  signature; the specification signs the header, the transaction key and the return
  codes. The data is decrypted with the signed transaction key, its segments must arrive
  in the signed order, and its zlib checksum must match, so tampering garbles it rather
  than forging content. Beyond that it rests on TLS.
- **Downloaded data** is decrypted only after every segment arrived and verified, in
  order. The zlib stream must end exactly, with a matching checksum, under the
  `max_order_data_bytes` limit. All decryption failures look the same.
- **ZIP containers**: every entry's size and CRC-32, and that its two headers agree, before
  the first is returned. Count and total size are bounded (`max_files`,
  `max_unpacked_bytes`). Entry names are data, never paths.
- **The bank's keys** are accepted only after `confirm` compared their SHA-256 hashes
  with the ones you typed in from the bank's letter.
- **XML** from the bank may not contain a DOCTYPE, entities, processing instructions or
  CDATA, and its depth, element count and attribute count are bounded.

## How keys are kept

- The keyring file is AES-256-GCM over everything, keyed by PBKDF2-HMAC-SHA256 with
  600 000 rounds from a passphrase of at least 12 characters. The header is
  authenticated too. It is written to a temporary file and renamed, with mode 0600.
- Private keys live in memory that is wiped on drop. `Debug` prints no key material;
  serialised transaction states hold ciphertext only.

## Transport

HTTPS only, rustls with aws-lc-rs and the platform's certificate store, no redirects,
a response size limit and timeouts. aws-lc-rs is the only cryptography provider, for
EBICS and for TLS.

## What it relies on you for

- The certificate hashes you confirm come from a second channel, never from the same
  connection.
- The passphrase stays out of source code and logs.
- The system clock is right: the bank refuses requests outside its tolerance.

## Testing

Signatures, encryption and canonicalisation are checked against xmllint, xmlsec1 and
OpenSSL in CI, ZIP containers against Info-ZIP. Every parser of bank bytes is fuzzed: XML, the response envelope, key management,
HPB, the info orders, HEV, the order-data pipeline, certificates, letter hashes, the
keyring file, the customer protocol and ZIP containers.

Report vulnerabilities privately through
[GitHub security advisories](https://github.com/hupe1980/ebics-kit/security/advisories/new).
