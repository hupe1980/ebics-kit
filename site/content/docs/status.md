+++
title = "Status"
description = "What ebics-kit implements, how it is tested, and what a production bank still has to confirm."
weight = 80

[extra]
seo_title = "Status: supported EBICS features and tests"
+++

**Experimental.** Every exchange is tested end to end against the in-process test bank,
and the cryptography against xmllint, xmlsec1 and OpenSSL. ebics-kit has not yet talked to a
production bank. 

The API is settled: a breaking change needs a new 0.x version. A keyring file written by
one version opens in every later one.

## Implemented

| Area | Supported |
|---|---|
| Protocol | EBICS 3.0.2, schema H005; HEV (H000) |
| Onboarding | INI, HIA, HPB; RSA 3072 keys with self-signed certificates; letter in German and English; key import from PKCS#8 |
| Orders | BTU, BTD with date ranges, HAC, HTD, HKD, HAA, HPD, HEV |
| Key management | HCS (all three keys, no letter), SPR (suspension), restart after suspension; safe when the answer is lost |
| Algorithms | A006 (RSA-PSS SHA-256), X002 (RSA PKCS#1 v1.5 SHA-256), E002 (AES-128-CBC, RSA key transport) |
| Transfers | 1 MB segments, receipts, `outcome_unknown` for uploads; ZIP containers unpacked within limits |
| Customer protocol | HAC as typed steps and orders with a status, found by order ID or by file |
| Keyring | one file, AES-256-GCM, PBKDF2 600 000 rounds, atomic write, mode 0600 |
| Drivers | blocking `Client` (ureq, rustls); sans-I/O `core` for anything else |
| Test bank | in-process, with fault injection |
| Command line | `ebics`: onboarding, downloads, uploads, order status, HAC, HTD, HAA, HEV, HPD, key changes, suspension, passphrase change; `--json`; exit codes 0–5 |

## How it is tested

- End-to-end flows against the test bank: onboarding with a restart after every step,
  uploads and downloads from one byte to 2.5 MB (and 100 MB in release mode with `just large`), three-segment transfers, receipts, the three
  upload outcomes with the connection lost at every request, every order status, refusal messages; key changes with the answer lost before and after
  the bank applied them, and a crash between sending and saving.
- Security tests: tampered fields, foreign signatures, swapped segments, nonce reuse,
  clock checks, keyring tampering and file mode.
- Oracles: C14N against xmllint; X002 against xmlsec1 (three signed elements, one
  nested) and OpenSSL; A006 and E002 against OpenSSL; the letter
  hashes and the certificate profile against `openssl x509`; ZIP containers against Info-ZIP.
- The `ebics` command, in-process against the test bank: every command, every exit code,
  `--json`, atomic files and receipts, unknown upload outcomes, and that no output shows
  the passphrase or key material.
- Twelve fuzz targets, run in CI.

## Not supported

- EBICS 2.5 (H004) and earlier.
- Distributed electronic signatures (VEU: HVU, HVD, HVE, HVS) and signature classes
  other than single signature.
- Hardware tokens and smart cards.
- The bank side.
- Reading or writing ISO 20022 documents (pain, camt), other than the customer protocol.
