# Changelog

## 0.1.1 (2026-12-05)

- **The `ebics` command**, behind the feature `cli`: onboarding, downloads, uploads, the
  customer protocol, key changes and suspension from the shell; `--json`; exit codes 0–4.
  `brew install hupe1980/tap/ebics`, `cargo install ebics-kit --features cli`, or a
  binary from the GitHub release (Linux, macOS, Windows; checksums, SBOM, provenance).

## 0.1.0 (2026-12-05)

The first client. Breaking: everything except `is_order_id` is new, and `std` is now
required.

- **Onboarding**: RSA 3072 keys with self-signed certificates, INI, HIA, HPB, the
  initialisation letter (text and HTML, German and English), bank keys accepted only
  after a hash check. `Keyring` resumes after a restart.
- **Key management**: HCS (all three keys, no letter) and SPR (suspension), safe when the
  answer is lost; `restart` after a suspension.
- **Orders**: `Client` with `upload` (BTU), `download` and `download_range` (BTD) with
  explicit `acknowledge`/`reject`, `hac`, `htd`, `hkd`, `haa`, `hpd`, `hev`,
  `refresh_rights`; `ebics_kit::hev` before onboarding.
- **Sans-I/O**: `ebics_kit::core` runs the same exchanges for async drivers.
- **Cryptography**: X002, A006 and E002 on aws-lc-rs; strict verification over the exact
  signed elements; limits on every response.
- **Keyring file**: AES-256-GCM, PBKDF2-HMAC-SHA256 with 600 000 rounds, atomic write
  with mode 0600.
- **Errors**: one actionable line with the return code's name, phase and order ID;
  `outcome_unknown` when an order may have reached the bank.
- **BTFs**: `btf::de` and `btf::ch` presets, `btf::preset` by name (also old order types
  such as `C53`), `Btf: FromStr`.
- **Dates**: `Date`, `DateRange`, `Timestamp`, with optional `jiff` and `time` conversions.
- **Test bank** (feature `testbank`): an in-process EBICS bank with fault injection.
- MSRV 1.88.

## 0.0.1 (2026-12-05)

- `is_order_id`: the EBICS order ID format (`OrderIDType`, H005).
