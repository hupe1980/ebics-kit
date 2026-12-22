# AGENTS.md

How to work in this repository, for a coding agent. The rules are the same for people.

## Build and test

```console
just doctor   # what is missing on this machine
just test     # every test, both examples
just lint     # clippy and rustdoc, warnings as errors
just fmt      # rustfmt
just oracle   # C14N, X002, A006, E002, letter hash and ZIP against xmllint, xmlsec1, openssl, zip
just fuzz 60  # every fuzz target for 60 s (nightly, cargo-fuzz)
just ci       # everything CI gates on: fmt, lint, tests, MSRV 1.88, deny, one crypto stack
```

The in-process bank behind the tests and examples is `ebics_kit::testbank` (feature
`testbank`). A new protocol path gets its server side there first, then a test in
`tests/flows.rs` or `tests/security.rs`.

The `ebics` command is `src/bin/ebics/` behind the feature `cli`: a thin driver over
`Keyring` and `Client`, tested in-process in `src/bin/ebics/tests.rs`. Protocol logic
belongs in the library, never in the command. `just library-alone` keeps clap out of
every other feature.

## Rules

- **Sans-I/O core.** `ebics_kit::core` does no I/O and reads no clock: time and
  randomness come in through `Env`. Only `Client`, `Keyring::{open,save}` and
  `transport` touch the outside.
- **Verify before reading.** A field of a bank response is read only from an element
  that `auth::signed` returns, after `auth::verify` passed. Decrypt only verified data.
- **One crypto stack.** aws-lc-rs for EBICS and TLS. `ring`, `openssl` and `chrono`
  are banned in `deny.toml`.
- **Secrets stay secret.** Private keys live in `Zeroizing`; `Debug` redacts; nothing
  secret is serialised. Error text escapes what the bank sent.
- **Refuse rather than guess.** Unknown input is refused with an error that names it.
- **A protocol rule cites its source**: the spec chapter (`[S §5.6]`) or the XSD type.
- **Hard cuts.** Nothing is deprecated first; a breaking change says so in
  `CHANGELOG.md`.
- **Docs are not backlogs.** READMEs and the site describe what exists, briefly.

## Never touch

- The EBICS specification and XSDs: the EBICS SCRL's, for local reading only. Never
  commit or quote them at length. `EBICS_XSD_DIR` points the schema test at a local copy.
- libeufin or any other AGPL code: do not read it into this repository.
- Real payment data, IBANs of real people or real bank keys in fixtures. The test
  bank generates its keys.
- Gitignored local folders (see `.gitignore`): planning notes stay out of commits and docs.
