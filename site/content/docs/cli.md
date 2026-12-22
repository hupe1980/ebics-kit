+++
title = "The ebics command"
description = "Onboarding, statements and payment files from the shell and cron, without writing Rust."
weight = 35

[extra]
seo_title = "ebics command line: EBICS 3.0 from the shell and cron"
+++

```console
$ brew install hupe1980/tap/ebics            # macOS (Apple Silicon) and Linux
$ cargo install ebics-kit --features cli     # anywhere with Rust
```

Binaries for Linux, macOS and Windows, with checksums and build provenance, are on the
[releases page](https://github.com/hupe1980/ebics-kit/releases). The library never builds
the command's dependencies unless you ask for the feature `cli`.

## From nothing to a statement

```console
$ ebics setup --url https://ebics.bank.example/ebicsweb --host BANKHOST \
              --partner PARTNER1 --user USER1
Keyring  ~/.config/ebics/default.ebics
State    letter_pending
INI      order A001
HIA      order A002
Letter   ~/.config/ebics/default-letter.html

Next: sign the letter and send it to the bank; once it activated you, run `ebics accept` …

$ ebics accept          # shows the bank's key hashes, asks for the ones on its letter
$ ebics download camt.053 --dir ~/statements
$ ebics upload sct payments.xml
The bank holds order A0F3.
```

`setup` first asks the bank (HEV) whether the URL and host ID are right and whether it
speaks EBICS 3.0; if not, nothing is created. It asks for a passphrase twice, which
encrypts the keyring. Run `setup` again after a failure: it resumes and never creates new
keys over old ones. `ebics status` tells where onboarding stands without contacting the
bank.

## Commands

| Command | Does |
|---|---|
| `setup` | keys, INI, HIA, the letter (`--lang de\|en`) |
| `letter` | the letter again, as HTML or `--text` |
| `status` | state and next step, no network |
| `accept` | fetch the bank's keys (HPB), accept after the hashes match; again after the bank changed its keys |
| `download BTF` | every pending file to `--dir`, each acknowledged after it is on disk; `--unpack` stores the files inside a ZIP; `--from`/`--to`, `--no-ack` |
| `upload BTF FILE` | send a file, print the order ID |
| `orders` | where the orders of the last ten days stand; `--from`/`--to` |
| `orders FILE`, `orders --order ID` | whether the bank holds that one, also as the exit code |
| `hac` | the customer protocol as a file, like `download` |
| `rights`, `btfs`, `bank` | HTD, HAA, HEV and HPD |
| `change-keys` | replace all three keys (HCS); no letter needed |
| `suspend` | suspend the keys (SPR) when they may be compromised; asks for the user ID |
| `setup --new-keys` | start over after a suspension: new keys, INI, HIA, a new letter |
| `passphrase` | change the keyring passphrase (`EBICS_NEW_PASSPHRASE` or a prompt) |

A BTF is a preset (`camt.053`, `sct`, `pain.002-sct`, `ch:camt.054`, or the old order
type `C53`, `CCT`, `XE2`; `ebics btfs --presets` lists them) or written in full:
`EOP/DE/-/ZIP/camt.053`.

## Cron and scripts

```console
# crontab: statements every morning, mail only on failure
15 6 * * *  ebics --passphrase-file ~/.ebics-pass download camt.053 --dir /srv/statements
```

- **Passphrase**: `EBICS_PASSPHRASE`, else `--passphrase-file` (mode 0600, first line),
  else a prompt. Never an argument.
- **Profiles**: `--profile NAME` or `EBICS_PROFILE` picks `<config>/ebics/NAME.ebics`;
  `--keyring PATH` or `EBICS_KEYRING` names the file; `EBICS_CONFIG_DIR` moves the
  directory.
- **`--json`**: one JSON document on standard output; errors as
  `{"error":{"kind","code","code_name","message","hint","order_id","exit"}}` on
  standard error.
- **Unknown outcome**: `ebics orders FILE` finds the upload by its content. 0: the bank has
  it. 5: it will not carry it out, send it again. 3: not listed, still unknown.
- **Files**: `<yyyymmddThhmmssZ>-<message>.zip|xml`, written completely under a temporary
  name, synced, then linked; never replacing a file. The receipt goes out only after. From
  a ZIP only the ending of a name is used, never the name; `--json` reports it as `entry`.

| Exit | Meaning |
|---|---|
| 0 | success, also "nothing new" |
| 1 | failure |
| 2 | usage: unknown option, BTF or date; no passphrase source |
| 3 | outcome unknown: the bank may hold the order. After `upload`: run `ebics orders FILE`, do not send again. After `change-keys` or `suspend`: run the same command again |
| 4 | waiting: not activated yet, bank keys not accepted or changed, a key change unresolved, suspended |
| 5 | `ebics orders FILE`: the bank rejected or cancelled the order; it can be sent again |

