//! The command line. No option takes the passphrase.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use ebics_kit::{Btf, Date, OrderId, btf};

const AFTER_HELP: &str = "\
Profile:
  A profile is one keyring file holding keys, identifiers and onboarding state, encrypted.
  --keyring PATH or EBICS_KEYRING name the file; otherwise --profile NAME, EBICS_PROFILE
  or `default` picks <config>/ebics/NAME.ebics (EBICS_CONFIG_DIR replaces <config>/ebics).

Passphrase:
  From EBICS_PASSPHRASE, else the file --passphrase-file (mode 0600), else a prompt.

Exit codes:
  0  success, also when there was nothing new
  1  failure
  2  usage: unknown option, BTF or date; no passphrase source
  3  outcome unknown: the bank may hold the order; follow the hint (`ebics orders FILE`
     after an upload), never send it blindly again
  4  waiting: not activated yet, bank keys not accepted or changed, key change
     unresolved, suspended
  5  the bank does not carry the order out (`ebics orders FILE`): safe to upload again";

/// EBICS 3.0 from the shell: onboard with a bank, download statements, upload payment
/// files.
#[derive(Debug, Parser)]
#[command(name = "ebics", version, after_help = AFTER_HELP, arg_required_else_help = true)]
pub(crate) struct Cli {
    /// Profile name [env: EBICS_PROFILE] [default: default]
    #[arg(long, global = true, value_name = "NAME")]
    pub profile: Option<String>,
    /// Keyring file instead of a profile [env: EBICS_KEYRING]
    #[arg(long, global = true, value_name = "PATH")]
    pub keyring: Option<PathBuf>,
    /// File holding the passphrase, readable only by you
    #[arg(long, global = true, value_name = "PATH")]
    pub passphrase_file: Option<PathBuf>,
    /// One JSON document on standard output; errors as JSON on standard error
    #[arg(long, global = true)]
    pub json: bool,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Create keys, send INI and HIA, write the letter. Run again to resume
    Setup {
        /// The bank's EBICS URL (https://…)
        #[arg(long)]
        url: Option<String>,
        /// Host ID, from the bank's access letter
        #[arg(long)]
        host: Option<String>,
        /// Partner ID (Kunden-ID)
        #[arg(long)]
        partner: Option<String>,
        /// User ID (Teilnehmer-ID)
        #[arg(long)]
        user: Option<String>,
        /// Start over with new keys after a suspension
        #[arg(long)]
        new_keys: bool,
        #[command(flatten)]
        letter: LetterOut,
    },
    /// Write the initialisation letter again, or print it
    Letter {
        #[command(flatten)]
        letter: LetterOut,
        /// Print the letter as text instead of writing HTML
        #[arg(long, conflicts_with = "out")]
        text: bool,
    },
    /// Show where onboarding stands and the next step (no network)
    Status,
    /// Fetch the bank's keys and accept them after checking their hashes
    Accept {
        /// The authentication key hash (X002) from the bank's letter
        #[arg(long, value_name = "HASH", requires = "encryption_hash")]
        authentication_hash: Option<String>,
        /// The encryption key hash (E002) from the bank's letter
        #[arg(long, value_name = "HASH", requires = "authentication_hash")]
        encryption_hash: Option<String>,
        /// Accept the keys unchecked. For test hosts only
        #[arg(long, conflicts_with_all = ["authentication_hash", "encryption_hash"])]
        trust_on_first_use: bool,
    },
    /// Download files, write each to DIR, then acknowledge it
    Download {
        /// Preset (camt.053, pain.002-sct, ch:camt.054, C53, …; see `btfs --presets`) or a
        /// full BTF (EOP/DE/-/ZIP/camt.053)
        #[arg(value_parser = parse_btf)]
        btf: Btf,
        #[command(flatten)]
        fetch: Fetch,
        /// Store the files inside a ZIP container instead of the container
        #[arg(long)]
        unpack: bool,
    },
    /// Upload a payment file and print the bank's order ID. Never resends
    Upload {
        /// Preset (sct, sct-inst, sdd-core, pain.001, ch:sct, …) or a full BTF
        #[arg(value_parser = parse_btf)]
        btf: Btf,
        /// The file to send, as is
        file: PathBuf,
    },
    /// Show where uploaded orders stand (HAC). With FILE or --order: whether the bank holds
    /// that one, also as the exit code
    Orders {
        /// The uploaded file: found by its content
        #[arg(conflicts_with = "order")]
        file: Option<PathBuf>,
        /// The order ID the bank assigned
        #[arg(long, value_name = "ID", value_parser = parse_order_id)]
        order: Option<OrderId>,
        /// First day (YYYY-MM-DD) [default: 10 days ago]
        #[arg(long, value_parser = parse_date, requires = "to")]
        from: Option<Date>,
        /// Last day (YYYY-MM-DD) [default: today]
        #[arg(long, value_parser = parse_date, requires = "from")]
        to: Option<Date>,
    },
    /// Download the customer protocol (HAC) like a file
    Hac {
        #[command(flatten)]
        fetch: Fetch,
    },
    /// Show accounts and permissions (HTD)
    Rights,
    /// List the BTFs the bank offers (HAA)
    Btfs {
        /// List the built-in presets instead (no profile, no network)
        #[arg(long)]
        presets: bool,
    },
    /// Show protocol versions (HEV) and bank parameters (HPD)
    Bank,
    /// Replace all three keys (HCS), signed with the current ones: no new letter
    ChangeKeys,
    /// Suspend the subscriber (SPR) when the keys may be compromised. Cannot be undone
    Suspend {
        /// The user ID, to confirm without a prompt
        #[arg(long, value_name = "USER")]
        confirm: Option<String>,
    },
    /// Change the keyring passphrase [new one from env: EBICS_NEW_PASSPHRASE, else asked twice]
    Passphrase,
}

#[derive(Debug, Args)]
pub(crate) struct LetterOut {
    /// Language of the letter
    #[arg(long, value_enum, default_value_t = LangArg::De)]
    pub lang: LangArg,
    /// Where to write the letter [default: next to the keyring, NAME-letter.html]
    #[arg(long, value_name = "PATH")]
    pub out: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub(crate) struct Fetch {
    /// Directory for the files
    #[arg(long, value_name = "DIR", default_value = ".")]
    pub dir: PathBuf,
    /// First day (YYYY-MM-DD) of a date range
    #[arg(long, value_parser = parse_date, requires = "to")]
    pub from: Option<Date>,
    /// Last day (YYYY-MM-DD) of a date range
    #[arg(long, value_parser = parse_date, requires = "from")]
    pub to: Option<Date>,
    /// Do not acknowledge: the bank offers the file again. Fetches one file
    #[arg(long)]
    pub no_ack: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum LangArg {
    De,
    En,
}

impl From<LangArg> for ebics_kit::Lang {
    fn from(l: LangArg) -> Self {
        match l {
            LangArg::De => Self::De,
            LangArg::En => Self::En,
        }
    }
}

fn parse_btf(s: &str) -> Result<Btf, String> {
    if let Some(b) = btf::preset(s) {
        return Ok(b);
    }
    if s.contains('/') {
        return s.parse().map_err(|e: ebics_kit::Error| e.to_string());
    }
    let names: Vec<&str> = btf::PRESETS.iter().map(|(n, _)| *n).collect();
    Err(format!(
        "no preset named `{s}`; presets: {}; or give a full BTF such as EOP/DE/-/ZIP/camt.053",
        names.join(", ")
    ))
}

fn parse_order_id(s: &str) -> Result<OrderId, String> {
    OrderId::new(s).map_err(|e| e.to_string())
}

fn parse_date(s: &str) -> Result<Date, String> {
    s.parse().map_err(|e: ebics_kit::Error| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_line_is_consistent() {
        <Cli as clap::CommandFactory>::command().debug_assert();
    }

    #[test]
    fn btf_by_preset_alias_or_in_full() {
        assert_eq!(parse_btf("camt.053"), Ok(btf::de::CAMT_053));
        assert_eq!(parse_btf("C53"), Ok(btf::de::CAMT_053));
        assert_eq!(parse_btf("EOP/CH/-/ZIP/camt.053"), Ok(btf::ch::CAMT_053));
        let e = parse_btf("camt.099").unwrap_err();
        assert!(e.contains("camt.053") && e.contains("EOP/DE/-/ZIP/camt.053"), "{e}");
    }
}
