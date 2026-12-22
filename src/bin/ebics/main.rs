//! The `ebics` command: onboard with a bank, download statements and upload payment files
//! over EBICS 3.0, from the shell or a cron job.
//!
//! [`run`] takes the arguments and a [`Ctx`] with everything from outside (network,
//! environment, terminal, clock, output) and returns the exit code, so the tests drive the
//! command in-process against the test bank. `main` builds the [`Ctx`] from the process.
//! See `ebics --help` and the [documentation](https://hupe1980.github.io/ebics-kit/docs/cli/).

use std::ffi::OsString;
use std::io::{IsTerminal, Write};

use ebics_kit::{ErrorKind, Limits, Timestamp, Transport, transport::Ureq};

mod args;
mod commands;
mod files;
mod profile;
#[cfg(test)]
mod tests;

/// The exit codes, stable and listed in `ebics --help`.
pub mod exit {
    /// Success, also when there was nothing new to download.
    pub const OK: i32 = 0;
    /// Failure.
    pub const FAILURE: i32 = 1;
    /// Wrong usage: an unknown option, BTF or date, a missing passphrase source.
    pub const USAGE: i32 = 2;
    /// The order may or may not have reached the bank. After an upload: `ebics orders FILE`,
    /// do not resend. After `change-keys` or `suspend`: run the command again.
    pub const OUTCOME_UNKNOWN: i32 = 3;
    /// Waiting for the bank or the operator: not activated yet, bank keys not accepted or
    /// changed, a key change unresolved, the subscriber suspended.
    pub const WAITING: i32 = 4;
    /// `ebics orders FILE`: the bank does not carry the order out, so it can be sent again.
    /// Not [`FAILURE`]: a script must not take a lost connection for this answer.
    pub const REFUSED: i32 = 5;
}

/// Connects to the bank: one transport per run.
pub type Connect = Box<dyn FnMut() -> Result<Box<dyn Transport>, ebics_kit::Error>>;

/// Asks the operator; `hidden` turns echo off. `None` when no terminal is attached.
pub type Prompt = Box<dyn FnMut(&str, bool) -> Option<String>>;

/// Reads an environment variable.
pub type Env = Box<dyn Fn(&str) -> Option<String>>;

/// Everything a run takes from outside the process's arguments.
pub struct Ctx {
    /// Opens the connection to the bank.
    pub connect: Connect,
    /// Reads an environment variable.
    pub env: Env,
    /// Asks the operator.
    pub prompt: Prompt,
    /// The current time, for file names.
    pub now: Box<dyn FnMut() -> Timestamp>,
    /// Standard output.
    pub out: Box<dyn Write>,
    /// Standard error.
    pub err: Box<dyn Write>,
}

/// Runs one command and returns its exit code ([`exit`]).
pub fn run<I, S>(args: I, ctx: &mut Ctx) -> i32
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
{
    let args: Vec<OsString> = args.into_iter().map(Into::into).collect();
    let json = args.iter().skip(1).take_while(|a| *a != "--").any(|a| a == "--json");
    let cli = match <args::Cli as clap::Parser>::try_parse_from(&args) {
        Ok(cli) => cli,
        Err(e) if !e.use_stderr() => {
            let _ = write!(ctx.out, "{}", e.render());
            return exit::OK;
        }
        Err(e) => {
            let message = e.render().to_string();
            report(&Failure::Usage(message.trim_start_matches("error: ").trim_end().to_owned()), json, ctx);
            return exit::USAGE;
        }
    };
    match commands::dispatch(cli, ctx) {
        Ok(out) => {
            let _ = if json { writeln!(ctx.out, "{}", out.json) } else { write!(ctx.out, "{}", out.text) };
            let _ = ctx.out.flush();
            out.exit
        }
        Err(failure) => {
            report(&failure, json, ctx);
            failure.exit_code()
        }
    }
}

/// What a command prints on success.
pub(crate) struct Output {
    pub exit: i32,
    pub text: String,
    pub json: serde_json::Value,
}

/// Why a command failed.
#[derive(Debug)]
pub(crate) enum Failure {
    /// From ebics-kit.
    Kit(ebics_kit::Error),
    /// Wrong usage (exit 2).
    Usage(String),
    /// Waiting for the operator or the bank (exit 4).
    Waiting(String),
    /// Anything else: files, the profile (exit 1).
    Other(String),
}

impl From<ebics_kit::Error> for Failure {
    fn from(e: ebics_kit::Error) -> Self {
        Self::Kit(e)
    }
}

impl Failure {
    fn exit_code(&self) -> i32 {
        match self {
            Self::Usage(_) => exit::USAGE,
            Self::Waiting(_) => exit::WAITING,
            Self::Other(_) => exit::FAILURE,
            Self::Kit(e) if e.outcome_unknown() => exit::OUTCOME_UNKNOWN,
            Self::Kit(e) => match e.kind() {
                ErrorKind::AwaitingActivation { .. }
                | ErrorKind::NotReady { .. }
                | ErrorKind::Suspended
                | ErrorKind::BankKeysChanged => exit::WAITING,
                ErrorKind::Invalid(_) => exit::USAGE,
                _ => exit::FAILURE,
            },
        }
    }

    fn kind(&self) -> &'static str {
        match self {
            Self::Usage(_) => "usage",
            Self::Waiting(_) => "waiting",
            Self::Other(_) => "failure",
            Self::Kit(e) => match e.kind() {
                ErrorKind::Bank { .. } => "bank",
                ErrorKind::BankKeysChanged => "bank_keys_changed",
                ErrorKind::AwaitingActivation { .. } => "awaiting_activation",
                ErrorKind::Untrusted(_) => "untrusted",
                ErrorKind::NotEbics { .. } => "not_ebics",
                ErrorKind::Transport(_) => "transport",
                ErrorKind::Invalid(_) => "invalid",
                ErrorKind::Limit { .. } => "limit",
                ErrorKind::Container { .. } => "container",
                ErrorKind::Integrity(_) => "integrity",
                ErrorKind::NotOffered(_) => "not_offered",
                ErrorKind::NotReady { .. } => "not_ready",
                ErrorKind::Suspended => "suspended",
                ErrorKind::HashMismatch { .. } => "hash_mismatch",
                ErrorKind::Keyring(_) => "keyring",
                ErrorKind::Crypto(_) => "crypto",
                _ => "other",
            },
        }
    }

    /// The next step for the operator, beyond the library's message.
    fn hint(&self) -> Option<&'static str> {
        let Self::Kit(e) = self else { return None };
        if e.outcome_unknown() {
            return Some(match e.operation() {
                Some(op) if op.starts_with("HCS") => {
                    "run `ebics change-keys` again: it finds out which keys the bank holds and sends nothing twice"
                }
                Some(op) if op.starts_with("SPR") => {
                    "run `ebics suspend` again; suspending twice is harmless"
                }
                _ => {
                    "run `ebics orders FILE` to see whether the bank holds the file; do not upload it again before"
                }
            });
        }
        match e.kind() {
            ErrorKind::AwaitingActivation { .. } => Some(
                "send the signed letter to the bank (`ebics letter`) and run `ebics accept` once it activated you",
            ),
            ErrorKind::BankKeysChanged => Some("run `ebics accept` with the hashes of the bank's new keys"),
            ErrorKind::NotReady { .. } => Some("run `ebics status` to see the next step"),
            ErrorKind::Container { .. } => {
                Some("the bank keeps the file; download it without --unpack to store the container")
            }
            ErrorKind::Suspended => Some("start over with new keys: `ebics setup --new-keys`"),
            _ => None,
        }
    }
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Kit(e) => e.fmt(f),
            Self::Usage(m) | Self::Waiting(m) | Self::Other(m) => f.write_str(m),
        }
    }
}

/// Writes a failure to standard error, as text or as one JSON document.
fn report(failure: &Failure, json: bool, ctx: &mut Ctx) {
    let code = match failure {
        Failure::Kit(e) => e.return_code(),
        _ => None,
    };
    let _ = if json {
        let order_id = match failure {
            Failure::Kit(e) => e.order_id().map(ToString::to_string),
            _ => None,
        };
        let doc = serde_json::json!({ "error": {
            "kind": failure.kind(),
            "code": code.map(|c| format!("{:06}", c.code())),
            "code_name": code.map(|c| c.name()),
            "message": failure.to_string(),
            "hint": failure.hint(),
            "order_id": order_id,
            "exit": failure.exit_code(),
        }});
        writeln!(ctx.err, "{doc}")
    } else {
        match failure.hint() {
            Some(hint) => writeln!(ctx.err, "error: {failure}\nhint: {hint}"),
            None => writeln!(ctx.err, "error: {failure}"),
        }
    };
    let _ = ctx.err.flush();
}

fn main() {
    let mut ctx = Ctx {
        connect: Box::new(|| {
            Ok(Box::new(Ureq::new(Limits::default().max_response_bytes)?) as Box<dyn Transport>)
        }),
        env: Box::new(|k| std::env::var(k).ok()),
        prompt: Box::new(prompt),
        now: Box::new(Timestamp::now),
        out: Box::new(std::io::stdout()),
        err: Box::new(std::io::stderr()),
    };
    std::process::exit(run(std::env::args_os(), &mut ctx));
}

/// Asks on the terminal; `None` when standard input is not one (cron, pipes).
fn prompt(question: &str, hidden: bool) -> Option<String> {
    if !std::io::stdin().is_terminal() {
        return None;
    }
    if hidden {
        return rpassword::prompt_password(question).ok();
    }
    let mut err = std::io::stderr();
    let _ = write!(err, "{question}");
    let _ = err.flush();
    let mut line = String::new();
    std::io::stdin().read_line(&mut line).ok()?;
    Some(line.trim_end_matches(['\r', '\n']).to_owned())
}
