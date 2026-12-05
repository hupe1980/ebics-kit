//! The `ebics` binary: a [`Ctx`] from the process.

use std::io::{IsTerminal, Write};

use ebics_cli::{Ctx, run};
use ebics_kit::{Limits, Timestamp, Transport, transport::Ureq};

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
