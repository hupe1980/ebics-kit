//! One function per command. Each opens the keyring, drives ebics-kit and returns its
//! output; nothing here knows EBICS beyond what ebics-kit exposes.

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use ebics_kit::hac::{Order, Status};
use ebics_kit::{
    Btf, Client, DateRange, ExpectedHashes, Keyring, MIN_PASSPHRASE, OrderId, State, Subscriber, Transport,
    btf,
};
use serde_json::{Value, json};

use crate::args::{Cli, Command, Fetch, LetterOut};
use crate::profile::Profile;
use crate::{Ctx, Failure, Output, exit, files};

pub(crate) fn dispatch(cli: Cli, ctx: &mut Ctx) -> Result<Output, Failure> {
    let json = cli.json;
    let profile = Profile { name: cli.profile, keyring: cli.keyring, passphrase_file: cli.passphrase_file };
    if let Command::Btfs { presets: true } = cli.command {
        return Ok(presets());
    }
    let path = profile.path(&*ctx.env)?;
    if let Command::Setup { url, host, partner, user, new_keys, letter } = cli.command {
        return setup(&profile, &path, [url, host, partner, user], new_keys, &letter, ctx);
    }
    if !path.exists() {
        return Err(Failure::Other(format!("no keyring at {}: run `ebics setup` first", path.display())));
    }
    let passphrase = profile.passphrase(ctx, false)?;
    let mut keyring = Keyring::open(&path, &passphrase)?;
    match cli.command {
        Command::Setup { .. } | Command::Btfs { presets: true } => unreachable!("handled above"),
        Command::Letter { letter, text } => letter_cmd(&keyring, &path, &letter, text),
        Command::Status => Ok(status(&keyring, &path)),
        Command::Accept { authentication_hash, encryption_hash, trust_on_first_use } => {
            let hashes = authentication_hash.zip(encryption_hash);
            let out = accept(&mut keyring, hashes, trust_on_first_use, ctx)?;
            keyring.save(&path, &passphrase)?;
            Ok(out)
        }
        Command::Download { btf, fetch, unpack } => {
            let mut client = client(&keyring, ctx)?;
            download(&mut client, Some(&btf), &fetch, unpack, json, ctx)
        }
        Command::Hac { fetch } => {
            let mut client = client(&keyring, ctx)?;
            download(&mut client, None, &fetch, false, json, ctx)
        }
        Command::Orders { file, order, from, to } => {
            let range = from.zip(to).map(|(from, to)| DateRange::new(from, to)).transpose()?;
            orders(&keyring, file.as_deref(), order.as_ref(), range, ctx)
        }
        Command::Upload { btf, file } => upload(&keyring, &btf, &file, ctx),
        Command::Rights => rights(&mut client(&keyring, ctx)?),
        Command::Btfs { presets: false } => btfs(&mut client(&keyring, ctx)?),
        Command::Bank => bank(&keyring, ctx),
        Command::ChangeKeys => change_keys(&mut keyring, &path, &passphrase, ctx),
        Command::Suspend { confirm } => suspend(&mut keyring, &path, &passphrase, confirm, ctx),
        Command::Passphrase => change_passphrase(&keyring, &path, ctx),
    }
}

type Conn = Box<dyn Transport>;

fn client(keyring: &Keyring, ctx: &mut Ctx) -> Result<Client<Conn>, Failure> {
    let session = keyring.session()?;
    Ok(Client::with_transport(session, (ctx.connect)()?))
}

fn state_name(state: State) -> &'static str {
    match state {
        State::KeysCreated => "keys_created",
        State::IniSent => "ini_sent",
        State::HiaSent => "hia_sent",
        State::LetterPending => "letter_pending",
        State::BankKeysOffered => "bank_keys_offered",
        State::Ready => "ready",
        State::KeyChangePending => "key_change_pending",
        State::Suspended => "suspended",
        _ => "unknown",
    }
}

fn next_step(state: State) -> &'static str {
    match state {
        State::KeysCreated | State::IniSent | State::HiaSent => "run `ebics setup` again to send INI and HIA",
        State::LetterPending => {
            "sign the letter and send it to the bank; once it activated you, run `ebics accept` with the hashes from the bank's letter"
        }
        State::BankKeysOffered => "run `ebics accept` with the hashes from the bank's letter",
        State::Ready => "ready: `ebics download camt.053`, `ebics upload sct FILE`",
        State::KeyChangePending => "run `ebics change-keys` to finish the key change",
        State::Suspended => "start over with new keys: `ebics setup --new-keys`",
        _ => "run `ebics status`",
    }
}

fn subscriber_json(s: &Subscriber) -> Value {
    json!({ "url": s.url(), "host": s.host().to_string(), "partner": s.partner().to_string(), "user": s.user().to_string() })
}

fn order_ids(keyring: &Keyring) -> (Option<String>, Option<String>) {
    let (ini, hia) = keyring.order_ids();
    (ini.map(ToString::to_string), hia.map(ToString::to_string))
}

fn letter_path(keyring_path: &Path, out: Option<&PathBuf>) -> PathBuf {
    out.cloned().unwrap_or_else(|| {
        let stem =
            keyring_path.file_stem().map_or_else(|| "ebics".into(), |s| s.to_string_lossy().into_owned());
        keyring_path.with_file_name(format!("{stem}-letter.html"))
    })
}

fn write_letter(keyring: &Keyring, keyring_path: &Path, letter: &LetterOut) -> Result<PathBuf, Failure> {
    let path = letter_path(keyring_path, letter.out.as_ref());
    std::fs::write(&path, keyring.letter().to_html(letter.lang.into()))
        .map_err(|e| Failure::Other(format!("letter {}: {e}", path.display())))?;
    Ok(path)
}

fn setup(
    profile: &Profile,
    path: &Path,
    [url, host, partner, user]: [Option<String>; 4],
    new_keys: bool,
    letter: &LetterOut,
    ctx: &mut Ctx,
) -> Result<Output, Failure> {
    let (mut keyring, passphrase) = if path.exists() {
        let passphrase = profile.passphrase(ctx, false)?;
        let mut keyring = Keyring::open(path, &passphrase)?;
        match (keyring.state(), new_keys) {
            (State::Suspended, true) => {
                keyring.restart()?;
                keyring.save(path, &passphrase)?;
            }
            (State::Suspended, false) => {
                return Err(Failure::Waiting(
                    "the subscriber is suspended: start over with `ebics setup --new-keys`".to_owned(),
                ));
            }
            (_, true) => {
                return Err(Failure::Usage(
                    "--new-keys starts over after a suspension only; to replace working keys run `ebics change-keys`"
                        .to_owned(),
                ));
            }
            _ => {}
        }
        let s = keyring.subscriber();
        let have = [s.url().to_owned(), s.host().to_string(), s.partner().to_string(), s.user().to_string()];
        let differs = [url, host, partner, user]
            .iter()
            .zip(&have)
            .any(|(given, have)| given.as_ref().is_some_and(|g| g != have));
        if differs {
            return Err(Failure::Other(format!(
                "{} belongs to {s}; choose another --profile for a different subscriber",
                path.display()
            )));
        }
        (keyring, passphrase)
    } else {
        let (Some(url), Some(host), Some(partner), Some(user)) = (url, host, partner, user) else {
            return Err(Failure::Usage(format!(
                "no keyring at {}: a new profile needs --url, --host, --partner and --user",
                path.display()
            )));
        };
        if new_keys {
            return Err(Failure::Usage("--new-keys needs an existing, suspended keyring".to_owned()));
        }
        let subscriber = Subscriber::new(&url, &host, &partner, &user)?;
        let passphrase = profile.passphrase(ctx, true)?;
        if passphrase.chars().count() < MIN_PASSPHRASE {
            return Err(Failure::Usage(format!(
                "the passphrase must have at least {MIN_PASSPHRASE} characters"
            )));
        }
        check_bank(&subscriber, ctx)?;
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            create_private_dir(dir)?;
        }
        let keyring = Keyring::create(subscriber)?;
        // The keys are on disk before the bank knows them.
        keyring.save(path, &passphrase)?;
        (keyring, passphrase)
    };

    let state = keyring.state();
    if matches!(state, State::KeysCreated | State::IniSent | State::HiaSent) {
        let mut t = (ctx.connect)()?;
        if matches!(state, State::KeysCreated | State::HiaSent) {
            keyring.send_ini(&mut t)?;
            keyring.save(path, &passphrase)?;
        }
        if keyring.state() == State::IniSent {
            keyring.send_hia(&mut t)?;
            keyring.save(path, &passphrase)?;
        }
    }
    let letter_path = write_letter(&keyring, path, letter)?;
    let state = keyring.state();
    let (ini, hia) = order_ids(&keyring);
    let mut text = format!("Keyring  {}\nState    {}\n", path.display(), state_name(state));
    if let Some(id) = &ini {
        let _ = writeln!(text, "INI      order {id}");
    }
    if let Some(id) = &hia {
        let _ = writeln!(text, "HIA      order {id}");
    }
    let _ = writeln!(text, "Letter   {}\n\nNext: {}", letter_path.display(), next_step(state));
    Ok(Output {
        exit: exit::OK,
        text,
        json: json!({
            "keyring": path.display().to_string(),
            "state": state_name(state),
            "ini": ini,
            "hia": hia,
            "letter": letter_path.display().to_string(),
            "next_step": next_step(state),
        }),
    })
}

fn create_private_dir(dir: &Path) -> Result<(), Failure> {
    let fail = |e: std::io::Error| Failure::Other(format!("{}: {e}", dir.display()));
    if dir.is_dir() {
        return Ok(());
    }
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir).map_err(fail)
}

fn letter_cmd(keyring: &Keyring, path: &Path, letter: &LetterOut, as_text: bool) -> Result<Output, Failure> {
    let l = keyring.letter();
    let [sig, auth, enc] = l.hashes();
    let hashes = json!({ "A006": sig.to_string(), "X002": auth.to_string(), "E002": enc.to_string() });
    if as_text {
        let text = l.to_text(letter.lang.into());
        return Ok(Output {
            exit: exit::OK,
            json: json!({ "letter": null, "text": text, "hashes": hashes }),
            text,
        });
    }
    let written = write_letter(keyring, path, letter)?;
    Ok(Output {
        exit: exit::OK,
        text: format!("{}\n", written.display()),
        json: json!({ "letter": written.display().to_string(), "hashes": hashes }),
    })
}

fn status(keyring: &Keyring, path: &Path) -> Output {
    let s = keyring.subscriber();
    let state = keyring.state();
    let (ini, hia) = order_ids(keyring);
    let dash = |o: &Option<String>| o.clone().unwrap_or_else(|| "-".to_owned());
    let text = format!(
        "Keyring     {}\nBank        {} (host {})\nSubscriber  partner {}, user {}\nState       {}\nINI         {}\nHIA         {}\n\nNext: {}\n",
        path.display(),
        s.url(),
        s.host(),
        s.partner(),
        s.user(),
        state_name(state),
        dash(&ini),
        dash(&hia),
        next_step(state),
    );
    Output {
        exit: exit::OK,
        text,
        json: json!({
            "keyring": path.display().to_string(),
            "subscriber": subscriber_json(s),
            "state": state_name(state),
            "ini": ini,
            "hia": hia,
            "next_step": next_step(state),
        }),
    }
}

fn offered_block(auth: ebics_kit::CertHash, enc: ebics_kit::CertHash) -> String {
    let [a1, a2] = auth.letter_lines();
    let [e1, e2] = enc.letter_lines();
    format!(
        "The bank offers these keys. Compare them with the bank's letter:\n  Authentication (X002)\n    {a1}\n    {a2}\n  Encryption (E002)\n    {e1}\n    {e2}\n"
    )
}

fn accept(
    keyring: &mut Keyring,
    hashes: Option<(String, String)>,
    tofu: bool,
    ctx: &mut Ctx,
) -> Result<Output, Failure> {
    let state = keyring.state();
    if matches!(state, State::KeysCreated | State::IniSent | State::HiaSent) {
        return Err(Failure::Waiting(format!(
            "INI and HIA are not both sent ({}): run `ebics setup` first",
            state_name(state)
        )));
    }
    let renewing = state == State::Ready;
    if renewing {
        // The saved keyring keeps the old keys unless the new ones are accepted.
        keyring.forget_bank_keys();
    }
    let mut t = (ctx.connect)()?;
    let offered = keyring.fetch_bank_keys(&mut t)?.clone();
    let (auth, enc) = (offered.authentication_hash(), offered.encryption_hash());
    let block = offered_block(auth, enc);
    let expected = if tofu {
        ExpectedHashes::parse(&auth.to_string(), &enc.to_string())?
    } else if let Some((a, e)) = hashes {
        ExpectedHashes::parse(&a, &e)?
    } else {
        let _ = write!(ctx.err, "{block}");
        let asked =
            (ctx.prompt)("Authentication hash (X002) from the bank's letter: ", false)
                .zip((ctx.prompt)("Encryption hash (E002) from the bank's letter: ", false));
        let Some((a, e)) = asked else {
            return Err(Failure::Usage(
                "pass --authentication-hash and --encryption-hash from the bank's letter, or run in a terminal".to_owned(),
            ));
        };
        ExpectedHashes::parse(&a, &e)?
    };
    keyring.accept(offered.confirm(&expected)?)?;
    let mut text = block;
    text.push_str(if tofu {
        "Accepted WITHOUT checking: trust on first use is for test hosts only.\n"
    } else {
        "The hashes match. Accepted.\n"
    });
    let _ = writeln!(text, "\nNext: {}", next_step(keyring.state()));
    if tofu {
        let _ = writeln!(
            ctx.err,
            "warning: the bank's keys were accepted without checking their hashes; use --trust-on-first-use only with test hosts"
        );
    }
    Ok(Output {
        exit: exit::OK,
        text,
        json: json!({
            "state": state_name(keyring.state()),
            "authentication": auth.to_string(),
            "encryption": enc.to_string(),
            "trusted_on_first_use": tofu,
            "renewed": renewing,
        }),
    })
}

fn download(
    client: &mut Client<Conn>,
    btf: Option<&Btf>,
    fetch: &Fetch,
    unpack: bool,
    json: bool,
    ctx: &mut Ctx,
) -> Result<Output, Failure> {
    let range = match (fetch.from, fetch.to) {
        (Some(from), Some(to)) => Some(DateRange::new(from, to)?),
        _ => None,
    };
    let name = btf.map_or("hac", |b| b.message().name());
    let container = btf.is_some_and(|b| b.get_container() == Some(btf::Container::Zip));
    let mut written = Vec::new();
    loop {
        let got = match (btf, range) {
            (Some(b), Some(r)) => client.download_range(b, r)?,
            (Some(b), None) => client.download(b)?,
            (None, r) => client.download_hac(r)?,
        };
        let Some(d) = got else { break };
        let mut inside = if unpack { d.files()? } else { Vec::new() };
        inside.retain(|f| f.name.is_some());
        // Not unpacked, not a container after all, or an empty one: stored as it came.
        let items: Vec<(String, &[u8])> = if inside.is_empty() {
            // Some banks send bare XML under a BTF that names a container.
            let zip = container && !d.data.starts_with(b"<");
            vec![(if zip { "zip" } else { "xml" }.to_owned(), &d.data)]
        } else {
            inside.iter().map(|f| (files::extension(f.name.as_deref()), &*f.data)).collect()
        };
        let base = files::base_name((ctx.now)(), name);
        let paths = files::write_all(&fetch.dir, &base, &items).map_err(|e| {
            Failure::Other(format!(
                "{}: {e}. Nothing was acknowledged: the bank keeps the file",
                fetch.dir.display()
            ))
        })?;
        let acknowledged = !fetch.no_ack;
        let mut lines = String::new();
        for (n, (path, (_, data))) in paths.iter().zip(&items).enumerate() {
            let entry = inside.get(n).and_then(|f| f.name.as_ref());
            let mut file = json!({
                "path": path.display().to_string(), "bytes": data.len(), "acknowledged": acknowledged,
            });
            let _ = write!(lines, "{}  {} bytes", path.display(), data.len());
            if let Some(entry) = entry {
                file["entry"] = json!(entry);
                let _ = write!(lines, "  {}", clean(entry));
            }
            lines.push_str(if acknowledged { "\n" } else { ", not acknowledged\n" });
            written.push(file);
        }
        drop(items);
        drop(inside);
        if acknowledged && let Err(e) = d.acknowledge() {
            for path in &paths {
                let _ = writeln!(
                    ctx.err,
                    "note: {} is complete, but the receipt failed: the bank will offer the file again",
                    path.display()
                );
            }
            return Err(e.into());
        }
        if !json {
            // As the files land, so a later failure does not hide them.
            let _ = ctx.out.write_all(lines.as_bytes());
        }
        // Without a receipt the bank offers the same file again; a date range returns the
        // same data on every request.
        if fetch.no_ack || range.is_some() {
            break;
        }
    }
    let text = if written.is_empty() { "Nothing new.\n".to_owned() } else { String::new() };
    Ok(Output { exit: exit::OK, text, json: json!({ "files": written }) })
}

fn upload(keyring: &Keyring, btf: &Btf, file: &Path, ctx: &mut Ctx) -> Result<Output, Failure> {
    let data = std::fs::read(file).map_err(|e| Failure::Other(format!("{}: {e}", file.display())))?;
    if data.is_empty() {
        return Err(Failure::Usage(format!("{} is empty; nothing was sent", file.display())));
    }
    let order_id = client(keyring, ctx)?.upload(btf, &data)?;
    Ok(Output {
        exit: exit::OK,
        text: format!("The bank holds order {order_id}.\n"),
        json: json!({ "order_id": order_id.to_string(), "btf": btf.to_string(), "bytes": data.len() }),
    })
}

/// How far back `ebics orders` looks; the Bundesbank keeps the protocol for ten business days.
const ORDER_DAYS: u16 = 10;

fn orders(
    keyring: &Keyring,
    file: Option<&Path>,
    id: Option<&OrderId>,
    range: Option<DateRange>,
    ctx: &mut Ctx,
) -> Result<Output, Failure> {
    let content = file
        .map(|f| std::fs::read(f).map_err(|e| Failure::Other(format!("{}: {e}", f.display()))))
        .transpose()?;
    let range = range.unwrap_or_else(|| DateRange::last_days(ORDER_DAYS));
    let protocol = client(keyring, ctx)?.hac(range)?;
    let (one, what) = match (&content, id) {
        (Some(content), _) => (protocol.find(content), "this file"),
        (None, Some(id)) => (protocol.order(id), "this order"),
        (None, None) => {
            let all = protocol.orders();
            let mut text: String = all.iter().map(order_line).collect();
            if all.is_empty() {
                let _ = writeln!(text, "No orders from {} to {}.", range.start(), range.end());
            }
            let list: Vec<Value> = all.iter().map(order_json).collect();
            return Ok(Output { exit: exit::OK, text, json: json!({ "orders": list }) });
        }
    };
    let Some(order) = one else {
        return Ok(Output {
            exit: exit::OUTCOME_UNKNOWN,
            text: format!(
                "The protocol from {} to {} does not list {what}. That is no refusal: the bank may list it \
                 later. Look again, or ask the bank, before you send it again.\n",
                range.start(),
                range.end()
            ),
            json: json!({ "orders": [] }),
        });
    };
    Ok(Output {
        exit: if order.status().is_held() { exit::OK } else { exit::REFUSED },
        text: order_text(&order),
        json: json!({ "orders": [order_json(&order)] }),
    })
}

/// One order with every step and what to do.
fn order_text(order: &Order<'_>) -> String {
    let mut text = order_line(order);
    for step in order.steps() {
        let reason = step.reason().map(|r| {
            let meaning = r.meaning().map(|m| format!(" {m}")).unwrap_or_default();
            format!("  {}{meaning}", clean(r.code()))
        });
        let _ = writeln!(
            text,
            "  {}  {}{}",
            step.at().map_or_else(|| "-".to_owned(), |t| t.to_string()),
            clean(step.action().code()),
            reason.unwrap_or_default(),
        );
    }
    text.push_str(match order.status() {
        Status::Rejected | Status::Cancelled => {
            "The bank does not carry this order out: the file can be sent again.\n"
        }
        Status::Duplicate => "The bank already has a file with this content: do not send it again.\n",
        _ => "The bank holds this order: do not send the file again.\n",
    });
    text
}

fn order_line(o: &Order<'_>) -> String {
    format!(
        "{}  {}  {:<19}  {}\n",
        o.id(),
        o.at().map_or_else(|| "-".to_owned(), |t| t.to_string()),
        o.status(),
        o.btf().map_or_else(|| "-".to_owned(), |b| b.to_string()),
    )
}

fn order_json(o: &Order<'_>) -> Value {
    let reason = |r: &ebics_kit::hac::Reason| json!({ "code": r.code(), "meaning": r.meaning() });
    let steps: Vec<Value> = o
        .steps()
        .iter()
        .map(|s| {
            json!({
                "at": s.at().map(|t| t.to_string()),
                "action": s.action().code(),
                "reason": s.reason().map(reason),
                "user": s.user().map(|u| u.to_string()),
                "info": s.info(),
            })
        })
        .collect();
    json!({
        "order_id": o.id().to_string(),
        "status": o.status().as_str(),
        "held": o.status().is_held(),
        "reason": o.reason().map(reason),
        "btf": o.btf().map(|b| b.to_string()),
        "at": o.at().map(|t| t.to_string()),
        "steps": steps,
    })
}

/// Shows text from the bank on a terminal: control characters and bidirectional
/// overrides are escaped, so they cannot move the cursor or reorder what is shown.
fn clean(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        let bidi = matches!(c, '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}');
        if c.is_control() || bidi {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    out
}

fn clean_opt(s: Option<&String>) -> String {
    s.map_or_else(|| "-".to_owned(), |s| clean(s))
}

fn rights(client: &mut Client<Conn>) -> Result<Output, Failure> {
    let r = client.htd()?;
    let mut text = String::new();
    if let Some(name) = &r.user_name {
        let _ = writeln!(text, "Subscriber  {}", clean(name));
    }
    text.push_str("Accounts\n");
    for a in &r.accounts {
        let _ = writeln!(
            text,
            "  {}  {}  {}  {}  {}{}",
            clean(&a.id),
            clean_opt(a.iban.as_ref()),
            clean_opt(a.bic.as_ref()),
            clean(&a.currency),
            clean_opt(a.holder.as_ref()),
            a.description.as_ref().map(|d| format!(" ({})", clean(d))).unwrap_or_default(),
        );
    }
    text.push_str("Permissions\n");
    for p in &r.permissions {
        let _ = writeln!(
            text,
            "  {}  {}{}{}",
            clean(&p.order_type),
            p.btf.as_ref().map_or_else(|| "-".to_owned(), ToString::to_string),
            p.account.as_ref().map(|a| format!("  account {}", clean(a))).unwrap_or_default(),
            p.authorisation_level
                .as_ref()
                .map(|l| format!("  signature class {}", clean(l)))
                .unwrap_or_default(),
        );
    }
    let accounts: Vec<Value> = r
        .accounts
        .iter()
        .map(|a| {
            json!({ "id": a.id, "iban": a.iban, "bic": a.bic, "currency": a.currency, "holder": a.holder, "description": a.description })
        })
        .collect();
    let permissions: Vec<Value> = r
        .permissions
        .iter()
        .map(|p| {
            json!({ "order_type": p.order_type, "btf": p.btf.as_ref().map(ToString::to_string), "account": p.account, "authorisation_level": p.authorisation_level })
        })
        .collect();
    Ok(Output {
        exit: exit::OK,
        text,
        json: json!({ "user_name": r.user_name, "accounts": accounts, "permissions": permissions }),
    })
}

fn preset_name(b: &Btf) -> Option<&'static str> {
    btf::PRESETS.iter().find(|(_, p)| p.matches(b)).map(|(n, _)| *n)
}

fn btfs(client: &mut Client<Conn>) -> Result<Output, Failure> {
    let offered = client.haa()?;
    let mut text = String::new();
    for b in &offered {
        match preset_name(b) {
            Some(n) => _ = writeln!(text, "{b}  ({n})"),
            None => _ = writeln!(text, "{b}"),
        }
    }
    let list: Vec<String> = offered.iter().map(ToString::to_string).collect();
    Ok(Output { exit: exit::OK, text, json: json!({ "btfs": list }) })
}

fn presets() -> Output {
    let mut text = String::new();
    for (n, b) in btf::PRESETS {
        let _ = writeln!(text, "{n:<18} {b}");
    }
    let list: Vec<Value> =
        btf::PRESETS.iter().map(|(n, b)| json!({ "name": n, "btf": b.to_string() })).collect();
    Output { exit: exit::OK, text, json: json!({ "presets": list }) }
}

/// Asks the bank which EBICS versions it offers (HEV) before any key exists, so a wrong
/// URL or host ID is caught first. The answer is unsigned: it only stops setup early.
fn check_bank(subscriber: &Subscriber, ctx: &mut Ctx) -> Result<(), Failure> {
    let mut t = (ctx.connect)()?;
    let versions = ebics_kit::hev(&mut t, subscriber.url(), subscriber.host()).map_err(|e| {
        Failure::Other(format!(
            "{e}. Check --url ({}) and --host ({}); nothing was created",
            subscriber.url(),
            subscriber.host()
        ))
    })?;
    if versions.iter().any(|v| v.protocol == "H005") {
        return Ok(());
    }
    let offered: Vec<String> = versions.iter().map(|v| clean(&v.protocol)).collect();
    Err(Failure::Other(format!(
        "{} offers {} but not EBICS 3.0 (H005); ask the bank for EBICS 3.0 access. Nothing was created",
        subscriber.url(),
        if offered.is_empty() { "no version".to_owned() } else { offered.join(", ") }
    )))
}

fn key_hashes(keys: &ebics_kit::Keys) -> Value {
    json!({
        "signature": keys.signature_certificate().hash().to_string(),
        "authentication": keys.authentication_certificate().hash().to_string(),
        "encryption": keys.encryption_certificate().hash().to_string(),
    })
}

fn change_keys(
    keyring: &mut Keyring,
    path: &Path,
    passphrase: &str,
    ctx: &mut Ctx,
) -> Result<Output, Failure> {
    if keyring.state() == State::Ready {
        keyring.prepare_key_change()?;
        // The new keys are on disk before the bank can know them.
        keyring.save(path, passphrase)?;
    } else if keyring.state() != State::KeyChangePending {
        return Err(Failure::Kit(keyring.prepare_key_change().err().unwrap_or_else(|| {
            ebics_kit::Error::from(ebics_kit::ErrorKind::NotReady { next_step: "run `ebics status`" })
        })));
    }
    let mut t = (ctx.connect)()?;
    let sent = keyring.send_key_change(&mut t);
    keyring.save(path, passphrase)?;
    let already = matches!(sent?, ebics_kit::KeyChange::AlreadyActive);
    let hashes = key_hashes(keyring.keys());
    let mut text = String::from(if already {
        "The bank already held the new keys from the earlier attempt; nothing was sent again.\n"
    } else {
        "The bank holds the new keys. No letter is needed: the old signature key signed them.\n"
    });
    for (name, key) in [
        ("Signature (A006)", "signature"),
        ("Authentication (X002)", "authentication"),
        ("Encryption (E002)", "encryption"),
    ] {
        let _ = writeln!(text, "  {name:<22} {}", hashes[key].as_str().unwrap_or_default());
    }
    Ok(Output {
        exit: exit::OK,
        text,
        json: json!({ "state": state_name(keyring.state()), "keys": hashes, "already_active": already }),
    })
}

fn suspend(
    keyring: &mut Keyring,
    path: &Path,
    passphrase: &str,
    confirm: Option<String>,
    ctx: &mut Ctx,
) -> Result<Output, Failure> {
    let user = keyring.subscriber().user().to_string();
    let typed = match confirm {
        Some(c) => Some(c),
        None => {
            let _ = writeln!(
                ctx.err,
                "Suspending {} stops every order with these keys until you onboard again with new keys.",
                keyring.subscriber()
            );
            (ctx.prompt)(&format!("Type the user ID ({user}) to suspend it: "), false)
        }
    };
    match typed {
        Some(t) if t.trim() == user => {}
        Some(_) => return Err(Failure::Usage(format!("that is not the user ID {user}; nothing was sent"))),
        None => {
            return Err(Failure::Usage(format!(
                "confirm with --confirm {user} or run in a terminal; nothing was sent"
            )));
        }
    }
    let mut t = (ctx.connect)()?;
    let sent = keyring.suspend(&mut t);
    keyring.save(path, passphrase)?;
    let order_id = sent?.to_string();
    Ok(Output {
        exit: exit::OK,
        text: format!(
            "Suspended (order {order_id}). The bank refuses these keys from now on.\n\nNext: {}\n",
            next_step(State::Suspended)
        ),
        json: json!({ "state": state_name(keyring.state()), "order_id": order_id }),
    })
}

fn change_passphrase(keyring: &Keyring, path: &Path, ctx: &mut Ctx) -> Result<Output, Failure> {
    let new = match (ctx.env)("EBICS_NEW_PASSPHRASE") {
        Some(p) => zeroize::Zeroizing::new(p),
        None => {
            let first =
                (ctx.prompt)("New passphrase: ", true).map(zeroize::Zeroizing::new).ok_or_else(|| {
                    Failure::Usage(
                        "no new passphrase: set EBICS_NEW_PASSPHRASE or run in a terminal".to_owned(),
                    )
                })?;
            let again = (ctx.prompt)("Repeat the new passphrase: ", true).map(zeroize::Zeroizing::new);
            if again.as_deref() != Some(&*first) {
                return Err(Failure::Usage("the passphrases differ; nothing was changed".to_owned()));
            }
            first
        }
    };
    if new.chars().count() < MIN_PASSPHRASE {
        return Err(Failure::Usage(format!(
            "the passphrase must have at least {MIN_PASSPHRASE} characters; nothing was changed"
        )));
    }
    keyring.save(path, &new)?;
    Ok(Output {
        exit: exit::OK,
        text: format!("Passphrase changed for {}.\n", path.display()),
        json: json!({ "keyring": path.display().to_string() }),
    })
}

fn bank(keyring: &Keyring, ctx: &mut Ctx) -> Result<Output, Failure> {
    let s = keyring.subscriber();
    let mut t = (ctx.connect)()?;
    let versions = ebics_kit::hev(&mut t, s.url(), s.host())?;
    let mut text = String::from("Versions\n");
    for v in &versions {
        let _ = writeln!(text, "  {} {}", clean(&v.protocol), clean(&v.version));
    }
    let versions: Vec<Value> =
        versions.iter().map(|v| json!({ "protocol": v.protocol, "version": v.version })).collect();
    let Ok(session) = keyring.session() else {
        text.push_str("Parameters (HPD) follow once onboarding is finished.\n");
        return Ok(Output { exit: exit::OK, text, json: json!({ "versions": versions, "params": null }) });
    };
    let params = Client::with_transport(session, t).hpd()?;
    let _ = writeln!(text, "Institute  {}", clean(&params.institute));
    for (url, valid_from) in &params.urls {
        match valid_from {
            Some(t) => _ = writeln!(text, "URL        {} (from {t})", clean(url)),
            None => _ = writeln!(text, "URL        {}", clean(url)),
        }
    }
    let _ = writeln!(
        text,
        "Protocols  {}\nSignatures {}",
        clean(&params.protocol_versions.join(", ")),
        clean(&params.signature_versions.join(", "))
    );
    let yes = |b: bool| if b { "yes" } else { "no" };
    let _ = writeln!(
        text,
        "Recovery {}, pre-validation {}, client data download {}, downloadable order data {}",
        yes(params.recovery),
        yes(params.pre_validation),
        yes(params.client_data_download),
        yes(params.downloadable_order_data)
    );
    let urls: Vec<Value> = params
        .urls
        .iter()
        .map(|(u, t)| json!({ "url": u, "valid_from": t.map(|t| t.to_string()) }))
        .collect();
    Ok(Output {
        exit: exit::OK,
        text,
        json: json!({
            "versions": versions,
            "params": {
                "institute": params.institute,
                "host": params.host,
                "urls": urls,
                "protocol_versions": params.protocol_versions,
                "signature_versions": params.signature_versions,
                "recovery": params.recovery,
                "pre_validation": params.pre_validation,
                "client_data_download": params.client_data_download,
                "downloadable_order_data": params.downloadable_order_data,
            }
        }),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{clean, order_text};

    #[test]
    fn bank_text_cannot_steer_the_terminal() {
        assert_eq!(clean("Acme GmbH"), "Acme GmbH");
        let shown = clean("evil\r\u{1b}[2Jok\u{202E}txt");
        assert!(!shown.chars().any(|c| c.is_control() || c == '\u{202E}'), "{shown}");
        assert!(shown.contains("\\u{d}") && shown.contains("\\u{202e}"), "{shown}");
    }

    /// 004-settle-and-unpack/SR-009
    #[test]
    fn protocol_text_cannot_steer_the_terminal() {
        let doc = "<Document xmlns=\"urn:iso:std:iso:20022:tech:xsd:pain.002.001.03\"><CstmrPmtStsRpt><GrpHdr>\
            <CreDtTm>2026-12-22T10:00:00Z</CreDtTm></GrpHdr><OrgnlPmtInfAndSts><OrgnlPmtInfId>A&#x9b;2J\u{202e}\
            </OrgnlPmtInfId><StsRsnInf><Orgtr><Id><OrgId><Othr><Id>A001</Id><SchmeNm><Prtry>OrderID</Prtry>\
            </SchmeNm></Othr></OrgId></Id></Orgtr><Rsn><Cd>X&#x9b;31m</Cd></Rsn></StsRsnInf>\
            </OrgnlPmtInfAndSts></CstmrPmtStsRpt></Document>";
        let protocol =
            ebics_kit::hac::Protocol::parse(doc.as_bytes(), &ebics_kit::Limits::default()).unwrap();
        let text = order_text(&protocol.orders()[0]);
        assert!(text.contains("\\u{9b}2J\\u{202e}") && text.contains("X\\u{9b}31m"), "{text}");
        assert!(!text.chars().any(|c| (c.is_control() && c != '\n') || c == '\u{202e}'), "{text:?}");
    }
}
