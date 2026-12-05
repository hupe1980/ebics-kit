//! Where the keyring is and where the passphrase comes from.

use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::{Ctx, Failure};

/// The profile options of the command line.
pub(crate) struct Profile {
    pub name: Option<String>,
    pub keyring: Option<PathBuf>,
    pub passphrase_file: Option<PathBuf>,
}

impl Profile {
    /// The keyring file: `--keyring`, `EBICS_KEYRING`, else the named profile in the
    /// configuration directory.
    pub fn path(&self, env: &dyn Fn(&str) -> Option<String>) -> Result<PathBuf, Failure> {
        if let Some(p) = &self.keyring {
            return Ok(p.clone());
        }
        if let Some(p) = env("EBICS_KEYRING").filter(|p| !p.is_empty()) {
            return Ok(PathBuf::from(p));
        }
        let name = self.name.clone().or_else(|| env("EBICS_PROFILE")).unwrap_or_else(|| "default".to_owned());
        let ok = !name.is_empty()
            && !name.starts_with('.')
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        if !ok {
            return Err(Failure::Usage(format!(
                "profile name `{}`: use letters, digits, `.`, `_` and `-`, or give a file with --keyring",
                name.escape_debug()
            )));
        }
        Ok(config_dir(env)?.join(format!("{name}.ebics")))
    }

    /// The passphrase: `EBICS_PASSPHRASE`, the passphrase file, else a prompt. `confirm`
    /// asks twice when prompting (a new keyring).
    pub fn passphrase(&self, ctx: &mut Ctx, confirm: bool) -> Result<Zeroizing<String>, Failure> {
        if let Some(p) = (ctx.env)("EBICS_PASSPHRASE") {
            return Ok(Zeroizing::new(p));
        }
        if let Some(file) = &self.passphrase_file {
            return read_passphrase_file(file);
        }
        let Some(first) = (ctx.prompt)("Keyring passphrase: ", true).map(Zeroizing::new) else {
            return Err(Failure::Usage(
                "no passphrase: set EBICS_PASSPHRASE or pass --passphrase-file, or run in a terminal"
                    .to_owned(),
            ));
        };
        if confirm {
            let again = (ctx.prompt)("Repeat the passphrase: ", true).map(Zeroizing::new);
            if again.as_deref() != Some(&*first) {
                return Err(Failure::Usage("the passphrases differ; nothing was created".to_owned()));
            }
        }
        Ok(first)
    }
}

fn config_dir(env: &dyn Fn(&str) -> Option<String>) -> Result<PathBuf, Failure> {
    let var = |k: &str| env(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    if let Some(dir) = var("EBICS_CONFIG_DIR") {
        return Ok(dir);
    }
    let base = if cfg!(windows) {
        var("APPDATA")
    } else if cfg!(target_os = "macos") {
        var("HOME").map(|h| h.join("Library/Application Support"))
    } else {
        var("XDG_CONFIG_HOME").or_else(|| var("HOME").map(|h| h.join(".config")))
    };
    base.map(|b| b.join("ebics")).ok_or_else(|| {
        Failure::Usage(
            "no configuration directory: set EBICS_CONFIG_DIR or give a file with --keyring".to_owned(),
        )
    })
}

/// The first line of the file. On Unix the file must not be open to group or others.
fn read_passphrase_file(path: &Path) -> Result<Zeroizing<String>, Failure> {
    let fail = |e: std::io::Error| Failure::Other(format!("passphrase file {}: {e}", path.display()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path).map_err(fail)?.permissions().mode();
        if mode & 0o077 != 0 {
            return Err(Failure::Other(format!(
                "passphrase file {} is readable by others (mode {:o}); run `chmod 600` on it",
                path.display(),
                mode & 0o777
            )));
        }
    }
    let text = Zeroizing::new(std::fs::read_to_string(path).map_err(fail)?);
    let line = text.lines().next().unwrap_or_default();
    if line.is_empty() {
        return Err(Failure::Other(format!("passphrase file {} is empty", path.display())));
    }
    Ok(Zeroizing::new(line.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env_of(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
        move |k| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| (*v).to_owned())
    }

    fn profile(name: Option<&str>) -> Profile {
        Profile { name: name.map(str::to_owned), keyring: None, passphrase_file: None }
    }

    #[test]
    fn keyring_path_order() {
        let env = env_of(&[("EBICS_CONFIG_DIR", "/cfg"), ("EBICS_PROFILE", "acme")]);
        assert_eq!(profile(None).path(&env).unwrap(), PathBuf::from("/cfg/acme.ebics"));
        assert_eq!(profile(Some("b")).path(&env).unwrap(), PathBuf::from("/cfg/b.ebics"));
        let env = env_of(&[("EBICS_CONFIG_DIR", "/cfg"), ("EBICS_KEYRING", "/k.ebics")]);
        assert_eq!(profile(Some("b")).path(&env).unwrap(), PathBuf::from("/k.ebics"));
        let env = env_of(&[("EBICS_CONFIG_DIR", "/cfg")]);
        assert_eq!(profile(None).path(&env).unwrap(), PathBuf::from("/cfg/default.ebics"));
    }

    #[test]
    fn profile_names_stay_in_the_directory() {
        let env = env_of(&[("EBICS_CONFIG_DIR", "/cfg")]);
        for bad in ["../x", "a/b", ".hidden", "", "a\\b"] {
            assert!(matches!(profile(Some(bad)).path(&env), Err(Failure::Usage(_))), "{bad}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn passphrase_file_open_to_others_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("ebics-cli-pass-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("pass");
        std::fs::write(&file, "a long passphrase\n").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        let Err(Failure::Other(m)) = read_passphrase_file(&file) else { unreachable!("accepted") };
        assert!(m.contains("644") && m.contains("chmod 600"), "{m}");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(&*read_passphrase_file(&file).unwrap(), "a long passphrase");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
