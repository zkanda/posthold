//! The server's own SSH daemon: whether it accepts passwords, and turning
//! them off once root can sign in with a key.

use crate::{
    paths,
    system::{self, ROOT},
};
use base64::Engine;
use std::{
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

pub type Result<T> = std::result::Result<T, String>;

const SSHD: &str = "/usr/sbin/sshd";
const ROOT_HOME: &str = "/root";

/// What `install` and `restore` write. sshd keeps the first value it reads,
/// so the file's name sorts before cloud-init's.
const KEYS_ONLY: &str = "# Written by posthold: sign in with a key, not a password.\n\
PasswordAuthentication no\n\
KbdInteractiveAuthentication no\n";

/// The settings sshd runs with, as `sshd -T` prints them. None without sshd.
pub fn effective() -> Result<Option<String>> {
    if !Path::new(SSHD).try_exists().map_err(|e| format!("sshd: {e}"))? {
        return Ok(None);
    }
    system::run(SSHD, &["-T"]).map(Some)
}

/// The part of sshd's settings that decides who can sign in, and how.
#[derive(Debug, PartialEq, Eq)]
struct SignIn {
    passwords: bool,
    /// Root may sign in with an ordinary key.
    root_with_key: bool,
    /// Where sshd looks for root's keys.
    root_key_files: Vec<PathBuf>,
}

impl SignIn {
    fn parse(text: &str) -> Result<SignIn> {
        let get = |key: &str| {
            text.lines()
                .find_map(|l| l.strip_prefix(key)?.strip_prefix(' '))
                .map(str::trim)
                .ok_or_else(|| format!("sshd -T printed no {key}"))
        };
        Ok(SignIn {
            passwords: get("passwordauthentication")? != "no" || get("kbdinteractiveauthentication")? != "no",
            root_with_key: get("pubkeyauthentication")? == "yes"
                && matches!(get("permitrootlogin")?, "yes" | "prohibit-password" | "without-password"),
            root_key_files: get("authorizedkeysfile")?.split_whitespace().filter(|f| *f != "none").map(root_path).collect(),
        })
    }

    fn root_has_key(&self) -> bool {
        self.root_with_key
            && self.root_key_files.iter().any(|f| trusted(f) && std::fs::read_to_string(f).is_ok_and(|t| t.lines().any(is_key)))
    }
}

/// One of sshd's `AuthorizedKeysFile` patterns, for root.
fn root_path(pattern: &str) -> PathBuf {
    Path::new(ROOT_HOME).join(pattern.replace("%h", ROOT_HOME).replace("%u", "root").replace("%U", "0"))
}

/// sshd ignores a key file that someone other than root could change.
fn trusted(file: &Path) -> bool {
    file.ancestors().all(|p| std::fs::metadata(p).is_ok_and(|m| m.uid() == 0 && m.mode() & 0o022 == 0))
}

/// A line of `authorized_keys` that gives a shell. One with options does not
/// count: cloud images give root a key whose `command=` only says to use
/// another user.
fn is_key(line: &str) -> bool {
    let mut words = line.split_whitespace();
    let (Some(kind), Some(blob)) = (words.next(), words.next()) else { return false };
    let known = ["ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"].contains(&kind)
        || ["sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com"].contains(&kind);
    // The key itself starts with its type again, after a four-byte length.
    known
        && base64::engine::general_purpose::STANDARD
            .decode(blob)
            .is_ok_and(|b| b.len() > 4 + kind.len() && b[..4] == (kind.len() as u32).to_be_bytes() && b[4..].starts_with(kind.as_bytes()))
}

/// How this server's SSH lets people in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    NoSshd,
    KeysOnly,
    Passwords { root_has_key: bool },
}

pub fn access() -> Result<Access> {
    let Some(text) = effective()? else { return Ok(Access::NoSshd) };
    let s = SignIn::parse(&text)?;
    Ok(if s.passwords { Access::Passwords { root_has_key: s.root_has_key() } } else { Access::KeysOnly })
}

/// What `install` and `restore` did about passwords.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    NothingToDo,
    TurnedOff,
    /// Root has no key: turning passwords off could lock the admin out.
    NoKey,
}

/// Turns password sign-in off, if root can sign in with a key. sshd checks
/// the new settings before it reloads them; if they don't do it, they go.
pub fn keys_only() -> Result<Outcome> {
    match access()? {
        Access::NoSshd | Access::KeysOnly => return Ok(Outcome::NothingToDo),
        Access::Passwords { root_has_key: false } => return Ok(Outcome::NoKey),
        Access::Passwords { root_has_key: true } => {}
    }
    system::write_file(paths::SSHD_KEYS_ONLY, KEYS_ONLY, 0o644, ROOT)?;
    let done = match access() {
        Ok(Access::KeysOnly) => system::systemctl(&["try-reload-or-restart", "ssh.service"]),
        Ok(_) => Err(format!("sshd does not read {}", paths::SSHD_KEYS_ONLY)),
        Err(e) => Err(e),
    };
    if let Err(e) = done {
        system::remove_file(paths::SSHD_KEYS_ONLY)?;
        return Err(e);
    }
    Ok(Outcome::TurnedOff)
}

/// The same by hand, for a server that is already installed.
pub fn keys_only_command() -> String {
    format!(
        "printf 'PasswordAuthentication no\\nKbdInteractiveAuthentication no\\n' > {} && sshd -t && systemctl reload ssh",
        paths::SSHD_KEYS_ONLY
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f";

    fn sshd(passwords: &str, keyboard: &str, pubkey: &str, root: &str) -> SignIn {
        SignIn::parse(&format!(
            "port 22\npermitrootlogin {root}\npubkeyauthentication {pubkey}\npasswordauthentication {passwords}\n\
             kbdinteractiveauthentication {keyboard}\nauthorizedkeysfile .ssh/authorized_keys /etc/ssh/keys/%u %h/k\n"
        ))
        .unwrap()
    }

    #[test]
    fn reads_who_can_sign_in() {
        let debian = sshd("yes", "no", "yes", "without-password");
        assert!(debian.passwords && debian.root_with_key);
        assert_eq!(debian.root_key_files, ["/root/.ssh/authorized_keys", "/etc/ssh/keys/root", "/root/k"].map(PathBuf::from));
        // PAM asks for the password through keyboard-interactive too.
        assert!(sshd("no", "yes", "yes", "yes").passwords);
        assert!(!sshd("no", "no", "yes", "yes").passwords);
        for (pubkey, root) in [("no", "yes"), ("yes", "no"), ("yes", "forced-commands-only")] {
            assert!(!sshd("yes", "no", pubkey, root).root_with_key, "{pubkey} {root}");
        }
        assert!(SignIn::parse("port 22\n").is_err());
    }

    #[test]
    fn only_a_key_that_gives_a_shell_counts() {
        assert!(is_key(KEY));
        assert!(is_key(&format!("  {KEY} me@laptop")));
        assert!(!is_key(&format!("# {KEY}")));
        assert!(!is_key(&format!("no-pty,command=\"echo 'log in as admin'\" {KEY}")));
        assert!(!is_key("ssh-ed25519"));
        assert!(!is_key("ssh-ed25519 paste-your-key-here"));
        assert!(!is_key(&KEY.replace("ssh-ed25519", "ssh-rsa")));
        assert!(!is_key(""));
    }

    #[test]
    fn the_file_turns_both_password_ways_off() {
        for line in ["PasswordAuthentication no", "KbdInteractiveAuthentication no"] {
            assert!(KEYS_ONLY.lines().any(|l| l == line));
            assert!(keys_only_command().contains(line));
        }
    }
}
