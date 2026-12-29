//! `posthold upgrade`: installs the newest Posthold release, then lets its
//! own `apply` bring the server, Stalwart included, to what it pins.
//!
//! Nothing changes until the download carries a valid signature from the
//! release key, reports the expected version, accepts the current
//! `posthold.toml`, and a backup has been taken.

use crate::{backup, config::Config, install, paths, release, sshsig, system};
use std::{fmt, os::unix::process::CommandExt, process::Command, str::FromStr};

pub type Result<T> = std::result::Result<T, String>;

/// A release version, `major.minor.patch`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version(u64, u64, u64);

impl FromStr for Version {
    type Err = String;
    fn from_str(s: &str) -> Result<Self> {
        let bad = || format!("{s:?} is not a version like 1.2.3");
        let mut parts = s.split('.').map(|p| if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) { None } else { p.parse().ok() });
        match (parts.next(), parts.next(), parts.next(), parts.next()) {
            (Some(Some(a)), Some(Some(b)), Some(Some(c)), None) => Ok(Version(a, b, c)),
            _ => Err(bad()),
        }
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

/// What `posthold --version` printed: `posthold 0.0.13 (Stalwart 1.3.0)`.
fn reported_version(out: &str) -> Option<Version> {
    let mut words = out.split_whitespace();
    (words.next()? == "posthold").then_some(())?;
    Version::from_str(words.next()?).ok()
}

pub fn run(cfg: &Config) -> Result<()> {
    let current = Version::from_str(env!("CARGO_PKG_VERSION"))?;
    let base = release::releases();
    let latest_url = format!("{base}/latest/download/{}", release::VERSION_ASSET);
    let latest_text = install::download(&latest_url)?;
    let latest = Version::from_str(String::from_utf8_lossy(&latest_text).trim()).map_err(|e| format!("{latest_url}: {e}"))?;
    if latest == current {
        println!("upgrade: posthold {current} is the newest release");
        return Ok(());
    }
    if latest < current {
        println!("upgrade: posthold {current} is newer than the latest release, {latest}");
        return Ok(());
    }

    let url = format!("{base}/download/v{latest}/{}", release::POSTHOLD_ASSET);
    println!("upgrade: downloading {url}");
    let bytes = install::download(&url)?;
    let sig = install::download(&format!("{url}.sig"))?;
    let key = sshsig::PublicKey::from_str(release::SIGNING_KEY)?;
    sshsig::verify(&key, release::SIGNING_NAMESPACE, &bytes, &String::from_utf8_lossy(&sig))
        .map_err(|e| format!("posthold {latest}: {e}; nothing changed"))?;

    // Staged beside the live binary, so the swap is one rename.
    let staged = format!("{}.posthold-new", paths::POSTHOLD_BIN);
    let checked = std::fs::write(&staged, &bytes)
        .map_err(|e| format!("{staged}: {e}"))
        .and_then(|()| system::run("chmod", &["0755", &staged]))
        .and_then(|_| system::run(&staged, &["--version"]))
        .and_then(|out| match reported_version(&out) {
            Some(v) if v == latest => Ok(()),
            _ => Err(format!("the downloaded posthold reports {:?}, not {latest}; nothing changed", out.trim())),
        })
        // A release may refuse settings an older one accepted: then every
        // command after the swap would fail, the nightly backup included.
        .and_then(|()| {
            system::run(&staged, &["validate"]).map(|_| ()).map_err(|e| {
                format!(
                    "posthold {latest} does not accept {}: {e}\nnothing changed; correct the file, then run `posthold upgrade` again",
                    paths::CONFIG
                )
            })
        });
    if let Err(e) = checked {
        system::remove_file(&staged)?;
        return Err(e);
    }

    if let Err(e) = backup::run(cfg) {
        system::remove_file(&staged)?;
        return Err(format!("backup failed, so posthold {latest} was not installed: {e}"));
    }

    std::fs::rename(&staged, paths::POSTHOLD_BIN).map_err(|e| format!("{}: {e}", paths::POSTHOLD_BIN))?;
    println!("upgrade: posthold {current} -> {latest}");
    // The new release's own apply converges the system; it replaces this process.
    let err = Command::new(paths::POSTHOLD_BIN).arg("apply").exec();
    Err(format!("posthold {latest} is installed, but its apply did not start: {err}; run `posthold apply`"))
}

#[cfg(test)]
mod tests {
    use super::{Version, reported_version};
    use crate::{release, sshsig};
    use std::str::FromStr;

    #[test]
    fn versions_parse_and_order_numerically() {
        let v = |s| Version::from_str(s).unwrap();
        assert_eq!(v("0.0.13").to_string(), "0.0.13");
        assert!(v("0.0.13") > v("0.0.9"));
        assert!(v("0.1.0") > v("0.0.99"));
        assert!(v("1.0.0") > v("0.9.9"));
        for bad in ["", "0.0", "0.0.13.1", "v0.0.13", "0.0.x", "0..1", "0.0.+1", "<html>"] {
            assert!(Version::from_str(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn signing_key_parses() {
        sshsig::PublicKey::from_str(release::SIGNING_KEY).unwrap();
    }

    #[test]
    fn version_from_version_output() {
        assert_eq!(reported_version("posthold 0.0.13 (Stalwart 1.3.0)\n"), Version::from_str("0.0.13").ok());
        assert_eq!(reported_version("stalwart 0.0.13"), None);
        assert_eq!(reported_version(""), None);
    }
}
