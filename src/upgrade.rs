//! `posthold upgrade`: installs the newest Posthold release, then lets its
//! own `apply` bring the server, Stalwart included, to what it pins.
//!
//! Nothing changes until the download matches its SHA-256 and reports the
//! expected version, and a backup has been taken.

use crate::{backup, config::Config, install, paths, release, system};
use std::{fmt, os::unix::process::CommandExt, process::Command};

pub type Result<T> = std::result::Result<T, String>;

/// A release version, `major.minor.patch`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version(u64, u64, u64);

impl TryFrom<&str> for Version {
    type Error = String;
    fn try_from(s: &str) -> Result<Self> {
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

/// The digest in a `.sha256` file: `sha256sum` output for exactly `file`.
fn parse_sha256(text: &str, file: &str) -> Result<String> {
    let mut words = text.split_whitespace();
    let (Some(hex), Some(name), None) = (words.next(), words.next(), words.next()) else {
        return Err(format!("{file}.sha256: expected one line, \"<sha256>  {file}\""));
    };
    if name.trim_start_matches('*') != file {
        return Err(format!("{file}.sha256 names {name}"));
    }
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{file}.sha256: {hex:?} is not a SHA-256"));
    }
    Ok(hex.to_ascii_lowercase())
}

/// What `posthold --version` printed: `posthold 0.0.13 (Stalwart 1.3.0)`.
fn reported_version(out: &str) -> Option<Version> {
    let mut words = out.split_whitespace();
    (words.next()? == "posthold").then_some(())?;
    Version::try_from(words.next()?).ok()
}

pub fn run(cfg: &Config) -> Result<()> {
    let current = Version::try_from(env!("CARGO_PKG_VERSION"))?;
    let base = release::releases();
    let latest_text = install::download(&format!("{base}/latest"))?;
    let latest = Version::try_from(String::from_utf8_lossy(&latest_text).trim()).map_err(|e| format!("{base}/latest: {e}"))?;
    if latest == current {
        println!("upgrade: posthold {current} is the newest release");
        return Ok(());
    }
    if latest < current {
        println!("upgrade: posthold {current} is newer than the latest release, {latest}");
        return Ok(());
    }

    let url = format!("{base}/{latest}/{}", release::POSTHOLD_ASSET);
    println!("upgrade: downloading {url}");
    let bytes = install::download(&url)?;
    let sums = install::download(&format!("{url}.sha256"))?;
    let want = parse_sha256(&String::from_utf8_lossy(&sums), release::POSTHOLD_ASSET)?;
    let got = install::sha256_hex(&bytes);
    if got != want {
        return Err(format!("posthold {latest} checksum mismatch: got {got}, published {want}; nothing changed"));
    }

    // Staged beside the live binary, so the swap is one rename.
    let staged = format!("{}.posthold-new", paths::POSTHOLD_BIN);
    let checked = std::fs::write(&staged, &bytes)
        .map_err(|e| format!("{staged}: {e}"))
        .and_then(|()| system::run("chmod", &["0755", &staged]))
        .and_then(|_| system::run(&staged, &["--version"]))
        .and_then(|out| match reported_version(&out) {
            Some(v) if v == latest => Ok(()),
            _ => Err(format!("the downloaded posthold reports {:?}, not {latest}; nothing changed", out.trim())),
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
    use super::{Version, parse_sha256, reported_version};

    const HEX: &str = "e5c275d312c36d213248d1c68227424a7eb4d2dc533c93e44c41913097fcdcdb";

    #[test]
    fn versions_parse_and_order_numerically() {
        let v = |s| Version::try_from(s).unwrap();
        assert_eq!(v("0.0.13").to_string(), "0.0.13");
        assert!(v("0.0.13") > v("0.0.9"));
        assert!(v("0.1.0") > v("0.0.99"));
        assert!(v("1.0.0") > v("0.9.9"));
        for bad in ["", "0.0", "0.0.13.1", "v0.0.13", "0.0.x", "0..1", "0.0.+1", "<html>"] {
            assert!(Version::try_from(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn sha256_file_is_sha256sum_output() {
        let file = "posthold-x86_64-linux";
        assert_eq!(parse_sha256(&format!("{HEX}  {file}\n"), file).unwrap(), HEX);
        assert_eq!(parse_sha256(&format!("{}  *{file}\n", HEX.to_uppercase()), file).unwrap(), HEX);
        assert!(parse_sha256(&format!("{HEX}  other-file\n"), file).is_err());
        assert!(parse_sha256(&format!("{HEX}\n"), file).is_err());
        assert!(parse_sha256(&format!("{}  {file}\n", &HEX[1..]), file).is_err());
        assert!(parse_sha256(&format!("{HEX}  {file}\n{HEX}  {file}\n"), file).is_err());
    }

    #[test]
    fn version_from_version_output() {
        assert_eq!(reported_version("posthold 0.0.13 (Stalwart 1.3.0)\n"), Version::try_from("0.0.13").ok());
        assert_eq!(reported_version("stalwart 0.0.13"), None);
        assert_eq!(reported_version(""), None);
    }
}
