//! The panel's side that is not HTTP: how it signs in through Stalwart, the
//! queue of requests it hands to root, and the latest check it shows.
//!
//! `posthold serve` holds no privileges, so the panel changes nothing itself.
//! It writes a request into [`paths::PANEL_QUEUE`]; a path unit starts
//! `posthold queue` as root, which runs it and writes the result where the
//! panel reads it.

use crate::{
    apply,
    config::{Config, Fqdn},
    findings::Report,
    paths, system, web,
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub type Result<T> = std::result::Result<T, String>;

/// The panel's OAuth client id in Stalwart's registry.
pub const CLIENT_ID: &str = "posthold-panel";

/// Where Stalwart sends the browser back after signing in.
pub fn redirect_uri(panel: &Fqdn) -> String {
    format!("https://{panel}/signin/done")
}

/// The panel's hostname under `cfg`, if it has one.
pub fn hostname(cfg: &Config) -> Option<Fqdn> {
    web::routes(cfg).panel().cloned()
}

/// What the panel can ask root to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "lowercase")]
pub enum Request {
    /// Run every check and save the result for the status page.
    Check,
}

/// The latest check: when it ran, who started it, and what it found.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Status {
    /// Unix seconds.
    pub at: u64,
    /// `None` in a status saved before this was recorded.
    #[serde(default)]
    pub by: Option<By>,
    pub report: Report,
}

/// Who started a check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum By {
    /// `posthold report`, from its nightly timer.
    Nightly,
    /// "Run check now".
    Panel,
}

/// Saves a check for the status page. Root only: the panel reads it through
/// a read-only view.
pub fn save_status(report: Report, by: By) -> Result<()> {
    let status = Status { at: now(), by: Some(by), report };
    let json = serde_json::to_string_pretty(&status).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(paths::PANEL_DIR).map_err(|e| format!("{}: {e}", paths::PANEL_DIR))?;
    system::write_file(paths::PANEL_STATUS, &json, 0o600, system::ROOT).map(|_| ())
}

/// The latest saved check, if there is one.
pub fn load_status() -> Option<Status> {
    std::fs::read_to_string(paths::PANEL_STATUS).ok().and_then(|s| serde_json::from_str(&s).ok())
}

/// Adds a request to the queue, written whole before it gets its `.json`
/// name, so `posthold queue` never reads half a file.
pub fn enqueue(queue: &Path, request: Request) -> Result<()> {
    let name = format!("{}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos()));
    let tmp = queue.join(format!(".{name}.tmp"));
    let json = serde_json::to_string(&request).map_err(|e| e.to_string())?;
    std::fs::write(&tmp, json).map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, queue.join(format!("{name}.json"))).map_err(|e| format!("{}: {e}", queue.display()))
}

/// Whether a request waits or runs: the status page then says a check is running.
pub fn busy(queue: &Path) -> bool {
    !with_extension(queue, "json").is_empty() || !with_extension(queue, TAKEN).is_empty()
}

/// A request `posthold queue` is running. Not `.json`, so the path unit does
/// not start it again for this one.
const TAKEN: &str = "taken";

fn with_extension(dir: &Path, ext: &str) -> Vec<PathBuf> {
    let Ok(rd) = std::fs::read_dir(dir) else { return Vec::new() };
    rd.filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == ext)).collect()
}

/// `posthold queue`: takes every waiting request, runs them, then removes
/// them. It takes them before anything that can fail, `posthold.toml`
/// included, so a failing request cannot keep the path unit starting it.
/// Requests added meanwhile stay `.json`, and the path unit starts it again.
pub fn run_queue() -> Result<()> {
    let queue = Path::new(paths::PANEL_QUEUE);
    // One run at a time (a oneshot service): anything taken before is left from a crash.
    for stale in with_extension(queue, TAKEN) {
        let _ = std::fs::remove_file(stale);
    }
    let mut taken = Vec::new();
    let mut requests = Vec::new();
    for path in with_extension(queue, "json") {
        let request = std::fs::read_to_string(&path).ok().and_then(|s| serde_json::from_str::<Request>(&s).ok());
        let to = path.with_extension(TAKEN);
        match std::fs::rename(&path, &to) {
            Ok(()) => taken.push(to),
            Err(_) => {
                let _ = std::fs::remove_file(&path);
            }
        }
        requests.extend(request);
    }
    // Several "Run check now" clicks are one check.
    let result = if requests.contains(&Request::Check) {
        let report = match Config::load() {
            Ok(cfg) => apply::check_report(&cfg, Report::default()),
            Err(e) => {
                let mut r = Report::default();
                r.error = Some(e);
                r
            }
        };
        println!(
            "queue: check: {} failed, {} warning(s){}",
            report.fails(),
            report.problems().count() - report.fails(),
            report.error.as_deref().map(|e| format!("; stopped: {e}")).unwrap_or_default()
        );
        save_status(report, By::Panel)
    } else {
        Ok(())
    };
    for p in taken {
        let _ = std::fs::remove_file(p);
    }
    result
}

/// A new random key, hex-encoded: the panel's cookie key on first `apply`.
pub fn new_key() -> Result<String> {
    Ok(random::<32>()?.iter().map(|b| format!("{b:02x}")).collect())
}

/// `N` bytes from the kernel's random source.
pub fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0u8; N];
    let mut f = std::fs::File::open("/dev/urandom").map_err(|e| format!("/dev/urandom: {e}"))?;
    std::io::Read::read_exact(&mut f, &mut bytes).map_err(|e| format!("/dev/urandom: {e}"))?;
    Ok(bytes)
}

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queue_round_trip() {
        let dir = std::env::temp_dir().join(format!("posthold-queue-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        enqueue(&dir, Request::Check).unwrap();
        std::fs::write(dir.join(".half.tmp"), "{").unwrap();
        let p = with_extension(&dir, "json");
        assert_eq!(p.len(), 1);
        assert!(busy(&dir));
        assert_eq!(std::fs::read_to_string(&p[0]).unwrap(), r#"{"action":"check"}"#);
        std::fs::rename(&p[0], p[0].with_extension(TAKEN)).unwrap();
        assert!(with_extension(&dir, "json").is_empty() && busy(&dir));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn keys_are_new_each_time() {
        let (a, b) = (new_key().unwrap(), new_key().unwrap());
        assert_eq!(a.len(), 64);
        assert_ne!(a, b);
    }
}
