//! The panel: its HTTP side ([`http`], run by `posthold panel` behind nginx),
//! how it signs in through Stalwart, the queue of requests it hands to root,
//! and the latest check it shows.
//!
//! `posthold panel` runs as the unprivileged `posthold-web` user, so the
//! panel changes nothing itself. It writes a request into
//! [`paths::PANEL_QUEUE`]; a path unit starts `posthold queue` as root,
//! which runs it and writes the result where the panel reads it.

pub(crate) mod http;

pub use http::run;

use crate::{
    apply,
    config::{Config, ConfigEdit, Fqdn},
    findings::Report,
    paths,
    records::DnsRecord,
    stalwart::Stalwart,
    system, units, web,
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

/// What the panel can ask root to do. Root parses it again from the queue
/// file and trusts nothing in it beyond these types.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum Request {
    /// Run every check and save the result for the status page.
    Check,
    /// Add a `[[record]]` table to `posthold.toml`, then `apply`.
    AddRecord { record: DnsRecord },
    /// Remove a `[[record]]` table from `posthold.toml`, then `apply`.
    RemoveRecord { record: DnsRecord },
    /// Order due certificates now, as the hourly timer does.
    Renew,
    /// Back up now, as the nightly timer does.
    Backup,
    /// Keep a copy on this server, or not: `local` under `[backup]`, then `apply`.
    SetLocalBackup { on: bool },
    /// Add a domain to `domains` in `posthold.toml`, then `apply`.
    AddDomain { domain: Fqdn },
}

impl Request {
    /// What the panel says while it runs.
    pub fn doing(&self) -> &'static str {
        match self {
            Request::Check => "Checking your server…",
            Request::AddRecord { .. } => "Adding the record…",
            Request::RemoveRecord { .. } => "Removing the record…",
            Request::Renew => "Ordering certificates…",
            Request::Backup => "Backing up…",
            Request::SetLocalBackup { on: true } => "Turning the local copy on…",
            Request::SetLocalBackup { on: false } => "Turning the local copy off…",
            Request::AddDomain { .. } => "Adding the domain…",
        }
    }

    /// The change to `posthold.toml` this request makes, if it makes one.
    fn edit(&self) -> Option<ConfigEdit> {
        Some(match self {
            Request::AddRecord { record } => ConfigEdit::AddRecord(record.clone()),
            Request::RemoveRecord { record } => ConfigEdit::RemoveRecord(record.clone()),
            Request::SetLocalBackup { on } => ConfigEdit::LocalBackup(*on),
            Request::AddDomain { domain } => ConfigEdit::AddDomain(domain.clone()),
            Request::Check | Request::Renew | Request::Backup => return None,
        })
    }

    /// What the panel refuses although `posthold.toml` may say it: what would
    /// take the panel or the backups away, or move a zone, with one click.
    fn guard(&self, cfg: &Config) -> Result<()> {
        match self {
            Request::AddRecord { record } => guard_record(cfg, record),
            Request::AddDomain { domain } => guard_domain(cfg, domain),
            // With no bucket, the copy on this server is the only one:
            // turning it off stops backups. A deliberate choice, made in posthold.toml.
            Request::SetLocalBackup { on: false } if cfg.backup.s3.is_none() => {
                Err("the copy on this server is the only one: turning it off would stop backups. \
                 Run `posthold backup setup` for an off-site copy first."
                    .into())
            }
            _ => Ok(()),
        }
    }

    /// `cfg` as this request changes it, or why not; `None` when it changes nothing in it.
    fn edited(&self, cfg: &Config) -> Option<Result<Config>> {
        let edit = self.edit()?;
        Some(self.guard(cfg).and_then(|()| cfg.edited(&edit)))
    }

    /// Why root would refuse this change to `cfg` before saving it: the same
    /// guard, edit and validation. The panel's forms ask first, so a refusal
    /// shows in the form instead of after a trip through the queue.
    pub fn refused(&self, cfg: &Config) -> Option<String> {
        if *self == Request::Backup && cfg.backup.is_off() {
            return Some("both copies are off (local = false under [backup], and no bucket), so there is nothing to back up into".into());
        }
        self.edited(cfg)?.err()
    }

    /// Runs one request other than a check; `Ok` when it did what it says.
    fn run(&self, applied: &mut Option<crate::changes::ApplyReport>) -> Result<()> {
        match self {
            // The timers' own services: one code path, one journal, and a
            // run the timer started meanwhile is joined, not doubled.
            Request::Renew => system::systemctl(&["start", units::RENEW_SERVICE]),
            Request::Backup => Config::load().and_then(|cfg| match self.refused(&cfg) {
                Some(why) => Err(why),
                None => system::systemctl(&["start", units::BACKUP_SERVICE]),
            }),
            _ => self.change_config(applied),
        }
    }

    /// Changes `posthold.toml` and applies it. What can be refused is refused
    /// before the file is saved. Once saved, the change stays, also when
    /// `apply` fails: part of it may be on the server already, and undoing
    /// that would take the same `apply` that just failed.
    fn change_config(&self, applied: &mut Option<crate::changes::ApplyReport>) -> Result<()> {
        let _lock = system::lock()?;
        let Some(edited) = self.edited(&Config::load()?) else { return Ok(()) };
        let cfg = edited?;
        if matches!(self, Request::AddRecord { .. }) {
            apply::validate_records(&cfg, &Stalwart::local()?)?;
        }
        cfg.save()?;
        let report = applied.insert(crate::changes::ApplyReport::echoing());
        apply::execute(&cfg, report).map_err(|e| {
            // `apply` may have stopped before the panel's part: its pages show the saved change.
            if let Err(e) = apply::restart_panel_if_stale(report) {
                println!("queue: {e}");
            }
            pending(&e)
        })
    }
}

/// What the panel says of a change that is saved but not fully applied.
fn pending(e: &str) -> String {
    format!(
        "the change is saved in posthold.toml, but applying it stopped, so the server may have only part of it: {e}. \
         It stays pending until an apply succeeds: fix the cause, then run `posthold apply` as root."
    )
}

/// A request in the queue: who asked, and what.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Queued {
    /// The signed-in user. Empty in a request queued before this was recorded.
    #[serde(default)]
    pub user: String,
    #[serde(flatten)]
    pub request: Request,
}

/// How a request other than a check ended, for the page that asked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outcome {
    /// Unix seconds.
    pub at: u64,
    pub user: String,
    pub request: Request,
    /// Only present once the configuration was saved. Keep counts, since
    /// individual events can describe unrelated changes on the server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied: Option<crate::changes::Summary>,
    /// Why it failed; `None` when it did what it says.
    pub error: Option<String>,
}

/// The outcomes kept, newest first.
const OUTCOMES_KEPT: usize = 20;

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

/// Saves a check for the status page. Root's file; `posthold panel` reads it
/// as a member of its group, through a read-only view.
pub fn save_status(report: Report, by: By) -> Result<()> {
    let status = Status { at: now(), by: Some(by), report };
    let json = serde_json::to_string_pretty(&status).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(paths::PANEL_DIR).map_err(|e| format!("{}: {e}", paths::PANEL_DIR))?;
    system::write_file(paths::PANEL_STATUS, &json, 0o640, system::PANEL_READS).map(|_| ())
}

/// The latest saved check, if there is one.
pub fn load_status() -> Option<Status> {
    std::fs::read_to_string(paths::PANEL_STATUS).ok().and_then(|s| serde_json::from_str(&s).ok())
}

/// The latest outcomes, newest first.
pub fn load_outcomes() -> Vec<Outcome> {
    std::fs::read_to_string(paths::PANEL_RESULTS).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

fn save_outcomes(new: Vec<Outcome>) -> Result<()> {
    let mut all: Vec<Outcome> = new.into_iter().rev().chain(load_outcomes()).collect();
    all.truncate(OUTCOMES_KEPT);
    let json = serde_json::to_string_pretty(&all).map_err(|e| e.to_string())?;
    system::write_file(paths::PANEL_RESULTS, &json, 0o640, system::PANEL_READS).map(|_| ())
}

/// Adds a request to the queue, written whole before it gets its `.json`
/// name, so `posthold queue` never reads half a file. Names sort in the
/// order requests were made.
pub fn enqueue(queue: &Path, user: &str, request: Request) -> Result<()> {
    let name = format!("{:020}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos()));
    let tmp = queue.join(format!(".{name}.tmp"));
    let json = serde_json::to_string(&Queued { user: user.to_string(), request }).map_err(|e| e.to_string())?;
    std::fs::write(&tmp, json).map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, queue.join(format!("{name}.json"))).map_err(|e| format!("{}: {e}", queue.display()))
}

/// Whether a request waits or runs: the panel then says so and disables its forms.
pub fn busy(queue: &Path) -> bool {
    !with_extension(queue, "json").is_empty() || !with_extension(queue, TAKEN).is_empty()
}

/// The request running, or else the next to run, for what the page says.
pub fn running(queue: &Path) -> Option<Request> {
    [TAKEN, "json"].iter().flat_map(|ext| with_extension(queue, ext)).find_map(|p| read_queued(&p).ok()).map(|q| q.request)
}

/// The largest request root reads. A real one is well under 1 KB.
const QUEUED_MAX: u64 = 64 * 1024;

/// Reads one request. Root runs this on files `posthold panel` controls, which
/// may swap a file after [`with_extension`] listed it, so the opened file is
/// checked itself: no link is followed, a pipe cannot block, and only a
/// regular file owned by the queue's owner, under [`QUEUED_MAX`], is read.
fn read_queued(path: &Path) -> Result<Queued> {
    use rustix::fs::{Mode, OFlags};
    use std::{io::Read, os::unix::fs::MetadataExt};
    let fail = |e: &dyn std::fmt::Display| format!("{}: {e}", path.display());
    let dir = path.parent().ok_or_else(|| fail(&"not in a directory"))?;
    let owner = std::fs::metadata(dir).map_err(|e| fail(&e))?.uid();
    let fd = rustix::fs::open(path, OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC, Mode::empty())
        .map_err(|e| fail(&std::io::Error::from(e)))?;
    let file = std::fs::File::from(fd);
    let meta = file.metadata().map_err(|e| fail(&e))?;
    if !meta.is_file() {
        return Err(fail(&"not a regular file"));
    }
    if meta.uid() != owner {
        return Err(fail(&format!("owned by uid {}, not the queue's owner", meta.uid())));
    }
    let mut text = String::new();
    file.take(QUEUED_MAX + 1).read_to_string(&mut text).map_err(|e| fail(&e))?;
    if text.len() as u64 > QUEUED_MAX {
        return Err(fail(&format!("larger than {QUEUED_MAX} bytes")));
    }
    serde_json::from_str(&text).map_err(|e| fail(&format!("not a request: {e}")))
}

/// A request `posthold queue` is running. Not `.json`, so the path unit does
/// not start it again for this one.
const TAKEN: &str = "taken";

/// The entries in `dir` with this extension, in name order: the order queued.
/// Every kind, links and pipes included: root reads only what
/// [`read_queued`] accepts, and removes the rest, so nothing the panel puts
/// there keeps the path unit starting `posthold queue`.
fn with_extension(dir: &Path, ext: &str) -> Vec<PathBuf> {
    let Ok(rd) = std::fs::read_dir(dir) else { return Vec::new() };
    let mut paths: Vec<PathBuf> = rd.filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == ext)).collect();
    paths.sort();
    paths
}

/// Takes every waiting entry (renamed `.taken`, which the path unit ignores)
/// and reads the requests among them. Returns what to remove when done.
fn take(queue: &Path) -> (Vec<PathBuf>, Vec<Queued>) {
    let mut taken = Vec::new();
    let mut requests = Vec::new();
    for path in with_extension(queue, "json") {
        let queued = read_queued(&path);
        let to = path.with_extension(TAKEN);
        match std::fs::rename(&path, &to) {
            Ok(()) => taken.push(to),
            Err(_) => remove_entry(&path),
        }
        match queued {
            Ok(q) => requests.push(q),
            Err(e) => println!("queue: {e}; skipped"),
        }
    }
    (taken, requests)
}

/// Removes a queue entry of any kind. A directory goes with what it holds;
/// `remove_dir_all` does not follow links inside it.
fn remove_entry(path: &Path) {
    let _ = match std::fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => std::fs::remove_dir_all(path),
        _ => std::fs::remove_file(path),
    };
}

/// `posthold queue`: takes every waiting request, runs the changes in the
/// order they were made, then one check if anyone asked for one or anything
/// changed, and removes them. It takes them before anything that can fail,
/// `posthold.toml` included, so a failing request cannot keep the path unit
/// starting it. Requests added meanwhile stay `.json`, and the path unit
/// starts it again.
pub fn run_queue() -> Result<()> {
    let queue = Path::new(paths::PANEL_QUEUE);
    // One run at a time (a oneshot service): anything taken before is left from a crash.
    for stale in with_extension(queue, TAKEN) {
        remove_entry(&stale);
    }
    let (taken, requests) = take(queue);
    let mut outcomes = Vec::new();
    for q in requests.iter().filter(|q| q.request != Request::Check) {
        let mut report = None;
        let error = q.request.run(&mut report).err();
        let applied = report.map(|r| r.summary());
        println!("queue: {} for {}: {}", q.request.doing(), q.user, error.as_deref().unwrap_or("done"));
        outcomes.push(Outcome { at: now(), user: q.user.clone(), request: q.request.clone(), applied, error });
    }
    let saved = if outcomes.is_empty() { Ok(()) } else { save_outcomes(outcomes) };
    // Several "Run check now" clicks are one check; a change is followed by one,
    // so the status page shows what it did.
    let checked = if !requests.is_empty() {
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
        remove_entry(&p);
    }
    saved.and(checked)
}

/// Refuses a record at the panel's own name: `apply` would succeed and take
/// the panel away mid-session, and only SSH could undo it. A record there
/// stays possible by editing posthold.toml.
fn guard_record(cfg: &Config, record: &DnsRecord) -> Result<()> {
    match hostname(cfg).filter(|p| p.as_str() == record.name.as_str()) {
        Some(panel) => Err(format!(
            "{panel} is this panel's address: a record there would take the panel away. \
             To add it anyway, edit posthold.toml over SSH and run posthold apply."
        )),
        None => Ok(()),
    }
}

/// Refuses the names Posthold already answers for this server, and a parent
/// of a hosted domain, whose zone would then move into the new one. Removing
/// a domain stays in posthold.toml.
fn guard_domain(cfg: &Config, domain: &Fqdn) -> Result<()> {
    if domain.as_str().rsplit('.').next().is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit())) {
        return Err(format!("{domain} is not a domain name"));
    }
    // The edit itself refuses a domain already listed.
    if cfg.domains.contains(domain) {
        return Ok(());
    }
    let routes = web::routes(cfg);
    let ns = cfg.delegation(cfg.primary()).nameservers;
    let used = if *domain == cfg.hostname {
        Some("this server's hostname".to_string())
    } else if ns.contains(domain) {
        Some("one of this server's nameservers".to_string())
    } else {
        match routes.iter().find(|(name, _)| *name == domain).map(|(_, route)| route) {
            Some(web::Route::Panel(_)) => Some("this panel's address".to_string()),
            Some(web::Route::RedirectToApex(apex)) => Some(format!("{apex}'s www name")),
            Some(_) => Some("a name Stalwart answers for mail clients".to_string()),
            None => None,
        }
    };
    if let Some(what) = used {
        return Err(format!("{domain} is {what}"));
    }
    if let Some(inside) = cfg.zones().find(|z| z.is_in(domain)) {
        return Err(format!(
            "{inside} is hosted already and would move into {domain}'s zone. \
             To add it anyway, edit posthold.toml over SSH and run posthold apply."
        ));
    }
    Ok(())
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
        enqueue(&dir, "admin@example.org", Request::Check).unwrap();
        std::fs::write(dir.join(".half.tmp"), "{").unwrap();
        let p = with_extension(&dir, "json");
        assert_eq!(p.len(), 1);
        assert!(busy(&dir));
        assert_eq!(std::fs::read_to_string(&p[0]).unwrap(), r#"{"user":"admin@example.org","action":"check"}"#);
        assert_eq!(running(&dir), Some(Request::Check));
        std::fs::rename(&p[0], p[0].with_extension(TAKEN)).unwrap();
        assert!(with_extension(&dir, "json").is_empty() && busy(&dir));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn root_takes_and_clears_what_it_cannot_read() {
        let dir = std::env::temp_dir().join(format!("posthold-links-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("dir.json")).unwrap();
        let target = dir.join("target");
        std::fs::write(&target, r#"{"action":"check"}"#).unwrap();
        std::fs::write(dir.join("dir.json").join("inner"), "").unwrap();
        std::os::unix::fs::symlink(&target, dir.join("link.json")).unwrap();
        std::os::unix::fs::symlink(&target, dir.join("dir.json").join("link")).unwrap();
        rustix::fs::mknodat(rustix::fs::CWD, dir.join("fifo.json"), rustix::fs::FileType::Fifo, rustix::fs::Mode::from_raw_mode(0o600), 0)
            .unwrap();
        enqueue(&dir, "a", Request::Renew).unwrap();
        // Only the real request is read, and every entry is taken.
        let (taken, requests) = take(&dir);
        assert_eq!(requests.iter().map(|q| q.request.clone()).collect::<Vec<_>>(), [Request::Renew]);
        assert_eq!(taken.len(), 4);
        assert!(with_extension(&dir, "json").is_empty());
        for p in taken {
            remove_entry(&p);
        }
        // Nothing is left to start the path unit again; the link's target stays.
        assert!(!busy(&dir));
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        assert!(target.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn root_reads_only_small_regular_files() {
        let dir = std::env::temp_dir().join(format!("posthold-read-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let good = dir.join("good.json");
        std::fs::write(&good, r#"{"action":"check"}"#).unwrap();
        assert_eq!(read_queued(&good).unwrap().request, Request::Check);
        // Swapped in after the listing: a link to root's files, a pipe, a huge file.
        let link = dir.join("link.json");
        std::os::unix::fs::symlink(&good, &link).unwrap();
        assert!(read_queued(&link).is_err());
        let fifo = dir.join("fifo.json");
        rustix::fs::mknodat(rustix::fs::CWD, &fifo, rustix::fs::FileType::Fifo, rustix::fs::Mode::from_raw_mode(0o600), 0).unwrap();
        assert!(read_queued(&fifo).unwrap_err().contains("not a regular file"));
        let big = dir.join("big.json");
        std::fs::write(&big, format!(r#"{{"action":"check","user":"{}"}}"#, "a".repeat(QUEUED_MAX as usize))).unwrap();
        assert!(read_queued(&big).unwrap_err().contains("larger than"));
        std::fs::write(dir.join("junk.json"), "{").unwrap();
        assert!(read_queued(&dir.join("junk.json")).unwrap_err().contains("not a request"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn requests_parse_as_queued() {
        // Queued before the user was recorded.
        let old: Queued = serde_json::from_str(r#"{"action":"check"}"#).unwrap();
        assert_eq!(old, Queued { user: String::new(), request: Request::Check });
        let add = r#"{"user":"a@example.org","action":"add_record","record":{"name":"home.example.org","ttl":300,"type":"A","value":"203.0.113.24"}}"#;
        let q: Queued = serde_json::from_str(add).unwrap();
        assert!(matches!(&q.request, Request::AddRecord { record } if record.to_string() == "home.example.org A 203.0.113.24"));
        assert_eq!(serde_json::from_str::<Queued>(&serde_json::to_string(&q).unwrap()).unwrap(), q);
        // Root refuses what the types refuse: a name with a space, an unknown action.
        assert!(serde_json::from_str::<Queued>(&add.replace("home.example.org", "home example.org")).is_err());
        assert!(serde_json::from_str::<Queued>(r#"{"action":"reboot"}"#).is_err());
        let local: Queued = serde_json::from_str(r#"{"action":"set_local_backup","on":false}"#).unwrap();
        assert_eq!(local.request.doing(), "Turning the local copy off…");
    }

    #[test]
    fn requests_run_in_the_order_made() {
        let dir = std::env::temp_dir().join(format!("posthold-order-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        enqueue(&dir, "a", Request::Backup).unwrap();
        enqueue(&dir, "a", Request::Renew).unwrap();
        let order: Vec<Request> = with_extension(&dir, "json").iter().filter_map(|p| read_queued(p).ok()).map(|q| q.request).collect();
        assert_eq!(order, [Request::Backup, Request::Renew]);
        assert_eq!(running(&dir), Some(Request::Backup));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn add_record_refuses_the_panels_own_name() {
        let cfg = Config::example();
        let add = |cfg: &Config, record: &DnsRecord| Request::AddRecord { record: record.clone() }.edited(cfg).unwrap();
        let panel = hostname(&cfg).unwrap();
        let at_panel: DnsRecord =
            serde_json::from_value(serde_json::json!({"name": panel.as_str(), "type": "A", "value": "203.0.113.9"})).unwrap();
        let err = add(&cfg, &at_panel).unwrap_err();
        assert!(err.contains("this panel's address"), "{err}");
        // Only the panel refuses it: posthold.toml may say it.
        assert_eq!(hostname(&cfg.edited(&ConfigEdit::AddRecord(at_panel)).unwrap()), None);

        let elsewhere: DnsRecord =
            serde_json::from_value(serde_json::json!({"name": format!("home.{}", cfg.primary()), "type": "A", "value": "203.0.113.9"}))
                .unwrap();
        let cfg = add(&cfg, &elsewhere).unwrap();
        assert!(add(&cfg, &elsewhere).unwrap_err().contains("already"));
    }

    #[test]
    fn add_domain_refuses_names_posthold_uses() {
        let cfg = Config::example();
        let add = |d: &str| Request::AddDomain { domain: Fqdn::try_from(d.to_string()).unwrap() }.refused(&cfg);
        assert_eq!(add("example.dev"), None);
        // A subdomain joins its parent's zone.
        assert_eq!(add("lists.example.org"), None);
        for (name, why) in [
            ("example.org", "already a hosted domain"),
            ("mail.example.com", "this server's hostname"),
            ("ns2.mail.example.com", "nameservers"),
            ("admin.example.com", "this panel's address"),
            ("www.example.org", "example.org's www name"),
            ("autoconfig.example.com", "Stalwart answers"),
            ("com", "invalid"),
            ("10.0.0.1", "not a domain name"),
            // admin_email is postmaster@example.net: Config refuses it.
            ("example.net", "forward to itself"),
        ] {
            let err = match Fqdn::try_from(name.to_string()) {
                Ok(_) => add(name).unwrap_or_default(),
                Err(e) => e,
            };
            assert!(err.contains(why), "{name}: {err}");
        }
        // A parent of a hosted zone would take that zone over.
        let sub = cfg.with(|f| {
            f.domains.push(Fqdn::try_from("shop.example.net".to_string()).unwrap());
            f.admin_email = "me@elsewhere.test".to_string().try_into().unwrap();
        });
        let err = Request::AddDomain { domain: Fqdn::try_from("example.net".to_string()).unwrap() }.refused(&sub).unwrap();
        assert!(err.contains("shop.example.net is hosted already"), "{err}");

        let added = Request::AddDomain { domain: Fqdn::try_from("example.dev".to_string()).unwrap() }.edited(&cfg).unwrap().unwrap();
        assert_eq!(added.domains.last().unwrap().as_str(), "example.dev");
        assert_eq!(added.primary(), cfg.primary());
        let q: Queued = serde_json::from_str(r#"{"user":"a","action":"add_domain","domain":"Example.DEV."}"#).unwrap();
        assert_eq!(q.request, Request::AddDomain { domain: Fqdn::try_from("example.dev".to_string()).unwrap() });
        assert_eq!(q.request.doing(), "Adding the domain…");
        assert!(serde_json::from_str::<Queued>(r#"{"action":"add_domain","domain":"a b.dev"}"#).is_err());
    }

    #[test]
    fn the_only_backup_copy_stays_on() {
        let cfg = Config::example();
        let off = Request::SetLocalBackup { on: false };
        assert_eq!(off.refused(&cfg), None);
        let cfg = cfg.with(|f| f.backup.s3 = None);
        assert!(off.refused(&cfg).unwrap().contains("only one"));
        assert_eq!(Request::SetLocalBackup { on: true }.refused(&cfg), None);
        assert_eq!(Request::Backup.refused(&cfg), None);
        // By hand it is allowed, and then there is nothing to back up into.
        let cfg = cfg.edited(&ConfigEdit::LocalBackup(false)).unwrap();
        assert!(Request::Backup.refused(&cfg).unwrap().contains("both copies are off"));
    }

    #[test]
    fn a_failed_apply_reads_as_pending() {
        let text = pending("stalwart: no answer");
        for part in ["saved in posthold.toml", "stalwart: no answer", "stays pending", "`posthold apply`"] {
            assert!(text.contains(part), "{text}");
        }
    }

    #[test]
    fn keys_are_new_each_time() {
        let (a, b) = (new_key().unwrap(), new_key().unwrap());
        assert_eq!(a.len(), 64);
        assert_ne!(a, b);
    }
}
