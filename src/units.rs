//! Posthold's systemd units: their names, the one renderer for the files
//! `apply` writes, and the `systemctl` questions asked about them. Every
//! path in a unit comes from [`paths`].
//!
//! [`Kept`] is a unit as it should be. Its [`Difference`]s from what systemd
//! has are what `check` reports and what `apply` repairs, one step each.
//! What a running unit still needs after its files change is recorded in
//! [`PENDING`] before they do, so an interrupted run is finished by the next.

use crate::{
    config::Config,
    paths,
    system::{self, Result},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Where Posthold writes its units.
const SYSTEMD_DIR: &str = "/etc/systemd/system";

pub const STALWART: &str = "stalwart.service";
pub const KNOT: &str = "knot.service";
pub const NGINX: &str = "nginx.service";
/// Debian's unit that loads /etc/nftables.conf at boot.
pub const NFTABLES: &str = "nftables.service";
pub const PANEL: &str = "posthold-panel.service";
pub const BACKUP_SERVICE: &str = "posthold-backup.service";
pub const BACKUP_TIMER: &str = "posthold-backup.timer";
pub const REPORT_SERVICE: &str = "posthold-report.service";
pub const REPORT_TIMER: &str = "posthold-report.timer";
pub const RENEW_SERVICE: &str = "posthold-renew.service";
pub const RENEW_TIMER: &str = "posthold-renew.timer";
pub const QUEUE_SERVICE: &str = "posthold-queue.service";
pub const QUEUE_PATH: &str = "posthold-queue.path";
/// The daemon of releases before nginx; `apply` removes it.
pub const OLD_SERVE: &str = "posthold-serve.service";

/// The file of `unit` in /etc/systemd/system.
pub fn file(unit: &str) -> String {
    format!("{SYSTEMD_DIR}/{unit}")
}

/// Posthold's additions to Debian's nginx unit.
pub fn nginx_dropin_file() -> String {
    file(&format!("{NGINX}.d/posthold.conf"))
}

/// Whether `unit` is running.
pub fn is_active(unit: &str) -> bool {
    system::run("systemctl", &["is-active", "--quiet", unit]).is_ok()
}

/// Whether `unit` starts by itself.
pub fn is_enabled(unit: &str) -> bool {
    system::run("systemctl", &["is-enabled", "--quiet", unit]).is_ok()
}

/// `systemctl is-enabled`'s word for `unit`: enabled, disabled, masked, ...
pub fn enabled_state(unit: &str) -> String {
    std::process::Command::new("systemctl")
        .args(["is-enabled", unit])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

/// What running units still need, written before the change that needs it
/// and cleared once it is done. In `/run`, since a reboot does all of it.
const PENDING: &str = "/run/posthold-pending.json";

/// One thing a change on disk asks for before it takes effect.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Activation {
    /// systemd reads its unit files again.
    DaemonReload,
    Restart(String),
    Reload(String),
}

fn pending() -> Result<BTreeSet<Activation>> {
    match std::fs::read(PENDING) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| format!("{PENDING}: {e}")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeSet::new()),
        Err(e) => Err(format!("{PENDING}: {e}")),
    }
}

fn save_pending(all: &BTreeSet<Activation>) -> Result<()> {
    if all.is_empty() {
        return system::remove_file(PENDING);
    }
    let text = serde_json::to_string(all).map_err(|e| e.to_string())?;
    system::write_file(PENDING, &text, 0o644, system::ROOT).map(|_| ())
}

/// Records what the change about to be made needs.
pub fn will_need(activations: impl IntoIterator<Item = Activation>) -> Result<()> {
    let mut all = pending()?;
    let before = all.len();
    all.extend(activations);
    if all.len() == before { Ok(()) } else { save_pending(&all) }
}

/// Forgets activations that are done, or that a stopped unit no longer needs.
fn settle(done: &[Activation]) -> Result<()> {
    let mut all = pending()?;
    let before = all.len();
    all.retain(|a| !done.contains(a));
    if all.len() == before { Ok(()) } else { save_pending(&all) }
}

/// Has systemd read its unit files again.
fn daemon_reload() -> Result<()> {
    system::systemctl(&["daemon-reload"])?;
    settle(&[Activation::DaemonReload])
}

/// Removes a unit's file, once the unit is stopped, and has systemd forget it.
pub fn remove_unit_file(unit: &str) -> Result<()> {
    will_need([Activation::DaemonReload])?;
    system::remove_file(&file(unit))?;
    daemon_reload()
}

/// A file Posthold writes whole: root's, and readable by everyone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct File {
    pub path: String,
    pub text: String,
}

/// How a [`File`] on disk differs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileDrift {
    /// Missing, a link, or other contents.
    Contents,
    /// The right contents with another mode or owner.
    Access,
}

impl File {
    const MODE: u32 = 0o644;

    pub fn drift(&self) -> Option<FileDrift> {
        if self.is_link() || std::fs::read_to_string(&self.path).ok().as_deref() != Some(self.text.as_str()) {
            return Some(FileDrift::Contents);
        }
        match system::has_mode_owner(&self.path, Self::MODE, &system::ROOT) {
            Ok(true) => None,
            _ => Some(FileDrift::Access),
        }
    }

    pub fn write(&self) -> Result<()> {
        // Written through, a link would still be one.
        if self.is_link() {
            system::remove_file(&self.path)?;
        }
        system::write_file(&self.path, &self.text, Self::MODE, system::ROOT).map(|_| ())
    }

    fn is_link(&self) -> bool {
        std::fs::symlink_metadata(&self.path).is_ok_and(|m| m.file_type().is_symlink())
    }
}

/// A unit Posthold keeps, with the files it writes for it.
pub struct Kept {
    /// The unit that runs: for a timer or a path, not the service it starts.
    name: &'static str,
    /// Each file, with the unit it belongs to.
    files: Vec<(&'static str, File)>,
    /// A change to the files takes a restart. A timer or a path takes it from systemd's reload.
    restarts: bool,
    /// Enabled and running. Stalwart is started by `install` and `restore` instead.
    runs: bool,
}

/// What a server has of a [`Kept`] unit.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Observed {
    files: Vec<(String, FileDrift)>,
    /// systemd holds older files than the disk.
    unread: bool,
    enabled: Enabled,
    active: bool,
    pending: BTreeSet<Activation>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Enabled {
    Yes,
    No,
    Masked,
}

/// One way a unit is not as Posthold keeps it. Each has one repair, in [`Kept::repair`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Difference {
    /// The file is missing or holds something else.
    File(String),
    /// The file's mode or owner is another.
    Access(String),
    /// systemd has not read the files since they changed.
    Unread,
    Masked,
    NotEnabled,
    Stopped,
    /// It runs with what its files said before they changed, and needs a restart.
    NeedsRestart,
    /// It runs with older settings or certificates, and needs a reload.
    NeedsReload,
}

impl Difference {
    /// About a file on disk: only [`Kept::write`] repairs it.
    fn is_file(&self) -> bool {
        matches!(self, Difference::File(_) | Difference::Access(_))
    }
}

/// The answers of `systemctl show` Posthold asks for.
#[derive(Debug, Default, PartialEq, Eq)]
struct Shown {
    active: bool,
    unread: bool,
}

impl Shown {
    fn read(unit: &str) -> Result<Shown> {
        system::run("systemctl", &["show", "--property=LoadState", "--property=ActiveState", "--property=NeedDaemonReload", unit])
            .map(|text| Shown::parse(&text))
    }

    fn parse(text: &str) -> Shown {
        let mut shown = Shown::default();
        for (key, value) in text.lines().filter_map(|l| l.split_once('=')) {
            match key {
                // As `systemctl is-active` counts them.
                "ActiveState" => shown.active = matches!(value, "active" | "reloading" | "refreshing"),
                // Asked about units whose files are there: not found means systemd has not looked since.
                "LoadState" => shown.unread |= value == "not-found",
                "NeedDaemonReload" => shown.unread |= value == "yes",
                _ => {}
            }
        }
        shown
    }
}

impl Kept {
    /// A timer or a path, and the service it starts.
    fn starter(service: (&'static str, String), starter: (&'static str, String)) -> Kept {
        let name = starter.0;
        let files = [service, starter].map(|(unit, text)| (unit, File { path: file(unit), text }));
        Kept { name, files: files.into(), restarts: false, runs: true }
    }

    fn observe(&self) -> Result<Observed> {
        let mut unread = false;
        for (unit, _) in &self.files {
            unread |= Shown::read(unit)?.unread;
        }
        Ok(Observed {
            files: self.files.iter().filter_map(|(_, f)| Some((f.path.clone(), f.drift()?))).collect(),
            unread,
            enabled: match enabled_state(self.name).as_str() {
                "enabled" => Enabled::Yes,
                "masked" | "masked-runtime" => Enabled::Masked,
                _ => Enabled::No,
            },
            active: Shown::read(self.name)?.active,
            pending: pending()?,
        })
    }

    /// What `seen` lacks, in the order it is repaired.
    fn compare(&self, seen: &Observed) -> Vec<Difference> {
        let mut out: Vec<Difference> = seen
            .files
            .iter()
            .map(|(path, drift)| match drift {
                FileDrift::Contents => Difference::File(path.clone()),
                FileDrift::Access => Difference::Access(path.clone()),
            })
            .collect();
        // Files still to be written are read once they are.
        let written = !seen.files.iter().any(|(_, d)| *d == FileDrift::Contents);
        if written && (seen.unread || seen.pending.contains(&Activation::DaemonReload)) {
            out.push(Difference::Unread);
        }
        if self.runs {
            match seen.enabled {
                Enabled::Yes => {}
                Enabled::No => out.push(Difference::NotEnabled),
                Enabled::Masked => out.extend([Difference::Masked, Difference::NotEnabled]),
            }
        }
        if !seen.active {
            if self.runs {
                out.push(Difference::Stopped);
            }
        } else if seen.pending.contains(&self.restart()) {
            out.push(Difference::NeedsRestart);
        } else if seen.pending.contains(&self.reload()) {
            out.push(Difference::NeedsReload);
        }
        out
    }

    /// What differs on this server now. Empty when nothing does.
    pub fn differences(&self) -> Result<Vec<Difference>> {
        Ok(self.compare(&self.observe()?))
    }

    fn restart(&self) -> Activation {
        Activation::Restart(self.name.into())
    }

    fn reload(&self) -> Activation {
        Activation::Reload(self.name.into())
    }

    /// Makes the files right and has systemd read them. `true` when one had
    /// other contents; [`Kept::activate`] then brings the running unit up to date.
    pub fn write(&self) -> Result<bool> {
        let found = self.differences()?;
        let changed = found.iter().any(|d| matches!(d, Difference::File(_)));
        if changed {
            will_need([Activation::DaemonReload].into_iter().chain(self.restarts.then(|| self.restart())))?;
        }
        for d in found.iter().filter(|d| d.is_file() || **d == Difference::Unread) {
            self.repair(d)?;
            match d {
                Difference::Access(path) => println!("system: {path} is root's again, and writable only by root"),
                Difference::Unread => println!("system: systemd read its units again, which had changed on disk"),
                _ => {}
            }
        }
        if changed {
            daemon_reload()?;
        }
        Ok(changed)
    }

    /// Enables and starts the unit, or gives a running one the restart or
    /// reload it still needs, from this run or an interrupted one. Returns
    /// what it repaired.
    pub fn activate(&self) -> Result<Vec<Difference>> {
        self.repair_those(|d| !d.is_file())
    }

    /// Gives a running unit the restart or reload it still needs, and leaves
    /// a stopped or disabled one as it is. Returns what it repaired.
    pub fn catch_up(&self) -> Result<Vec<Difference>> {
        // A restart takes the unit as systemd last read it, so that comes first.
        self.repair_those(|d| matches!(d, Difference::Unread | Difference::NeedsRestart | Difference::NeedsReload))
    }

    fn repair_those(&self, which: impl Fn(&Difference) -> bool) -> Result<Vec<Difference>> {
        let seen = self.observe()?;
        if !seen.active {
            // Whenever it starts, it starts with the files as they are now.
            settle(&[self.restart(), self.reload()])?;
        }
        let mut found = self.compare(&seen);
        found.retain(which);
        for d in &found {
            self.repair(d)?;
        }
        Ok(found)
    }

    /// [`Kept::write`], then [`Kept::activate`]. `true` when either changed something.
    pub fn keep(&self) -> Result<bool> {
        let changed = self.write()?;
        Ok(!self.activate()?.is_empty() || changed)
    }

    /// The one place a difference is repaired.
    fn repair(&self, d: &Difference) -> Result<()> {
        match d {
            Difference::File(path) | Difference::Access(path) => {
                self.files.iter().filter(|(_, f)| f.path == *path).try_for_each(|(_, f)| f.write())
            }
            Difference::Unread => daemon_reload(),
            Difference::Masked => system::systemctl(&["unmask", self.name]),
            Difference::NotEnabled => system::systemctl(&["enable", self.name]),
            Difference::Stopped => {
                // After repeated failures a unit stays failed until reset, and so does
                // the service that a path starts. An error means there is nothing to reset.
                for unit in std::iter::once(self.name).chain(self.files.iter().map(|(unit, _)| *unit)) {
                    let _ = system::systemctl(&["reset-failed", unit]);
                }
                system::systemctl(&["start", self.name])
            }
            Difference::NeedsRestart => {
                system::systemctl(&["restart", self.name])?;
                settle(&[self.restart(), self.reload()])
            }
            Difference::NeedsReload => {
                system::systemctl(&["reload", self.name])?;
                settle(&[self.reload()])
            }
        }
    }

    /// Whether any of the files is there.
    pub fn installed(&self) -> bool {
        self.files.iter().any(|(_, f)| std::fs::symlink_metadata(&f.path).is_ok())
    }

    /// Stops the unit and removes its files. `true` when there were any.
    pub fn remove(&self) -> Result<bool> {
        if !self.installed() {
            return Ok(false);
        }
        will_need([Activation::DaemonReload])?;
        // It fails for a unit whose file is already gone; what counts is that nothing runs.
        let disabled = system::systemctl(&["disable", "--now", self.name]);
        if is_active(self.name) {
            disabled?;
            return Err(format!("{} is still running after it was disabled", self.name));
        }
        for (_, f) in &self.files {
            system::remove_file(&f.path)?;
        }
        daemon_reload()?;
        Ok(true)
    }

    /// A difference in words, for `check`.
    pub fn describe(&self, d: &Difference) -> String {
        let name = self.name;
        match d {
            Difference::File(path) => format!("{path} is not as `posthold apply` writes it"),
            Difference::Access(path) => format!("{path} is not {:o} root:root", File::MODE),
            Difference::Unread => format!("systemd has not read the changed files of {name}"),
            Difference::Masked => format!("{name} is masked"),
            Difference::NotEnabled => format!("{name} is not enabled"),
            Difference::Stopped => format!("{name} is not running"),
            Difference::NeedsRestart => format!("{name} has not restarted since its settings changed"),
            Difference::NeedsReload => format!("{name} has not loaded its changed settings"),
        }
    }
}

/// A running unit that reads the settings apart from its unit file, such as
/// nginx its `nginx.conf`, needs a reload after they change.
pub fn reload_of(unit: &str) -> Activation {
    Activation::Reload(unit.into())
}

/// The nightly backup: its timer and service.
pub fn keep_backup() -> Kept {
    Kept::starter((BACKUP_SERVICE, backup_service()), (BACKUP_TIMER, backup_timer()))
}

/// The nightly status mail.
pub fn keep_report() -> Kept {
    Kept::starter((REPORT_SERVICE, report_service()), (REPORT_TIMER, report_timer()))
}

/// The hourly certificate renewal.
pub fn keep_renew() -> Kept {
    Kept::starter((RENEW_SERVICE, renew_service()), (RENEW_TIMER, renew_timer()))
}

/// Root's worker for the panel's requests.
pub fn keep_queue() -> Kept {
    Kept::starter((QUEUE_SERVICE, queue_service()), (QUEUE_PATH, queue_path()))
}

pub fn keep_panel() -> Kept {
    Kept { name: PANEL, files: vec![(PANEL, File { path: file(PANEL), text: panel() })], restarts: true, runs: true }
}

/// The package owns Knot's unit. Posthold manages its configuration.
pub fn keep_knot() -> Kept {
    Kept { name: KNOT, files: vec![], restarts: true, runs: true }
}

/// Debian's unit with Posthold's drop-in.
pub fn keep_nginx() -> Kept {
    Kept { name: NGINX, files: vec![(NGINX, File { path: nginx_dropin_file(), text: nginx_dropin() })], restarts: true, runs: true }
}

pub fn keep_stalwart(cfg: &Config) -> Kept {
    Kept { name: STALWART, files: vec![(STALWART, File { path: file(STALWART), text: stalwart(cfg) })], restarts: true, runs: false }
}

/// The section after `[Unit]`, which names a unit's type.
#[derive(Clone, Copy)]
enum Kind {
    Service,
    Timer,
    Path,
}

/// A unit file, or a drop-in when `unit` is empty.
struct Unit {
    /// The comment on the first line.
    header: String,
    unit: Vec<(&'static str, String)>,
    kind: Kind,
    body: Vec<(&'static str, String)>,
    /// `[Install]`'s target, for a unit that is enabled.
    wanted_by: Option<&'static str>,
}

impl Unit {
    fn render(&self) -> String {
        let lines = |l: &[(&str, String)]| l.iter().map(|(k, v)| format!("{k}={v}\n")).collect::<String>();
        let mut out = self.header.clone();
        if !self.unit.is_empty() {
            out += &format!("[Unit]\n{}\n", lines(&self.unit));
        }
        let kind = match self.kind {
            Kind::Service => "Service",
            Kind::Timer => "Timer",
            Kind::Path => "Path",
        };
        out += &format!("[{kind}]\n{}", lines(&self.body));
        if let Some(target) = self.wanted_by {
            out += &format!("\n[Install]\nWantedBy={target}\n");
        }
        out
    }
}

const GENERATED: &str = "# Generated by posthold.\n";
const NETWORK: &str = "network-online.target";

fn s(v: impl Into<String>) -> String {
    v.into()
}

/// A oneshot `posthold <command>`, as root.
fn oneshot(description: &str, after: &[&str], network: bool, command: &str, extra: &[(&'static str, &str)]) -> String {
    let mut unit = vec![("Description", s(description))];
    let after: Vec<&str> = network.then_some(NETWORK).into_iter().chain(after.iter().copied()).collect();
    unit.push(("After", after.join(" ")));
    if network {
        unit.push(("Wants", s(NETWORK)));
    }
    let mut body = vec![("Type", s("oneshot")), ("ExecStart", format!("{} {command}", paths::POSTHOLD_BIN))];
    body.extend(extra.iter().map(|(k, v)| (*k, s(*v))));
    Unit { header: s(GENERATED), unit, kind: Kind::Service, body, wanted_by: None }.render()
}

/// A timer, persistent, enabled under timers.target.
fn timer(description: &str, on_calendar: &str, delay: &str) -> String {
    Unit {
        header: s(GENERATED),
        unit: vec![("Description", s(description))],
        kind: Kind::Timer,
        body: vec![("OnCalendar", s(on_calendar)), ("RandomizedDelaySec", s(delay)), ("Persistent", s("true"))],
        wanted_by: Some("timers.target"),
    }
    .render()
}

/// The nightly backup.
pub fn backup_service() -> String {
    oneshot("Posthold nightly backup", &[KNOT, STALWART], true, "backup", &[("Nice", "10"), ("IOSchedulingClass", "idle")])
}

pub fn backup_timer() -> String {
    timer("Posthold nightly backup", "*-*-* 03:30:00", "30m")
}

/// The nightly status mail.
pub fn report_service() -> String {
    oneshot("Posthold nightly status mail", &[KNOT, STALWART], true, "report", &[])
}

/// After the backup's window (03:30 plus up to 30 minutes), so the report
/// sees last night's.
pub fn report_timer() -> String {
    timer("Posthold nightly status mail", "*-*-* 04:30:00", "15m")
}

/// The website certificates.
pub fn renew_service() -> String {
    oneshot("Posthold website certificates", &[KNOT], true, "renew", &[])
}

/// Hourly: a no-op while every certificate is current, and quick to catch a
/// domain whose nameserver change has just become visible.
pub fn renew_timer() -> String {
    timer("Posthold website certificates, hourly", "hourly", "20m")
}

/// `posthold queue` as root, whenever the panel leaves a request.
pub fn queue_service() -> String {
    oneshot("Posthold: requests from the panel", &[KNOT, STALWART], false, "queue", &[])
}

/// Starts the service again after a run while requests remain.
pub fn queue_path() -> String {
    Unit {
        header: s(GENERATED),
        unit: vec![("Description", s("Posthold: requests from the panel"))],
        kind: Kind::Path,
        body: vec![("PathExistsGlob", format!("{}/*.json", paths::PANEL_QUEUE))],
        wanted_by: Some("paths.target"),
    }
    .render()
}

pub fn stalwart(cfg: &Config) -> String {
    Unit {
        header: format!("# Generated by posthold. Edit {}, then run `posthold apply`.\n", paths::CONFIG),
        unit: vec![
            ("Description", s("Stalwart mail server (managed by posthold)")),
            ("After", format!("{NETWORK} {KNOT}")),
            ("Wants", s(NETWORK)),
        ],
        kind: Kind::Service,
        body: vec![
            ("Type", s("simple")),
            ("User", s("stalwart")),
            ("Group", s("stalwart")),
            ("Environment", format!("STALWART_HOSTNAME={}", cfg.hostname)),
            ("Environment", format!("TMPDIR={}", paths::STALWART_TMP)),
            ("EnvironmentFile", format!("-{}", paths::BOOTSTRAP_ENV)),
            ("ExecStart", format!("{} --config={}", paths::STALWART_BIN, paths::STALWART_CONF)),
            ("AmbientCapabilities", s("CAP_NET_BIND_SERVICE")),
            ("CapabilityBoundingSet", s("CAP_NET_BIND_SERVICE")),
            ("NoNewPrivileges", s("yes")),
            // The second is `paths::STALWART_TMP`; systemd makes both.
            ("StateDirectory", s("stalwart stalwart/tmp")),
            ("LogsDirectory", s("stalwart")),
            ("LimitNOFILE", s("65536")),
            ("Restart", s("on-failure")),
            ("RestartSec", s("5")),
        ],
        wanted_by: Some("multi-user.target"),
    }
    .render()
}

/// systemd's sockets, hidden from `posthold panel`. Not all of
/// `/run/systemd`: systemd sets up the sandbox's mounts under it and fails
/// with status 226/NAMESPACE.
const SYSTEMD_SOCKETS: [&str; 4] = ["/run/systemd/private", "/run/systemd/userdb", "/run/systemd/journal", "/run/systemd/notify"];

/// `posthold panel`, as `posthold-web`: it reads the settings, certificates
/// and saved results; it writes only the panel's queue, its record of
/// sign-outs and its socket in `/run/posthold`. It is in the `www-data` group
/// only to hand its socket to nginx's workers. D-Bus's and systemd's sockets
/// are hidden. The version line restarts it after an upgrade.
pub fn panel() -> String {
    Unit {
        header: format!("# Generated by posthold {}. Run `posthold apply` to regenerate.\n", env!("CARGO_PKG_VERSION")),
        unit: vec![
            ("Description", format!("Posthold panel, behind nginx on {}", paths::PANEL_SOCKET)),
            ("After", format!("{NETWORK} {STALWART}")),
            ("Wants", s(NETWORK)),
        ],
        kind: Kind::Service,
        body: vec![
            ("Type", s("simple")),
            ("ExecStart", format!("{} panel", paths::POSTHOLD_BIN)),
            ("Restart", s("always")),
            ("RestartSec", s("2")),
            ("User", s(paths::PANEL_USER)),
            ("Group", s(paths::PANEL_USER)),
            ("SupplementaryGroups", s(paths::NGINX_USER)),
            ("RuntimeDirectory", s("posthold")),
            ("RuntimeDirectoryMode", s("0755")),
            ("CapabilityBoundingSet", s("")),
            ("NoNewPrivileges", s("yes")),
            ("ProtectSystem", s("strict")),
            ("ProtectHome", s("yes")),
            ("PrivateTmp", s("yes")),
            ("PrivateDevices", s("yes")),
            ("ProtectKernelTunables", s("yes")),
            ("ProtectKernelModules", s("yes")),
            ("ProtectKernelLogs", s("yes")),
            ("ProtectControlGroups", s("yes")),
            ("ProtectClock", s("yes")),
            ("ProtectHostname", s("yes")),
            ("ProtectProc", s("invisible")),
            ("RestrictNamespaces", s("yes")),
            ("RestrictRealtime", s("yes")),
            ("RestrictSUIDSGID", s("yes")),
            ("LockPersonality", s("yes")),
            ("MemoryDenyWriteExecute", s("yes")),
            ("RestrictAddressFamilies", s("AF_INET AF_INET6 AF_UNIX")),
            ("SystemCallArchitectures", s("native")),
            ("SystemCallFilter", s("@system-service")),
            ("TemporaryFileSystem", format!("{}:ro {}:ro", paths::SECRETS_DIR, paths::STATE_DIR)),
            ("BindReadOnlyPaths", [paths::CONFIG, paths::WWW_DIR, paths::CERTS_DIR, paths::PANEL_DIR].join(" ")),
            ("BindPaths", format!("{} {}", paths::PANEL_QUEUE, paths::PANEL_SESSIONS)),
            (
                "InaccessiblePaths",
                format!(
                    "-/var/lib/stalwart -/var/lib/knot -/etc/stalwart -{} -/run/dbus -/run/knot {}",
                    paths::LOCAL_REPO,
                    SYSTEMD_SOCKETS.map(|p| format!("-{p}")).join(" ")
                ),
            ),
        ],
        wanted_by: Some("multi-user.target"),
    }
    .render()
}

/// Posthold's additions to Debian's `nginx.service`. The socket between
/// `stream` and `http` lives in a runtime directory, which systemd removes
/// when nginx stops, also after a crash, and makes anew at every start: a
/// socket file left behind makes nginx fail with "still could not bind()".
/// And nginx comes back after a crash, as Posthold's own units do.
pub fn nginx_dropin() -> String {
    Unit {
        header: s("# Generated by posthold. Run `posthold apply` to regenerate.\n"),
        unit: Vec::new(),
        kind: Kind::Service,
        body: vec![
            ("RuntimeDirectory", s("nginx-posthold")),
            ("RuntimeDirectoryMode", s("0755")),
            ("Restart", s("on-failure")),
            ("RestartSec", s("2")),
        ],
        wanted_by: None,
    }
    .render()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_command_runs_the_installed_binary() {
        let cfg: Config = toml::from_str(include_str!("../posthold.example.toml")).unwrap();
        for (unit, command) in
            [(backup_service(), "backup"), (report_service(), "report"), (renew_service(), "renew"), (queue_service(), "queue")]
        {
            assert!(unit.lines().any(|l| l == format!("ExecStart={} {command}", paths::POSTHOLD_BIN)), "{unit}");
            assert!(unit.contains("Type=oneshot\n") && !unit.contains("[Install]"), "{unit}");
        }
        assert!(queue_path().contains(&format!("PathExistsGlob={}/*.json\n", paths::PANEL_QUEUE)));
        assert!(stalwart(&cfg).contains(&format!("ExecStart={} --config={}\n", paths::STALWART_BIN, paths::STALWART_CONF)));
        // Stalwart unpacks its web apps where systemd made it a folder.
        let tmp = paths::STALWART_TMP.strip_prefix("/var/lib/").unwrap();
        assert!(stalwart(&cfg).contains(&format!("\nEnvironment=TMPDIR={}\n", paths::STALWART_TMP)));
        assert!(stalwart(&cfg).contains(&format!("\nStateDirectory=stalwart {tmp}\n")));
        // Timers are enabled; their services are started by them.
        for t in [backup_timer(), report_timer(), renew_timer()] {
            assert!(t.ends_with("\n[Install]\nWantedBy=timers.target\n") && t.contains("Persistent=true\n"), "{t}");
        }
        assert_eq!(file(BACKUP_TIMER), "/etc/systemd/system/posthold-backup.timer");
        assert_eq!(nginx_dropin_file(), "/etc/systemd/system/nginx.service.d/posthold.conf");
    }

    /// A unit with nothing to repair.
    fn settled() -> Observed {
        Observed { files: Vec::new(), unread: false, enabled: Enabled::Yes, active: true, pending: BTreeSet::new() }
    }

    #[test]
    fn a_settled_unit_has_no_differences() {
        for unit in [keep_backup(), keep_report(), keep_renew(), keep_queue(), keep_panel(), keep_nginx()] {
            assert!(unit.compare(&settled()).is_empty(), "{}", unit.name);
            // Another unit's activation is not this one's.
            let pending = BTreeSet::from([Activation::Restart("other.service".into()), reload_of("other.service")]);
            assert!(unit.compare(&Observed { pending, ..settled() }).is_empty(), "{}", unit.name);
        }
    }

    #[test]
    fn an_interrupted_change_is_finished_by_the_next_run() {
        let nginx = keep_nginx();
        let pending = BTreeSet::from([Activation::DaemonReload, nginx.restart()]);
        // Stopped before the file was written: it is written, then read.
        let file = nginx_dropin_file();
        let before = Observed { files: vec![(file.clone(), FileDrift::Contents)], pending: pending.clone(), ..settled() };
        assert_eq!(nginx.compare(&before), [Difference::File(file), Difference::NeedsRestart]);
        // Stopped after: the file is right, and the reload and the restart are still due.
        let after = Observed { pending, ..settled() };
        assert_eq!(nginx.compare(&after), [Difference::Unread, Difference::NeedsRestart]);
        // Stopped after the reload.
        let reloaded = Observed { pending: BTreeSet::from([nginx.restart()]), ..settled() };
        assert_eq!(nginx.compare(&reloaded), [Difference::NeedsRestart]);
    }

    #[test]
    fn a_restart_does_for_a_reload_and_a_start_for_both() {
        let nginx = keep_nginx();
        let reload = BTreeSet::from([reload_of(NGINX)]);
        assert_eq!(nginx.compare(&Observed { pending: reload, ..settled() }), [Difference::NeedsReload]);
        let both = BTreeSet::from([nginx.restart(), nginx.reload()]);
        assert_eq!(nginx.compare(&Observed { pending: both.clone(), ..settled() }), [Difference::NeedsRestart]);
        assert_eq!(nginx.compare(&Observed { pending: both, active: false, ..settled() }), [Difference::Stopped]);
    }

    #[test]
    fn units_are_enabled_and_started_except_stalwart() {
        let off = Observed { enabled: Enabled::No, active: false, ..settled() };
        assert_eq!(keep_renew().compare(&off), [Difference::NotEnabled, Difference::Stopped]);
        let masked = Observed { enabled: Enabled::Masked, active: false, ..settled() };
        assert_eq!(keep_nginx().compare(&masked), [Difference::Masked, Difference::NotEnabled, Difference::Stopped]);
        let cfg: Config = toml::from_str(include_str!("../posthold.example.toml")).unwrap();
        let stalwart = keep_stalwart(&cfg);
        assert!(stalwart.compare(&off).is_empty());
        assert_eq!(stalwart.compare(&Observed { pending: BTreeSet::from([stalwart.restart()]), ..settled() }), [Difference::NeedsRestart]);
    }

    #[test]
    fn systemd_says_when_it_has_older_files() {
        assert_eq!(Shown::parse("LoadState=loaded\nActiveState=active\nNeedDaemonReload=no\n"), Shown { active: true, unread: false });
        assert_eq!(Shown::parse("LoadState=loaded\nActiveState=activating\nNeedDaemonReload=yes\n"), Shown { active: false, unread: true });
        assert!(Shown::parse("LoadState=not-found\nActiveState=inactive\nNeedDaemonReload=no\n").unread);
        assert_eq!(keep_queue().compare(&Observed { unread: true, ..settled() }), [Difference::Unread]);
    }

    #[test]
    fn pending_activations_have_a_stable_form() {
        let all = BTreeSet::from([Activation::DaemonReload, Activation::Restart(PANEL.into()), reload_of(NGINX)]);
        let text = serde_json::to_string(&all).unwrap();
        assert_eq!(text, r#"["daemon-reload",{"restart":"posthold-panel.service"},{"reload":"nginx.service"}]"#);
        assert_eq!(serde_json::from_str::<BTreeSet<Activation>>(&text).unwrap(), all);
    }

    #[test]
    fn a_file_differs_by_contents_before_access() {
        let dir = std::env::temp_dir().join(format!("posthold-file-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = File { path: dir.join("a.service").to_string_lossy().into_owned(), text: "[Unit]\n".into() };
        assert_eq!(f.drift(), Some(FileDrift::Contents));
        std::fs::write(&f.path, "[Unit]\n# edited\n").unwrap();
        assert_eq!(f.drift(), Some(FileDrift::Contents));
        std::fs::write(&f.path, &f.text).unwrap();
        std::fs::set_permissions(&f.path, std::os::unix::fs::PermissionsExt::from_mode(0o666)).unwrap();
        assert_eq!(f.drift(), Some(FileDrift::Access));
        // A link to the right contents is still not the file.
        let link = File { path: dir.join("b.service").to_string_lossy().into_owned(), ..f.clone() };
        std::os::unix::fs::symlink(&f.path, &link.path).unwrap();
        assert_eq!(link.drift(), Some(FileDrift::Contents));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_panel_runs_unprivileged_with_no_capabilities() {
        let unit = panel();
        let lines: Vec<&str> = unit.lines().collect();
        for want in [
            "ExecStart=/usr/local/bin/posthold panel",
            "User=posthold-web",
            "Group=posthold-web",
            "SupplementaryGroups=www-data",
            "RuntimeDirectory=posthold",
            "CapabilityBoundingSet=",
            "BindPaths=/var/lib/posthold/panel/queue /var/lib/posthold/panel/sessions",
        ] {
            assert!(lines.contains(&want), "{want} missing from:\n{unit}");
        }
        assert!(!unit.contains("AmbientCapabilities") && !unit.contains("CAP_NET_BIND_SERVICE"));
        // Its socket's directory is the runtime directory.
        assert_eq!(std::path::Path::new(paths::PANEL_SOCKET).parent(), Some(std::path::Path::new("/run/posthold")));
        let hidden = lines.iter().find(|l| l.starts_with("InaccessiblePaths=")).unwrap();
        // Knot's control socket edits zones: the panel goes through the queue instead.
        for path in ["-/run/dbus", "-/run/knot", "-/run/systemd/private", "-/run/systemd/journal"] {
            assert!(hidden.split_whitespace().any(|p| p == path), "{path} missing from {hidden}");
        }
        // Hiding all of it breaks the sandbox's own mounts.
        assert!(!hidden.split_whitespace().any(|p| p == "-/run/systemd"), "{hidden}");
    }

    #[test]
    fn nginx_gets_a_fresh_socket_directory_at_every_start() {
        let dir = std::path::Path::new(paths::NGINX_HTTPS_SOCKET).parent().unwrap();
        assert_eq!(dir, std::path::Path::new("/run/nginx-posthold"));
        assert!(nginx_dropin().lines().any(|l| l == "RuntimeDirectory=nginx-posthold"));
        assert!(nginx_dropin().lines().any(|l| l == "Restart=on-failure"));
    }
}
