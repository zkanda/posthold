//! `posthold install`: a fresh Debian 13 server to a running mail host.
//!
//! Asks five questions, sets up what Stalwart's one-time bootstrap needs,
//! bootstraps it, then writes `posthold.toml` and runs `posthold apply` for
//! everything else. Every step is idempotent: an install that fails before
//! `posthold.toml` is written can be run again, and one that fails after it
//! is finished by `posthold apply`.

use crate::{
    apply, backup,
    config::{Config, ConfigFile, Delegation, Email, Fqdn, PublicIpv4, PublicIpv6},
    dns,
    findings::{Level, Report},
    http,
    knot::Knot,
    paths, release, ssh,
    stalwart::Stalwart,
    system::{self, ROOT},
    units,
    web::{self, Route},
};
use registry::schema::{
    enums::{IpProtocol, LogRotateFrequency, TracingLevel, TsigAlgorithm},
    structs::{Bootstrap, DataStore, DnsServerBootstrap, DnsServerTsig, RocksDbStore, SecretKey, SecretKeyValue, Tracer, TracerLog},
};
use sha2::{Digest, Sha256};
use std::{
    io::{BufRead, Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpStream, ToSocketAddrs},
    path::Path,
    time::Duration,
};

pub type Result<T> = std::result::Result<T, String>;

pub fn install() -> Result<()> {
    preflight()?;
    let cfg = ask()?;
    delegate_now(&cfg)?;

    install_self()?;
    step("Installing Debian packages");
    packages()?;
    secrets()?;
    step("Installing Stalwart");
    stalwart_binary_step()?;
    step("Firewall, security updates and services");
    apply::system_files(&cfg, &mut crate::changes::ApplyReport::echoing())?;
    step("Configuring Knot DNS");
    apply::knot(&cfg, &mut crate::changes::ApplyReport::echoing())?;
    step("Bootstrapping Stalwart");
    bootstrap(&cfg)?;
    // Its presence marks the server as installed: from here on, `apply` does the rest.
    cfg.save()?;
    finish(&cfg)?;
    handoff(&cfg)
}

/// The end of `install` and `restore`, once `posthold.toml` is written: the
/// same `apply` as for every later change.
pub(crate) fn finish(cfg: &Config) -> Result<()> {
    step("SSH sign-in");
    ssh_keys_only();
    step("Applying posthold.toml");
    apply::apply(cfg).map_err(|e| {
        format!("{e}\n{} is written, so don't start over: fix the cause, run `posthold apply`, then `posthold check`.", paths::CONFIG)
    })
}

/// Never stops the install: `check` warns while passwords are accepted.
fn ssh_keys_only() {
    match ssh::keys_only() {
        Ok(ssh::Outcome::NothingToDo) => println!("ssh: passwords are not accepted; nothing to change"),
        Ok(ssh::Outcome::TurnedOff) => println!("ssh: password sign-in turned off; root signs in with a key ({})", paths::SSHD_KEYS_ONLY),
        Ok(ssh::Outcome::NoKey) => {
            println!("ssh: password sign-in left on, because root has no SSH key yet.");
            println!("  Add yours to /root/.ssh/authorized_keys; `posthold check` then says how to turn passwords off.");
        }
        Err(e) => println!("ssh: password sign-in left as it was: {e}"),
    }
}

pub(crate) fn step(what: &str) {
    println!("\n==> {what}");
}

// ---------- checks before touching anything ----------

pub(crate) fn preflight() -> Result<()> {
    if system::run("id", &["-u"])?.trim() != "0" {
        return Err("run posthold as root".into());
    }
    let os = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
    let field = |k: &str| os.lines().find_map(|l| l.strip_prefix(&format!("{k}="))).map(|v| v.trim_matches('"').to_string());
    if field("ID").as_deref() != Some("debian") || field("VERSION_ID").as_deref() != Some("13") {
        return Err(format!("Posthold runs on Debian 13; this is {}", field("PRETTY_NAME").unwrap_or("an unknown system".into())));
    }
    if std::env::consts::ARCH != "x86_64" {
        return Err(format!("Posthold runs on x86_64; this is {}", std::env::consts::ARCH));
    }
    if !Path::new("/run/systemd/system").exists() {
        return Err("Posthold needs systemd as the init system".into());
    }
    if Path::new(paths::CONFIG).exists() {
        return Err(format!("Posthold is already installed: edit {} and run `posthold apply`", paths::CONFIG));
    }
    println!("Checking that this server can reach port 25 on other mail servers...");
    match outbound_smtp() {
        Smtp::Reachable => Ok(()),
        Smtp::Unchecked(errors) => Err(format!("cannot look up other mail servers; check this server's DNS:\n  {}", errors.join("\n  "))),
        Smtp::Blocked(tried) => Err(format!(
            "this server cannot reach port 25 on other mail servers, so it cannot send mail:\n  {}\n\
             Many hosting providers block outbound port 25 by default. Ask yours to lift the block, then run `posthold install` again.",
            tried.join("\n  ")
        )),
    }
}

/// Whether this server can open SMTP connections to the outside.
pub(crate) enum Smtp {
    Reachable,
    /// No mail server answered: each `host: error`.
    Blocked(Vec<String>),
    /// No mail server could be looked up: each `domain: error`.
    Unchecked(Vec<String>),
}

/// Sending mail needs outbound port 25, which many hosting providers block.
/// Reachable if one large provider's mail server greets us. Install and
/// `check` both ask this.
pub(crate) fn outbound_smtp() -> Smtp {
    let (mut tried, mut lookup_errors) = (Vec::new(), Vec::new());
    for domain in ["gmail.com", "outlook.com"] {
        let hosts = match dns::mx(domain) {
            Ok(hosts) => hosts,
            Err(e) => {
                lookup_errors.push(format!("{domain}: {e}"));
                continue;
            }
        };
        for host in hosts.into_iter().take(2) {
            match smtp_greeting(&host) {
                Ok(()) => return Smtp::Reachable,
                Err(e) => tried.push(format!("{host}: {e}")),
            }
        }
    }
    if tried.is_empty() { Smtp::Unchecked(lookup_errors) } else { Smtp::Blocked(tried) }
}

fn smtp_greeting(host: &str) -> Result<()> {
    let addr = (host, 25).to_socket_addrs().map_err(|e| e.to_string())?.find(|a| a.is_ipv4()).ok_or("no IPv4 address")?;
    let mut conn = TcpStream::connect_timeout(&addr, Duration::from_secs(10)).map_err(|e| e.to_string())?;
    conn.set_read_timeout(Some(Duration::from_secs(10))).map_err(|e| e.to_string())?;
    let mut code = [0u8; 3];
    conn.read_exact(&mut code).map_err(|e| e.to_string())?;
    if &code != b"220" {
        return Err(format!("unexpected greeting {:?}", String::from_utf8_lossy(&code)));
    }
    let _ = conn.write_all(b"QUIT\r\n");
    Ok(())
}

// ---------- questions ----------

/// Reads one answer; an empty answer takes the default.
pub(crate) fn prompt(question: &str, default: Option<&str>) -> Result<String> {
    match default {
        Some(d) => print!("{question} [{d}]: "),
        None => print!("{question}: "),
    }
    std::io::stdout().flush().ok();
    let mut line = String::new();
    let n = std::io::stdin().lock().read_line(&mut line).map_err(|e| e.to_string())?;
    let answer = line.trim();
    match (answer.is_empty(), default) {
        (false, _) => Ok(answer.to_string()),
        (true, Some(d)) => Ok(d.to_string()),
        (true, None) if n == 0 => Err(format!("no answer to {question:?}")),
        (true, None) => prompt(question, None),
    }
}

/// Asks until the answer parses into `T`.
pub(crate) fn ask_typed<T: TryFrom<String, Error = String>>(question: &str, default: Option<&str>) -> Result<T> {
    loop {
        match T::try_from(prompt(question, default)?) {
            Ok(v) => return Ok(v),
            Err(e) => println!("  {e}"),
        }
    }
}

fn ask() -> Result<Config> {
    println!("Posthold will turn this server into a mail host. Five questions:\n");
    let host_default = system::run("hostname", &["-f"]).ok().map(|h| h.trim().to_string()).filter(|h| h.matches('.').count() >= 2);
    let hostname: Fqdn = ask_typed("Server hostname, e.g. mail.example.com", host_default.as_deref())?;
    let domain_default = domain_default(&hostname).map(String::from);
    let domain: Fqdn = loop {
        let d: Fqdn = ask_typed("Primary mail domain", domain_default.as_deref())?;
        if hostname.is_in(&d) {
            break d;
        }
        println!("  {hostname} must be inside {d}: Posthold serves ns1.{hostname} and ns2.{hostname} from that zone");
    };
    let admin_email: Email = ask_typed("Email for reports and postmaster@ mail, best outside this server", None)?;
    let detected = detect_ipv4();
    let ip_default = detected.and_then(|ip| PublicIpv4::try_from(ip.to_string()).ok()).map(|ip| ip.to_string());
    if let (Some(ip), None) = (detected, &ip_default) {
        println!("  This server's own address, {ip}, is not public. Enter the public address your provider assigned.");
    }
    let ipv4: PublicIpv4 = ask_typed("Public IPv4 address", ip_default.as_deref())?;
    let ipv6 = ask_ipv6(detect_ipv6())?;
    ConfigFile { hostname, ipv4, ipv6, admin_email, domains: vec![domain], backup: Default::default(), records: Vec::new() }.try_into()
}

/// The hostname minus its first label, if that is still a domain name:
/// `mail.example.com` suggests `example.com`; `example.com` suggests nothing.
fn domain_default(hostname: &Fqdn) -> Option<Fqdn> {
    let (_, rest) = hostname.as_str().split_once('.')?;
    Fqdn::try_from(rest.to_string()).ok()
}

/// The source address of the default route.
pub(crate) fn detect_ipv4() -> Option<Ipv4Addr> {
    route_source(&["-4", "route", "get", "1.1.1.1"])
}

/// The source address of the IPv6 default route, if it is public.
pub(crate) fn detect_ipv6() -> Option<PublicIpv6> {
    let ip: Ipv6Addr = route_source(&["-6", "route", "get", "2001:4860:4860::8888"])?;
    PublicIpv6::try_from(ip.to_string()).ok()
}

fn route_source<T: std::str::FromStr>(args: &[&str]) -> Option<T> {
    let out = system::run("ip", args).ok()?;
    let mut words = out.split_whitespace();
    words.find(|w| *w == "src")?;
    words.next()?.parse().ok()
}

/// The optional IPv6 question: `detected` is the default, `none` declines.
pub(crate) fn ask_ipv6(detected: Option<PublicIpv6>) -> Result<Option<PublicIpv6>> {
    let default = detected.map_or("none".to_string(), |ip| ip.to_string());
    loop {
        let answer = prompt("Public IPv6 address, or none to send over IPv4 only", Some(&default))?;
        if answer.eq_ignore_ascii_case("none") {
            return Ok(None);
        }
        match PublicIpv6::try_from(answer) {
            Ok(ip) => return Ok(Some(ip)),
            Err(e) => println!("  {e}"),
        }
    }
}

/// The reverse DNS (PTR) of the server's address, against its hostname.
pub(crate) enum ReverseDns {
    Matches,
    Missing,
    /// The names it has instead.
    Other(Vec<String>),
    /// The lookup failed.
    Unchecked(String),
}

/// Many receivers reject mail from an address whose PTR record is missing or
/// names another host; Gmail refuses all IPv6 mail without one. Install and
/// `check` both ask this.
pub(crate) fn reverse_dns_of(cfg: &Config, ip: IpAddr) -> ReverseDns {
    match dns::ptr(ip) {
        Ok(names) if names.iter().any(|n| n == cfg.hostname.as_str()) => ReverseDns::Matches,
        Ok(names) if names.is_empty() => ReverseDns::Missing,
        Ok(names) => ReverseDns::Other(names),
        Err(e) => ReverseDns::Unchecked(e),
    }
}

/// Only the hosting provider can set the PTR record, so install lists it
/// beside the registrar's records: a task for the admin, not a status line.
fn reverse_dns(cfg: &Config) {
    let host = &cfg.hostname;
    let addrs: Vec<IpAddr> = [Some(IpAddr::V4(cfg.ipv4.addr())), cfg.ipv6.map(|ip| IpAddr::V6(ip.addr()))].into_iter().flatten().collect();
    println!("\nAt your hosting provider, reverse DNS (many mail servers refuse mail without it):");
    for ip in addrs {
        match reverse_dns_of(cfg, ip) {
            ReverseDns::Matches => println!("  {ip} -> {host}: already set"),
            ReverseDns::Missing => println!("  {ip} -> {host}: not set yet; ask your provider to set it"),
            ReverseDns::Other(names) => println!("  {ip} -> {host}: now {}; ask your provider to change it", names.join(", ")),
            ReverseDns::Unchecked(e) => println!("  {ip} -> {host}: could not look it up ({e})"),
        }
    }
}

// ---------- packages, secrets, binary ----------

/// apt's own output only when it fails: a few hundred lines would push the
/// registrar's records and everything else off the screen.
pub(crate) fn packages() -> Result<()> {
    let env = [("DEBIAN_FRONTEND", "noninteractive")];
    system::run_quiet("apt-get", &["-q", "update"], &env)?;
    let mut args = vec!["-q", "-y", "--no-install-recommends", "install"];
    args.extend(release::PACKAGES);
    system::run_quiet("apt-get", &args, &env)?;
    println!("packages: {} installed", release::PACKAGES.join(", "));
    Ok(())
}

fn secrets() -> Result<()> {
    std::fs::create_dir_all(paths::SECRETS_DIR).map_err(|e| e.to_string())?;
    system::run("chmod", &["0700", paths::SECRETS_DIR])?;
    if !Path::new(paths::TSIG_KEY).exists() {
        system::write_file(paths::TSIG_KEY, &format!("{}\n", system::random_base64(32)?), 0o600, ROOT)?;
    }
    Ok(())
}

/// Copies the running binary to /usr/local/bin, so `posthold` is on the PATH.
pub(crate) fn install_self() -> Result<()> {
    let exe = std::env::current_exe().map_err(|e| format!("cannot find the running binary: {e}"))?;
    // A download directly to this path can have mode 0700 under a
    // restrictive umask. The unprivileged panel also executes this file.
    if exe == std::path::Path::new(paths::POSTHOLD_BIN) {
        system::ensure_mode_owner(paths::POSTHOLD_BIN, 0o755, &system::ROOT)?;
        return Ok(());
    }
    let bytes = std::fs::read(&exe).map_err(|e| format!("{}: {e}", exe.display()))?;
    publish_new(paths::POSTHOLD_BIN, &bytes, 0o755)?;
    println!("posthold: installed at {}", paths::POSTHOLD_BIN);
    Ok(())
}

/// Downloads `url` whole, with timeouts.
pub(crate) fn download(url: &str) -> Result<Vec<u8>> {
    download_at_most(url, u64::MAX)
}

/// Downloads `url`, refusing more than `max` bytes.
fn download_at_most(url: &str, max: u64) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let resp = http::config()
        .timeout_connect(Some(Duration::from_secs(15)))
        .timeout_per_read(Some(Duration::from_secs(60)))
        .build()
        .new_agent()
        .get(url)
        .call()
        .map_err(|e| format!("download failed: {url}: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("download failed: {url}: status {}", resp.status()));
    }
    resp.into_body().into_reader().take(max.saturating_add(1)).read_to_end(&mut bytes).map_err(|e| format!("download failed: {e}"))?;
    if bytes.len() as u64 > max {
        return Err(format!("download failed: {url} is larger than {max} bytes"));
    }
    Ok(bytes)
}

/// Lowercase hex SHA-256.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// Installs the pinned Stalwart unless it is already there; says nothing then.
/// Returns whether it installed. A running Stalwart is restarted onto the new
/// binary; `install` and `restore` start it themselves, later.
pub(crate) fn stalwart_binary() -> Result<bool> {
    let installed = system::run(paths::STALWART_BIN, &["--version"]).unwrap_or_default();
    if installed.trim() == release::STALWART_VERSION {
        return Ok(false);
    }
    println!("downloading {}", release::STALWART_URL);
    let bytes = download(release::STALWART_URL)?;
    let digest = sha256_hex(&bytes);
    if digest != release::STALWART_SHA256 {
        return Err(format!("stalwart archive checksum mismatch: got {digest}, pinned {}", release::STALWART_SHA256));
    }
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(bytes.as_slice()));
    let staged = format!("{}.posthold-new", paths::STALWART_BIN);
    let mut found = false;
    for entry in archive.entries().map_err(|e| e.to_string())? {
        let mut entry = entry.map_err(|e| e.to_string())?;
        let is_bin = entry.path().ok().and_then(|p| p.file_name().map(|n| n == "stalwart")).unwrap_or(false);
        if is_bin && entry.header().entry_type().is_file() {
            entry.unpack(&staged).map_err(|e| format!("{staged}: {e}"))?;
            found = true;
            break;
        }
    }
    if !found {
        return Err("stalwart archive has no `stalwart` binary".into());
    }
    system::run("chmod", &["0755", &staged])?;
    std::fs::rename(&staged, paths::STALWART_BIN).map_err(|e| e.to_string())?;
    let version = system::run(paths::STALWART_BIN, &["--version"])?;
    if version.trim() != release::STALWART_VERSION {
        return Err(format!("installed stalwart reports version {:?}", version.trim()));
    }
    println!("stalwart {} installed at {} (sha256 verified)", release::STALWART_VERSION, paths::STALWART_BIN);
    if units::is_active(units::STALWART) {
        system::systemctl(&["restart", units::STALWART])?;
        println!("stalwart: restarted on {}", release::STALWART_VERSION);
    }
    Ok(true)
}

/// The most a webmail bundle may be, read or downloaded; the pinned one is
/// about 35 MB.
const BULWARK_MAX: u64 = 128 << 20;

/// Whether [`release::BULWARK_FILE`] is the pinned bundle; see [`webmail_bundle_bytes`].
pub(crate) fn webmail_bundle_matches() -> bool {
    webmail_bundle_bytes().is_some()
}

/// The bytes of [`release::BULWARK_FILE`] if it is the pinned bundle: a
/// regular file, not a link, with the pinned SHA-256. Never waits on a FIFO
/// and reads at most [`BULWARK_MAX`].
fn webmail_bundle_bytes() -> Option<Vec<u8>> {
    use std::os::unix::fs::OpenOptionsExt;
    let flags = (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32;
    let file = std::fs::OpenOptions::new().read(true).custom_flags(flags).open(release::BULWARK_FILE).ok()?;
    if !file.metadata().is_ok_and(|m| m.file_type().is_file()) {
        return None;
    }
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut std::io::Read::take(file, BULWARK_MAX + 1), &mut bytes).ok()?;
    (bytes.len() as u64 <= BULWARK_MAX && sha256_hex(&bytes) == release::BULWARK_SHA256).then_some(bytes)
}

/// What differs in the bundle's folder and file from what Posthold sets:
/// both root's, so only root can change what Stalwart loads; the folder
/// 0755 and the file 0644, so Stalwart can read them.
pub(crate) fn webmail_access() -> Vec<(std::path::PathBuf, String)> {
    use std::os::unix::fs::MetadataExt;
    let file = std::path::PathBuf::from(release::BULWARK_FILE);
    let dir = file.parent().map(std::path::Path::to_path_buf).unwrap_or_default();
    let mut differs = Vec::new();
    for (path, want) in [(dir, 0o755), (file, 0o644)] {
        let Ok(m) = std::fs::symlink_metadata(&path) else { continue };
        let mode = m.mode() & 0o7777;
        if m.file_type().is_symlink() {
            differs.push((path.clone(), format!("{} is a link", path.display())));
        } else if m.uid() != 0 || m.gid() != 0 || mode != want {
            differs.push((
                path.clone(),
                format!("{} is {mode:o}, owned by {}:{}; should be {want:o}, root's", path.display(), m.uid(), m.gid()),
            ));
        }
    }
    differs
}

/// Writes `contents` to a new file at `path` and renames it into place, so
/// whatever was at `path`, a link included, is replaced and never written
/// through. Root's, with `mode`.
fn publish_new(path: &str, contents: &[u8], mode: u32) -> Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let staged = format!("{path}.posthold-new");
    let failed = |e: std::io::Error| format!("{staged}: {e}");
    match std::fs::remove_file(&staged) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(failed(e)),
        _ => {}
    }
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(&staged).map_err(failed)?;
    std::io::Write::write_all(&mut file, contents).map_err(failed)?;
    std::os::unix::fs::fchown(&file, Some(0), Some(0)).map_err(failed)?;
    file.set_permissions(std::fs::Permissions::from_mode(mode)).map_err(failed)?;
    std::fs::rename(&staged, path).map_err(|e| format!("{path}: {e}"))
}

/// Puts the pinned webmail bundle at [`release::BULWARK_FILE`] unless it is
/// already there, checked and root's; says nothing then. Other bundles in
/// its folder, left by earlier pins, are removed. Returns whether Stalwart
/// must load it again: a new copy was saved, now or by an earlier run that
/// stopped before [`webmail_loaded`].
pub(crate) fn webmail_bundle() -> Result<bool> {
    use std::os::unix::fs::PermissionsExt;
    let path = release::BULWARK_FILE;
    let dir = std::path::Path::new(path).parent().ok_or("webmail bundle has no folder")?;
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    // The folder first, so nobody else can put anything in it from here on.
    for (p, what) in webmail_access().into_iter().filter(|(p, _)| p == dir) {
        if std::fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(format!("webmail: {what}; it should be a folder of root's"));
        }
        let failed = |e: std::io::Error| format!("{}: {e}", p.display());
        std::os::unix::fs::lchown(&p, Some(0), Some(0)).map_err(failed)?;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).map_err(failed)?;
        println!("webmail: {what}: fixed");
    }
    let access = webmail_access().into_iter().find(|(p, _)| p.as_path() == std::path::Path::new(path));
    match (webmail_bundle_bytes(), access) {
        (Some(_), None) => {}
        // Someone else could have changed it, or still can through a file
        // they hold open: the checked bytes go into a new file of root's.
        (Some(bytes), Some((_, what))) => {
            publish_new(release::BULWARK_RELOAD, b"", 0o600)?;
            publish_new(path, &bytes, 0o644)?;
            println!("webmail: {what}: replaced by a copy of root's");
        }
        (None, _) => {
            println!("downloading {}", release::BULWARK_URL);
            let bytes = download_at_most(release::BULWARK_URL, BULWARK_MAX)?;
            let digest = sha256_hex(&bytes);
            if digest != release::BULWARK_SHA256 {
                return Err(format!("webmail bundle checksum mismatch: got {digest}, pinned {}", release::BULWARK_SHA256));
            }
            publish_new(release::BULWARK_RELOAD, b"", 0o600)?;
            publish_new(path, &bytes, 0o644)?;
            println!("webmail: {} saved (sha256 verified)", path);
        }
    }
    // Earlier pins' bundles, also after a run that stopped before this.
    for old in std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?.flatten() {
        let name = old.file_name();
        if old.path() != std::path::Path::new(path) && name.to_string_lossy().starts_with("bulwark-") {
            system::remove_file(&old.path().to_string_lossy())?;
        }
    }
    Ok(std::path::Path::new(release::BULWARK_RELOAD).exists())
}

/// Stalwart has loaded the copy: no reload is owed any more.
pub(crate) fn webmail_loaded() -> Result<()> {
    match std::fs::remove_file(release::BULWARK_RELOAD) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(format!("{}: {e}", release::BULWARK_RELOAD)),
        _ => Ok(()),
    }
}

/// For `install` and `restore`, which announce each step.
pub(crate) fn stalwart_binary_step() -> Result<()> {
    if !stalwart_binary()? {
        println!("stalwart {} already installed", release::STALWART_VERSION);
    }
    Ok(())
}

// ---------- Stalwart bootstrap ----------

/// The settings Stalwart's bootstrap mode needs, built from Stalwart's own types.
fn bootstrap_settings(cfg: &Config) -> Result<Bootstrap> {
    let loopback = serde_json::from_str("\"127.0.0.1\"").map_err(|e| e.to_string())?;
    Ok(Bootstrap {
        default_hostname: cfg.hostname.to_string(),
        default_domain: cfg.primary().to_string(),
        request_tls_certificate: true,
        generate_dkim_keys: true,
        publish_mx: true,
        data_store: DataStore::RocksDb(RocksDbStore { path: paths::STALWART_DATA.into(), ..Default::default() }),
        tracer: Tracer::Log(TracerLog {
            path: paths::STALWART_LOGS.into(),
            prefix: "stalwart.log".into(),
            rotate: LogRotateFrequency::Daily,
            ansi: false,
            enable: true,
            level: TracingLevel::Info,
            ..Default::default()
        }),
        dns_server: DnsServerBootstrap::Tsig(DnsServerTsig {
            host: loopback,
            port: 53,
            key_name: "stalwart".into(),
            key: SecretKey::Value(SecretKeyValue { secret: apply::tsig_secret()? }),
            protocol: IpProtocol::Tcp,
            tsig_algorithm: TsigAlgorithm::HmacSha256,
            description: "Knot on this server (managed by posthold)".into(),
            ..Default::default()
        }),
        ..Default::default()
    })
}

/// The stalwart system user and its config directory.
pub(crate) fn stalwart_user() -> Result<()> {
    system::system_user("stalwart", "/var/lib/stalwart")?;
    std::fs::create_dir_all("/etc/stalwart").map_err(|e| e.to_string())?;
    system::run("chown", &["stalwart:stalwart", "/etc/stalwart"])?;
    system::run("chmod", &["0750", "/etc/stalwart"]).map(|_| ())
}

fn bootstrap(cfg: &Config) -> Result<()> {
    // Stalwart writes config.json itself when it leaves bootstrap mode.
    stalwart_user()?;

    if Path::new(paths::STALWART_CONF).exists() && Path::new(paths::STALWART_ADMIN).exists() {
        println!("stalwart already bootstrapped");
        system::systemctl(&["enable", "--now", units::STALWART])?;
        return Ok(());
    }

    // Bootstrap mode: a one-time admin, and the setup listener on loopback only.
    let password = system::random_password()?;
    let env = format!("STALWART_RECOVERY_ADMIN=posthold:{password}\nSTALWART_RECOVERY_MODE_BIND=127.0.0.1\n");
    system::write_file(paths::BOOTSTRAP_ENV, &env, 0o600, ROOT)?;
    system::systemctl(&["daemon-reload"])?;
    system::systemctl(&["enable", units::STALWART])?;
    system::systemctl(&["restart", units::STALWART])?;
    let setup = Stalwart::new(&paths::stalwart_url(), "posthold", &password);
    setup.wait_ready(90)?;

    let admin = setup.bootstrap(&bootstrap_settings(cfg)?)?;
    let text = toml::to_string(&admin).map_err(|e| e.to_string())?;
    system::write_file(paths::STALWART_ADMIN, &text, 0o600, ROOT)?;
    println!("stalwart: administrator {} created (credentials in {})", admin.username, paths::STALWART_ADMIN);

    system::remove_file(paths::BOOTSTRAP_ENV)?;
    system::systemctl(&["restart", units::STALWART])?;
    Stalwart::local()?.wait_ready(90)
}

// ---------- handoff ----------

fn handoff(cfg: &Config) -> Result<()> {
    // Stalwart publishes its records to Knot shortly after it starts.
    let s = Stalwart::local()?;
    let published = system::wait_for("Stalwart's DNS records in Knot", 120, || {
        let missing: usize = apply::dns_status(cfg, &s)?.iter().map(|d| if d.intended.is_empty() { 1 } else { d.missing.len() }).sum();
        if missing == 0 { Ok(()) } else { Err(format!("{missing} RRsets not served yet")) }
    });
    if let Err(e) = published {
        println!("{e}\nThe check below shows which records are missing.");
    }
    // Stalwart activates DKIM keys once it sees their DNS records: seconds when
    // the delegation is already visible, hours when resolvers cache old records.
    let signed =
        system::wait_for(
            "an active DKIM key",
            60,
            || {
                if apply::dkim_unsigned(cfg, &s)? { Err("keys pending".to_string()) } else { Ok(()) }
            },
        );

    step("First backup, kept on this server");
    if let Err(e) = backup::run(cfg) {
        println!("{e}\nThe nightly backup retries; `posthold check` reports it.");
    }

    step("Checking the installation");
    let report = apply::check_report(cfg, Report::default());
    print_check_summary(&report);

    // Last, so it is what the admin sees when install returns.
    step("Next steps");
    let panel = web::routes(cfg).iter().find_map(|(name, route)| matches!(route, Route::Panel(_)).then(|| name.clone()));
    let admin = admin_username();
    if let Some(panel) = panel {
        println!("\nSign in to the panel: https://{panel}");
        println!("  as {admin}; the password is in {}", paths::STALWART_ADMIN);
    }
    match backup::BackupSecrets::load() {
        Ok(secrets) => {
            println!("\nStore the backup password outside this server; a restore onto a new server needs it:");
            println!("\n    {}\n", secrets.password);
            println!("  It is also in {}.", paths::BACKUP_SECRETS);
        }
        Err(e) => println!("\nThe backup password could not be read: {e}"),
    }

    println!("\nAt your registrar, if not done yet:");
    print_delegation(cfg);

    println!("\nIn 24 to 48 hours, once `posthold check` passes: the DS record at your registrar.");
    println!("  It turns on DNSSEC. Sooner, resolvers still using the old nameservers would reject");
    println!("  the domain. Keep {}: its keys must match the DS record.", paths::KNOT_STORAGE);
    for zone in cfg.zones() {
        match Knot.ds(zone) {
            Ok(Some(ds)) => println!("    {zone}: {ds}"),
            Ok(None) => println!("    {zone}: not ready yet; `posthold check` prints it"),
            Err(e) => println!("    {zone}: could not read it ({e}); `posthold check` prints it"),
        }
    }

    println!("\nBefore sending mail:");
    if signed.is_err() {
        println!("  - Mail is unsigned until a DKIM key is active. Stalwart activates it once its");
        println!("    DNS record is visible; `posthold check` shows each key's stage.");
    }
    println!("  - The Let's Encrypt certificates arrive once the nameserver change is visible.");
    println!("    Stalwart retries on its own; until then it serves a self-signed certificate.");
    println!("    The websites' certificates are retried every hour.");

    println!("\nWebmail: https://{}/webmail", cfg.hostname);
    println!("Stalwart's own admin: https://{}/admin", cfg.hostname);
    println!("Websites: upload each to {}/<domain>/ over SFTP; until then a placeholder page shows.", paths::WWW_DIR);

    let fails = report.fails();
    match (report.error, fails) {
        (Some(e), _) => Err(e),
        (None, 0) => Ok(()),
        (None, n) => Err(format!("{n} check(s) failed; see above, or run `posthold check`")),
    }
}

/// One line of counts, then what needs the admin. `posthold check` prints
/// every line; info lines, such as the field names Posthold's Stalwart types
/// do not know, are for it, not for the end of an install.
fn print_check_summary(report: &Report) {
    let count = |level| report.findings.iter().filter(|f| f.level == level).count();
    let (ok, fail, warn, wait) = (count(Level::Ok), count(Level::Fail), count(Level::Warn), count(Level::Wait));
    let mut parts = vec![format!("{ok} ok")];
    for (n, what) in [(fail, "failed"), (warn, "to look at"), (wait, "waiting")] {
        if n > 0 {
            parts.push(format!("{n} {what}"));
        }
    }
    println!("check: {}; `posthold check` shows every line", parts.join(", "));
    for f in report.findings.iter().filter(|f| matches!(f.level, Level::Fail | Level::Warn | Level::Wait)) {
        println!("{f}");
    }
    if let Some(e) = &report.error {
        println!("check stopped early: {e}");
    }
}

/// Stalwart's administrator, the panel's first sign-in.
fn admin_username() -> String {
    std::fs::read_to_string(paths::STALWART_ADMIN)
        .ok()
        .and_then(|text| toml::from_str::<crate::stalwart::AdminCredential>(&text).ok())
        .map(|c| c.username)
        .unwrap_or_else(|| "Stalwart's administrator".to_string())
}

/// Nameservers, and glue when they live inside the domain itself.
pub(crate) fn print_delegation(cfg: &Config) {
    for zone in cfg.zones() {
        let Delegation { nameservers: [ns1, ns2], glue } = cfg.delegation(zone);
        println!("  {zone}");
        for ip in &glue {
            let label = if ip.is_ipv4() { "glue records:" } else { "IPv6 glue:   " };
            println!("    {label} {ns1} -> {ip}, {ns2} -> {ip}");
        }
        println!("    nameservers:  {ns1}, {ns2}");
    }
}

/// Delegation needs only the hostname and address, so it can start now.
/// Set later, resolvers keep the registrar's placeholder records cached for
/// hours, which delays DKIM activation and the Let's Encrypt certificate.
fn delegate_now(cfg: &Config) -> Result<()> {
    println!("\nSet these now, while install runs.");
    println!("\nAt your registrar (glue records first):");
    print_delegation(cfg);
    println!("  The domain stops resolving until this server's DNS starts, in a few minutes.");
    println!("  Leave the DS record for later; install prints it at the end.");
    reverse_dns(cfg);
    print!("\nPress Enter to continue: ");
    std::io::stdout().flush().ok();
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line).map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Fqdn, domain_default};

    fn suggested(host: &str) -> Option<String> {
        domain_default(&Fqdn::try_from(host.to_string()).unwrap()).map(String::from)
    }

    #[test]
    fn domain_default_drops_first_label() {
        assert_eq!(suggested("mail.posthold.org").as_deref(), Some("posthold.org"));
        assert_eq!(suggested("mx.mail.example.com").as_deref(), Some("mail.example.com"));
    }

    #[test]
    fn domain_default_never_suggests_a_tld() {
        assert_eq!(suggested("posthold.org"), None);
    }
}
