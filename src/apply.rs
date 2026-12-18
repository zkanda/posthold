//! `posthold apply` and `posthold check`: reconcile the system with
//! `posthold.toml`, and report where it differs.
//!
//! `apply` is split into the parts `install` runs at different moments:
//! system files, Knot, then Stalwart. Each part only writes differences.

use crate::{
    acme, backup,
    config::{Config, Fqdn},
    dns::{self, Transport},
    findings::{Fix, Keeper, Level, Managed, Report},
    firewall::Ruleset,
    install,
    knot::{self, Knot, KnotConf, Rdata, Record, TsigKey},
    nginx::NginxConf,
    panel, paths, probe, release, s3,
    stalwart::{self, Stalwart},
    system, web,
};
use registry::schema::{
    enums::{AcmeChallengeType, DkimRotationStage, MtaIpStrategy, OAuthGrantType, OAuthScope},
    enums::{DnsRecordType, NetworkListenerProtocol, ServiceProtocol},
    structs::{
        AcmeProvider, Application, CertificateManagement, CertificateManagementProperties, DkimSignature, DnsManagement,
        DnsManagementProperties, DnsServer, Domain, MailingList, MtaConnectionIpHost, MtaConnectionStrategy, MtaRoute, NetworkListener,
        OAuthClient,
    },
};
use registry::types::{list::List, map::Map};
use serde_json::json;
use std::net::SocketAddr;

pub type Result<T> = std::result::Result<T, String>;

/// One Stalwart listener Posthold keeps.
struct Listener {
    name: &'static str,
    protocol: NetworkListenerProtocol,
    bind: &'static str,
    /// Where PROXY headers are accepted from: nginx, on loopback.
    proxy_from: Option<&'static str>,
}

/// The listeners Posthold allows, by name. All others are removed.
/// Posthold itself talks to Stalwart over the loopback-only HTTP listener.
/// HTTPS is behind nginx, which owns port 443.
const LISTENERS: [Listener; 5] = [
    Listener { name: "smtp", protocol: NetworkListenerProtocol::Smtp, bind: "[::]:25", proxy_from: None },
    Listener { name: "submissions", protocol: NetworkListenerProtocol::Smtp, bind: "[::]:465", proxy_from: None },
    Listener { name: "imaps", protocol: NetworkListenerProtocol::Imap, bind: "[::]:993", proxy_from: None },
    Listener { name: "https", protocol: NetworkListenerProtocol::Http, bind: paths::STALWART_HTTPS, proxy_from: Some("127.0.0.1") },
    Listener { name: "http", protocol: NetworkListenerProtocol::Http, bind: "127.0.0.1:8080", proxy_from: None },
];

/// Fields behind Stalwart's `enterprise` feature (Stalwart Enterprise License).
/// The release binary has them; Posthold builds without that feature, so it
/// leaves them at their defaults and never writes them.
const ENTERPRISE_FIELDS: [&str; 3] = ["memberTenantId", "directoryId", "allowScimProvisioning"];

/// What `apply` writes to a listener Posthold keeps: its protocol, bind and
/// the networks it takes PROXY headers from.
fn listener_patch(want: &Listener) -> serde_json::Value {
    let addr: SocketAddr = want.bind.parse().expect("valid address");
    let proxy = want.proxy_from.map_or(json!({}), |ip| json!({ ip: true }));
    json!({ "protocol": want.protocol, "bind": { addr.to_string(): true }, "overrideProxyTrustedNetworks": proxy })
}

/// Whether a listener is as Posthold keeps it: [`listener_patch`] would change nothing.
fn listener_matches(want: &Listener, have: &NetworkListener) -> bool {
    let (Ok(have), serde_json::Value::Object(patch)) = (serde_json::to_value(have), listener_patch(want)) else { return false };
    patch.iter().all(|(k, v)| have.get(k) == Some(v))
}

/// How Stalwart's listeners differ from [`LISTENERS`], by name.
#[derive(Debug, Default, PartialEq, Eq)]
struct ListenerDrift {
    /// Not Posthold's: `apply` removes them.
    extra: Vec<String>,
    /// Posthold's, bound or set up otherwise: `apply` rebinds them.
    changed: Vec<String>,
    /// Posthold's, but gone: `apply` does not create listeners.
    missing: Vec<&'static str>,
}

impl ListenerDrift {
    fn is_empty(&self) -> bool {
        *self == ListenerDrift::default()
    }
}

fn listener_drift(have: &[NetworkListener]) -> ListenerDrift {
    let mut drift = ListenerDrift::default();
    for l in have {
        match LISTENERS.iter().find(|want| want.name == l.name) {
            None => drift.extra.push(l.name.clone()),
            Some(want) if !listener_matches(want, l) => drift.changed.push(l.name.clone()),
            Some(_) => {}
        }
    }
    drift.missing = LISTENERS.iter().map(|w| w.name).filter(|n| !have.iter().any(|l| l.name == *n)).collect();
    drift
}

/// The MX routes that try other address families than `want`.
fn routes_off(routes: &[MtaRoute], want: MtaIpStrategy) -> Vec<&str> {
    routes
        .iter()
        .filter_map(|r| match r {
            MtaRoute::Mx(mx) if mx.ip_lookup_strategy != want => Some(mx.name.as_str()),
            _ => None,
        })
        .collect()
}

const WEBMAIL_PREFIX: &str = "/webmail";

/// The connection strategy Stalwart's outbound strategy names by default.
const CONNECTION_STRATEGY: &str = "default";

/// How Stalwart sends: which address families its MX route tries, and the
/// source addresses of its connection strategy. With `ipv6`, IPv4 first, then
/// IPv6 from that address, whose PTR and AAAA records match the hostname.
/// IPv4 is never bound: `ipv4` may be a provider's NAT address, not on the host.
fn outbound(cfg: &Config) -> (MtaIpStrategy, List<MtaConnectionIpHost>) {
    match cfg.ipv6 {
        Some(ip) => (
            MtaIpStrategy::V4ThenV6,
            List::from_iter([MtaConnectionIpHost { local_ip: registry::types::ipaddr::IpAddr(ip.addr().into()), ehlo_hostname: None }]),
        ),
        None => (MtaIpStrategy::V4Only, List::default()),
    }
}

/// Whether an Application is the webmail: the one served at [`WEBMAIL_PREFIX`].
fn is_webmail(app: &Application) -> bool {
    serde_json::to_value(&app.url_prefix).ok().is_some_and(|p| p.get(WEBMAIL_PREFIX).is_some())
}

/// Whether the webmail is on, from the checked copy of the pinned release.
fn webmail_current(app: &Application) -> bool {
    app.enable && app.resource_url == release::bulwark_resource()
}

/// Where Stalwart's own backup task writes, from `DataRetention`.
#[derive(Debug, PartialEq, Eq)]
enum OwnBackup {
    /// As `apply` leaves it.
    Off,
    /// Posthold's staging directory: set while `posthold backup` runs.
    Staging,
    /// Anywhere else.
    Other,
}

fn own_backup(retention: &serde_json::Value) -> OwnBackup {
    let target = &retention["backupTarget"];
    match target["@type"].as_str() {
        Some("Disabled") => OwnBackup::Off,
        Some("FileSystem") if target["path"] == paths::STAGED_STALWART => OwnBackup::Staging,
        _ => OwnBackup::Other,
    }
}

const BACKUP_SERVICE_UNIT: &str = "# Generated by posthold.\n\
[Unit]\n\
Description=Posthold nightly backup\n\
After=network-online.target knot.service stalwart.service\n\
Wants=network-online.target\n\n\
[Service]\n\
Type=oneshot\n\
ExecStart=/usr/local/bin/posthold backup\n\
Nice=10\n\
IOSchedulingClass=idle\n";

const BACKUP_TIMER_UNIT: &str = "# Generated by posthold.\n\
[Unit]\n\
Description=Posthold nightly backup\n\n\
[Timer]\n\
OnCalendar=*-*-* 03:30:00\n\
RandomizedDelaySec=30m\n\
Persistent=true\n\n\
[Install]\n\
WantedBy=timers.target\n";
const REPORT_SERVICE_UNIT: &str = "# Generated by posthold.\n\
[Unit]\n\
Description=Posthold nightly status mail\n\
After=network-online.target knot.service stalwart.service\n\
Wants=network-online.target\n\n\
[Service]\n\
Type=oneshot\n\
ExecStart=/usr/local/bin/posthold report\n";

/// `posthold queue` as root, whenever the panel leaves a request.
const QUEUE_SERVICE_UNIT: &str = "# Generated by posthold.\n\
[Unit]\n\
Description=Posthold: requests from the panel\n\
After=knot.service stalwart.service\n\n\
[Service]\n\
Type=oneshot\n\
ExecStart=/usr/local/bin/posthold queue\n";

/// Starts the service again after a run while requests remain.
const QUEUE_PATH_UNIT: &str = "# Generated by posthold.\n\
[Unit]\n\
Description=Posthold: requests from the panel\n\n\
[Path]\n\
PathExistsGlob=/var/lib/posthold/panel/queue/*.json\n\n\
[Install]\n\
WantedBy=paths.target\n";

/// After the backup's window (03:30 plus up to 30 minutes), so the report sees last night's.
const REPORT_TIMER_UNIT: &str = "# Generated by posthold.\n\
[Unit]\n\
Description=Posthold nightly status mail\n\n\
[Timer]\n\
OnCalendar=*-*-* 04:30:00\n\
RandomizedDelaySec=15m\n\
Persistent=true\n\n\
[Install]\n\
WantedBy=timers.target\n";

const POSTMASTER: &str = "postmaster";

/// Services Stalwart advertises (SRV records, autoconfig) that Posthold does not
/// serve: their listeners are removed and the firewall drops their ports.
const UNSERVED: [ServiceProtocol; 2] = [ServiceProtocol::Pop3, ServiceProtocol::Managesieve];

/// A listener protocol as Stalwart names it, such as `smtp`.
fn listener_protocol(p: NetworkListenerProtocol) -> String {
    serde_json::to_value(p).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default()
}

fn service_name(p: ServiceProtocol) -> String {
    serde_json::to_value(p).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default()
}

/// Advertised services Posthold does not serve.
fn unserved_services(s: &Stalwart) -> Result<Vec<String>> {
    let settings = s.singleton("SystemSettings", &["services"])?;
    Ok(UNSERVED.iter().map(|p| service_name(*p)).filter(|n| settings["services"].get(n).is_some()).collect())
}

/// An RRset in Stalwart's zone file: (owner, type), the owner lowercase and
/// without the final dot.
pub type Rrset = (String, String);

/// The RRsets Stalwart publishes in each zone: each hosted domain's computed
/// zone file, which lists every type, narrowed to the domain's
/// `publishRecords` and to names inside the domain, and gathered by the zone
/// that serves the domain. The one place that reads it.
pub fn stalwart_intended(cfg: &Config, s: &Stalwart) -> Result<Vec<(Fqdn, Vec<Rrset>)>> {
    let wire = s.call(json!([["x:Domain/get", {"properties": ["name", "dnsZoneFile"]}, "0"]]))?;
    let domains = s.get::<Domain>("Domain")?;
    let mut out: Vec<(Fqdn, Vec<Rrset>)> = cfg.zones().map(|z| (z.clone(), Vec::new())).collect();
    for d in wire[0]["list"].as_array().into_iter().flatten() {
        let name: Fqdn = d["name"].as_str().unwrap_or_default().to_string().try_into()?;
        if !cfg.domains.contains(&name) {
            continue;
        }
        let Some(zone) = cfg.zone_of(&name) else { continue };
        let published = domains.iter().find(|o| o.value.name == name.as_str()).and_then(|o| match &o.value.dns_management {
            DnsManagement::Automatic(p) => Some(p.publish_records.clone()),
            _ => None,
        });
        let intended = intended_rrsets(d["dnsZoneFile"].as_str().unwrap_or_default())
            .into_iter()
            .filter(|(owner, rtype)| {
                in_zone(owner, name.as_str())
                    && match (&published, record_type(name.as_str(), owner, rtype)) {
                        (Some(p), Some(t)) => p.contains(&t),
                        _ => true,
                    }
            })
            .collect::<Vec<Rrset>>();
        if let Some((_, all)) = out.iter_mut().find(|(z, _)| z == zone) {
            all.extend(intended);
        }
    }
    for (_, all) in &mut out {
        all.sort();
        all.dedup();
    }
    Ok(out)
}

/// SRV records in Knot that Stalwart no longer intends and no `[[record]]`
/// table holds. Stalwart rewrites the RRsets it generates but never deletes
/// one it stopped generating.
fn stale_srv(cfg: &Config, s: &Stalwart) -> Result<Vec<(Fqdn, String)>> {
    let mut out = Vec::new();
    for (name, intended) in stalwart_intended(cfg, s)? {
        let intended: Vec<String> = intended.into_iter().filter(|(_, t)| t == "SRV").map(|(o, _)| o).collect();
        // SRV records from `[[record]]` tables are the operator's, not stale.
        let mut custom: std::collections::BTreeSet<String> =
            cfg.records.iter().filter(|r| r.data.rtype() == "SRV").map(|r| r.name.to_string()).collect();
        custom.extend(crate::records::added_owners("SRV")?);
        for owner in Knot.owners(&name, "SRV")? {
            if !intended.contains(&owner) && !custom.contains(&owner) {
                out.push((name.clone(), owner));
            }
        }
    }
    Ok(out)
}

pub fn apply(cfg: &Config) -> Result<()> {
    // On a server still running `posthold serve`, nginx takes over first. That
    // unit restarts the daemon whenever it stops, and this binary has no `serve`:
    // if a later step failed with the unit still there, the next restart or
    // reboot would leave ports 443 and 80 to a unit that only fails. Stalwart
    // already listens behind a PROXY header on its loopback port, where nginx
    // connects.
    if std::path::Path::new(paths::OLD_SERVE_UNIT).exists() {
        take_over_from_serve(cfg)?;
    }
    // The Stalwart this release pins; an upgrade may bring a new one.
    install::stalwart_binary()?;
    system_files(cfg)?;
    knot(cfg)?;
    stalwart(cfg)?;
    custom_records(cfg)?;
    web(cfg)?;
    println!("apply: done");
    Ok(())
}

// ---------- system ----------

/// Firewall, automatic security updates and the Stalwart service unit.
pub fn system_files(cfg: &Config) -> Result<()> {
    // Firewall: checked by nft before it replaces the live file.
    let rules = Ruleset::for_this_host();
    let text = rules.render();
    let changed = std::fs::read_to_string(paths::NFTABLES_CONF).map(|old| old != text).unwrap_or(true);
    if changed {
        let staged = format!("{}.posthold-check", paths::NFTABLES_CONF);
        system::write_file(&staged, &text, 0o644, system::ROOT)?;
        let check = system::run("nft", &["-c", "-f", &staged]);
        system::remove_file(&staged)?;
        check.map_err(|e| format!("generated nftables ruleset rejected: {e}"))?;
        system::write_file(paths::NFTABLES_CONF, &text, 0o755, system::ROOT)?;
    }
    if changed || system::run("nft", &["list", "table", "inet", "posthold"]).is_err() {
        system::systemctl(&["enable", "nftables"])?;
        system::run("nft", &["-f", paths::NFTABLES_CONF])?;
        let tcp: Vec<String> = rules.tcp.iter().map(u16::to_string).collect();
        println!("firewall: open tcp {}, udp {}", tcp.join(" "), rules.udp.iter().map(u16::to_string).collect::<Vec<_>>().join(" "));
    }

    // The system hostname is the one in posthold.toml. Cloud images run
    // cloud-init, which would set the provider's name again at boot.
    if std::path::Path::new(paths::CLOUD_INIT_DIR).is_dir()
        && system::write_file(
            paths::CLOUD_INIT_HOSTNAME,
            "# Generated by posthold.\npreserve_hostname: true\nmanage_etc_hosts: false\n",
            0o644,
            system::ROOT,
        )?
    {
        println!("system: cloud-init keeps the hostname and /etc/hosts at boot");
    }
    if system_hostname().as_deref() != Some(cfg.hostname.as_str()) {
        system::run("hostnamectl", &["set-hostname", cfg.hostname.as_str()])?;
        println!("system: hostname set to {}", cfg.hostname);
    }
    // Written in place, not renamed: containers bind-mount /etc/hosts.
    let hosts = std::fs::read_to_string(paths::ETC_HOSTS).unwrap_or_default();
    let want = hosts_file(&hosts, &cfg.hostname);
    if want != hosts {
        std::fs::write(paths::ETC_HOSTS, &want).map_err(|e| format!("{}: {e}", paths::ETC_HOSTS))?;
        println!("system: /etc/hosts names {} at 127.0.1.1", cfg.hostname);
    }

    // Debian security updates, every day.
    if system::write_file(paths::AUTO_UPGRADES, AUTO_UPGRADES, 0o644, system::ROOT)? {
        println!("system: unattended security upgrades enabled");
    }

    // Nightly backup: to this server unless `local = false`, and to the bucket once configured.
    backup::ensure_secrets()?;
    if !cfg.backup.is_off() {
        let a = system::write_file(paths::BACKUP_SERVICE, BACKUP_SERVICE_UNIT, 0o644, system::ROOT)?;
        let b = system::write_file(paths::BACKUP_TIMER, BACKUP_TIMER_UNIT, 0o644, system::ROOT)?;
        if a || b {
            system::systemctl(&["daemon-reload"])?;
        }
        if system::run("systemctl", &["is-enabled", "--quiet", "posthold-backup.timer"]).is_err() || a || b {
            system::systemctl(&["enable", "--now", "posthold-backup.timer"])?;
            println!("system: nightly backup timer enabled");
        }
    } else if std::path::Path::new(paths::BACKUP_TIMER).exists() {
        let _ = system::systemctl(&["disable", "--now", "posthold-backup.timer"]);
        system::remove_file(paths::BACKUP_TIMER)?;
        system::remove_file(paths::BACKUP_SERVICE)?;
        system::systemctl(&["daemon-reload"])?;
        println!("system: nightly backup timer removed (local = false and no bucket)");
    }

    // Nightly status mail to admin_email when check's problems change.
    let a = system::write_file(paths::REPORT_SERVICE, REPORT_SERVICE_UNIT, 0o644, system::ROOT)?;
    let b = system::write_file(paths::REPORT_TIMER, REPORT_TIMER_UNIT, 0o644, system::ROOT)?;
    if a || b {
        system::systemctl(&["daemon-reload"])?;
    }
    if system::run("systemctl", &["is-enabled", "--quiet", "posthold-report.timer"]).is_err() || a || b {
        system::systemctl(&["enable", "--now", "posthold-report.timer"])?;
        println!("system: nightly status mail to {} enabled", cfg.admin_email);
    }

    // Stalwart's unit; the hostname comes from posthold.toml.
    if system::write_file(paths::STALWART_UNIT, &stalwart_unit(cfg), 0o644, system::ROOT)? {
        system::systemctl(&["daemon-reload"])?;
        if system::run("systemctl", &["is-active", "--quiet", "stalwart"]).is_ok() {
            system::systemctl(&["restart", "stalwart"])?;
        }
        println!("system: stalwart.service updated");
    }
    Ok(())
}

/// Debian security updates, every day. Posthold writes knot.conf and
/// nginx.conf, which are the packages' conffiles: without `--force-confold`,
/// unattended-upgrades skips an update that changes one of them, and dpkg
/// asks on the next manual upgrade. With it, Posthold's file stays.
const AUTO_UPGRADES: &str = "// Generated by posthold.\n\
APT::Periodic::Update-Package-Lists \"1\";\n\
APT::Periodic::Unattended-Upgrade \"1\";\n\
Dpkg::Options { \"--force-confold\"; };\n";

/// `old` with 127.0.1.1 naming `host`, Debian's line for the system's own
/// name, so `hostname -f` agrees. Every other line stays.
fn hosts_file(old: &str, host: &Fqdn) -> String {
    let short = host.as_str().split('.').next().unwrap_or_default();
    let line = format!("127.0.1.1\t{host} {short}");
    let own = |l: &str| l.split_whitespace().next() == Some("127.0.1.1");
    let mut out: Vec<String> = Vec::new();
    let mut found = false;
    for l in old.lines() {
        if own(l) {
            if !found {
                out.push(line.clone());
            }
            found = true;
        } else {
            out.push(l.to_string());
        }
    }
    if !found {
        let at = out.iter().position(|l| l.split_whitespace().next() == Some("127.0.0.1")).map_or(0, |i| i + 1);
        out.insert(at, line);
    }
    out.join("\n") + "\n"
}

/// A DKIM key: (selector, stage).
type DkimKey = (String, DkimRotationStage);

/// Each hosted domain's DKIM keys.
fn dkim_keys(cfg: &Config, s: &Stalwart) -> Result<Vec<(Fqdn, Vec<DkimKey>)>> {
    let domains = s.get::<Domain>("Domain")?;
    let keys = s.get::<DkimSignature>("DkimSignature")?;
    let mut out = Vec::new();
    for zone in &cfg.domains {
        let Some(domain) = domains.iter().find(|d| d.value.name == zone.as_str()) else { continue };
        let domain_id = json!(domain.id);
        let mut mine = Vec::new();
        for key in &keys {
            let (id, selector, stage) = match &key.value {
                DkimSignature::Dkim1Ed25519Sha256(k) | DkimSignature::Dkim1RsaSha256(k) => (&k.domain_id, &k.selector, k.stage),
                DkimSignature::Dkim2Ed25519Sha256(k) | DkimSignature::Dkim2RsaSha256(k) | DkimSignature::Dkim2MlDsa44(k) => {
                    (&k.domain_id, &k.selector, k.stage)
                }
            };
            if serde_json::to_value(id).ok() == Some(domain_id.clone()) {
                mine.push((selector.clone(), stage));
            }
        }
        out.push((zone.clone(), mine));
    }
    Ok(out)
}

/// `true` while some hosted domain has no active DKIM key: its mail goes out unsigned.
pub fn dkim_unsigned(cfg: &Config, s: &Stalwart) -> Result<bool> {
    Ok(dkim_keys(cfg, s)?.iter().any(|(_, keys)| !keys.iter().any(|(_, st)| *st == DkimRotationStage::Active)))
}

fn system_hostname() -> Option<String> {
    system::run("hostname", &[]).ok().map(|h| h.trim().to_string())
}

/// The records Stalwart publishes for a domain: its own default set without
/// CAA, which Posthold writes (see [`caa_records`]). `origin` is the zone
/// they go into when the domain is inside another hosted domain; Stalwart
/// otherwise uses the domain itself.
fn wanted_dns(dns_server_id: registry::schema::prelude::Id, origin: Option<&Fqdn>) -> DnsManagement {
    let mut p = DnsManagementProperties { dns_server_id, origin: origin.map(|z| z.to_string()), ..Default::default() };
    p.publish_records.inner_mut().retain(|r| *r != DnsRecordType::Caa);
    DnsManagement::Automatic(p)
}

fn same_dns(have: &DnsManagement, want: &DnsManagement) -> bool {
    match (have, want) {
        (DnsManagement::Automatic(h), DnsManagement::Automatic(w)) => {
            h.dns_server_id == w.dns_server_id
                && h.origin == w.origin
                && h.publish_records.len() == w.publish_records.len()
                && w.publish_records.iter().all(|r| h.publish_records.contains(r))
        }
        _ => false,
    }
}

pub fn stalwart_unit(cfg: &Config) -> String {
    format!(
        "# Generated by posthold. Edit {config}, then run `posthold apply`.\n\
         [Unit]\n\
         Description=Stalwart mail server (managed by posthold)\n\
         After=network-online.target knot.service\n\
         Wants=network-online.target\n\n\
         [Service]\n\
         Type=simple\n\
         User=stalwart\n\
         Group=stalwart\n\
         Environment=STALWART_HOSTNAME={host}\n\
         EnvironmentFile=-{bootstrap_env}\n\
         ExecStart={bin} --config={conf}\n\
         AmbientCapabilities=CAP_NET_BIND_SERVICE\n\
         CapabilityBoundingSet=CAP_NET_BIND_SERVICE\n\
         NoNewPrivileges=yes\n\
         StateDirectory=stalwart\n\
         LogsDirectory=stalwart\n\
         LimitNOFILE=65536\n\
         Restart=on-failure\n\
         RestartSec=5\n\n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        config = paths::CONFIG,
        host = cfg.hostname,
        bootstrap_env = paths::BOOTSTRAP_ENV,
        bin = paths::STALWART_BIN,
        conf = paths::STALWART_CONF,
    )
}

// ---------- Knot ----------

/// Posthold's own records for one zone: SOA, NS, and A records for names in
/// the zone, with an AAAA beside each A when `posthold.toml` sets `ipv6`.
pub fn own_records(cfg: &Config, zone: &Fqdn) -> Vec<Record> {
    let ns1 = cfg.hostname.child("ns1");
    let ns2 = cfg.hostname.child("ns2");
    let rname: Fqdn = format!("hostmaster.{zone}").try_into().expect("valid name");
    let mut r = vec![
        Record { owner: zone.clone(), ttl: 3600, rdata: Rdata::Soa { mname: ns1.clone(), rname } },
        Record { owner: zone.clone(), ttl: 3600, rdata: Rdata::Ns(ns1.clone()) },
        Record { owner: zone.clone(), ttl: 3600, rdata: Rdata::Ns(ns2.clone()) },
    ];
    let routes = web::routes(cfg);
    let mut names: Vec<&Fqdn> = vec![&cfg.hostname, &ns1, &ns2];
    names.extend(routes.decrypted_names());
    names.sort();
    names.dedup();
    for name in names.into_iter().filter(|n| n.is_in(zone)) {
        r.push(Record { owner: name.clone(), ttl: 3600, rdata: Rdata::A(cfg.ipv4.addr()) });
        if let Some(ip) = cfg.ipv6 {
            r.push(Record { owner: name.clone(), ttl: 3600, rdata: Rdata::Aaaa(ip.addr()) });
        }
    }
    r
}

pub fn tsig_secret() -> Result<String> {
    std::fs::read_to_string(paths::TSIG_KEY).map(|s| s.trim().to_string()).map_err(|e| format!("{}: {e}", paths::TSIG_KEY))
}

/// `knot.conf` and Posthold's own records in every zone.
pub fn knot(cfg: &Config) -> Result<()> {
    let conf = KnotConf {
        stalwart_key: TsigKey { id: "stalwart", secret: tsig_secret()? },
        zones: cfg.zones().cloned().collect(),
        ipv6: knot::host_has_ipv6(),
    };
    if Knot.write_conf(&conf)? {
        println!("knot: configuration updated");
    }
    // Before Posthold's own records, which may take a withdrawn record's place.
    crate::records::withdraw(cfg)?;
    let ns1 = cfg.hostname.child("ns1");
    for zone in cfg.zones() {
        // The nameservers' IPv6 glue lives at the registrar, which only the admin can change.
        let glue_before = if ns1.is_in(zone) && Knot.zone_loaded(zone)? { Some(Knot.rrset(zone, ns1.as_str(), "AAAA")?) } else { None };
        for change in Knot.ensure(zone, &own_records(cfg, zone))? {
            println!("knot: {zone}: {change}");
        }
        withdraw_addresses(cfg, zone)?;
        if let Some(before) = glue_before
            && before != Knot.rrset(zone, ns1.as_str(), "AAAA")?
        {
            let ns = format!("{ns1} and {}", cfg.hostname.child("ns2"));
            match cfg.ipv6 {
                Some(ip) => println!("knot: {zone}: at your registrar, set the IPv6 glue of {ns} to {ip}"),
                None => println!("knot: {zone}: at your registrar, remove the IPv6 glue of {ns}"),
            }
        }
    }
    Ok(())
}

/// Address values Posthold wrote and no longer publishes in `zone`, which
/// `ensure` leaves behind: every AAAA at a name with Posthold's A once `ipv6`
/// leaves `posthold.toml`, and the panel's A and AAAA once a `[[record]]`
/// takes `admin.<primary>`. At those names only Posthold and `[[record]]`
/// write addresses, so an AAAA no `[[record]]` asks for is Posthold's. The
/// panel's A is only `ipv4`, as Posthold wrote it. With the reason, for
/// `apply` to print and `check` to report.
fn stale_addresses(cfg: &Config, zone: &Fqdn) -> Result<Vec<(Fqdn, Rdata, &'static str)>> {
    let ours = own_records(cfg, zone);
    let has = |name: &Fqdn, rtype: &str| ours.iter().any(|r| &r.owner == name && r.rdata.rtype() == rtype);
    let asked = |name: &Fqdn, value: &str| cfg.records.iter().any(|r| r.name.as_str() == name.as_str() && r.data.rdata().text() == value);
    let panel = cfg.primary().child(web::PANEL_LABEL);
    let mut names: Vec<Fqdn> = ours.iter().filter(|r| matches!(r.rdata, Rdata::A(_))).map(|r| r.owner.clone()).collect();
    if panel.is_in(zone) && !names.contains(&panel) {
        names.push(panel.clone());
    }
    let mut stale = Vec::new();
    for name in names {
        let why = if name == panel && !has(&name, "A") { "a [[record]] has the name, not the panel" } else { "posthold.toml sets no ipv6" };
        let mine = Rdata::A(cfg.ipv4.addr());
        if !has(&name, "A") && !asked(&name, &mine.text()) && Knot.rrset(zone, name.as_str(), "A")?.contains(&mine.text()) {
            stale.push((name.clone(), mine, why));
        }
        if !has(&name, "AAAA") {
            for value in Knot.rrset(zone, name.as_str(), "AAAA")? {
                if let (false, Ok(ip)) = (asked(&name, &value), value.parse()) {
                    stale.push((name.clone(), Rdata::Aaaa(ip), why));
                }
            }
        }
    }
    Ok(stale)
}

/// Removes what `stale_addresses` finds, one value at a time.
fn withdraw_addresses(cfg: &Config, zone: &Fqdn) -> Result<()> {
    let stale = stale_addresses(cfg, zone)?;
    if stale.is_empty() {
        return Ok(());
    }
    Knot.edit(zone, |t| stale.iter().try_for_each(|(name, rdata, _)| t.unset_value(name.as_str(), rdata)))?;
    for (name, rdata, why) in &stale {
        println!("knot: {zone}: {name} {} {} removed; {why}", rdata.rtype(), rdata.text());
    }
    Ok(())
}

// ---------- CAA ----------

/// One ACME account that orders certificates for names in a zone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcmeAccount {
    /// Empty until the account is registered.
    pub uri: String,
    pub issuers: Vec<String>,
}

/// Stalwart's ACME accounts: `accountUri` and the CAA issuers it publishes for,
/// its `caaIdentities` or else the directory's domain. Never the account key.
fn stalwart_acme(s: &Stalwart) -> Result<Vec<AcmeAccount>> {
    let resp = s.call(json!([["x:AcmeProvider/get", {"properties": ["directory", "accountUri", "caaIdentities"]}, "0"]]))?;
    let list = resp[0]["list"].as_array().ok_or("x:AcmeProvider/get: no list")?;
    Ok(list
        .iter()
        .map(|p| {
            let mut issuers: Vec<String> = p["caaIdentities"].as_object().map(|m| m.keys().cloned().collect()).unwrap_or_default();
            if issuers.is_empty() {
                issuers.push(acme::caa_issuer(p["directory"].as_str().unwrap_or_default()));
            }
            AcmeAccount { uri: p["accountUri"].as_str().unwrap_or_default().to_string(), issuers }
        })
        .collect())
}

/// A zone's CAA RRset, which Posthold owns: `iodef` to postmaster@, and an
/// `issue` per account that orders certificates under the zone, pinned by
/// `accounturi`. Until every account is registered, `iodef` only: a pin
/// without one of them would refuse that account's first certificate.
pub fn caa_records(zone: &Fqdn, accounts: &[AcmeAccount]) -> Vec<Record> {
    let caa = |tag, value: String| Record { owner: zone.clone(), ttl: 300, rdata: Rdata::Caa { tag, value } };
    let mut r = vec![caa("iodef", format!("mailto:postmaster@{zone}"))];
    if accounts.iter().all(|a| !a.uri.is_empty()) {
        for a in accounts {
            for issuer in &a.issuers {
                r.push(caa("issue", format!("{issuer};accounturi={}", a.uri)));
            }
        }
    }
    r.sort();
    r.dedup();
    r
}

/// The accounts for `zone`: Stalwart's, and Posthold's when a website under
/// the zone has a certificate. `posthold` is Posthold's account, if known.
fn zone_accounts(cfg: &Config, zone: &Fqdn, stalwart: &[AcmeAccount], posthold: Option<&(String, String)>) -> Vec<AcmeAccount> {
    let mut accounts = stalwart.to_vec();
    if web::routes(cfg).certs().iter().any(|p| p.domain.is_in(zone)) {
        let (uri, issuer) = posthold.cloned().unwrap_or_default();
        accounts.push(AcmeAccount { uri, issuers: vec![issuer] });
    }
    accounts
}

/// Writes every zone's CAA RRset, registering Posthold's ACME account first
/// when a website needs it, so its own pin is in place before an order.
pub fn caa(cfg: &Config) -> Result<()> {
    let stalwart = stalwart_acme(&Stalwart::local()?)?;
    let needs_posthold = !web::routes(cfg).certs().is_empty();
    let posthold = if needs_posthold { Some(acme::ensure_account()?) } else { None };
    for zone in cfg.zones() {
        let accounts = zone_accounts(cfg, zone, &stalwart, posthold.as_ref());
        let records = caa_records(zone, &accounts);
        for change in Knot.ensure(zone, &records)? {
            println!("knot: {zone}: {change}");
        }
        if records.len() == 1 {
            println!("knot: {zone}: CAA pins no ACME account until Stalwart has registered one; retried hourly");
        }
    }
    Ok(())
}

// ---------- Stalwart ----------

/// Stalwart's own certificate, for the hostname's domain: an ACME provider
/// (DNS-01 through Knot), and that domain on automatic certificates. Bootstrap
/// sets up both, but only when its account registration succeeds; this
/// repairs an install where it did not. Stalwart registers the account when
/// the provider is created, and orders as soon as the domain points at it.
/// The panel's OAuth client in Stalwart: public (PKCE, no secret), allowed
/// full access, and sending browsers back only to the panel.
fn panel_client(cfg: &Config, s: &Stalwart) -> Result<()> {
    let existing = s.get::<OAuthClient>("OAuthClient")?.into_iter().find(|c| c.value.client_id == panel::CLIENT_ID);
    let Some(name) = panel::hostname(cfg) else {
        if let Some(c) = existing {
            s.destroy("OAuthClient", &c.id)?;
            println!("stalwart: panel sign-in removed; admin.{} is taken by a [[record]] or the hostname", cfg.primary());
        }
        return Ok(());
    };
    let want = panel_client_value(&name);
    match existing {
        None => {
            s.create("OAuthClient", &want)?;
            println!("stalwart: panel sign-in registered for https://{name}");
        }
        Some(c) if !same_panel_client(&c.value, &want) => {
            s.update(
                "OAuthClient",
                &c.id,
                // A public client: a secret would make Stalwart demand it.
                json!({ "description": want.description, "redirectUris": want.redirect_uris, "scopes": want.scopes, "grantTypes": want.grant_types, "secret": null }),
            )?;
            println!("stalwart: panel sign-in updated for https://{name}");
        }
        Some(_) => {}
    }
    Ok(())
}

fn panel_client_value(name: &Fqdn) -> OAuthClient {
    OAuthClient {
        client_id: panel::CLIENT_ID.to_string(),
        description: Some("Posthold panel".to_string()),
        redirect_uris: Map::new(vec![panel::redirect_uri(name)]),
        scopes: Map::new(vec![OAuthScope::Full]),
        grant_types: Map::new(vec![OAuthGrantType::AuthorizationCode]),
        ..Default::default()
    }
}

fn same_panel_client(a: &OAuthClient, b: &OAuthClient) -> bool {
    a.description == b.description
        && a.redirect_uris == b.redirect_uris
        && a.scopes == b.scopes
        && a.grant_types == b.grant_types
        && a.secret.is_none()
}

fn stalwart_certificate(cfg: &Config, s: &Stalwart) -> Result<()> {
    let host = &cfg.hostname;
    let Some(zone) = cfg.domains.iter().find(|d| host.is_in(d)) else { return Ok(()) };
    let domains = s.get::<Domain>("Domain")?;
    let Some(domain) = domains.iter().find(|d| d.value.name == zone.as_str()) else { return Ok(()) };
    if matches!(domain.value.certificate_management, CertificateManagement::Automatic(_)) {
        return Ok(());
    }

    // Ids only: the provider's account key stays in Stalwart.
    let resp = s.call(json!([["x:AcmeProvider/get", {"properties": ["directory"]}, "0"]]))?;
    let existing = resp[0]["list"][0]["id"].as_str().map(str::to_string);
    let provider_id = match existing {
        Some(id) => id,
        None => {
            let directory = acme::directory();
            let provider = AcmeProvider {
                challenge_type: AcmeChallengeType::Dns01,
                contact: registry::schema::prelude::Map::new(vec![format!("postmaster@{zone}")]),
                description: format!("Posthold: {}", acme::caa_issuer(&directory)),
                directory,
                ..Default::default()
            };
            // Stalwart fills these when it registers the account; sending them is refused.
            let mut provider = serde_json::to_value(&provider).map_err(|e| e.to_string())?;
            if let Some(m) = provider.as_object_mut() {
                for k in ["accountKey", "accountUri", "accountHashPrefix", "caaIdentities", "issuerDomainNames"] {
                    m.remove(k);
                }
            }
            match s.create("AcmeProvider", &provider) {
                Ok(id) => {
                    println!("stalwart: registered an ACME account for its own certificate");
                    id
                }
                Err(e) => {
                    // Not fatal: the rest of apply still runs, check reports it, and the next apply retries.
                    println!("stalwart: could not register an ACME account, so {host} has no certificate yet: {e}");
                    return Ok(());
                }
            }
        }
    };
    // The pin for the new account first, so the first order is not refused by CAA.
    caa(cfg)?;
    let acme_provider_id = stalwart::id(&provider_id)?;
    let automatic = CertificateManagement::Automatic(CertificateManagementProperties {
        acme_provider_id,
        subject_alternative_names: Default::default(),
    });
    s.update("Domain", &domain.id, json!({ "certificateManagement": automatic }))?;
    println!("stalwart: {zone}: certificates ordered automatically; {host}'s follows within minutes");
    Ok(())
}

/// Domains, webmail and listeners. Restarts Stalwart when listeners change:
/// a reload does not apply them.
pub fn stalwart(cfg: &Config) -> Result<()> {
    let s = Stalwart::local()?;
    s.wait_ready(60)?;

    // Domains: every one on automatic DNS through Knot.
    let servers = s.get::<DnsServer>("DnsServer")?;
    let dns_id = servers
        .iter()
        .find(|o| matches!(&o.value, DnsServer::Tsig(t) if t.key_name == "stalwart"))
        .map(|o| o.id.clone())
        .ok_or("stalwart: no TSIG DnsServer for Knot (bootstrap did not complete)")?;
    let dns_id_typed = stalwart::id(&dns_id)?;
    let domains = s.get::<Domain>("Domain")?;
    for want in &cfg.domains {
        let origin = cfg.zone_of(want).filter(|z| *z != want);
        let automatic = wanted_dns(dns_id_typed, origin);
        match domains.iter().find(|d| d.value.name == want.as_str()) {
            None => {
                let d = Domain { name: want.to_string(), dns_management: automatic, ..Default::default() };
                let id = s.create("Domain", &d)?;
                println!("stalwart: created domain {want} ({id})");
            }
            Some(d) if !same_dns(&d.value.dns_management, &automatic) => {
                s.update("Domain", &d.id, json!({ "dnsManagement": automatic }))?;
                match origin {
                    Some(zone) => println!("stalwart: {want}: DNS records published in the {zone} zone via Knot; CAA is Posthold's"),
                    None => println!("stalwart: {want}: DNS records published automatically via Knot; CAA is Posthold's"),
                }
            }
            Some(_) => {}
        }
    }

    stalwart_certificate(cfg, &s)?;
    panel_client(cfg, &s)?;

    // postmaster@ each domain: required by RFC 5321, and where DMARC, TLS-RPT
    // and CAA reports go. A list forwarding to admin_email. Stalwart 1.3.1 does
    // not rewrite the envelope sender (no SRS), so forwarded mail fails SPF at
    // the admin's mailbox and arrives only if its sender signed it with DKIM.
    let domains = s.get::<Domain>("Domain")?;
    let lists = s.get::<MailingList>("MailingList")?;
    for zone in &cfg.domains {
        let Some(domain) = domains.iter().find(|d| d.value.name == zone.as_str()) else { continue };
        let domain_id = stalwart::id(&domain.id)?;
        let want: registry::schema::prelude::Map<String> = registry::schema::prelude::Map::new(vec![cfg.admin_email.to_string()]);
        match lists.iter().find(|l| l.value.name == POSTMASTER && l.value.domain_id == domain_id) {
            None => {
                let list = MailingList { name: POSTMASTER.into(), domain_id, recipients: want, ..Default::default() };
                s.create("MailingList", &list)?;
                println!("stalwart: postmaster@{zone} forwards to {}", cfg.admin_email);
            }
            Some(l) if l.value.recipients != want => {
                s.update("MailingList", &l.id, json!({ "recipients": { cfg.admin_email.to_string(): true } }))?;
                println!("stalwart: postmaster@{zone} forwards to {}", cfg.admin_email);
            }
            Some(_) => {}
        }
    }

    // Stalwart's own backup target: set only while `posthold backup` runs.
    // Left set (a restored database has it), Stalwart's scheduled backup
    // would write copies of every mailbox that nobody uploads.
    let retention = s.singleton("DataRetention", &["backupTarget"])?;
    if own_backup(&retention) != OwnBackup::Off {
        s.update("DataRetention", "singleton", json!({ "backupTarget": { "@type": "Disabled" } }))?;
        println!("stalwart: own backup target disabled (Posthold's backup sets it while it runs)");
    }

    // Outbound mail: over IPv4 only unless posthold.toml sets `ipv6`, since
    // without it Posthold publishes no AAAA record and Gmail refuses IPv6 mail
    // from an address without them. Stalwart reads both at start.
    let (strategy, local_ips) = outbound(cfg);
    let mut restart = false;
    for route in s.get::<MtaRoute>("MtaRoute")? {
        if let MtaRoute::Mx(mx) = &route.value
            && mx.ip_lookup_strategy != strategy
        {
            s.update("MtaRoute", &route.id, json!({ "ipLookupStrategy": strategy }))?;
            match cfg.ipv6 {
                Some(_) => println!("stalwart: route {} delivers over IPv4, then IPv6", mx.name),
                None => println!("stalwart: route {} delivers over IPv4 only", mx.name),
            }
            restart = true;
        }
    }
    for c in s.get::<MtaConnectionStrategy>("MtaConnectionStrategy")? {
        if c.value.name == CONNECTION_STRATEGY && c.value.local_ips != local_ips {
            s.update("MtaConnectionStrategy", &c.id, json!({ "localIps": local_ips }))?;
            match cfg.ipv6 {
                Some(ip) => println!("stalwart: mail over IPv6 leaves from {ip}"),
                None => println!("stalwart: mail leaves from the addresses the system picks"),
            }
            restart = true;
        }
    }

    // Webmail: Bulwark Lite at the pinned version, from the checked copy.
    // Here rather than in `apply`, so `install` and `restore` get it too.
    let reload = install::webmail_bundle()?;
    let apps = s.get::<Application>("Application")?;
    let webmail = apps.iter().find(|a| is_webmail(&a.value));
    match webmail {
        None => {
            let app = Application {
                description: "Bulwark Webmail".into(),
                resource_url: release::bulwark_resource(),
                url_prefix: serde_json::from_value(json!({ WEBMAIL_PREFIX: true })).map_err(|e| e.to_string())?,
                ..Default::default()
            };
            s.create("Application", &app)?;
            s.action("UpdateApps")?;
            install::webmail_loaded()?;
            println!("stalwart: webmail installed at {WEBMAIL_PREFIX}");
        }
        Some(a) if !webmail_current(&a.value) => {
            s.update("Application", &a.id, json!({ "resourceUrl": release::bulwark_resource(), "enable": true }))?;
            s.action("UpdateApps")?;
            install::webmail_loaded()?;
            println!("stalwart: webmail updated");
        }
        // A new copy of the same file: Stalwart loads it again only when told.
        Some(_) if reload => {
            s.action("UpdateApps")?;
            install::webmail_loaded()?;
            println!("stalwart: webmail reloaded");
        }
        Some(_) => {}
    }

    // Advertised services: only those Posthold serves. Stalwart reads this
    // list at start, so a change needs the restart below.
    let unserved = unserved_services(&s)?;
    if !unserved.is_empty() {
        let patch: serde_json::Map<String, serde_json::Value> =
            unserved.iter().map(|n| (format!("services/{n}"), serde_json::Value::Null)).collect();
        s.update("SystemSettings", "singleton", serde_json::Value::Object(patch))?;
        println!("stalwart: stopped advertising {}", unserved.join(", "));
        restart = true;
    }

    // Listeners: exactly the five Posthold allows.
    for l in s.get::<NetworkListener>("NetworkListener")? {
        match LISTENERS.iter().find(|want| want.name == l.value.name) {
            None => {
                s.destroy("NetworkListener", &l.id)?;
                println!("stalwart: removed listener {} ({:?})", l.value.name, l.value.protocol);
                restart = true;
            }
            Some(want) => {
                if !listener_matches(want, &l.value) {
                    let addr: SocketAddr = want.bind.parse().expect("valid address");
                    s.update("NetworkListener", &l.id, listener_patch(want))?;
                    if l.value.protocol != want.protocol {
                        println!("stalwart: listener {} speaks {} again", l.value.name, listener_protocol(want.protocol));
                    }
                    // Bind or PROXY networks changed too, not only the protocol.
                    if !listener_matches(want, &NetworkListener { protocol: want.protocol, ..l.value.clone() }) {
                        match want.proxy_from {
                            Some(ip) => {
                                println!("stalwart: listener {} bound to {addr}, behind nginx (PROXY headers from {ip})", l.value.name)
                            }
                            None => println!("stalwart: listener {} bound to {addr}", l.value.name),
                        }
                    }
                    restart = true;
                }
            }
        }
    }
    if restart {
        system::systemctl(&["restart", "stalwart"])?;
        s.wait_ready(60)?;
        println!("stalwart: restarted to apply the changes above");
    }
    for (zone, owner) in stale_srv(cfg, &s)? {
        Knot.remove(&zone, &owner, "SRV")?;
        println!("knot: removed {owner} SRV, which Stalwart no longer advertises");
    }
    Ok(())
}

// ---------- websites ----------

/// `posthold panel`: the unprivileged `posthold-web` user, with no
/// capabilities and no ports, and a read-only view of the system that hides
/// the secrets and the backup staging. It sees only `posthold.toml`, the
/// sites and their certificates (not the keys), plus the panel's key and
/// saved results; it writes only the panel's queue, its record of
/// sign-outs and its socket in `/run/posthold`. It is in the `www-data` group only to hand its socket to
/// nginx's workers. D-Bus's and systemd's sockets are hidden. The version
/// line restarts it after an upgrade.
fn panel_unit() -> String {
    format!(
        "# Generated by posthold {version}. Run `posthold apply` to regenerate.\n\
         [Unit]\n\
         Description=Posthold panel, behind nginx on {socket}\n\
         After=network-online.target stalwart.service\n\
         Wants=network-online.target\n\n\
         [Service]\n\
         Type=simple\n\
         ExecStart={bin} panel\n\
         Restart=always\n\
         RestartSec=2\n\
         User={user}\n\
         Group={user}\n\
         SupplementaryGroups={nginx}\n\
         RuntimeDirectory=posthold\n\
         RuntimeDirectoryMode=0755\n\
         CapabilityBoundingSet=\n\
         NoNewPrivileges=yes\n\
         ProtectSystem=strict\n\
         ProtectHome=yes\n\
         PrivateTmp=yes\n\
         PrivateDevices=yes\n\
         ProtectKernelTunables=yes\n\
         ProtectKernelModules=yes\n\
         ProtectKernelLogs=yes\n\
         ProtectControlGroups=yes\n\
         ProtectClock=yes\n\
         ProtectHostname=yes\n\
         ProtectProc=invisible\n\
         RestrictNamespaces=yes\n\
         RestrictRealtime=yes\n\
         RestrictSUIDSGID=yes\n\
         LockPersonality=yes\n\
         MemoryDenyWriteExecute=yes\n\
         RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX\n\
         SystemCallArchitectures=native\n\
         SystemCallFilter=@system-service\n\
         TemporaryFileSystem={secrets}:ro {state}:ro\n\
         BindReadOnlyPaths={config} {www} {certs} {panel}\n\
         BindPaths={queue} {sessions}\n\
         InaccessiblePaths=-/var/lib/stalwart -/var/lib/knot -/etc/stalwart -{local_repo} -/run/dbus -/run/knot {systemd_sockets}\n\n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        version = env!("CARGO_PKG_VERSION"),
        socket = paths::PANEL_SOCKET,
        bin = paths::POSTHOLD_BIN,
        user = paths::PANEL_USER,
        nginx = paths::NGINX_USER,
        secrets = paths::SECRETS_DIR,
        state = paths::STATE_DIR,
        config = paths::CONFIG,
        www = paths::WWW_DIR,
        certs = paths::CERTS_DIR,
        panel = paths::PANEL_DIR,
        queue = paths::PANEL_QUEUE,
        sessions = paths::PANEL_SESSIONS,
        local_repo = paths::LOCAL_REPO,
        systemd_sockets = SYSTEMD_SOCKETS.map(|p| format!("-{p}")).join(" "),
    )
}

/// systemd's sockets, hidden from `posthold panel`. Not all of
/// `/run/systemd`: systemd sets up the sandbox's mounts under it and fails
/// with status 226/NAMESPACE.
const SYSTEMD_SOCKETS: [&str; 4] = ["/run/systemd/private", "/run/systemd/userdb", "/run/systemd/journal", "/run/systemd/notify"];

const RENEW_SERVICE_UNIT: &str = "# Generated by posthold.\n\
[Unit]\n\
Description=Posthold website certificates\n\
After=network-online.target knot.service\n\
Wants=network-online.target\n\n\
[Service]\n\
Type=oneshot\n\
ExecStart=/usr/local/bin/posthold renew\n";

/// Hourly: a no-op while every certificate is current, and quick to catch a
/// domain whose nameserver change has just become visible.
const RENEW_TIMER_UNIT: &str = "# Generated by posthold.\n\
[Unit]\n\
Description=Posthold website certificates, hourly\n\n\
[Timer]\n\
OnCalendar=hourly\n\
RandomizedDelaySec=20m\n\
Persistent=true\n\n\
[Install]\n\
WantedBy=timers.target\n";

/// What `posthold panel` reads, and the queue it writes, with the mode and
/// owner each must have: root's, readable by its group; the queue is its
/// own. The certificates' keys are root's alone: nginx's master process
/// reads them as root. Files not made yet are left out.
fn panel_files() -> Vec<(String, u32, system::Owner)> {
    let mut files = vec![
        (paths::WWW_DIR.to_string(), 0o755, system::ROOT),
        (paths::CERTS_DIR.to_string(), 0o750, system::PANEL_READS),
        (paths::PANEL_DIR.to_string(), 0o750, system::PANEL_READS),
        (paths::PANEL_QUEUE.to_string(), 0o700, system::Owner(paths::PANEL_USER, paths::PANEL_USER)),
        (paths::PANEL_SESSIONS.to_string(), 0o700, system::Owner(paths::PANEL_USER, paths::PANEL_USER)),
    ];
    let mut certs: Vec<String> = std::fs::read_dir(paths::CERTS_DIR)
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .map(|e| e.path().to_string_lossy().into_owned())
        .collect();
    certs.sort();
    for file in certs {
        // Only chains are the panel's to read; keys, and anything else such as a
        // file an interrupted write left behind, are root's alone.
        let (mode, owner) = if file.ends_with(".crt") { (0o640, system::PANEL_READS) } else { (0o600, system::ROOT) };
        files.push((file, mode, owner));
    }
    for file in [paths::PANEL_KEY, paths::PANEL_STATUS, paths::PANEL_RESULTS, paths::PANEL_BACKUPS] {
        if std::path::Path::new(file).exists() {
            files.push((file.to_string(), 0o640, system::PANEL_READS));
        }
    }
    files
}

/// Posthold's additions to Debian's `nginx.service`. The socket between
/// `stream` and `http` lives in a runtime directory, which systemd removes
/// when nginx stops, also after a crash, and makes anew at every start: a
/// socket file left behind makes nginx fail with "still could not bind()".
/// And nginx comes back after a crash, as Posthold's own units do.
const NGINX_DROPIN: &str = "# Generated by posthold. Run `posthold apply` to regenerate.\n\
[Service]\n\
RuntimeDirectory=nginx-posthold\n\
RuntimeDirectoryMode=0755\n\
Restart=on-failure\n\
RestartSec=2\n";

/// Whether `unit` is enabled, disabled, masked, ...: `systemctl is-enabled`'s word.
fn unit_state(unit: &str) -> String {
    std::process::Command::new("systemctl")
        .args(["is-enabled", unit])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

fn active(unit: &str) -> bool {
    system::run("systemctl", &["is-active", "--quiet", unit]).is_ok()
}

/// Installs nginx, its stream module and logrotate when any is missing.
/// Debian's package starts nginx at once, with its own site on port 80; on
/// a server still running `posthold serve`, the daemon of earlier releases, that start fails, since the
/// daemon holds ports 443 and 80. So nginx is masked first, and [`web`]
/// unmasks it once Posthold's `nginx.conf` is in place.
fn nginx_packages() -> Result<()> {
    if [paths::NGINX_BIN, paths::NGINX_STREAM_MODULE, "/usr/sbin/logrotate"].iter().all(|f| std::path::Path::new(f).exists()) {
        return Ok(());
    }
    // Masked while nginx.conf is still Debian's, so the package can't start nginx
    // with its default site; `web` unmasks it once nginx.conf is Posthold's. An
    // nginx already running Posthold's configuration is never masked: a failed
    // install would leave it masked, and it would not come back after a reboot.
    let ours = std::fs::read_to_string(paths::NGINX_CONF).is_ok_and(|t| t.starts_with("# Generated by posthold"));
    if !ours {
        system::systemctl(&["mask", "nginx"])?;
    }
    install_nginx_packages()?;
    println!("web: installed {}", release::NGINX_PACKAGES.join(", "));
    Ok(())
}

fn install_nginx_packages() -> Result<()> {
    system::run("apt-get", &["-q", "update"])?;
    let mut args = vec!["-q", "-y", "--no-install-recommends", "install"];
    args.extend(release::NGINX_PACKAGES);
    std::process::Command::new("apt-get")
        .args(&args)
        .env("DEBIAN_FRONTEND", "noninteractive")
        .output()
        .map_err(|e| format!("apt-get: {e}"))
        .and_then(
            |o| {
                if o.status.success() { Ok(()) } else { Err(format!("apt-get install: {}", String::from_utf8_lossy(&o.stderr).trim())) }
            },
        )
}

/// Writes `nginx.conf` when it differs: to a file beside it first, which
/// `nginx -t` must accept, then renamed into place. `true` when it changed.
fn nginx_conf(cfg: &Config) -> Result<bool> {
    let text = NginxConf::new(cfg).render();
    if std::fs::read_to_string(paths::NGINX_CONF).is_ok_and(|old| old == text) {
        return Ok(false);
    }
    let staged = format!("{}.posthold-check", paths::NGINX_CONF);
    system::write_file(&staged, &text, 0o644, system::ROOT)?;
    // `nginx -t` binds the socket between `stream` and `http`, so its directory
    // must exist. systemd removes it while nginx is stopped, and adopts it at start.
    let run = std::path::Path::new(paths::NGINX_HTTPS_SOCKET).parent().expect("the socket is in a directory");
    std::fs::create_dir_all(run).map_err(|e| format!("{}: {e}", run.display()))?;
    let check = system::run(paths::NGINX_BIN, &["-t", "-q", "-c", &staged]);
    if let Err(e) = check {
        system::remove_file(&staged)?;
        return Err(format!("generated nginx.conf rejected: {e}"));
    }
    std::fs::rename(&staged, paths::NGINX_CONF).map_err(|e| format!("{}: {e}", paths::NGINX_CONF))?;
    println!("web: {} written", paths::NGINX_CONF);
    Ok(true)
}

/// Websites and port 443: their directories and certificates, nginx, the
/// panel and the renewal timer. On a server that ran `posthold serve`, this
/// is also the move to nginx: websites and webmail are down for a second.
pub fn web(cfg: &Config) -> Result<()> {
    web_dirs(cfg)?;
    caa(cfg)?;
    let issued = certificates(cfg).0;
    serve_web(cfg, issued)
}

/// The panel's user and sign-in key, and the folders the websites and the
/// panel use, with a folder for each site.
fn web_dirs(cfg: &Config) -> Result<()> {
    if system::system_user(paths::PANEL_USER, "/nonexistent")? {
        println!("web: created the {} user for the panel", paths::PANEL_USER);
    }
    for dir in [paths::WWW_DIR, paths::CERTS_DIR, paths::PANEL_DIR, paths::PANEL_QUEUE, paths::PANEL_SESSIONS] {
        std::fs::create_dir_all(dir).map_err(|e| format!("{dir}: {e}"))?;
    }
    let key_existed = std::path::Path::new(paths::PANEL_KEY).exists();
    let record_lost = sign_outs_record().is_err();
    // Without a readable record of sign-outs, cookies of users who signed out
    // would pass again once it is made anew: a new key ends every session
    // instead. The panel is stopped first, since it keeps the old key in
    // memory; `serve_web` starts it again.
    if !key_existed || record_lost {
        if key_existed && system::run("systemctl", &["is-active", "--quiet", "posthold-panel"]).is_ok() {
            system::systemctl(&["stop", "posthold-panel"])?;
        }
        system::write_file(paths::PANEL_KEY, &panel::new_key()?, 0o640, system::PANEL_READS)?;
        match key_existed {
            true => println!(
                "web: panel sign-in key replaced, since its record of sign-outs was missing or unreadable; everyone signs in again"
            ),
            false => println!("web: panel sign-in key created"),
        }
    }
    if record_lost {
        // Removing a name does not follow it, whatever the panel put there.
        match std::fs::remove_file(paths::PANEL_SIGN_OUTS) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(format!("{}: {e}", paths::PANEL_SIGN_OUTS)),
            _ => {}
        }
        new_sign_outs_record()?;
    }
    // A directory per site, so uploading means filling it in. Existing ones are left as they are.
    for (_, route) in web::routes(cfg).iter() {
        if let web::Route::Site(domain) = route {
            let dir = std::path::Path::new(paths::WWW_DIR).join(domain.as_str());
            if !dir.exists() {
                std::fs::create_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
                system::run("chmod", &["0755", &dir.to_string_lossy()])?;
                println!("web: created {} for the {domain} website", dir.display());
            }
        }
    }
    Ok(())
}

/// The panel's record of sign-outs, read without following a link.
fn sign_outs_record() -> Result<std::collections::HashMap<String, u64>> {
    use std::os::unix::fs::OpenOptionsExt;
    let path = paths::PANEL_SIGN_OUTS;
    let flags = (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32;
    let file = std::fs::OpenOptions::new().read(true).custom_flags(flags).open(path).map_err(|e| e.to_string())?;
    if !file.metadata().is_ok_and(|m| m.is_file()) {
        return Err("not a file".into());
    }
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut std::io::Read::take(file, 1 << 20), &mut bytes).map_err(|e| e.to_string())?;
    serde_json::from_slice(&bytes).map_err(|e| e.to_string())
}

/// An empty record of sign-outs, the panel's. Its folder is the panel's to
/// write, so root creates the file new, never through a name already there,
/// and hands it over by the open file.
fn new_sign_outs_record() -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let path = paths::PANEL_SIGN_OUTS;
    let failed = |e: std::io::Error| format!("{path}: {e}");
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).map_err(failed)?;
    std::io::Write::write_all(&mut file, b"{}").map_err(failed)?;
    let (uid, gid) = (system::uid(paths::PANEL_USER)?, system::gid(paths::PANEL_USER)?);
    std::os::unix::fs::fchown(&file, Some(uid), Some(gid)).map_err(failed)
}

/// What a server still running `posthold serve` needs for nginx to take its
/// ports: `web` without the CAA records and the certificate orders, which
/// need Stalwart and Knot. The certificates already on disk serve, and a
/// placeholder stands in for any missing one.
fn take_over_from_serve(cfg: &Config) -> Result<()> {
    web_dirs(cfg)?;
    serve_web(cfg, false)
}

/// Writes what nginx and the panel serve, and starts or reloads them.
/// `reload` says a certificate was just issued.
fn serve_web(cfg: &Config, mut reload: bool) -> Result<()> {
    // nginx loads every certificate it names, so each domain has a file before nginx.conf names it.
    for plan in web::routes(cfg).certs() {
        if acme::placeholder(&plan)? {
            println!("web: {}: a self-signed certificate until Let's Encrypt issues one", plan.domain);
            reload = true;
        }
    }
    let mut owned = false;
    for (file, mode, owner) in panel_files() {
        owned |= system::ensure_mode_owner(&file, mode, &owner)?;
    }
    if owned {
        println!("web: certificates and panel files readable by {}, queue owned by it; keys root's alone", paths::PANEL_USER);
    }

    nginx_packages()?;
    reload |= nginx_conf(cfg)?;

    // nginx takes what was just written now, not at the end of this step: a
    // later failure would leave the files right and nginx on the old ones, and
    // the next run, finding nothing to write, would not reload it.
    // A changed drop-in takes effect at a restart, not a reload.
    let dropin = system::write_file(paths::NGINX_DROPIN, NGINX_DROPIN, 0o644, system::ROOT)?;
    if dropin {
        system::systemctl(&["daemon-reload"])?;
    }
    // The daemon nginx replaces holds ports 443 and 80 until it stops.
    let daemon = std::path::Path::new(paths::OLD_SERVE_UNIT).exists();
    if daemon {
        let _ = system::systemctl(&["disable", "--now", "posthold-serve"]);
        println!("web: posthold serve stopped; nginx takes ports 443 and 80");
    }
    if unit_state("nginx") == "masked" {
        system::systemctl(&["unmask", "nginx"])?;
    }
    if unit_state("nginx") != "enabled" {
        system::systemctl(&["enable", "nginx"])?;
    }
    if !active("nginx") {
        // A failed start, such as after the ports were busy, stays failed until reset.
        let _ = system::systemctl(&["reset-failed", "nginx"]);
        system::systemctl(&["start", "nginx"])?;
        println!("web: nginx started on ports 443 and 80");
    } else if dropin {
        system::systemctl(&["restart", "nginx"])?;
        println!("web: nginx restarted with {}", paths::NGINX_DROPIN);
    } else if reload {
        system::systemctl(&["reload", "nginx"])?;
        println!("web: nginx reloaded");
    }
    system::wait_for("nginx on port 443", 30, || {
        std::net::TcpStream::connect_timeout(&"127.0.0.1:443".parse().expect("valid address"), std::time::Duration::from_secs(2))
            .map(|_| ())
            .map_err(|e| e.to_string())
    })?;
    if daemon {
        system::remove_file(paths::OLD_SERVE_UNIT)?;
        system::systemctl(&["daemon-reload"])?;
        println!("web: removed {}", paths::OLD_SERVE_UNIT);
    }

    let unit = system::write_file(paths::PANEL_UNIT, &panel_unit(), 0o644, system::ROOT)?;
    let a = system::write_file(paths::RENEW_SERVICE, RENEW_SERVICE_UNIT, 0o644, system::ROOT)?;
    let b = system::write_file(paths::RENEW_TIMER, RENEW_TIMER_UNIT, 0o644, system::ROOT)?;
    let qs = system::write_file(paths::QUEUE_SERVICE, QUEUE_SERVICE_UNIT, 0o644, system::ROOT)?;
    let qp = system::write_file(paths::QUEUE_PATH, QUEUE_PATH_UNIT, 0o644, system::ROOT)?;
    if unit || a || b || qs || qp {
        system::systemctl(&["daemon-reload"])?;
    }
    if a || b || system::run("systemctl", &["is-enabled", "--quiet", "posthold-renew.timer"]).is_err() {
        system::systemctl(&["enable", "--now", "posthold-renew.timer"])?;
        println!("web: hourly certificate renewal enabled");
    }
    if qs || qp || system::run("systemctl", &["is-enabled", "--quiet", "posthold-queue.path"]).is_err() {
        system::systemctl(&["enable", "--now", "posthold-queue.path"])?;
        println!("web: panel requests run as root through posthold-queue.path");
    } else if !active("posthold-queue.path") {
        // Stopped by systemd's start limit after failures.
        system::systemctl(&["reset-failed", "posthold-queue.path", "posthold-queue.service"])?;
        system::systemctl(&["start", "posthold-queue.path"])?;
        println!("web: posthold-queue.path restarted after failing");
    }

    if unit || !active("posthold-panel") {
        system::systemctl(&["enable", "posthold-panel"])?;
        system::systemctl(&["restart", "posthold-panel"])?;
        println!("web: posthold panel started on {}", paths::PANEL_SOCKET);
    } else {
        restart_panel_if_stale()?;
    }
    Ok(())
}

/// What differs from what `apply` sets up for the panel: its unit, the user
/// it runs as, the mode and owner of what it reads and writes, and a unit
/// of the daemon nginx replaced. Empty when nothing does.
fn panel_drift() -> Vec<String> {
    let mut drift = Vec::new();
    if std::path::Path::new(paths::OLD_SERVE_UNIT).exists() {
        drift.push(format!("{} is still installed", paths::OLD_SERVE_UNIT));
    }
    if std::fs::read_to_string(paths::PANEL_UNIT).ok().as_deref() != Some(panel_unit().as_str()) {
        drift.push(format!("{} is not this release's", paths::PANEL_UNIT));
    }
    let Ok(uid) = system::uid(paths::PANEL_USER) else {
        drift.push(format!("no {} user", paths::PANEL_USER));
        return drift;
    };
    if let Ok(pid) = system::run("systemctl", &["show", "--property=MainPID", "--value", "posthold-panel"]) {
        use std::os::unix::fs::MetadataExt;
        let pid = pid.trim();
        if pid != "0"
            && let Ok(m) = std::fs::metadata(format!("/proc/{pid}"))
            && m.uid() != uid
        {
            drift.push(format!("runs as uid {}, not {}", m.uid(), paths::PANEL_USER));
        }
    }
    for (file, mode, owner) in panel_files() {
        match system::has_mode_owner(&file, mode, &owner) {
            Ok(true) => {}
            Ok(false) => drift.push(format!("{file} is not {mode:o} {}:{}", owner.0, owner.1)),
            Err(e) => drift.push(e),
        }
    }
    drift
}

/// Whether the running panel sees the same `posthold.toml` as root. Its
/// unit mounts that one file into an otherwise hidden `/etc/posthold`, and
/// a mount keeps the file it was given: once a save or an editor replaces
/// the file, the panel reads the old one. Only a restart mounts the new
/// one. `false` when it can't tell.
fn panel_reads_current_config() -> bool {
    let Ok(pid) = system::run("systemctl", &["show", "--property=MainPID", "--value", "posthold-panel"]) else { return false };
    let seen = std::fs::read(format!("/proc/{}/root{}", pid.trim(), paths::CONFIG));
    matches!((seen, std::fs::read(paths::CONFIG)), (Ok(a), Ok(b)) if a == b)
}

/// Restarts a running panel that reads an older `posthold.toml` than root's
/// (see [`panel_reads_current_config`]). Run after anything that saves the
/// file. `true` when it restarted it; a stopped panel is left to [`web`].
pub fn restart_panel_if_stale() -> Result<bool> {
    if !active("posthold-panel") || panel_reads_current_config() {
        return Ok(false);
    }
    system::systemctl(&["restart", "posthold-panel"])?;
    println!("web: posthold panel restarted to read the changed {}", paths::CONFIG);
    Ok(true)
}

/// Orders missing or due certificates and says what happened.
/// Returns whether any was issued, and the domains that failed.
fn certificates(cfg: &Config) -> (bool, Vec<Fqdn>) {
    let (mut issued, mut failed) = (false, Vec::new());
    let now = acme::now();
    for (domain, outcome) in acme::ensure(cfg) {
        match outcome {
            acme::Outcome::Current => {}
            acme::Outcome::Issued(info) => {
                issued = true;
                println!(
                    "web: {domain}: certificate issued for {}, valid {} days",
                    info.names.iter().cloned().collect::<Vec<_>>().join(", "),
                    info.days_left(now)
                );
            }
            acme::Outcome::NotDelegated => {
                println!("web: {domain}: the certificate waits until resolvers see this server's nameservers; retried hourly")
            }
            acme::Outcome::Failed(e) => {
                println!("web: {domain}: certificate not issued: {e}; retried hourly");
                failed.push(domain);
            }
        }
    }
    (issued, failed)
}

/// `posthold renew`, hourly: certificates only, then a reload if any is new.
pub fn renew(cfg: &Config) -> Result<()> {
    // Stalwart may have registered its account since: pin it. A failure here
    // leaves the CAA records as they were, so ordering still goes ahead.
    if let Err(e) = caa(cfg) {
        println!("knot: CAA not updated: {e}");
    }
    let (issued, failed) = certificates(cfg);
    if issued && active("nginx") {
        system::systemctl(&["reload", "nginx"])?;
        println!("web: nginx reloaded with the new certificates");
    }
    if failed.is_empty() { Ok(()) } else { Err(format!("{} certificate(s) not issued", failed.len())) }
}

/// Stalwart's certificate for the hostname, as mail clients see it on IMAP:
/// trusted by this system's roots, and not near expiry. Stalwart orders and
/// renews it itself, so a missing one waits while the domain is not yet
/// delegated here, and fails after.
fn check_stalwart_certificate(cfg: &Config, s: &Stalwart, r: &mut Report) {
    let host = &cfg.hostname;
    let why = match probe::tls_chain(STALWART_IMAPS, host.as_str()) {
        Ok((chain, Ok(()))) => match acme::parse_der(&chain[0]) {
            Ok(info) => {
                let now = acme::now();
                let ok = now < info.overdue_after();
                let note = if ok { "" } else { "; Stalwart's renewal is failing, see `journalctl -u stalwart`" };
                r.check(ok, "stalwart", format!("certificate for {host}, {} days left{note}", info.days_left(now)))
                    .help(
                        format!("The mail certificate for {host} is not renewing"),
                        format!("It has {} days left. Mail clients warn, then refuse to connect, once it expires.", info.days_left(now)),
                    )
                    .fix(Fix::run("journalctl -u stalwart"));
                return;
            }
            Err(e) => e,
        },
        Ok((_, Err(e))) | Err(e) => e,
    };
    let no_provider = stalwart_acme(s).is_ok_and(|a| a.is_empty());
    let zone = cfg.zone_of(host).unwrap_or(host);
    let delegated = acme::delegated(cfg, host);
    if no_provider {
        r.check(
            false,
            "stalwart",
            format!("{host} has no trusted certificate ({why}): Stalwart has no ACME provider; `posthold apply` registers one"),
        )
        .help(
            format!("Mail on {host} has no trusted certificate"),
            "Mail clients warn or refuse to connect. Stalwart has no way to order one yet.",
        )
        .fix(Fix::run("posthold apply"));
    } else if !delegated {
        r.push(Level::Wait, "stalwart", format!("{host}: the certificate waits until resolvers see this server's nameservers"))
            .help(format!("The mail certificate for {host} waits for its nameservers"), format!("Resolvers don't see this server as {zone}'s nameserver yet. That can take up to a day after changing nameservers at the registrar."));
    } else {
        r.check(false, "stalwart", format!("{host} has no trusted certificate ({why}); see `journalctl -u stalwart`"))
            .help(
                format!("Mail on {host} has no trusted certificate"),
                "Mail clients warn or refuse to connect. Stalwart's log says why ordering failed.",
            )
            .fix(Fix::run("journalctl -u stalwart"));
    }
}

/// Where Stalwart answers IMAP with implicit TLS; check reads its certificate here.
const STALWART_IMAPS: &str = "127.0.0.1:993";

/// What `apply` sets in Stalwart outside the domains: listeners, the webmail
/// and Stalwart's own backup target. The outbound route is `check_outbound`'s. Changed in Stalwart's
/// web UI, they stay changed until `apply` runs.
fn check_stalwart_settings(s: &Stalwart, r: &mut Report) -> Result<()> {
    let listeners: Vec<NetworkListener> = s.get::<NetworkListener>("NetworkListener")?.into_iter().map(|o| o.value).collect();
    let drift = listener_drift(&listeners);
    let names = LISTENERS.iter().map(|l| l.name).collect::<Vec<_>>().join(", ");
    let mut off = Vec::new();
    for (what, list) in [("extra", &drift.extra), ("rebound", &drift.changed)] {
        if !list.is_empty() {
            off.push(format!("{what}: {}", list.join(", ")));
        }
    }
    if !drift.missing.is_empty() {
        off.push(format!("missing: {}", drift.missing.join(", ")));
    }
    let added = r.check(
        drift.is_empty(),
        "stalwart",
        if drift.is_empty() {
            format!("listens only on {names}, as Posthold binds them")
        } else {
            format!("listeners differ ({})", off.join("; "))
        },
    );
    if drift.missing.is_empty() {
        added
            .help(
                "Stalwart listens other than Posthold sets",
                "A listener was added or rebound outside Posthold. `posthold apply` removes or rebinds it and restarts Stalwart.",
            )
            .fix(Fix::run("posthold apply"));
    } else {
        added.help(
            "One of Stalwart's listeners is gone",
            "Mail clients or other servers can't reach that service. `posthold apply` does not create listeners: add it back in Stalwart's web UI, with the name shown.",
        );
    }

    let apps = s.get::<Application>("Application")?;
    let line = match apps.iter().find(|a| is_webmail(&a.value)).map(|a| &a.value) {
        None => Err(format!("no webmail at {WEBMAIL_PREFIX}")),
        Some(a) if !a.enable => Err(format!("webmail at {WEBMAIL_PREFIX} is turned off")),
        Some(a) if !webmail_current(a) => Err(format!("webmail at {WEBMAIL_PREFIX} is not the pinned Bulwark release")),
        Some(_) if !install::webmail_bundle_matches() => {
            Err(format!("webmail bundle {} does not match the pinned SHA-256", release::BULWARK_FILE))
        }
        Some(_) if let Some((_, what)) = install::webmail_access().into_iter().next() => Err(format!("webmail: {what}")),
        Some(_) if std::path::Path::new(release::BULWARK_RELOAD).exists() => {
            Err(format!("webmail at {WEBMAIL_PREFIX}: a new copy is saved but Stalwart has not loaded it"))
        }
        Some(_) => Ok(format!("webmail at {WEBMAIL_PREFIX} is the pinned Bulwark release, checked")),
    };
    r.check(line.is_ok(), "stalwart", line.unwrap_or_else(|e| e))
        .help("The webmail is not as Posthold sets it", format!("Users may find no webmail at {WEBMAIL_PREFIX}, or an older one."))
        .fix(Fix::run("posthold apply"));

    let retention = s.singleton("DataRetention", &["backupTarget"])?;
    match own_backup(&retention) {
        OwnBackup::Off => {
            r.check(true, "stalwart", "own scheduled backup off");
        }
        OwnBackup::Staging if system::run("systemctl", &["is-active", "--quiet", "posthold-backup.service"]).is_ok() => {
            r.push(Level::Wait, "stalwart", "own backup target set while the nightly backup runs");
        }
        OwnBackup::Staging | OwnBackup::Other => {
            r.check(false, "stalwart", "own scheduled backup is on")
                .help(
                    "Stalwart's own backup is on",
                    "Its scheduled backup writes copies of every mailbox that nobody uploads, filling the disk. Posthold's backup sets it only while it runs.",
                )
                .fix(Fix::run("posthold apply"));
        }
    }
    Ok(())
}

/// nginx, the panel, each website's certificate, and what port 443 and 80 answer.
fn check_web(cfg: &Config, r: &mut Report) {
    let running = active("nginx");
    r.check(running, "web", "nginx running")
        .help("Port 443 is not answering", "nginx is stopped, so websites, webmail over HTTPS and this panel are down.")
        .fix(Fix::run("systemctl restart nginx"));
    let conf = std::fs::read_to_string(paths::NGINX_CONF).ok().is_some_and(|text| text == NginxConf::new(cfg).render())
        && std::fs::read_to_string(paths::NGINX_DROPIN).ok().as_deref() == Some(NGINX_DROPIN);
    r.check(conf, "web", format!("{} and {} are as `posthold apply` writes them", paths::NGINX_CONF, paths::NGINX_DROPIN))
        .help(
            "nginx's settings differ from posthold.toml",
            "nginx.conf was edited by hand or not written since the last change, so websites or names may be served wrongly.",
        )
        .fix(Fix::run("posthold apply"));
    let panel = active("posthold-panel");
    r.check(panel, "web", "posthold panel running")
        .help("The panel is down", "posthold-panel is stopped, so this panel does not answer; websites and webmail still do.")
        .fix(Fix::run("systemctl restart posthold-panel"));
    let drift = panel_drift();
    r.check(
        drift.is_empty(),
        "web",
        if drift.is_empty() {
            format!("posthold panel runs as {}, with its own files", paths::PANEL_USER)
        } else {
            format!("posthold panel: {}; `posthold apply` fixes it", drift.join("; "))
        },
    )
    .help(
        "The panel's sandbox has drifted",
        "Its unit, its user or the files it reads are not as this release sets them, so it may fail to start or read its files.",
    )
    .fix(Fix::run("posthold apply"));
    if panel {
        r.check(panel_reads_current_config(), "web", format!("posthold panel reads the current {}", paths::CONFIG))
            .help("The panel has old settings", "It started before the last change to posthold.toml, so it shows the old domains.")
            .fix(Fix::run("posthold apply"));
    }
    r.check(
        system::run("systemctl", &["is-enabled", "--quiet", "posthold-renew.timer"]).is_ok(),
        "web",
        "hourly certificate renewal enabled",
    )
    .help("Website certificates are not renewing", "The hourly renewal is off, so certificates expire within 90 days.")
    .fix(Fix::run("posthold apply"));
    let routes = web::routes(cfg);
    let now = acme::now();
    let mut served = Vec::new();
    for plan in routes.certs() {
        let names = plan.names.iter().map(Fqdn::as_str).collect::<Vec<_>>().join(", ");
        match acme::read(&plan.domain) {
            Ok(Some(info)) if !info.covers(&plan) => {
                r.check(false, "web", format!("{}: certificate does not cover {names}; `posthold renew` orders a new one", plan.domain))
                    .help(
                        format!("{}'s certificate misses a name", plan.domain),
                        format!("It must cover {names}. Visitors to a missing name see a warning."),
                    )
                    .fix(Fix::run("posthold renew"));
            }
            Ok(Some(info)) => {
                let ok = now < info.overdue_after();
                r.check(
                    ok,
                    "web",
                    format!(
                        "{}: certificate for {names}, {} days left{}",
                        plan.domain,
                        info.days_left(now),
                        if ok { "" } else { "; renewal is failing, see `journalctl -u posthold-renew`" }
                    ),
                )
                .help(
                    format!("{}'s certificate is not renewing", plan.domain),
                    format!("It has {} days left. Visitors see a warning once it expires.", info.days_left(now)),
                )
                .fix(Fix::run("journalctl -u posthold-renew"));
                served.push(plan);
            }
            Ok(None) => match acme::delegated(cfg, &plan.domain) {
                true => {
                    r.check(false, "web", format!("{}: no certificate yet; see `journalctl -u posthold-renew`", plan.domain))
                        .help(
                            format!("{} has no certificate", plan.domain),
                            "Ordering one failed, so the site shows a self-signed certificate and visitors see a warning.",
                        )
                        .fix(Fix::run("journalctl -u posthold-renew"));
                }
                false => {
                    r.push(Level::Wait, "web", format!("{}: the certificate waits until resolvers see this server's nameservers", plan.domain))
                        .help(format!("{}'s certificate waits for its nameservers", plan.domain), format!("Resolvers don't see this server as {}'s nameserver yet. Until they do, the site uses a self-signed certificate. That can take up to a day after changing nameservers at the registrar.", plan.domain));
                }
            },
            Err(e) => {
                r.check(false, "web", format!("{}: {e}", plan.domain));
            }
        }
    }
    if !running {
        return;
    }
    // What port 443 answers: Stalwart for the hostname, the right certificate and page for each site.
    match probe::probe(cfg.hostname.as_str(), "/") {
        Ok(_) => r.check(true, "web", format!("{} reaches Stalwart through port 443", cfg.hostname)),
        Err(e) => r.check(false, "web", format!("{} through port 443: {e}", cfg.hostname)),
    };
    for plan in served {
        let (crt, _) = acme::files(&plan.domain);
        let want = std::fs::read(&crt).ok().and_then(|pem| probe::leaf_der(&pem));
        for name in &plan.names {
            let expect = match routes.route(Some(name.as_str())) {
                web::Route::Site(_) => 200,
                // Not signed in: to the sign-in.
                web::Route::Panel(_) => 303,
                _ => 308,
            };
            match probe::probe(name.as_str(), "/") {
                Ok(p) => r.check(
                    p.status == expect && Some(&p.leaf) == want.as_ref(),
                    "web",
                    format!(
                        "https://{name}/ answers {}{}",
                        p.status,
                        if Some(&p.leaf) == want.as_ref() { "" } else { " with a different certificate than the stored one" }
                    ),
                ),
                Err(e) => r.check(false, "web", format!("https://{name}/: {e}")),
            };
        }
    }
    match probe::probe_http(cfg.primary().as_str()) {
        Ok(location) => {
            r.check(location == format!("https://{}/", cfg.primary()), "web", format!("http://{}/ redirects to {location}", cfg.primary()))
        }
        Err(e) => r.check(false, "web", format!("http://{}/: {e}", cfg.primary())),
    };
}

// ---------- check ----------

/// `posthold check`: prints each finding as it is found; fails when any check failed.
pub fn check(cfg: &Config) -> Result<()> {
    let report = check_report(cfg, Report::echoing());
    if let Some(e) = report.error {
        return Err(e);
    }
    match report.fails() {
        0 => Ok(()),
        n => Err(format!("{n} check(s) failed")),
    }
}

/// Every check, into `r`. When one cannot run at all, such as when Stalwart
/// does not answer, the report keeps what it found and records why it stopped.
/// The disk and how the outside sees this server need no Stalwart, so they
/// run either way: a full disk is a common reason Stalwart stops.
pub fn check_report(cfg: &Config, mut r: Report) -> Report {
    if let Err(e) = run_checks(cfg, &mut r) {
        r.error = Some(e);
    }
    check_disk(cfg, &mut r);
    // Reverse DNS, port 25, and each zone's delegation and DS at its parent.
    crate::reach::check(cfg, &mut r);
    r
}

fn run_checks(cfg: &Config, r: &mut Report) -> Result<()> {
    let s = Stalwart::local()?;

    // Type drift: properties the server sends that the pinned types do not know.
    for (object, unknown) in [
        ("Domain", s.get::<Domain>("Domain")?.into_iter().flat_map(|o| o.unknown).collect::<Vec<_>>()),
        ("DnsServer", s.get::<DnsServer>("DnsServer")?.into_iter().flat_map(|o| o.unknown).collect()),
        ("NetworkListener", s.get::<NetworkListener>("NetworkListener")?.into_iter().flat_map(|o| o.unknown).collect()),
        ("Application", s.get::<Application>("Application")?.into_iter().flat_map(|o| o.unknown).collect()),
        ("MtaRoute", s.get::<MtaRoute>("MtaRoute")?.into_iter().flat_map(|o| o.unknown).collect()),
        ("MtaConnectionStrategy", s.get::<MtaConnectionStrategy>("MtaConnectionStrategy")?.into_iter().flat_map(|o| o.unknown).collect()),
        ("DkimSignature", s.get::<DkimSignature>("DkimSignature")?.into_iter().flat_map(|o| o.unknown).collect()),
        ("MailingList", s.get::<MailingList>("MailingList")?.into_iter().flat_map(|o| o.unknown).collect()),
    ] {
        let mut u = unknown;
        u.sort();
        u.dedup();
        u.retain(|k| !["dnsZoneFile", "publicKey", "emailAddress"].contains(&k.as_str())); // computed, read-only
        let enterprise: Vec<String> = u.iter().filter(|k| ENTERPRISE_FIELDS.contains(&k.as_str())).cloned().collect();
        u.retain(|k| !ENTERPRISE_FIELDS.contains(&k.as_str()));
        if !enterprise.is_empty() {
            r.push(Level::Info, "types", format!("x:{object}: enterprise-only fields ignored: {}", enterprise.join(", ")));
        }
        r.check(
            u.is_empty(),
            "types",
            format!(
                "x:{object} matches the pinned registry crate {}",
                if u.is_empty() { String::new() } else { format!("(unknown: {})", u.join(", ")) }
            ),
        );
    }

    // DNS: every record Stalwart intends is served by Knot, plus Posthold's own.
    // A failed read is a failure of its own, never taken for missing records.
    if let Err(e) = dns_checks(cfg, &s, r) {
        r.check(false, "dns", format!("records not checked: {e}"))
            .help(
                "DNS records could not be checked",
                "Posthold could not read the records Knot serves, usually because Knot is not running.",
            )
            .fix(Fix::run("systemctl restart knot"));
    }

    // Removals Knot may undo when it starts: Knot before 3.5.6 journals a
    // single value's removal in a way its journal merge loses. Posthold no
    // longer removes values that way; older releases did.
    for zone in cfg.zones() {
        match Knot.risky_removals(zone) {
            Ok(risky) if risky.is_empty() => {
                r.check(true, "dns", format!("{zone}: Knot's journal holds no removal a restart could undo"));
            }
            Ok(risky) => {
                let shown = match risky.len() {
                    0..=5 => risky.join("; "),
                    n => format!("{} and {} more", risky[..5].join("; "), n - 5),
                };
                r.push(Level::Warn, "dns", format!("{zone}: a Knot restart may serve removed records again: {shown}"))
                    .help(
                        format!("{zone} may get old DNS records back"),
                        "Knot 3.4 keeps some removals made by older Posthold releases in a form it can lose when it restarts, so records you removed could come back. Posthold no longer removes records that way. Until they are repaired, avoid restarting Knot.",
                    );
            }
            Err(e) => {
                r.push(Level::Warn, "dns", format!("{zone}: could not read Knot's journal: {e}"));
            }
        }
    }

    // Knot answers on port 53 itself: the reads above go through its control socket.
    for addr in knot::local_addrs(knot::host_has_ipv6()) {
        for transport in [Transport::Udp, Transport::Tcp] {
            let answer = dns::count_at(addr, transport, cfg.zone_of(cfg.primary()).unwrap_or(cfg.primary()).as_str(), dns::SOA);
            let detail = match &answer {
                Ok(1) => String::new(),
                Ok(n) => format!(" ({n} SOA records)"),
                Err(e) => format!(" ({e})"),
            };
            r.check(matches!(answer, Ok(1)), "dns", format!("Knot answers on {addr} over {transport}{detail}"))
                .help(
                    format!("The nameserver is not answering on {addr} over {transport}"),
                    "Resolvers that ask this way can't find your domains, so mail and websites fail for them.",
                )
                .fix(Fix::run("systemctl restart knot"));
        }
    }

    // postmaster@ each domain forwards to admin_email.
    let domains = s.get::<Domain>("Domain")?;
    let lists = s.get::<MailingList>("MailingList")?;
    for zone in &cfg.domains {
        let Some(domain) = domains.iter().find(|d| d.value.name == zone.as_str()) else { continue };
        let ok = lists.iter().any(|l| {
            l.value.name == POSTMASTER
                && stalwart::id_str(&l.value.domain_id) == domain.id
                && l.value.recipients.contains(&cfg.admin_email.to_string())
        });
        r.check(ok, "stalwart", format!("postmaster@{zone} forwards to {}", cfg.admin_email))
            .help(
                format!("postmaster@{zone} reaches no one"),
                format!("Reports about {zone}'s mail are sent there; they should reach {}.", cfg.admin_email),
            )
            .fix(Fix::run("posthold apply"));
    }

    // Advertised services match what is served.
    let unserved = unserved_services(&s)?;
    r.check(
        unserved.is_empty(),
        "stalwart",
        format!(
            "advertises only services Posthold serves{}",
            if unserved.is_empty() { String::new() } else { format!(" (also: {})", unserved.join(", ")) }
        ),
    );
    check_stalwart_settings(&s, r)?;
    match stale_srv(cfg, &s) {
        Ok(stale) => r.check(
            stale.is_empty(),
            "dns",
            format!(
                "no SRV records Stalwart no longer intends{}",
                if stale.is_empty() {
                    String::new()
                } else {
                    format!(" (stale: {})", stale.iter().map(|(_, o)| o.as_str()).collect::<Vec<_>>().join(", "))
                }
            ),
        ),
        Err(e) => r.check(false, "dns", format!("SRV records not checked: {e}")),
    };

    // DKIM: until a key is active, outbound mail is unsigned. Stalwart activates
    // a key once it sees the key's DNS record through its resolver.
    for (zone, keys) in dkim_keys(cfg, &s)? {
        let (mut active, mut pending) = (0, 0);
        for (selector, stage) in keys {
            match stage {
                DkimRotationStage::Active => {
                    active += 1;
                    r.check(true, "dkim", format!("{zone}: key {selector} active"));
                }
                DkimRotationStage::Pending => {
                    pending += 1;
                    r.push(
                        Level::Wait,
                        "dkim",
                        format!("{zone}: key {selector} pending; mail from {zone} is unsigned until a key is active"),
                    )
                    .help(
                        format!("{zone}'s signing key is pending"),
                        format!("Mail from {zone} goes out unsigned until Stalwart sees the key in DNS and turns it on."),
                    );
                }
                DkimRotationStage::Retiring | DkimRotationStage::Retired => {}
            }
        }
        if active + pending == 0 {
            r.check(false, "dkim", format!("{zone} has no active or pending key"))
                .help(
                    format!("{zone} has no signing key"),
                    format!("Mail from {zone} goes out unsigned and is more likely to land in spam."),
                )
                .fix(Fix::run("posthold apply"));
        }
    }

    // System hostname matches posthold.toml.
    let host = system_hostname().unwrap_or_default();
    r.check(
        host == cfg.hostname.as_str(),
        "system",
        format!("hostname is {host}{}", if host == cfg.hostname.as_str() { String::new() } else { format!(", not {}", cfg.hostname) }),
    )
    .help(format!("The server calls itself {host}"), format!("It should be {}, the name mail is sent from.", cfg.hostname))
    .fix(Fix::run("posthold apply"));

    let hosts = std::fs::read_to_string(paths::ETC_HOSTS).unwrap_or_default();
    r.check(hosts_file(&hosts, &cfg.hostname) == hosts, "system", format!("/etc/hosts names {} at 127.0.1.1", cfg.hostname))
        .help("/etc/hosts is out of date", format!("It should name {} at 127.0.1.1.", cfg.hostname))
        .fix(Fix::run("posthold apply"));

    check_outbound(cfg, &s, r)?;
    check_stalwart_certificate(cfg, &s, r);

    // Websites and port 443.
    check_web(cfg, r);
    check_panel(cfg, &s, r);

    // Backups: a snapshot from the last night, here and in the bucket.
    if cfg.backup.is_off() {
        r.push(Level::Warn, "backup", "off; set `local = true` under [backup] or run `posthold backup setup`")
            .help("Backups are off", "Nothing is copied, so a lost disk or a mistake loses mail for good.")
            .fix(Fix::run("posthold backup setup"));
    } else {
        check_backups(cfg, r);
    }

    // Blocklists: a listing is a warning, since most receivers still accept the mail.
    let mut clear = Vec::new();
    for outcome in crate::blocklist::check(cfg) {
        match outcome {
            crate::blocklist::Outcome::Clear(list) => clear.push(list),
            crate::blocklist::Outcome::Listed(item, list, removal) => {
                r.push(Level::Warn, "blocklist", format!("{item} is listed on {list}; ask for removal at {removal}"))
                    .help(
                        format!("{item} is on the {list} blocklist"),
                        "Some receivers reject mail from listed addresses or file it as spam. Ask the list to remove it.",
                    )
                    .fix(Fix::Open { url: removal.to_string() });
            }
            crate::blocklist::Outcome::Unchecked(list, why) => {
                r.push(Level::Info, "blocklist", format!("could not check {list}: {why}"));
            }
        }
    }
    if !clear.is_empty() {
        r.check(true, "blocklist", format!("not listed on {}", clear.join(", ")));
    }

    // Firewall loaded.
    r.check(system::run("nft", &["list", "table", "inet", "posthold"]).is_ok(), "firewall", "posthold ruleset loaded")
        .help("The firewall is not loaded", "Every port on this server is open to the internet.")
        .fix(Fix::run("posthold apply"));

    // Nightly status mail.
    r.check(
        system::run("systemctl", &["is-enabled", "--quiet", "posthold-report.timer"]).is_ok(),
        "report",
        format!("nightly status mail to {} enabled", cfg.admin_email),
    )
    .help("The nightly status mail is off", format!("{} won't hear about problems until someone opens this page.", cfg.admin_email))
    .fix(Fix::run("posthold apply"));
    Ok(())
}

fn join(values: &std::collections::BTreeSet<String>) -> String {
    values.iter().cloned().collect::<Vec<_>>().join(", ")
}

/// How Stalwart sends: the route and source address `outbound` implies and,
/// with `ipv6`, that the address is on this host and its PTR names the
/// hostname. Gmail refuses IPv6 mail from an address without one.
fn check_outbound(cfg: &Config, s: &Stalwart, r: &mut Report) -> Result<()> {
    let (strategy, local_ips) = outbound(cfg);
    let routes: Vec<MtaRoute> = s.get::<MtaRoute>("MtaRoute")?.into_iter().map(|o| o.value).collect();
    let route_ok = routes_off(&routes, strategy).is_empty();
    let strategies = s.get::<MtaConnectionStrategy>("MtaConnectionStrategy")?;
    let source_ok = strategies.iter().filter(|c| c.value.name == CONNECTION_STRATEGY).all(|c| c.value.local_ips == local_ips);
    let what = match cfg.ipv6 {
        Some(ip) => format!("mail goes out over IPv4, then IPv6 from {ip}"),
        None => "mail goes out over IPv4 only".to_string(),
    };
    r.check(route_ok && source_ok, "stalwart", format!("{what}{}", if route_ok && source_ok { "" } else { "; `posthold apply` sets it" }))
        .help(
            "Stalwart sends mail another way than posthold.toml says",
            "Mail sent over an address without matching DNS records is refused by Gmail and others.",
        )
        .fix(Fix::run("posthold apply"));
    let Some(ip) = cfg.ipv6 else { return Ok(()) };
    let host = &cfg.hostname;
    let on_host = std::net::UdpSocket::bind((ip.addr(), 0)).is_ok();
    let where_ = if on_host { "is on this host" } else { "is on no network interface here; correct ipv6 in posthold.toml" };
    r.check(on_host, "system", format!("{ip} {where_}"))
        .help(
            format!("{ip} is not on this server"),
            "posthold.toml sets it as the IPv6 address, but no network interface has it, so mail and DNS over IPv6 fail. Correct ipv6 in posthold.toml, or remove it, then run `posthold apply`.",
        );
    let fix = format!("Ask your hosting provider to set the reverse DNS of {ip} to {host}.");
    match dns::ptr(std::net::IpAddr::V6(ip.addr())) {
        Ok(names) if names.iter().any(|n| n == host.as_str()) => {
            r.check(true, "dns", format!("reverse DNS of {ip} is {host}"));
        }
        Ok(names) => {
            let found = if names.is_empty() { "none".to_string() } else { names.join(", ") };
            r.check(false, "dns", format!("reverse DNS of {ip} is {found}, not {host}; set it at your hosting provider")).help(
                format!("{ip} has no reverse DNS for {host}"),
                format!("Gmail refuses mail sent over IPv6 from an address without it. {fix}"),
            );
        }
        Err(e) => {
            r.push(Level::Warn, "dns", format!("could not look up the reverse DNS of {ip}: {e}")).help(
                format!("The reverse DNS of {ip} is unknown"),
                format!("It should be {host}: Gmail refuses mail sent over IPv6 without it."),
            );
        }
    }
    Ok(())
}

/// The panel's sign-in in Stalwart, and root's worker for its requests.
fn check_panel(cfg: &Config, s: &Stalwart, r: &mut Report) {
    let Some(name) = panel::hostname(cfg) else {
        r.push(Level::Info, "panel", format!("none: admin.{} is taken by a [[record]] or the hostname", cfg.primary()));
        return;
    };
    let want = panel_client_value(&name);
    match s.get::<OAuthClient>("OAuthClient") {
        Ok(clients) => {
            let ok = clients.iter().any(|c| c.value.client_id == panel::CLIENT_ID && same_panel_client(&c.value, &want));
            r.check(
                ok,
                "panel",
                format!("sign-in through Stalwart for https://{name}{}", if ok { "" } else { "; `posthold apply` registers it" }),
            )
            .help("Signing in to this panel may fail", "Stalwart doesn't know the panel as it should.")
            .fix(Fix::run("posthold apply"));
        }
        Err(e) => {
            r.check(false, "panel", format!("sign-in: {e}"));
        }
    }
    r.check(std::path::Path::new(paths::PANEL_KEY).exists(), "panel", "cookie key present");
    match sign_outs_record() {
        Ok(_) => r.check(true, "panel", "record of sign-outs readable"),
        Err(e) => r
            .check(false, "panel", format!("record of sign-outs {}: {e}", paths::PANEL_SIGN_OUTS))
            .help(
                "Nobody can sign in to the panel",
                "The panel refuses every session while it cannot read who signed out. `posthold apply` makes a new record and a new key, which signs everyone out.",
            )
            .fix(Fix::run("posthold apply")),
    };
    let enabled = system::run("systemctl", &["is-enabled", "--quiet", "posthold-queue.path"]).is_ok();
    let active = system::run("systemctl", &["is-active", "--quiet", "posthold-queue.path"]).is_ok();
    r.check(
        enabled && active,
        "panel",
        format!(
            "requests run as root through posthold-queue.path{}",
            if enabled && active { "" } else { "; `posthold apply` restarts it, see `journalctl -u posthold-queue`" }
        ),
    )
    .help("\"Run check now\" won't run", "The panel hands checks to root through a queue, and nothing is reading it.")
    .fix(Fix::run("posthold apply"));
}

/// Disk use above which `check` warns, and above which it fails.
const DISK_WARN: u64 = 85;
const DISK_FAIL: u64 = 95;

/// The volumes that hold mail, zones and the local backup copy, each once.
fn check_disk(cfg: &Config, r: &mut Report) {
    let mut dirs = vec!["/var/lib"];
    if cfg.backup.local {
        dirs.push(if std::path::Path::new(paths::LOCAL_REPO).exists() { paths::LOCAL_REPO } else { "/var/backups" });
    }
    let mut seen = Vec::new();
    for path in dirs {
        let stat = match rustix::fs::statvfs(path) {
            Ok(stat) => stat,
            Err(e) => {
                r.push(Level::Info, "system", format!("could not read the disk use of {path}: {e}"));
                continue;
            }
        };
        if seen.contains(&stat.f_fsid) {
            continue;
        }
        seen.push(stat.f_fsid);
        let (used, free) = disk_use(stat.f_blocks, stat.f_bfree, stat.f_bavail);
        let free_bytes = free.saturating_mul(stat.f_frsize);
        let line = format!("{path} is {used}% full ({} free)", backup::bytes(free_bytes));
        let level = if used > DISK_FAIL {
            Level::Fail
        } else if used > DISK_WARN {
            Level::Warn
        } else {
            Level::Ok
        };
        r.push(level, "system", line).help(
            format!("The disk is {used}% full"),
            format!("{path} has {} left. When it fills up, mail can't be received and backups stop.", backup::bytes(free_bytes)),
        );
    }
}

/// Percent used, rounded up as `df` does, and the blocks an ordinary user may still use.
fn disk_use(blocks: u64, free: u64, available: u64) -> (u64, u64) {
    let used = blocks.saturating_sub(free);
    let total = used + available;
    if total == 0 {
        return (0, available);
    }
    (used.saturating_mul(100).div_ceil(total), available)
}

/// Both copies: a snapshot from the last night, and the bucket's lock.
fn check_backups(cfg: &Config, r: &mut Report) {
    r.check(system::run("systemctl", &["is-enabled", "--quiet", "posthold-backup.timer"]).is_ok(), "backup", "nightly timer enabled")
        .help("Nightly backups are off", "The timer that runs them is disabled, so no new copies are made.")
        .fix(Fix::run("posthold apply"));
    // The line `check` prints, and the panel's title and detail should it fail.
    let fresh = |r: &mut Report, store: backup::Store, what: &str, copy: &str| {
        let reach = match store {
            backup::Store::Local(_) => "Posthold couldn't open the backup repository on this disk.",
            backup::Store::S3(_) => "The bucket answers, but Posthold couldn't read the backup in it.",
        };
        let (ok, line, title, detail) = match backup::newest_age_hours(&store) {
            Ok(Some(h)) => (
                h < backup::MAX_AGE_HOURS,
                format!("{what}: newest snapshot is {h} h old (limit {} h)", backup::MAX_AGE_HOURS),
                format!("The {copy} is {h} hours old"),
                format!("The nightly backup should keep it under {} hours. Its log says why it didn't.", backup::MAX_AGE_HOURS),
            ),
            Ok(None) => (
                false,
                format!("{what}: no snapshot yet"),
                format!("There is no {copy} yet"),
                "The first one is made at 03:30, or now with `posthold backup`.".to_string(),
            ),
            Err(e) => (false, format!("{what}: {e}"), format!("The {copy} can't be read"), format!("{reach} The error is below.")),
        };
        r.check(ok, "backup", line).help(title, detail).fix(Fix::run("journalctl -u posthold-backup"));
    };
    if cfg.backup.local {
        fresh(r, backup::Store::Local(paths::LOCAL_REPO), "local", "copy on this server");
    } else {
        r.push(Level::Info, "backup", "no copy on this server (local = false)");
    }
    match &cfg.backup.s3 {
        None => {
            r.push(Level::Warn, "backup", "no off-site copy; run `posthold backup setup`")
                .help(
                    "Backups stay on this server",
                    "If its disk dies, mail and settings are gone. An S3 bucket keeps a copy that can't be deleted.",
                )
                .fix(Fix::run("posthold backup setup"));
        }
        Some(target) => {
            // The bucket first: when it doesn't answer, the checks below
            // fail for the same reason, and one problem is enough.
            let lock = match backup::bucket_lock(target) {
                Ok(lock) => lock,
                Err(e) => {
                    let (title, detail, fix) = bucket_problem(target, &e);
                    r.check(false, "backup", format!("bucket {}: {e}", target.bucket)).help(title, detail).fix(fix);
                    return;
                }
            };
            fresh(r, backup::Store::S3(target), "S3", "off-site copy");
            match lock {
                s3::LockState::Default(l) => r.check(
                    l.days >= 30,
                    "backup",
                    format!(
                        "bucket {} locks new objects for {} days ({}{})",
                        target.bucket,
                        l.days,
                        l.mode.to_lowercase(),
                        if l.mode == "GOVERNANCE" { "; a key allowed to bypass governance can still delete" } else { "" }
                    ),
                ),
                _ => r
                    .check(false, "backup", format!("bucket {} does not lock new objects", target.bucket))
                    .help(
                        format!("The bucket {} doesn't lock backups", target.bucket),
                        "Anyone with its key could delete every copy. Object lock must be on for the bucket.",
                    )
                    .fix(Fix::run("posthold backup setup")),
            };
            match backup::bucket_lifecycle(target) {
                Ok(ok) => r
                    .check(ok, "backup", format!("bucket {} removes unused data once unlocked (lifecycle rule)", target.bucket))
                    .help(
                        format!("The bucket {} keeps old data forever", target.bucket),
                        "Without its lifecycle rule, storage grows and so does the bill.",
                    )
                    .fix(Fix::run("posthold backup setup")),
                Err(e) => r.check(false, "backup", format!("bucket {} lifecycle: {e}", target.bucket)),
            };
        }
    }
}

/// What an admin needs to know when the bucket can't be asked: a title, why,
/// and what to do.
fn bucket_problem(target: &crate::config::BackupTarget, e: &backup::BucketError) -> (String, String, Fix) {
    use backup::BucketError::{Keys, S3};
    use s3::S3Error::{Refused, Unreachable, Unreadable};
    let bucket = &target.bucket;
    let setup = Fix::run("posthold backup setup");
    match e {
        Keys(_) => (
            "The bucket's keys are missing on this server".into(),
            "Posthold keeps them in /etc/posthold/backup.toml. Enter them again.".into(),
            setup,
        ),
        S3(Unreachable { .. }) => (
            "The bucket doesn't answer".into(),
            format!(
                "Nothing answers at {}. If the provider has an outage, the nightly backup tries again; if the address changed, enter the new one.",
                target.endpoint
            ),
            setup,
        ),
        S3(Refused { code, .. }) if ["InvalidAccessKeyId", "SignatureDoesNotMatch", "AccessDenied"].contains(&code.as_str()) => (
            format!("The bucket {bucket} refuses Posthold's key"),
            "The key was deleted, changed or lost its permissions at the provider. Create a new key there and enter it.".into(),
            setup,
        ),
        S3(Refused { code, .. }) if code == "NoSuchBucket" => (
            format!("The bucket {bucket} is gone"),
            format!("The provider at {} has no bucket by that name. Create one with object lock and enter it.", target.endpoint),
            setup,
        ),
        S3(Refused { code, .. })
            if ["AuthorizationHeaderMalformed", "PermanentRedirect", "IllegalLocationConstraintException"].contains(&code.as_str()) =>
        {
            (
                format!("The bucket {bucket} is in another region"),
                format!(
                    "Posthold asks in region {}, and the provider says the bucket is elsewhere. Enter the right region.",
                    target.region
                ),
                setup,
            )
        }
        S3(Refused { status, .. }) => (
            format!("The bucket {bucket} answers with an error"),
            format!("The provider refused with HTTP {status}. Its error is below."),
            Fix::run("journalctl -u posthold-backup"),
        ),
        S3(Unreadable(_)) => (
            format!("The bucket {bucket} answers in a way Posthold can't read"),
            "Its answer is below.".into(),
            Fix::run("journalctl -u posthold-backup"),
        ),
    }
}

/// The `[[record]]` tables that collide with an RRset Stalwart publishes, with why.
fn record_conflicts(cfg: &Config, s: &Stalwart) -> Result<Vec<String>> {
    if cfg.records.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for (zone, intended) in stalwart_intended(cfg, s)? {
        let owns_txt = |owner: &str| record_type(zone.as_str(), owner, "TXT") != Some(DnsRecordType::Spf);
        for r in cfg.records.iter().filter(|r| crate::records::zone_of(cfg, &r.name) == Some(&zone)) {
            if let Some(why) = crate::records::stalwart_conflict(r, &intended, owns_txt) {
                out.push(format!("record {r}: {why}"));
            }
        }
    }
    Ok(out)
}

/// `check`'s DNS findings, read from Knot. Stops at the first read that fails.
fn dns_checks(cfg: &Config, s: &Stalwart, r: &mut Report) -> Result<()> {
    for conflict in record_conflicts(cfg, s)? {
        r.check(false, "dns", conflict);
    }
    for (zone, total, missing) in crate::records::status(cfg)? {
        let note = if missing.is_empty() { String::new() } else { format!(" (missing: {}); run `posthold apply`", missing.join(", ")) };
        r.check(missing.is_empty(), "dns", format!("{zone}: {} of {total} custom records served{note}", total - missing.len()))
            .help(
                format!("Some of {zone}'s own DNS records are missing"),
                format!("{} of the [[record]] tables in posthold.toml are not served.", missing.len()),
            )
            .fix(Fix::run("posthold apply"));
    }
    for StalwartDns { zone: name, intended, missing } in dns_status(cfg, s)? {
        let total = intended.len();
        r.check(missing.is_empty(), "dns", format!("{name}: {} of {total} RRsets Stalwart intends are served{}", total - missing.len(), if missing.is_empty() { String::new() } else { format!(" (missing: {})", missing.join(", ")) }))
            .help(format!("Some of {name}'s mail records are missing"), "Records Stalwart needs for mail, such as MX, SPF or DKIM, are not served. Mail to or from this domain may fail or land in spam.")
            .fix(Fix::run("posthold apply"));
        // One line per RRset, not per record: served exactly as Posthold writes it.
        let mut own: std::collections::BTreeMap<(Fqdn, &str), std::collections::BTreeSet<String>> = Default::default();
        for rec in own_records(cfg, &name).iter().filter(|rec| !matches!(rec.rdata, Rdata::Soa { .. })) {
            own.entry((rec.owner.clone(), rec.rdata.rtype())).or_default().insert(rec.rdata.text());
        }
        for ((owner, rtype), want) in own {
            let served = Knot.rrset(&name, owner.as_str(), rtype)?;
            let detail = match (served == want, served.is_empty()) {
                (true, _) => String::new(),
                (false, true) => " (missing); `posthold apply` writes it".to_string(),
                (false, false) => format!(" ({}, not {}); `posthold apply` writes it", join(&served), join(&want)),
            };
            r.check(served == want, "dns", format!("{owner} {rtype} served{detail}"))
                .help(
                    format!("{owner}'s {rtype} record is out of date"),
                    "Mail, websites or DNS lookups for it may reach the wrong address or none.",
                )
                .fix(Fix::run("posthold apply"));
        }
        for (owner, rdata, why) in stale_addresses(cfg, &name)? {
            r.check(
                false,
                "dns",
                format!("{owner} {} {} still served; {why}, so `posthold apply` removes it", rdata.rtype(), rdata.text()),
            )
            .help(format!("{owner} still has an old address"), "Clients that use it may reach an address this server no longer answers on.")
            .fix(Fix::run("posthold apply"));
        }
        match stalwart_acme(s) {
            Ok(stalwart) => {
                let accounts = zone_accounts(cfg, &name, &stalwart, acme::stored_account().as_ref());
                let want: std::collections::BTreeSet<String> = caa_records(&name, &accounts).iter().map(|r| r.rdata.text()).collect();
                let served = Knot.rrset(&name, name.as_str(), "CAA")?;
                if accounts.iter().any(|a| a.uri.is_empty()) && served == want {
                    r.push(Level::Wait, "dns", format!("{name} CAA pins no ACME account until each is registered"));
                } else {
                    let who = match (!stalwart.is_empty(), accounts.len() > stalwart.len()) {
                        (true, true) => "Stalwart's and Posthold's ACME accounts",
                        (true, false) => "Stalwart's ACME account",
                        (false, true) => "Posthold's ACME account",
                        (false, false) => "no ACME account",
                    };
                    r.check(
                        served == want,
                        "dns",
                        format!("{name} CAA pins {who}{}", if served == want { "" } else { "; `posthold apply` writes it" }),
                    );
                }
            }
            Err(e) => {
                r.check(false, "dns", format!("{name} CAA: {e}"));
            }
        }
        r.managed.extend(managed(cfg, &name, &intended)?);
        match Knot.ds(&name)? {
            Some(ds) => r.ds(name.as_str(), &ds),
            None => {
                r.check(false, "dnssec", format!("{name} has no CDS record"))
                    .help(format!("{name} is not signed yet"), "Knot has not published the key the registrar needs for DNSSEC.")
                    .fix(Fix::run("posthold apply"));
            }
        }
    }
    Ok(())
}

/// The `[[record]]` tables, once none collides with Stalwart's records.
fn custom_records(cfg: &Config) -> Result<()> {
    let conflicts = record_conflicts(cfg, &Stalwart::local()?)?;
    if !conflicts.is_empty() {
        return Err(format!("custom DNS records not published:\n  {}", conflicts.join("\n  ")));
    }
    crate::records::apply(cfg)
}

/// A zone's RRsets Stalwart publishes, and those Knot does not serve.
pub struct StalwartDns {
    pub zone: Fqdn,
    pub intended: Vec<Rrset>,
    /// `owner type`, for messages.
    pub missing: Vec<String>,
}

/// [`StalwartDns`] for each zone. Stalwart's zone file lists every record
/// type; only those in `publishRecords` count.
pub fn dns_status(cfg: &Config, s: &Stalwart) -> Result<Vec<StalwartDns>> {
    let mut out = Vec::new();
    for (name, intended) in stalwart_intended(cfg, s)? {
        let mut missing = Vec::new();
        for (owner, rtype) in &intended {
            if Knot.rrset(&name, owner, rtype)?.is_empty() {
                missing.push(format!("{owner} {rtype}"));
            }
        }
        out.push(StalwartDns { zone: name, intended, missing });
    }
    Ok(out)
}

/// The RRsets the DNS page lists as kept for the admin, as Knot serves
/// them: Posthold's (its own records and the CAA), then Stalwart's.
fn managed(cfg: &Config, zone: &Fqdn, intended: &[Rrset]) -> Result<Vec<Managed>> {
    let mut ours: Vec<Rrset> = own_records(cfg, zone)
        .iter()
        .filter(|r| !matches!(r.rdata, Rdata::Soa { .. }))
        .map(|r| (r.owner.to_string(), r.rdata.rtype().to_string()))
        .chain([(zone.to_string(), "CAA".to_string())])
        .collect();
    ours.sort();
    ours.dedup();
    let entry = |(name, rtype): &Rrset, by| -> Result<Managed> {
        Ok(Managed {
            zone: zone.to_string(),
            name: name.clone(),
            rtype: rtype.clone(),
            values: without_custom(cfg, name, rtype, Knot.rrset(zone, name, rtype)?),
            by,
        })
    };
    let theirs = intended.iter().filter(|r| !ours.contains(r)).map(|r| entry(r, Keeper::Stalwart));
    ours.iter().map(|r| entry(r, Keeper::Posthold)).chain(theirs).collect()
}

/// `served` without the values `[[record]]` asks for at `name` and `rtype`:
/// a custom TXT can share an RRset with Stalwart's SPF, and it is the
/// admin's, listed under their records, not kept for them.
fn without_custom(cfg: &Config, name: &str, rtype: &str, served: std::collections::BTreeSet<String>) -> Vec<String> {
    let custom: Vec<String> =
        cfg.records.iter().filter(|r| r.name.as_str() == name && r.data.rtype() == rtype).map(|r| r.data.rdata().text()).collect();
    served.into_iter().filter(|v| !custom.contains(v)).collect()
}

fn in_zone(owner: &str, zone: &str) -> bool {
    owner == zone || owner.ends_with(&format!(".{zone}"))
}

/// The Stalwart record type an RRset in its zone file comes from, by owner and type.
/// `None` for one this table does not know: it is always checked.
fn record_type(zone: &str, owner: &str, rtype: &str) -> Option<DnsRecordType> {
    use DnsRecordType::*;
    let sub = if owner == zone { Some("") } else { owner.strip_suffix(&format!(".{zone}")) };
    Some(match (rtype, sub) {
        ("TLSA", _) => Tlsa,
        ("MX", _) => Mx,
        ("SRV", _) => Srv,
        ("CAA", _) => Caa,
        ("TXT", Some("_domainkey")) => Dkim2Policy,
        ("TXT", Some(s)) if s.ends_with("._domainkey") => Dkim,
        ("TXT", Some("_dmarc")) => Dmarc,
        ("TXT", Some("_smtp._tls")) => TlsRpt,
        (_, Some("mta-sts" | "_mta-sts")) => MtaSts,
        (_, Some("ua-auto-config" | "_ua-auto-config")) => AutoConfig,
        (_, Some("autoconfig")) => AutoConfigLegacy,
        (_, Some("autodiscover")) => AutoDiscover,
        ("TXT", _) => Spf,
        _ => return None,
    })
}

/// (owner, type) pairs from Stalwart's computed zone-file text. Owners keep
/// underscore labels (`_dmarc`, `_25._tcp`), which hostnames may not have.
fn intended_rrsets(zone_file: &str) -> Vec<Rrset> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    for line in zone_file.lines() {
        if depth == 0 {
            let mut f = line.split_whitespace();
            if let (Some(owner), Some("IN"), Some(t)) = (f.next(), f.next(), f.next()) {
                out.push((owner.trim_end_matches('.').to_ascii_lowercase(), t.to_string()));
            }
        }
        depth += line.matches('(').count() as i32 - line.matches(')').count() as i32;
    }
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_adds_an_aaaa_beside_each_a() {
        let mut cfg: Config = toml::from_str(include_str!("../posthold.example.toml")).unwrap();
        let zone = cfg.primary().clone();
        let addresses = |cfg: &Config| -> Vec<(String, &'static str)> {
            own_records(cfg, &zone)
                .into_iter()
                .filter(|r| matches!(r.rdata, Rdata::A(_) | Rdata::Aaaa(_)))
                .map(|r| (r.owner.to_string(), r.rdata.rtype()))
                .collect()
        };
        // Without ipv6: A records only, and mail over IPv4 only.
        let a_only = addresses(&cfg);
        assert!(!a_only.is_empty() && a_only.iter().all(|(_, t)| *t == "A"));
        assert_eq!(outbound(&cfg), (MtaIpStrategy::V4Only, List::default()));
        // With it: the same names, each with an AAAA too.
        cfg.ipv6 = Some("2a01:4f8:c17::1".to_string().try_into().unwrap());
        let both = addresses(&cfg);
        let names = |t: &str| both.iter().filter(|(_, rt)| *rt == t).map(|(n, _)| n.clone()).collect::<Vec<_>>();
        assert_eq!(names("A"), a_only.iter().map(|(n, _)| n.clone()).collect::<Vec<_>>());
        assert_eq!(names("AAAA"), names("A"));
        for name in
            ["mail.example.com", "ns1.mail.example.com", "ns2.mail.example.com", "example.com", "www.example.com", "admin.example.com"]
        {
            assert!(names("AAAA").iter().any(|n| n == name), "{name}: {both:?}");
        }
        let aaaa = own_records(&cfg, &zone).into_iter().find(|r| r.rdata.rtype() == "AAAA").unwrap();
        assert_eq!(aaaa.rdata.text(), "2a01:4f8:c17::1");
        let (strategy, ips) = outbound(&cfg);
        assert_eq!(strategy, MtaIpStrategy::V4ThenV6);
        assert_eq!(serde_json::to_value(&ips).unwrap(), json!({ "0": { "localIp": "2a01:4f8:c17::1", "ehloHostname": null } }));
        // A [[record]] may not take an AAAA Posthold now publishes.
        cfg.records.push(toml::from_str("name = \"www.example.com\"\ntype = \"AAAA\"\nvalue = \"2a01:4f8::2\"").unwrap());
        assert!(cfg.validate().unwrap_err().contains("Posthold publishes the AAAA records"));
        cfg.ipv6 = None;
        cfg.validate().unwrap();
    }

    #[test]
    fn nginx_gets_a_fresh_socket_directory_at_every_start() {
        let dir = std::path::Path::new(paths::NGINX_HTTPS_SOCKET).parent().unwrap();
        assert_eq!(dir, std::path::Path::new("/run/nginx-posthold"));
        assert!(NGINX_DROPIN.lines().any(|l| l == "RuntimeDirectory=nginx-posthold"));
        assert!(NGINX_DROPIN.lines().any(|l| l == "Restart=on-failure"));
    }

    #[test]
    fn upgrades_keep_posthold_conffiles() {
        // unattended-upgrade's dpkg_conffile_prompt() looks for exactly this option.
        assert!(AUTO_UPGRADES.lines().any(|l| l == "Dpkg::Options { \"--force-confold\"; };"));
        assert!(AUTO_UPGRADES.contains("APT::Periodic::Unattended-Upgrade \"1\";"));
    }

    #[test]
    fn the_panel_runs_unprivileged_with_no_capabilities() {
        let unit = panel_unit();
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
    fn the_panel_owns_only_the_queue_and_its_sign_outs_and_reads_no_key() {
        let files = panel_files();
        let owned: Vec<&str> = files.iter().filter(|(_, _, o)| o.0 != "root").map(|(f, _, _)| f.as_str()).collect();
        assert_eq!(owned, [paths::PANEL_QUEUE, paths::PANEL_SESSIONS]);
        // Nothing it reads is writable by its group or by anyone.
        assert!(files.iter().all(|(_, mode, _)| mode & 0o022 == 0));
        // Certificates' keys, wherever they are, are root's alone.
        assert!(files.iter().filter(|(f, _, _)| f.ends_with(".key")).all(|(_, mode, o)| *mode == 0o600 && *o == system::ROOT));
    }

    #[test]
    fn disk_use_as_df_shows_it() {
        // 1000 blocks, 100 free, 50 of those reserved for root: 900 of 950 usable are used.
        assert_eq!(disk_use(1000, 100, 50), (95, 50));
        assert_eq!(disk_use(1000, 1000, 1000), (0, 1000));
        assert_eq!(disk_use(0, 0, 0), (0, 0));
        assert_eq!(disk_use(3, 2, 2), (34, 2)); // rounded up
    }

    #[test]
    fn managed_leaves_out_the_admins_own_values() {
        let records = "\n[[record]]\nname = \"example.com\"\ntype = \"TXT\"\nvalue = \"verify=1\"\n";
        let cfg: Config = toml::from_str(&format!("{}{records}", include_str!("../posthold.example.toml"))).unwrap();
        let served: std::collections::BTreeSet<String> = ["\"verify=1\"", "\"v=spf1 mx -all\""].map(String::from).into();
        assert_eq!(without_custom(&cfg, "example.com", "TXT", served.clone()), ["\"v=spf1 mx -all\""]);
        assert_eq!(without_custom(&cfg, "example.org", "TXT", served.clone()).len(), 2);
        assert_eq!(without_custom(&cfg, "example.com", "MX", served).len(), 2);
    }

    #[test]
    fn bucket_problems_by_kind() {
        use crate::{backup::BucketError, config::BackupTarget, s3::S3Error};
        let target = BackupTarget {
            endpoint: "https://fsn1.your-objectstorage.com".to_string().try_into().unwrap(),
            region: "fsn1".into(),
            bucket: "phbackup".to_string().try_into().unwrap(),
        };
        let refused = |status, code: &str| {
            BucketError::S3(S3Error::Refused { request: "S3 GET /phbackup?object-lock=".into(), status, code: code.into() })
        };
        let title = |e: BucketError| bucket_problem(&target, &e).0;
        assert_eq!(
            title(BucketError::S3(S3Error::Unreachable { request: "S3 GET".into(), error: "No route to host".into() })),
            "The bucket doesn't answer"
        );
        assert_eq!(title(refused(403, "InvalidAccessKeyId")), "The bucket phbackup refuses Posthold's key");
        assert_eq!(title(refused(403, "SignatureDoesNotMatch")), "The bucket phbackup refuses Posthold's key");
        assert_eq!(title(refused(404, "NoSuchBucket")), "The bucket phbackup is gone");
        assert_eq!(title(refused(400, "AuthorizationHeaderMalformed")), "The bucket phbackup is in another region");
        assert_eq!(title(refused(500, "InternalError")), "The bucket phbackup answers with an error");
        assert_eq!(title(BucketError::Keys("no such file".into())), "The bucket's keys are missing on this server");
        // What the admin runs: setup for anything a new endpoint, key or bucket fixes.
        assert_eq!(bucket_problem(&target, &refused(404, "NoSuchBucket")).2, Fix::run("posthold backup setup"));
        assert_eq!(bucket_problem(&target, &refused(500, "InternalError")).2, Fix::run("journalctl -u posthold-backup"));
    }
    use registry::schema::enums::DnsRecordType;

    fn id(s: &str) -> registry::schema::prelude::Id {
        crate::stalwart::id(s).unwrap()
    }

    #[test]
    fn unserved_service_names_match_stalwart() {
        // The names `x:SystemSettings` uses as keys of `services`.
        assert_eq!(UNSERVED.map(service_name), ["pop3".to_string(), "managesieve".to_string()]);
    }

    #[test]
    fn hosts_file_names_the_host() {
        let host: Fqdn = "mail.example.com".to_string().try_into().unwrap();
        let cloud = "127.0.0.1 localhost\n127.0.1.1 debian-1gb-hel1-1 debian-1gb-hel1-1\n::1 localhost ip6-localhost\n";
        let fixed = hosts_file(cloud, &host);
        assert_eq!(fixed, "127.0.0.1 localhost\n127.0.1.1\tmail.example.com mail\n::1 localhost ip6-localhost\n");
        assert_eq!(hosts_file(&fixed, &host), fixed);
        assert_eq!(hosts_file("127.0.0.1 localhost\n", &host), "127.0.0.1 localhost\n127.0.1.1\tmail.example.com mail\n");
        assert_eq!(hosts_file("127.0.1.1 a\n127.0.1.1 b\n", &host), "127.0.1.1\tmail.example.com mail\n");
    }

    #[test]
    fn check_counts_underscore_names_and_published_types_only() {
        let zone = "example.com. IN MX 10 mail.example.com.\n\
_dmarc.example.com. IN TXT \"v=DMARC1; p=reject\"\n\
v1-ed25519-20261216._domainkey.example.com. IN TXT (\n  \"v=DKIM1; k=ed25519; \"\n  \"p=abc\" )\n\
_25._tcp.mail.example.com. IN TLSA 3 1 1 ab\n\
_domainkey.example.com. IN TXT \"v=DKIM2\"\n\
mail.example.com. IN TXT \"v=spf1 a -all\"\n";
        let rr = intended_rrsets(zone);
        assert_eq!(rr.len(), 6);
        let types: Vec<_> = rr.iter().map(|(o, t)| record_type("example.com", o, t)).collect();
        use DnsRecordType::*;
        assert_eq!(types, vec![Some(Tlsa), Some(Dmarc), Some(Dkim2Policy), Some(Mx), Some(Spf), Some(Dkim)]);
        let p = DnsManagementProperties::default().publish_records;
        let counted = rr.iter().filter(|(o, t)| record_type("example.com", o, t).is_none_or(|t| p.contains(&t))).count();
        assert_eq!(counted, 4);
        assert!(!in_zone("_dmarc.notexample.com", "example.com"));
    }

    #[test]
    fn wanted_dns_leaves_caa_to_posthold() {
        let DnsManagement::Automatic(p) = wanted_dns(id("b"), None) else { panic!("not automatic") };
        assert!(!p.publish_records.contains(&DnsRecordType::Caa));
        assert!(p.publish_records.contains(&DnsRecordType::Mx));
        assert!(!knot::STALWART_TYPES.contains(&"CAA"));
    }

    fn texts(records: &[Record]) -> Vec<String> {
        records.iter().map(|r| r.rdata.text()).collect()
    }

    #[test]
    fn caa_pins_every_account() {
        let zone: Fqdn = "example.com".to_string().try_into().unwrap();
        let le = |uri: &str| AcmeAccount { uri: uri.into(), issuers: vec!["letsencrypt.org".into()] };
        let records = caa_records(&zone, &[le("https://acme/acct/1"), le("https://acme/acct/2")]);
        assert_eq!(
            texts(&records),
            vec![
                "0 iodef \"mailto:postmaster@example.com\"",
                "0 issue \"letsencrypt.org;accounturi=https://acme/acct/1\"",
                "0 issue \"letsencrypt.org;accounturi=https://acme/acct/2\"",
            ]
        );
        assert!(records.iter().all(|r| r.owner == zone && r.ttl == 300));
        // An unregistered account: no pins, or its first order would be refused.
        assert_eq!(texts(&caa_records(&zone, &[le("https://acme/acct/1"), le("")])), vec!["0 iodef \"mailto:postmaster@example.com\""]);
    }

    #[test]
    fn caa_issuer_is_the_directory_domain() {
        assert_eq!(acme::caa_issuer("https://acme-v02.api.letsencrypt.org/directory"), "letsencrypt.org");
        assert_eq!(acme::caa_issuer("https://localhost:14000/dir"), "localhost");
    }

    #[test]
    fn same_dns_ignores_order_but_not_missing_records() {
        let want = wanted_dns(id("b"), None);
        let DnsManagement::Automatic(p) = &want else { unreachable!() };
        let mut reversed = p.clone();
        reversed.publish_records.inner_mut().reverse();
        assert!(same_dns(&DnsManagement::Automatic(reversed), &want));

        let mut no_mx = p.clone();
        no_mx.publish_records.inner_mut().retain(|r| *r != DnsRecordType::Mx);
        assert!(!same_dns(&DnsManagement::Automatic(no_mx), &want));

        let mut other_server = p.clone();
        other_server.dns_server_id = id("c");
        assert!(!same_dns(&DnsManagement::Automatic(other_server), &want));

        // A subdomain moving into its parent's zone, or out of it.
        let parent: Fqdn = "example.org".to_string().try_into().unwrap();
        assert!(!same_dns(&wanted_dns(id("b"), Some(&parent)), &want));
        assert!(!same_dns(&want, &wanted_dns(id("b"), Some(&parent))));
    }

    /// A listener as Stalwart would return it.
    fn listener(name: &str, protocol: NetworkListenerProtocol, bind: &str, proxy: Option<&str>) -> NetworkListener {
        NetworkListener {
            name: name.into(),
            protocol,
            bind: serde_json::from_value(json!({ bind: true })).unwrap(),
            override_proxy_trusted_networks: serde_json::from_value(proxy.map_or(json!({}), |ip| json!({ ip: true }))).unwrap(),
            ..Default::default()
        }
    }

    fn as_posthold_keeps() -> Vec<NetworkListener> {
        LISTENERS.iter().map(|l| listener(l.name, l.protocol, l.bind, l.proxy_from)).collect()
    }

    #[test]
    fn listeners_as_apply_leaves_them_have_no_drift() {
        let have = as_posthold_keeps();
        assert!(LISTENERS.iter().zip(&have).all(|(want, l)| listener_matches(want, l)));
        assert!(listener_drift(&have).is_empty());
    }

    #[test]
    fn listener_drift_names_extra_rebound_and_missing() {
        let mut have = as_posthold_keeps();
        have.retain(|l| l.name != "imaps");
        have.push(listener("pop3s", NetworkListenerProtocol::Pop3, "[::]:995", None));
        let smtp = have.iter_mut().find(|l| l.name == "smtp").unwrap();
        *smtp = listener("smtp", NetworkListenerProtocol::Smtp, "0.0.0.0:25", None);
        let https = have.iter_mut().find(|l| l.name == "https").unwrap();
        *https = listener("https", NetworkListenerProtocol::Http, paths::STALWART_HTTPS, None); // no PROXY networks
        let http = have.iter_mut().find(|l| l.name == "http").unwrap();
        http.protocol = NetworkListenerProtocol::Smtp;
        assert_eq!(
            listener_drift(&have),
            ListenerDrift {
                extra: vec!["pop3s".into()],
                changed: vec!["smtp".into(), "https".into(), "http".into()],
                missing: vec!["imaps"]
            }
        );
    }

    #[test]
    fn listener_patch_writes_the_protocol_it_compares() {
        let want = LISTENERS.iter().find(|l| l.name == "http").unwrap();
        assert_eq!(listener_patch(want)["protocol"], json!(listener_protocol(NetworkListenerProtocol::Http)));
        assert_eq!(listener_protocol(NetworkListenerProtocol::Smtp), "smtp");
        let mut have = listener(want.name, NetworkListenerProtocol::Smtp, want.bind, want.proxy_from);
        assert!(!listener_matches(want, &have));
        have.protocol = want.protocol;
        assert!(listener_matches(want, &have));
    }

    #[test]
    fn routes_off_names_only_mx_routes_with_another_strategy() {
        let mx = |name: &str, s: MtaIpStrategy| {
            MtaRoute::Mx(registry::schema::structs::MtaRouteMx { name: name.into(), ip_lookup_strategy: s, ..Default::default() })
        };
        let local: MtaRoute = serde_json::from_value(json!({ "@type": "Local", "name": "local" })).unwrap();
        let routes = [mx("mx", MtaIpStrategy::V4Only), mx("other", MtaIpStrategy::V6ThenV4), local];
        assert_eq!(routes_off(&routes, MtaIpStrategy::V4Only), ["other"]);
        assert!(routes_off(&routes[..1], MtaIpStrategy::V4Only).is_empty());
        assert_eq!(routes_off(&routes, MtaIpStrategy::V4ThenV6), ["mx", "other"]);
    }

    #[test]
    fn webmail_is_found_by_prefix_and_current_only_when_on_at_the_pin() {
        let app = |prefix: &str, url: &str, enable: bool| Application {
            url_prefix: serde_json::from_value(json!({ prefix: true })).unwrap(),
            resource_url: url.into(),
            enable,
            ..Default::default()
        };
        assert!(is_webmail(&app(WEBMAIL_PREFIX, "", false)));
        assert!(!is_webmail(&app("/other", &release::bulwark_resource(), true)));
        assert!(webmail_current(&app(WEBMAIL_PREFIX, &release::bulwark_resource(), true)));
        assert!(!webmail_current(&app(WEBMAIL_PREFIX, &release::bulwark_resource(), false)));
        // The download address itself is not current: Stalwart would fetch unchecked code.
        assert!(!webmail_current(&app(WEBMAIL_PREFIX, release::BULWARK_URL, true)));
        assert!(!webmail_current(&app(WEBMAIL_PREFIX, "https://example.org/old.zip", true)));
    }

    #[test]
    fn own_backup_tells_off_from_postholds_staging_and_anything_else() {
        assert_eq!(own_backup(&json!({ "backupTarget": { "@type": "Disabled" } })), OwnBackup::Off);
        let staging = json!({ "backupTarget": { "@type": "FileSystem", "path": paths::STAGED_STALWART } });
        assert_eq!(own_backup(&staging), OwnBackup::Staging);
        let elsewhere = json!({ "backupTarget": { "@type": "FileSystem", "path": "/var/backups" } });
        assert_eq!(own_backup(&elsewhere), OwnBackup::Other);
        assert_eq!(own_backup(&json!({ "backupTarget": { "@type": "S3" } })), OwnBackup::Other);
        assert_eq!(own_backup(&json!({})), OwnBackup::Other);
    }
}
