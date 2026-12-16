//! `posthold apply` and `posthold check`: reconcile the system with
//! `posthold.toml`, and report where it differs.
//!
//! `apply` is split into the parts `install` runs at different moments:
//! system files, Knot, then Stalwart. Each part only writes differences.

use crate::{
    config::{Config, Fqdn},
    firewall::Ruleset,
    knot::{self, Knot, KnotConf, Rdata, Record, TsigKey},
    dns::{self, Transport},
    paths, release,
    stalwart::Stalwart,
    system,
};
use registry::schema::{
    enums::{DnsRecordType, NetworkListenerProtocol, ServiceProtocol},
    enums::{DkimRotationStage, MtaIpStrategy},
    structs::{Application, DkimSignature, DnsManagement, DnsManagementProperties, DnsServer, Domain, MailingList, MtaRoute, NetworkListener},
};
use serde_json::json;
use std::net::SocketAddr;

pub type Result<T> = std::result::Result<T, String>;

/// The listeners Posthold allows, by name. All others are removed.
/// Posthold itself talks to Stalwart over the loopback-only HTTP listener.
const LISTENERS: [(&str, NetworkListenerProtocol, &str); 5] = [
    ("smtp", NetworkListenerProtocol::Smtp, "[::]:25"),
    ("submissions", NetworkListenerProtocol::Smtp, "[::]:465"),
    ("imaps", NetworkListenerProtocol::Imap, "[::]:993"),
    ("https", NetworkListenerProtocol::Http, "[::]:443"),
    ("http", NetworkListenerProtocol::Http, "127.0.0.1:8080"),
];

/// Fields behind Stalwart's `enterprise` feature (Stalwart Enterprise License).
/// The release binary has them; Posthold builds without that feature, so it
/// leaves them at their defaults and never writes them.
const ENTERPRISE_FIELDS: [&str; 3] = ["memberTenantId", "directoryId", "allowScimProvisioning"];

const WEBMAIL_PREFIX: &str = "/webmail";
const POSTMASTER: &str = "postmaster";

/// Services Stalwart advertises (SRV records, autoconfig) that Posthold does not
/// serve: their listeners are removed and the firewall drops their ports.
const UNSERVED: [ServiceProtocol; 2] = [ServiceProtocol::Pop3, ServiceProtocol::Managesieve];

fn service_name(p: ServiceProtocol) -> String {
    serde_json::to_value(p).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default()
}

/// Advertised services Posthold does not serve.
fn unserved_services(s: &Stalwart) -> Result<Vec<String>> {
    let settings = s.singleton("SystemSettings", &["services"])?;
    Ok(UNSERVED.iter().map(|p| service_name(*p)).filter(|n| settings["services"].get(n).is_some()).collect())
}

/// SRV records in Knot that Stalwart no longer intends. Stalwart rewrites the
/// RRsets it generates but never deletes one it stopped generating.
fn stale_srv(cfg: &Config, s: &Stalwart) -> Result<Vec<(Fqdn, String)>> {
    let wire = s.call(json!([["x:Domain/get", {"properties": ["name", "dnsZoneFile"]}, "0"]]))?;
    let mut out = Vec::new();
    for d in wire[0]["list"].as_array().into_iter().flatten() {
        let name: Fqdn = d["name"].as_str().unwrap_or_default().to_string().try_into()?;
        if !cfg.domains.contains(&name) {
            continue;
        }
        let intended: Vec<String> = intended_rrsets(d["dnsZoneFile"].as_str().unwrap_or_default())
            .into_iter()
            .filter(|(_, t)| t == "SRV")
            .map(|(o, _)| o)
            .collect();
        for owner in Knot.owners(&name, "SRV") {
            if !intended.contains(&owner) {
                out.push((name.clone(), owner));
            }
        }
    }
    Ok(out)
}

pub fn apply(cfg: &Config) -> Result<()> {
    system_files(cfg)?;
    knot(cfg)?;
    stalwart(cfg)?;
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
        && system::write_file(paths::CLOUD_INIT_HOSTNAME, "# Generated by posthold.\npreserve_hostname: true\nmanage_etc_hosts: false\n", 0o644, system::ROOT)?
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
    let upgrades = "// Generated by posthold.\nAPT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n";
    if system::write_file(paths::AUTO_UPGRADES, upgrades, 0o644, system::ROOT)? {
        println!("system: unattended security upgrades enabled");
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

/// Each hosted domain's DKIM keys: (selector, stage).
fn dkim_keys(cfg: &Config, s: &Stalwart) -> Result<Vec<(Fqdn, Vec<(String, DkimRotationStage)>)>> {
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

/// The records Stalwart publishes for every domain: its own default set,
/// CAA included. Install's bootstrap creates the first domain without CAA.
fn wanted_dns(dns_server_id: registry::schema::prelude::Id) -> DnsManagement {
    DnsManagement::Automatic(DnsManagementProperties { dns_server_id, ..Default::default() })
}

fn same_dns(have: &DnsManagement, want: &DnsManagement) -> bool {
    match (have, want) {
        (DnsManagement::Automatic(h), DnsManagement::Automatic(w)) => {
            h.dns_server_id == w.dns_server_id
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

/// Posthold's own records for one zone: SOA, NS, and A records for names in the zone.
pub fn own_records(cfg: &Config, zone: &Fqdn) -> Vec<Record> {
    let ns1 = cfg.hostname.child("ns1");
    let ns2 = cfg.hostname.child("ns2");
    let rname: Fqdn = format!("hostmaster.{zone}").try_into().expect("valid name");
    let mut r = vec![
        Record { owner: zone.clone(), ttl: 3600, rdata: Rdata::Soa { mname: ns1.clone(), rname } },
        Record { owner: zone.clone(), ttl: 3600, rdata: Rdata::Ns(ns1.clone()) },
        Record { owner: zone.clone(), ttl: 3600, rdata: Rdata::Ns(ns2.clone()) },
    ];
    for name in [&cfg.hostname, &ns1, &ns2] {
        if name.is_in(zone) {
            r.push(Record { owner: name.clone(), ttl: 3600, rdata: Rdata::A(cfg.ipv4.addr()) });
        }
    }
    r
}

pub fn tsig_secret() -> Result<String> {
    std::fs::read_to_string(paths::TSIG_KEY).map(|s| s.trim().to_string()).map_err(|e| format!("{}: {e}", paths::TSIG_KEY))
}

/// `knot.conf` and Posthold's own records in every zone.
pub fn knot(cfg: &Config) -> Result<()> {
    let conf = KnotConf { stalwart_key: TsigKey { id: "stalwart", secret: tsig_secret()? }, zones: cfg.domains.clone(), ipv6: knot::host_has_ipv6() };
    if Knot.write_conf(&conf)? {
        println!("knot: configuration updated");
    }
    for zone in &cfg.domains {
        for change in Knot.ensure(zone, &own_records(cfg, zone))? {
            println!("knot: {zone}: {change}");
        }
    }
    Ok(())
}

// ---------- Stalwart ----------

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
    let dns_id_typed: registry::schema::prelude::Id = serde_json::from_str(&json!(dns_id).to_string()).map_err(|e| e.to_string())?;
    let domains = s.get::<Domain>("Domain")?;
    for want in &cfg.domains {
        let automatic = wanted_dns(dns_id_typed.clone());
        match domains.iter().find(|d| d.value.name == want.as_str()) {
            None => {
                let d = Domain { name: want.to_string(), dns_management: automatic, ..Default::default() };
                let id = s.create("Domain", &d)?;
                println!("stalwart: created domain {want} ({id})");
            }
            Some(d) if !same_dns(&d.value.dns_management, &automatic) => {
                s.update("Domain", &d.id, json!({ "dnsManagement": automatic }))?;
                println!("stalwart: {want}: DNS records published automatically via Knot, CAA included");
            }
            Some(_) => {}
        }
    }

    // postmaster@ each domain: required by RFC 5321, and where DMARC, TLS-RPT
    // and CAA reports go. A list forwarding to admin_email. Stalwart 1.3.0 does
    // not rewrite the envelope sender (no SRS), so forwarded mail fails SPF at
    // the admin's mailbox and arrives only if its sender signed it with DKIM.
    let domains = s.get::<Domain>("Domain")?;
    let lists = s.get::<MailingList>("MailingList")?;
    for zone in &cfg.domains {
        let Some(domain) = domains.iter().find(|d| d.value.name == zone.as_str()) else { continue };
        let domain_id: registry::schema::prelude::Id = serde_json::from_str(&json!(domain.id).to_string()).map_err(|e| e.to_string())?;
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

    // Outbound mail over IPv4 only: Posthold publishes no AAAA record, no IPv6
    // reverse DNS and no IPv6 in SPF, so mail sent over IPv6 would fail checks.
    for route in s.get::<MtaRoute>("MtaRoute")? {
        if let MtaRoute::Mx(mx) = &route.value
            && mx.ip_lookup_strategy != MtaIpStrategy::V4Only
        {
            s.update("MtaRoute", &route.id, json!({ "ipLookupStrategy": MtaIpStrategy::V4Only }))?;
            println!("stalwart: route {} delivers over IPv4 only", mx.name);
        }
    }

    // Webmail: Bulwark Lite at the pinned version.
    let apps = s.get::<Application>("Application")?;
    let webmail = apps.iter().find(|a| serde_json::to_value(&a.value.url_prefix).ok().is_some_and(|p| p.get(WEBMAIL_PREFIX).is_some()));
    match webmail {
        None => {
            let app = Application {
                description: "Bulwark Webmail".into(),
                resource_url: release::BULWARK_URL.into(),
                url_prefix: serde_json::from_value(json!({ WEBMAIL_PREFIX: true })).map_err(|e| e.to_string())?,
                ..Default::default()
            };
            s.create("Application", &app)?;
            s.action("UpdateApps")?;
            println!("stalwart: webmail installed at {WEBMAIL_PREFIX}");
        }
        Some(a) if a.value.resource_url != release::BULWARK_URL || !a.value.enable => {
            s.update("Application", &a.id, json!({ "resourceUrl": release::BULWARK_URL, "enable": true }))?;
            s.action("UpdateApps")?;
            println!("stalwart: webmail updated");
        }
        Some(_) => {}
    }

    // Advertised services: only those Posthold serves. Stalwart reads this
    // list at start, so a change needs the restart below.
    let mut restart = false;
    let unserved = unserved_services(&s)?;
    if !unserved.is_empty() {
        let patch: serde_json::Map<String, serde_json::Value> = unserved.iter().map(|n| (format!("services/{n}"), serde_json::Value::Null)).collect();
        s.update("SystemSettings", "singleton", serde_json::Value::Object(patch))?;
        println!("stalwart: stopped advertising {}", unserved.join(", "));
        restart = true;
    }

    // Listeners: exactly the five Posthold allows.
    for l in s.get::<NetworkListener>("NetworkListener")? {
        match LISTENERS.iter().find(|(name, _, _)| *name == l.value.name) {
            None => {
                s.destroy("NetworkListener", &l.id)?;
                println!("stalwart: removed listener {} ({:?})", l.value.name, l.value.protocol);
                restart = true;
            }
            Some((_, proto, bind)) => {
                let addr: SocketAddr = bind.parse().expect("valid address");
                let want = json!({ addr.to_string(): true });
                if l.value.protocol != *proto || serde_json::to_value(&l.value.bind).ok() != Some(want) {
                    s.update("NetworkListener", &l.id, json!({ "bind": { bind.to_string(): true } }))?;
                    println!("stalwart: listener {} bound to {bind}", l.value.name);
                    restart = true;
                }
            }
        }
    }
    if restart {
        system::systemctl(&["restart", "stalwart"])?;
        s.wait_ready(60)?;
        println!("stalwart: restarted to apply listener and service changes");
    }
    for (zone, owner) in stale_srv(cfg, &s)? {
        Knot.remove(&zone, &owner, "SRV")?;
        println!("knot: removed {owner} SRV, which Stalwart no longer advertises");
    }
    Ok(())
}

// ---------- check ----------

pub fn check(cfg: &Config) -> Result<()> {
    let s = Stalwart::local()?;
    let mut fails = 0;
    let mut report = |ok: bool, what: String| {
        println!("{} {what}", if ok { "ok  " } else { "FAIL" });
        if !ok {
            fails += 1;
        }
    };

    // Type drift: properties the server sends that the pinned types do not know.
    for (object, unknown) in [
        ("Domain", s.get::<Domain>("Domain")?.into_iter().flat_map(|o| o.unknown).collect::<Vec<_>>()),
        ("DnsServer", s.get::<DnsServer>("DnsServer")?.into_iter().flat_map(|o| o.unknown).collect()),
        ("NetworkListener", s.get::<NetworkListener>("NetworkListener")?.into_iter().flat_map(|o| o.unknown).collect()),
        ("Application", s.get::<Application>("Application")?.into_iter().flat_map(|o| o.unknown).collect()),
        ("MtaRoute", s.get::<MtaRoute>("MtaRoute")?.into_iter().flat_map(|o| o.unknown).collect()),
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
            println!("info types: x:{object}: enterprise-only fields ignored: {}", enterprise.join(", "));
        }
        report(u.is_empty(), format!("types: x:{object} matches the pinned registry crate {}", if u.is_empty() { String::new() } else { format!("(unknown: {})", u.join(", ")) }));
    }

    // DNS: every record Stalwart intends is served by Knot, plus Posthold's own.
    for (name, missing, total) in dns_status(cfg, &s)? {
        report(missing.is_empty(), format!("dns: {name}: {} of {total} RRsets Stalwart intends are served{}", total - missing.len(), if missing.is_empty() { String::new() } else { format!(" (missing: {})", missing.join(", ")) }));
        let mut seen = Vec::new();
        for r in own_records(cfg, &name).iter().filter(|r| !matches!(r.rdata, Rdata::Soa { .. })) {
            let key = (r.owner.clone(), r.rdata.rtype());
            if seen.contains(&key) {
                continue; // one line per RRset, not per record
            }
            seen.push(key);
            report(!Knot.rrset(&name, r.owner.as_str(), r.rdata.rtype()).is_empty(), format!("dns: {} {} served", r.owner, r.rdata.rtype()));
        }
        match Knot.ds(&name) {
            Some(ds) => println!("info {name}: DS for the registrar: {ds}"),
            None => report(false, format!("dnssec: {name} has no CDS record")),
        }
    }

    // Knot answers on port 53 itself: the reads above go through its control socket.
    for addr in knot::local_addrs(knot::host_has_ipv6()) {
        for transport in [Transport::Udp, Transport::Tcp] {
            let answer = dns::count_at(addr, transport, cfg.primary().as_str(), dns::SOA);
            let detail = match &answer {
                Ok(1) => String::new(),
                Ok(n) => format!(" ({n} SOA records)"),
                Err(e) => format!(" ({e})"),
            };
            report(matches!(answer, Ok(1)), format!("dns: Knot answers on {addr} over {transport}{detail}"));
        }
    }

    // postmaster@ each domain forwards to admin_email.
    let domains = s.get::<Domain>("Domain")?;
    let lists = s.get::<MailingList>("MailingList")?;
    for zone in &cfg.domains {
        let Some(domain) = domains.iter().find(|d| d.value.name == zone.as_str()) else { continue };
        let ok = lists.iter().any(|l| {
            l.value.name == POSTMASTER && serde_json::to_value(&l.value.domain_id).ok() == Some(json!(domain.id)) && l.value.recipients.contains(&cfg.admin_email.to_string())
        });
        report(ok, format!("stalwart: postmaster@{zone} forwards to {}", cfg.admin_email));
    }

    // Advertised services match what is served.
    let unserved = unserved_services(&s)?;
    report(unserved.is_empty(), format!("stalwart: advertises only services Posthold serves{}", if unserved.is_empty() { String::new() } else { format!(" (also: {})", unserved.join(", ")) }));
    let stale = stale_srv(cfg, &s)?;
    report(stale.is_empty(), format!("dns: no SRV records Stalwart no longer intends{}", if stale.is_empty() { String::new() } else { format!(" (stale: {})", stale.iter().map(|(_, o)| o.as_str()).collect::<Vec<_>>().join(", ")) }));

    // DKIM: until a key is active, outbound mail is unsigned. Stalwart activates
    // a key once it sees the key's DNS record through its resolver.
    for (zone, keys) in dkim_keys(cfg, &s)? {
        let (mut active, mut pending) = (0, 0);
        for (selector, stage) in keys {
            match stage {
                DkimRotationStage::Active => {
                    active += 1;
                    report(true, format!("dkim: {zone}: key {selector} active"));
                }
                DkimRotationStage::Pending => {
                    pending += 1;
                    println!("wait dkim: {zone}: key {selector} pending; mail from {zone} is unsigned until a key is active");
                }
                DkimRotationStage::Retiring | DkimRotationStage::Retired => {}
            }
        }
        if active + pending == 0 {
            report(false, format!("dkim: {zone} has no active or pending key"));
        }
    }

    // System hostname matches posthold.toml.
    let host = system_hostname().unwrap_or_default();
    report(host == cfg.hostname.as_str(), format!("system: hostname is {host}{}", if host == cfg.hostname.as_str() { String::new() } else { format!(", not {}", cfg.hostname) }));

    let hosts = std::fs::read_to_string(paths::ETC_HOSTS).unwrap_or_default();
    report(hosts_file(&hosts, &cfg.hostname) == hosts, format!("system: /etc/hosts names {} at 127.0.1.1", cfg.hostname));

    // Firewall loaded.
    report(system::run("nft", &["list", "table", "inet", "posthold"]).is_ok(), "firewall: posthold ruleset loaded".into());

    if fails == 0 { Ok(()) } else { Err(format!("{fails} check(s) failed")) }
}

/// For each hosted domain: the RRsets Stalwart publishes that Knot does not serve, and the total.
/// Stalwart's zone file lists every record type; only those in `publishRecords` count.
pub fn dns_status(cfg: &Config, s: &Stalwart) -> Result<Vec<(Fqdn, Vec<String>, usize)>> {
    let wire = s.call(json!([["x:Domain/get", {"properties": ["name", "dnsZoneFile"]}, "0"]]))?;
    let domains = s.get::<Domain>("Domain")?;
    let mut out = Vec::new();
    for d in wire[0]["list"].as_array().into_iter().flatten() {
        let name: Fqdn = d["name"].as_str().unwrap_or_default().to_string().try_into()?;
        if !cfg.domains.contains(&name) {
            continue;
        }
        let published = domains.iter().find(|o| o.value.name == name.as_str()).and_then(|o| match &o.value.dns_management {
            DnsManagement::Automatic(p) => Some(p.publish_records.clone()),
            _ => None,
        });
        let mut missing = Vec::new();
        let mut total = 0;
        for (owner, rtype) in intended_rrsets(d["dnsZoneFile"].as_str().unwrap_or_default()) {
            if !in_zone(&owner, name.as_str()) {
                continue;
            }
            if let (Some(p), Some(t)) = (&published, record_type(name.as_str(), &owner, &rtype)) {
                if !p.contains(&t) {
                    continue;
                }
            }
            total += 1;
            if Knot.rrset(&name, &owner, &rtype).is_empty() {
                missing.push(format!("{owner} {rtype}"));
            }
        }
        out.push((name, missing, total));
    }
    Ok(out)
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
fn intended_rrsets(zone_file: &str) -> Vec<(String, String)> {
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
    use registry::schema::enums::DnsRecordType;

    fn id(s: &str) -> registry::schema::prelude::Id {
        serde_json::from_str(&format!("{s:?}")).unwrap()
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
    fn wanted_dns_includes_caa() {
        let DnsManagement::Automatic(p) = wanted_dns(id("b")) else { panic!("not automatic") };
        assert!(p.publish_records.contains(&DnsRecordType::Caa));
    }

    #[test]
    fn same_dns_ignores_order_but_not_missing_records() {
        let want = wanted_dns(id("b"));
        let DnsManagement::Automatic(p) = &want else { unreachable!() };
        let mut reversed = p.clone();
        reversed.publish_records.inner_mut().reverse();
        assert!(same_dns(&DnsManagement::Automatic(reversed), &want));

        let mut no_caa = p.clone();
        no_caa.publish_records.inner_mut().retain(|r| *r != DnsRecordType::Caa);
        assert!(!same_dns(&DnsManagement::Automatic(no_caa), &want));

        let mut other_server = p.clone();
        other_server.dns_server_id = id("c");
        assert!(!same_dns(&DnsManagement::Automatic(other_server), &want));
    }
}
