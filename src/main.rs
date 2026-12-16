//! `posthold`: prototype of the Posthold control tool.
//!
//!   posthold apply   <posthold.toml>              reconcile Knot and Stalwart with posthold.toml
//!   posthold check   <posthold.toml>              report drift and DNS status
//!   posthold migrate <posthold.toml> <user-data>  import a Mail-in-a-Box /home/user-data

mod config;
mod knot;
mod miab;
mod stalwart;

use config::{Config, Fqdn};
use knot::{Knot, KnotConf, Rdata, Record, TsigKey};
use registry::schema::{
    enums::NetworkListenerProtocol,
    structs::{DnsManagement, DnsManagementProperties, DnsServer, Domain, NetworkListener},
};
use serde_json::json;
use stalwart::Stalwart;
use std::{net::SocketAddr, process::ExitCode};

/// The listeners Posthold allows, by name. All others are removed.
/// Posthold itself talks to Stalwart over the loopback-only HTTP listener.
const LISTENERS: [(&str, NetworkListenerProtocol, &str); 5] = [
    ("smtp", NetworkListenerProtocol::Smtp, "[::]:25"),
    ("submissions", NetworkListenerProtocol::Smtp, "[::]:465"),
    ("imaps", NetworkListenerProtocol::Imap, "[::]:993"),
    ("https", NetworkListenerProtocol::Http, "[::]:443"),
    ("http", NetworkListenerProtocol::Http, "127.0.0.1:8080"),
];

const TSIG_KEY_FILE: &str = "/opt/proto/knot/stalwart.key";

const ENTERPRISE_FIELDS: [&str; 3] = ["memberTenantId", "directoryId", "allowScimProvisioning"];

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let result = match args.get(1).map(String::as_str) {
        Some("apply") if args.len() == 3 => load(&args[2]).and_then(|c| apply(&c)),
        Some("check") if args.len() == 3 => load(&args[2]).and_then(|c| check(&c)),
        Some("migrate") if args.len() == 4 => load(&args[2]).and_then(|c| miab::migrate(&c, &stalwart(&c)?, &args[3])),
        _ => Err("usage: posthold apply|check <posthold.toml> | posthold migrate <posthold.toml> <miab user-data dir>".into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn load(path: &str) -> Result<Config, String> {
    Config::load(path)
}

pub fn stalwart(cfg: &Config) -> Result<Stalwart, String> {
    let pass = std::fs::read_to_string(&cfg.stalwart.password_file).map_err(|e| e.to_string())?;
    Ok(Stalwart::new(&cfg.stalwart.url, &cfg.stalwart.admin, pass.trim()))
}

fn knot(cfg: &Config) -> Knot {
    Knot { conf: cfg.knot.config.clone() }
}

/// Posthold's own records for one zone: SOA, NS, and A records for names in the zone.
fn own_records(cfg: &Config, zone: &Fqdn) -> Vec<Record> {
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
            r.push(Record { owner: name.clone(), ttl: 3600, rdata: Rdata::A(cfg.ipv4) });
        }
    }
    r
}

fn apply(cfg: &Config) -> Result<(), String> {
    // 1. Knot configuration, rendered from types.
    let k = knot(cfg);
    let secret = std::fs::read_to_string(TSIG_KEY_FILE).map_err(|e| e.to_string())?.trim().to_string();
    let conf = KnotConf {
        listen: "127.0.0.1@53",
        storage: "/opt/proto/knot".into(),
        stalwart_key: TsigKey { id: "stalwart", secret },
        zones: cfg.domains.clone(),
    };
    if k.write_conf(&conf)? {
        println!("knot: configuration updated and reloaded");
    }

    // 2. Posthold's own records, through the control socket.
    for zone in &cfg.domains {
        for change in k.ensure(zone, &own_records(cfg, zone))? {
            println!("knot: {zone}: {change}");
        }
    }

    // 3. Stalwart: the one DNS server, every domain on automatic DNS.
    let s = stalwart(cfg)?;
    let servers = s.get::<DnsServer>("DnsServer")?;
    let dns_id = servers
        .iter()
        .find(|o| matches!(&o.value, DnsServer::Tsig(t) if t.key_name == "stalwart"))
        .map(|o| o.id.clone())
        .ok_or("stalwart: no TSIG DnsServer for Knot (bootstrap first)")?;
    let dns_id_typed = serde_json::from_str(&json!(dns_id).to_string()).map_err(|e| e.to_string())?;

    let domains = s.get::<Domain>("Domain")?;
    for want in &cfg.domains {
        let automatic = DnsManagement::Automatic(DnsManagementProperties {
            dns_server_id: dns_id_typed,
            ..Default::default()
        });
        match domains.iter().find(|d| d.value.name == want.as_str()) {
            None => {
                let d = Domain { name: want.to_string(), dns_management: automatic, ..Default::default() };
                let id = s.create("Domain", &d)?;
                println!("stalwart: created domain {want} ({id})");
            }
            Some(d) if !matches!(&d.value.dns_management, DnsManagement::Automatic(p) if p.dns_server_id == dns_id_typed) => {
                s.update("Domain", &d.id, json!({ "dnsManagement": automatic }))?;
                println!("stalwart: {want}: DNS management set to automatic via Knot");
            }
            Some(_) => {}
        }
    }

    // 4. Listeners: exactly the five Posthold allows.
    for l in s.get::<NetworkListener>("NetworkListener")? {
        match LISTENERS.iter().find(|(name, _, _)| *name == l.value.name) {
            None => {
                s.destroy("NetworkListener", &l.id)?;
                println!("stalwart: removed listener {} ({:?})", l.value.name, l.value.protocol);
            }
            Some((_, proto, bind)) => {
                let addr: SocketAddr = bind.parse().expect("valid address");
                let want = json!({ addr.to_string(): true });
                if l.value.protocol != *proto || serde_json::to_value(&l.value.bind).ok() != Some(want) {
                    s.update("NetworkListener", &l.id, json!({ "bind": { bind.to_string(): true } }))?;
                    println!("stalwart: listener {} bound to {bind}", l.value.name);
                }
            }
        }
    }
    println!("apply: done");
    Ok(())
}

fn check(cfg: &Config) -> Result<(), String> {
    let s = stalwart(cfg)?;
    let k = knot(cfg);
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
    ] {
        let mut u = unknown;
        u.sort();
        u.dedup();
        u.retain(|k| k != "dnsZoneFile"); // computed, read-only
        // Fields behind Stalwart's `enterprise` feature (Stalwart Enterprise License).
        // The release binary has them; Posthold builds without that feature, so it
        // leaves them at their defaults and never writes them.
        let enterprise: Vec<String> = u.iter().filter(|k| ENTERPRISE_FIELDS.contains(&k.as_str())).cloned().collect();
        u.retain(|k| !ENTERPRISE_FIELDS.contains(&k.as_str()));
        if !enterprise.is_empty() {
            println!("info types: x:{object}: enterprise-only fields ignored: {}", enterprise.join(", "));
        }
        report(u.is_empty(), format!("types: x:{object} matches the pinned registry crate {}", if u.is_empty() { String::new() } else { format!("(unknown: {})", u.join(", ")) }));
    }

    // DNS: every record Stalwart intends is served by Knot.
    let wire = s.call(json!([["x:Domain/get", {"properties": ["name", "dnsZoneFile"]}, "0"]]))?;
    for d in wire[0]["list"].as_array().into_iter().flatten() {
        let name: Fqdn = d["name"].as_str().unwrap_or_default().to_string().try_into()?;
        let zone_file = d["dnsZoneFile"].as_str().unwrap_or_default();
        let mut missing = Vec::new();
        let mut total = 0;
        for (owner, rtype) in intended_rrsets(zone_file) {
            let Ok(owner) = Fqdn::try_from(owner) else { continue };
            total += 1;
            if k.rrset(&name, &owner, &rtype).is_empty() {
                missing.push(format!("{owner} {rtype}"));
            }
        }
        report(missing.is_empty(), format!("dns: {name}: {} of {total} RRsets Stalwart intends are served{}", total - missing.len(), if missing.is_empty() { String::new() } else { format!(" (missing: {})", missing.join(", ")) }));
        for r in own_records(cfg, &name).iter().filter(|r| !matches!(r.rdata, Rdata::Soa { .. })) {
            report(!k.rrset(&name, &r.owner, r.rdata.rtype()).is_empty(), format!("dns: {} {} served", r.owner, r.rdata.rtype()));
        }
        match k.ds(&name) {
            Some(ds) => println!("info {name}: DS for the registrar: {ds}"),
            None => report(false, format!("dnssec: {name} has no CDS record")),
        }
    }
    if fails == 0 { Ok(()) } else { Err(format!("{fails} check(s) failed")) }
}

/// (owner, type) pairs from Stalwart's computed zone-file text.
fn intended_rrsets(zone_file: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    for line in zone_file.lines() {
        if depth == 0 {
            let mut f = line.split_whitespace();
            if let (Some(owner), Some("IN"), Some(t)) = (f.next(), f.next(), f.next()) {
                out.push((owner.trim_end_matches('.').to_string(), t.to_string()));
            }
        }
        depth += line.matches('(').count() as i32 - line.matches(')').count() as i32;
    }
    out.sort();
    out.dedup();
    out
}
