//! Knot: its configuration, the records Posthold publishes for itself
//! (addresses, NS, SOA) and CAA.

use super::*;
use crate::knot::{Action, Kind, Owned, RrsetKey, Ttl, Value, Zone};

const OWN_TTL: Ttl = Ttl(3600);
const CAA_TTL: Ttl = Ttl(300);

/// Posthold's own records for one zone: SOA, NS, and A records for names in
/// the zone, with an AAAA beside each A when `posthold.toml` sets `ipv6`.
pub fn own_records(cfg: &Config, zone: &Fqdn) -> Vec<Record> {
    let ns1 = &cfg.desired().nameservers[0];
    let ns2 = &cfg.desired().nameservers[1];
    let rname: Fqdn = zone.child(crate::config::HostLabel::HOSTMASTER);
    let mut r = vec![
        Record { owner: zone.clone(), ttl: OWN_TTL, rdata: Rdata::Soa { mname: ns1.clone(), rname } },
        Record { owner: zone.clone(), ttl: OWN_TTL, rdata: Rdata::Ns(ns1.clone()) },
        Record { owner: zone.clone(), ttl: OWN_TTL, rdata: Rdata::Ns(ns2.clone()) },
    ];
    let routes = web::routes(cfg);
    let mut names: Vec<&Fqdn> = vec![&cfg.hostname, ns1, ns2];
    names.extend(routes.decrypted_names());
    names.sort();
    names.dedup();
    for name in names.into_iter().filter(|n| n.is_in(zone)) {
        r.push(Record { owner: name.clone(), ttl: OWN_TTL, rdata: Rdata::A(cfg.ipv4.addr()) });
        if let Some(ip) = cfg.ipv6 {
            r.push(Record { owner: name.clone(), ttl: OWN_TTL, rdata: Rdata::Aaaa(ip.addr()) });
        }
    }
    r
}

/// The RRsets of [`own_records`] that `apply` keeps and `check` compares: all
/// but the SOA, which Knot changes with every serial.
pub(super) fn own_sets(cfg: &Config, zone: &Fqdn) -> Vec<Owned> {
    let mut sets = Owned::group(&own_records(cfg, zone));
    sets.retain(|s| s.key.kind != Kind::Soa);
    sets
}

pub fn tsig_secret() -> Result<String> {
    std::fs::read_to_string(paths::TSIG_KEY).map(|s| s.trim().to_string()).map_err(|e| format!("{}: {e}", paths::TSIG_KEY))
}

pub fn knot_conf(cfg: &Config) -> Result<KnotConf> {
    Ok(KnotConf {
        stalwart_key: TsigKey { id: "stalwart", secret: tsig_secret()? },
        zones: cfg.zones().cloned().collect(),
        ipv6: knot::host_has_ipv6(),
    })
}

/// `knot.conf` and Posthold's own records in every zone.
pub fn knot(cfg: &Config, report: &mut ApplyReport) -> Result<()> {
    let conf = knot_conf(cfg)?;
    if Knot.write_conf(&conf)? {
        report.changed(Component::Knot, "configuration updated".to_string());
    }
    // Before Posthold's own records, which may take a withdrawn record's place.
    crate::records::withdraw(cfg, report)?;
    let ns1 = &cfg.desired().nameservers[0];
    let glue = |zone: &Fqdn| -> Result<std::collections::BTreeSet<Value>> {
        Ok(Knot.observe(zone)?.get(&RrsetKey::new(ns1, Kind::Aaaa)).values().cloned().collect())
    };
    for zone in cfg.zones() {
        // The nameservers' IPv6 glue lives at the registrar, which only the admin can change.
        let glue_before = if ns1.is_in(zone) && Knot.zone_loaded(zone)? { Some(glue(zone)?) } else { None };
        for change in Knot.ensure(zone, &own_records(cfg, zone))? {
            report.changed(Component::Knot, format!("{zone}: {change}"));
        }
        withdraw_addresses(cfg, zone, report)?;
        if let Some(before) = glue_before
            && before != glue(zone)?
        {
            let ns = format!("{ns1} and {}", cfg.desired().nameservers[1]);
            match cfg.ipv6 {
                Some(ip) => report.pending(Component::Knot, format!("{zone}: at your registrar, set the IPv6 glue of {ns} to {ip}")),
                None => report.pending(Component::Knot, format!("{zone}: at your registrar, remove the IPv6 glue of {ns}")),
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
pub(super) fn stale_addresses(cfg: &Config, zone: &Fqdn, served: &Zone) -> Vec<(Fqdn, Rdata, &'static str)> {
    let ours = own_records(cfg, zone);
    let has = |name: &Fqdn, rtype: &str| ours.iter().any(|r| &r.owner == name && r.rdata.rtype() == rtype);
    let panel = cfg.primary().child(crate::config::HostLabel::PANEL);
    let mut names: Vec<Fqdn> = ours.iter().filter(|r| matches!(r.rdata, Rdata::A(_))).map(|r| r.owner.clone()).collect();
    if panel.is_in(zone) && !names.contains(&panel) {
        names.push(panel.clone());
    }
    let mut stale = Vec::new();
    for name in names {
        let why = if name == panel && !has(&name, "A") { "a [[record]] has the name, not the panel" } else { "posthold.toml sets no ipv6" };
        let leftover = |kind: Kind| {
            let key = RrsetKey::new(&name, kind);
            let asked = crate::records::custom_values(cfg, &key);
            served.get(&key).values().filter(|v| !asked.contains(v)).cloned().collect::<Vec<Value>>()
        };
        let mine = Rdata::A(cfg.ipv4.addr());
        if !has(&name, "A") && leftover(Kind::A).contains(&mine.value()) {
            stale.push((name.clone(), mine, why));
        }
        if !has(&name, "AAAA") {
            for value in leftover(Kind::Aaaa) {
                if let Value::Aaaa(ip) = value {
                    stale.push((name.clone(), Rdata::Aaaa(ip), why));
                }
            }
        }
    }
    stale
}

/// Removes what `stale_addresses` finds, one value at a time.
fn withdraw_addresses(cfg: &Config, zone: &Fqdn, report: &mut ApplyReport) -> Result<()> {
    let stale = stale_addresses(cfg, zone, &Knot.observe(zone)?);
    if stale.is_empty() {
        return Ok(());
    }
    let actions: Vec<Action> = stale.iter().map(|(name, rdata, _)| Action::Remove { owner: name.into(), rdata: rdata.clone() }).collect();
    for ((name, rdata, why), changed) in stale.iter().zip(Knot.edit(zone, &actions)?) {
        if changed {
            report.changed(Component::Knot, format!("{zone}: {name} {} {} removed; {why}", rdata.rtype(), rdata.text()));
        }
    }
    Ok(())
}

/// One ACME account that orders certificates for names in a zone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcmeAccount {
    /// Empty until the account is registered.
    pub uri: String,
    pub issuers: Vec<String>,
}

/// Stalwart's ACME accounts: `accountUri` and the CAA issuers it publishes for,
/// its `caaIdentities` or else the directory's domain. Never the account key.
pub(super) fn stalwart_acme(s: &Stalwart) -> Result<Vec<AcmeAccount>> {
    Ok(s.providers()?
        .into_iter()
        .map(|p| {
            let mut issuers: Vec<_> = p.caa_identities.into_keys().collect();
            if issuers.is_empty() {
                issuers.push(acme::caa_issuer(&p.directory));
            }
            AcmeAccount { uri: p.account_uri.unwrap_or_default(), issuers }
        })
        .collect())
}

/// A zone's CAA RRset, which Posthold owns: `iodef` to postmaster@, and an
/// `issue` per account that orders certificates under the zone, pinned by
/// `accounturi`. Until every account is registered, `iodef` only: a pin
/// without one of them would refuse that account's first certificate.
pub fn caa_records(zone: &Fqdn, accounts: &[AcmeAccount]) -> Vec<Record> {
    let caa = |tag, value: String| Record { owner: zone.clone(), ttl: CAA_TTL, rdata: Rdata::Caa { tag, value } };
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
pub(super) fn zone_accounts(cfg: &Config, zone: &Fqdn, stalwart: &[AcmeAccount], posthold: Option<&(String, String)>) -> Vec<AcmeAccount> {
    let mut accounts = stalwart.to_vec();
    if web::routes(cfg).certs().iter().any(|p| p.domain.is_in(zone)) {
        let (uri, issuer) = posthold.cloned().unwrap_or_default();
        accounts.push(AcmeAccount { uri, issuers: vec![issuer] });
    }
    accounts
}

/// Writes every zone's CAA RRset, registering Posthold's ACME account first
/// when a website needs it, so its own pin is in place before an order.
pub fn caa(cfg: &Config, report: &mut ApplyReport) -> Result<()> {
    let stalwart = stalwart_acme(&Stalwart::local()?)?;
    let needs_posthold = !web::routes(cfg).certs().is_empty();
    let posthold = if needs_posthold { Some(acme::ensure_account()?) } else { None };
    for zone in cfg.zones() {
        let accounts = zone_accounts(cfg, zone, &stalwart, posthold.as_ref());
        let records = caa_records(zone, &accounts);
        for change in Knot.ensure(zone, &records)? {
            report.changed(Component::Knot, format!("{zone}: {change}"));
        }
        if records.len() == 1 {
            report.pending(Component::Knot, format!("{zone}: CAA pins no ACME account until Stalwart has registered one; retried hourly"));
        }
    }
    Ok(())
}

/// Knot answers on port 53, and its journal holds no removal a restart could undo.
pub(super) fn check(cfg: &Config, r: &mut Report) -> Result<()> {
    let conf = knot_conf(cfg)?;
    if !conf.installed() {
        r.check(false, "dns", "Knot configuration or permissions differ");
    }
    for drift in unit_drift(&units::keep_knot(), &[]) {
        r.check(false, "dns", drift);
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
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_adds_an_aaaa_beside_each_a() {
        let cfg = Config::example();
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
        let cfg = cfg.with(|f| f.ipv6 = Some("2a01:4f8:c17::1".to_string().try_into().unwrap()));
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
        let record: crate::records::DnsRecord =
            toml::from_str("name = \"www.example.com\"\ntype = \"AAAA\"\nvalue = \"2a01:4f8::2\"").unwrap();
        let refused = cfg.try_with(|f| f.records.push(record.clone())).unwrap_err();
        assert!(refused.contains("Posthold publishes the AAAA records"));
        cfg.with(|f| {
            f.records.push(record);
            f.ipv6 = None;
        });
    }

    #[test]
    fn leftover_addresses_are_posthold_s_own() {
        let cfg = Config::example();
        let zone = cfg.primary().clone();
        let served = Zone::parse(&format!(
            "www.example.com. 3600 AAAA 2a01:4f8::1\nadmin.example.com. 3600 A {}\nother.example.com. 3600 AAAA 2a01:4f8::2",
            cfg.ipv4
        ))
        .unwrap();
        let found = |cfg: &Config| -> Vec<String> {
            stale_addresses(cfg, &zone, &served).iter().map(|(n, r, _)| format!("{n} {}", r.rtype())).collect()
        };
        assert_eq!(found(&cfg), ["www.example.com AAAA"]);
        // A [[record]] keeps its value, however it is written; one that takes
        // the panel's name leaves the panel's A behind.
        let cfg = cfg.with(|f| {
            f.records.push(toml::from_str("name = \"www.example.com\"\ntype = \"AAAA\"\nvalue = \"2a01:4f8:0::1\"").unwrap());
            f.records.push(toml::from_str("name = \"admin.example.com\"\ntype = \"A\"\nvalue = \"9.9.9.9\"").unwrap());
        });
        assert!(!own_sets(&cfg, &zone).iter().any(|s| s.key == RrsetKey::new(&zone.child(crate::config::HostLabel::PANEL), Kind::A)));
        assert_eq!(found(&cfg), ["admin.example.com A"]);
    }

    #[test]
    fn the_soa_is_never_compared() {
        let cfg = Config::example();
        let sets = own_sets(&cfg, cfg.primary());
        assert!(!sets.is_empty() && sets.iter().all(|s| s.key.kind != Kind::Soa && s.ttl == OWN_TTL));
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
        assert!(records.iter().all(|r| r.owner == zone && r.ttl == CAA_TTL));
        // An unregistered account: no pins, or its first order would be refused.
        assert_eq!(texts(&caa_records(&zone, &[le("https://acme/acct/1"), le("")])), vec!["0 iodef \"mailto:postmaster@example.com\""]);
    }

    #[test]
    fn caa_issuer_is_the_directory_domain() {
        assert_eq!(acme::caa_issuer("https://acme-v02.api.letsencrypt.org/directory"), "letsencrypt.org");
        assert_eq!(acme::caa_issuer("https://localhost:14000/dir"), "localhost");
    }
}
