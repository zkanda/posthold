//! The DNS records Stalwart publishes through Knot, and the `[[record]]`
//! tables.

use super::*;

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
pub(super) fn stale_srv(cfg: &Config, s: &Stalwart) -> Result<Vec<(Fqdn, String)>> {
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

/// The `[[record]]` tables that collide with an RRset Stalwart publishes, with why.
pub(super) fn record_conflicts(cfg: &Config, s: &Stalwart) -> Result<Vec<String>> {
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
pub(super) fn dns_checks(cfg: &Config, s: &Stalwart, r: &mut Report) -> Result<()> {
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
pub(super) fn custom_records(cfg: &Config) -> Result<()> {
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
pub(super) fn managed(cfg: &Config, zone: &Fqdn, intended: &[Rrset]) -> Result<Vec<Managed>> {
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
pub(super) fn without_custom(cfg: &Config, name: &str, rtype: &str, served: std::collections::BTreeSet<String>) -> Vec<String> {
    let custom: Vec<String> =
        cfg.records.iter().filter(|r| r.name.as_str() == name && r.data.rtype() == rtype).map(|r| r.data.rdata().text()).collect();
    served.into_iter().filter(|v| !custom.contains(v)).collect()
}

pub(super) fn in_zone(owner: &str, zone: &str) -> bool {
    owner == zone || owner.ends_with(&format!(".{zone}"))
}

/// The Stalwart record type an RRset in its zone file comes from, by owner and type.
/// `None` for one this table does not know: it is always checked.
pub(super) fn record_type(zone: &str, owner: &str, rtype: &str) -> Option<DnsRecordType> {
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
pub(super) fn intended_rrsets(zone_file: &str) -> Vec<Rrset> {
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

/// Every record Stalwart intends is served, and none it no longer intends.
pub(super) fn check(cfg: &Config, s: &Stalwart, r: &mut Report) -> Result<()> {
    // DNS: every record Stalwart intends is served by Knot, plus Posthold's own.
    // A failed read is a failure of its own, never taken for missing records.
    if let Err(e) = dns_checks(cfg, s, r) {
        r.check(false, "dns", format!("records not checked: {e}"))
            .help(
                "DNS records could not be checked",
                "Posthold could not read the records Knot serves, usually because Knot is not running.",
            )
            .fix(Fix::run("systemctl restart knot"));
    }

    match stale_srv(cfg, s) {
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
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn managed_leaves_out_the_admins_own_values() {
        let records = "\n[[record]]\nname = \"example.com\"\ntype = \"TXT\"\nvalue = \"verify=1\"\n";
        let cfg: Config = toml::from_str(&format!("{}{records}", include_str!("../../posthold.example.toml"))).unwrap();
        let served: std::collections::BTreeSet<String> = ["\"verify=1\"", "\"v=spf1 mx -all\""].map(String::from).into();
        assert_eq!(without_custom(&cfg, "example.com", "TXT", served.clone()), ["\"v=spf1 mx -all\""]);
        assert_eq!(without_custom(&cfg, "example.org", "TXT", served.clone()).len(), 2);
        assert_eq!(without_custom(&cfg, "example.com", "MX", served).len(), 2);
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
}
