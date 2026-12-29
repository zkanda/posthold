//! The DNS records Stalwart publishes through Knot, and the `[[record]]`
//! tables.

use super::*;
use crate::{
    knot::{DnsName, Drift, Kind, Owned, RrsetKey, Value, Zone},
    records,
};
use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};

/// An RRset Stalwart intends to publish in a zone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rrset {
    pub key: RrsetKey,
    pub publisher: Option<(Fqdn, DnsRecordType)>,
    /// The values each domain of the zone intends. Usually one set. Two
    /// domains may differ, such as the SPF of a hostname that is a hosted
    /// domain too, and then Stalwart serves the one it wrote last.
    pub claims: Vec<BTreeSet<Value>>,
    /// Whether Stalwart keeps values it did not write beside its own: TXT at
    /// a name that only holds its SPF.
    pub shared: bool,
}

impl Rrset {
    /// `None` when Knot serves what Stalwart intends, or what is wrong.
    fn missing(&self, served: &knot::Rrset) -> Option<String> {
        if served.is_empty() {
            Some(self.key.to_string())
        } else if self.claims.iter().any(|claim| claim.iter().all(|v| served.contains(v))) {
            None
        } else {
            Some(format!("{} has another value", self.key))
        }
    }

    /// Values served beside Stalwart's that don't belong there. Other TXT at
    /// a shared name is not Stalwart's to judge, except a second SPF record.
    /// A TLSA record of a certificate just replaced does no harm.
    fn extra(&self, served: &knot::Rrset, custom: &BTreeSet<Value>) -> BTreeSet<String> {
        if self.key.kind == Kind::Tlsa {
            return BTreeSet::new();
        }
        served.texts_where(|v| !self.claims.iter().any(|claim| claim.contains(v)) && !custom.contains(v) && (!self.shared || v.is_spf()))
    }
}

/// The RRsets Stalwart publishes in each zone: each hosted domain's computed
/// zone file, which lists every type, narrowed to the domain's
/// `publishRecords` and to names inside the domain, and gathered by the zone
/// that serves the domain. The one place that reads it. A domain Stalwart
/// does not hold yet is left out: it has published nothing, the mail part of
/// `apply` creates it and `check` reports it. Otherwise an error unless the
/// domain's file was read whole: what this leaves out, `apply` removes.
pub fn stalwart_intended(cfg: &Config, s: &Stalwart) -> Result<Vec<(Fqdn, Vec<Rrset>)>> {
    let files = s.zone_files()?;
    let domains = s.get::<Domain>()?;
    let mut zones: Vec<(Fqdn, Vec<Rrset>)> = cfg.zones().map(|z| (z.clone(), Vec::new())).collect();
    for name in &cfg.domains {
        let Some(domain) = domains.iter().find(|d| d.value.name == name.as_str()) else {
            continue;
        };
        let file = files.get(name).filter(|text| !text.trim().is_empty()).ok_or_else(|| format!("Stalwart lists no records for {name}"))?;
        let sets = domain_rrsets(name, file, |t| match &domain.value.dns_management {
            DnsManagement::Automatic(p) => p.publish_records.contains(t),
            _ => true,
        })
        .map_err(|e| format!("Stalwart's records for {name}: {e}"))?;
        let zone = cfg.zone_of(name).ok_or_else(|| format!("{name} is in no hosted zone"))?;
        if let Some((_, all)) = zones.iter_mut().find(|(z, _)| z == zone) {
            all.extend(sets);
        }
    }
    Ok(zones.into_iter().map(|(zone, sets)| (zone, merged(sets))).collect())
}

/// The RRsets in one domain's zone file that Stalwart publishes. CAA is
/// Posthold's, whatever the file says.
fn domain_rrsets(domain: &Fqdn, zone_file: &str, publishes: impl Fn(&DnsRecordType) -> bool) -> Result<Vec<Rrset>> {
    let mut sets = Vec::new();
    for record in knot::zone_file(zone_file)? {
        let from = record_type(domain, &record.key);
        if !record.key.owner.is_in(domain) || record.key.kind == Kind::Caa || from.as_ref().is_some_and(|t| !publishes(t)) {
            continue;
        }
        let value = record.value()?;
        let shared = record.key.kind == Kind::Txt && from == Some(DnsRecordType::Spf);
        match sets.iter_mut().find(|s: &&mut Rrset| s.key == record.key) {
            Some(set) => set.claims[0].insert(value),
            None => {
                sets.push(Rrset {
                    publisher: from.map(|kind| (domain.clone(), kind)),
                    key: record.key,
                    claims: vec![[value].into()],
                    shared,
                });
                true
            }
        };
    }
    Ok(sets)
}

/// One entry per RRset, with what each domain claims for it.
fn merged(sets: Vec<Rrset>) -> Vec<Rrset> {
    let mut out: BTreeMap<RrsetKey, Rrset> = BTreeMap::new();
    for set in sets {
        match out.entry(set.key.clone()) {
            Entry::Vacant(e) => {
                e.insert(set);
            }
            Entry::Occupied(mut e) => {
                let have = e.get_mut();
                have.shared &= set.shared;
                for claim in set.claims {
                    if !have.claims.contains(&claim) {
                        have.claims.push(claim);
                    }
                }
            }
        }
    }
    out.into_values().collect()
}

/// A domain whose records Knot does not serve as Stalwart intends: its zone,
/// the record types to publish again, and the RRsets that differ.
struct Repair<'a> {
    zone: &'a Fqdn,
    kinds: Vec<DnsRecordType>,
    keys: Vec<&'a RrsetKey>,
}

/// The zone as Knot serves it, once the TLSA records Stalwart intends had a
/// moment to arrive: it publishes them just after it gets a certificate.
fn settled(zone: &Fqdn, sets: &[Rrset]) -> Result<Zone> {
    let mut served = Knot.observe(zone)?;
    for _ in 0..15 {
        if !sets.iter().any(|set| set.key.kind == Kind::Tlsa && set.missing(served.get(&set.key)).is_some()) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
        served = Knot.observe(zone)?;
    }
    Ok(served)
}

/// Compare the complete observations before making any change. An
/// interrupted publication is observed again on the next run. A change is
/// reported only when the publication changed what Knot serves: a
/// difference Stalwart leaves in place is `check`'s to report, so a second
/// `apply` stays quiet.
fn repair_mail(cfg: &Config, s: &Stalwart, intended: &[(Fqdn, Vec<Rrset>)], report: &mut ApplyReport) -> Result<()> {
    let custom = records::ownership(cfg)?.keys;
    let mut repairs: BTreeMap<Fqdn, Repair> = BTreeMap::new();
    let mut stale = Vec::new();
    for (zone, sets) in intended {
        let served = settled(zone, sets)?;
        for set in sets {
            let rr = served.get(&set.key);
            if let Some((domain, kind)) = &set.publisher
                && (set.missing(rr).is_some() || !set.extra(rr, &records::custom_values(cfg, &set.key)).is_empty())
            {
                let repair = repairs.entry(domain.clone()).or_insert_with(|| Repair { zone, kinds: Vec::new(), keys: Vec::new() });
                if !repair.kinds.contains(kind) {
                    repair.kinds.push(*kind);
                }
                repair.keys.push(&set.key);
            }
        }
        let actions = stale_srv_in(cfg, &served, sets, &custom)
            .map(|(owner, rdata)| knot::Action::Remove { owner: owner.clone(), rdata })
            .collect::<Vec<_>>();
        if !actions.is_empty() {
            stale.push((zone, actions));
        }
    }
    if !repairs.is_empty() {
        let domains = s.get::<Domain>()?;
        for (domain, repair) in repairs {
            let d = domains.iter().find(|o| o.value.name == domain.as_str()).ok_or_else(|| format!("missing domain {domain}"))?;
            let before = Knot.observe(repair.zone)?;
            s.publish(d.id, &domain, repair.kinds)?;
            let after = Knot.observe(repair.zone)?;
            let changed: Vec<String> =
                repair.keys.iter().filter(|k| before.get(k).texts() != after.get(k).texts()).map(|k| k.to_string()).collect();
            if !changed.is_empty() {
                report.changed(Component::Stalwart, format!("published {} again", changed.join(", ")));
            }
        }
    }
    for (zone, actions) in stale {
        for (action, changed) in actions.iter().zip(Knot.edit(zone, &actions)?) {
            if let (knot::Action::Remove { owner, .. }, true) = (action, changed) {
                report.changed(Component::Knot, format!("removed {owner} SRV, which Stalwart no longer advertises"));
            }
        }
    }
    Ok(())
}

/// Only the POP services removed by Posthold are candidates for cleanup:
/// Stalwart's value, priority 0, weight 1 and the service's port, at any target.
fn stale_srv_in<'a>(
    cfg: &'a Config,
    served: &'a Zone,
    intended: &'a [Rrset],
    custom: &'a BTreeSet<RrsetKey>,
) -> impl Iterator<Item = (&'a DnsName, Rdata)> {
    served.keys().flat_map(move |k| {
        let pop = (k.kind == Kind::Srv && !custom.contains(k) && !intended.iter().any(|i| i.key == *k))
            .then(|| {
                cfg.domains.iter().find_map(|d| {
                    [("_pop3s", 995), ("_pop3", 110)]
                        .into_iter()
                        .find_map(|(p, port)| (k.owner.as_str() == format!("{p}._tcp.{d}")).then_some(port))
                })
            })
            .flatten();
        // Stalwart's value at any target: it may name a hostname from before a change.
        let values = served.get(k).values().filter_map(move |v| match v {
            Value::Srv { priority: 0, weight: 1, port: p, target } if Some(*p) == pop => {
                let target = Fqdn::try_from(target.as_str().to_string()).ok()?;
                Some((&k.owner, Rdata::Srv { priority: 0, weight: 1, port: *p, target }))
            }
            _ => None,
        });
        values.collect::<Vec<_>>()
    })
}

/// The `[[record]]` tables that collide with an RRset Stalwart publishes, with why.
fn record_conflicts(cfg: &Config, intended: &[(Fqdn, Vec<Rrset>)]) -> Vec<String> {
    let in_zone = |zone, sets: &[Rrset]| -> Vec<String> {
        let mine = records::in_zone(cfg, zone).into_iter();
        mine.filter_map(|r| records::stalwart_conflict(r, sets).map(|why| format!("record {r}: {why}"))).collect()
    };
    intended.iter().flat_map(|(zone, sets)| in_zone(zone, sets)).collect()
}

fn keys(sets: &[Rrset]) -> impl Iterator<Item = RrsetKey> {
    sets.iter().map(|s| s.key.clone())
}

/// `check`'s DNS findings, read from Knot. Stops at the first read that
/// fails. `intended` is `None` when Stalwart's records could not be read:
/// everything that doesn't depend on them is still checked.
fn dns_checks(cfg: &Config, s: &Stalwart, intended: Option<&[(Fqdn, Vec<Rrset>)]>, r: &mut Report) -> Result<()> {
    for conflict in record_conflicts(cfg, intended.unwrap_or_default()) {
        r.check(false, "dns", conflict);
    }
    let ownership = records::ownership(cfg)?;
    let mut stale = Vec::new();
    for zone in cfg.zones() {
        let theirs = intended.and_then(|all| all.iter().find(|(z, _)| z == zone)).map(|(_, sets)| sets.as_slice());
        let served = settled(zone, theirs.unwrap_or_default())?;
        for record in ownership.served(zone, &served) {
            r.check(false, "dns", format!("{zone}: custom record awaiting removal {record}"));
        }
        check_custom(cfg, &ownership, zone, &served, theirs, r);
        if let Some(theirs) = theirs {
            check_stalwarts(cfg, zone, &served, theirs, r);
            stale.extend(stale_srv_in(cfg, &served, theirs, &ownership.keys).map(|(name, _)| name.to_string()));
        }
        for set in own_sets(cfg, zone) {
            check_own(&set, served.get(&set.key), r);
        }
        for (owner, rdata, why) in stale_addresses(cfg, zone, &served) {
            r.check(
                false,
                "dns",
                format!("{owner} {} {} still served; {why}, so `posthold apply` removes it", rdata.rtype(), rdata.text()),
            )
            .help(format!("{owner} still has an old address"), "Clients that use it may reach an address this server no longer answers on.")
            .fix(Fix::run("posthold apply"));
        }
        check_caa(cfg, zone, &served, s, r);
        if let Some(theirs) = theirs {
            r.managed.extend(managed(cfg, zone, &served, theirs));
        }
        match knot::ds_in(zone, &served) {
            Some(ds) => r.ds(zone.as_str(), &ds),
            None => {
                r.check(false, "dnssec", format!("{zone} has no CDS record"))
                    .help(format!("{zone} is not signed yet"), "Knot has not published the key the registrar needs for DNSSEC.")
                    .fix(Fix::run("posthold apply"));
            }
        }
    }
    if intended.is_some() {
        stale.dedup();
        let note = if stale.is_empty() { String::new() } else { format!(" (stale: {})", stale.join(", ")) };
        r.check(stale.is_empty(), "dns", format!("no SRV records Stalwart no longer intends{note}"));
    }
    Ok(())
}

/// The zone's `[[record]]` tables: each value served, and the TTL where the
/// RRset is the operator's alone.
fn check_custom(cfg: &Config, ownership: &records::Ownership, zone: &Fqdn, served: &Zone, theirs: Option<&[Rrset]>, r: &mut Report) {
    let mine = records::in_zone(cfg, zone);
    if mine.is_empty() {
        return;
    }
    let plan = ownership.plan(zone, &mine, served, &keys(theirs.unwrap_or_default()).collect());
    let (total, missing) = (mine.len(), plan.missing);
    let note = if missing.is_empty() {
        String::new()
    } else {
        format!(" (missing: {}); run `posthold apply`", missing.iter().map(|m| m.to_string()).collect::<Vec<_>>().join(", "))
    };
    r.check(missing.is_empty(), "dns", format!("{zone}: {} of {total} custom records served{note}", total - missing.len()))
        .help(
            format!("Some of {zone}'s own DNS records are missing"),
            format!("{} of the [[record]] tables in posthold.toml are not served.", missing.len()),
        )
        .fix(Fix::run("posthold apply"));
    // Whose TTL an RRset has depends on whether Stalwart publishes there.
    for set in plan.retime.iter().filter(|_| theirs.is_some()) {
        let have = served.get(&set.key).ttl().unwrap_or(set.ttl);
        r.check(false, "dns", format!("{} served with another TTL ({have}, not {}); `posthold apply` writes it", set.key, set.ttl))
            .help(
                format!("{}'s {} record has an old TTL", set.key.owner, set.key.kind),
                "Resolvers keep the record for a different time than posthold.toml says.",
            )
            .fix(Fix::run("posthold apply"));
    }
}

/// The records Stalwart publishes are served with its values.
fn check_stalwarts(cfg: &Config, zone: &Fqdn, served: &Zone, theirs: &[Rrset], r: &mut Report) {
    let (total, missing) = (theirs.len(), missing(theirs, served));
    let note = if missing.is_empty() { String::new() } else { format!(" (missing: {})", missing.join(", ")) };
    r.check(missing.is_empty(), "dns", format!("{zone}: {} of {total} RRsets Stalwart intends are served{note}", total - missing.len()))
        .help(format!("Some of {zone}'s mail records are missing"), "Records Stalwart needs for mail, such as MX, SPF or DKIM, are not served. Mail to or from this domain may fail or land in spam.")
        .fix(Fix::run("posthold apply"));
    for set in theirs.iter().filter(|set| set.missing(served.get(&set.key)).is_none()) {
        let extra = set.extra(served.get(&set.key), &records::custom_values(cfg, &set.key));
        if !extra.is_empty() {
            r.push(Level::Warn, "dns", format!("{} also serves {}, which Stalwart does not intend", set.key, join(&extra))).help(
                format!("{} has an extra {} record", set.key.owner, set.key.kind),
                "It is neither Stalwart's nor in posthold.toml. A second SPF record makes receivers ignore both, and an extra MX record sends mail elsewhere.",
            );
        }
    }
}

/// One line per RRset, not per record: served exactly as Posthold writes it.
fn check_own(set: &Owned, served: &knot::Rrset, r: &mut Report) {
    let drift = set.drift(served);
    let detail = match drift {
        None => String::new(),
        Some(Drift::Missing) => " (missing); `posthold apply` writes it".to_string(),
        Some(Drift::Values) => format!(" ({}, not {}); `posthold apply` writes it", join(&served.texts()), join(&set.texts())),
        Some(Drift::Ttl) => {
            format!(" (TTL {}, not {}); `posthold apply` writes it", served.ttl().unwrap_or(set.ttl), set.ttl)
        }
    };
    r.check(drift.is_none(), "dns", format!("{} served{detail}", set.key))
        .help(
            format!("{}'s {} record is out of date", set.key.owner, set.key.kind),
            "Mail, websites or DNS lookups for it may reach the wrong address or none.",
        )
        .fix(Fix::run("posthold apply"));
}

fn check_caa(cfg: &Config, zone: &Fqdn, served: &Zone, s: &Stalwart, r: &mut Report) {
    let stalwart = match stalwart_acme(s) {
        Ok(accounts) => accounts,
        Err(e) => {
            r.check(false, "dns", format!("{zone} CAA: {e}"));
            return;
        }
    };
    let accounts = zone_accounts(cfg, zone, &stalwart, acme::stored_account().as_ref());
    let ok = Owned::group(&caa_records(zone, &accounts)).iter().all(|set| set.drift(served.get(&set.key)).is_none());
    if ok && accounts.iter().any(|a| a.uri.is_empty()) {
        r.push(Level::Wait, "dns", format!("{zone} CAA pins no ACME account until each is registered"));
        return;
    }
    let who = match (!stalwart.is_empty(), accounts.len() > stalwart.len()) {
        (true, true) => "Stalwart's and Posthold's ACME accounts",
        (true, false) => "Stalwart's ACME account",
        (false, true) => "Posthold's ACME account",
        (false, false) => "no ACME account",
    };
    r.check(ok, "dns", format!("{zone} CAA pins {who}{}", if ok { "" } else { "; `posthold apply` writes it" }));
}

/// The `[[record]]` tables, once none collides with Stalwart's records.
pub(super) fn custom_records(cfg: &Config, report: &mut ApplyReport) -> Result<()> {
    let s = Stalwart::local()?;
    let intended = validate_records(cfg, &s)?;
    repair_mail(cfg, &s, &intended, report)?;
    records::apply(cfg, report, &intended.iter().flat_map(|(_, sets)| keys(sets)).collect())
}

pub fn validate_records(cfg: &Config, s: &Stalwart) -> Result<Vec<(Fqdn, Vec<Rrset>)>> {
    let intended = stalwart_intended(cfg, s)?;
    let conflicts = record_conflicts(cfg, &intended);
    if !conflicts.is_empty() {
        return Err(format!("custom DNS records not published:\n  {}", conflicts.join("\n  ")));
    }
    Ok(intended)
}

/// A zone's RRsets Stalwart publishes, and those Knot does not serve as it
/// intends them.
pub struct StalwartDns {
    pub intended: Vec<Rrset>,
    /// `owner type`, for messages.
    pub missing: Vec<String>,
}

/// [`StalwartDns`] for each zone. Stalwart's zone file lists every record
/// type; only those in `publishRecords` count.
pub fn dns_status(cfg: &Config, s: &Stalwart) -> Result<Vec<StalwartDns>> {
    stalwart_intended(cfg, s)?
        .into_iter()
        .map(|(zone, intended)| {
            let missing = missing(&intended, &Knot.observe(&zone)?);
            Ok(StalwartDns { intended, missing })
        })
        .collect()
}

fn missing(intended: &[Rrset], served: &Zone) -> Vec<String> {
    intended.iter().filter_map(|set| set.missing(served.get(&set.key))).collect()
}

/// The RRsets the DNS page lists as kept for the admin, as Knot serves
/// them: Posthold's (its own records and the CAA), then Stalwart's. A custom
/// TXT can share an RRset with Stalwart's SPF: it is the admin's, listed
/// under their records, not kept for them.
fn managed(cfg: &Config, zone: &Fqdn, served: &Zone, intended: &[Rrset]) -> Vec<Managed> {
    let mut ours: BTreeSet<RrsetKey> = own_sets(cfg, zone).into_iter().map(|s| s.key).collect();
    ours.insert(RrsetKey::new(zone, Kind::Caa));
    let entry = |key: &RrsetKey, by| {
        let custom = records::custom_values(cfg, key);
        Managed {
            zone: zone.to_string(),
            name: key.owner.to_string(),
            rtype: key.kind.to_string(),
            values: served.get(key).texts_where(|v| !custom.contains(v)).into_iter().collect(),
            by,
        }
    };
    let theirs = intended.iter().filter(|s| !ours.contains(&s.key)).map(|s| entry(&s.key, Keeper::Stalwart));
    ours.iter().map(|key| entry(key, Keeper::Posthold)).chain(theirs).collect()
}

/// The Stalwart record type an RRset in `domain`'s zone file comes from, by
/// owner and type. `None` for one this table does not know: it is always checked.
fn record_type(domain: &Fqdn, key: &RrsetKey) -> Option<DnsRecordType> {
    use DnsRecordType::*;
    let (owner, domain) = (key.owner.as_str(), domain.as_str());
    let sub = if owner == domain { Some("") } else { owner.strip_suffix(domain).and_then(|s| s.strip_suffix('.')) };
    Some(match (&key.kind, sub) {
        (Kind::Tlsa, _) => Tlsa,
        (Kind::Mx, _) => Mx,
        (Kind::Srv, _) => Srv,
        (Kind::Caa, _) => Caa,
        (Kind::Txt, Some("_domainkey")) => Dkim2Policy,
        (Kind::Txt, Some(s)) if s.ends_with("._domainkey") => Dkim,
        (Kind::Txt, Some("_dmarc")) => Dmarc,
        (Kind::Txt, Some("_smtp._tls")) => TlsRpt,
        (_, Some("mta-sts" | "_mta-sts")) => MtaSts,
        (_, Some("ua-auto-config" | "_ua-auto-config")) => AutoConfig,
        (_, Some("autoconfig")) => AutoConfigLegacy,
        (_, Some("autodiscover")) => AutoDiscover,
        (Kind::Txt, _) => Spf,
        _ => return None,
    })
}

/// Every record Stalwart intends is served, and none it no longer intends,
/// beside Posthold's own and the `[[record]]` tables.
pub(super) fn check(cfg: &Config, s: &Stalwart, r: &mut Report) -> Result<()> {
    let intended = match stalwart_intended(cfg, s) {
        Ok(intended) => Some(intended),
        Err(e) => {
            r.check(false, "dns", format!("the records Stalwart intends not checked: {e}"))
                .help(
                    "Mail records could not be checked",
                    "Posthold could not read from Stalwart which DNS records your mail needs, so a missing one would go unnoticed.",
                )
                .fix(Fix::run("posthold apply"));
            None
        }
    };
    // A failed read is a failure of its own, never taken for missing records.
    if let Err(e) = dns_checks(cfg, s, intended.as_deref(), r) {
        r.check(false, "dns", format!("records not checked: {e}"))
            .help(
                "DNS records could not be checked",
                "Posthold could not read the records Knot serves, usually because Knot is not running.",
            )
            .fix(Fix::run("systemctl restart knot"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(s: &str) -> Fqdn {
        s.to_string().try_into().unwrap()
    }

    fn key(owner: &str, kind: Kind) -> RrsetKey {
        RrsetKey { owner: owner.parse().unwrap(), kind }
    }

    /// What `domain` intends with every type published.
    fn intends(domain: &str, file: &str) -> Vec<Rrset> {
        domain_rrsets(&name(domain), file, |_| true).unwrap()
    }

    const SPF: &str = "example.com. IN TXT \"v=spf1 mx -all\"\n";

    #[test]
    fn managed_leaves_out_the_admins_own_values() {
        let cfg = Config::example().with(|f| {
            f.records.push(toml::from_str("name = \"example.com\"\ntype = \"TXT\"\nvalue = \"verify=1\"").unwrap());
        });
        let served = Zone::parse("example.com. 300 TXT \"verify=1\"\nexample.com. 300 TXT \"v=spf1 mx -all\"").unwrap();
        let all = managed(&cfg, &name("example.com"), &served, &intends("example.com", SPF));
        let spf = all.iter().find(|m| m.rtype == "TXT").unwrap();
        assert_eq!((spf.values.as_slice(), spf.by), (&["\"v=spf1 mx -all\"".to_string()][..], Keeper::Stalwart));
        assert!(all.iter().any(|m| m.rtype == "CAA" && m.values.is_empty() && m.by == Keeper::Posthold));
        assert!(all.iter().all(|m| m.rtype != "SOA"));
    }

    const FILE: &str = "example.com. IN MX 10 mail.example.com.\n\
_dmarc.example.com. IN TXT \"v=DMARC1; p=reject\"\n\
v1-ed25519-20261216._domainkey.example.com. IN TXT (\n  \"v=DKIM1; k=ed25519; \"\n  \"p=abc\" )\n\
_25._tcp.mail.example.com. IN TLSA 3 1 1 ab\n\
_domainkey.example.com. IN TXT \"v=DKIM2\"\n\
mail.example.com. IN TXT \"v=spf1 a -all\"\n\
example.com. IN CAA 0 issue \"letsencrypt.org\"\n\
www.notexample.com. IN TXT \"elsewhere\"\n";

    #[test]
    fn intended_are_underscore_names_and_published_types_only() {
        use DnsRecordType::*;
        let sets = merged(intends("example.com", FILE));
        let types: Vec<_> = sets.iter().map(|s| record_type(&name("example.com"), &s.key)).collect();
        assert_eq!(types, vec![Some(Tlsa), Some(Dmarc), Some(Dkim2Policy), Some(Mx), Some(Spf), Some(Dkim)]);
        assert_eq!(sets.iter().filter(|s| s.shared).map(|s| s.key.to_string()).collect::<Vec<_>>(), ["mail.example.com TXT"]);
        let p = DnsManagementProperties::default().publish_records;
        assert_eq!(domain_rrsets(&name("example.com"), FILE, |t| p.contains(t)).unwrap().len(), 4);
        // One record that can't be read fails the whole file.
        assert!(domain_rrsets(&name("example.com"), &format!("{FILE}example.com. IN MX mail.example.com.\n"), |_| true).is_err());
        assert!(domain_rrsets(&name("example.com"), &format!("{FILE}nonsense\n"), |_| true).is_err());
    }

    #[test]
    fn served_values_are_compared_however_knot_prints_them() {
        let sets = intends("example.com", FILE);
        let served = "example.com. 300 MX 10 mail.example.com.\n\
                      _dmarc.example.com. 300 TXT \"v=DMARC1; p=reject\"\n\
                      v1-ed25519-20261216._domainkey.example.com. 300 TXT \"v=DKIM1; k=ed25519; p=abc\"\n\
                      _25._tcp.mail.example.com. 300 TLSA 3 1 1 AB\n\
                      _domainkey.example.com. 300 TXT \"v=DKIM2\"\n\
                      mail.example.com. 300 TXT \"v=spf1 a -all\"\n";
        let missing = |text: &str| super::missing(&sets, &Zone::parse(text).unwrap());
        assert!(missing(served).is_empty(), "{:?}", missing(served));
        assert_eq!(missing(&served.replace("MX 10", "MX 20")), ["example.com MX has another value"]);
        assert_eq!(missing(&served.replace("v=spf1 a -all", "verify=1")), ["mail.example.com TXT has another value"]);
        assert_eq!(missing("").len(), 6);
    }

    #[test]
    fn a_shared_txt_may_hold_others_but_one_spf() {
        let sets = intends("example.com", &format!("{SPF}example.com. IN MX 10 mail.example.com.\n"));
        let extra = |text: &str, custom: &BTreeSet<Value>| -> Vec<String> {
            let served = Zone::parse(text).unwrap();
            sets.iter().flat_map(|s| s.extra(served.get(&s.key), custom)).collect()
        };
        let none = BTreeSet::new();
        let spf = "example.com. 300 TXT \"v=spf1 mx -all\"\n";
        assert!(extra(&format!("{spf}example.com. 300 TXT \"verify=1\""), &none).is_empty());
        assert_eq!(extra(&format!("{spf}example.com. 300 TXT \"v=spf1 +all\""), &none), ["\"v=spf1 +all\""]);
        assert_eq!(extra("example.com. 300 MX 5 mx.example.net.", &none), ["5 mx.example.net."]);
    }

    #[test]
    fn two_domains_may_claim_one_name() {
        // The hostname is a hosted domain inside another one's zone.
        let sets = merged(
            [
                intends("example.com", "box.example.com. IN TXT \"v=spf1 a -all\"\n"),
                intends("box.example.com", "box.example.com. IN TXT \"v=spf1 mx -all\"\n_dmarc.box.example.com. IN TXT \"v=DMARC1\"\n"),
            ]
            .concat(),
        );
        assert_eq!(sets.len(), 2);
        let spf = sets.iter().find(|s| s.key == key("box.example.com", Kind::Txt)).unwrap();
        assert!(spf.shared && spf.claims.len() == 2);
        for served in ["v=spf1 a -all", "v=spf1 mx -all"] {
            let zone = Zone::parse(&format!("box.example.com. 300 TXT \"{served}\"")).unwrap();
            let served = zone.get(&spf.key);
            assert!(spf.missing(served).is_none() && spf.extra(served, &BTreeSet::new()).is_empty());
        }
        // Its DMARC is Stalwart's alone, though it is not at `_dmarc.<zone>`.
        assert!(!sets.iter().find(|s| s.key.owner.as_str().starts_with("_dmarc")).unwrap().shared);
    }

    #[test]
    fn stale_srv_are_neither_intended_nor_custom() {
        let intended = intends("example.com", "_imaps._tcp.example.com. IN SRV 0 1 993 mail.example.com.\n");
        let served = Zone::parse(
            "_imaps._tcp.example.com. 300 SRV 0 1 993 mail.example.com.\n\
             _pop3s._tcp.example.com. 300 SRV 0 1 995 mail.example.com.\n\
             _pop3._tcp.example.com. 300 SRV 0 1 110 old-host.example.com.\n\
             _pop3._tcp.example.com. 300 SRV 10 5 110 legacy.example.com.\n\
             _sip._tcp.example.com. 300 SRV 0 1 5060 sip.example.com.\n\
             example.com. 300 TXT \"x\"",
        )
        .unwrap();
        let custom = BTreeSet::from([key("_sip._tcp.example.com", Kind::Srv)]);
        let cfg = Config::example();
        // Stalwart's form at any target, the old hostname's too; not another writer's value.
        let stale: Vec<String> =
            stale_srv_in(&cfg, &served, &intended, &custom).map(|(name, rdata)| format!("{name} {}", rdata.text())).collect();
        assert_eq!(stale, ["_pop3._tcp.example.com 0 1 110 old-host.example.com.", "_pop3s._tcp.example.com 0 1 995 mail.example.com."]);
    }
}
