//! Custom DNS records: `[[record]]` tables in `posthold.toml`, published in
//! Knot beside the records Posthold and Stalwart manage.
//!
//! Stalwart replaces whole RRsets for the types it publishes, but keeps TXT
//! values it did not write at names it does not own, such as a site
//! verification next to its SPF at the apex. So Posthold adds and removes its
//! custom values one at a time, never replacing an RRset, and remembers them
//! in `paths::RECORDS_STATE`, before adding them, to remove them once they
//! leave the config.

use crate::{
    changes::{ApplyReport, Component},
    config::{Config, ConfigFile, Fqdn, HostLabel, RecordName, TxtValue},
    knot::{Action, Kind, Knot, Rdata, Retime, RrsetKey, STALWART_TTL, Ttl, Value, Zone},
    paths, system,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    net::{Ipv4Addr, Ipv6Addr},
};

pub type Result<T> = std::result::Result<T, String>;

/// The record's type and data. `value` is the address, target or text.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "UPPERCASE")]
pub enum RecordData {
    A { value: Ipv4Addr },
    Aaaa { value: Ipv6Addr },
    Cname { value: Fqdn },
    Txt { value: TxtValue },
    Mx { priority: u16, value: Fqdn },
    Srv { priority: u16, weight: u16, port: u16, value: Fqdn },
}

impl RecordData {
    /// The record as Knot writes it; Knot's `Rdata` is the only rendering.
    pub fn rdata(&self) -> Rdata {
        match self.clone() {
            RecordData::A { value } => Rdata::A(value),
            RecordData::Aaaa { value } => Rdata::Aaaa(value),
            RecordData::Cname { value } => Rdata::Cname(value),
            RecordData::Txt { value } => Rdata::Txt(value),
            RecordData::Mx { priority, value } => Rdata::Mx { priority, exchange: value },
            RecordData::Srv { priority, weight, port, value } => Rdata::Srv { priority, weight, port, target: value },
        }
    }

    pub fn rtype(&self) -> &'static str {
        self.rdata().rtype()
    }
}

/// Operator input has a narrower range than TTLs read from Knot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "u32", into = "u32")]
pub struct CustomTtl(u32);

impl TryFrom<u32> for CustomTtl {
    type Error = &'static str;
    fn try_from(seconds: u32) -> std::result::Result<Self, Self::Error> {
        if (60..=86400).contains(&seconds) { Ok(Self(seconds)) } else { Err("ttl must be 60 to 86400 seconds") }
    }
}
impl From<CustomTtl> for u32 {
    fn from(ttl: CustomTtl) -> u32 {
        ttl.0
    }
}
impl fmt::Display for CustomTtl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}
fn default_ttl() -> CustomTtl {
    CustomTtl(3600)
}
fn is_default_ttl(t: &CustomTtl) -> bool {
    *t == default_ttl()
}

impl DnsRecord {
    /// Whether it leads to this very server: one of its addresses, or an alias
    /// of a name that does.
    pub fn points_at(&self, cfg: &ConfigFile) -> bool {
        // An alias of an alias is followed a few steps, so a loop ends.
        self.leads_to(cfg, 8)
    }

    fn leads_to(&self, cfg: &ConfigFile, steps: u8) -> bool {
        match self.data {
            RecordData::A { value } => value == cfg.ipv4.addr(),
            RecordData::Aaaa { value } => cfg.ipv6.is_some_and(|ip| ip.addr() == value),
            RecordData::Cname { ref value } => {
                *value == cfg.hostname
                    || cfg
                        .domains
                        .iter()
                        .any(|d| d == value || HostLabel::MAIL.iter().chain([&HostLabel::WWW]).any(|l| d.child(*l) == *value))
                    || steps > 0 && cfg.records.iter().any(|r| r.name.as_str() == value.as_str() && r.leads_to(cfg, steps - 1))
            }
            _ => false,
        }
    }

    /// The addresses that point `name` at this server, for a name it had before a move.
    /// Short-lived in caches, so they can go again soon.
    pub fn pointing_here(cfg: &Config, name: &Fqdn) -> Result<Vec<DnsRecord>> {
        let name = RecordName::try_from(name.to_string())?;
        let record = |data| DnsRecord { name: name.clone(), ttl: CustomTtl(300), data };
        let v6 = cfg.ipv6.map(|ip| record(RecordData::Aaaa { value: ip.addr() }));
        Ok([record(RecordData::A { value: cfg.ipv4.addr() })].into_iter().chain(v6).collect())
    }
}

/// One `[[record]]` table.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DnsRecord {
    pub name: RecordName,
    #[serde(default = "default_ttl", skip_serializing_if = "is_default_ttl")]
    pub ttl: CustomTtl,
    #[serde(flatten)]
    pub data: RecordData,
}

impl DnsRecord {
    /// The RRset the record belongs to.
    pub fn key(&self) -> RrsetKey {
        RrsetKey::new(&self.name, self.data.rdata().kind())
    }
}

impl fmt::Display for DnsRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} {}", self.name, self.data.rtype(), self.data.rdata().text())
    }
}

/// The zone a record goes into: the hosted zone containing it (see [`Config::zones`]).
pub fn zone_of<'a>(cfg: &'a Config, name: &RecordName) -> Option<&'a Fqdn> {
    cfg.zones().find(|z| name.is_in(z))
}

/// What the config alone can refuse: a record outside the hosted domains,
/// an RRset Posthold publishes itself (`apply::own_records`, the one list of
/// them), a CNAME beside other data, a bad TTL, two TTLs in one RRset.
pub fn validate(cfg: &Config) -> Result<()> {
    let ours: BTreeSet<(String, &str)> =
        cfg.zones().flat_map(|z| crate::apply::own_records(cfg, z)).map(|r| (r.owner.to_string(), r.rdata.rtype())).collect();
    for r in &cfg.records {
        let name = r.name.as_str();
        if zone_of(cfg, &r.name).is_none() {
            return Err(format!("record {r}: {name} is not inside a hosted domain"));
        }
        if ours.contains(&(name.to_string(), r.data.rtype())) {
            return Err(format!("record {r}: Posthold publishes the {} records for {name}", r.data.rtype()));
        }
        if matches!(r.data, RecordData::Cname { .. }) {
            if ours.iter().any(|(owner, _)| owner == name) {
                return Err(format!("record {r}: {name} has other records, so it cannot be a CNAME"));
            }
            if cfg.records.iter().any(|o| o.name == r.name && o != r) {
                return Err(format!("record {r}: a CNAME must be the only record at {name}"));
            }
        }
    }
    let mut seen = BTreeSet::new();
    for r in &cfg.records {
        if !seen.insert((&r.name, &r.data)) {
            return Err(format!("record {r} is listed twice"));
        }
    }
    // Records with one name and type are one RRset, which has one TTL.
    let mut ttls: BTreeMap<RrsetKey, CustomTtl> = BTreeMap::new();
    for r in &cfg.records {
        let ttl = *ttls.entry(r.key()).or_insert(r.ttl);
        if ttl != r.ttl {
            return Err(format!(
                "record {r}: ttl is {}, but another {} record for {} has {ttl}; give them the same",
                r.ttl,
                r.data.rtype(),
                r.name
            ));
        }
    }
    Ok(())
}

/// Refuses records that would collide with an RRset Stalwart publishes, given
/// the ones it intends. TXT at a name Stalwart shares, such as the apex, may
/// sit beside Stalwart's, except a second SPF record.
pub fn stalwart_conflict(r: &DnsRecord, intended: &[crate::apply::Rrset]) -> Option<String> {
    let (name, key) = (&r.name, r.key());
    let at_name: Vec<_> = intended.iter().filter(|i| i.key.owner == key.owner).collect();
    if at_name.is_empty() {
        return None;
    }
    if key.kind == Kind::Cname || at_name.iter().any(|i| i.key.kind == Kind::Cname) {
        return Some(format!("Stalwart publishes records at {name}, so it cannot also hold a CNAME"));
    }
    let same = at_name.iter().find(|i| i.key == key)?;
    if !same.shared {
        Some(format!("Stalwart publishes the {} records at {name}", key.kind))
    } else if r.data.rdata().value().is_spf() {
        Some(format!("Stalwart publishes the SPF record at {name}"))
    } else {
        None
    }
}

/// A value Posthold added to Knot from a `[[record]]` table. The TTL is not
/// part of it: a value is the zone, name and data.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Added {
    zone: Fqdn,
    name: RecordName,
    data: RecordData,
}

impl Added {
    fn key(&self) -> RrsetKey {
        RrsetKey::new(&self.name, self.data.rdata().kind())
    }

    fn is_served(&self, served: &Zone) -> bool {
        served.get(&self.key()).contains(&self.data.rdata().value())
    }
}

impl fmt::Display for Added {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.key(), self.data.rdata().text())
    }
}

/// The values `[[record]]` asks for in one RRset.
pub fn custom_values(cfg: &Config, key: &RrsetKey) -> BTreeSet<Value> {
    cfg.records.iter().filter(|r| r.key() == *key).map(|r| r.data.rdata().value()).collect()
}

/// The values Posthold added. No file yet means none; a file that can't be
/// read or parsed is an error: taken for empty, its values would stay in
/// Knot for good once they left the config.
fn load_state() -> Result<BTreeSet<Added>> {
    match std::fs::read_to_string(paths::RECORDS_STATE) {
        Ok(text) => parse_state(&text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeSet::new()),
        Err(e) => Err(format!("{}: {e}", paths::RECORDS_STATE)),
    }
}

fn parse_state(text: &str) -> Result<BTreeSet<Added>> {
    serde_json::from_str(text).map_err(|e| format!("{}: {e}", paths::RECORDS_STATE))
}

fn save_state(state: &BTreeSet<Added>) -> Result<()> {
    let text = serde_json::to_string_pretty(state).map_err(|e| e.to_string())?;
    system::write_file(paths::RECORDS_STATE, &text, 0o600, system::ROOT).map(|_| ())
}

/// The values `[[record]]` asks for, each with its zone.
fn wanted(cfg: &Config) -> Result<BTreeSet<Added>> {
    cfg.records
        .iter()
        .map(|r| {
            let zone = zone_of(cfg, &r.name).ok_or_else(|| format!("record {r}: not inside a hosted domain"))?;
            Ok(Added { zone: zone.clone(), name: r.name.clone(), data: r.data.clone() })
        })
        .collect()
}

pub struct Ownership {
    pub keys: BTreeSet<RrsetKey>,
    remove: BTreeMap<Fqdn, Vec<Added>>,
    kept: BTreeSet<Added>,
}

impl Ownership {
    pub fn plan<'a>(&self, zone: &Fqdn, records: &[&'a DnsRecord], served: &Zone, stalwarts: &BTreeSet<RrsetKey>) -> Plan<'a> {
        plan(zone, records, served, stalwarts, &self.kept)
    }

    pub fn served(&self, zone: &Fqdn, served: &Zone) -> Vec<&Added> {
        self.remove.get(zone).into_iter().flatten().filter(|a| a.is_served(served)).collect()
    }
}

pub fn ownership(cfg: &Config) -> Result<Ownership> {
    let state = load_state()?;
    let wanted = wanted(cfg)?;
    let mut remove: BTreeMap<Fqdn, Vec<Added>> = BTreeMap::new();
    for a in state.difference(&wanted) {
        if cfg.zones().any(|z| *z == a.zone) {
            remove.entry(a.zone.clone()).or_default().push(a.clone());
        }
    }
    Ok(Ownership { keys: state.union(&wanted).map(Added::key).collect(), remove, kept: state.intersection(&wanted).cloned().collect() })
}

/// Removes the values Posthold added that `posthold.toml` no longer asks
/// for. `apply` runs it before writing Posthold's own records, which may take
/// their place: a custom CNAME leaving makes room for the panel's A record.
pub fn withdraw(cfg: &Config, report: &mut ApplyReport) -> Result<()> {
    let plan = ownership(cfg)?;
    for zone in plan.remove.keys() {
        let remove = plan.served(zone, &Knot.observe(zone)?);
        if remove.is_empty() {
            continue;
        }
        let actions: Vec<Action> = remove.iter().map(|a| Action::Remove { owner: (&a.name).into(), rdata: a.data.rdata() }).collect();
        for (a, changed) in remove.iter().zip(Knot.edit(zone, &actions)?) {
            if changed {
                report.changed(Component::Knot, format!("{zone}: custom record removed {a}"));
            }
        }
    }
    // Withdrawn, or already gone, or in a zone no longer hosted: forgotten either way.
    save_state(&plan.kept)
}

/// The `[[record]]` tables that go into `zone`.
pub fn in_zone<'a>(cfg: &'a Config, zone: &Fqdn) -> Vec<&'a DnsRecord> {
    cfg.records.iter().filter(|r| zone_of(cfg, &r.name) == Some(zone)).collect()
}

/// How a zone differs from its `[[record]]` tables: what `apply` repairs and
/// `check` reports.
pub struct Plan<'a> {
    /// The records Knot does not serve.
    pub missing: Vec<&'a DnsRecord>,
    /// The RRsets that hold only `[[record]]` values, at another TTL.
    pub retime: Vec<Retime>,
}

/// Compares `records`, all of one zone, with what Knot serves there.
/// `stalwarts` are the RRsets Stalwart publishes: a value beside Stalwart's
/// has Stalwart's TTL, whatever its own says.
fn plan<'a>(zone: &Fqdn, records: &[&'a DnsRecord], served: &Zone, stalwarts: &BTreeSet<RrsetKey>, owned: &BTreeSet<Added>) -> Plan<'a> {
    let missing = records.iter().filter(|r| !served.get(&r.key()).contains(&r.data.rdata().value())).copied().collect();
    let mut sets: BTreeMap<RrsetKey, Retime> = BTreeMap::new();
    for r in records.iter().filter(|r| !stalwarts.contains(&r.key())) {
        let key = r.key();
        let set = sets.entry(key.clone()).or_insert(Retime { key, ttl: Ttl(r.ttl.into()), ours: BTreeSet::new() });
        let value = r.data.rdata().value();
        // A pre-existing value stays at its owner's TTL even if it matches the TOML.
        if !served.get(&set.key).contains(&value)
            || owned.contains(&Added { zone: zone.clone(), name: r.name.clone(), data: r.data.clone() })
        {
            set.ours.insert(value);
        }
    }
    Plan { missing, retime: sets.into_values().filter(|set| set.is_due(served.get(&set.key))).collect() }
}

/// The changes for a plan, each with what `apply` prints for it. Values are
/// added first: they join an RRset at the TTL it has, then it is retimed whole.
fn actions(plan: Plan, stalwarts: &BTreeSet<RrsetKey>) -> (Vec<Action>, Vec<String>) {
    let add = plan.missing.into_iter().map(|r| {
        let ttl = if stalwarts.contains(&r.key()) { STALWART_TTL } else { Ttl(r.ttl.into()) };
        (Action::Add { owner: (&r.name).into(), ttl, rdata: r.data.rdata() }, format!("custom record added {r}"))
    });
    let retime = plan.retime.into_iter().map(|set| {
        let line = format!("custom records {} TTL -> {}", set.key, set.ttl);
        (Action::Retime(set), line)
    });
    add.chain(retime).unzip()
}

/// Adds the values `[[record]]` asks for that Knot does not serve yet, and
/// gives RRsets that hold only such values their TTL. Removals happen
/// earlier, in [`withdraw`]. Run once none of them collides with what
/// Stalwart publishes (`stalwarts`).
pub fn apply(cfg: &Config, report: &mut ApplyReport, stalwarts: &BTreeSet<RrsetKey>) -> Result<()> {
    // Recorded before Knot has them: an `apply` cut off after the commit
    // would otherwise leave values nothing remembers to remove. One recorded
    // and never added is added by the next run, or forgotten by `withdraw`.
    let mut state = load_state()?;

    for zone in cfg.zones() {
        let records = in_zone(cfg, zone);
        if records.is_empty() {
            continue;
        }
        let served = Knot.observe(zone)?;
        let plan = plan(zone, &records, &served, stalwarts, &state);
        // A pre-existing value could have been supplied by someone else.
        // Persist ownership only of values this run is about to add.
        if !plan.missing.is_empty() {
            state.extend(plan.missing.iter().map(|r| Added { zone: zone.clone(), name: r.name.clone(), data: r.data.clone() }));
            save_state(&state)?;
        }
        let (actions, lines) = actions(plan, stalwarts);
        if actions.is_empty() {
            continue;
        }
        for (line, changed) in lines.iter().zip(Knot.edit(zone, &actions)?) {
            if changed {
                report.changed(Component::Knot, format!("{zone}: {line}"));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Parsing a config runs [`validate`].
    fn try_cfg(records: &str) -> Result<Config> {
        Config::parse(&format!(
            "hostname = \"mail.example.com\"\nipv4 = \"5.6.7.8\"\nadmin_email = \"me@example.net\"\ndomains = [\"example.com\", \"example.org\"]\n{records}"
        ))
    }

    fn cfg(records: &str) -> Config {
        try_cfg(records).unwrap()
    }

    #[test]
    fn parses_every_type() {
        let c = cfg(r#"
[[record]]
name = "blog.example.com"
type = "CNAME"
value = "example.github.io"

[[record]]
name = "example.org"
type = "TXT"
value = "google-site-verification=abc"

[[record]]
name = "_sip._tcp.example.org"
type = "SRV"
priority = 10
weight = 5
port = 5060
value = "sip.example.org"
ttl = 300

[[record]]
name = "v6.example.com"
type = "AAAA"
value = "2001:db8::1"
"#);
        assert_eq!(c.records.len(), 4);
        assert_eq!(c.records[0].ttl.0, 3600);
        assert_eq!(c.records[0].data.rdata().text(), "example.github.io.");
        assert_eq!(c.records[2].data.rdata().text(), "10 5 5060 sip.example.org.");
        assert_eq!(c.records[2].ttl.0, 300);
        // Round trip through the file format.
        let back: Config = toml::from_str(&toml::to_string(&c).unwrap()).unwrap();
        assert_eq!(back.records, c.records);
    }

    #[test]
    fn refuses_what_posthold_publishes() {
        let a = try_cfg("[[record]]\nname = \"www.example.org\"\ntype = \"A\"\nvalue = \"1.2.3.4\"\n");
        assert!(a.unwrap_err().contains("Posthold publishes"));
        let cname = try_cfg("[[record]]\nname = \"example.org\"\ntype = \"CNAME\"\nvalue = \"x.example.net\"\n");
        assert!(cname.is_err());
        let outside = try_cfg("[[record]]\nname = \"example.net\"\ntype = \"A\"\nvalue = \"1.2.3.4\"\n");
        assert!(outside.unwrap_err().contains("not inside"));
    }

    #[test]
    fn state_file_parses_or_fails() {
        let text = r#"[{"zone": "example.org", "name": "example.org", "data": {"type": "TXT", "value": "site-verification=1"}}]"#;
        let state = parse_state(text).unwrap();
        assert_eq!(state.len(), 1);
        assert_eq!(state.first().unwrap().data.rtype(), "TXT");
        // What `save_state` writes reads back the same.
        assert_eq!(parse_state(&serde_json::to_string_pretty(&state).unwrap()).unwrap(), state);
        assert!(parse_state("[]").unwrap().is_empty());
        // A truncated or foreign file is an error, never an empty state.
        assert!(parse_state("").is_err());
        assert!(parse_state(&text[..40]).is_err());
        assert!(parse_state(r#"[{"zone": "example.org"}]"#).is_err());
    }

    #[test]
    fn long_txt_is_split_and_escaped() {
        let t = TxtValue::try_from(format!("{}\"x", "a".repeat(255))).unwrap();
        assert_eq!(t.quoted(), vec![format!("\"{}\"", "a".repeat(255)), "\"\\\"x\"".to_string()]);
        assert_eq!(RecordData::Txt { value: t.clone() }.rdata().text(), t.quoted().join(" "));
        assert!(TxtValue::try_from("tab\there".to_string()).is_err());
    }

    #[test]
    fn names_allow_underscores_and_wildcards() {
        assert!(RecordName::try_from("_dmarc.example.org".to_string()).is_ok());
        assert!(RecordName::try_from("*.example.org".to_string()).is_ok());
        assert!(RecordName::try_from("a.*.example.org".to_string()).is_err());
        assert!(RecordName::try_from("example".to_string()).is_err());
    }

    fn key(owner: &str, kind: Kind) -> RrsetKey {
        RrsetKey { owner: owner.parse().unwrap(), kind }
    }

    #[test]
    fn stalwart_conflicts() {
        let set = |owner, kind, shared| crate::apply::Rrset { publisher: None, key: key(owner, kind), claims: Vec::new(), shared };
        let intended = vec![
            set("example.org", Kind::Mx, false),
            set("example.org", Kind::Txt, true),
            set("_dmarc.example.org", Kind::Txt, false),
            set("autoconfig.example.org", Kind::Cname, false),
        ];
        let rec = |toml: &str| cfg(toml).records[0].clone();
        let verify = rec("[[record]]\nname = \"example.org\"\ntype = \"TXT\"\nvalue = \"site-verification=1\"\n");
        assert!(stalwart_conflict(&verify, &intended).is_none());
        let spf = rec("[[record]]\nname = \"example.org\"\ntype = \"TXT\"\nvalue = \"v=spf1 -all\"\n");
        assert!(stalwart_conflict(&spf, &intended).is_some());
        let mx = rec("[[record]]\nname = \"example.org\"\ntype = \"MX\"\npriority = 5\nvalue = \"mx.example.net\"\n");
        assert!(stalwart_conflict(&mx, &intended).is_some());
        let dmarc = rec("[[record]]\nname = \"_dmarc.example.org\"\ntype = \"TXT\"\nvalue = \"v=DMARC1; p=none\"\n");
        assert!(stalwart_conflict(&dmarc, &intended).is_some());
        let txt_at_cname = rec("[[record]]\nname = \"autoconfig.example.org\"\ntype = \"TXT\"\nvalue = \"x\"\n");
        assert!(stalwart_conflict(&txt_at_cname, &intended).is_some());
        let elsewhere = rec("[[record]]\nname = \"blog.example.org\"\ntype = \"CNAME\"\nvalue = \"x.example.net\"\n");
        assert!(stalwart_conflict(&elsewhere, &intended).is_none());
    }

    const TWO_TXT: &str = "[[record]]\nname = \"t.example.org\"\ntype = \"TXT\"\nvalue = \"a\"\nttl = 600\n\
                           [[record]]\nname = \"t.example.org\"\ntype = \"TXT\"\nvalue = \"b\"\nttl = 600\n";

    #[test]
    fn one_rrset_has_one_ttl() {
        assert!(try_cfg(TWO_TXT).is_ok());
        let mixed = try_cfg(&TWO_TXT.replacen("600", "300", 1));
        assert!(mixed.unwrap_err().contains("give them the same"));
        // Another type at the name is another RRset.
        let other = format!("{TWO_TXT}[[record]]\nname = \"t.example.org\"\ntype = \"A\"\nvalue = \"1.2.3.4\"\n");
        assert!(try_cfg(&other).is_ok());
    }

    #[test]
    fn plans_additions_and_ttls() {
        let c = cfg(TWO_TXT);
        let records: Vec<&DnsRecord> = c.records.iter().collect();
        let zone = c.zones().find(|z| z.as_str() == "example.org").unwrap();
        let state = wanted(&c).unwrap();
        let existing = Zone::parse("t.example.org. 300 TXT \"a\"").unwrap();
        assert!(plan(zone, &records, &existing, &BTreeSet::new(), &BTreeSet::new()).retime.is_empty());
        let planned = |text: &str, stalwarts: &BTreeSet<RrsetKey>| {
            let served = Zone::parse(text).unwrap();
            let plan = plan(zone, &records, &served, stalwarts, &state);
            let counts = (plan.missing.len(), plan.retime.len());
            (counts, actions(plan, stalwarts).0)
        };
        let none = BTreeSet::new();
        let both = "t.example.org. 600 TXT \"a\"\nt.example.org. 600 TXT \"b\"";
        assert_eq!(planned(both, &none), ((0, 0), vec![]));
        // Only the TTL differs: one change for the RRset.
        assert_eq!(planned(&both.replace("600", "300"), &none).0, (0, 1));
        // One value is there at an old TTL: the other joins it, then both move.
        let (counts, actions) = planned("t.example.org. 300 TXT \"a\"", &none);
        assert_eq!(counts, (1, 1));
        assert!(matches!(actions.as_slice(), [Action::Add { ttl: Ttl(600), .. }, Action::Retime(Retime { ttl: Ttl(600), .. })]));
        // Beside someone else's value the TTL is theirs.
        assert_eq!(planned(&format!("{}\nt.example.org. 300 TXT \"theirs\"", both.replace("600", "300")), &none).0, (0, 0));
        // In an RRset Stalwart publishes, its TTL holds even before its own value is there.
        let stalwarts = BTreeSet::from([key("t.example.org", Kind::Txt)]);
        let (counts, actions) = planned("t.example.org. 300 TXT \"a\"", &stalwarts);
        assert_eq!(counts, (1, 0));
        assert!(matches!(actions.as_slice(), [Action::Add { ttl: STALWART_TTL, .. }]));
    }
}
