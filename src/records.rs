//! Custom DNS records: `[[record]]` tables in `posthold.toml`, published in
//! Knot beside the records Posthold and Stalwart manage.
//!
//! Stalwart replaces whole RRsets for the types it publishes, but keeps TXT
//! values it did not write at names it does not own, such as a site
//! verification next to its SPF at the apex. So Posthold adds and removes its
//! custom values one at a time, never replacing an RRset, and remembers the
//! values it added in `paths::RECORDS_STATE` to remove them once they leave
//! the config.

use crate::{
    config::{Config, Fqdn, RecordName, TxtValue},
    knot::{Knot, Rdata},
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

const DEFAULT_TTL: u32 = 3600;

fn default_ttl() -> u32 {
    DEFAULT_TTL
}

fn is_default_ttl(t: &u32) -> bool {
    *t == DEFAULT_TTL
}

/// One `[[record]]` table.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DnsRecord {
    pub name: RecordName,
    #[serde(default = "default_ttl", skip_serializing_if = "is_default_ttl")]
    pub ttl: u32,
    #[serde(flatten)]
    pub data: RecordData,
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
/// them), a CNAME beside other data, a bad TTL.
pub fn validate(cfg: &Config) -> Result<()> {
    let ours: BTreeSet<(String, &str)> =
        cfg.zones().flat_map(|z| crate::apply::own_records(cfg, z)).map(|r| (r.owner.to_string(), r.rdata.rtype())).collect();
    for r in &cfg.records {
        let name = r.name.as_str();
        if zone_of(cfg, &r.name).is_none() {
            return Err(format!("record {r}: {name} is not inside a hosted domain"));
        }
        if !(60..=86400).contains(&r.ttl) {
            return Err(format!("record {r}: ttl must be 60 to 86400 seconds"));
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
    Ok(())
}

/// Refuses records that would collide with an RRset Stalwart publishes, given
/// its intended (owner, type) pairs. TXT at a name Stalwart does not own, such
/// as the apex, may sit beside Stalwart's, except a second SPF record.
pub fn stalwart_conflict(r: &DnsRecord, intended: &[crate::apply::Rrset], owns_txt: impl Fn(&str) -> bool) -> Option<String> {
    let name = r.name.as_str();
    let at_name: Vec<&str> = intended.iter().filter(|(o, _)| o == name).map(|(_, t)| t.as_str()).collect();
    if at_name.is_empty() {
        return None;
    }
    let rtype = r.data.rtype();
    if rtype == "CNAME" || at_name.contains(&"CNAME") {
        return Some(format!("Stalwart publishes records at {name}, so it cannot also hold a CNAME"));
    }
    if !at_name.contains(&rtype) {
        return None;
    }
    match &r.data {
        RecordData::Txt { value } if !owns_txt(name) => {
            if value.as_str().to_ascii_lowercase().starts_with("v=spf1") {
                Some(format!("Stalwart publishes the SPF record at {name}"))
            } else {
                None
            }
        }
        _ => Some(format!("Stalwart publishes the {rtype} records at {name}")),
    }
}

/// A value Posthold added to Knot from a `[[record]]` table. The TTL is not
/// part of it: a value is the zone, name and data.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct Added {
    zone: Fqdn,
    name: RecordName,
    data: RecordData,
}

/// Owners of `rtype` values Posthold added from `[[record]]` tables, including
/// ones that have since left the config and are about to be removed.
pub fn added_owners(rtype: &str) -> Result<BTreeSet<String>> {
    Ok(load_state()?.into_iter().filter(|a| a.data.rtype() == rtype).map(|a| a.name.to_string()).collect())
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

fn served(zone: &Fqdn, name: &RecordName, data: &RecordData) -> Result<bool> {
    Ok(Knot.rrset(zone, name.as_str(), data.rtype())?.contains(&data.rdata().text()))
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

/// Removes the values Posthold added that `posthold.toml` no longer asks
/// for. `apply` runs it before writing Posthold's own records, which may take
/// their place: a custom CNAME leaving makes room for the panel's A record.
pub fn withdraw(cfg: &Config) -> Result<()> {
    let state = load_state()?;
    let wanted = wanted(cfg)?;
    let mut by_zone: BTreeMap<&Fqdn, Vec<&Added>> = BTreeMap::new();
    for a in state.difference(&wanted) {
        if let Some(zone) = cfg.zones().find(|z| **z == a.zone) {
            by_zone.entry(zone).or_default().push(a);
        }
    }
    for (zone, remove) in by_zone {
        let mut plan = Vec::new();
        for a in remove {
            if served(zone, &a.name, &a.data)? {
                plan.push(a);
            }
        }
        if plan.is_empty() {
            continue;
        }
        Knot.edit(zone, |t| plan.iter().try_for_each(|a| t.unset_value(a.name.as_str(), &a.data.rdata())))?;
        for a in &plan {
            println!("knot: {zone}: custom record removed {} {} {}", a.name, a.data.rtype(), a.data.rdata().text());
        }
    }
    // Withdrawn, or already gone, or in a zone no longer hosted: forgotten either way.
    let kept: BTreeSet<Added> = state.intersection(&wanted).cloned().collect();
    save_state(&kept)
}

/// Adds the values `[[record]]` asks for that Knot does not serve yet.
/// Values already served are left alone, so a value Stalwart also publishes
/// is never removed by mistake: only values in the state are. Removals
/// happen earlier, in [`withdraw`].
pub fn apply(cfg: &Config) -> Result<()> {
    let state = load_state()?;
    let mut kept = BTreeSet::new();
    let mut by_zone: BTreeMap<&Fqdn, Vec<&DnsRecord>> = BTreeMap::new();
    for r in &cfg.records {
        let zone = zone_of(cfg, &r.name).ok_or_else(|| format!("record {r}: not inside a hosted domain"))?;
        by_zone.entry(zone).or_default().push(r);
    }
    for (zone, add) in by_zone {
        let mut plan = Vec::new();
        for r in add {
            let key = Added { zone: zone.clone(), name: r.name.clone(), data: r.data.clone() };
            if served(zone, &r.name, &r.data)? {
                // Kept in the state only if Posthold added it; one Stalwart wrote stays Stalwart's.
                if state.contains(&key) {
                    kept.insert(key);
                }
                continue;
            }
            plan.push(r);
            kept.insert(key);
        }
        if plan.is_empty() {
            continue;
        }
        Knot.edit(zone, |t| plan.iter().try_for_each(|r| t.set(r.name.as_str(), r.ttl, &r.data.rdata())))?;
        for r in &plan {
            println!("knot: {zone}: custom record added {r}");
        }
    }
    save_state(&kept)
}

/// For `check`: per zone with custom records, the ones Knot does not serve.
pub fn status(cfg: &Config) -> Result<Vec<(Fqdn, usize, Vec<String>)>> {
    let mut out = Vec::new();
    for zone in cfg.zones() {
        let mine: Vec<&DnsRecord> = cfg.records.iter().filter(|r| zone_of(cfg, &r.name) == Some(zone)).collect();
        if mine.is_empty() {
            continue;
        }
        let mut missing = Vec::new();
        for r in &mine {
            if !served(zone, &r.name, &r.data)? {
                missing.push(r.to_string());
            }
        }
        out.push((zone.clone(), mine.len(), missing));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(records: &str) -> Config {
        let text = format!(
            "hostname = \"mail.example.com\"\nipv4 = \"5.6.7.8\"\nadmin_email = \"me@example.net\"\ndomains = [\"example.com\", \"example.org\"]\n{records}"
        );
        toml::from_str(&text).unwrap()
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
        assert_eq!(c.records[0].ttl, 3600);
        assert_eq!(c.records[0].data.rdata().text(), "example.github.io.");
        assert_eq!(c.records[2].data.rdata().text(), "10 5 5060 sip.example.org.");
        assert_eq!(c.records[2].ttl, 300);
        assert!(validate(&c).is_ok());
        // Round trip through the file format.
        let back: Config = toml::from_str(&toml::to_string(&c).unwrap()).unwrap();
        assert_eq!(back.records, c.records);
    }

    #[test]
    fn refuses_what_posthold_publishes() {
        let a = cfg("[[record]]\nname = \"www.example.org\"\ntype = \"A\"\nvalue = \"1.2.3.4\"\n");
        assert!(validate(&a).unwrap_err().contains("Posthold publishes"));
        let cname = cfg("[[record]]\nname = \"example.org\"\ntype = \"CNAME\"\nvalue = \"x.example.net\"\n");
        assert!(validate(&cname).is_err());
        let outside = cfg("[[record]]\nname = \"example.net\"\ntype = \"A\"\nvalue = \"1.2.3.4\"\n");
        assert!(validate(&outside).unwrap_err().contains("not inside"));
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

    #[test]
    fn stalwart_conflicts() {
        let intended = vec![
            ("example.org".to_string(), "MX".to_string()),
            ("example.org".to_string(), "TXT".to_string()),
            ("_dmarc.example.org".to_string(), "TXT".to_string()),
            ("autoconfig.example.org".to_string(), "CNAME".to_string()),
        ];
        let owns = |n: &str| n.starts_with('_');
        let rec = |toml: &str| cfg(toml).records.remove(0);
        let verify = rec("[[record]]\nname = \"example.org\"\ntype = \"TXT\"\nvalue = \"site-verification=1\"\n");
        assert!(stalwart_conflict(&verify, &intended, owns).is_none());
        let spf = rec("[[record]]\nname = \"example.org\"\ntype = \"TXT\"\nvalue = \"v=spf1 -all\"\n");
        assert!(stalwart_conflict(&spf, &intended, owns).is_some());
        let mx = rec("[[record]]\nname = \"example.org\"\ntype = \"MX\"\npriority = 5\nvalue = \"mx.example.net\"\n");
        assert!(stalwart_conflict(&mx, &intended, owns).is_some());
        let dmarc = rec("[[record]]\nname = \"_dmarc.example.org\"\ntype = \"TXT\"\nvalue = \"v=DMARC1; p=none\"\n");
        assert!(stalwart_conflict(&dmarc, &intended, owns).is_some());
        let txt_at_cname = rec("[[record]]\nname = \"autoconfig.example.org\"\ntype = \"TXT\"\nvalue = \"x\"\n");
        assert!(stalwart_conflict(&txt_at_cname, &intended, owns).is_some());
    }
}
