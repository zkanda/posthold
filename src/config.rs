//! `posthold.toml`: the single typed source of desired state.

use crate::{paths, system};
use serde::{Deserialize, Serialize};
use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

/// A lowercase, absolute-free DNS name, validated at parse time.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Fqdn(String);

impl From<Fqdn> for String {
    fn from(f: Fqdn) -> String {
        f.0
    }
}

impl TryFrom<String> for Fqdn {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        let s = s.trim_end_matches('.').to_ascii_lowercase();
        let ok = !s.is_empty()
            && s.len() <= 253
            && s.contains('.')
            && s.split('.').all(|l| {
                !l.is_empty()
                    && l.len() <= 63
                    && !l.starts_with('-')
                    && !l.ends_with('-')
                    && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            });
        if ok { Ok(Fqdn(s)) } else { Err(format!("invalid domain name {s:?}")) }
    }
}

/// The most Posthold or Stalwart puts in front of a hosted name: a
/// certificate challenge for the longest label added under it.
const CHILD_ROOM: usize = "_acme-challenge.ua-auto-config.".len();
/// The same for the hostname, when it is not also a hosted domain: only
/// `ns1.`, `ns2.` and its own certificate's challenge go in front of it.
const HOST_ROOM: usize = "_acme-challenge.".len();

impl Fqdn {
    pub fn as_str(&self) -> &str {
        &self.0
    }
    /// `true` if `self` is `zone` or a name below it.
    pub fn is_in(&self, zone: &Fqdn) -> bool {
        self.0 == zone.0 || self.0.ends_with(&format!(".{}", zone.0))
    }
    /// `label.self`. Not checked again: `Config::validate` keeps hosted
    /// names short enough for every label Posthold adds.
    pub fn child(&self, label: &str) -> Fqdn {
        debug_assert!("_acme-challenge.".len() + label.len() < CHILD_ROOM, "{label} is longer than CHILD_ROOM allows");
        Fqdn(format!("{label}.{}", self.0))
    }
}

impl fmt::Display for Fqdn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A record owner: a DNS name whose labels may start with `_` (`_sip._tcp`,
/// `_github-challenge`), and whose first label may be `*`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct RecordName(String);

impl From<RecordName> for String {
    fn from(n: RecordName) -> String {
        n.0
    }
}

impl TryFrom<String> for RecordName {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        let s = s.trim_end_matches('.').to_ascii_lowercase();
        let labels: Vec<&str> = s.split('.').collect();
        let ok = s.len() <= 253
            && labels.len() >= 2
            && labels.iter().enumerate().all(|(i, l)| {
                (i == 0 && *l == "*")
                    || (!l.is_empty()
                        && l.len() <= 63
                        && !l.ends_with('-')
                        && !l.starts_with('-')
                        && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
            });
        if ok { Ok(RecordName(s)) } else { Err(format!("invalid record name {s:?}")) }
    }
}

impl RecordName {
    pub fn as_str(&self) -> &str {
        &self.0
    }
    /// `true` if the name is `zone` or below it.
    pub fn is_in(&self, zone: &Fqdn) -> bool {
        self.0 == zone.as_str() || self.0.ends_with(&format!(".{zone}"))
    }
}

impl fmt::Display for RecordName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// TXT text: printable ASCII, up to 2048 characters. Longer than 255, it is
/// published as several strings, which receivers join.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct TxtValue(String);

impl From<TxtValue> for String {
    fn from(t: TxtValue) -> String {
        t.0
    }
}

impl TryFrom<String> for TxtValue {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        if s.is_empty() || s.len() > 2048 {
            return Err("TXT value must be 1 to 2048 characters".into());
        }
        if !s.bytes().all(|b| (0x20..0x7f).contains(&b)) {
            return Err("TXT value must be printable ASCII".into());
        }
        Ok(TxtValue(s))
    }
}

impl TxtValue {
    pub fn as_str(&self) -> &str {
        &self.0
    }
    /// The quoted strings, as Knot writes and reads them.
    pub fn quoted(&self) -> Vec<String> {
        self.0
            .as_bytes()
            .chunks(255)
            .map(|c| format!("\"{}\"", String::from_utf8_lossy(c).replace('\\', "\\\\").replace('"', "\\\"")))
            .collect()
    }
}

/// An email address: `local@domain`, with a valid domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Email(String);

impl TryFrom<String> for Email {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        let s = s.trim().to_string();
        match s.split_once('@') {
            Some((local, domain))
                if !local.is_empty() && !local.contains(char::is_whitespace) && Fqdn::try_from(domain.to_string()).is_ok() =>
            {
                Ok(Email(s))
            }
            _ => Err(format!("invalid email address {s:?}")),
        }
    }
}

impl From<Email> for String {
    fn from(e: Email) -> String {
        e.0
    }
}

impl Email {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Email {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// An IPv4 address other servers can reach: not private, shared (CGNAT),
/// loopback, link-local, documentation, benchmarking, multicast or reserved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PublicIpv4(Ipv4Addr);

impl TryFrom<String> for PublicIpv4 {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        let ip: Ipv4Addr = s.trim().parse().map_err(|_| format!("invalid IPv4 address {s:?}"))?;
        let [a, b, c, _] = ip.octets();
        let special = a == 0
            || a == 10
            || a == 127
            || a >= 224
            || (a == 100 && b & 0xc0 == 64)
            || (a == 169 && b == 254)
            || (a == 172 && b & 0xf0 == 16)
            || (a == 192 && b == 0 && (c == 0 || c == 2))
            || (a == 192 && b == 168)
            || (a == 198 && b & 0xfe == 18)
            || (a == 198 && b == 51 && c == 100)
            || (a == 203 && b == 0 && c == 113);
        if special { Err(format!("{ip} is not a public address: other mail servers cannot reach it")) } else { Ok(PublicIpv4(ip)) }
    }
}

impl From<PublicIpv4> for String {
    fn from(ip: PublicIpv4) -> String {
        ip.0.to_string()
    }
}

impl PublicIpv4 {
    pub fn addr(&self) -> Ipv4Addr {
        self.0
    }
}

impl fmt::Display for PublicIpv4 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// An IPv6 address other servers can reach: global unicast (2000::/3), not
/// documentation (2001:db8::/32, 3fff::/20), 6to4 (2002::/16) or the IETF
/// protocol block (2001::/23, with Teredo and benchmarking). So never
/// link-local, unique local, loopback, multicast or a mapped IPv4 address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PublicIpv6(Ipv6Addr);

impl TryFrom<String> for PublicIpv6 {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        let ip: Ipv6Addr = s.trim().parse().map_err(|_| format!("invalid IPv6 address {s:?}"))?;
        let [a, b, ..] = ip.segments();
        let global = a & 0xe000 == 0x2000;
        let special = (a == 0x2001 && b == 0x0db8) || a & 0xfff0 == 0x3ff0 || a == 0x2002 || (a == 0x2001 && b & 0xfe00 == 0);
        if global && !special {
            Ok(PublicIpv6(ip))
        } else {
            Err(format!("{ip} is not a public address: other mail servers cannot reach it"))
        }
    }
}

impl From<PublicIpv6> for String {
    fn from(ip: PublicIpv6) -> String {
        ip.0.to_string()
    }
}

impl PublicIpv6 {
    pub fn addr(&self) -> Ipv6Addr {
        self.0
    }
}

impl fmt::Display for PublicIpv6 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// An S3 endpoint URL. HTTPS, except plain HTTP to a private IPv4 address
/// (a storage server on the same network): credentials never cross the
/// internet unencrypted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct S3Endpoint(String);

impl TryFrom<String> for S3Endpoint {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        let s = s.trim().trim_end_matches('/').to_string();
        let host_port = |rest: &str| rest.split('/').next().unwrap_or_default().to_string();
        // A port, when there is one, is a number.
        let port_ok = |host: &str| {
            host.rsplit_once(':')
                .is_none_or(|(_, p)| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok_and(|p| p > 0))
        };
        if let Some(rest) = s.strip_prefix("https://") {
            let host = host_port(rest);
            let name = host.rsplit_once(':').map_or(host.as_str(), |(h, _)| h).to_string();
            if port_ok(&host) && (Fqdn::try_from(name.clone()).is_ok() || name.parse::<Ipv4Addr>().is_ok()) {
                return Ok(S3Endpoint(s));
            }
        } else if let Some(rest) = s.strip_prefix("http://") {
            let host = host_port(rest);
            let ip = host.rsplit_once(':').map_or(host.as_str(), |(h, _)| h);
            if port_ok(&host) && ip.parse::<Ipv4Addr>().is_ok() && PublicIpv4::try_from(ip.to_string()).is_err() {
                return Ok(S3Endpoint(s));
            }
            return Err(format!("{s}: use https://, plain http:// is allowed only to a private IPv4 address"));
        }
        Err(format!("invalid S3 endpoint {s:?}, e.g. https://fsn1.your-objectstorage.com"))
    }
}

impl From<S3Endpoint> for String {
    fn from(e: S3Endpoint) -> String {
        e.0
    }
}

impl fmt::Display for S3Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// An S3 bucket name: 3 to 63 lowercase letters, digits, dots and hyphens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Bucket(String);

impl TryFrom<String> for Bucket {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        let s = s.trim().to_string();
        let ok = (3..=63).contains(&s.len())
            && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
            && s.as_bytes()[0].is_ascii_alphanumeric()
            && s.as_bytes()[s.len() - 1].is_ascii_alphanumeric();
        if ok { Ok(Bucket(s)) } else { Err(format!("invalid bucket name {s:?}")) }
    }
}

impl From<Bucket> for String {
    fn from(b: Bucket) -> String {
        b.0
    }
}

impl fmt::Display for Bucket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The nightly backup: a copy on this server, unless `local = false`, and
/// one in an S3 bucket once `posthold backup setup` has run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Backup {
    /// Keep a copy in /var/backups/posthold. On by default.
    #[serde(default = "Backup::on")]
    pub local: bool,
    /// The off-site copy. Set by `posthold backup setup`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3: Option<BackupTarget>,
}

impl Default for Backup {
    fn default() -> Self {
        Backup { local: true, s3: None }
    }
}

impl Backup {
    fn on() -> bool {
        true
    }

    /// Neither copy: no backup is taken.
    pub fn is_off(&self) -> bool {
        !self.local && self.s3.is_none()
    }
}

/// Where the off-site backup goes. The keys and the repository password are
/// secrets and live in `/etc/posthold/backup.toml`, not here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupTarget {
    pub endpoint: S3Endpoint,
    pub region: String,
    pub bucket: Bucket,
}

/// `/etc/posthold/posthold.toml`. Everything else Posthold manages derives from it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The server's own name; `ns1` and `ns2` live under it.
    pub hostname: Fqdn,
    /// Public IPv4 address, published in A and glue records.
    pub ipv4: PublicIpv4,
    /// Public IPv6 address, if the server has one: published in AAAA and glue
    /// records, and the source of mail sent over IPv6. None: IPv4 only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<PublicIpv6>,
    /// Where failure reports go. Best outside the hosted domains.
    pub admin_email: Email,
    /// Hosted domains. The first is the primary one.
    pub domains: Vec<Fqdn>,
    /// Nightly backup. Local only by default.
    #[serde(default)]
    pub backup: Backup,
    /// Custom DNS records, `[[record]]` tables, beside what Posthold and Stalwart publish.
    #[serde(default, rename = "record", skip_serializing_if = "Vec::is_empty")]
    pub records: Vec<crate::records::DnsRecord>,
}

impl Config {
    pub fn load() -> Result<Self, String> {
        let path = paths::CONFIG;
        let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e} (run `posthold install` first)"))?;
        let cfg: Config = toml::from_str(&text).map_err(|e| format!("{path}: {e}"))?;
        cfg.validate().map_err(|e| format!("{path}: {e}"))?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.domains.is_empty() {
            return Err("domains must list at least one domain".into());
        }
        // Names go under hosted domains (`hostmaster.` for the SOA, `www.`,
        // `admin.`, `ua-auto-config.`), each with an `_acme-challenge.` name
        // for its certificate, and a name stops at 253 characters.
        for name in &self.domains {
            if name.as_str().len() + CHILD_ROOM > 253 {
                return Err(format!(
                    "{name} is too long: names under it, such as _acme-challenge.ua-auto-config.{name}, would pass 253 characters"
                ));
            }
        }
        if self.hostname.as_str().len() + HOST_ROOM > 253 {
            let name = &self.hostname;
            return Err(format!("hostname {name} is too long: _acme-challenge.{name}, for its certificate, would pass 253 characters"));
        }
        if !self.domains.iter().any(|d| self.hostname.is_in(d)) {
            return Err(format!("hostname {} must be inside one of the hosted domains", self.hostname));
        }
        // postmaster@ of each hosted domain forwards to admin_email.
        if self.domains.iter().any(|d| self.admin_email.as_str().eq_ignore_ascii_case(&format!("postmaster@{d}"))) {
            return Err(format!(
                "admin_email {} would forward to itself: postmaster@ of a hosted domain forwards to admin_email",
                self.admin_email
            ));
        }
        crate::records::validate(self)
    }

    /// Writes `posthold.toml`, the only writer of it. The file on disk is
    /// changed in place, so comments and order survive wherever a value did
    /// not change; a new file gets a header.
    pub fn save(&self) -> Result<(), String> {
        self.validate()?;
        let old = std::fs::read_to_string(paths::CONFIG).unwrap_or_default();
        let text = self.merged_into(&old)?;
        system::write_file(paths::CONFIG, &text, 0o644, system::ROOT).map(|_| ())
    }

    /// `old` with this config's values: unchanged keys and `[[record]]`
    /// tables keep their text and comments, changed ones are replaced, and
    /// missing ones removed. Checked by reading the result back.
    fn merged_into(&self, old: &str) -> Result<String, String> {
        let new_text = toml::to_string(self).map_err(|e| e.to_string())?;
        let fresh = || format!("{HEADER}{new_text}");
        let (Ok(mut doc), Ok(old_value)) = (old.parse::<toml_edit::DocumentMut>(), toml::from_str::<toml::Table>(old)) else {
            return Ok(fresh());
        };
        if old.trim().is_empty() {
            return Ok(fresh());
        }
        let new_doc: toml_edit::DocumentMut = new_text.parse().map_err(|e: toml_edit::TomlError| e.to_string())?;
        let new_value: toml::Table = toml::from_str(&new_text).map_err(|e| e.to_string())?;
        merge(doc.as_table_mut(), &old_value, new_doc.as_table(), &new_value);
        let text = doc.to_string();
        // A merge that reads back differently is a bug here, not a reason to write it.
        match toml::from_str::<toml::Table>(&text) {
            Ok(back) if back == new_value => Ok(text),
            _ => Ok(fresh()),
        }
    }

    pub fn primary(&self) -> &Fqdn {
        &self.domains[0]
    }

    /// The DNS zones Knot serves: each hosted domain that is not inside
    /// another. A domain inside another, such as `box.example.org` beside
    /// `example.org`, is served from its parent's zone, as Mail-in-a-Box
    /// does: a subdomain has no registrar to delegate it.
    pub fn zones(&self) -> impl Iterator<Item = &Fqdn> {
        self.domains.iter().filter(|d| !self.domains.iter().any(|p| p != *d && d.is_in(p)))
    }

    /// The zone that serves `name`, if a hosted zone contains it.
    pub fn zone_of(&self, name: &Fqdn) -> Option<&Fqdn> {
        self.zones().find(|z| name.is_in(z))
    }

    /// What `zone`'s registrar needs so resolvers ask this server: install
    /// prints it, and the panel shows it for a domain not delegated yet.
    pub fn delegation(&self, zone: &Fqdn) -> Delegation {
        let nameservers = [self.hostname.child("ns1"), self.hostname.child("ns2")];
        let glue = if nameservers[0].is_in(zone) {
            [Some(IpAddr::V4(self.ipv4.addr())), self.ipv6.map(|ip| IpAddr::V6(ip.addr()))].into_iter().flatten().collect()
        } else {
            Vec::new()
        };
        Delegation { nameservers, glue }
    }
}

/// A zone's delegation at its registrar: the nameservers, and glue records
/// when they live inside the zone itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delegation {
    pub nameservers: [Fqdn; 2],
    /// The addresses for both nameservers' glue records, when the zone needs
    /// them: IPv4, and IPv6 when `ipv6` is set. Empty otherwise.
    pub glue: Vec<IpAddr>,
}

const HEADER: &str = "# Posthold desired state. Edit, then run `posthold apply`.\n";

/// Brings `doc` (whose values are `old`) to `new`, touching only what differs.
fn merge(doc: &mut toml_edit::Table, old: &toml::Table, new_doc: &toml_edit::Table, new: &toml::Table) {
    let gone: Vec<String> = old.keys().filter(|k| !new.contains_key(*k)).cloned().collect();
    for key in gone {
        doc.remove(&key);
    }
    for (key, value) in new {
        if old.get(key) == Some(value) {
            continue;
        }
        let Some(new_item) = new_doc.get(key) else { continue };
        match (old.get(key), value, doc.get_mut(key), new_item) {
            // A table such as [backup]: only its changed keys.
            (Some(toml::Value::Table(o)), toml::Value::Table(n), Some(toml_edit::Item::Table(d)), toml_edit::Item::Table(nd)) => {
                merge(d, o, nd, n)
            }
            // [[record]]: keep each table that stays, drop the ones removed, append the new.
            (
                Some(toml::Value::Array(o)),
                toml::Value::Array(n),
                Some(toml_edit::Item::ArrayOfTables(d)),
                toml_edit::Item::ArrayOfTables(nd),
            ) => {
                let mut keep: Vec<&toml::Value> = n.iter().collect();
                let mut i = 0;
                for old_entry in o {
                    match keep.iter().position(|k| *k == old_entry) {
                        Some(at) => {
                            keep.remove(at);
                            i += 1;
                        }
                        None => d.remove(i),
                    }
                }
                for (entry, table) in n.iter().zip(nd.iter()) {
                    if let Some(at) = keep.iter().position(|k| *k == entry) {
                        keep.remove(at);
                        d.push(table.clone());
                    }
                }
            }
            // An array such as `domains`: keep each value that stays, with its comments; drop the removed, append the new.
            (
                Some(toml::Value::Array(o)),
                toml::Value::Array(n),
                Some(toml_edit::Item::Value(toml_edit::Value::Array(d))),
                toml_edit::Item::Value(toml_edit::Value::Array(nd)),
            ) => {
                let mut keep: Vec<&toml::Value> = n.iter().collect();
                let mut i = 0;
                for old_entry in o {
                    match keep.iter().position(|k| *k == old_entry) {
                        Some(at) => {
                            keep.remove(at);
                            i += 1;
                        }
                        None => {
                            d.remove(i);
                        }
                    }
                }
                for (entry, value) in n.iter().zip(nd.iter()) {
                    if let Some(at) = keep.iter().position(|k| *k == entry) {
                        keep.remove(at);
                        d.push(value.clone());
                    }
                }
            }
            // Any other value: the new one, with the comments around the old.
            (_, _, Some(toml_edit::Item::Value(d)), toml_edit::Item::Value(nv)) => {
                let decor = d.decor().clone();
                *d = nv.clone();
                *d.decor_mut() = decor;
            }
            _ => {
                doc.insert(key, new_item.clone());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Backup, Bucket, Config, PublicIpv4, PublicIpv6, S3Endpoint};

    #[test]
    fn glue_only_for_the_hostnames_zone_with_both_addresses() {
        let mut cfg: Config = toml::from_str(include_str!("../posthold.example.toml")).unwrap();
        let (com, org) = (cfg.domains[0].clone(), cfg.domains[1].clone());
        let glue = |cfg: &Config, zone| cfg.delegation(zone).glue.iter().map(|ip| ip.to_string()).collect::<Vec<_>>();
        assert_eq!(glue(&cfg, &com), ["1.2.3.4"]);
        assert!(glue(&cfg, &org).is_empty());
        cfg.ipv6 = Some(PublicIpv6::try_from("2a01:4f8:c17::1".to_string()).unwrap());
        assert_eq!(glue(&cfg, &com), ["1.2.3.4", "2a01:4f8:c17::1"]);
        assert!(glue(&cfg, &org).is_empty());
        assert_eq!(cfg.delegation(&org).nameservers.map(|n| n.to_string()), ["ns1.mail.example.com", "ns2.mail.example.com"]);
    }

    #[test]
    fn admin_email_cannot_be_a_hosted_postmaster() {
        let mut cfg: Config = toml::from_str(include_str!("../posthold.example.toml")).unwrap();
        cfg.admin_email = super::Email::try_from(format!("PostMaster@{}", cfg.domains[0])).unwrap();
        assert!(cfg.validate().unwrap_err().contains("forward to itself"));
    }

    #[test]
    fn hosted_names_leave_room_for_the_labels_posthold_adds() {
        let mut cfg: Config = toml::from_str(include_str!("../posthold.example.toml")).unwrap();
        // Exactly at the limit, and one character over: `<label>.example.com`.
        let named =
            |len: usize| super::Fqdn::try_from(format!("{a}.{a}.{a}.{}.example.com", "b".repeat(len - 195), a = "a".repeat(60))).unwrap();
        let (ok, too_long) = (named(253 - super::CHILD_ROOM), named(254 - super::CHILD_ROOM));
        assert_eq!((ok.as_str().len(), too_long.as_str().len()), (253 - super::CHILD_ROOM, 254 - super::CHILD_ROOM));
        cfg.domains.push(ok.clone());
        assert!(cfg.validate().is_ok());
        cfg.domains.push(too_long);
        assert!(cfg.validate().unwrap_err().contains("too long"));
        cfg.domains.pop();
        // Every name Posthold adds, and its certificate challenge, fits.
        for label in crate::web::STALWART_LABELS.iter().chain(&["hostmaster", "www", "ns1", "ns2", crate::web::PANEL_LABEL]) {
            let child = ok.child(label);
            assert!(super::Fqdn::try_from(child.to_string()).is_ok(), "{label}");
            assert!(format!("_acme-challenge.{child}").len() <= 253, "{label}");
        }
        // The hostname needs room only for its own names, unless it is also a domain.
        let mut cfg: Config = toml::from_str(include_str!("../posthold.example.toml")).unwrap();
        let host =
            |len: usize| super::Fqdn::try_from(format!("{a}.{a}.{a}.{}.example.com", "h".repeat(len - 195), a = "a".repeat(60))).unwrap();
        cfg.hostname = host(253 - super::HOST_ROOM);
        assert!(cfg.validate().is_ok(), "{}", cfg.validate().unwrap_err());
        assert!(format!("_acme-challenge.{}", cfg.hostname).len() <= 253 && cfg.hostname.child("ns1").as_str().len() <= 253);
        cfg.hostname = host(254 - super::HOST_ROOM);
        assert!(cfg.validate().unwrap_err().contains("too long"));
    }

    #[test]
    fn a_subdomain_is_served_from_its_parents_zone() {
        let mut cfg: Config = toml::from_str(include_str!("../posthold.example.toml")).unwrap();
        let name = |s: &str| super::Fqdn::try_from(s.to_string()).unwrap();
        cfg.domains = vec![name("example.org"), name("box.example.org"), name("example.net"), name("notexample.org")];
        let zones: Vec<&str> = cfg.zones().map(|z| z.as_str()).collect();
        assert_eq!(zones, ["example.org", "example.net", "notexample.org"]);
        assert_eq!(cfg.zone_of(&name("box.example.org")).map(|z| z.as_str()), Some("example.org"));
        assert_eq!(cfg.zone_of(&name("www.box.example.org")).map(|z| z.as_str()), Some("example.org"));
        assert_eq!(cfg.zone_of(&name("notexample.org")).map(|z| z.as_str()), Some("notexample.org"));
        assert_eq!(cfg.zone_of(&name("example.com")), None);
    }

    #[test]
    fn save_keeps_comments_and_changes_only_what_differs() {
        let old = "# Mine: keep this.\nhostname = \"mail.example.com\"\nipv4 = \"1.2.3.4\" # the old box\nadmin_email = \"me@example.net\"\ndomains = [\"example.com\"]\n\n# Nightly.\n[backup]\nlocal = true\n\n# For the blog.\n[[record]]\nname = \"blog.example.com\"\ntype = \"CNAME\"\nvalue = \"example.github.io\"\n\n# Search console.\n[[record]]\nname = \"example.com\"\ntype = \"TXT\"\nvalue = \"google-site-verification=abc\"\n";
        let mut cfg: Config = toml::from_str(old).unwrap();
        // Unchanged: the same text.
        assert_eq!(cfg.merged_into(old).unwrap(), old);
        // One record removed, one added, the local copy off.
        cfg.records.remove(0);
        cfg.records.push(toml::from_str("name = \"home.example.com\"\ntype = \"A\"\nvalue = \"203.0.113.24\"\nttl = 300").unwrap());
        cfg.backup.local = false;
        let text = cfg.merged_into(old).unwrap();
        for kept in ["# Mine: keep this.", "# the old box", "# Nightly.", "# Search console.", "google-site-verification=abc"] {
            assert!(text.contains(kept), "{kept} lost:\n{text}");
        }
        assert!(!text.contains("blog.example.com") && text.contains("home.example.com") && text.contains("local = false"), "{text}");
        let back: Config = toml::from_str(&text).unwrap();
        assert_eq!((back.records, back.backup), (cfg.records.clone(), cfg.backup.clone()));
        // A domain added, and the IPv4 changed: the comments around them stay.
        let commented = old.replace("domains = [\"example.com\"]", "# Mine.\ndomains = [\"example.com\"] # primary first");
        let mut more: Config = toml::from_str(&commented).unwrap();
        more.domains.push("example.dev".to_string().try_into().unwrap());
        more.ipv4 = PublicIpv4::try_from("5.6.7.8".to_string()).unwrap();
        let text = more.merged_into(&commented).unwrap();
        for kept in ["# Mine.\ndomains = [\"example.com\", \"example.dev\"] # primary first\n", "ipv4 = \"5.6.7.8\" # the old box"] {
            assert!(text.contains(kept), "{kept} lost:\n{text}");
        }
        assert_eq!(toml::from_str::<Config>(&text).unwrap().domains, more.domains);
        // A new file, or one that doesn't parse: written whole, with the header.
        for broken in ["", "not toml ["] {
            assert!(cfg.merged_into(broken).unwrap().starts_with(super::HEADER));
        }
    }

    #[test]
    fn example_config_is_valid() {
        let cfg: Config = toml::from_str(include_str!("../posthold.example.toml")).unwrap();
        cfg.validate().unwrap();
    }

    #[test]
    fn backup_defaults_to_local() {
        let mut cfg: Config = toml::from_str(include_str!("../posthold.example.toml")).unwrap();
        assert!(cfg.backup.local && cfg.backup.s3.is_some());
        cfg.backup = Backup::default();
        let text = toml::to_string(&cfg).unwrap();
        let back: Config = toml::from_str(&text).unwrap();
        assert_eq!(back.backup, Backup { local: true, s3: None });
        // Written before the section existed: local on, no bucket.
        let without = text.split("[backup]").next().unwrap();
        assert_eq!(toml::from_str::<Config>(without).unwrap().backup, Backup::default());
        assert!(Backup { local: false, s3: None }.is_off());
    }

    #[test]
    fn s3_endpoint() {
        for ok in [
            "https://fsn1.your-objectstorage.com",
            "https://s3.eu-central-1.amazonaws.com/",
            "http://10.0.0.5:9000",
            "https://minio.lan:9000",
        ] {
            assert!(S3Endpoint::try_from(ok.to_string()).is_ok(), "{ok}");
        }
        for bad in [
            "http://s3.amazonaws.com",
            "http://45.10.20.30:9000",
            "s3.amazonaws.com",
            "ftp://x.example.com",
            "https://",
            "https://minio.lan:port",
            "https://minio.lan:0",
            "http://10.0.0.5:99999",
            "https://minio.lan:+443",
            "https://minio.lan:",
        ] {
            assert!(S3Endpoint::try_from(bad.to_string()).is_err(), "{bad}");
        }
        assert!(Bucket::try_from("posthold-backups".to_string()).is_ok());
        for bad in ["ab", "Upper", "-x-y", "under_score"] {
            assert!(Bucket::try_from(bad.to_string()).is_err(), "{bad}");
        }
    }

    #[test]
    fn public_ipv4() {
        for ok in ["1.1.1.1", "45.10.20.30", "100.128.0.1", "172.32.0.1", "192.0.1.1", "198.20.0.1", "223.255.255.254"] {
            assert!(PublicIpv4::try_from(ok.to_string()).is_ok(), "{ok}");
        }
        for bad in [
            "0.1.2.3",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.8",
            "192.0.2.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.255.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "1.2.3",
            "mail",
        ] {
            assert!(PublicIpv4::try_from(bad.to_string()).is_err(), "{bad}");
        }
    }

    #[test]
    fn public_ipv6() {
        for ok in ["2a01:4f8:c17:1234::1", "2001:200::1", "2600::1", "2c0f:fb50::1"] {
            assert!(PublicIpv6::try_from(ok.to_string()).is_ok(), "{ok}");
        }
        for bad in [
            "::",
            "::1",
            "fe80::1",
            "fd00::1",
            "fc00::1",
            "ff02::1",
            "::ffff:45.10.20.30",
            "64:ff9b::1.2.3.4",
            "2001:db8::1",
            "2001::1",
            "2001:1ff::1",
            "2002:c000:204::1",
            "3fff::1",
            "4000::1",
            "45.10.20.30",
            "mail",
        ] {
            assert!(PublicIpv6::try_from(bad.to_string()).is_err(), "{bad}");
        }
        // Optional: a config without it is IPv4 only, and saving keeps it out.
        let cfg: Config = toml::from_str(include_str!("../posthold.example.toml")).unwrap();
        assert!(cfg.ipv6.is_none() && !toml::to_string(&cfg).unwrap().contains("ipv6"));
        let text = "hostname = \"mail.example.com\"\nipv4 = \"45.10.20.30\"\nipv6 = \"2a01:4f8::1\"\nadmin_email = \"me@example.net\"\ndomains = [\"example.com\"]\n";
        let cfg: Config = toml::from_str(text).unwrap();
        assert_eq!(cfg.ipv6.map(|ip| ip.to_string()).as_deref(), Some("2a01:4f8::1"));
        assert!(toml::from_str::<Config>(&text.replace("2a01:4f8::1", "fe80::1")).is_err());
    }
}
