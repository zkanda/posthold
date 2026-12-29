//! `posthold.toml`: the single typed source of desired state.

use crate::{
    paths,
    records::{DnsRecord, RecordData},
    system,
};
use serde::{Deserialize, Deserializer, Serialize, de::Error as _};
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

/// Labels reserved by Posthold. Hosted names have room for these at validation.
#[derive(Clone, Copy, Debug)]
pub struct HostLabel(&'static str);

impl HostLabel {
    pub const MAIL: [Self; 4] = [Self("autoconfig"), Self("autodiscover"), Self("mta-sts"), Self("ua-auto-config")];
    pub const HOSTMASTER: Self = Self("hostmaster");
    pub const WWW: Self = Self("www");
    pub const NS1: Self = Self("ns1");
    pub const NS2: Self = Self("ns2");
    pub const PANEL: Self = Self("admin");
}

impl Fqdn {
    pub fn as_str(&self) -> &str {
        &self.0
    }
    /// `true` if `self` is `zone` or a name below it.
    pub fn is_in(&self, zone: &Fqdn) -> bool {
        self.0 == zone.0 || self.0.ends_with(&format!(".{}", zone.0))
    }
    /// `label.self`. The configuration keeps hosted
    /// names short enough for every label Posthold adds.
    pub fn child(&self, HostLabel(label): HostLabel) -> Fqdn {
        debug_assert!("_acme-challenge.".len() + label.len() < CHILD_ROOM, "{label} is longer than CHILD_ROOM allows");
        Fqdn::try_from(format!("{label}.{}", self.0)).expect("configured name has room for a service label")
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

/// An email address: `local@domain`. The domain is an [`Fqdn`], so it is kept
/// lowercase and without a final dot; the part before the `@` stays as typed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Email(String);

impl TryFrom<String> for Email {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        let s = s.trim();
        let invalid = || format!("invalid email address {s:?}");
        let (local, domain) = s.split_once('@').ok_or_else(invalid)?;
        if local.is_empty() || local.contains(char::is_whitespace) {
            return Err(invalid());
        }
        let domain = Fqdn::try_from(domain.to_string()).map_err(|_| invalid())?;
        Ok(Email(format!("{local}@{domain}")))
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

/// The two IPv4 policies share one classification. Only local or shared
/// networks permit HTTP storage. Other special addresses satisfy neither policy.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ipv4Scope {
    Public,
    LocalOrShared,
    OtherSpecial,
}

impl From<Ipv4Addr> for Ipv4Scope {
    fn from(ip: Ipv4Addr) -> Self {
        match ip.octets() {
            // RFC 6598 shared address space includes Tailscale addresses.
            [100, 64..=127, ..] => Self::LocalOrShared,
            _ if ip.is_private() || ip.is_loopback() => Self::LocalOrShared,
            [0 | 224..=255, ..] | [169, 254, ..] | [192, 0, 0 | 2, _] | [198, 18 | 19, ..] | [198, 51, 100, _] | [203, 0, 113, _] => {
                Self::OtherSpecial
            }
            _ => Self::Public,
        }
    }
}

impl TryFrom<String> for PublicIpv4 {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        let ip: Ipv4Addr = s.trim().parse().map_err(|_| format!("invalid IPv4 address {s:?}"))?;
        match Ipv4Scope::from(ip) {
            Ipv4Scope::Public => Ok(PublicIpv4(ip)),
            Ipv4Scope::LocalOrShared | Ipv4Scope::OtherSpecial => {
                Err(format!("{ip} is not a public address: other mail servers cannot reach it"))
            }
        }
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

/// HTTP is an explicit exception for private, shared and loopback IPv4.
/// Other addresses rejected for public mail hosting still require HTTPS.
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
            if port_ok(&host) && ip.parse::<Ipv4Addr>().is_ok_and(|ip| Ipv4Scope::from(ip) == Ipv4Scope::LocalOrShared) {
                return Ok(S3Endpoint(s));
            }
            return Err(format!(
                "{s}: use https://, plain http:// is allowed only to private, shared (100.64.0.0/10) or loopback IPv4 addresses"
            ));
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

/// `/etc/posthold/posthold.toml` as written: each value is valid on its own,
/// but not yet checked against the others. Only a [`Config`] made from it is used.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigFile {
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
    #[serde(default, rename = "record", skip_serializing_if = "Vec::is_empty", deserialize_with = "known_records")]
    pub records: Vec<DnsRecord>,
}

/// The `[[record]]` tables, refusing a key the record does not have. serde's
/// `deny_unknown_fields` does not work on [`DnsRecord`], whose data is
/// flattened, so a key is unknown when the parsed record does not write it back.
fn known_records<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<DnsRecord>, D::Error> {
    struct Known(DnsRecord);
    impl<'de> Deserialize<'de> for Known {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            let given = toml::Table::deserialize(d)?;
            let record = DnsRecord::deserialize(toml::Value::Table(given.clone())).map_err(|e| D::Error::custom(e.message()))?;
            let written = toml::Value::try_from(&record).map_err(D::Error::custom)?;
            // The default TTL is not written back.
            match given.keys().find(|k| *k != "ttl" && written.get(k.as_str()).is_none()) {
                Some(k) => Err(D::Error::custom(format!("unknown field `{k}` in record {record}"))),
                None => Ok(Known(record)),
            }
        }
    }
    Ok(Vec::<Known>::deserialize(d)?.into_iter().map(|k| k.0).collect())
}

/// The desired state, valid as a whole: at least one hosted domain, none
/// twice, the hostname inside one, and no record that collides with
/// Posthold's. It can be read (through `Deref`) but not changed: a change is
/// a [`ConfigEdit`], which makes a new one, checked again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ConfigFile", into = "ConfigFile")]
pub struct Config {
    file: ConfigFile,
    desired: crate::desired::DesiredState,
}

impl std::ops::Deref for Config {
    type Target = ConfigFile;
    fn deref(&self) -> &ConfigFile {
        &self.file
    }
}

impl From<Config> for ConfigFile {
    fn from(cfg: Config) -> ConfigFile {
        cfg.file
    }
}

impl ConfigFile {
    /// What the values must satisfy together.
    fn check_domains(&self) -> Result<&Fqdn, String> {
        if self.domains.is_empty() {
            return Err("domains must list at least one domain".into());
        }
        if let Some((_, twice)) = self.domains.iter().enumerate().find(|(i, d)| self.domains[..*i].contains(d)) {
            return Err(format!("domains lists {twice} twice"));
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
        Ok(&self.domains[0])
    }
}

impl TryFrom<ConfigFile> for Config {
    type Error = String;
    fn try_from(file: ConfigFile) -> Result<Self, String> {
        let primary = file.check_domains()?;
        let desired = crate::desired::DesiredState::compile(&file, primary);
        let cfg = Config { file, desired };
        crate::records::validate(&cfg)?;
        Ok(cfg)
    }
}

/// One change to `posthold.toml`. The panel, `backup setup` and `restore`
/// all change it through [`Config::edited`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigEdit {
    AddRecord(DnsRecord),
    RemoveRecord(DnsRecord),
    /// Hosted after the ones already there, so the primary domain stays.
    AddDomain(Fqdn),
    /// `local` under `[backup]`.
    LocalBackup(bool),
    /// The bucket `backup setup` chose.
    OffSiteBackup(BackupTarget),
    /// A restore onto another server: its addresses, and the bucket it came
    /// from, or none.
    MoveTo {
        ipv4: PublicIpv4,
        ipv6: Option<PublicIpv6>,
        s3: Option<BackupTarget>,
    },
}

impl Config {
    pub fn load() -> Result<Self, String> {
        let path = paths::CONFIG;
        let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e} (run `posthold install` first)"))?;
        Config::parse(&text).map_err(|e| format!("{path}: {e}"))
    }

    /// The text of a `posthold.toml`, parsed and checked.
    pub fn parse(text: &str) -> Result<Self, String> {
        toml::from_str::<ConfigFile>(text).map_err(|e| e.to_string())?.try_into()
    }

    /// This config with one change, checked as a whole. Nothing is saved.
    pub fn edited(&self, edit: &ConfigEdit) -> Result<Config, String> {
        let mut file = self.file.clone();
        match edit {
            ConfigEdit::AddRecord(record) if file.records.contains(record) => {
                return Err(format!("{record} is already in posthold.toml"));
            }
            ConfigEdit::AddRecord(record) => file.records.push(record.clone()),
            ConfigEdit::RemoveRecord(record) => {
                let at = file.records.iter().position(|r| r == record).ok_or_else(|| format!("{record} is not in posthold.toml"))?;
                file.records.remove(at);
            }
            ConfigEdit::AddDomain(domain) if file.domains.contains(domain) => {
                return Err(format!("{domain} is already a hosted domain"));
            }
            ConfigEdit::AddDomain(domain) => file.domains.push(domain.clone()),
            ConfigEdit::LocalBackup(on) => file.backup.local = *on,
            ConfigEdit::OffSiteBackup(target) => file.backup.s3 = Some(target.clone()),
            ConfigEdit::MoveTo { ipv4, ipv6, s3 } => {
                // The admin's records that point at this server move with it.
                let old_v6 = file.ipv6.map(|ip| ip.addr());
                file.records.retain_mut(|r| match &mut r.data {
                    RecordData::A { value } if *value == file.ipv4.addr() => {
                        *value = ipv4.addr();
                        true
                    }
                    RecordData::Aaaa { value } if Some(*value) == old_v6 => match ipv6 {
                        Some(new) => {
                            *value = new.addr();
                            true
                        }
                        None => false,
                    },
                    _ => true,
                });
                // One for the new address may have been added ahead of the move.
                let mut seen = std::collections::BTreeSet::new();
                file.records.retain(|r| seen.insert((r.name.clone(), r.data.clone())));
                file.ipv4 = *ipv4;
                file.ipv6 = *ipv6;
                file.backup.s3 = s3.clone();
            }
        }
        file.try_into()
    }

    pub fn desired(&self) -> &crate::desired::DesiredState {
        &self.desired
    }

    /// Writes `posthold.toml`, the only writer of it. The file on disk is
    /// changed in place, so comments and order survive wherever a value did
    /// not change; a new file gets a header.
    pub fn save(&self) -> Result<(), String> {
        match std::fs::read_to_string(paths::CONFIG) {
            Ok(old) => self.save_over(&old),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => self.save_over(""),
            Err(e) => Err(format!("{}: {e}", paths::CONFIG)),
        }
    }

    /// Writes `posthold.toml` as `old` with this config's values: `restore`
    /// passes the backup's text, so its comments come back too.
    pub fn save_over(&self, old: &str) -> Result<(), String> {
        system::write_file(paths::CONFIG, &self.merged_into(old)?, 0o644, system::ROOT).map(|_| ())
    }

    /// `old` with this config's values: unchanged keys and `[[record]]`
    /// tables keep their text and comments, changed ones are replaced, and
    /// missing ones removed. Checked by reading the result back. Both sides
    /// are compared as parsed, so `Example.COM`, or a default left out or
    /// written down, is not a change.
    fn merged_into(&self, old: &str) -> Result<String, String> {
        let table = |file: &ConfigFile| toml::Table::try_from(file).map_err(|e| e.to_string());
        let new_text = toml::to_string(&self.file).map_err(|e| e.to_string())?;
        let fresh = || format!("{HEADER}{new_text}");
        let (Ok(mut doc), Ok(old_file)) = (old.parse::<toml_edit::DocumentMut>(), toml::from_str::<ConfigFile>(old)) else {
            return Ok(fresh());
        };
        let new_doc: toml_edit::DocumentMut = new_text.parse().map_err(|e: toml_edit::TomlError| e.to_string())?;
        merge(doc.as_table_mut(), &table(&old_file)?, new_doc.as_table(), &table(&self.file)?);
        let text = doc.to_string();
        // A merge that reads back differently is a bug here, not a reason to write it.
        match toml::from_str::<ConfigFile>(&text) {
            Ok(back) if back == self.file => Ok(text),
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
        self.desired.zones.iter()
    }

    /// The zone that serves `name`, if a hosted zone contains it.
    pub fn zone_of(&self, name: &Fqdn) -> Option<&Fqdn> {
        self.zones().find(|z| name.is_in(z))
    }

    /// Whether Stalwart's certificates cover `name`: each holds a hosted
    /// domain and the names one label below it.
    pub fn mail_certificate_covers(&self, name: &Fqdn) -> bool {
        let below = |d: &Fqdn| name.as_str().split_once('.').is_some_and(|(_, parent)| parent == d.as_str());
        self.domains.iter().any(|d| d == name || below(d))
    }

    /// What `zone`'s registrar needs so resolvers ask this server: install
    /// prints it, and the panel shows it for a domain not delegated yet.
    pub fn delegation(&self, zone: &Fqdn) -> Delegation {
        let nameservers = self.desired.nameservers.clone();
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

/// For tests, here and in other modules: configs to start from, and variations
/// of them, checked like any other.
#[cfg(test)]
impl Config {
    /// `posthold.example.toml`.
    pub fn example() -> Config {
        Config::parse(include_str!("../posthold.example.toml")).unwrap()
    }

    /// The example with another hostname and other hosted domains. Its
    /// `admin_email` is outside any of them.
    pub fn hosting(hostname: &str, domains: &[&str]) -> Config {
        let name = |s: &str| Fqdn::try_from(s.to_string()).unwrap();
        Config::example().with(|f| {
            f.hostname = name(hostname);
            f.domains = domains.iter().map(|d| name(d)).collect();
            f.admin_email = "admin@elsewhere.test".to_string().try_into().unwrap();
        })
    }

    /// This config with any change; panics when the result is not valid.
    pub fn with(&self, change: impl FnOnce(&mut ConfigFile)) -> Config {
        self.try_with(change).unwrap()
    }

    /// This config with any change, or why it is not valid.
    pub fn try_with(&self, change: impl FnOnce(&mut ConfigFile)) -> Result<Config, String> {
        let mut file = self.file.clone();
        change(&mut file);
        file.try_into()
    }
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
                        None => {
                            d.remove(i);
                        }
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
    use super::{Backup, Bucket, Config, ConfigEdit, DnsRecord, Email, Fqdn, PublicIpv4, PublicIpv6, S3Endpoint};

    const BASE: &str =
        "hostname = \"mail.example.com\"\nipv4 = \"45.10.20.30\"\nadmin_email = \"me@example.net\"\ndomains = [\"example.com\"]\n";

    fn name(s: &str) -> Fqdn {
        Fqdn::try_from(s.to_string()).unwrap()
    }

    fn record(text: &str) -> DnsRecord {
        toml::from_str(text).unwrap()
    }

    #[test]
    fn glue_only_for_the_hostnames_zone_with_both_addresses() {
        let cfg = Config::example();
        let (com, org) = (cfg.domains[0].clone(), cfg.domains[1].clone());
        let glue = |cfg: &Config, zone| cfg.delegation(zone).glue.iter().map(|ip| ip.to_string()).collect::<Vec<_>>();
        assert_eq!(glue(&cfg, &com), ["1.2.3.4"]);
        assert!(glue(&cfg, &org).is_empty());
        let cfg = cfg.with(|f| f.ipv6 = Some(PublicIpv6::try_from("2a01:4f8:c17::1".to_string()).unwrap()));
        assert_eq!(glue(&cfg, &com), ["1.2.3.4", "2a01:4f8:c17::1"]);
        assert!(glue(&cfg, &org).is_empty());
        assert_eq!(cfg.delegation(&org).nameservers.map(|n| n.to_string()), ["ns1.mail.example.com", "ns2.mail.example.com"]);
    }

    #[test]
    fn admin_email_cannot_be_a_hosted_postmaster() {
        // However its domain is written.
        for email in ["PostMaster@example.com", "postmaster@Example.COM", "postmaster@example.com."] {
            let refused = Config::example().try_with(|f| f.admin_email = Email::try_from(email.to_string()).unwrap()).unwrap_err();
            assert!(refused.contains("forward to itself"), "{email}: {refused}");
        }
    }

    #[test]
    fn email_domains_are_normalized() {
        let email = |s: &str| Email::try_from(s.to_string()).map(String::from);
        assert_eq!(email(" Me.Too@Example.NET. ").unwrap(), "Me.Too@example.net");
        for bad in ["example.net", "@example.net", "a b@example.net", "a@b@example.net", "me@", "me@localhost"] {
            assert!(email(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn domains_are_unique_and_at_least_one() {
        let domains = |list: &str| Config::parse(&BASE.replace("[\"example.com\"]", list)).map(|_| ());
        assert!(domains("[]").unwrap_err().contains("at least one"));
        assert_eq!(domains("[\"example.com\", \"Example.COM.\"]").unwrap_err(), "domains lists example.com twice");
        assert!(domains("[\"example.org\"]").unwrap_err().contains("must be inside"));
        // serde's way in checks the same.
        assert!(toml::from_str::<Config>(&BASE.replace("[\"example.com\"]", "[]")).is_err());
    }

    #[test]
    fn unknown_keys_are_refused_everywhere() {
        let with = |extra: &str| Config::parse(&format!("{BASE}{extra}"));
        let a = "[[record]]\nname = \"home.example.com\"\ntype = \"A\"\nvalue = \"203.0.113.24\"\n";
        let mx = "[[record]]\nname = \"lists.example.com\"\ntype = \"MX\"\nvalue = \"mx.example.net\"\npriority = 5\n";
        assert_eq!(with(&format!("{a}ttl = 3600\n{mx}ttl = 300\n")).unwrap().records.len(), 2);
        for (extra, key) in [
            ("colour = 1\n".to_string(), "colour"),
            ("[backup]\nremote = true\n".to_string(), "remote"),
            (format!("{a}tll = 300\n"), "tll"),
            // Known for another type only.
            (format!("{a}priority = 5\n"), "priority"),
            (format!("{mx}weight = 5\n"), "weight"),
        ] {
            let e = with(&extra).unwrap_err();
            assert!(e.contains("unknown field") && e.contains(key), "{extra}: {e}");
        }
        assert!(with(&mx.replace("priority = 5\n", "")).unwrap_err().contains("priority"));
    }

    #[test]
    fn hosted_names_leave_room_for_the_labels_posthold_adds() {
        let cfg = Config::example();
        // Exactly at the limit, and one character over: `<label>.example.com`.
        let named = |len: usize| name(&format!("{a}.{a}.{a}.{}.example.com", "b".repeat(len - 195), a = "a".repeat(60)));
        let (ok, too_long) = (named(253 - super::CHILD_ROOM), named(254 - super::CHILD_ROOM));
        assert_eq!((ok.as_str().len(), too_long.as_str().len()), (253 - super::CHILD_ROOM, 254 - super::CHILD_ROOM));
        let cfg = cfg.edited(&ConfigEdit::AddDomain(ok.clone())).unwrap();
        assert!(cfg.edited(&ConfigEdit::AddDomain(too_long)).unwrap_err().contains("too long"));
        // Every name Posthold adds, and its certificate challenge, fits.
        use super::HostLabel;
        for label in
            HostLabel::MAIL.into_iter().chain([HostLabel::HOSTMASTER, HostLabel::WWW, HostLabel::NS1, HostLabel::NS2, HostLabel::PANEL])
        {
            let child = ok.child(label);
            assert!(Fqdn::try_from(child.to_string()).is_ok(), "{label:?}");
            assert!(format!("_acme-challenge.{child}").len() <= 253, "{label:?}");
        }
        // The hostname needs room only for its own names, unless it is also a domain.
        let cfg = Config::example().with(|f| f.hostname = named(253 - super::HOST_ROOM));
        assert!(format!("_acme-challenge.{}", cfg.hostname).len() <= 253 && cfg.hostname.child(HostLabel::NS1).as_str().len() <= 253);
        assert!(cfg.try_with(|f| f.hostname = named(254 - super::HOST_ROOM)).unwrap_err().contains("too long"));
    }

    #[test]
    fn a_subdomain_is_served_from_its_parents_zone() {
        let cfg = Config::hosting("mail.example.org", &["example.org", "box.example.org", "example.net", "notexample.org"]);
        let zones: Vec<&str> = cfg.zones().map(|z| z.as_str()).collect();
        assert_eq!(zones, ["example.org", "example.net", "notexample.org"]);
        assert_eq!(cfg.zone_of(&name("box.example.org")).map(|z| z.as_str()), Some("example.org"));
        assert_eq!(cfg.zone_of(&name("www.box.example.org")).map(|z| z.as_str()), Some("example.org"));
        assert_eq!(cfg.zone_of(&name("notexample.org")).map(|z| z.as_str()), Some("notexample.org"));
        assert_eq!(cfg.zone_of(&name("example.com")), None);
    }

    #[test]
    fn edits_make_a_new_checked_config() {
        let cfg = Config::example();
        let home = record("name = \"home.example.com\"\ntype = \"A\"\nvalue = \"203.0.113.24\"");
        let added = cfg.edited(&ConfigEdit::AddRecord(home.clone())).unwrap();
        assert_eq!((cfg.records.len(), &added.records[..]), (0, &[home.clone()][..]));
        assert!(added.edited(&ConfigEdit::AddRecord(home.clone())).unwrap_err().contains("already"));
        assert_eq!(added.edited(&ConfigEdit::RemoveRecord(home.clone())).unwrap(), cfg);
        assert!(cfg.edited(&ConfigEdit::RemoveRecord(home)).unwrap_err().contains("is not in posthold.toml"));

        assert!(cfg.edited(&ConfigEdit::AddDomain(name("example.org"))).unwrap_err().contains("already a hosted domain"));
        let more = cfg.edited(&ConfigEdit::AddDomain(name("example.dev"))).unwrap();
        assert_eq!((more.primary(), more.domains.last()), (cfg.primary(), Some(&name("example.dev"))));

        assert!(!cfg.edited(&ConfigEdit::LocalBackup(false)).unwrap().backup.local);
        let target = cfg.backup.s3.clone().unwrap();
        let local_only = cfg.with(|f| f.backup.s3 = None);
        assert_eq!(local_only.edited(&ConfigEdit::OffSiteBackup(target)).unwrap(), cfg);

        // A move is checked with the records that came along: this AAAA is
        // fine without ipv6, and Posthold's own with it.
        let www =
            cfg.edited(&ConfigEdit::AddRecord(record("name = \"www.example.com\"\ntype = \"AAAA\"\nvalue = \"2a01:4f8::2\""))).unwrap();
        let ipv4 = PublicIpv4::try_from("5.6.7.8".to_string()).unwrap();
        let ipv6 = PublicIpv6::try_from("2a01:4f8::1".to_string()).ok();
        assert!(www.edited(&ConfigEdit::MoveTo { ipv4, ipv6, s3: None }).unwrap_err().contains("Posthold publishes the AAAA"));
        let moved = www.edited(&ConfigEdit::MoveTo { ipv4, ipv6: None, s3: None }).unwrap();
        assert_eq!((moved.ipv4, moved.ipv6, &moved.backup), (ipv4, None, &Backup::default()));
        assert_eq!(moved.records, www.records);

        // Records that point at the server itself follow it; others stay.
        let elsewhere = record("name = \"home.example.com\"\ntype = \"A\"\nvalue = \"203.0.113.24\"");
        let mut here = cfg.with(|f| (f.ipv6, f.records) = (PublicIpv6::try_from("2a01:4f8::9".to_string()).ok(), vec![elsewhere.clone()]));
        for r in DnsRecord::pointing_here(&here, &name("box.example.com")).unwrap() {
            here = here.edited(&ConfigEdit::AddRecord(r)).unwrap();
        }
        let shown = |c: &Config| c.records.iter().map(|r| r.to_string()).collect::<Vec<_>>();
        let there = here.edited(&ConfigEdit::MoveTo { ipv4, ipv6, s3: None }).unwrap();
        assert_eq!(shown(&there), [elsewhere.to_string(), "box.example.com A 5.6.7.8".into(), "box.example.com AAAA 2a01:4f8::1".into()]);
        // Added for the new address ahead of the move.
        let ahead = here.with(|f| f.records.push(record("name = \"box.example.com\"\ntype = \"A\"\nvalue = \"5.6.7.8\"\nttl = 300")));
        assert_eq!(shown(&ahead.edited(&ConfigEdit::MoveTo { ipv4, ipv6, s3: None }).unwrap()), shown(&there));
        let v4_only = here.edited(&ConfigEdit::MoveTo { ipv4, ipv6: None, s3: None }).unwrap();
        assert_eq!(shown(&v4_only), [elsewhere.to_string(), "box.example.com A 5.6.7.8".into()]);
    }

    #[test]
    fn save_keeps_comments_and_changes_only_what_differs() {
        let old = "# Mine: keep this.\nhostname = \"mail.example.com\"\nipv4 = \"1.2.3.4\" # the old box\nadmin_email = \"me@example.net\"\ndomains = [\"example.com\"]\n\n# Nightly.\n[backup]\nlocal = true\n\n# For the blog.\n[[record]]\nname = \"blog.example.com\"\ntype = \"CNAME\"\nvalue = \"example.github.io\"\n\n# Search console.\n[[record]]\nname = \"example.com\"\ntype = \"TXT\"\nvalue = \"google-site-verification=abc\"\n";
        let cfg = Config::parse(old).unwrap();
        // Unchanged: the same text.
        assert_eq!(cfg.merged_into(old).unwrap(), old);
        // One record removed, one added, the local copy off.
        let cfg = cfg.with(|f| {
            f.records.remove(0);
            f.records.push(record("name = \"home.example.com\"\ntype = \"A\"\nvalue = \"203.0.113.24\"\nttl = 300"));
            f.backup.local = false;
        });
        let text = cfg.merged_into(old).unwrap();
        for kept in ["# Mine: keep this.", "# the old box", "# Nightly.", "# Search console.", "google-site-verification=abc"] {
            assert!(text.contains(kept), "{kept} lost:\n{text}");
        }
        assert!(!text.contains("blog.example.com") && text.contains("home.example.com") && text.contains("local = false"), "{text}");
        assert_eq!(Config::parse(&text).unwrap(), cfg);
        // A domain added, and the IPv4 changed: the comments around them stay.
        let commented = old.replace("domains = [\"example.com\"]", "# Mine.\ndomains = [\"example.com\"] # primary first");
        let more = Config::parse(&commented).unwrap().with(|f| {
            f.domains.push(name("example.dev"));
            f.ipv4 = PublicIpv4::try_from("5.6.7.8".to_string()).unwrap();
        });
        let text = more.merged_into(&commented).unwrap();
        for kept in ["# Mine.\ndomains = [\"example.com\", \"example.dev\"] # primary first\n", "ipv4 = \"5.6.7.8\" # the old box"] {
            assert!(text.contains(kept), "{kept} lost:\n{text}");
        }
        assert_eq!(Config::parse(&text).unwrap(), more);
        // A new file, or one that doesn't parse: written whole, with the header.
        for broken in ["", "not toml ["] {
            assert!(cfg.merged_into(broken).unwrap().starts_with(super::HEADER));
        }
    }

    #[test]
    fn save_keeps_values_written_another_way() {
        // Capitals, a default written down, and no [backup] at all.
        let old = "# Mine.\nhostname = \"Mail.Example.com\" # host\nipv4 = \"1.2.3.4\"\nadmin_email = \"me@Example.NET\"\ndomains = [\"Example.COM\", \"example.org\"]\n\n# The house.\n[[record]]\nname = \"Home.example.com\"\ntype = \"A\"\nvalue = \"203.0.113.24\"\nttl = 3600\n";
        let cfg = Config::parse(old).unwrap();
        assert_eq!(cfg.merged_into(old).unwrap(), old);
        let more = cfg.edited(&ConfigEdit::AddDomain(name("example.dev"))).unwrap();
        let want = old.replace("\"example.org\"]", "\"example.org\", \"example.dev\"]");
        assert_eq!(more.merged_into(old).unwrap(), want);
        let off = cfg.edited(&ConfigEdit::LocalBackup(false)).unwrap();
        let text = off.merged_into(old).unwrap();
        assert!(text.contains("# The house.") && text.contains("\"Example.COM\""), "{text}");
        assert_eq!(Config::parse(&text).unwrap(), off);
    }

    #[test]
    fn backup_defaults_to_local() {
        let cfg = Config::example();
        assert!(cfg.backup.local && cfg.backup.s3.is_some());
        let text = toml::to_string(&cfg.with(|f| f.backup = Backup::default())).unwrap();
        assert_eq!(Config::parse(&text).unwrap().backup, Backup { local: true, s3: None });
        // Written before the section existed: local on, no bucket.
        assert_eq!(Config::parse(BASE).unwrap().backup, Backup::default());
        assert!(Backup { local: false, s3: None }.is_off());
    }

    #[test]
    fn s3_endpoint() {
        for ok in [
            "https://fsn1.your-objectstorage.com",
            "https://s3.eu-central-1.amazonaws.com/",
            "http://10.0.0.5:9000",
            "http://172.16.0.1",
            "http://192.168.1.5:9000/",
            "http://127.0.0.1:9000",
            "https://minio.lan:9000",
            "http://100.64.0.0:9000",
            "http://100.101.5.2:9000",
            "http://100.127.255.255:9000",
        ] {
            assert!(S3Endpoint::try_from(ok.to_string()).is_ok(), "{ok}");
        }
        for bad in [
            "http://s3.amazonaws.com",
            "http://45.10.20.30:9000",
            // Not public, but not this network either.
            "http://0.0.0.0:9000",
            "http://100.63.255.255:9000",
            "http://100.128.0.0:9000",
            "http://169.254.169.254",
            "http://203.0.113.1:9000",
            "http://224.0.0.1:9000",
            "http://255.255.255.255",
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
        let cfg = Config::example();
        assert!(cfg.ipv6.is_none() && !toml::to_string(&cfg).unwrap().contains("ipv6"));
        let text = "hostname = \"mail.example.com\"\nipv4 = \"45.10.20.30\"\nipv6 = \"2a01:4f8::1\"\nadmin_email = \"me@example.net\"\ndomains = [\"example.com\"]\n";
        let cfg = Config::parse(text).unwrap();
        assert_eq!(cfg.ipv6.map(|ip| ip.to_string()).as_deref(), Some("2a01:4f8::1"));
        assert!(Config::parse(&text.replace("2a01:4f8::1", "fe80::1")).is_err());
    }
}
