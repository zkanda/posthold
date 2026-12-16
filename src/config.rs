//! `posthold.toml`: the single typed source of desired state.

use crate::{paths, system};
use serde::{Deserialize, Serialize};
use std::{fmt, net::Ipv4Addr};

/// A lowercase, absolute-free DNS name, validated at parse time.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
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

impl Fqdn {
    pub fn as_str(&self) -> &str {
        &self.0
    }
    /// `true` if `self` is `zone` or a name below it.
    pub fn is_in(&self, zone: &Fqdn) -> bool {
        self.0 == zone.0 || self.0.ends_with(&format!(".{}", zone.0))
    }
    pub fn child(&self, label: &str) -> Fqdn {
        Fqdn(format!("{label}.{}", self.0))
    }
}

impl fmt::Display for Fqdn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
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

/// `/etc/posthold/posthold.toml`. Everything else Posthold manages derives from it.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The server's own name; `ns1` and `ns2` live under it.
    pub hostname: Fqdn,
    /// Public IPv4 address, published in A and glue records.
    pub ipv4: PublicIpv4,
    /// Where failure reports go. Best outside the hosted domains.
    pub admin_email: Email,
    /// Hosted domains. The first is the primary one.
    pub domains: Vec<Fqdn>,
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
        if !self.domains.iter().any(|d| self.hostname.is_in(d)) {
            return Err(format!("hostname {} must be inside one of the hosted domains", self.hostname));
        }
        // postmaster@ of each hosted domain forwards to admin_email.
        if self.domains.iter().any(|d| self.admin_email.as_str().eq_ignore_ascii_case(&format!("postmaster@{d}"))) {
            return Err(format!("admin_email {} would forward to itself: postmaster@ of a hosted domain forwards to admin_email", self.admin_email));
        }
        Ok(())
    }

    pub fn save(&self) -> Result<(), String> {
        let text = toml::to_string(self).map_err(|e| e.to_string())?;
        let header = "# Posthold desired state. Edit, then run `posthold apply`.\n";
        system::write_file(paths::CONFIG, &format!("{header}{text}"), 0o644, system::ROOT).map(|_| ())
    }

    pub fn primary(&self) -> &Fqdn {
        &self.domains[0]
    }
}

#[cfg(test)]
mod tests {
    use super::{Config, PublicIpv4};

    #[test]
    fn admin_email_cannot_be_a_hosted_postmaster() {
        let mut cfg: Config = toml::from_str(include_str!("../posthold.example.toml")).unwrap();
        cfg.admin_email = super::Email::try_from(format!("PostMaster@{}", cfg.domains[0])).unwrap();
        assert!(cfg.validate().unwrap_err().contains("forward to itself"));
    }

    #[test]
    fn example_config_is_valid() {
        let cfg: Config = toml::from_str(include_str!("../posthold.example.toml")).unwrap();
        cfg.validate().unwrap();
    }

    #[test]
    fn public_ipv4() {
        for ok in ["1.1.1.1", "45.10.20.30", "100.128.0.1", "172.32.0.1", "192.0.1.1", "198.20.0.1", "223.255.255.254"] {
            assert!(PublicIpv4::try_from(ok.to_string()).is_ok(), "{ok}");
        }
        for bad in [
            "0.1.2.3", "10.0.0.1", "100.64.0.1", "127.0.0.1", "169.254.1.1", "172.16.0.1", "172.31.255.255", "192.0.0.8",
            "192.0.2.1", "192.168.1.1", "198.18.0.1", "198.19.255.1", "198.51.100.1", "203.0.113.1", "224.0.0.1",
            "240.0.0.1", "255.255.255.255", "1.2.3", "mail",
        ] {
            assert!(PublicIpv4::try_from(bad.to_string()).is_err(), "{bad}");
        }
    }
}
