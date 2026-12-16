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

impl fmt::Display for Email {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// `/etc/posthold/posthold.toml`. Everything else Posthold manages derives from it.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The server's own name; `ns1` and `ns2` live under it.
    pub hostname: Fqdn,
    /// Public IPv4 address, published in A and glue records.
    pub ipv4: Ipv4Addr,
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
