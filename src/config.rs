//! `posthold.toml`: the single typed source of desired state.

use serde::Deserialize;
use std::{fmt, net::Ipv4Addr, path::PathBuf};

/// A lowercase, absolute-free DNS name, validated at parse time.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(try_from = "String")]
pub struct Fqdn(String);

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

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub hostname: Fqdn,
    pub ipv4: Ipv4Addr,
    pub admin_email: String,
    /// The first domain is the primary one.
    pub domains: Vec<Fqdn>,
    pub stalwart: StalwartConn,
    pub knot: KnotConn,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StalwartConn {
    pub url: String,
    pub admin: String,
    pub password_file: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KnotConn {
    pub config: PathBuf,
}

impl Config {
    pub fn load(path: &str) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
        let cfg: Config = toml::from_str(&text).map_err(|e| format!("{path}: {e}"))?;
        if cfg.domains.is_empty() {
            return Err(format!("{path}: domains must list at least one domain"));
        }
        Ok(cfg)
    }

    /// The zone that holds the server hostname, `ns1` and `ns2`.
    pub fn host_zone(&self) -> Option<&Fqdn> {
        self.domains.iter().find(|d| self.hostname.is_in(d))
    }
}
