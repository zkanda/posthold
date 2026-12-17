//! `check`'s blocklist lookups: the server's IPv4 address on the lists
//! receivers consult for senders, and each domain on the lists they consult
//! for links in mail.
//!
//! Spamhaus and URIBL refuse queries that come through large shared
//! resolvers, such as a hosting provider's, so each list is asked at its own
//! nameservers. Each lookup also asks for the list's test entry, which is
//! always listed: when that is not listed, the list did not really answer,
//! and the result says "could not check" rather than "not listed".

use crate::{config::Config, dns};
use std::net::Ipv4Addr;

#[derive(Clone, Copy)]
enum Kind {
    /// Checks the server's IPv4 address, reversed under the zone.
    Ip,
    /// Checks each domain under the zone.
    Domain,
}

struct List {
    name: &'static str,
    zone: &'static str,
    kind: Kind,
    /// Always listed; proves the answer came from the list.
    test: &'static str,
    /// Where to look up the listing and ask for removal.
    removal: &'static str,
}

const LISTS: [List; 5] = [
    List { name: "Spamhaus ZEN", zone: "zen.spamhaus.org", kind: Kind::Ip, test: "127.0.0.2", removal: "https://check.spamhaus.org/" },
    List {
        name: "Barracuda",
        zone: "b.barracudacentral.org",
        kind: Kind::Ip,
        test: "127.0.0.2",
        removal: "https://www.barracudacentral.org/rbl/removal-request",
    },
    List { name: "PSBL", zone: "psbl.surriel.com", kind: Kind::Ip, test: "127.0.0.2", removal: "https://psbl.org/" },
    List {
        name: "Spamhaus DBL",
        zone: "dbl.spamhaus.org",
        kind: Kind::Domain,
        test: "dbltest.com",
        removal: "https://check.spamhaus.org/",
    },
    List { name: "URIBL", zone: "multi.uribl.com", kind: Kind::Domain, test: "test.uribl.com", removal: "https://admin.uribl.com/" },
];

/// What `check` prints for one list.
pub enum Outcome {
    /// Nothing listed: the list's name.
    Clear(&'static str),
    /// Listed: the address or domain, the list's name, where to ask for removal.
    Listed(String, &'static str, &'static str),
    /// The list's name and why it could not be asked.
    Unchecked(&'static str, String),
}

/// Every list, asked in parallel; in the order of `LISTS`.
pub fn check(cfg: &Config) -> Vec<Outcome> {
    let ip = cfg.ipv4.addr();
    let domains: Vec<String> = cfg.domains.iter().map(|d| d.to_string()).collect();
    std::thread::scope(|scope| {
        let handles: Vec<_> = LISTS.iter().map(|list| scope.spawn(|| check_list(list, ip, &domains))).collect();
        handles.into_iter().flat_map(|h| h.join().unwrap_or_default()).collect()
    })
}

fn check_list(list: &List, ip: Ipv4Addr, domains: &[String]) -> Vec<Outcome> {
    let items: Vec<String> = match list.kind {
        Kind::Ip => vec![ip.to_string()],
        Kind::Domain => domains.to_vec(),
    };
    let servers = match nameservers(list.zone) {
        Ok(s) if !s.is_empty() => s,
        Ok(_) => return vec![Outcome::Unchecked(list.name, "no nameserver found".into())],
        Err(e) => return vec![Outcome::Unchecked(list.name, e)],
    };
    let mut last = String::new();
    // Two of the list's servers at most, so an unreachable list costs seconds, not minutes.
    for server in servers.into_iter().take(2) {
        match ask(server, list, &items) {
            Ok(listed) if listed.is_empty() => return vec![Outcome::Clear(list.name)],
            Ok(listed) => return listed.into_iter().map(|item| Outcome::Listed(item, list.name, list.removal)).collect(),
            Err(e) => last = e,
        }
    }
    vec![Outcome::Unchecked(list.name, last)]
}

/// The listed items, after the test entry proves the server answers for the list.
fn ask(server: Ipv4Addr, list: &List, items: &[String]) -> Result<Vec<String>, String> {
    let lookup = |item: &str| -> Result<bool, String> {
        let name = match list.kind {
            Kind::Ip => format!("{}.{}", reverse(item), list.zone),
            Kind::Domain => format!("{item}.{}", list.zone),
        };
        Ok(dns::a_at(server, &name)?.iter().any(|a| is_listing(*a)))
    };
    if !lookup(list.test)? {
        return Err(format!("{server}: its test entry is not listed"));
    }
    let mut listed = Vec::new();
    for item in items {
        if lookup(item)? {
            listed.push(item.clone());
        }
    }
    Ok(listed)
}

/// The zone's nameservers' IPv4 addresses, walking up when the zone itself
/// has no NS records.
fn nameservers(zone: &str) -> Result<Vec<Ipv4Addr>, String> {
    let mut name = zone;
    loop {
        let ns = dns::ns(name)?;
        if !ns.is_empty() {
            let mut out = Vec::new();
            for n in ns {
                out.extend(dns::a(&n).unwrap_or_default());
            }
            return Ok(out);
        }
        match name.split_once('.') {
            Some((_, parent)) if parent.contains('.') => name = parent,
            _ => return Ok(Vec::new()),
        }
    }
}

fn reverse(ip: &str) -> String {
    ip.split('.').rev().collect::<Vec<_>>().join(".")
}

/// A listing is an answer in 127.0.0.0/8, except the codes lists use for
/// refused queries: 127.0.0.1 (URIBL) and 127.255.255.0/24 (Spamhaus).
fn is_listing(a: Ipv4Addr) -> bool {
    let [x, y, z, w] = a.octets();
    x == 127 && a != Ipv4Addr::new(127, 0, 0, 1) && !(y == 255 && z == 255) && !(y == 0 && z == 0 && w == 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listing_codes() {
        assert!(is_listing(Ipv4Addr::new(127, 0, 0, 2)));
        assert!(is_listing(Ipv4Addr::new(127, 0, 1, 2)));
        assert!(!is_listing(Ipv4Addr::new(127, 0, 0, 1)));
        assert!(!is_listing(Ipv4Addr::new(127, 255, 255, 254)));
        assert!(!is_listing(Ipv4Addr::new(10, 0, 0, 2)));
    }

    #[test]
    fn reversed_address() {
        assert_eq!(reverse("5.222.127.119"), "119.127.222.5");
    }
}
