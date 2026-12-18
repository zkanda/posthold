//! How the rest of the internet sees this server, for `check`: its reverse
//! DNS, whether it can reach other mail servers on port 25, and each zone's
//! delegation and DS record as the parent zone's own servers hold them.
//! Only the hosting provider or the registrar can fix these, so each finding
//! says where.

use crate::{
    config::{Config, Fqdn},
    dns::{self, Referral},
    findings::{Level, Report},
    install::{self, ReverseDns, Smtp},
    knot::Knot,
};
use std::net::Ipv4Addr;

pub fn check(cfg: &Config, r: &mut Report) {
    reverse_dns(cfg, r);
    outbound_smtp(r);
    for zone in cfg.zones() {
        parent(cfg, zone, r);
    }
}

fn reverse_dns(cfg: &Config, r: &mut Report) {
    let (ip, host) = (cfg.ipv4, &cfg.hostname);
    let detail = format!(
        "Many mail servers reject mail from an address whose reverse DNS (PTR) record doesn't name its host. \
         Only your hosting provider can set it: ask them to set {ip} to {host}."
    );
    match install::reverse_dns_of(cfg, std::net::IpAddr::V4(ip.addr())) {
        ReverseDns::Matches => {
            r.check(true, "mail", format!("reverse DNS of {ip} is {host}"));
        }
        ReverseDns::Missing => {
            r.check(false, "mail", format!("{ip} has no reverse DNS (PTR) record; ask your hosting provider to set it to {host}"))
                .help(format!("{ip} has no reverse DNS"), detail);
        }
        ReverseDns::Other(names) => {
            let names = names.join(", ");
            r.check(false, "mail", format!("reverse DNS of {ip} is {names}, not {host}; ask your hosting provider to change it"))
                .help(format!("{ip}'s reverse DNS names {names}"), detail);
        }
        ReverseDns::Unchecked(e) => {
            r.push(Level::Info, "mail", format!("could not look up reverse DNS of {ip}: {e}"));
        }
    }
}

fn outbound_smtp(r: &mut Report) {
    match install::outbound_smtp() {
        Smtp::Reachable => {
            r.check(true, "mail", "reaches other mail servers on port 25");
        }
        Smtp::Blocked(tried) => {
            r.check(false, "mail", format!("cannot reach other mail servers on port 25 ({})", tried.join("; ")))
                .help(
                    "This server can't send mail",
                    "Other mail servers don't answer it on port 25. Many hosting providers block that port by default: ask yours to lift the block.",
                );
        }
        Smtp::Unchecked(errors) => {
            r.push(Level::Info, "mail", format!("could not check outbound port 25: {}", errors.join("; ")));
        }
    }
}

/// The zone's delegation and DS record, asked at the parent's own servers.
fn parent(cfg: &Config, zone: &Fqdn, r: &mut Report) {
    let (parent, servers) = match dns::parent_servers(zone.as_str()) {
        Ok(found) => found,
        Err(e) => {
            r.push(Level::Info, "dns", format!("could not check {zone}'s delegation: {e}"));
            return;
        }
    };
    // The first of the parent's servers that answers.
    let mut errors = Vec::new();
    let asked = servers.iter().take(3).find_map(|&server| match dns::referral(server, zone.as_str()) {
        Ok(referral) => Some((server, referral)),
        Err(e) => {
            errors.push(e);
            None
        }
    });
    let Some((server, referral)) = asked else {
        r.push(Level::Info, "dns", format!("could not check {zone}'s delegation at {parent}: {}", errors.join("; ")));
        return;
    };
    let want = Want::new(cfg, zone);
    let delegated = match delegation(zone, &parent, &want, &referral) {
        Ok(line) => {
            r.check(true, "dns", line);
            true
        }
        Err(problem) => {
            let delegated = problem.delegated;
            r.check(false, "dns", problem.line).help(problem.title, problem.detail);
            delegated
        }
    };
    // DS: only once resolvers come here, and only for a key Knot publishes.
    // A failed read of Knot is reported by the zone's own DNS checks.
    let Ok(Some(cds)) = Knot.ds(zone) else { return };
    if !delegated {
        return;
    }
    match dns::ds_at(server, zone.as_str()) {
        Ok(found) => {
            let (level, line, help) = ds(zone, &parent, &cds, &found);
            let added = r.push(level, "dnssec", line);
            if let Some((title, detail)) = help {
                added.help(title, detail);
            }
        }
        Err(e) => {
            r.push(Level::Info, "dnssec", format!("could not check {zone}'s DS record at {parent}: {e}"));
        }
    }
}

/// What the parent should hold for a zone: this server's two nameservers,
/// and glue for them when they live inside the zone itself.
struct Want {
    ns: Vec<String>,
    glue: Vec<(String, Ipv4Addr)>,
}

impl Want {
    fn new(cfg: &Config, zone: &Fqdn) -> Want {
        let (ns1, ns2) = (cfg.hostname.child("ns1"), cfg.hostname.child("ns2"));
        let glue = if ns1.is_in(zone) { vec![(ns1.to_string(), cfg.ipv4.addr()), (ns2.to_string(), cfg.ipv4.addr())] } else { Vec::new() };
        Want { ns: vec![ns1.to_string(), ns2.to_string()], glue }
    }
}

struct Problem {
    line: String,
    title: String,
    detail: String,
    /// Whether resolvers reach this server for the zone despite the problem.
    delegated: bool,
}

/// The ok line, or what is wrong with the parent's delegation of `zone`.
fn delegation(zone: &Fqdn, parent: &str, want: &Want, got: &Referral) -> Result<String, Problem> {
    let ours = want.ns.join(" and ");
    if !got.ns.iter().any(|n| want.ns.contains(n)) {
        let now = if got.ns.is_empty() { "no nameservers".to_string() } else { got.ns.join(", ") };
        return Err(Problem {
            line: format!("{zone} is delegated to {now} at {parent}, not to {ours}"),
            title: format!("{zone} doesn't use this server's nameservers"),
            detail: format!(
                "Until it does, mail for {zone} and its website go elsewhere. At {zone}'s registrar, set its nameservers to {ours}."
            ),
            delegated: false,
        });
    }
    if got.ns != want.ns {
        return Err(Problem {
            line: format!("{zone} is delegated to {} at {parent}, not only to {ours}", got.ns.join(", ")),
            title: format!("{zone} has other nameservers besides this server's"),
            detail: format!(
                "Resolvers pick one at random, so some lookups for {zone} get other answers or none. \
                 At {zone}'s registrar, set its nameservers to exactly {ours}."
            ),
            delegated: true,
        });
    }
    if got.glue != want.glue && !want.glue.is_empty() {
        let glue = |g: &[(String, Ipv4Addr)]| {
            if g.is_empty() { "none".to_string() } else { g.iter().map(|(n, a)| format!("{n} -> {a}")).collect::<Vec<_>>().join(", ") }
        };
        return Err(Problem {
            line: format!("{zone}'s glue at {parent} is {}, not {}", glue(&got.glue), glue(&want.glue)),
            title: format!("{zone}'s glue records are wrong"),
            detail: format!(
                "Resolvers find this server's nameservers through them. At {zone}'s registrar, set the glue (host) records to {}.",
                glue(&want.glue)
            ),
            delegated: true,
        });
    }
    Ok(format!("{zone} is delegated to {ours} at {parent}"))
}

/// A DS record: the key tag and algorithm name the key; the digest type and
/// digest are how it was hashed, which a registrar may choose differently.
#[derive(PartialEq)]
struct Ds<'a> {
    key: (&'a str, &'a str),
    kind: &'a str,
    digest: String,
}

fn parse_ds(ds: &str) -> Option<Ds<'_>> {
    match ds.split_whitespace().collect::<Vec<_>>().as_slice() {
        [tag, alg, kind, digest @ ..] if !digest.is_empty() => {
            Some(Ds { key: (tag, alg), kind, digest: digest.concat().to_ascii_uppercase() })
        }
        _ => None,
    }
}

/// How the parent's DS records for `zone` compare with the key Knot publishes
/// (its CDS). A DS for the same key with another digest type can't be compared
/// here, so it counts as a match: validating resolvers check it against the key.
fn ds(zone: &Fqdn, parent: &str, cds: &str, found: &[String]) -> (Level, String, Option<(String, String)>) {
    if found.is_empty() {
        let line = format!("{zone} has no DS record at {parent}, so DNSSEC is off");
        let detail = format!(
            "Without it, resolvers can't tell forged answers for {zone} from real ones. A day or two after the nameservers point here, \
             paste the DS record under For your registrar at {zone}'s registrar."
        );
        return (Level::Warn, line, Some((format!("DNSSEC is off for {zone}"), detail)));
    }
    let knot = parse_ds(cds);
    let same_key =
        |d: &String| parse_ds(d).zip(knot.as_ref()).is_some_and(|(d, k)| d.key == k.key && (d.kind != k.kind || d.digest == k.digest));
    if found.iter().any(same_key) {
        return (Level::Ok, format!("{zone}'s DS record at {parent} matches Knot's key"), None);
    }
    let line = format!("{zone}'s DS record at {parent} ({}) does not match Knot's key ({cds})", found.join(", "));
    let detail = format!(
        "Resolvers that check DNSSEC reject every answer for {zone}, so mail to it and its website fail for them. \
         At {zone}'s registrar, replace the DS record with the one under For your registrar."
    );
    (Level::Fail, line, Some((format!("{zone}'s DS record is wrong"), detail)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(s: &str) -> Fqdn {
        s.to_string().try_into().unwrap()
    }

    fn referral(ns: &[&str], glue: &[(&str, [u8; 4])]) -> Referral {
        Referral {
            ns: ns.iter().map(|n| n.to_string()).collect(),
            glue: glue.iter().map(|(n, a)| (n.to_string(), Ipv4Addr::from(*a))).collect(),
        }
    }

    #[test]
    fn delegation_in_words() {
        let cfg: Config = toml::from_str(include_str!("../posthold.example.toml")).unwrap();
        let (com, org) = (name("example.com"), name("example.org"));
        let (inside, outside) = (Want::new(&cfg, &com), Want::new(&cfg, &org));
        assert_eq!(outside.ns, ["ns1.mail.example.com", "ns2.mail.example.com"]);
        assert!(outside.glue.is_empty() && inside.glue.len() == 2);

        let ours = ["ns1.mail.example.com", "ns2.mail.example.com"];
        let glue = [("ns1.mail.example.com", [1, 2, 3, 4]), ("ns2.mail.example.com", [1, 2, 3, 4])];
        assert!(delegation(&com, "com", &inside, &referral(&ours, &glue)).is_ok());
        assert!(delegation(&org, "org", &outside, &referral(&ours, &[])).is_ok());

        let elsewhere = delegation(&org, "org", &outside, &referral(&["ns1.registrar.example"], &[])).unwrap_err();
        assert!(!elsewhere.delegated && elsewhere.line.starts_with("example.org is delegated to ns1.registrar.example at org"));
        let extra = delegation(&org, "org", &outside, &referral(&[ours[0], ours[1], "ns.other.example"], &[])).unwrap_err();
        assert!(extra.delegated && extra.title.contains("besides"));
        let stale = delegation(&com, "com", &inside, &referral(&ours, &[(glue[0].0, [5, 6, 7, 8])])).unwrap_err();
        assert!(stale.delegated && stale.line.contains("is ns1.mail.example.com -> 5.6.7.8, not"), "{}", stale.line);
    }

    #[test]
    fn ds_against_knots_key() {
        let zone = name("example.org");
        let knot = "23131 13 2 6f1a9c2e 0b7d";
        assert_eq!(ds(&zone, "org", knot, &["23131 13 2 6F1A9C2E0B7D".into()]).0, Level::Ok);
        let (level, line, _) = ds(&zone, "org", knot, &[]);
        assert!(level == Level::Warn && line.contains("DNSSEC is off"));
        let (level, line, help) = ds(&zone, "org", knot, &["4711 13 2 AA".into()]);
        assert!(level == Level::Fail && line.contains("(4711 13 2 AA) does not match") && help.is_some());
        // The same key, digested with SHA-384 by the registrar.
        assert_eq!(ds(&zone, "org", knot, &["23131 13 4 0123ABCD".into()]).0, Level::Ok);
        // The same key and digest type with another digest is wrong.
        assert_eq!(ds(&zone, "org", knot, &["23131 13 2 AA".into()]).0, Level::Fail);
    }
}
