//! Stalwart: listeners, domains, DKIM, outbound routes, the panel's
//! OAuth client and the mail certificate.
//!
//! Each thing has one pure comparison of `posthold.toml` with what the
//! registry holds. `apply` carries out the changes it returns, and `check`
//! reports the same ones.

use super::*;
use crate::{
    services::Service,
    stalwart::{
        AcmeProviderPatch, ApplicationPatch, BackupTarget, DomainPatch, Id, MailingListPatch, MtaConnectionStrategyPatch, MtaRoutePatch,
        NetworkListenerPatch, OAuthClientPatch, Obj, Object, StoredCertificate, differs, wire_name,
    },
};
use std::{
    collections::BTreeSet,
    fmt,
    net::{IpAddr, Ipv4Addr},
};

// ---------- domains ----------

/// The TSIG key Stalwart signs its updates to Knot with, by name.
const KNOT_KEY: &str = "stalwart";

/// Knot, as a DNS server in Stalwart's registry. Bootstrap creates it.
fn knot_server(servers: &[Obj<DnsServer>]) -> Option<Id<DnsServer>> {
    servers.iter().find(|o| matches!(&o.value, DnsServer::Tsig(t) if t.key_name == KNOT_KEY)).map(|o| o.id)
}

/// The records Stalwart publishes for a domain: its own default set without
/// CAA, which Posthold writes (see [`caa_records`]), and with TLSA (DANE). `origin` is the zone
/// they go into when the domain is inside another hosted domain; Stalwart
/// otherwise uses the domain itself.
fn wanted_dns(server: Id<DnsServer>, origin: Option<&Fqdn>) -> DnsManagementProperties {
    let mut p = DnsManagementProperties { dns_server_id: server.raw(), origin: origin.map(|z| z.to_string()), ..Default::default() };
    p.publish_records.inner_mut().retain(|r| *r != DnsRecordType::Caa);
    p.publish_records.inner_mut().push(DnsRecordType::Tlsa);
    p
}

/// One way a domain's DNS publication differs from [`wanted_dns`].
#[derive(Debug, Clone, PartialEq, Eq)]
enum DnsDrift {
    NotAutomatic,
    /// Sent to another DNS server than Knot.
    Server,
    /// Written into another zone; `None` is the domain's own.
    Origin(Option<String>),
    /// Record types Posthold has Stalwart publish, and it does not.
    Unpublished(Vec<String>),
    /// Record types that are not Stalwart's to publish.
    Extra(Vec<String>),
}

impl fmt::Display for DnsDrift {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DnsDrift::NotAutomatic => f.write_str("its DNS records are not published automatically"),
            DnsDrift::Server => f.write_str("its DNS records go to another server than Knot"),
            DnsDrift::Origin(Some(zone)) => write!(f, "its DNS records go into the {zone} zone"),
            DnsDrift::Origin(None) => f.write_str("its DNS records go into a zone of its own"),
            DnsDrift::Unpublished(types) => write!(f, "record types not published: {}", types.join(", ")),
            DnsDrift::Extra(types) => write!(f, "record types published that should not be: {}", types.join(", ")),
        }
    }
}

fn dns_drift(have: &DnsManagement, want: &DnsManagementProperties) -> Vec<DnsDrift> {
    let DnsManagement::Automatic(have) = have else { return vec![DnsDrift::NotAutomatic] };
    let mut drift = Vec::new();
    if have.dns_server_id != want.dns_server_id {
        drift.push(DnsDrift::Server);
    }
    if have.origin != want.origin {
        drift.push(DnsDrift::Origin(have.origin.clone()));
    }
    let only_in = |a: &DnsManagementProperties, b: &DnsManagementProperties| -> Vec<String> {
        a.publish_records.iter().filter(|r| !b.publish_records.contains(r)).map(wire_name).collect()
    };
    let (unpublished, extra) = (only_in(want, have), only_in(have, want));
    if !unpublished.is_empty() {
        drift.push(DnsDrift::Unpublished(unpublished));
    }
    if !extra.is_empty() {
        drift.push(DnsDrift::Extra(extra));
    }
    drift
}

/// What a hosted domain still needs in Stalwart.
#[derive(Debug, PartialEq, Eq)]
enum DomainChange {
    Create,
    Publish(Id<Domain>, Vec<DnsDrift>),
}

/// A domain in `posthold.toml`, and how Stalwart should keep it.
struct DomainPlan<'a> {
    name: &'a Fqdn,
    /// The hosted zone its records go into, when that is not its own.
    origin: Option<&'a Fqdn>,
    dns: DnsManagementProperties,
    change: Option<DomainChange>,
}

/// Every domain in `posthold.toml`, in its order.
fn domain_plans<'a>(cfg: &'a Config, server: Id<DnsServer>, domains: &[Obj<Domain>]) -> Vec<DomainPlan<'a>> {
    cfg.domains
        .iter()
        .map(|name| {
            let origin = cfg.zone_of(name).filter(|z| *z != name);
            let dns = wanted_dns(server, origin);
            let change = match find_domain(domains, name) {
                None => Some(DomainChange::Create),
                Some(d) => match dns_drift(&d.value.dns_management, &dns) {
                    drift if drift.is_empty() => None,
                    drift => Some(DomainChange::Publish(d.id, drift)),
                },
            };
            DomainPlan { name, origin, dns, change }
        })
        .collect()
}

fn find_domain<'a>(domains: &'a [Obj<Domain>], name: &Fqdn) -> Option<&'a Obj<Domain>> {
    domains.iter().find(|d| d.value.name == name.as_str())
}

/// Domains Stalwart has that `posthold.toml` does not list. Posthold never
/// removes one: its accounts and their mail would go with it.
fn retained_domains<'a>(cfg: &Config, domains: &'a [Obj<Domain>]) -> Vec<&'a str> {
    domains.iter().map(|d| d.value.name.as_str()).filter(|n| !cfg.domains.iter().any(|c| c.as_str() == *n)).collect()
}

fn apply_domain(s: &Stalwart, plan: DomainPlan, report: &mut ApplyReport) -> Result<()> {
    let DomainPlan { name, origin, dns, change } = plan;
    let dns_management = DnsManagement::Automatic(dns);
    match change {
        None => {}
        Some(DomainChange::Create) => {
            let id = s.create(&Domain { name: name.to_string(), dns_management, ..Default::default() })?;
            report.changed(Component::Stalwart, format!("created domain {name} ({id})"));
        }
        Some(DomainChange::Publish(id, _)) => {
            s.update(id, &DomainPatch::DnsManagement(&dns_management))?;
            match origin {
                Some(zone) => report
                    .changed(Component::Stalwart, format!("{name}: DNS records published in the {zone} zone via Knot; CAA is Posthold's")),
                None => {
                    report.changed(Component::Stalwart, format!("{name}: DNS records published automatically via Knot; CAA is Posthold's"))
                }
            }
        }
    }
    Ok(())
}

fn check_domains(cfg: &Config, o: &Observed, r: &mut Report) {
    match knot_server(&o.servers) {
        None => {
            r.check(false, "stalwart", "no DNS server entry for Knot, so no mail records are published").help(
                "Stalwart does not know the nameserver",
                "It can't publish or update any domain's mail records. Install creates the entry; `posthold apply` stops until it is there.",
            );
        }
        Some(server) => {
            for plan in domain_plans(cfg, server, &o.domains) {
                let name = plan.name;
                match plan.change {
                    None => {
                        r.check(
                            true,
                            "stalwart",
                            format!("{name}: DNS records published in the {} zone via Knot", plan.origin.unwrap_or(name)),
                        );
                    }
                    Some(DomainChange::Create) => {
                        r.check(false, "stalwart", format!("{name} is in posthold.toml but not in Stalwart; `posthold apply` adds it"))
                            .help(format!("{name} gets no mail"), "Stalwart does not know the domain, so it refuses mail for it.")
                            .fix(Fix::run("posthold apply"));
                    }
                    Some(DomainChange::Publish(_, drift)) => {
                        let drift: Vec<String> = drift.iter().map(DnsDrift::to_string).collect();
                        r.check(false, "stalwart", format!("{name}: {}; `posthold apply` corrects it", drift.join("; ")))
                            .help(
                                format!("{name}'s mail records are not kept as Posthold sets them"),
                                "Stalwart updates them in DNS when they change, such as a new signing key. Until this is corrected, they may be missing or go out of date.",
                            )
                            .fix(Fix::run("posthold apply"));
                    }
                }
            }
        }
    }
    for name in retained_domains(cfg, &o.domains) {
        r.push(Level::Info, "stalwart", format!("{name} is not in posthold.toml; Stalwart keeps the domain, its accounts and their mail"));
    }
}

// ---------- DKIM ----------

/// A DKIM key: (selector, stage).
type DkimKey = (String, DkimRotationStage);

/// Each hosted domain's DKIM keys: none for a domain Stalwart does not have.
fn dkim_keys(cfg: &Config, domains: &[Obj<Domain>], keys: &[Obj<DkimSignature>]) -> Vec<(Fqdn, Vec<DkimKey>)> {
    let keys_of = |domain: &Obj<Domain>| -> Vec<DkimKey> {
        let domain_id = domain.id.to_string();
        keys.iter()
            .filter_map(|key| {
                let (id, selector, stage) = match &key.value {
                    DkimSignature::Dkim1Ed25519Sha256(k) | DkimSignature::Dkim1RsaSha256(k) => (&k.domain_id, &k.selector, k.stage),
                    DkimSignature::Dkim2Ed25519Sha256(k) | DkimSignature::Dkim2RsaSha256(k) | DkimSignature::Dkim2MlDsa44(k) => {
                        (&k.domain_id, &k.selector, k.stage)
                    }
                };
                (wire_name(id) == domain_id).then(|| (selector.clone(), stage))
            })
            .collect()
    };
    cfg.domains.iter().map(|zone| (zone.clone(), find_domain(domains, zone).map(keys_of).unwrap_or_default())).collect()
}

/// Whether a domain's outbound mail is signed.
#[derive(Debug, PartialEq, Eq)]
enum Signing {
    Active,
    /// Not yet: Stalwart activates a key once it sees its record in DNS.
    Pending,
    /// No key that is or will be in use.
    Missing,
}

fn signing(keys: &[DkimKey]) -> Signing {
    let any = |stage: DkimRotationStage| keys.iter().any(|(_, s)| *s == stage);
    if any(DkimRotationStage::Active) {
        Signing::Active
    } else if any(DkimRotationStage::Pending) {
        Signing::Pending
    } else {
        Signing::Missing
    }
}

/// `true` while some hosted domain has no active DKIM key: its mail goes out unsigned.
pub fn dkim_unsigned(cfg: &Config, s: &Stalwart) -> Result<bool> {
    let keys = dkim_keys(cfg, &s.get::<Domain>()?, &s.get::<DkimSignature>()?);
    Ok(keys.iter().any(|(_, keys)| signing(keys) != Signing::Active))
}

/// Until a key is active, outbound mail is unsigned. Stalwart makes the keys
/// and activates each once it sees its DNS record through its resolver.
fn check_dkim(cfg: &Config, o: &Observed, r: &mut Report) {
    for (zone, keys) in dkim_keys(cfg, &o.domains, &o.dkim) {
        // A domain that is not there is a finding of its own.
        if find_domain(&o.domains, &zone).is_none() {
            continue;
        }
        for (selector, stage) in &keys {
            match stage {
                DkimRotationStage::Active => {
                    r.check(true, "dkim", format!("{zone}: key {selector} active"));
                }
                DkimRotationStage::Pending => {
                    r.push(
                        Level::Wait,
                        "dkim",
                        format!("{zone}: key {selector} pending; mail from {zone} is unsigned until a key is active"),
                    )
                    .help(
                        format!("{zone}'s signing key is pending"),
                        format!("Mail from {zone} goes out unsigned until Stalwart sees the key in DNS and turns it on."),
                    );
                }
                DkimRotationStage::Retiring | DkimRotationStage::Retired => {}
            }
        }
        if signing(&keys) == Signing::Missing {
            r.check(false, "dkim", format!("{zone} has no active or pending key; see `journalctl -u stalwart`"))
                .help(
                    format!("{zone} has no signing key"),
                    format!("Mail from {zone} goes out unsigned and is more likely to land in spam. Stalwart makes the keys itself; its log may say why there is none."),
                )
                .fix(Fix::run("journalctl -u stalwart"));
        }
    }
}

// ---------- postmaster@ ----------

const POSTMASTER: &str = "postmaster";

fn postmaster_recipients(cfg: &Config) -> Map<String> {
    Map::new(vec![cfg.admin_email.to_string()])
}

#[derive(Debug, PartialEq, Eq)]
enum PostmasterChange {
    Create(Id<Domain>),
    Forward(Id<MailingList>),
}

/// postmaster@ each hosted domain Stalwart has, with what it still needs:
/// required by RFC 5321, and where DMARC, TLS-RPT and CAA reports go. A list
/// forwarding to admin_email, and to no one else. Stalwart 1.4.0 does not
/// rewrite the envelope sender (no SRS), so forwarded mail fails SPF at the
/// admin's mailbox and arrives only if its sender signed it with DKIM.
fn postmasters<'a>(cfg: &'a Config, domains: &[Obj<Domain>], lists: &[Obj<MailingList>]) -> Vec<(&'a Fqdn, Option<PostmasterChange>)> {
    let want = postmaster_recipients(cfg);
    cfg.domains
        .iter()
        .filter_map(|zone| {
            let domain = find_domain(domains, zone)?.id;
            let change = match lists.iter().find(|l| l.value.name == POSTMASTER && l.value.domain_id == domain.raw()) {
                None => Some(PostmasterChange::Create(domain)),
                Some(l) if differs(&l.value, &MailingListPatch::Recipients(&want)) => Some(PostmasterChange::Forward(l.id)),
                Some(_) => None,
            };
            Some((zone, change))
        })
        .collect()
}

fn apply_postmasters(cfg: &Config, s: &Stalwart, domains: &[Obj<Domain>], report: &mut ApplyReport) -> Result<()> {
    for (zone, change) in postmasters(cfg, domains, &s.get::<MailingList>()?) {
        let recipients = postmaster_recipients(cfg);
        match change {
            None => continue,
            Some(PostmasterChange::Create(domain)) => {
                s.create(&MailingList { name: POSTMASTER.into(), domain_id: domain.raw(), recipients, ..Default::default() })?;
            }
            Some(PostmasterChange::Forward(list)) => s.update(list, &MailingListPatch::Recipients(&recipients))?,
        }
        report.changed(Component::Stalwart, format!("postmaster@{zone} forwards to {}", cfg.admin_email));
    }
    Ok(())
}

fn check_postmasters(cfg: &Config, o: &Observed, r: &mut Report) {
    for (zone, change) in postmasters(cfg, &o.domains, &o.lists) {
        let to = &cfg.admin_email;
        let line = match change {
            None => format!("postmaster@{zone} forwards to {to}"),
            Some(_) => format!("postmaster@{zone} does not forward to {to} alone; `posthold apply` sets it"),
        };
        r.check(change.is_none(), "stalwart", line)
            .help(
                format!("postmaster@{zone} is not forwarded as Posthold sets it"),
                format!("Reports about {zone}'s mail are sent there; they should reach {to}, and no one else."),
            )
            .fix(Fix::run("posthold apply"));
    }
}

// ---------- listeners ----------

/// One Stalwart listener Posthold keeps.
#[derive(Debug, PartialEq)]
struct Listener {
    name: &'static str,
    protocol: NetworkListenerProtocol,
    bind: SocketAddr,
    /// Where PROXY headers are accepted from: nginx, on loopback.
    proxy_from: Option<IpAddr>,
}

impl Listener {
    /// What `apply` writes to it: its protocol, bind and the networks it
    /// takes PROXY headers from.
    fn patch(&self) -> NetworkListenerPatch {
        NetworkListenerPatch::new(self.protocol, self.bind, self.proxy_from)
    }
}

/// The listeners Posthold allows, by name. All others are removed.
/// Posthold itself talks to Stalwart over the loopback-only HTTP listener.
/// HTTPS is behind nginx, which owns port 443.
static LISTENERS: [Listener; 5] = [
    Listener { name: "smtp", protocol: NetworkListenerProtocol::Smtp, bind: Service::Smtp.mail_bind(), proxy_from: None },
    Listener { name: "submissions", protocol: NetworkListenerProtocol::Smtp, bind: Service::Submission.mail_bind(), proxy_from: None },
    Listener { name: "imaps", protocol: NetworkListenerProtocol::Imap, bind: Service::Imaps.mail_bind(), proxy_from: None },
    Listener {
        name: "https",
        protocol: NetworkListenerProtocol::Http,
        bind: Service::MailHttps.mail_bind(),
        proxy_from: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    },
    Listener { name: "http", protocol: NetworkListenerProtocol::Http, bind: Service::Registry.mail_bind(), proxy_from: None },
];

#[derive(Debug, PartialEq)]
enum ListenerChange<'a> {
    /// Not Posthold's.
    Remove { id: Id<NetworkListener>, name: &'a str, protocol: NetworkListenerProtocol },
    /// Posthold's, bound or set up otherwise.
    Set { id: Id<NetworkListener>, want: &'static Listener, protocol: bool, bind: bool },
}

/// How Stalwart's listeners differ from [`LISTENERS`].
#[derive(Debug, Default, PartialEq)]
struct ListenerDrift<'a> {
    changes: Vec<ListenerChange<'a>>,
    /// Posthold's, but gone: `apply` does not create listeners.
    missing: Vec<&'static str>,
}

fn listener_drift(have: &[Obj<NetworkListener>]) -> ListenerDrift<'_> {
    let changes = have
        .iter()
        .filter_map(|l| match LISTENERS.iter().find(|want| want.name == l.value.name) {
            None => Some(ListenerChange::Remove { id: l.id, name: &l.value.name, protocol: l.value.protocol }),
            Some(want) => {
                let protocol = l.value.protocol != want.protocol;
                let bind = differs(&NetworkListener { protocol: want.protocol, ..l.value.clone() }, &want.patch());
                (protocol || bind).then_some(ListenerChange::Set { id: l.id, want, protocol, bind })
            }
        })
        .collect();
    let missing = LISTENERS.iter().map(|w| w.name).filter(|n| !have.iter().any(|l| l.value.name == *n)).collect();
    ListenerDrift { changes, missing }
}

/// Exactly the five Posthold allows.
fn apply_listeners(s: &Stalwart, report: &mut ApplyReport) -> Result<()> {
    let have = s.get::<NetworkListener>()?;
    for change in listener_drift(&have).changes {
        needs_restart()?;
        match change {
            ListenerChange::Remove { id, name, protocol } => {
                s.destroy(id)?;
                report.changed(Component::Stalwart, format!("removed listener {name} ({protocol:?})"));
            }
            ListenerChange::Set { id, want, protocol, bind } => {
                s.update(id, &want.patch())?;
                let Listener { name, bind: addr, .. } = want;
                if protocol {
                    report.changed(Component::Stalwart, format!("listener {name} speaks {} again", wire_name(&want.protocol)));
                }
                // Bind or PROXY networks changed too, not only the protocol.
                match want.proxy_from {
                    _ if !bind => {}
                    Some(ip) => report
                        .changed(Component::Stalwart, format!("listener {name} bound to {addr}, behind nginx (PROXY headers from {ip})")),
                    None => report.changed(Component::Stalwart, format!("listener {name} bound to {addr}")),
                }
            }
        }
    }
    Ok(())
}

fn check_listeners(o: &Observed, r: &mut Report) {
    let drift = listener_drift(&o.listeners);
    let (mut extra, mut rebound) = (Vec::new(), Vec::new());
    for change in &drift.changes {
        match change {
            ListenerChange::Remove { name, .. } => extra.push(*name),
            ListenerChange::Set { want, .. } => rebound.push(want.name),
        }
    }
    let off: Vec<String> = [("extra", &extra), ("rebound", &rebound), ("missing", &drift.missing)]
        .into_iter()
        .filter(|(_, names)| !names.is_empty())
        .map(|(what, names)| format!("{what}: {}", names.join(", ")))
        .collect();
    let line = if off.is_empty() {
        format!("listens only on {}, as Posthold binds them", LISTENERS.iter().map(|l| l.name).collect::<Vec<_>>().join(", "))
    } else {
        format!("listeners differ ({})", off.join("; "))
    };
    let added = r.check(off.is_empty(), "stalwart", line);
    if drift.missing.is_empty() {
        added
            .help(
                "Stalwart listens other than Posthold sets",
                "A listener was added or rebound outside Posthold. `posthold apply` removes or rebinds it and restarts Stalwart.",
            )
            .fix(Fix::run("posthold apply"));
    } else {
        added.help(
            "One of Stalwart's listeners is gone",
            "Mail clients or other servers can't reach that service. `posthold apply` does not create listeners: add it back in Stalwart's web UI, with the name shown.",
        );
    }
}

/// Records that Stalwart must restart for the change about to be made: it
/// reads listeners, routes and advertised services only when it starts. On
/// record first, so a run that stops in between leaves the restart to the next.
fn needs_restart() -> Result<()> {
    units::will_need([units::Activation::Restart(units::STALWART.into())])
}

// ---------- outbound mail ----------

/// The connection strategy Stalwart's outbound strategy names by default.
const CONNECTION_STRATEGY: &str = "default";

/// How Stalwart sends: which address families its MX route tries, and the
/// source addresses of its connection strategy. With `ipv6`, IPv4 first, then
/// IPv6 from that address, whose PTR and AAAA records match the hostname.
/// Without it, IPv4 only: Posthold then publishes no AAAA record, and Gmail
/// refuses IPv6 mail from an address without one.
/// IPv4 is never bound: `ipv4` may be a provider's NAT address, not on the host.
pub(super) fn outbound(cfg: &Config) -> (MtaIpStrategy, List<MtaConnectionIpHost>) {
    match cfg.ipv6 {
        Some(ip) => (
            MtaIpStrategy::V4ThenV6,
            List::from_iter([MtaConnectionIpHost { local_ip: registry::types::ipaddr::IpAddr(ip.addr().into()), ehlo_hostname: None }]),
        ),
        None => (MtaIpStrategy::V4Only, List::default()),
    }
}

#[derive(Debug, PartialEq, Eq)]
enum OutboundChange<'a> {
    /// An MX route, by name, tries other address families.
    Route(Id<MtaRoute>, &'a str),
    /// Mail leaves from other addresses.
    Source(Id<MtaConnectionStrategy>),
}

fn outbound_changes<'a>(cfg: &Config, routes: &'a [Obj<MtaRoute>], strategies: &[Obj<MtaConnectionStrategy>]) -> Vec<OutboundChange<'a>> {
    let (families, local_ips) = outbound(cfg);
    let routes = routes.iter().filter_map(|r| match &r.value {
        MtaRoute::Mx(mx) if differs(&r.value, &MtaRoutePatch::IpLookupStrategy(&families)) => {
            Some(OutboundChange::Route(r.id, mx.name.as_str()))
        }
        _ => None,
    });
    let sources = strategies
        .iter()
        .filter(|c| c.value.name == CONNECTION_STRATEGY && differs(&c.value, &MtaConnectionStrategyPatch::LocalIps(&local_ips)))
        .map(|c| OutboundChange::Source(c.id));
    routes.chain(sources).collect()
}

fn apply_outbound(cfg: &Config, s: &Stalwart, report: &mut ApplyReport) -> Result<()> {
    let (families, local_ips) = outbound(cfg);
    let (routes, strategies) = (s.get::<MtaRoute>()?, s.get::<MtaConnectionStrategy>()?);
    for change in outbound_changes(cfg, &routes, &strategies) {
        needs_restart()?;
        match change {
            OutboundChange::Route(id, name) => {
                s.update(id, &MtaRoutePatch::IpLookupStrategy(&families))?;
                match cfg.ipv6 {
                    Some(_) => report.changed(Component::Stalwart, format!("route {name} delivers over IPv4, then IPv6")),
                    None => report.changed(Component::Stalwart, format!("route {name} delivers over IPv4 only")),
                }
            }
            OutboundChange::Source(id) => {
                s.update(id, &MtaConnectionStrategyPatch::LocalIps(&local_ips))?;
                match cfg.ipv6 {
                    Some(ip) => report.changed(Component::Stalwart, format!("mail over IPv6 leaves from {ip}")),
                    None => report.changed(Component::Stalwart, "mail leaves from the addresses the system picks".to_string()),
                }
            }
        }
    }
    Ok(())
}

/// How Stalwart sends: the route and source address `outbound` implies and,
/// with `ipv6`, that the address is on this host and its PTR names the
/// hostname. Gmail refuses IPv6 mail from an address without one.
fn check_outbound(cfg: &Config, o: &Observed, r: &mut Report) {
    let ok = outbound_changes(cfg, &o.routes, &o.strategies).is_empty();
    let what = match cfg.ipv6 {
        Some(ip) => format!("mail goes out over IPv4, then IPv6 from {ip}"),
        None => "mail goes out over IPv4 only".to_string(),
    };
    r.check(ok, "stalwart", format!("{what}{}", if ok { "" } else { "; `posthold apply` sets it" }))
        .help(
            "Stalwart sends mail another way than posthold.toml says",
            "Mail sent over an address without matching DNS records is refused by Gmail and others.",
        )
        .fix(Fix::run("posthold apply"));
    let Some(ip) = cfg.ipv6 else { return };
    let host = &cfg.hostname;
    let on_host = std::net::UdpSocket::bind((ip.addr(), 0)).is_ok();
    let where_ = if on_host { "is on this host" } else { "is on no network interface here; correct ipv6 in posthold.toml" };
    r.check(on_host, "system", format!("{ip} {where_}"))
        .help(
            format!("{ip} is not on this server"),
            "posthold.toml sets it as the IPv6 address, but no network interface has it, so mail and DNS over IPv6 fail. Correct ipv6 in posthold.toml, or remove it, then run `posthold apply`.",
        );
    let fix = format!("Ask your hosting provider to set the reverse DNS of {ip} to {host}.");
    match dns::ptr(IpAddr::V6(ip.addr())) {
        Ok(names) if names.iter().any(|n| n == host.as_str()) => {
            r.check(true, "dns", format!("reverse DNS of {ip} is {host}"));
        }
        Ok(names) => {
            let found = if names.is_empty() { "none".to_string() } else { names.join(", ") };
            r.check(false, "dns", format!("reverse DNS of {ip} is {found}, not {host}; set it at your hosting provider")).help(
                format!("{ip} has no reverse DNS for {host}"),
                format!("Gmail refuses mail sent over IPv6 from an address without it. {fix}"),
            );
        }
        Err(e) => {
            r.push(Level::Warn, "dns", format!("could not look up the reverse DNS of {ip}: {e}")).help(
                format!("The reverse DNS of {ip} is unknown"),
                format!("It should be {host}: Gmail refuses mail sent over IPv6 without it."),
            );
        }
    }
}

// ---------- webmail ----------

const WEBMAIL_PREFIX: &str = "/webmail";

/// A page Stalwart reads from the folder it unpacked the webmail into. The
/// start page would not do: Stalwart keeps that one in memory.
const WEBMAIL_PAGE: &str = "/webmail/en/index.html";

/// Whether Stalwart can still read the webmail it unpacked. It unpacks just
/// after it opens its ports, and until then answers 404: that gets 15 seconds.
fn webmail_page(s: &Stalwart) -> Result<()> {
    let mut tries = 15;
    loop {
        match s.page(WEBMAIL_PAGE)? {
            200 => return Ok(()),
            404 if tries > 0 => {
                tries -= 1;
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
            status => return Err(format!("{WEBMAIL_PAGE} answers {status}")),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum WebmailDrift {
    Missing,
    Off(Id<Application>),
    /// Not the checked copy of the pinned release.
    NotPinned(Id<Application>),
}

/// Whether the Application served at [`WEBMAIL_PREFIX`] is on, from the
/// checked copy of the pinned release.
fn webmail_drift(apps: &[Obj<Application>]) -> Option<WebmailDrift> {
    match apps.iter().find(|a| stalwart::set_contains(&a.value.url_prefix, WEBMAIL_PREFIX)) {
        None => Some(WebmailDrift::Missing),
        Some(a) if !a.value.enable => Some(WebmailDrift::Off(a.id)),
        Some(a) if a.value.resource_url != release::bulwark_resource() => Some(WebmailDrift::NotPinned(a.id)),
        Some(_) => None,
    }
}

/// Webmail: Bulwark Lite at the pinned version, from the checked copy.
/// Here rather than in `apply`, so `install` and `restore` get it too.
fn apply_webmail(s: &Stalwart, report: &mut ApplyReport) -> Result<()> {
    // A new copy of the same file: Stalwart loads it again only when told.
    let reload = install::webmail_bundle()?;
    let drift = webmail_drift(&s.get::<Application>()?);
    if drift.is_none() && !reload && webmail_page(s).is_ok() {
        return Ok(());
    }
    // Owed from here until `webmail_loaded`, should this run stop in between.
    system::write_file(release::BULWARK_RELOAD, "", 0o600, system::ROOT)?;
    let done = match drift {
        None => "webmail reloaded".to_string(),
        Some(WebmailDrift::Missing) => {
            s.create(&Application {
                description: "Bulwark Webmail".into(),
                resource_url: release::bulwark_resource(),
                url_prefix: stalwart::set_of(WEBMAIL_PREFIX)?,
                ..Default::default()
            })?;
            format!("webmail installed at {WEBMAIL_PREFIX}")
        }
        Some(WebmailDrift::Off(id) | WebmailDrift::NotPinned(id)) => {
            s.update(id, &ApplicationPatch { resource_url: release::bulwark_resource(), enable: true })?;
            "webmail updated".to_string()
        }
    };
    s.update_apps()?;
    install::webmail_loaded()?;
    report.changed(Component::Stalwart, done.to_string());
    Ok(())
}

fn check_webmail(s: &Stalwart, o: &Observed, r: &mut Report) {
    let line = match webmail_drift(&o.apps) {
        Some(WebmailDrift::Missing) => Err(format!("no webmail at {WEBMAIL_PREFIX}")),
        Some(WebmailDrift::Off(_)) => Err(format!("webmail at {WEBMAIL_PREFIX} is turned off")),
        Some(WebmailDrift::NotPinned(_)) => Err(format!("webmail at {WEBMAIL_PREFIX} is not the pinned Bulwark release")),
        None if !install::webmail_bundle_matches() => {
            Err(format!("webmail bundle {} does not match the pinned SHA-256", release::BULWARK_FILE))
        }
        None => match install::webmail_access().into_iter().next() {
            Some((_, what)) => Err(format!("webmail: {what}")),
            None if std::path::Path::new(release::BULWARK_RELOAD).exists() => {
                Err(format!("webmail at {WEBMAIL_PREFIX}: a new copy is saved but Stalwart has not loaded it"))
            }
            None => match webmail_page(s) {
                Ok(()) => Ok(format!("webmail at {WEBMAIL_PREFIX} is the pinned Bulwark release, checked")),
                Err(e) => Err(format!("webmail: {e}")),
            },
        },
    };
    r.check(line.is_ok(), "stalwart", line.unwrap_or_else(|e| e))
        .help(
            "The webmail is not as Posthold sets it",
            format!("Users may find no webmail at {WEBMAIL_PREFIX}, an older one, or one that does not load."),
        )
        .fix(Fix::run("posthold apply"));
}

// ---------- the panel's sign-in ----------

/// The panel's OAuth client in Stalwart: public (PKCE, no secret), allowed
/// full access, and sending browsers back only to the panel.
fn panel_client(cfg: &Config, s: &Stalwart, report: &mut ApplyReport) -> Result<()> {
    let existing = s.get::<OAuthClient>()?.into_iter().find(|c| c.value.client_id == panel::CLIENT_ID);
    let Some(name) = panel::hostname(cfg) else {
        if let Some(c) = existing {
            s.destroy(c.id)?;
            report.changed(
                Component::Stalwart,
                format!("panel sign-in removed; admin.{} is taken by a [[record]] or the hostname", cfg.primary()),
            );
        }
        return Ok(());
    };
    let want = panel_client_value(&name);
    match existing {
        None => {
            s.create(&want)?;
            report.changed(Component::Stalwart, format!("panel sign-in registered for https://{name}"));
        }
        Some(c) if !same_panel_client(&c.value, &want) => {
            s.update(c.id, &OAuthClientPatch::public(&want))?;
            report.changed(Component::Stalwart, format!("panel sign-in updated for https://{name}"));
        }
        Some(_) => {}
    }
    Ok(())
}

pub(super) fn panel_client_value(name: &Fqdn) -> OAuthClient {
    OAuthClient {
        client_id: panel::CLIENT_ID.to_string(),
        description: Some("Posthold panel".to_string()),
        redirect_uris: Map::new(vec![panel::redirect_uri(name)]),
        scopes: Map::new(vec![OAuthScope::Full]),
        grant_types: Map::new(vec![OAuthGrantType::AuthorizationCode]),
        ..Default::default()
    }
}

pub(super) fn same_panel_client(a: &OAuthClient, b: &OAuthClient) -> bool {
    a.description == b.description
        && a.redirect_uris == b.redirect_uris
        && a.scopes == b.scopes
        && a.grant_types == b.grant_types
        && a.secret.is_none()
}

// ---------- Stalwart's own certificate ----------

/// The domain the hostname is in. Its certificate is the one mail clients see.
fn host_domain(cfg: &Config) -> Option<&Fqdn> {
    cfg.domains.iter().find(|d| cfg.hostname.is_in(d))
}

/// The domains Stalwart does not order certificates for automatically.
fn manual_certificates<'a>(cfg: &'a Config, domains: &[Obj<Domain>]) -> Vec<(&'a Fqdn, Id<Domain>)> {
    let manual = |d: &Obj<Domain>| !matches!(d.value.certificate_management, CertificateManagement::Automatic(_));
    cfg.domains.iter().filter_map(|zone| find_domain(domains, zone).filter(|d| manual(d)).map(|d| (zone, d.id))).collect()
}

/// Stalwart's own certificates: an ACME provider (DNS-01 through Knot), and
/// every domain on automatic certificates. The hostname's domain has the one
/// mail clients see; the others need theirs for `autoconfig`, `autodiscover`
/// and `mta-sts`. Bootstrap sets up the provider and the hostname's domain,
/// but only when its account registration succeeds; this repairs an install
/// where it did not. Stalwart registers the account when the provider is
/// created, and orders as soon as a domain points at it, so a domain added
/// later waits until it is delegated here: an order before that fails.
fn stalwart_certificates(cfg: &Config, s: &Stalwart, domains: &[Obj<Domain>], report: &mut ApplyReport) -> Result<()> {
    let host = &cfg.hostname;
    let (due, waiting): (Vec<_>, Vec<_>) =
        manual_certificates(cfg, domains).into_iter().partition(|(zone, _)| Some(*zone) == host_domain(cfg) || acme::delegated(cfg, zone));
    for (zone, _) in waiting {
        report.pending(
            Component::Stalwart,
            format!("{zone}: the mail setup certificate waits until resolvers see this server's nameservers; retried hourly"),
        );
    }
    if due.is_empty() {
        return Ok(());
    }
    // Ids only: the provider's account key stays in Stalwart.
    let provider = match s.ids::<AcmeProvider>()?.first() {
        Some(id) => *id,
        None => {
            let directory = acme::directory();
            let provider = AcmeProvider {
                challenge_type: AcmeChallengeType::Dns01,
                contact: Map::new(vec![format!("postmaster@{}", host_domain(cfg).unwrap_or(host))]),
                description: format!("Posthold: {}", acme::caa_issuer(&directory)),
                directory,
                reuse_key: true,
                ..Default::default()
            };
            match s.create(&provider) {
                Ok(id) => {
                    report.changed(Component::Stalwart, "registered an ACME account for its own certificate".to_string());
                    id
                }
                Err(e) => {
                    // Not fatal: the rest of apply still runs, check reports it, and the next apply retries.
                    report
                        .pending(Component::Stalwart, format!("could not register an ACME account, so {host} has no certificate yet: {e}"));
                    return Ok(());
                }
            }
        }
    };
    // The pin for the new account first, so the first order is not refused by CAA.
    caa(cfg, report)?;
    let automatic = CertificateManagement::Automatic(CertificateManagementProperties {
        acme_provider_id: provider.raw(),
        subject_alternative_names: Default::default(),
    });
    for (zone, domain) in due {
        s.update(domain, &DomainPatch::CertificateManagement(&automatic))?;
        report.changed(Component::Stalwart, format!("{zone}: mail certificates ordered automatically; the first follows within minutes"));
    }
    Ok(())
}

/// `posthold renew`, hourly: the domains delegated here since the last `apply`.
pub(super) fn renew_stalwart_certificates(cfg: &Config, report: &mut ApplyReport) -> Result<()> {
    let s = Stalwart::local()?;
    stalwart_certificates(cfg, &s, &s.get::<Domain>()?, report)?;
    apply_encryption(cfg, &s, report)
}

// ---------- encryption between mail servers ----------

/// What makes other servers refuse to deliver here without encryption to
/// this very server: DANE (the TLSA records) and MTA-STS. Both also refuse a
/// wrong certificate, so what they promise must stay true.
#[derive(Debug, PartialEq, Eq)]
struct Encryption {
    /// Providers that make a new key at each renewal. A TLSA record names the
    /// key: with a new one, mail would wait until resolvers drop the old record.
    new_keys: Vec<Id<AcmeProvider>>,
    /// The hostname's certificate, when it is not the default and another
    /// domain has one too: Stalwart then picks any for a sender that names no server.
    default: Option<Id<Certificate>>,
    /// The MTA-STS policy to set.
    policy: Option<StsPolicy>,
}

impl Encryption {
    fn read(cfg: &Config, s: &Stalwart) -> Result<Self> {
        // As in effect: set but not loaded yet counts as not set.
        let default = s.default_certificate()?.filter(|_| cfg.domains.len() < 2 || presented_by_default(cfg));
        let policies = [s.mta_sts()?, s.served_mta_sts()?];
        Ok(Self::compare(cfg, &s.acme_providers()?, &s.certificates()?, default, &s.mail_exchangers()?, policies, acme::now()))
    }

    fn compare(
        cfg: &Config,
        providers: &[(Id<AcmeProvider>, bool)],
        certificates: &[StoredCertificate],
        default: Option<Id<Certificate>>,
        exchangers: &BTreeSet<String>,
        policies: [StsPolicy; 2],
        now: i64,
    ) -> Self {
        let valid: Vec<_> = certificates.iter().filter(|c| c.expires > now).collect();
        let hosts = valid.iter().filter(|c| c.names.iter().any(|n| covers(n, &cfg.hostname))).max_by_key(|c| c.expires).map(|c| c.id);
        // Another domain's certificate serves the policy even when the
        // hostname has none: enforced, it would then stop all mail there.
        // With no certificate at all, nobody can read the policy.
        let mode = if hosts.is_some() || valid.is_empty() { PolicyEnforcement::Enforce } else { PolicyEnforcement::Testing };
        // Resolvers can hold an old MX record for a day after a move. A sender
        // that has it delivers only if the policy names that server too.
        // It may be a hosted domain itself, such as box.example.org beside
        // example.org. A name without a certificate would promise too much.
        let old_names = web::routes(cfg).iter().filter(|(_, r)| matches!(r, web::Route::OldName(_))).map(|(n, _)| n);
        let below = cfg.domains.iter().filter(|d| !cfg.zones().any(|z| z == *d));
        let covered = |n: &&Fqdn| valid.iter().any(|c| c.names.iter().any(|name| covers(name, n)));
        let mut old = old_names.chain(below).filter(covered).map(|n| n.to_string()).filter(|n| !exchangers.contains(n)).peekable();
        let own_only = old.peek().is_none();
        let served = StsPolicy { mode, mx: exchangers.iter().cloned().chain(old).collect() };
        // With none, the list stays empty and Stalwart fills in its own names.
        let want = StsPolicy { mode, mx: if own_only { BTreeSet::new() } else { served.mx.clone() } };
        Encryption {
            new_keys: providers.iter().filter(|(_, reuse)| !reuse).map(|(id, _)| *id).collect(),
            default: hosts.filter(|id| cfg.domains.len() > 1 && default != Some(*id)),
            policy: (policies != [want.clone(), served]).then_some(want),
        }
    }
}

/// Whether a certificate's `name` covers `host`. A wildcard stands for one label.
fn covers(name: &str, host: &Fqdn) -> bool {
    let host = host.as_str();
    name == host || name.strip_prefix("*.").is_some_and(|d| host.split_once('.').is_some_and(|(_, parent)| parent == d))
}

/// Whether a client that asks for a name Stalwart has no certificate for is
/// shown the hostname's.
fn presented_by_default(cfg: &Config) -> bool {
    probe::tls_chain(&Service::Imaps.local().to_string(), "unknown.invalid")
        .and_then(|(chain, _)| acme::parse_der(chain.first().ok_or("no certificate presented")?))
        .is_ok_and(|info| info.names.iter().any(|n| covers(n, &cfg.hostname)))
}

/// Before any TLSA record is published: the certificate's key stays.
fn keep_certificate_keys(s: &Stalwart, report: &mut ApplyReport) -> Result<()> {
    for (id, _) in s.acme_providers()?.into_iter().filter(|(_, reuse)| !reuse) {
        s.update(id, &AcmeProviderPatch::ReuseKey(true))?;
        report.changed(Component::Stalwart, "certificates keep their key when they renew, so DANE records stay valid".to_string());
    }
    Ok(())
}

fn apply_encryption(cfg: &Config, s: &Stalwart, report: &mut ApplyReport) -> Result<()> {
    keep_certificate_keys(s, report)?;
    let todo = Encryption::read(cfg, s)?;
    // The certificate first: the policy must not promise what is not there yet.
    if let Some(id) = todo.default {
        s.set_default_certificate(id)?;
        report.changed(Component::Stalwart, format!("the certificate for {} is the default", cfg.hostname));
    }
    if let Some(policy) = todo.policy {
        s.set_mta_sts(&policy)?;
        let names = if policy.mx.is_empty() { String::new() } else { format!(" for {}", Vec::from_iter(policy.mx).join(" and ")) };
        report.changed(
            Component::Stalwart,
            match policy.mode {
                PolicyEnforcement::Enforce => format!("MTA-STS enforced{names}: other servers deliver here only over verified encryption"),
                _ => format!("MTA-STS in testing mode, because {} has no certificate", cfg.hostname),
            },
        );
    }
    Ok(())
}

fn check_encryption(cfg: &Config, s: &Stalwart, r: &mut Report) -> Result<()> {
    let found = Encryption::read(cfg, s)?;
    let host = &cfg.hostname;
    let mut wrong = Vec::new();
    if !found.new_keys.is_empty() {
        wrong.push("certificates get a new key at each renewal, which breaks their DANE records".to_string());
    }
    if found.default.is_some() {
        wrong.push(format!("the certificate for {host} is not the default, so some senders may see another domain's"));
    }
    match found.policy.map(|p| p.mode) {
        Some(PolicyEnforcement::Enforce) => wrong.push("MTA-STS is not enforced, or not for the right server names".to_string()),
        Some(_) => wrong.push(format!("MTA-STS is enforced, but {host} has no certificate")),
        None => {}
    }
    let line = if wrong.is_empty() {
        "other servers are told to deliver only over verified encryption (MTA-STS)".to_string()
    } else {
        format!("{}; `posthold apply` corrects it", wrong.join("; "))
    };
    r.check(wrong.is_empty(), "stalwart", line)
        .help(
            "Encryption between mail servers is not set up as it should be",
            "Mail sent here could be read on the way, or some servers could refuse to deliver.",
        )
        .fix(Fix::run("posthold apply"));
    Ok(())
}

/// Stalwart's certificate for the hostname, as mail clients see it on IMAP:
/// trusted by this system's roots, and not near expiry. Stalwart orders and
/// renews it itself, so a missing one waits while the domain is not yet
/// delegated here, and fails after.
fn check_stalwart_certificate(cfg: &Config, s: &Stalwart, o: &Observed, r: &mut Report) {
    let host = &cfg.hostname;
    let manual = manual_certificates(cfg, &o.domains).into_iter().find(|(zone, _)| Some(*zone) == host_domain(cfg));
    let why = match probe::tls_chain(&Service::Imaps.local().to_string(), host.as_str()) {
        Ok((chain, Ok(()))) => match acme::parse_der(&chain[0]) {
            Ok(info) => {
                let now = acme::now();
                let ok = now < info.overdue_after();
                let note = if ok { "" } else { "; Stalwart's renewal is failing, see `journalctl -u stalwart`" };
                r.check(ok, "stalwart", format!("certificate for {host}, {} days left{note}", info.days_left(now)))
                    .help(
                        format!("The mail certificate for {host} is not renewing"),
                        format!("It has {} days left. Mail clients warn, then refuse to connect, once it expires.", info.days_left(now)),
                    )
                    .fix(Fix::run("journalctl -u stalwart"));
                if let Some((zone, _)) = manual {
                    r.check(false, "stalwart", format!("{zone}: certificates are not ordered automatically; `posthold apply` turns it on"))
                        .help(
                            format!("The mail certificate for {host} will not renew"),
                            "Automatic certificates were turned off in Stalwart. Mail clients refuse to connect once this one expires.",
                        )
                        .fix(Fix::run("posthold apply"));
                }
                return;
            }
            Err(e) => e,
        },
        Ok((_, Err(e))) | Err(e) => e,
    };
    let no_provider = s.ids::<AcmeProvider>().is_ok_and(|a| a.is_empty());
    let zone = cfg.zone_of(host).unwrap_or(host);
    let delegated = acme::delegated(cfg, host);
    if no_provider || manual.is_some() {
        let cause = if no_provider {
            "Stalwart has no ACME provider; `posthold apply` registers one"
        } else {
            "Stalwart does not order certificates automatically; `posthold apply` turns it on"
        };
        r.check(false, "stalwart", format!("{host} has no trusted certificate ({why}): {cause}"))
            .help(
                format!("Mail on {host} has no trusted certificate"),
                "Mail clients warn or refuse to connect. Stalwart is not set up to order one yet.",
            )
            .fix(Fix::run("posthold apply"));
    } else if !delegated {
        r.push(Level::Wait, "stalwart", format!("{host}: the certificate waits until resolvers see this server's nameservers"))
            .help(format!("The mail certificate for {host} waits for its nameservers"), format!("Resolvers don't see this server as {zone}'s nameserver yet. That can take up to a day after changing nameservers at the registrar."));
    } else {
        r.check(false, "stalwart", format!("{host} has no trusted certificate ({why}); see `journalctl -u stalwart`"))
            .help(
                format!("Mail on {host} has no trusted certificate"),
                "Mail clients warn or refuse to connect. Stalwart's log says why ordering failed.",
            )
            .fix(Fix::run("journalctl -u stalwart"));
    }
}

/// Where Stalwart's order for a domain's certificate is.
#[derive(Debug, PartialEq, Eq)]
enum Order {
    /// Queued or running, and nothing has gone wrong.
    Running,
    /// The last try failed, with Stalwart's reason. It may try again.
    Failed(String),
    /// Stalwart has no order for it.
    None,
}

fn order(tasks: &[Obj<Task>], domain: Id<Domain>) -> Order {
    let status = tasks.iter().find_map(|t| match &t.value {
        Task::AcmeRenewal(task) if task.domain_id == domain.raw() => Some(&task.status),
        _ => None,
    });
    match status {
        Some(TaskStatus::Pending(_)) => Order::Running,
        Some(TaskStatus::Retry(s) | TaskStatus::Stalled(s)) => Order::Failed(s.failure_reason.clone()),
        Some(TaskStatus::Failed(s)) => Order::Failed(s.failure_reason.clone()),
        None => Order::None,
    }
}

/// The certificate for the names Stalwart answers under each domain but the
/// hostname's: `autoconfig` and `autodiscover`, with which mail apps set
/// themselves up, and `mta-sts`.
fn check_setup_certificates(cfg: &Config, s: &Stalwart, o: &Observed, r: &mut Report) {
    let manual = manual_certificates(cfg, &o.domains);
    let harm =
        "Mail apps can't set themselves up from an address there, and other servers can't read its MTA-STS policy. Mail still arrives.";
    let mut tasks = None;
    for zone in cfg.domains.iter().filter(|d| Some(*d) != host_domain(cfg)) {
        // `check` reports a domain missing from Stalwart on its own line.
        let Some(domain) = find_domain(&o.domains, zone) else { continue };
        let title = format!("{zone} has no certificate for mail setup");
        let waits = |r: &mut Report| {
            r.push(Level::Wait, "stalwart", format!("{zone}: the mail setup certificate waits until resolvers see this server's nameservers"))
                .help(format!("{zone}'s mail setup certificate waits for its nameservers"), format!("Resolvers don't see this server as {zone}'s nameserver yet. That can take up to a day after changing nameservers at the registrar."));
        };
        if manual.iter().any(|(z, _)| *z == zone) {
            if acme::delegated(cfg, zone) {
                r.check(
                    false,
                    "stalwart",
                    format!("{zone}: mail certificates are not ordered automatically; `posthold apply` turns it on"),
                )
                .help(title, harm)
                .fix(Fix::run("posthold apply"));
            } else {
                waits(r);
            }
            continue;
        }
        let why = match probe::tls_chain(&Service::Imaps.local().to_string(), &format!("autoconfig.{zone}")) {
            Ok((chain, Ok(()))) => match acme::parse_der(&chain[0]) {
                Ok(info) => {
                    let now = acme::now();
                    let ok = now < info.overdue_after();
                    let note = if ok { "" } else { "; Stalwart's renewal is failing, see `journalctl -u stalwart`" };
                    r.check(ok, "stalwart", format!("mail setup certificate for {zone}, {} days left{note}", info.days_left(now)))
                        .help(format!("{zone}'s mail setup certificate is not renewing"), harm)
                        .fix(Fix::run("journalctl -u stalwart"));
                    continue;
                }
                Err(e) => e,
            },
            Ok((_, Err(e))) | Err(e) => e,
        };
        if !acme::delegated(cfg, zone) {
            waits(r);
            continue;
        }
        let tasks = tasks.get_or_insert_with(|| s.get::<Task>());
        let why = match tasks.as_deref().map(|tasks| order(tasks, domain.id)) {
            Ok(Order::Running) => {
                r.push(Level::Wait, "stalwart", format!("{zone}: the mail setup certificate is being ordered"))
                    .help(format!("{zone}'s mail setup certificate is being ordered"), "It usually takes a few minutes.");
                continue;
            }
            Ok(Order::Failed(reason)) => reason.split_whitespace().collect::<Vec<_>>().join(" "),
            Ok(Order::None) => why,
            Err(e) => e.clone(),
        };
        r.check(false, "stalwart", format!("{zone} has no trusted mail setup certificate ({why}); see `journalctl -u stalwart`"))
            .help(title, harm)
            .fix(Fix::run("journalctl -u stalwart"));
    }
}

// ---------- the rest, apply and check ----------

/// Services Stalwart advertises (SRV records, autoconfig) that Posthold does not
/// serve: their listeners are removed and the firewall drops their ports.
const UNSERVED: [ServiceProtocol; 2] = [ServiceProtocol::Pop3, ServiceProtocol::Managesieve];

fn names(services: &[ServiceProtocol]) -> String {
    services.iter().map(wire_name).collect::<Vec<_>>().join(", ")
}

/// Domains, webmail and listeners. Restarts Stalwart when listeners change:
/// a reload does not apply them.
pub fn stalwart(cfg: &Config, report: &mut ApplyReport) -> Result<()> {
    let s = Stalwart::local()?;
    s.wait_ready(60)?;

    keep_certificate_keys(&s, report)?;
    // Domains: every one on automatic DNS through Knot.
    let server = knot_server(&s.get::<DnsServer>()?).ok_or("stalwart: no TSIG DnsServer for Knot (bootstrap did not complete)")?;
    for plan in domain_plans(cfg, server, &s.get::<Domain>()?) {
        apply_domain(&s, plan, report)?;
    }
    // Again, with the ones just created.
    let domains = s.get::<Domain>()?;
    stalwart_certificates(cfg, &s, &domains, report)?;
    apply_encryption(cfg, &s, report)?;
    panel_client(cfg, &s, report)?;
    apply_postmasters(cfg, &s, &domains, report)?;

    // Stalwart's own backup target: set only while `posthold backup` runs.
    // Left set (a restored database has it), Stalwart's scheduled backup
    // would write copies of every mailbox that nobody uploads.
    if s.backup_target()? != BackupTarget::Disabled {
        s.set_backup_target(None)?;
        report.changed(Component::Stalwart, "own backup target disabled (Posthold's backup sets it while it runs)".to_string());
    }

    apply_webmail(&s, report)?;

    // What Stalwart reads only at start, then the restart.
    apply_outbound(cfg, &s, report)?;
    let unserved = s.advertised(&UNSERVED)?;
    if !unserved.is_empty() {
        needs_restart()?;
        s.stop_advertising(&unserved)?;
        report.changed(Component::Stalwart, format!("stopped advertising {}", names(&unserved)));
    }
    apply_listeners(&s, report)?;
    if units::keep_stalwart(cfg).activate()?.contains(&units::Difference::NeedsRestart) {
        s.wait_ready(60)?;
        report.changed(Component::Stalwart, "restarted to apply its changed settings".to_string());
    }

    Ok(())
}

/// What the registry holds of the things Posthold keeps, for `check`. Read
/// whole before anything is reported: a failed read is an error, never an
/// empty list.
struct Observed {
    domains: Vec<Obj<Domain>>,
    servers: Vec<Obj<DnsServer>>,
    listeners: Vec<Obj<NetworkListener>>,
    apps: Vec<Obj<Application>>,
    routes: Vec<Obj<MtaRoute>>,
    strategies: Vec<Obj<MtaConnectionStrategy>>,
    dkim: Vec<Obj<DkimSignature>>,
    lists: Vec<Obj<MailingList>>,
    unserved: Vec<ServiceProtocol>,
    backup: BackupTarget,
}

impl Observed {
    fn read(s: &Stalwart) -> Result<Self> {
        Ok(Observed {
            domains: s.get()?,
            servers: s.get()?,
            listeners: s.get()?,
            apps: s.get()?,
            routes: s.get()?,
            strategies: s.get()?,
            dkim: s.get()?,
            lists: s.get()?,
            unserved: s.advertised(&UNSERVED)?,
            backup: s.backup_target()?,
        })
    }
}

/// Fields behind Stalwart's `enterprise` feature (Stalwart Enterprise License).
/// The release binary has them; Posthold builds without that feature, so it
/// leaves them at their defaults and never writes them.
const ENTERPRISE_FIELDS: [&str; 3] = ["memberTenantId", "directoryId", "allowScimProvisioning"];
/// Computed by Stalwart and read-only, so not in the pinned types.
const COMPUTED_FIELDS: [&str; 3] = ["dnsZoneFile", "publicKey", "emailAddress"];

/// Type drift: properties the server sends that the pinned types do not know.
fn check_types<T: Object>(objects: &[Obj<T>], r: &mut Report) {
    let object = T::NAME;
    let mut unknown: Vec<&str> =
        objects.iter().flat_map(|o| &o.unknown).map(String::as_str).filter(|k| !COMPUTED_FIELDS.contains(k)).collect();
    unknown.sort_unstable();
    unknown.dedup();
    let (enterprise, unknown): (Vec<&str>, Vec<&str>) = unknown.into_iter().partition(|k| ENTERPRISE_FIELDS.contains(k));
    if !enterprise.is_empty() {
        r.push(Level::Info, "types", format!("x:{object}: enterprise-only fields ignored: {}", enterprise.join(", ")));
    }
    let note = if unknown.is_empty() { String::new() } else { format!("(unknown: {})", unknown.join(", ")) };
    r.check(unknown.is_empty(), "types", format!("x:{object} matches the pinned registry crate {note}"));
}

/// Stalwart's own backup target. Changed in Stalwart's web UI, it stays
/// changed until `apply` runs.
fn check_backup_target(o: &Observed, r: &mut Report) {
    match &o.backup {
        BackupTarget::Disabled => {
            r.check(true, "stalwart", "own scheduled backup off");
        }
        BackupTarget::Directory(d) if d == paths::STAGED_STALWART && units::is_active(units::BACKUP_SERVICE) => {
            r.push(Level::Wait, "stalwart", "own backup target set while the nightly backup runs");
        }
        BackupTarget::Directory(_) | BackupTarget::Other => {
            r.check(false, "stalwart", "own scheduled backup is on")
                .help(
                    "Stalwart's own backup is on",
                    "Its scheduled backup writes copies of every mailbox that nobody uploads, filling the disk. Posthold's backup sets it only while it runs.",
                )
                .fix(Fix::run("posthold apply"));
        }
    }
}

/// Stalwart's settings, postmaster@, DKIM, outbound mail, its certificate,
/// and the blocklists.
pub(super) fn check(cfg: &Config, s: &Stalwart, r: &mut Report) -> Result<()> {
    let o = Observed::read(s)?;
    check_types(&o.domains, r);
    check_types(&o.servers, r);
    check_types(&o.listeners, r);
    check_types(&o.apps, r);
    check_types(&o.routes, r);
    check_types(&o.strategies, r);
    check_types(&o.dkim, r);
    check_types(&o.lists, r);

    check_domains(cfg, &o, r);
    check_postmasters(cfg, &o, r);

    // Advertised services match what is served.
    let also = if o.unserved.is_empty() { String::new() } else { format!(" (also: {})", names(&o.unserved)) };
    r.check(o.unserved.is_empty(), "stalwart", format!("advertises only services Posthold serves{also}"))
        .help("Stalwart advertises services that are not served", "Mail clients that set themselves up may pick one and fail to connect.")
        .fix(Fix::run("posthold apply"));
    check_listeners(&o, r);
    check_webmail(s, &o, r);
    check_backup_target(&o, r);
    check_dkim(cfg, &o, r);
    check_outbound(cfg, &o, r);
    check_stalwart_certificate(cfg, s, &o, r);
    check_setup_certificates(cfg, s, &o, r);
    check_encryption(cfg, s, r)?;

    // Blocklists: a listing is a warning, since most receivers still accept the mail.
    let mut clear = Vec::new();
    for outcome in crate::blocklist::check(cfg) {
        match outcome {
            crate::blocklist::Outcome::Clear(list) => clear.push(list),
            crate::blocklist::Outcome::Listed(item, list, removal) => {
                r.push(Level::Warn, "blocklist", format!("{item} is listed on {list}; ask for removal at {removal}"))
                    .help(
                        format!("{item} is on the {list} blocklist"),
                        "Some receivers reject mail from listed addresses or file it as spam. Ask the list to remove it.",
                    )
                    .fix(Fix::Open { url: removal.to_string() });
            }
            crate::blocklist::Outcome::Unchecked(list, why) => {
                r.push(Level::Info, "blocklist", format!("could not check {list}: {why}"));
            }
        }
    }
    if !clear.is_empty() {
        r.check(true, "blocklist", format!("not listed on {}", clear.join(", ")));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id<T>(s: &str) -> Id<T> {
        Id::parse(s).unwrap()
    }

    fn obj<T>(at: &str, value: T) -> Obj<T> {
        Obj { id: id(at), value, unknown: Vec::new() }
    }

    fn fqdn(s: &str) -> Fqdn {
        s.to_string().try_into().unwrap()
    }

    /// The example's domains: example.com, with the hostname, and example.org.
    fn config() -> Config {
        toml::from_str(include_str!("../../posthold.example.toml")).unwrap()
    }

    #[test]
    fn encryption_promises_only_what_holds() {
        use PolicyEnforcement::{Enforce, Testing};
        let cert = |at: &str, names: &[&str], expires| StoredCertificate {
            id: id(at),
            names: names.iter().map(|n| n.to_string()).collect(),
            expires,
        };
        let host = cert("b", &["*.example.com", "example.com"], 200);
        let other = cert("c", &["*.example.org", "example.org"], 300);
        let own: BTreeSet<String> = [config().hostname.to_string()].into();
        // As set, with no names of its own, and as served.
        let policies = |set, served| [StsPolicy { mode: set, mx: BTreeSet::new() }, StsPolicy { mode: served, mx: own.clone() }];
        let compare = |certs: &[StoredCertificate], default, mode| {
            Encryption::compare(&config(), &[(id("a"), true)], certs, default, &own, policies(mode, mode), 100)
        };
        let mode = |e: Encryption| e.policy.map(|p| p.mode);
        let fine = Encryption { new_keys: vec![], default: None, policy: None };

        // A new server: nobody can read the policy yet.
        assert_eq!(compare(&[], None, Enforce), fine);
        // The hostname's certificate, not the one that lasts longest.
        assert_eq!(compare(&[other.clone(), host.clone()], None, Enforce).default, Some(id("b")));
        assert_eq!(compare(&[other.clone(), host.clone()], Some(id("b")), Enforce), fine);
        assert_eq!(
            compare(&[other.clone(), host.clone()], Some(id("c")), Testing),
            Encryption {
                default: Some(id("b")),
                policy: Some(StsPolicy { mode: Enforce, mx: BTreeSet::new() }),
                ..compare(&[], None, Enforce)
            }
        );
        // Renewed: the newer one.
        let renewed = cert("d", &["*.example.com", "example.com"], 400);
        assert_eq!(compare(&[host.clone(), renewed], Some(id("b")), Enforce).default, Some(id("d")));
        // Only another domain's, or the hostname's has expired: not enforced.
        assert_eq!(mode(compare(std::slice::from_ref(&other), None, Enforce)), Some(Testing));
        assert_eq!(mode(compare(&[other.clone(), cert("b", &["*.example.com"], 99)], None, Testing)), None);
        // A wildcard covers one label only.
        assert_eq!(mode(compare(&[cert("b", &["example.com"], 200), other], None, Enforce)), Some(Testing));
        // Keys.
        let found = Encryption::compare(&config(), &[(id("a"), false)], &[], None, &own, policies(Enforce, Testing), 100);
        assert_eq!(found.new_keys, [id("a")]);
        // Set, but the old policy is still served.
        assert_eq!(mode(found), Some(Enforce));

        // An old name is in the policy as long as a record points it here.
        let old = Fqdn::try_from("box.example.com".to_string()).unwrap();
        let moved = config().with(|f| f.records = crate::records::DnsRecord::pointing_here(&config(), &old).unwrap());
        let wildcard = cert("b", &["*.example.com", "example.com"], 200);
        let compare =
            |cfg: &Config, policies| Encryption::compare(cfg, &[], std::slice::from_ref(&wildcard), None, &own, policies, 100).policy;
        let named = |cfg: &Config| compare(cfg, policies(Enforce, Enforce)).map(|p| p.mx.into_iter().collect::<Vec<_>>());
        let both = StsPolicy { mode: Enforce, mx: [config().hostname.to_string(), old.to_string()].into() };
        assert_eq!(compare(&moved, policies(Enforce, Enforce)), Some(both.clone()));
        assert_eq!(compare(&moved, [both.clone(), both.clone()]), None);
        assert_eq!(compare(&config(), [both.clone(), both]), Some(StsPolicy { mode: Enforce, mx: BTreeSet::new() }));
        // Also when it is a hosted domain; not when no certificate covers it.
        let hosted = config().with(|f| f.domains.push(old.clone()));
        assert_eq!(named(&hosted), Some(vec![old.to_string(), config().hostname.to_string()]));
        let deep = Fqdn::try_from("box.mail2.example.com".to_string()).unwrap();
        let deep = config().with(|f| f.records = crate::records::DnsRecord::pointing_here(&config(), &deep).unwrap());
        assert_eq!(named(&deep), None);
    }

    /// A domain as `apply` leaves it, published through the DNS server `server`.
    fn domain(at: &str, name: &str, server: &str, origin: Option<&Fqdn>) -> Obj<Domain> {
        let dns_management = DnsManagement::Automatic(wanted_dns(id(server), origin));
        obj(at, Domain { name: name.into(), dns_management, ..Default::default() })
    }

    #[test]
    fn unserved_service_names_match_stalwart() {
        // The names `x:SystemSettings` uses as keys of `services`.
        assert_eq!(names(&UNSERVED), "pop3, managesieve");
    }

    #[test]
    fn wanted_dns_leaves_caa_to_posthold() {
        let p = wanted_dns(id("b"), None);
        assert!(!p.publish_records.contains(&DnsRecordType::Caa));
        assert!(p.publish_records.contains(&DnsRecordType::Mx));
        assert!(p.publish_records.contains(&DnsRecordType::Tlsa));
        assert!(!knot::STALWART_TYPES.contains(&"CAA"));
    }

    #[test]
    fn dns_drift_ignores_order_and_names_each_difference() {
        let want = wanted_dns(id("b"), None);
        let drift = |change: &dyn Fn(&mut DnsManagementProperties)| {
            let mut have = want.clone();
            change(&mut have);
            dns_drift(&DnsManagement::Automatic(have), &want)
        };
        assert_eq!(drift(&|p| p.publish_records.inner_mut().reverse()), []);
        let mx = wire_name(&DnsRecordType::Mx);
        assert_eq!(drift(&|p| p.publish_records.inner_mut().retain(|r| *r != DnsRecordType::Mx)), [DnsDrift::Unpublished(vec![mx])]);
        let caa = wire_name(&DnsRecordType::Caa);
        assert_eq!(drift(&|p| p.publish_records.inner_mut().push(DnsRecordType::Caa)), [DnsDrift::Extra(vec![caa])]);
        assert_eq!(drift(&|p| p.dns_server_id = id::<DnsServer>("c").raw()), [DnsDrift::Server]);
        // A subdomain moving out of its parent's zone, or into it.
        let parent = fqdn("example.org");
        assert_eq!(drift(&|p| p.origin = Some("example.org".into())), [DnsDrift::Origin(Some("example.org".into()))]);
        assert_eq!(dns_drift(&DnsManagement::Automatic(want.clone()), &wanted_dns(id("b"), Some(&parent))), [DnsDrift::Origin(None)]);
    }

    #[test]
    fn domains_are_planned_from_posthold_toml() {
        let cfg = config();
        let cfg = cfg.with(|f| f.domains.push(fqdn("box.example.org")));
        let parent = fqdn("example.org");
        let changes = |have: &[Obj<Domain>]| -> Vec<Option<DomainChange>> {
            domain_plans(&cfg, id("b"), have).into_iter().map(|p| p.change).collect()
        };
        // As `apply` leaves them, the subdomain in its parent's zone: nothing to do.
        let kept = [
            domain("c", "example.com", "b", None),
            domain("d", "example.org", "b", None),
            domain("e", "box.example.org", "b", Some(&parent)),
        ];
        assert_eq!(changes(&kept), [None, None, None]);
        // One missing, one sent to another server, one in a zone of its own.
        let have = [domain("d", "example.org", "c", None), domain("e", "box.example.org", "b", None)];
        assert_eq!(
            changes(&have),
            [
                Some(DomainChange::Create),
                Some(DomainChange::Publish(id("d"), vec![DnsDrift::Server])),
                Some(DomainChange::Publish(id("e"), vec![DnsDrift::Origin(None)])),
            ]
        );
    }

    #[test]
    fn a_domain_taken_out_of_posthold_toml_is_kept_and_reported() {
        let cfg = config();
        let have = [domain("c", "example.com", "b", None), domain("d", "example.org", "b", None), domain("e", "old.example", "b", None)];
        assert_eq!(retained_domains(&cfg, &have), ["old.example"]);
        // No plan touches it.
        assert!(domain_plans(&cfg, id("b"), &have).iter().all(|p| p.change.is_none() && p.name.as_str() != "old.example"));
        assert!(postmasters(&cfg, &have, &[]).iter().all(|(zone, _)| zone.as_str() != "old.example"));
    }

    #[test]
    fn a_domain_is_signed_only_with_an_active_key() {
        let key = |stage| ("s".to_string(), stage);
        assert_eq!(signing(&[]), Signing::Missing);
        assert_eq!(signing(&[key(DkimRotationStage::Retiring), key(DkimRotationStage::Retired)]), Signing::Missing);
        assert_eq!(signing(&[key(DkimRotationStage::Retired), key(DkimRotationStage::Pending)]), Signing::Pending);
        assert_eq!(signing(&[key(DkimRotationStage::Pending), key(DkimRotationStage::Active)]), Signing::Active);
        // A domain Stalwart does not have counts as unsigned, not as nothing to report.
        let keys = dkim_keys(&config(), &[], &[]);
        assert_eq!(keys.len(), 2);
        assert!(keys.iter().all(|(_, k)| signing(k) == Signing::Missing));
    }

    #[test]
    fn postmaster_forwards_to_the_admin_alone() {
        let cfg = config();
        let domains = [domain("c", "example.com", "b", None), domain("d", "example.org", "b", None)];
        let list = |at: &str, name: &str, of: &str, to: &[&str]| {
            let recipients = Map::new(to.iter().map(|t| t.to_string()).collect());
            obj(at, MailingList { name: name.into(), domain_id: id::<Domain>(of).raw(), recipients, ..Default::default() })
        };
        let admin = cfg.admin_email.as_str();
        let changes = |lists: &[Obj<MailingList>]| -> Vec<Option<PostmasterChange>> {
            postmasters(&cfg, &domains, lists).into_iter().map(|(_, change)| change).collect()
        };
        assert_eq!(changes(&[list("f", POSTMASTER, "c", &[admin]), list("g", POSTMASTER, "d", &[admin])]), [None, None]);
        // Another list, or another domain's postmaster, is not this one's; another recipient is drift.
        let lists = [list("f", "team", "c", &[admin]), list("g", POSTMASTER, "d", &[admin, "x@example.net"])];
        assert_eq!(changes(&lists), [Some(PostmasterChange::Create(id("c"))), Some(PostmasterChange::Forward(id("g")))]);
        // A domain Stalwart does not have yet gets its list once it is there.
        assert!(postmasters(&cfg, &[], &[]).is_empty());
    }

    /// A listener as Stalwart would return it.
    fn listener(at: &str, name: &str, protocol: NetworkListenerProtocol, bind: &str, proxy: Option<&str>) -> Obj<NetworkListener> {
        let mut value = NetworkListener { name: name.into(), protocol, bind: stalwart::set_of(bind).unwrap(), ..Default::default() };
        if let Some(ip) = proxy {
            value.override_proxy_trusted_networks = stalwart::set_of(ip).unwrap();
        }
        obj(at, value)
    }

    fn as_posthold_keeps() -> Vec<Obj<NetworkListener>> {
        LISTENERS
            .iter()
            .zip(["b", "c", "d", "e", "f"])
            .map(|(l, at)| listener(at, l.name, l.protocol, &l.bind.to_string(), l.proxy_from.map(|ip| ip.to_string()).as_deref()))
            .collect()
    }

    #[test]
    fn listeners_as_apply_leaves_them_have_no_drift() {
        assert_eq!(listener_drift(&as_posthold_keeps()), ListenerDrift::default());
        let binds: Vec<String> = LISTENERS.iter().map(|l| l.bind.to_string()).collect();
        assert_eq!(binds, ["[::]:25", "[::]:465", "[::]:993", "127.0.0.1:8443", "127.0.0.1:8080"]);
    }

    #[test]
    fn listener_drift_names_extra_rebound_and_missing() {
        let mut have = as_posthold_keeps();
        have.retain(|l| l.value.name != "imaps");
        have[0] = listener("b", "smtp", NetworkListenerProtocol::Smtp, "0.0.0.0:25", None);
        have[2] = listener("e", "https", NetworkListenerProtocol::Http, "127.0.0.1:8443", None); // no PROXY networks
        have[3].value.protocol = NetworkListenerProtocol::Smtp;
        have.push(listener("g", "pop3s", NetworkListenerProtocol::Pop3, "[::]:995", None));
        let set = |at: &str, i: usize, protocol, bind| ListenerChange::Set { id: id(at), want: &LISTENERS[i], protocol, bind };
        assert_eq!(
            listener_drift(&have),
            ListenerDrift {
                changes: vec![
                    set("b", 0, false, true),
                    set("e", 3, false, true),
                    set("f", 4, true, false),
                    ListenerChange::Remove { id: id("g"), name: "pop3s", protocol: NetworkListenerProtocol::Pop3 },
                ],
                missing: vec!["imaps"],
            }
        );
    }

    #[test]
    fn outbound_changes_only_mx_routes_and_the_default_strategy() {
        let cfg = config();
        let mx = |at: &str, name: &str, s: MtaIpStrategy| {
            obj(at, MtaRoute::Mx(registry::schema::structs::MtaRouteMx { name: name.into(), ip_lookup_strategy: s, ..Default::default() }))
        };
        let local: MtaRoute = serde_json::from_value(json!({ "@type": "Local", "name": "local" })).unwrap();
        let routes = [mx("b", "mx", MtaIpStrategy::V4Only), mx("c", "other", MtaIpStrategy::V6ThenV4), obj("d", local)];
        let strategy = |at: &str, name: &str| obj(at, MtaConnectionStrategy { name: name.into(), ..Default::default() });
        let strategies = [strategy("e", CONNECTION_STRATEGY), strategy("f", "mine")];
        assert_eq!(outbound_changes(&cfg, &routes, &strategies), [OutboundChange::Route(id("c"), "other")]);
        let cfg = cfg.with(|f| f.ipv6 = Some("2a01:4f8:c17::1".to_string().try_into().unwrap()));
        assert_eq!(
            outbound_changes(&cfg, &routes, &strategies),
            [OutboundChange::Route(id("b"), "mx"), OutboundChange::Route(id("c"), "other"), OutboundChange::Source(id("e"))]
        );
    }

    #[test]
    fn webmail_is_found_by_prefix_and_current_only_when_on_at_the_pin() {
        let app = |prefix: &str, url: &str, enable: bool| {
            [obj(
                "b",
                Application { url_prefix: stalwart::set_of(prefix).unwrap(), resource_url: url.into(), enable, ..Default::default() },
            )]
        };
        let pinned = release::bulwark_resource();
        assert_eq!(webmail_drift(&app(WEBMAIL_PREFIX, &pinned, true)), None);
        assert_eq!(webmail_drift(&app("/other", &pinned, true)), Some(WebmailDrift::Missing));
        assert_eq!(webmail_drift(&app(WEBMAIL_PREFIX, &pinned, false)), Some(WebmailDrift::Off(id("b"))));
        // The download address itself is not current: Stalwart would fetch unchecked code.
        assert_eq!(webmail_drift(&app(WEBMAIL_PREFIX, release::BULWARK_URL, true)), Some(WebmailDrift::NotPinned(id("b"))));
        assert_eq!(webmail_drift(&app(WEBMAIL_PREFIX, "https://example.org/old.zip", true)), Some(WebmailDrift::NotPinned(id("b"))));
    }

    #[test]
    fn every_domain_gets_automatic_certificates() {
        let cfg = config();
        let mut domains = [domain("c", "example.com", "b", None), domain("d", "example.org", "b", None)];
        let manual = |domains: &[Obj<Domain>]| -> Vec<String> {
            manual_certificates(&cfg, domains).into_iter().map(|(zone, id)| format!("{zone} {id}")).collect()
        };
        assert_eq!(manual(&domains), ["example.com c", "example.org d"]);
        let automatic = CertificateManagement::Automatic(CertificateManagementProperties {
            acme_provider_id: id::<AcmeProvider>("b").raw(),
            subject_alternative_names: Default::default(),
        });
        domains[0].value.certificate_management = automatic.clone();
        assert_eq!(manual(&domains), ["example.org d"]);
        domains[1].value.certificate_management = automatic;
        assert_eq!(manual(&domains), [""; 0]);
        // One Stalwart does not have yet is created first.
        assert_eq!(manual(&[]), [""; 0]);
    }

    #[test]
    fn an_order_is_running_until_a_try_fails() {
        let task = |at: &str, kind: &str, domain: &str, status: serde_json::Value| -> Obj<Task> {
            obj(at, serde_json::from_value(json!({ "@type": kind, "domainId": domain, "status": status })).unwrap())
        };
        let failed = |kind: &str| json!({ "@type": kind, "failureReason": "CAA prevents issuance" });
        let tasks = [
            task("b", "DkimManagement", "c", failed("Stalled")),
            task("c", "AcmeRenewal", "c", json!({ "@type": "Pending" })),
            task("d", "AcmeRenewal", "d", failed("Retry")),
            task("e", "AcmeRenewal", "e", failed("Failed")),
        ];
        assert_eq!(order(&tasks, id("c")), Order::Running);
        assert_eq!(order(&tasks, id("d")), Order::Failed("CAA prevents issuance".into()));
        assert_eq!(order(&tasks, id("e")), Order::Failed("CAA prevents issuance".into()));
        assert_eq!(order(&tasks, id("f")), Order::None);
    }
}
