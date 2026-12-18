//! Stalwart: listeners, domains, DKIM, outbound routes, the panel's
//! OAuth client and the mail certificate.

use super::*;

/// One Stalwart listener Posthold keeps.
pub(super) struct Listener {
    name: &'static str,
    protocol: NetworkListenerProtocol,
    bind: &'static str,
    /// Where PROXY headers are accepted from: nginx, on loopback.
    proxy_from: Option<&'static str>,
}

/// The listeners Posthold allows, by name. All others are removed.
/// Posthold itself talks to Stalwart over the loopback-only HTTP listener.
/// HTTPS is behind nginx, which owns port 443.
pub(super) const LISTENERS: [Listener; 5] = [
    Listener { name: "smtp", protocol: NetworkListenerProtocol::Smtp, bind: "[::]:25", proxy_from: None },
    Listener { name: "submissions", protocol: NetworkListenerProtocol::Smtp, bind: "[::]:465", proxy_from: None },
    Listener { name: "imaps", protocol: NetworkListenerProtocol::Imap, bind: "[::]:993", proxy_from: None },
    Listener { name: "https", protocol: NetworkListenerProtocol::Http, bind: paths::STALWART_HTTPS, proxy_from: Some("127.0.0.1") },
    Listener { name: "http", protocol: NetworkListenerProtocol::Http, bind: "127.0.0.1:8080", proxy_from: None },
];

/// Fields behind Stalwart's `enterprise` feature (Stalwart Enterprise License).
/// The release binary has them; Posthold builds without that feature, so it
/// leaves them at their defaults and never writes them.
pub(super) const ENTERPRISE_FIELDS: [&str; 3] = ["memberTenantId", "directoryId", "allowScimProvisioning"];

/// What `apply` writes to a listener Posthold keeps: its protocol, bind and
/// the networks it takes PROXY headers from.
pub(super) fn listener_patch(want: &Listener) -> serde_json::Value {
    let addr: SocketAddr = want.bind.parse().expect("valid address");
    let proxy = want.proxy_from.map_or(json!({}), |ip| json!({ ip: true }));
    json!({ "protocol": want.protocol, "bind": { addr.to_string(): true }, "overrideProxyTrustedNetworks": proxy })
}

/// Whether a listener is as Posthold keeps it: [`listener_patch`] would change nothing.
pub(super) fn listener_matches(want: &Listener, have: &NetworkListener) -> bool {
    let (Ok(have), serde_json::Value::Object(patch)) = (serde_json::to_value(have), listener_patch(want)) else { return false };
    patch.iter().all(|(k, v)| have.get(k) == Some(v))
}

/// How Stalwart's listeners differ from [`LISTENERS`], by name.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct ListenerDrift {
    /// Not Posthold's: `apply` removes them.
    extra: Vec<String>,
    /// Posthold's, bound or set up otherwise: `apply` rebinds them.
    changed: Vec<String>,
    /// Posthold's, but gone: `apply` does not create listeners.
    missing: Vec<&'static str>,
}

impl ListenerDrift {
    fn is_empty(&self) -> bool {
        *self == ListenerDrift::default()
    }
}

pub(super) fn listener_drift(have: &[NetworkListener]) -> ListenerDrift {
    let mut drift = ListenerDrift::default();
    for l in have {
        match LISTENERS.iter().find(|want| want.name == l.name) {
            None => drift.extra.push(l.name.clone()),
            Some(want) if !listener_matches(want, l) => drift.changed.push(l.name.clone()),
            Some(_) => {}
        }
    }
    drift.missing = LISTENERS.iter().map(|w| w.name).filter(|n| !have.iter().any(|l| l.name == *n)).collect();
    drift
}

/// The MX routes that try other address families than `want`.
pub(super) fn routes_off(routes: &[MtaRoute], want: MtaIpStrategy) -> Vec<&str> {
    routes
        .iter()
        .filter_map(|r| match r {
            MtaRoute::Mx(mx) if mx.ip_lookup_strategy != want => Some(mx.name.as_str()),
            _ => None,
        })
        .collect()
}

pub(super) const WEBMAIL_PREFIX: &str = "/webmail";

/// The connection strategy Stalwart's outbound strategy names by default.
pub(super) const CONNECTION_STRATEGY: &str = "default";

/// How Stalwart sends: which address families its MX route tries, and the
/// source addresses of its connection strategy. With `ipv6`, IPv4 first, then
/// IPv6 from that address, whose PTR and AAAA records match the hostname.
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

/// Whether an Application is the webmail: the one served at [`WEBMAIL_PREFIX`].
pub(super) fn is_webmail(app: &Application) -> bool {
    serde_json::to_value(&app.url_prefix).ok().is_some_and(|p| p.get(WEBMAIL_PREFIX).is_some())
}

/// Whether the webmail is on, from the checked copy of the pinned release.
pub(super) fn webmail_current(app: &Application) -> bool {
    app.enable && app.resource_url == release::bulwark_resource()
}

/// Where Stalwart's own backup task writes, from `DataRetention`.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum OwnBackup {
    /// As `apply` leaves it.
    Off,
    /// Posthold's staging directory: set while `posthold backup` runs.
    Staging,
    /// Anywhere else.
    Other,
}

pub(super) fn own_backup(retention: &serde_json::Value) -> OwnBackup {
    let target = &retention["backupTarget"];
    match target["@type"].as_str() {
        Some("Disabled") => OwnBackup::Off,
        Some("FileSystem") if target["path"] == paths::STAGED_STALWART => OwnBackup::Staging,
        _ => OwnBackup::Other,
    }
}

pub(super) const POSTMASTER: &str = "postmaster";

/// Services Stalwart advertises (SRV records, autoconfig) that Posthold does not
/// serve: their listeners are removed and the firewall drops their ports.
pub(super) const UNSERVED: [ServiceProtocol; 2] = [ServiceProtocol::Pop3, ServiceProtocol::Managesieve];

/// A listener protocol as Stalwart names it, such as `smtp`.
pub(super) fn listener_protocol(p: NetworkListenerProtocol) -> String {
    serde_json::to_value(p).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default()
}

pub(super) fn service_name(p: ServiceProtocol) -> String {
    serde_json::to_value(p).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default()
}

/// Advertised services Posthold does not serve.
pub(super) fn unserved_services(s: &Stalwart) -> Result<Vec<String>> {
    let settings = s.singleton("SystemSettings", &["services"])?;
    Ok(UNSERVED.iter().map(|p| service_name(*p)).filter(|n| settings["services"].get(n).is_some()).collect())
}

/// A DKIM key: (selector, stage).
pub(super) type DkimKey = (String, DkimRotationStage);

/// Each hosted domain's DKIM keys.
pub(super) fn dkim_keys(cfg: &Config, s: &Stalwart) -> Result<Vec<(Fqdn, Vec<DkimKey>)>> {
    let domains = s.get::<Domain>("Domain")?;
    let keys = s.get::<DkimSignature>("DkimSignature")?;
    let mut out = Vec::new();
    for zone in &cfg.domains {
        let Some(domain) = domains.iter().find(|d| d.value.name == zone.as_str()) else { continue };
        let domain_id = json!(domain.id);
        let mut mine = Vec::new();
        for key in &keys {
            let (id, selector, stage) = match &key.value {
                DkimSignature::Dkim1Ed25519Sha256(k) | DkimSignature::Dkim1RsaSha256(k) => (&k.domain_id, &k.selector, k.stage),
                DkimSignature::Dkim2Ed25519Sha256(k) | DkimSignature::Dkim2RsaSha256(k) | DkimSignature::Dkim2MlDsa44(k) => {
                    (&k.domain_id, &k.selector, k.stage)
                }
            };
            if serde_json::to_value(id).ok() == Some(domain_id.clone()) {
                mine.push((selector.clone(), stage));
            }
        }
        out.push((zone.clone(), mine));
    }
    Ok(out)
}

/// `true` while some hosted domain has no active DKIM key: its mail goes out unsigned.
pub fn dkim_unsigned(cfg: &Config, s: &Stalwart) -> Result<bool> {
    Ok(dkim_keys(cfg, s)?.iter().any(|(_, keys)| !keys.iter().any(|(_, st)| *st == DkimRotationStage::Active)))
}

/// The records Stalwart publishes for a domain: its own default set without
/// CAA, which Posthold writes (see [`caa_records`]). `origin` is the zone
/// they go into when the domain is inside another hosted domain; Stalwart
/// otherwise uses the domain itself.
pub(super) fn wanted_dns(dns_server_id: registry::schema::prelude::Id, origin: Option<&Fqdn>) -> DnsManagement {
    let mut p = DnsManagementProperties { dns_server_id, origin: origin.map(|z| z.to_string()), ..Default::default() };
    p.publish_records.inner_mut().retain(|r| *r != DnsRecordType::Caa);
    DnsManagement::Automatic(p)
}

pub(super) fn same_dns(have: &DnsManagement, want: &DnsManagement) -> bool {
    match (have, want) {
        (DnsManagement::Automatic(h), DnsManagement::Automatic(w)) => {
            h.dns_server_id == w.dns_server_id
                && h.origin == w.origin
                && h.publish_records.len() == w.publish_records.len()
                && w.publish_records.iter().all(|r| h.publish_records.contains(r))
        }
        _ => false,
    }
}

/// The panel's OAuth client in Stalwart: public (PKCE, no secret), allowed
/// full access, and sending browsers back only to the panel.
pub(super) fn panel_client(cfg: &Config, s: &Stalwart) -> Result<()> {
    let existing = s.get::<OAuthClient>("OAuthClient")?.into_iter().find(|c| c.value.client_id == panel::CLIENT_ID);
    let Some(name) = panel::hostname(cfg) else {
        if let Some(c) = existing {
            s.destroy("OAuthClient", &c.id)?;
            println!("stalwart: panel sign-in removed; admin.{} is taken by a [[record]] or the hostname", cfg.primary());
        }
        return Ok(());
    };
    let want = panel_client_value(&name);
    match existing {
        None => {
            s.create("OAuthClient", &want)?;
            println!("stalwart: panel sign-in registered for https://{name}");
        }
        Some(c) if !same_panel_client(&c.value, &want) => {
            s.update(
                "OAuthClient",
                &c.id,
                // A public client: a secret would make Stalwart demand it.
                json!({ "description": want.description, "redirectUris": want.redirect_uris, "scopes": want.scopes, "grantTypes": want.grant_types, "secret": null }),
            )?;
            println!("stalwart: panel sign-in updated for https://{name}");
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

/// Stalwart's own certificate, for the hostname's domain: an ACME provider
/// (DNS-01 through Knot), and that domain on automatic certificates. Bootstrap
/// sets up both, but only when its account registration succeeds; this
/// repairs an install where it did not. Stalwart registers the account when
/// the provider is created, and orders as soon as the domain points at it.
pub(super) fn stalwart_certificate(cfg: &Config, s: &Stalwart) -> Result<()> {
    let host = &cfg.hostname;
    let Some(zone) = cfg.domains.iter().find(|d| host.is_in(d)) else { return Ok(()) };
    let domains = s.get::<Domain>("Domain")?;
    let Some(domain) = domains.iter().find(|d| d.value.name == zone.as_str()) else { return Ok(()) };
    if matches!(domain.value.certificate_management, CertificateManagement::Automatic(_)) {
        return Ok(());
    }

    // Ids only: the provider's account key stays in Stalwart.
    let resp = s.call(json!([["x:AcmeProvider/get", {"properties": ["directory"]}, "0"]]))?;
    let existing = resp[0]["list"][0]["id"].as_str().map(str::to_string);
    let provider_id = match existing {
        Some(id) => id,
        None => {
            let directory = acme::directory();
            let provider = AcmeProvider {
                challenge_type: AcmeChallengeType::Dns01,
                contact: registry::schema::prelude::Map::new(vec![format!("postmaster@{zone}")]),
                description: format!("Posthold: {}", acme::caa_issuer(&directory)),
                directory,
                ..Default::default()
            };
            // Stalwart fills these when it registers the account; sending them is refused.
            let mut provider = serde_json::to_value(&provider).map_err(|e| e.to_string())?;
            if let Some(m) = provider.as_object_mut() {
                for k in ["accountKey", "accountUri", "accountHashPrefix", "caaIdentities", "issuerDomainNames"] {
                    m.remove(k);
                }
            }
            match s.create("AcmeProvider", &provider) {
                Ok(id) => {
                    println!("stalwart: registered an ACME account for its own certificate");
                    id
                }
                Err(e) => {
                    // Not fatal: the rest of apply still runs, check reports it, and the next apply retries.
                    println!("stalwart: could not register an ACME account, so {host} has no certificate yet: {e}");
                    return Ok(());
                }
            }
        }
    };
    // The pin for the new account first, so the first order is not refused by CAA.
    caa(cfg)?;
    let acme_provider_id = stalwart::id(&provider_id)?;
    let automatic = CertificateManagement::Automatic(CertificateManagementProperties {
        acme_provider_id,
        subject_alternative_names: Default::default(),
    });
    s.update("Domain", &domain.id, json!({ "certificateManagement": automatic }))?;
    println!("stalwart: {zone}: certificates ordered automatically; {host}'s follows within minutes");
    Ok(())
}

/// Domains, webmail and listeners. Restarts Stalwart when listeners change:
/// a reload does not apply them.
pub fn stalwart(cfg: &Config) -> Result<()> {
    let s = Stalwart::local()?;
    s.wait_ready(60)?;

    // Domains: every one on automatic DNS through Knot.
    let servers = s.get::<DnsServer>("DnsServer")?;
    let dns_id = servers
        .iter()
        .find(|o| matches!(&o.value, DnsServer::Tsig(t) if t.key_name == "stalwart"))
        .map(|o| o.id.clone())
        .ok_or("stalwart: no TSIG DnsServer for Knot (bootstrap did not complete)")?;
    let dns_id_typed = stalwart::id(&dns_id)?;
    let domains = s.get::<Domain>("Domain")?;
    for want in &cfg.domains {
        let origin = cfg.zone_of(want).filter(|z| *z != want);
        let automatic = wanted_dns(dns_id_typed, origin);
        match domains.iter().find(|d| d.value.name == want.as_str()) {
            None => {
                let d = Domain { name: want.to_string(), dns_management: automatic, ..Default::default() };
                let id = s.create("Domain", &d)?;
                println!("stalwart: created domain {want} ({id})");
            }
            Some(d) if !same_dns(&d.value.dns_management, &automatic) => {
                s.update("Domain", &d.id, json!({ "dnsManagement": automatic }))?;
                match origin {
                    Some(zone) => println!("stalwart: {want}: DNS records published in the {zone} zone via Knot; CAA is Posthold's"),
                    None => println!("stalwart: {want}: DNS records published automatically via Knot; CAA is Posthold's"),
                }
            }
            Some(_) => {}
        }
    }

    stalwart_certificate(cfg, &s)?;
    panel_client(cfg, &s)?;

    // postmaster@ each domain: required by RFC 5321, and where DMARC, TLS-RPT
    // and CAA reports go. A list forwarding to admin_email. Stalwart 1.3.1 does
    // not rewrite the envelope sender (no SRS), so forwarded mail fails SPF at
    // the admin's mailbox and arrives only if its sender signed it with DKIM.
    let domains = s.get::<Domain>("Domain")?;
    let lists = s.get::<MailingList>("MailingList")?;
    for zone in &cfg.domains {
        let Some(domain) = domains.iter().find(|d| d.value.name == zone.as_str()) else { continue };
        let domain_id = stalwart::id(&domain.id)?;
        let want: registry::schema::prelude::Map<String> = registry::schema::prelude::Map::new(vec![cfg.admin_email.to_string()]);
        match lists.iter().find(|l| l.value.name == POSTMASTER && l.value.domain_id == domain_id) {
            None => {
                let list = MailingList { name: POSTMASTER.into(), domain_id, recipients: want, ..Default::default() };
                s.create("MailingList", &list)?;
                println!("stalwart: postmaster@{zone} forwards to {}", cfg.admin_email);
            }
            Some(l) if l.value.recipients != want => {
                s.update("MailingList", &l.id, json!({ "recipients": { cfg.admin_email.to_string(): true } }))?;
                println!("stalwart: postmaster@{zone} forwards to {}", cfg.admin_email);
            }
            Some(_) => {}
        }
    }

    // Stalwart's own backup target: set only while `posthold backup` runs.
    // Left set (a restored database has it), Stalwart's scheduled backup
    // would write copies of every mailbox that nobody uploads.
    let retention = s.singleton("DataRetention", &["backupTarget"])?;
    if own_backup(&retention) != OwnBackup::Off {
        s.update("DataRetention", "singleton", json!({ "backupTarget": { "@type": "Disabled" } }))?;
        println!("stalwart: own backup target disabled (Posthold's backup sets it while it runs)");
    }

    // Outbound mail: over IPv4 only unless posthold.toml sets `ipv6`, since
    // without it Posthold publishes no AAAA record and Gmail refuses IPv6 mail
    // from an address without them. Stalwart reads both at start.
    let (strategy, local_ips) = outbound(cfg);
    let mut restart = false;
    for route in s.get::<MtaRoute>("MtaRoute")? {
        if let MtaRoute::Mx(mx) = &route.value
            && mx.ip_lookup_strategy != strategy
        {
            s.update("MtaRoute", &route.id, json!({ "ipLookupStrategy": strategy }))?;
            match cfg.ipv6 {
                Some(_) => println!("stalwart: route {} delivers over IPv4, then IPv6", mx.name),
                None => println!("stalwart: route {} delivers over IPv4 only", mx.name),
            }
            restart = true;
        }
    }
    for c in s.get::<MtaConnectionStrategy>("MtaConnectionStrategy")? {
        if c.value.name == CONNECTION_STRATEGY && c.value.local_ips != local_ips {
            s.update("MtaConnectionStrategy", &c.id, json!({ "localIps": local_ips }))?;
            match cfg.ipv6 {
                Some(ip) => println!("stalwart: mail over IPv6 leaves from {ip}"),
                None => println!("stalwart: mail leaves from the addresses the system picks"),
            }
            restart = true;
        }
    }

    // Webmail: Bulwark Lite at the pinned version, from the checked copy.
    // Here rather than in `apply`, so `install` and `restore` get it too.
    let reload = install::webmail_bundle()?;
    let apps = s.get::<Application>("Application")?;
    let webmail = apps.iter().find(|a| is_webmail(&a.value));
    match webmail {
        None => {
            let app = Application {
                description: "Bulwark Webmail".into(),
                resource_url: release::bulwark_resource(),
                url_prefix: serde_json::from_value(json!({ WEBMAIL_PREFIX: true })).map_err(|e| e.to_string())?,
                ..Default::default()
            };
            s.create("Application", &app)?;
            s.action("UpdateApps")?;
            install::webmail_loaded()?;
            println!("stalwart: webmail installed at {WEBMAIL_PREFIX}");
        }
        Some(a) if !webmail_current(&a.value) => {
            s.update("Application", &a.id, json!({ "resourceUrl": release::bulwark_resource(), "enable": true }))?;
            s.action("UpdateApps")?;
            install::webmail_loaded()?;
            println!("stalwart: webmail updated");
        }
        // A new copy of the same file: Stalwart loads it again only when told.
        Some(_) if reload => {
            s.action("UpdateApps")?;
            install::webmail_loaded()?;
            println!("stalwart: webmail reloaded");
        }
        Some(_) => {}
    }

    // Advertised services: only those Posthold serves. Stalwart reads this
    // list at start, so a change needs the restart below.
    let unserved = unserved_services(&s)?;
    if !unserved.is_empty() {
        let patch: serde_json::Map<String, serde_json::Value> =
            unserved.iter().map(|n| (format!("services/{n}"), serde_json::Value::Null)).collect();
        s.update("SystemSettings", "singleton", serde_json::Value::Object(patch))?;
        println!("stalwart: stopped advertising {}", unserved.join(", "));
        restart = true;
    }

    // Listeners: exactly the five Posthold allows.
    for l in s.get::<NetworkListener>("NetworkListener")? {
        match LISTENERS.iter().find(|want| want.name == l.value.name) {
            None => {
                s.destroy("NetworkListener", &l.id)?;
                println!("stalwart: removed listener {} ({:?})", l.value.name, l.value.protocol);
                restart = true;
            }
            Some(want) => {
                if !listener_matches(want, &l.value) {
                    let addr: SocketAddr = want.bind.parse().expect("valid address");
                    s.update("NetworkListener", &l.id, listener_patch(want))?;
                    if l.value.protocol != want.protocol {
                        println!("stalwart: listener {} speaks {} again", l.value.name, listener_protocol(want.protocol));
                    }
                    // Bind or PROXY networks changed too, not only the protocol.
                    if !listener_matches(want, &NetworkListener { protocol: want.protocol, ..l.value.clone() }) {
                        match want.proxy_from {
                            Some(ip) => {
                                println!("stalwart: listener {} bound to {addr}, behind nginx (PROXY headers from {ip})", l.value.name)
                            }
                            None => println!("stalwart: listener {} bound to {addr}", l.value.name),
                        }
                    }
                    restart = true;
                }
            }
        }
    }
    if restart {
        system::systemctl(&["restart", units::STALWART])?;
        s.wait_ready(60)?;
        println!("stalwart: restarted to apply the changes above");
    }
    for (zone, owner) in stale_srv(cfg, &s)? {
        Knot.remove(&zone, &owner, "SRV")?;
        println!("knot: removed {owner} SRV, which Stalwart no longer advertises");
    }
    Ok(())
}

/// Stalwart's certificate for the hostname, as mail clients see it on IMAP:
/// trusted by this system's roots, and not near expiry. Stalwart orders and
/// renews it itself, so a missing one waits while the domain is not yet
/// delegated here, and fails after.
pub(super) fn check_stalwart_certificate(cfg: &Config, s: &Stalwart, r: &mut Report) {
    let host = &cfg.hostname;
    let why = match probe::tls_chain(STALWART_IMAPS, host.as_str()) {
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
                return;
            }
            Err(e) => e,
        },
        Ok((_, Err(e))) | Err(e) => e,
    };
    let no_provider = stalwart_acme(s).is_ok_and(|a| a.is_empty());
    let zone = cfg.zone_of(host).unwrap_or(host);
    let delegated = acme::delegated(cfg, host);
    if no_provider {
        r.check(
            false,
            "stalwart",
            format!("{host} has no trusted certificate ({why}): Stalwart has no ACME provider; `posthold apply` registers one"),
        )
        .help(
            format!("Mail on {host} has no trusted certificate"),
            "Mail clients warn or refuse to connect. Stalwart has no way to order one yet.",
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

/// Where Stalwart answers IMAP with implicit TLS; check reads its certificate here.
pub(super) const STALWART_IMAPS: &str = "127.0.0.1:993";

/// What `apply` sets in Stalwart outside the domains: listeners, the webmail
/// and Stalwart's own backup target. The outbound route is `check_outbound`'s. Changed in Stalwart's
/// web UI, they stay changed until `apply` runs.
pub(super) fn check_stalwart_settings(s: &Stalwart, r: &mut Report) -> Result<()> {
    let listeners: Vec<NetworkListener> = s.get::<NetworkListener>("NetworkListener")?.into_iter().map(|o| o.value).collect();
    let drift = listener_drift(&listeners);
    let names = LISTENERS.iter().map(|l| l.name).collect::<Vec<_>>().join(", ");
    let mut off = Vec::new();
    for (what, list) in [("extra", &drift.extra), ("rebound", &drift.changed)] {
        if !list.is_empty() {
            off.push(format!("{what}: {}", list.join(", ")));
        }
    }
    if !drift.missing.is_empty() {
        off.push(format!("missing: {}", drift.missing.join(", ")));
    }
    let added = r.check(
        drift.is_empty(),
        "stalwart",
        if drift.is_empty() {
            format!("listens only on {names}, as Posthold binds them")
        } else {
            format!("listeners differ ({})", off.join("; "))
        },
    );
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

    let apps = s.get::<Application>("Application")?;
    let line = match apps.iter().find(|a| is_webmail(&a.value)).map(|a| &a.value) {
        None => Err(format!("no webmail at {WEBMAIL_PREFIX}")),
        Some(a) if !a.enable => Err(format!("webmail at {WEBMAIL_PREFIX} is turned off")),
        Some(a) if !webmail_current(a) => Err(format!("webmail at {WEBMAIL_PREFIX} is not the pinned Bulwark release")),
        Some(_) if !install::webmail_bundle_matches() => {
            Err(format!("webmail bundle {} does not match the pinned SHA-256", release::BULWARK_FILE))
        }
        Some(_) if let Some((_, what)) = install::webmail_access().into_iter().next() => Err(format!("webmail: {what}")),
        Some(_) if std::path::Path::new(release::BULWARK_RELOAD).exists() => {
            Err(format!("webmail at {WEBMAIL_PREFIX}: a new copy is saved but Stalwart has not loaded it"))
        }
        Some(_) => Ok(format!("webmail at {WEBMAIL_PREFIX} is the pinned Bulwark release, checked")),
    };
    r.check(line.is_ok(), "stalwart", line.unwrap_or_else(|e| e))
        .help("The webmail is not as Posthold sets it", format!("Users may find no webmail at {WEBMAIL_PREFIX}, or an older one."))
        .fix(Fix::run("posthold apply"));

    let retention = s.singleton("DataRetention", &["backupTarget"])?;
    match own_backup(&retention) {
        OwnBackup::Off => {
            r.check(true, "stalwart", "own scheduled backup off");
        }
        OwnBackup::Staging if units::is_active(units::BACKUP_SERVICE) => {
            r.push(Level::Wait, "stalwart", "own backup target set while the nightly backup runs");
        }
        OwnBackup::Staging | OwnBackup::Other => {
            r.check(false, "stalwart", "own scheduled backup is on")
                .help(
                    "Stalwart's own backup is on",
                    "Its scheduled backup writes copies of every mailbox that nobody uploads, filling the disk. Posthold's backup sets it only while it runs.",
                )
                .fix(Fix::run("posthold apply"));
        }
    }
    Ok(())
}

/// How Stalwart sends: the route and source address `outbound` implies and,
/// with `ipv6`, that the address is on this host and its PTR names the
/// hostname. Gmail refuses IPv6 mail from an address without one.
pub(super) fn check_outbound(cfg: &Config, s: &Stalwart, r: &mut Report) -> Result<()> {
    let (strategy, local_ips) = outbound(cfg);
    let routes: Vec<MtaRoute> = s.get::<MtaRoute>("MtaRoute")?.into_iter().map(|o| o.value).collect();
    let route_ok = routes_off(&routes, strategy).is_empty();
    let strategies = s.get::<MtaConnectionStrategy>("MtaConnectionStrategy")?;
    let source_ok = strategies.iter().filter(|c| c.value.name == CONNECTION_STRATEGY).all(|c| c.value.local_ips == local_ips);
    let what = match cfg.ipv6 {
        Some(ip) => format!("mail goes out over IPv4, then IPv6 from {ip}"),
        None => "mail goes out over IPv4 only".to_string(),
    };
    r.check(route_ok && source_ok, "stalwart", format!("{what}{}", if route_ok && source_ok { "" } else { "; `posthold apply` sets it" }))
        .help(
            "Stalwart sends mail another way than posthold.toml says",
            "Mail sent over an address without matching DNS records is refused by Gmail and others.",
        )
        .fix(Fix::run("posthold apply"));
    let Some(ip) = cfg.ipv6 else { return Ok(()) };
    let host = &cfg.hostname;
    let on_host = std::net::UdpSocket::bind((ip.addr(), 0)).is_ok();
    let where_ = if on_host { "is on this host" } else { "is on no network interface here; correct ipv6 in posthold.toml" };
    r.check(on_host, "system", format!("{ip} {where_}"))
        .help(
            format!("{ip} is not on this server"),
            "posthold.toml sets it as the IPv6 address, but no network interface has it, so mail and DNS over IPv6 fail. Correct ipv6 in posthold.toml, or remove it, then run `posthold apply`.",
        );
    let fix = format!("Ask your hosting provider to set the reverse DNS of {ip} to {host}.");
    match dns::ptr(std::net::IpAddr::V6(ip.addr())) {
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
    Ok(())
}

/// Stalwart's settings, postmaster@, DKIM, outbound mail, its certificate,
/// and the blocklists.
pub(super) fn check(cfg: &Config, s: &Stalwart, r: &mut Report) -> Result<()> {
    // Type drift: properties the server sends that the pinned types do not know.
    for (object, unknown) in [
        ("Domain", s.get::<Domain>("Domain")?.into_iter().flat_map(|o| o.unknown).collect::<Vec<_>>()),
        ("DnsServer", s.get::<DnsServer>("DnsServer")?.into_iter().flat_map(|o| o.unknown).collect()),
        ("NetworkListener", s.get::<NetworkListener>("NetworkListener")?.into_iter().flat_map(|o| o.unknown).collect()),
        ("Application", s.get::<Application>("Application")?.into_iter().flat_map(|o| o.unknown).collect()),
        ("MtaRoute", s.get::<MtaRoute>("MtaRoute")?.into_iter().flat_map(|o| o.unknown).collect()),
        ("MtaConnectionStrategy", s.get::<MtaConnectionStrategy>("MtaConnectionStrategy")?.into_iter().flat_map(|o| o.unknown).collect()),
        ("DkimSignature", s.get::<DkimSignature>("DkimSignature")?.into_iter().flat_map(|o| o.unknown).collect()),
        ("MailingList", s.get::<MailingList>("MailingList")?.into_iter().flat_map(|o| o.unknown).collect()),
    ] {
        let mut u = unknown;
        u.sort();
        u.dedup();
        u.retain(|k| !["dnsZoneFile", "publicKey", "emailAddress"].contains(&k.as_str())); // computed, read-only
        let enterprise: Vec<String> = u.iter().filter(|k| ENTERPRISE_FIELDS.contains(&k.as_str())).cloned().collect();
        u.retain(|k| !ENTERPRISE_FIELDS.contains(&k.as_str()));
        if !enterprise.is_empty() {
            r.push(Level::Info, "types", format!("x:{object}: enterprise-only fields ignored: {}", enterprise.join(", ")));
        }
        r.check(
            u.is_empty(),
            "types",
            format!(
                "x:{object} matches the pinned registry crate {}",
                if u.is_empty() { String::new() } else { format!("(unknown: {})", u.join(", ")) }
            ),
        );
    }

    // postmaster@ each domain forwards to admin_email.
    let domains = s.get::<Domain>("Domain")?;
    let lists = s.get::<MailingList>("MailingList")?;
    for zone in &cfg.domains {
        let Some(domain) = domains.iter().find(|d| d.value.name == zone.as_str()) else { continue };
        let ok = lists.iter().any(|l| {
            l.value.name == POSTMASTER
                && stalwart::id_str(&l.value.domain_id) == domain.id
                && l.value.recipients.contains(&cfg.admin_email.to_string())
        });
        r.check(ok, "stalwart", format!("postmaster@{zone} forwards to {}", cfg.admin_email))
            .help(
                format!("postmaster@{zone} reaches no one"),
                format!("Reports about {zone}'s mail are sent there; they should reach {}.", cfg.admin_email),
            )
            .fix(Fix::run("posthold apply"));
    }

    // Advertised services match what is served.
    let unserved = unserved_services(s)?;
    r.check(
        unserved.is_empty(),
        "stalwart",
        format!(
            "advertises only services Posthold serves{}",
            if unserved.is_empty() { String::new() } else { format!(" (also: {})", unserved.join(", ")) }
        ),
    );
    check_stalwart_settings(s, r)?;

    // DKIM: until a key is active, outbound mail is unsigned. Stalwart activates
    // a key once it sees the key's DNS record through its resolver.
    for (zone, keys) in dkim_keys(cfg, s)? {
        let (mut active, mut pending) = (0, 0);
        for (selector, stage) in keys {
            match stage {
                DkimRotationStage::Active => {
                    active += 1;
                    r.check(true, "dkim", format!("{zone}: key {selector} active"));
                }
                DkimRotationStage::Pending => {
                    pending += 1;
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
        if active + pending == 0 {
            r.check(false, "dkim", format!("{zone} has no active or pending key"))
                .help(
                    format!("{zone} has no signing key"),
                    format!("Mail from {zone} goes out unsigned and is more likely to land in spam."),
                )
                .fix(Fix::run("posthold apply"));
        }
    }

    check_outbound(cfg, s, r)?;
    check_stalwart_certificate(cfg, s, r);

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

    fn id(s: &str) -> registry::schema::prelude::Id {
        crate::stalwart::id(s).unwrap()
    }

    #[test]
    fn unserved_service_names_match_stalwart() {
        // The names `x:SystemSettings` uses as keys of `services`.
        assert_eq!(UNSERVED.map(service_name), ["pop3".to_string(), "managesieve".to_string()]);
    }

    #[test]
    fn wanted_dns_leaves_caa_to_posthold() {
        let DnsManagement::Automatic(p) = wanted_dns(id("b"), None) else { panic!("not automatic") };
        assert!(!p.publish_records.contains(&DnsRecordType::Caa));
        assert!(p.publish_records.contains(&DnsRecordType::Mx));
        assert!(!knot::STALWART_TYPES.contains(&"CAA"));
    }

    #[test]
    fn same_dns_ignores_order_but_not_missing_records() {
        let want = wanted_dns(id("b"), None);
        let DnsManagement::Automatic(p) = &want else { unreachable!() };
        let mut reversed = p.clone();
        reversed.publish_records.inner_mut().reverse();
        assert!(same_dns(&DnsManagement::Automatic(reversed), &want));

        let mut no_mx = p.clone();
        no_mx.publish_records.inner_mut().retain(|r| *r != DnsRecordType::Mx);
        assert!(!same_dns(&DnsManagement::Automatic(no_mx), &want));

        let mut other_server = p.clone();
        other_server.dns_server_id = id("c");
        assert!(!same_dns(&DnsManagement::Automatic(other_server), &want));

        // A subdomain moving into its parent's zone, or out of it.
        let parent: Fqdn = "example.org".to_string().try_into().unwrap();
        assert!(!same_dns(&wanted_dns(id("b"), Some(&parent)), &want));
        assert!(!same_dns(&want, &wanted_dns(id("b"), Some(&parent))));
    }

    /// A listener as Stalwart would return it.
    fn listener(name: &str, protocol: NetworkListenerProtocol, bind: &str, proxy: Option<&str>) -> NetworkListener {
        NetworkListener {
            name: name.into(),
            protocol,
            bind: serde_json::from_value(json!({ bind: true })).unwrap(),
            override_proxy_trusted_networks: serde_json::from_value(proxy.map_or(json!({}), |ip| json!({ ip: true }))).unwrap(),
            ..Default::default()
        }
    }

    fn as_posthold_keeps() -> Vec<NetworkListener> {
        LISTENERS.iter().map(|l| listener(l.name, l.protocol, l.bind, l.proxy_from)).collect()
    }

    #[test]
    fn listeners_as_apply_leaves_them_have_no_drift() {
        let have = as_posthold_keeps();
        assert!(LISTENERS.iter().zip(&have).all(|(want, l)| listener_matches(want, l)));
        assert!(listener_drift(&have).is_empty());
    }

    #[test]
    fn listener_drift_names_extra_rebound_and_missing() {
        let mut have = as_posthold_keeps();
        have.retain(|l| l.name != "imaps");
        have.push(listener("pop3s", NetworkListenerProtocol::Pop3, "[::]:995", None));
        let smtp = have.iter_mut().find(|l| l.name == "smtp").unwrap();
        *smtp = listener("smtp", NetworkListenerProtocol::Smtp, "0.0.0.0:25", None);
        let https = have.iter_mut().find(|l| l.name == "https").unwrap();
        *https = listener("https", NetworkListenerProtocol::Http, paths::STALWART_HTTPS, None); // no PROXY networks
        let http = have.iter_mut().find(|l| l.name == "http").unwrap();
        http.protocol = NetworkListenerProtocol::Smtp;
        assert_eq!(
            listener_drift(&have),
            ListenerDrift {
                extra: vec!["pop3s".into()],
                changed: vec!["smtp".into(), "https".into(), "http".into()],
                missing: vec!["imaps"]
            }
        );
    }

    #[test]
    fn listener_patch_writes_the_protocol_it_compares() {
        let want = LISTENERS.iter().find(|l| l.name == "http").unwrap();
        assert_eq!(listener_patch(want)["protocol"], json!(listener_protocol(NetworkListenerProtocol::Http)));
        assert_eq!(listener_protocol(NetworkListenerProtocol::Smtp), "smtp");
        let mut have = listener(want.name, NetworkListenerProtocol::Smtp, want.bind, want.proxy_from);
        assert!(!listener_matches(want, &have));
        have.protocol = want.protocol;
        assert!(listener_matches(want, &have));
    }

    #[test]
    fn routes_off_names_only_mx_routes_with_another_strategy() {
        let mx = |name: &str, s: MtaIpStrategy| {
            MtaRoute::Mx(registry::schema::structs::MtaRouteMx { name: name.into(), ip_lookup_strategy: s, ..Default::default() })
        };
        let local: MtaRoute = serde_json::from_value(json!({ "@type": "Local", "name": "local" })).unwrap();
        let routes = [mx("mx", MtaIpStrategy::V4Only), mx("other", MtaIpStrategy::V6ThenV4), local];
        assert_eq!(routes_off(&routes, MtaIpStrategy::V4Only), ["other"]);
        assert!(routes_off(&routes[..1], MtaIpStrategy::V4Only).is_empty());
        assert_eq!(routes_off(&routes, MtaIpStrategy::V4ThenV6), ["mx", "other"]);
    }

    #[test]
    fn webmail_is_found_by_prefix_and_current_only_when_on_at_the_pin() {
        let app = |prefix: &str, url: &str, enable: bool| Application {
            url_prefix: serde_json::from_value(json!({ prefix: true })).unwrap(),
            resource_url: url.into(),
            enable,
            ..Default::default()
        };
        assert!(is_webmail(&app(WEBMAIL_PREFIX, "", false)));
        assert!(!is_webmail(&app("/other", &release::bulwark_resource(), true)));
        assert!(webmail_current(&app(WEBMAIL_PREFIX, &release::bulwark_resource(), true)));
        assert!(!webmail_current(&app(WEBMAIL_PREFIX, &release::bulwark_resource(), false)));
        // The download address itself is not current: Stalwart would fetch unchecked code.
        assert!(!webmail_current(&app(WEBMAIL_PREFIX, release::BULWARK_URL, true)));
        assert!(!webmail_current(&app(WEBMAIL_PREFIX, "https://example.org/old.zip", true)));
    }

    #[test]
    fn own_backup_tells_off_from_postholds_staging_and_anything_else() {
        assert_eq!(own_backup(&json!({ "backupTarget": { "@type": "Disabled" } })), OwnBackup::Off);
        let staging = json!({ "backupTarget": { "@type": "FileSystem", "path": paths::STAGED_STALWART } });
        assert_eq!(own_backup(&staging), OwnBackup::Staging);
        let elsewhere = json!({ "backupTarget": { "@type": "FileSystem", "path": "/var/backups" } });
        assert_eq!(own_backup(&elsewhere), OwnBackup::Other);
        assert_eq!(own_backup(&json!({ "backupTarget": { "@type": "S3" } })), OwnBackup::Other);
        assert_eq!(own_backup(&json!({})), OwnBackup::Other);
    }
}
