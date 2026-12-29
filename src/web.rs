//! Port 443: which program answers each hostname.
//!
//! [`routes`] is one pure function of `posthold.toml`. `apply` publishes A
//! records, orders certificates and renders `nginx.conf` from it, and
//! `check` probes it, so they cannot drift.

use crate::config::{Config, Fqdn, HostLabel};
use std::collections::BTreeMap;

/// What answers one hostname on port 443.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    /// Passed through by nginx's `stream`, still encrypted, to Stalwart, with a PROXY header.
    Stalwart,
    /// The website of this hosted domain, from `www/<domain>/`.
    Site(Fqdn),
    /// `www.<domain>`: a redirect to `https://<domain>/`.
    RedirectToApex(Fqdn),
    /// `admin.<primary domain>`: the Posthold panel. Its certificate is the
    /// primary domain's.
    Panel(Fqdn),
    /// A name an A, AAAA or CNAME `[[record]]` points at this server, such as the name
    /// a server had before a move, with the hosted domain that covers it.
    /// Webmail and discovery are redirected to the hostname; nothing else
    /// reaches Stalwart, which would block devices that still ask for what
    /// the old server had.
    OldName(Fqdn),
}

impl Route {
    /// The hosted domain whose certificate covers this name; `None` for Stalwart's.
    pub fn cert_domain(&self) -> Option<&Fqdn> {
        match self {
            Route::Stalwart => None,
            Route::Site(d) | Route::RedirectToApex(d) | Route::Panel(d) | Route::OldName(d) => Some(d),
        }
    }
}

/// One certificate nginx presents: every name it answers under one hosted domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertPlan {
    pub domain: Fqdn,
    pub names: Vec<Fqdn>,
}

/// Every hostname with its route. No name at all goes to Stalwart, for mail
/// clients that send none. A name not listed is refused: devices ask an old
/// server's names for paths Stalwart blocks an address for, and a name can
/// lead here before `apply` knows it, after it is gone, or from another's DNS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Routes(BTreeMap<Fqdn, Route>);

static STALWART: Route = Route::Stalwart;

/// The routes `posthold.toml` implies. Each hosted domain gets a website, and
/// `www.` redirects to it. Stalwart's names win over a website of the same
/// name: a domain that is also the server hostname has no website. The panel
/// is `admin.<primary domain>`, unless that name is already taken, by a route
/// or by a `[[record]]`.
pub fn routes(cfg: &Config) -> &Routes {
    &cfg.desired().routes
}

pub(crate) fn compile(cfg: &crate::config::ConfigFile, primary: &Fqdn) -> Routes {
    let mut m = BTreeMap::new();
    for d in &cfg.domains {
        m.insert(d.clone(), Route::Site(d.clone()));
    }
    m.insert(cfg.hostname.clone(), Route::Stalwart);
    for d in &cfg.domains {
        for label in HostLabel::MAIL {
            m.insert(d.child(label), Route::Stalwart);
        }
    }
    for d in &cfg.domains {
        let www = d.child(HostLabel::WWW);
        if m.get(d) == Some(&Route::Site(d.clone())) && !m.contains_key(&www) {
            m.insert(www, Route::RedirectToApex(d.clone()));
        }
    }
    let panel = primary.child(HostLabel::PANEL);
    if !cfg.records.iter().any(|r| r.name.as_str() == panel.as_str()) {
        m.entry(panel).or_insert_with(|| Route::Panel(primary.clone()));
    }
    for r in cfg.records.iter().filter(|r| r.points_at(cfg)) {
        // A wildcard is no single name; what it covers is refused.
        let Ok(name) = Fqdn::try_from(r.name.to_string()) else { continue };
        let covering = cfg.domains.iter().filter(|d| name.is_in(d)).max_by_key(|d| d.as_str().len());
        if let Some(domain) = covering {
            m.entry(name).or_insert_with(|| Route::OldName(domain.clone()));
        }
    }
    Routes(m)
}

impl Routes {
    /// The route for a TLS server name as the client sent it; `None` refuses it.
    pub fn route(&self, sni: Option<&str>) -> Option<&Route> {
        match sni {
            None => Some(&STALWART),
            Some(name) => self.0.get(&Fqdn::try_from(name.to_string()).ok()?),
        }
    }

    /// Every name and its route, in name order.
    pub fn iter(&self) -> impl Iterator<Item = (&Fqdn, &Route)> {
        self.0.iter()
    }

    /// The names nginx answers itself whose address records Posthold
    /// publishes. An old name has its own `[[record]]`.
    pub fn published_names(&self) -> impl Iterator<Item = &Fqdn> {
        self.0.iter().filter(|(_, r)| !matches!(r, Route::Stalwart | Route::OldName(_))).map(|(n, _)| n)
    }

    /// The panel's hostname, if it has one.
    pub fn panel(&self) -> Option<&Fqdn> {
        self.0.iter().find(|(_, r)| matches!(r, Route::Panel(_))).map(|(n, _)| n)
    }

    /// One certificate per hosted domain that has a website, or the panel.
    pub fn certs(&self) -> Vec<CertPlan> {
        let mut by_domain: BTreeMap<Fqdn, Vec<Fqdn>> = BTreeMap::new();
        for (name, route) in &self.0 {
            if let Some(d) = route.cert_domain() {
                by_domain.entry(d.clone()).or_default().push(name.clone());
            }
        }
        by_domain.into_iter().map(|(domain, names)| CertPlan { domain, names }).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::{Route, routes};
    use crate::config::{Config, Fqdn};

    fn cfg(hostname: &str, domains: &[&str]) -> Config {
        Config::hosting(hostname, domains)
    }

    fn name(s: &str) -> Fqdn {
        Fqdn::try_from(s.to_string()).unwrap()
    }

    #[test]
    fn sites_redirects_and_stalwart() {
        let c = cfg("mail.example.org", &["example.org", "example.net"]);
        let r = routes(&c);
        assert_eq!(r.route(Some("example.org")), Some(&Route::Site(name("example.org"))));
        assert_eq!(r.route(Some("WWW.Example.Net.")), Some(&Route::RedirectToApex(name("example.net"))));
        for stalwart in [Some("mail.example.org"), Some("mta-sts.example.net"), Some("autoconfig.example.org"), None] {
            assert_eq!(r.route(stalwart), Some(&Route::Stalwart), "{stalwart:?}");
        }
        assert_eq!(r.route(Some("admin.example.org")), Some(&Route::Panel(name("example.org"))));
        for refused in ["admin.example.net", "unknown.example.org", "not a name", "box.elsewhere.test"] {
            assert_eq!(r.route(Some(refused)), None, "{refused}");
        }
        assert_eq!(r.panel(), Some(&name("admin.example.org")));
        let names: Vec<String> = r.published_names().map(|n| n.to_string()).collect();
        assert_eq!(names, ["admin.example.org", "example.net", "example.org", "www.example.net", "www.example.org"]);
        let certs = r.certs();
        assert_eq!(certs.len(), 2);
        assert_eq!(certs[1].domain, name("example.org"));
        assert_eq!(certs[1].names, [name("admin.example.org"), name("example.org"), name("www.example.org")]);
    }

    #[test]
    fn names_a_record_points_here() {
        let c = cfg("mail.example.org", &["example.org", "sub.example.org"]).with(|f| {
            let here = f.ipv4;
            let alias = |name: &str, to: &str| toml::from_str(&format!("name = \"{name}\"\ntype = \"CNAME\"\nvalue = \"{to}\"")).unwrap();
            let add = |name: &str, ip: String| toml::from_str(&format!("name = \"{name}\"\ntype = \"A\"\nvalue = \"{ip}\"")).unwrap();
            f.records = vec![
                add("box.example.org", here.to_string()),
                add("box.sub.example.org", here.to_string()),
                add("home.example.org", "203.0.113.24".into()),
                add("*.example.org", here.to_string()),
                alias("alias.example.org", "mail.example.org"),
                alias("second.example.org", "box.example.org"),
                alias("apex.example.org", "example.org"),
                alias("away.example.org", "home.example.org"),
                alias("loop.example.org", "loop.example.org"),
            ];
        });
        let r = routes(&c);
        assert_eq!(r.route(Some("box.example.org")), Some(&Route::OldName(name("example.org"))));
        assert_eq!(r.route(Some("box.sub.example.org")), Some(&Route::OldName(name("sub.example.org"))));
        assert_eq!(r.route(Some("alias.example.org")), Some(&Route::OldName(name("example.org"))));
        assert_eq!(r.route(Some("second.example.org")), Some(&Route::OldName(name("example.org"))));
        assert_eq!(r.route(Some("apex.example.org")), Some(&Route::OldName(name("example.org"))));
        for refused in ["away.example.org", "loop.example.org", "home.example.org"] {
            assert_eq!(r.route(Some(refused)), None, "{refused}");
        }
        assert_eq!(r.route(Some("other.example.org")), None);
        // On the domain's certificate, but its address is the record's to publish.
        assert!(r.certs().iter().any(|p| p.names.contains(&name("box.example.org"))));
        assert!(!r.published_names().any(|n| n.as_str().starts_with("box.")));
        assert!(crate::records::validate(&c).is_ok());
    }

    #[test]
    fn stalwart_names_win() {
        // The hostname is a hosted domain's apex: that domain has no website, and no www redirect to one.
        let c = cfg("example.org", &["example.org"]);
        let r = routes(&c);
        assert_eq!(r.route(Some("example.org")), Some(&Route::Stalwart));
        assert_eq!(r.route(Some("www.example.org")), None);
        // The panel still gets its own certificate, under the primary domain.
        assert_eq!(r.certs()[0].names, [name("admin.example.org")]);
        // A server named admin.<primary> keeps its name: no panel.
        let c = cfg("admin.example.org", &["example.org"]);
        let r = routes(&c);
        assert_eq!(r.route(Some("admin.example.org")), Some(&Route::Stalwart));
        assert_eq!(r.panel(), None);
        // A custom record at admin.<primary> keeps it too: the config stays valid.
        let c = cfg("mail.example.org", &["example.org"]);
        let c = c
            .with(|f| f.records.push(toml::from_str("name = \"Admin.example.org\"\ntype = \"CNAME\"\nvalue = \"x.example.net\"").unwrap()));
        let r = routes(&c);
        assert_eq!(r.panel(), None);
        assert_eq!(r.route(Some("admin.example.org")), None);
        assert!(crate::records::validate(&c).is_ok());
        // The hostname is www.<domain>: the apex keeps its website, www stays Stalwart's.
        let c = cfg("www.example.org", &["example.org"]);
        let r = routes(&c);
        assert_eq!(r.route(Some("example.org")), Some(&Route::Site(name("example.org"))));
        assert_eq!(r.route(Some("www.example.org")), Some(&Route::Stalwart));
        assert_eq!(r.certs()[0].names, [name("admin.example.org"), name("example.org")]);
    }
}
