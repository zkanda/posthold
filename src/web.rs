//! Port 443: which program answers each hostname.
//!
//! [`routes`] is one pure function of `posthold.toml`. `apply` publishes A
//! records and orders certificates from it, `check` probes it, and
//! `posthold serve` dispatches connections with it, so the three cannot drift.

use crate::config::{Config, Fqdn};
use std::collections::BTreeMap;

/// The names Stalwart publishes under each hosted domain, as CNAMEs to the
/// server hostname. Connections for them go to Stalwart.
pub const STALWART_LABELS: [&str; 4] = ["autoconfig", "autodiscover", "mta-sts", "ua-auto-config"];

/// What answers one hostname on port 443.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    /// Passed through still encrypted to Stalwart, with a PROXY header.
    Stalwart,
    /// The website of this hosted domain, from `www/<domain>/`.
    Site(Fqdn),
    /// `www.<domain>`: a redirect to `https://<domain>/`.
    RedirectToApex(Fqdn),
    /// `admin.<primary domain>`: the Posthold panel. Its certificate is the
    /// primary domain's.
    Panel(Fqdn),
}

impl Route {
    /// The hosted domain whose certificate covers this name; `None` for Stalwart's.
    pub fn cert_domain(&self) -> Option<&Fqdn> {
        match self {
            Route::Stalwart => None,
            Route::Site(d) | Route::RedirectToApex(d) | Route::Panel(d) => Some(d),
        }
    }
}

/// One certificate `posthold serve` presents: every name it answers under one hosted domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertPlan {
    pub domain: Fqdn,
    pub names: Vec<Fqdn>,
}

/// Every hostname with its route. A name not listed, or no name at all, goes to Stalwart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Routes(BTreeMap<Fqdn, Route>);

static STALWART: Route = Route::Stalwart;

/// The panel's label under the primary domain.
pub const PANEL_LABEL: &str = "admin";

/// The routes `posthold.toml` implies. Each hosted domain gets a website, and
/// `www.` redirects to it. Stalwart's names win over a website of the same
/// name: a domain that is also the server hostname has no website. The panel
/// is `admin.<primary domain>`, unless that name is already taken, by a route
/// or by a `[[record]]`.
pub fn routes(cfg: &Config) -> Routes {
    let mut m = BTreeMap::new();
    for d in &cfg.domains {
        m.insert(d.clone(), Route::Site(d.clone()));
    }
    m.insert(cfg.hostname.clone(), Route::Stalwart);
    for d in &cfg.domains {
        for label in STALWART_LABELS {
            m.insert(d.child(label), Route::Stalwart);
        }
    }
    for d in &cfg.domains {
        let www = d.child("www");
        if m.get(d) == Some(&Route::Site(d.clone())) && !m.contains_key(&www) {
            m.insert(www, Route::RedirectToApex(d.clone()));
        }
    }
    let panel = cfg.primary().child(PANEL_LABEL);
    if !cfg.records.iter().any(|r| r.name.as_str() == panel.as_str()) {
        m.entry(panel).or_insert_with(|| Route::Panel(cfg.primary().clone()));
    }
    Routes(m)
}

impl Routes {
    /// The route for a TLS server name as the client sent it.
    pub fn route(&self, sni: Option<&str>) -> &Route {
        sni.and_then(|s| Fqdn::try_from(s.to_string()).ok()).and_then(|n| self.0.get(&n)).unwrap_or(&STALWART)
    }

    /// Whether `name` is one this server answers, by any route.
    pub fn knows(&self, name: &str) -> bool {
        Fqdn::try_from(name.to_string()).is_ok_and(|n| self.0.contains_key(&n))
    }

    /// Every name and its route, in name order.
    pub fn iter(&self) -> impl Iterator<Item = (&Fqdn, &Route)> {
        self.0.iter()
    }

    /// The names `posthold serve` answers itself: each needs an A record and a certificate.
    pub fn daemon_names(&self) -> impl Iterator<Item = &Fqdn> {
        self.0.iter().filter(|(_, r)| **r != Route::Stalwart).map(|(n, _)| n)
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
        let mut c: Config = toml::from_str(include_str!("../posthold.example.toml")).unwrap();
        c.hostname = name(hostname);
        c.domains = domains.iter().map(|d| name(d)).collect();
        c
    }

    fn name(s: &str) -> Fqdn {
        Fqdn::try_from(s.to_string()).unwrap()
    }

    #[test]
    fn sites_redirects_and_stalwart() {
        let r = routes(&cfg("mail.example.org", &["example.org", "example.net"]));
        assert_eq!(r.route(Some("example.org")), &Route::Site(name("example.org")));
        assert_eq!(r.route(Some("WWW.Example.Net.")), &Route::RedirectToApex(name("example.net")));
        for stalwart in [
            Some("mail.example.org"),
            Some("mta-sts.example.net"),
            Some("autoconfig.example.org"),
            Some("unknown.example.org"),
            Some("not a name"),
            None,
        ] {
            assert_eq!(r.route(stalwart), &Route::Stalwart, "{stalwart:?}");
        }
        assert_eq!(r.route(Some("admin.example.org")), &Route::Panel(name("example.org")));
        assert_eq!(r.route(Some("admin.example.net")), &Route::Stalwart);
        assert_eq!(r.panel(), Some(&name("admin.example.org")));
        let names: Vec<String> = r.daemon_names().map(|n| n.to_string()).collect();
        assert_eq!(names, ["admin.example.org", "example.net", "example.org", "www.example.net", "www.example.org"]);
        let certs = r.certs();
        assert_eq!(certs.len(), 2);
        assert_eq!(certs[1].domain, name("example.org"));
        assert_eq!(certs[1].names, [name("admin.example.org"), name("example.org"), name("www.example.org")]);
        assert!(r.knows("mail.example.org") && r.knows("www.example.org") && !r.knows("other.example.org"));
    }

    #[test]
    fn stalwart_names_win() {
        // The hostname is a hosted domain's apex: that domain has no website, and no www redirect to one.
        let r = routes(&cfg("example.org", &["example.org"]));
        assert_eq!(r.route(Some("example.org")), &Route::Stalwart);
        assert_eq!(r.route(Some("www.example.org")), &Route::Stalwart);
        // The panel still gets its own certificate, under the primary domain.
        assert_eq!(r.certs()[0].names, [name("admin.example.org")]);
        // A server named admin.<primary> keeps its name: no panel.
        let r = routes(&cfg("admin.example.org", &["example.org"]));
        assert_eq!(r.route(Some("admin.example.org")), &Route::Stalwart);
        assert_eq!(r.panel(), None);
        // A custom record at admin.<primary> keeps it too: the config stays valid.
        let mut c = cfg("mail.example.org", &["example.org"]);
        c.records = toml::from_str::<crate::config::Config>(&format!(
            "{}\n[[record]]\nname = \"Admin.example.org\"\ntype = \"CNAME\"\nvalue = \"x.example.net\"\n",
            include_str!("../posthold.example.toml")
        ))
        .unwrap()
        .records;
        let r = routes(&c);
        assert_eq!(r.panel(), None);
        assert_eq!(r.route(Some("admin.example.org")), &Route::Stalwart);
        assert!(crate::records::validate(&c).is_ok());
        // The hostname is www.<domain>: the apex keeps its website, www stays Stalwart's.
        let r = routes(&cfg("www.example.org", &["example.org"]));
        assert_eq!(r.route(Some("example.org")), &Route::Site(name("example.org")));
        assert_eq!(r.route(Some("www.example.org")), &Route::Stalwart);
        assert_eq!(r.certs()[0].names, [name("admin.example.org"), name("example.org")]);
    }
}
