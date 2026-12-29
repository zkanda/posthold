//! The Websites page: per hosted domain, what its site serves, its
//! certificate and the names it answers, and who answers each name on port
//! 443. The panel reads all of it itself: `posthold.toml`, the site folders and
//! the certificates are in its read-only view. Why a certificate is missing
//! comes from the latest check, which knows whether the domain is delegated.
//! "Retry certificate now" queues [`Request::Renew`]; "Add domain" queues
//! [`Request::AddDomain`], asking [`Request::refused`] first, as the DNS page does.

use super::{Panel, ago, message, render, wait_for};
use crate::{
    acme::{self, CertInfo},
    config::{Config, Delegation, Fqdn},
    findings::{Finding, Level},
    panel::{self, Outcome, Request},
    paths,
    web::{self, CertPlan, Route},
};
use askama::Template;
use axum::{
    Form,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
};
use serde::Deserialize;
use std::{path::Path, sync::Arc};

#[derive(Template)]
#[template(path = "panel/websites.html")]
struct WebsitesPage {
    user: String,
    csrf: String,
    running: Option<&'static str>,
    /// Why "Retry certificate now" was refused.
    refused: Option<String>,
    /// The latest certificate retry or added domain.
    last: Option<Last>,
    sites: Vec<SiteCard>,
    routes: Vec<RouteRow>,
    /// Why "Add domain" was refused.
    error: Option<String>,
    /// The add form's domain as typed, kept when refused.
    domain: String,
}

struct Last {
    ok: bool,
    text: String,
}

struct SiteCard {
    domain: Fqdn,
    /// An `index.html` is in the folder; else the placeholder shows.
    uploaded: bool,
    cert: CertState,
    /// The other names under this certificate, with what they do.
    also: Vec<(Fqdn, &'static str)>,
    folder: String,
    upload: String,
    /// What to set at the registrar, while the latest check says resolvers
    /// don't see this server as the domain's nameserver yet.
    registrar: Option<Delegation>,
}

/// A certificate in words: `ok`, `wait` or `fail`, a title and a detail.
#[derive(Debug, PartialEq, Eq)]
struct CertState {
    class: &'static str,
    title: String,
    detail: String,
    /// Offer "Retry certificate now".
    retry: bool,
}

struct RouteRow {
    name: Fqdn,
    goes_to: String,
    cert_from: &'static str,
}

/// The certificate of `plan` as nginx presents it: the stored one, or a
/// self-signed one until there is one. `finding` is the latest check's line
/// about it, which says why one is missing.
fn cert_state(plan: &CertPlan, stored: Result<Option<CertInfo>, String>, finding: Option<&Finding>, now: i64) -> CertState {
    use crate::acme::CertificateState;
    let state = stored.as_ref().ok().and_then(Option::as_ref).map(|info| info.state(plan, now));
    let missing: Vec<&str> = match &stored {
        Ok(Some(info)) => plan.names.iter().map(|n| n.as_str()).filter(|n| !info.names.contains(*n)).collect(),
        _ => Vec::new(),
    };
    let fail = |title: String, detail: String| CertState { class: "fail", title, detail, retry: true };
    match stored {
        Err(e) => fail("The certificate can't be read".into(), e),
        Ok(Some(_)) if state == Some(CertificateState::WrongNames) => {
            fail(format!("Misses {}", missing.join(", ")), "Visitors to a missing name see a warning. Ordering a new one adds it.".into())
        }
        Ok(Some(_)) if state == Some(CertificateState::Expired) => {
            fail("Expired".into(), "Renewing has failed; visitors see a warning. `journalctl -u posthold-renew` says why.".into())
        }
        Ok(Some(info)) if state == Some(CertificateState::Overdue) => fail(
            format!("{} days left, not renewing", info.days_left(now)),
            "Renewing has failed for weeks. `journalctl -u posthold-renew` says why.".into(),
        ),
        Ok(Some(info)) => {
            let renew = (info.renew_after() - now) / 86_400;
            let detail = if renew > 0 { format!("Renews by itself in {renew} days.") } else { "Renewing now, by the hourly run.".into() };
            CertState {
                class: "ok",
                title: format!("{}, {} days left", or_unknown(&info.issuer), info.days_left(now)),
                detail,
                retry: false,
            }
        }
        Ok(None) => {
            let (class, why) = match finding.and_then(|f| f.help.as_ref().map(|h| (f.level, h))) {
                Some((Level::Wait, h)) => ("wait", format!("{}. {}", h.title, h.detail)),
                Some((_, h)) => ("fail", format!("{}. {}", h.title, h.detail)),
                None => ("wait", "Let's Encrypt is tried every hour; visitors see a warning until then.".into()),
            };
            CertState { class, title: "Self-signed for now".into(), detail: why, retry: true }
        }
    }
}

fn or_unknown(issuer: &str) -> &str {
    if issuer.is_empty() { "Unknown issuer" } else { issuer }
}

/// The latest check's line about `domain`'s certificate, if it was not `ok`.
fn finding<'a>(saved: Option<&'a panel::Status>, domain: &Fqdn) -> Option<&'a Finding> {
    saved?.report.findings.iter().find(|f| f.certificate.as_ref() == Some(domain) && f.level != Level::Ok)
}

fn last(outcomes: &[Outcome], cfg: &Config, now: u64) -> Option<Last> {
    let o = outcomes.iter().find(|o| matches!(o.request, Request::Renew | Request::AddDomain { .. }))?;
    let when = ago(now.saturating_sub(o.at));
    Some(match (&o.request, &o.error) {
        (Request::AddDomain { domain }, None) => {
            let next = match cfg.zone_of(domain) {
                Some(zone) if zone == domain => " Next, at its registrar: the nameservers on its card below.".to_string(),
                Some(zone) => format!(" It is served from {zone}'s zone, so there is nothing to change at a registrar."),
                None => String::new(),
            };
            Last { ok: true, text: format!("Added {domain}, {when}.{next}") }
        }
        (Request::AddDomain { domain }, Some(e)) if o.applied.is_some() => Last { ok: false, text: format!("Saved {domain}, {when}. {e}") },
        (Request::AddDomain { domain }, Some(e)) => Last { ok: false, text: format!("Could not add {domain}, {when}: {e}") },
        (_, None) => Last { ok: true, text: format!("Certificates checked and ordered where due, {when}.") },
        (_, Some(e)) => Last { ok: false, text: format!("Ordering certificates failed, {when}: {e}") },
    })
}

/// The registrar's part for `domain`: for a zone of its own whose certificate
/// waits, which the latest check says is for its nameservers (or there is no
/// check yet).
fn registrar(cfg: &Config, domain: &Fqdn, cert: &CertState) -> Option<Delegation> {
    (cfg.zone_of(domain) == Some(domain) && cert.class == "wait").then(|| cfg.delegation(domain))
}

impl WebsitesPage {
    #[allow(clippy::too_many_arguments)]
    fn new(
        user: String,
        csrf: String,
        cfg: &Config,
        www: &Path,
        read: impl Fn(&Fqdn) -> Result<Option<CertInfo>, String>,
        running: Option<Request>,
        outcomes: &[Outcome],
        saved: Option<&panel::Status>,
        now: u64,
    ) -> WebsitesPage {
        let routes = web::routes(cfg);
        let sites = routes
            .certs()
            .into_iter()
            .filter(|plan| routes.route(Some(plan.domain.as_str())) == Some(&Route::Site(plan.domain.clone())))
            .map(|plan| {
                let folder = www.join(plan.domain.as_str());
                let also = plan
                    .names
                    .iter()
                    .filter(|n| **n != plan.domain)
                    .map(|n| {
                        let what = match routes.route(Some(n.as_str())) {
                            Some(Route::RedirectToApex(_)) => "Redirects here",
                            Some(Route::Panel(_)) => "This panel",
                            _ => "Website",
                        };
                        (n.clone(), what)
                    })
                    .collect();
                let cert = cert_state(&plan, read(&plan.domain), finding(saved, &plan.domain), now as i64);
                SiteCard {
                    uploaded: folder.join("index.html").is_file(),
                    registrar: registrar(cfg, &plan.domain, &cert),
                    cert,
                    also,
                    // Root-owned and readable by all: nginx's workers run as www-data,
                    // so `-a`'s owners and modes could hide them. `-L` copies what a link
                    // points to: nginx serves no symlinks.
                    upload: format!("rsync -rLv --chown=root:root --chmod=D755,F644 ./ root@{}:{}/", cfg.hostname, folder.display()),
                    folder: format!("{}/", folder.display()),
                    domain: plan.domain,
                }
            })
            .collect();
        let rows = routes
            .iter()
            .filter(|(name, route)| **route != Route::Stalwart || **name == cfg.hostname)
            .map(|(name, route)| {
                let (goes_to, cert_from) = match route {
                    Route::Stalwart => ("Stalwart: webmail, its admin, mail clients' setup".to_string(), "Stalwart"),
                    Route::Site(d) => (format!("The website in {}/{d}/", www.display()), "Posthold"),
                    Route::RedirectToApex(d) => (format!("308 to https://{d}/"), "Posthold"),
                    Route::Panel(_) => ("This panel".to_string(), "Posthold"),
                    Route::OldName(_) => (format!("An old name: webmail moves to {}", cfg.hostname), "Posthold"),
                };
                RouteRow { name: name.clone(), goes_to, cert_from }
            })
            .collect();
        WebsitesPage {
            user,
            csrf,
            running: running.as_ref().map(Request::doing),
            refused: None,
            last: last(outcomes, cfg, now),
            sites,
            routes: rows,
            error: None,
            domain: String::new(),
        }
    }
}

pub(super) async fn page(State(p): State<Arc<Panel>>, headers: HeaderMap) -> Response {
    let Some((session, cookie)) = p.session(&headers) else { return Redirect::to("/signin").into_response() };
    match load(&p, session.user, p.csrf(&cookie)) {
        Ok(page) => render(page),
        Err(r) => r,
    }
}

fn load(p: &Panel, user: String, csrf: String) -> Result<WebsitesPage, Response> {
    let cfg = Config::load().map_err(|e| {
        eprintln!("posthold panel: {e}");
        message(StatusCode::INTERNAL_SERVER_ERROR, "posthold.toml unreadable", "See `journalctl -u posthold-panel`.")
    })?;
    let saved = panel::load_status();
    Ok(WebsitesPage::new(
        user,
        csrf,
        &cfg,
        Path::new(paths::WWW_DIR),
        acme::read,
        panel::running(&p.queue),
        &panel::load_outcomes(),
        saved.as_ref(),
        panel::now(),
    ))
}

#[derive(Deserialize)]
pub(super) struct Csrf {
    csrf: String,
}

pub(super) async fn renew(State(p): State<Arc<Panel>>, headers: HeaderMap, Form(form): Form<Csrf>) -> Response {
    let Some(session) = p.post_session(&headers, &form.csrf) else { return p.refused(&headers) };
    if let Some(why) = wait_for(panel::running(&p.queue).as_ref()) {
        let csrf = p.session(&headers).map(|(_, cookie)| p.csrf(&cookie)).unwrap_or_default();
        return match load(&p, session.user, csrf) {
            Ok(mut page) => {
                page.refused = Some(format!("Not retried: {why}"));
                (StatusCode::CONFLICT, render(page)).into_response()
            }
            Err(r) => r,
        };
    }
    if let Err(e) = panel::enqueue(&p.queue, &session.user, Request::Renew) {
        eprintln!("posthold panel: cannot queue a renewal: {e}");
        return message(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Not retried",
            "The request could not be queued; see `journalctl -u posthold-panel`.",
        );
    }
    eprintln!("posthold panel: {} asked to order certificates", session.user);
    Redirect::to("/websites").into_response()
}

#[derive(Deserialize)]
pub(super) struct AddForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    domain: String,
}

/// The domain the form names, parsed as `domains` in posthold.toml parses it.
/// A pasted address (`https://example.net/`) counts as its name.
fn domain(typed: &str) -> Result<Fqdn, String> {
    let name = typed.trim();
    let name = name.strip_prefix("https://").or_else(|| name.strip_prefix("http://")).unwrap_or(name);
    let name = name.trim_end_matches('/');
    if name.is_empty() {
        return Err("Enter a domain, such as example.net.".into());
    }
    Fqdn::try_from(name.to_string()).map_err(|_| format!("{name} is not a domain name, such as example.net."))
}

pub(super) async fn add(State(p): State<Arc<Panel>>, headers: HeaderMap, Form(form): Form<AddForm>) -> Response {
    let Some(session) = p.post_session(&headers, &form.csrf) else { return p.refused(&headers) };
    let cfg = match Config::load() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("posthold panel: {e}");
            return message(StatusCode::INTERNAL_SERVER_ERROR, "posthold.toml unreadable", "See `journalctl -u posthold-panel`.");
        }
    };
    let request = domain(&form.domain).map(|domain| Request::AddDomain { domain });
    let refused = match &request {
        Ok(r) => wait_for(panel::running(&p.queue).as_ref()).or_else(|| r.refused(&cfg)),
        Err(e) => Some(e.clone()),
    };
    match (refused, request) {
        (None, Ok(request)) => {
            let what = match &request {
                Request::AddDomain { domain } => domain.to_string(),
                _ => String::new(),
            };
            if let Err(e) = panel::enqueue(&p.queue, &session.user, request) {
                eprintln!("posthold panel: cannot queue a change: {e}");
                return message(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Not added",
                    "The request could not be queued; see `journalctl -u posthold-panel`.",
                );
            }
            eprintln!("posthold panel: {} asked to add the domain {what}", session.user);
            Redirect::to("/websites").into_response()
        }
        (error, _) => {
            let csrf = p.session(&headers).map(|(_, cookie)| p.csrf(&cookie)).unwrap_or_default();
            match load(&p, session.user, csrf) {
                Ok(mut page) => {
                    page.error = error;
                    page.domain = form.domain;
                    (StatusCode::UNPROCESSABLE_ENTITY, render(page)).into_response()
                }
                Err(r) => r,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::findings::Report;

    fn cfg() -> Config {
        toml::from_str(include_str!("../../../posthold.example.toml")).unwrap()
    }

    fn name(s: &str) -> Fqdn {
        s.to_string().try_into().unwrap()
    }

    const DAY: i64 = 86_400;

    fn cert(names: &[&str], now: i64, days_left: i64) -> CertInfo {
        CertInfo {
            names: names.iter().map(|n| n.to_string()).collect(),
            issuer: "Let's Encrypt".into(),
            not_before: now + days_left * DAY - 90 * DAY,
            not_after: now + days_left * DAY,
            self_signed: false,
        }
    }

    #[test]
    fn certificates_in_words() {
        let now = 1_000 * DAY;
        let plan = CertPlan { domain: name("example.org"), names: vec![name("example.org"), name("www.example.org")] };
        let both = ["example.org", "www.example.org"];
        let s = cert_state(&plan, Ok(Some(cert(&both, now, 61))), None, now);
        assert_eq!(
            (s.class, s.title.as_str(), s.detail.as_str(), s.retry),
            ("ok", "Let's Encrypt, 61 days left", "Renews by itself in 31 days.", false)
        );
        assert_eq!(cert_state(&plan, Ok(Some(cert(&both, now, 20))), None, now).detail, "Renewing now, by the hourly run.");
        assert_eq!(cert_state(&plan, Ok(Some(cert(&both, now, 10))), None, now).class, "fail");
        assert_eq!(cert_state(&plan, Ok(Some(cert(&both, now, -1))), None, now).title, "Expired");
        assert_eq!(cert_state(&plan, Ok(Some(cert(&["example.org"], now, 61))), None, now).title, "Misses www.example.org");
        assert_eq!(cert_state(&plan, Err("bad".into()), None, now).class, "fail");

        // Missing: why comes from the check.
        let none = cert_state(&plan, Ok(None), None, now);
        assert_eq!((none.class, none.retry), ("wait", true));
        let mut r = Report::default();
        r.push(Level::Wait, "web", "Waiting for delegation")
            .certificate(&name("example.org"))
            .help("example.org's certificate waits for its nameservers", "Resolvers don't see this server yet.");
        let waits = cert_state(&plan, Ok(None), r.findings.first(), now);
        assert_eq!(waits.class, "wait");
        assert!(waits.detail.starts_with("example.org's certificate waits"), "{}", waits.detail);
    }

    #[test]
    fn page_lists_each_site_and_who_answers() {
        let c = cfg();
        let www = std::env::temp_dir().join(format!("posthold-websites-page-{}", std::process::id()));
        std::fs::create_dir_all(www.join("example.com")).unwrap();
        std::fs::write(www.join("example.com/index.html"), "hi").unwrap();
        let now = 1_000 * DAY as u64;
        let read = |d: &Fqdn| {
            Ok(if d.as_str() == "example.com" {
                Some(cert(&["example.com", "www.example.com", "admin.example.com"], now as i64, 61))
            } else {
                None
            })
        };
        let outcomes = [Outcome { applied: None, at: now - 120, user: "a".into(), request: Request::Renew, error: Some("boom".into()) }];
        let page = WebsitesPage::new("a".into(), "t".into(), &c, &www, read, None, &outcomes, None, now);
        std::fs::remove_dir_all(&www).unwrap();

        let sites: Vec<(&str, bool, &str)> = page.sites.iter().map(|s| (s.domain.as_str(), s.uploaded, s.cert.class)).collect();
        assert_eq!(sites, [("example.com", true, "ok"), ("example.org", false, "wait")]);
        let also: Vec<(&str, &str)> = page.sites[0].also.iter().map(|(n, w)| (n.as_str(), *w)).collect();
        assert_eq!(also, [("admin.example.com", "This panel"), ("www.example.com", "Redirects here")]);
        assert!(
            page.sites[1].upload.starts_with("rsync -rLv --chown=root:root --chmod=D755,F644 ./ root@mail.example.com:")
                && page.sites[1].upload.ends_with("/example.org/")
        );
        // The mail host, and the names serve answers; not Stalwart's other names.
        let names: Vec<&str> = page.routes.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["admin.example.com", "example.com", "example.org", "mail.example.com", "www.example.com", "www.example.org"]);
        assert!(page.last.as_ref().is_some_and(|l| !l.ok && l.text.contains("2 minutes ago: boom")));
        let html = page.render().unwrap();
        assert!(html.contains("Retry certificate now") && html.contains("Placeholder page"));
        // example.org waits for its nameservers: its card says what to set; no glue outside the hostname's zone.
        assert!(page.sites[0].registrar.is_none());
        let d = page.sites[1].registrar.as_ref().unwrap();
        assert_eq!(
            (d.nameservers[0].as_str(), d.nameservers[1].as_str(), d.glue.is_empty()),
            ("ns1.mail.example.com", "ns2.mail.example.com", true)
        );
        assert!(html.contains("Set these at example.org's registrar") && html.contains("Add domain"));
    }

    #[test]
    fn the_add_form_takes_a_domain() {
        assert_eq!(domain(" Example.NET ").unwrap().as_str(), "example.net");
        assert_eq!(domain("https://example.net/").unwrap().as_str(), "example.net");
        assert!(domain("").unwrap_err().contains("Enter a domain"));
        assert_eq!(domain("not a domain").unwrap_err(), "not a domain is not a domain name, such as example.net.");
        assert!(domain("net").is_err());
    }

    #[test]
    fn an_added_domain_says_what_comes_next() {
        let c = cfg();
        let add = |d: &str, error: Option<&str>| Outcome {
            applied: None,
            at: 0,
            user: "a".into(),
            request: Request::AddDomain { domain: name(d) },
            error: error.map(str::to_string),
        };
        let c = c.with(|f| f.domains.push(name("example.dev")));
        let text = |o: Outcome| last(&[o], &c, 30).unwrap().text;
        assert_eq!(
            text(add("example.dev", None)),
            "Added example.dev, just now. Next, at its registrar: the nameservers on its card below."
        );
        let c = c.with(|f| f.domains.push(name("lists.example.org")));
        assert_eq!(
            last(&[add("lists.example.org", None)], &c, 30).unwrap().text,
            "Added lists.example.org, just now. It is served from example.org's zone, so there is nothing to change at a registrar."
        );
        let failed = last(&[add("example.dev", Some("domain already hosted"))], &c, 30).unwrap();
        assert!(!failed.ok && failed.text == "Could not add example.dev, just now: domain already hosted");

        // The new card: nameservers while it waits; a subdomain has none, and the hostname's zone needs glue.
        let www = std::env::temp_dir().join(format!("posthold-websites-add-{}", std::process::id()));
        let mut r = Report::default();
        r.push(Level::Wait, "web", "Waiting for delegation").certificate(&name("example.dev"));
        let saved = panel::Status { at: 0, by: None, report: r };
        let page = WebsitesPage::new("a".into(), "t".into(), &c, &www, |_| Ok(None), None, &[], Some(&saved), 0);
        let regs: Vec<(&str, bool, bool)> = page
            .sites
            .iter()
            .map(|s| (s.domain.as_str(), s.registrar.is_some(), s.registrar.as_ref().is_some_and(|d| !d.glue.is_empty())))
            .collect();
        assert_eq!(
            regs,
            [("example.com", true, true), ("example.dev", true, false), ("example.org", true, false), ("lists.example.org", false, false)]
        );

        // Refused: the form comes back with the domain and why.
        let mut page = WebsitesPage::new("a".into(), "t".into(), &c, &www, |_| Ok(None), Some(Request::Check), &[], None, 0);
        page.error = Request::AddDomain { domain: name("example.org") }.refused(&c);
        page.domain = "example.org".into();
        let html = page.render().unwrap();
        assert!(html.contains("example.org is already a hosted domain") && html.contains("value=\"example.org\""), "{html}");
        assert!(html.contains("disabled"));
    }
}
