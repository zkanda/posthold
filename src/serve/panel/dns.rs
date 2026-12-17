//! The DNS records page: the admin's `[[record]]` tables for one zone, a form
//! to add one, and the records Posthold and Stalwart keep, as `check` last
//! read them. Adding and deleting go through the queue as
//! [`Request::AddRecord`] and [`Request::RemoveRecord`]; the form asks
//! [`Request::refused`] first, so it refuses what root would.

use super::{Panel, ago, message, render};
use crate::{
    config::{Config, Fqdn},
    findings::Keeper,
    panel::{self, Outcome, Request},
    records::{self, DnsRecord},
};
use askama::Template;
use axum::{
    Form,
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
};
use serde::Deserialize;
use std::sync::Arc;

/// The types the form offers, as `[[record]]` spells them.
const TYPES: [&str; 6] = ["A", "AAAA", "CNAME", "TXT", "MX", "SRV"];
/// The TTLs the form offers. A record may have another, set in posthold.toml.
const TTLS: [(u32, &str); 3] = [(300, "5 min"), (3600, "1 hour"), (86400, "1 day")];

#[derive(Template)]
#[template(path = "panel/dns.html")]
struct DnsPage {
    user: String,
    csrf: String,
    /// This page's address, for the refresh while a request runs.
    here: String,
    /// What the queue is doing, if anything: the forms wait.
    running: Option<&'static str>,
    zones: Vec<ZoneLink>,
    zone: Fqdn,
    /// The latest add or delete in this zone.
    last: Option<Last>,
    records: Vec<Row>,
    /// Why the add form was refused.
    error: Option<String>,
    /// Why a Delete was refused.
    refused: Option<String>,
    form: AddForm,
    types: [&'static str; 6],
    ttls: [(u32, &'static str); 3],
    managed: Vec<ManagedRow>,
    managed_note: String,
}

struct ZoneLink {
    name: Fqdn,
    current: bool,
}

struct Last {
    ok: bool,
    text: String,
}

struct Row {
    name: String,
    rtype: &'static str,
    value: String,
    ttl: String,
    /// The record itself, for its Delete form.
    json: String,
}

struct ManagedRow {
    name: String,
    rtype: String,
    values: Vec<String>,
    by: &'static str,
}

/// The add form as typed. Kept as text, so a refused form comes back as the
/// admin left it.
#[derive(Debug, Clone, Deserialize)]
pub(super) struct AddForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    zone: String,
    #[serde(default)]
    name: String,
    #[serde(rename = "type", default)]
    rtype: String,
    #[serde(default)]
    value: String,
    #[serde(default)]
    priority: String,
    #[serde(default)]
    weight: String,
    #[serde(default)]
    port: String,
    #[serde(default = "default_ttl")]
    ttl: u32,
}

fn default_ttl() -> u32 {
    3600
}

impl Default for AddForm {
    fn default() -> AddForm {
        AddForm {
            csrf: String::new(),
            zone: String::new(),
            name: String::new(),
            rtype: "A".into(),
            value: String::new(),
            priority: String::new(),
            weight: String::new(),
            port: String::new(),
            ttl: default_ttl(),
        }
    }
}

impl AddForm {
    /// The record the form describes in `zone`, parsed by the same types as
    /// a `[[record]]` table, so it refuses what posthold.toml would.
    fn record(&self, zone: &Fqdn) -> Result<DnsRecord, String> {
        let name = self.name.trim().trim_end_matches('.').to_ascii_lowercase();
        let suffix = format!(".{zone}");
        let name = if name.is_empty() || name == "@" || name == zone.as_str() {
            zone.to_string()
        } else if name.ends_with(&suffix) {
            name
        } else {
            format!("{name}{suffix}")
        };
        let rtype = TYPES.iter().find(|t| **t == self.rtype).ok_or_else(|| format!("{} is not a type the panel adds", self.rtype))?;
        let mut value = self.value.trim().to_string();
        if matches!(*rtype, "CNAME" | "MX" | "SRV") {
            value = value.trim_end_matches('.').to_string();
        }
        // Providers show TXT values quoted, as zone files write them; the
        // quotes are not part of the value.
        if *rtype == "TXT"
            && let Some(inner) = value.strip_prefix('"').and_then(|v| v.strip_suffix('"'))
        {
            value = inner.to_string();
        }
        if value.is_empty() {
            return Err("Enter a value.".into());
        }
        let number = |label: &str, text: &str| -> Result<u16, String> {
            text.trim().parse().map_err(|_| format!("{label} must be a whole number from 0 to 65535."))
        };
        let mut json = serde_json::json!({ "name": name, "ttl": self.ttl, "type": rtype, "value": value });
        if matches!(*rtype, "MX" | "SRV") {
            json["priority"] = number("Priority", &self.priority)?.into();
        }
        if *rtype == "SRV" {
            json["weight"] = number("Weight", &self.weight)?.into();
            json["port"] = number("Port", &self.port)?.into();
        }
        serde_json::from_value(json).map_err(|e| e.to_string())
    }
}

#[derive(Deserialize)]
pub(super) struct Which {
    domain: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct RemoveForm {
    csrf: String,
    record: String,
}

/// `@` for the zone itself, else the name without the zone.
fn relative(name: &str, zone: &Fqdn) -> String {
    if name == zone.as_str() { "@".into() } else { name.strip_suffix(&format!(".{zone}")).unwrap_or(name).to_string() }
}

fn ttl_label(secs: u32) -> String {
    match TTLS.iter().find(|(s, _)| *s == secs) {
        Some((_, label)) => label.to_string(),
        None => format!("{secs} s"),
    }
}

/// The zone shown: the one asked for if it is hosted, else the first.
fn pick<'a>(cfg: &'a Config, asked: Option<&str>) -> &'a Fqdn {
    cfg.zones().find(|z| Some(z.as_str()) == asked).unwrap_or_else(|| cfg.zones().next().expect("a config has a domain"))
}

/// The record an add or delete was about, with the verb for it.
fn about(request: &Request) -> Option<(&'static str, &DnsRecord)> {
    match request {
        Request::AddRecord { record } => Some(("add", record)),
        Request::RemoveRecord { record } => Some(("delete", record)),
        _ => None,
    }
}

fn last(outcomes: &[Outcome], cfg: &Config, zone: &Fqdn, now: u64) -> Option<Last> {
    let (o, verb, record) = outcomes.iter().find_map(|o| {
        let (verb, record) = about(&o.request)?;
        (records::zone_of(cfg, &record.name) == Some(zone)).then_some((o, verb, record))
    })?;
    let when = ago(now.saturating_sub(o.at));
    let shown = format!("{} {} {}", relative(record.name.as_str(), zone), record.data.rtype(), record.data.rdata().text());
    Some(match &o.error {
        None => {
            let done = if verb == "add" { "Added" } else { "Deleted" };
            Last { ok: true, text: format!("{done} {shown}, {when}.") }
        }
        Some(e) => Last { ok: false, text: format!("Could not {verb} {shown}, {when}: {e}") },
    })
}

impl DnsPage {
    #[allow(clippy::too_many_arguments)]
    fn new(
        user: String,
        csrf: String,
        cfg: &Config,
        zone: &Fqdn,
        running: Option<Request>,
        outcomes: &[Outcome],
        saved: Option<panel::Status>,
        now: u64,
    ) -> DnsPage {
        let records = cfg
            .records
            .iter()
            .filter(|r| records::zone_of(cfg, &r.name) == Some(zone))
            .map(|r| Row {
                name: relative(r.name.as_str(), zone),
                rtype: r.data.rtype(),
                value: r.data.rdata().text(),
                ttl: ttl_label(r.ttl),
                json: serde_json::to_string(r).expect("a record serializes"),
            })
            .collect();
        let (managed, managed_note) = match &saved {
            Some(s) => {
                let rows: Vec<ManagedRow> = s
                    .report
                    .managed
                    .iter()
                    .filter(|m| m.zone == zone.as_str())
                    .map(|m| ManagedRow {
                        name: relative(&m.name, zone),
                        rtype: m.rtype.clone(),
                        values: m.values.clone(),
                        by: match m.by {
                            Keeper::Posthold => "Posthold",
                            Keeper::Stalwart => "Stalwart",
                        },
                    })
                    .collect();
                let note = if rows.is_empty() {
                    "The latest check did not list them. Run a check from the Status page.".to_string()
                } else {
                    format!(
                        "Read only: Posthold and Stalwart rewrite these on every apply. As read by the check {}.",
                        ago(now.saturating_sub(s.at))
                    )
                };
                (rows, note)
            }
            None => (Vec::new(), "Listed after the first check. Run one from the Status page.".to_string()),
        };
        DnsPage {
            user,
            csrf,
            here: format!("/dns?domain={zone}"),
            running: running.as_ref().map(Request::doing),
            zones: cfg.zones().map(|z| ZoneLink { name: z.clone(), current: z == zone }).collect(),
            zone: zone.clone(),
            last: last(outcomes, cfg, zone, now),
            records,
            error: None,
            refused: None,
            form: AddForm::default(),
            types: TYPES,
            ttls: TTLS,
            managed,
            managed_note,
        }
    }
}

fn no_config(e: String) -> Response {
    eprintln!("posthold serve: panel: {e}");
    message(StatusCode::INTERNAL_SERVER_ERROR, "posthold.toml unreadable", "See `journalctl -u posthold-serve`.")
}

pub(super) async fn page(State(p): State<Arc<Panel>>, headers: HeaderMap, Query(which): Query<Which>) -> Response {
    let Some((session, cookie)) = p.session(&headers) else { return Redirect::to("/signin").into_response() };
    let cfg = match Config::load() {
        Ok(c) => c,
        Err(e) => return no_config(e),
    };
    let zone = pick(&cfg, which.domain.as_deref());
    let page = DnsPage::new(
        session.user,
        p.csrf(&cookie),
        &cfg,
        zone,
        panel::running(&p.queue),
        &panel::load_outcomes(),
        panel::load_status(),
        panel::now(),
    );
    render(page)
}

pub(super) async fn add(State(p): State<Arc<Panel>>, headers: HeaderMap, Form(form): Form<AddForm>) -> Response {
    let Some(session) = p.post_session(&headers, &form.csrf) else { return p.refused(&headers) };
    let cfg = match Config::load() {
        Ok(c) => c,
        Err(e) => return no_config(e),
    };
    let zone = pick(&cfg, Some(&form.zone)).clone();
    let running = panel::running(&p.queue);
    let request = form.record(&zone).map(|record| Request::AddRecord { record });
    let refused = match &request {
        Ok(r) => wait_for(running.as_ref()).or_else(|| r.refused(&cfg)),
        Err(e) => Some(e.clone()),
    };
    match (refused, request) {
        (None, Ok(request)) => queue(&p, &session.user, request, &zone),
        (error, _) => {
            let mut page = again(&p, &headers, session.user, &cfg, &zone, running);
            page.error = error;
            page.form = form;
            (StatusCode::UNPROCESSABLE_ENTITY, render(page)).into_response()
        }
    }
}

pub(super) async fn remove(State(p): State<Arc<Panel>>, headers: HeaderMap, Form(form): Form<RemoveForm>) -> Response {
    let Some(session) = p.post_session(&headers, &form.csrf) else { return p.refused(&headers) };
    let cfg = match Config::load() {
        Ok(c) => c,
        Err(e) => return no_config(e),
    };
    let Ok(record) = serde_json::from_str::<DnsRecord>(&form.record) else {
        return message(StatusCode::BAD_REQUEST, "Not deleted", "The form did not name a record. Reload the page and try again.");
    };
    let zone = records::zone_of(&cfg, &record.name).cloned().unwrap_or_else(|| pick(&cfg, None).clone());
    let running = panel::running(&p.queue);
    let request = Request::RemoveRecord { record };
    match wait_for(running.as_ref()).or_else(|| request.refused(&cfg)) {
        None => queue(&p, &session.user, request, &zone),
        Some(error) => {
            let mut page = again(&p, &headers, session.user, &cfg, &zone, running);
            page.refused = Some(format!("Not deleted: {error}"));
            (StatusCode::CONFLICT, render(page)).into_response()
        }
    }
}

/// One change at a time: a form posted while another request waits or runs
/// is refused, and says so, rather than dropped.
fn wait_for(running: Option<&Request>) -> Option<String> {
    running.map(|r| format!("Another request is running ({}). Try again when it is done.", r.doing()))
}

/// The page again after a refused form post.
fn again(p: &Panel, headers: &HeaderMap, user: String, cfg: &Config, zone: &Fqdn, running: Option<Request>) -> DnsPage {
    let csrf = p.session(headers).map(|(_, cookie)| p.csrf(&cookie)).unwrap_or_default();
    DnsPage::new(user, csrf, cfg, zone, running, &panel::load_outcomes(), panel::load_status(), panel::now())
}

/// Queues a change and goes back to its zone's page.
fn queue(p: &Panel, user: &str, request: Request, zone: &Fqdn) -> Response {
    let what = format!(
        "{} {}",
        request.doing().trim_end_matches('…').to_lowercase(),
        about(&request).map(|(_, r)| r.to_string()).unwrap_or_default()
    );
    if let Err(e) = panel::enqueue(&p.queue, user, request) {
        eprintln!("posthold serve: panel: cannot queue a change: {e}");
        return message(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Not changed",
            "The request could not be queued; see `journalctl -u posthold-serve`.",
        );
    }
    eprintln!("posthold serve: panel: {user} asked for {what}");
    Redirect::to(&format!("/dns?domain={zone}")).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> Config {
        let records = "\n[[record]]\nname = \"blog.example.com\"\ntype = \"CNAME\"\nvalue = \"example.github.io\"\n\n[[record]]\nname = \"example.org\"\ntype = \"TXT\"\nvalue = \"verify=1\"\nttl = 300\n";
        toml::from_str(&format!("{}{records}", include_str!("../../../posthold.example.toml"))).unwrap()
    }

    fn form(name: &str, rtype: &str, value: &str) -> AddForm {
        AddForm { name: name.into(), rtype: rtype.into(), value: value.into(), ..AddForm::default() }
    }

    #[test]
    fn the_form_names_records_relative_to_the_zone() {
        let zone: Fqdn = "example.com".to_string().try_into().unwrap();
        let r = |f: AddForm| f.record(&zone).map(|r| r.to_string());
        assert_eq!(r(form("home", "A", "203.0.113.24")).unwrap(), "home.example.com A 203.0.113.24");
        assert_eq!(r(form("", "TXT", "hello")).unwrap(), "example.com TXT \"hello\"");
        assert_eq!(r(form("@", "TXT", "hello")).unwrap(), "example.com TXT \"hello\"");
        assert_eq!(r(form("Home.Example.com.", "A", "203.0.113.24")).unwrap(), "home.example.com A 203.0.113.24");
        assert_eq!(r(form("status", "CNAME", "status.example.net.")).unwrap(), "status.example.com CNAME status.example.net.");
        let mx = AddForm { priority: "10".into(), ..form("", "MX", "mx.example.net") };
        assert_eq!(r(mx).unwrap(), "example.com MX 10 mx.example.net.");
        let srv = AddForm { priority: "1".into(), weight: "2".into(), port: "5060".into(), ..form("_sip._tcp", "SRV", "sip.example.com") };
        assert_eq!(r(srv).unwrap(), "_sip._tcp.example.com SRV 1 2 5060 sip.example.com.");
        // Refused by the same types as posthold.toml.
        assert!(r(form("home", "A", "not an address")).is_err());
        assert!(r(form("a b", "A", "203.0.113.24")).is_err());
        assert!(r(form("home", "A", "")).unwrap_err().contains("Enter a value"));
        assert!(r(form("", "MX", "mx.example.net")).unwrap_err().contains("Priority"));
        assert!(r(form("home", "NS", "ns.example.net")).is_err());
        // A TXT value pasted as a provider shows it, quoted: one pair of quotes goes.
        assert_eq!(r(form("", "TXT", " \"google-site-verification=abc\" ")).unwrap(), "example.com TXT \"google-site-verification=abc\"");
        assert_eq!(r(form("", "TXT", "\"\"x\"\"")).unwrap(), "example.com TXT \"\\\"x\\\"\"");
        assert_eq!(r(form("", "TXT", "say \"hi\"")).unwrap(), "example.com TXT \"say \\\"hi\\\"\"");
    }

    #[test]
    fn the_form_refuses_what_root_would() {
        let c = cfg();
        let zone = pick(&c, Some("example.com")).clone();
        let refused = |f: AddForm| Request::AddRecord { record: f.record(&zone).unwrap() }.refused(&c);
        // Posthold's own A record, the panel's name, a duplicate.
        assert!(refused(form("mail", "A", "203.0.113.24")).unwrap().contains("Posthold publishes"));
        assert!(refused(form("admin", "A", "203.0.113.24")).unwrap().contains("this panel's address"));
        assert!(refused(form("blog", "CNAME", "example.github.io")).unwrap().contains("already"));
        assert!(refused(form("home", "A", "203.0.113.24")).is_none());
    }

    #[test]
    fn page_lists_the_zones_records_and_the_latest_change() {
        let c = cfg();
        let zone = pick(&c, Some("example.org")).clone();
        let record = c.records[1].clone();
        let outcomes = vec![
            Outcome { at: 100, user: "a".into(), request: Request::RemoveRecord { record: record.clone() }, error: Some("boom".into()) },
            Outcome { at: 50, user: "a".into(), request: Request::AddRecord { record }, error: None },
        ];
        let page = DnsPage::new("a".into(), "t".into(), &c, &zone, None, &outcomes, None, 160);
        assert_eq!(page.records.len(), 1);
        assert_eq!((page.records[0].name.as_str(), page.records[0].ttl.as_str()), ("@", "5 min"));
        let last = page.last.as_ref().unwrap();
        assert!(!last.ok && last.text.starts_with("Could not delete @ TXT \"verify=1\", 1 minute ago: boom"), "{}", last.text);
        assert!(page.managed_note.contains("first check"));
        let html = page.render().unwrap();
        assert!(html.contains("verify=1") && html.contains("aria-current=\"page\">example.org"));

        // Another zone: neither its records nor its changes.
        let com = pick(&c, Some("example.com")).clone();
        let page = DnsPage::new("a".into(), "t".into(), &c, &com, Some(Request::Backup), &outcomes, None, 160);
        assert!(page.last.is_none());
        assert_eq!(page.running, Some("Backing up…"));
        assert!(page.render().unwrap().contains("disabled"));
    }

    #[test]
    fn a_change_waits_for_the_running_request() {
        assert_eq!(wait_for(None), None);
        let why = wait_for(Some(&Request::Check)).unwrap();
        assert!(why.contains("Checking your server") && why.contains("Try again"), "{why}");
        let c = cfg();
        let zone = pick(&c, None).clone();
        let mut page = DnsPage::new("a".into(), "t".into(), &c, &zone, Some(Request::Check), &[], None, 0);
        page.refused = Some(format!("Not deleted: {why}"));
        page.error = Some(why);
        page.form = form("home", "A", "203.0.113.24");
        let html = page.render().unwrap();
        assert!(
            html.contains("Not deleted: Another request") && html.contains("value=\"home\"") && html.contains("value=\"203.0.113.24\"")
        );
    }

    #[test]
    fn an_unknown_zone_shows_the_first() {
        let c = cfg();
        assert_eq!(pick(&c, Some("example.net")).as_str(), "example.com");
        assert_eq!(pick(&c, None).as_str(), "example.com");
    }
}
