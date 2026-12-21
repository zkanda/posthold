//! The Backups page: each copy (on this server, off-site in the bucket), how
//! its latest run went, what the latest check found wrong with backups, and
//! the recent runs. "Back up now" queues [`Request::Backup`]; the local
//! switch queues [`Request::SetLocalBackup`], which root refuses when it is
//! the only copy. S3 settings and restore stay on the command line: the keys
//! and the repository password never pass through the panel.

use super::{Item, Panel, ago, message, render, wait_for};
use crate::{
    backup::{self, Copy, CopyRun, Run},
    config::Config,
    findings::Level,
    panel::{self, Outcome, Request},
    paths,
};
use askama::Template;
use axum::{
    Form,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
};
use serde::Deserialize;
use std::sync::Arc;

#[derive(Template)]
#[template(path = "panel/backups.html")]
struct BackupsPage {
    user: String,
    csrf: String,
    running: Option<&'static str>,
    /// Why a form was refused.
    refused: Option<String>,
    /// The latest "Back up now" or local switch.
    last: Option<Last>,
    local: CopyCard,
    /// Whether the local switch may turn it off: not when it is the only copy.
    can_turn_off: bool,
    /// Whether "Back up now" has a copy to back up into.
    can_back_up: bool,
    /// Where the copy on this server lives.
    local_dir: &'static str,
    off_site: CopyCard,
    /// The bucket, when there is one.
    bucket: Option<String>,
    /// What the latest check found wrong with backups.
    problems: Vec<Item>,
    keeps: String,
    runs: Vec<RunRow>,
}

struct Last {
    ok: bool,
    text: String,
}

/// One copy: whether it is on, and how its latest run went.
struct CopyCard {
    on: bool,
    /// `ok`, `fail` or `none`.
    class: &'static str,
    title: String,
    detail: String,
}

struct RunRow {
    when: String,
    /// Per copy, or why the run stopped before either: whether it went
    /// well, and what happened.
    lines: Vec<(bool, String)>,
}

/// How a copy did in `run`, in words.
fn copy_line(c: &CopyRun) -> (bool, String) {
    let what = match c.copy {
        Copy::Local => "This server",
        Copy::OffSite => "Off-site",
    };
    match (&c.saved, &c.error) {
        (_, Some(e)) => (false, format!("{what}: failed: {e}")),
        (Some(s), None) => (true, format!("{what}: saved, {} new", backup::bytes(s.added))),
        (None, None) => (false, format!("{what}: not reached")),
    }
}

/// The card for `copy`: off, never run, or its latest run.
fn card(copy: Copy, on: bool, runs: &[Run], now: u64) -> CopyCard {
    if !on {
        return CopyCard { on, class: "none", title: "Off".into(), detail: String::new() };
    }
    // A run that stopped before copying failed every copy; a run without
    // this copy otherwise is one from while it was off.
    let latest = runs.iter().find(|r| r.copies.is_empty() || r.copies.iter().any(|c| c.copy == copy));
    if let Some(run) = latest.filter(|r| r.copies.is_empty()) {
        let detail = run.error.clone().unwrap_or_default();
        return CopyCard { on, class: "fail", title: format!("Failed {}", ago(now.saturating_sub(run.at))), detail };
    }
    let latest = latest.and_then(|r| r.copies.iter().find(|c| c.copy == copy).map(|c| (r, c)));
    let Some((run, c)) = latest else {
        return CopyCard {
            on,
            class: "none",
            title: "No backup yet".into(),
            detail: "The first runs at 03:30, server time. Or back up now.".into(),
        };
    };
    let when = ago(now.saturating_sub(run.at));
    match (&c.saved, &c.error) {
        (Some(s), None) => {
            let lock = c.lock.as_ref().map(|l| format!(" Locked {} days ({}).", l.days, l.mode.to_lowercase())).unwrap_or_default();
            CopyCard {
                on,
                class: "ok",
                title: format!("Saved {when}"),
                detail: format!(
                    "{} new, {} in total. {} snapshot{} kept.{lock}",
                    backup::bytes(s.added),
                    backup::bytes(s.total),
                    s.kept,
                    if s.kept == 1 { "" } else { "s" }
                ),
            }
        }
        (_, Some(e)) => CopyCard { on, class: "fail", title: format!("Failed {when}"), detail: e.clone() },
        (None, None) => CopyCard { on, class: "fail", title: format!("Not reached {when}"), detail: String::new() },
    }
}

fn last(outcomes: &[Outcome], now: u64) -> Option<Last> {
    let o = outcomes.iter().find(|o| matches!(o.request, Request::Backup | Request::SetLocalBackup { .. }))?;
    let when = ago(now.saturating_sub(o.at));
    let done = match o.request {
        Request::SetLocalBackup { on: true } => "Turned the copy on this server on",
        Request::SetLocalBackup { on: false } => "Turned the copy on this server off",
        _ => "Backed up",
    };
    Some(match &o.error {
        None => Last { ok: true, text: format!("{done}, {when}.") },
        // The service's own error says only that it failed; the run's record says why.
        Some(_) if o.request == Request::Backup => {
            Last { ok: false, text: format!("Backing up failed, {when}. Why is under Recent runs.") }
        }
        Some(e) if o.applied.is_some() => Last { ok: false, text: format!("Saved, {when}. {e}") },
        Some(e) => Last { ok: false, text: format!("Not changed, {when}: {e}") },
    })
}

impl BackupsPage {
    #[allow(clippy::too_many_arguments)]
    fn new(
        user: String,
        csrf: String,
        cfg: &Config,
        running: Option<Request>,
        outcomes: &[Outcome],
        saved: Option<&panel::Status>,
        runs: &[Run],
        now: u64,
    ) -> BackupsPage {
        let mut problems: Vec<Item> = saved
            .into_iter()
            .flat_map(|s| &s.report.findings)
            .filter(|f| f.component == "backup" && matches!(f.level, Level::Fail | Level::Warn))
            .map(Item::from)
            .collect();
        problems.sort_by_key(|i| i.class != "fail");
        BackupsPage {
            user,
            csrf,
            running: running.as_ref().map(Request::doing),
            refused: None,
            last: last(outcomes, now),
            local: card(Copy::Local, cfg.backup.local, runs, now),
            local_dir: paths::LOCAL_REPO,
            can_turn_off: Request::SetLocalBackup { on: false }.refused(cfg).is_none(),
            can_back_up: Request::Backup.refused(cfg).is_none(),
            off_site: card(Copy::OffSite, cfg.backup.s3.is_some(), runs, now),
            bucket: cfg.backup.s3.as_ref().map(|t| format!("{} at {} ({})", t.bucket, t.endpoint, t.region)),
            problems,
            keeps: format!(
                "Each copy keeps one snapshot a day for {} days, one a week for {} weeks and one a month for {} months.",
                backup::KEEP_DAILY,
                backup::KEEP_WEEKLY,
                backup::KEEP_MONTHLY
            ),
            runs: runs
                .iter()
                .map(|r| RunRow {
                    when: ago(now.saturating_sub(r.at)),
                    lines: if r.copies.is_empty() {
                        vec![(false, format!("Stopped before copying: {}", r.error.as_deref().unwrap_or("no copy is on")))]
                    } else {
                        r.copies.iter().map(copy_line).collect()
                    },
                })
                .collect(),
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

fn load(p: &Panel, user: String, csrf: String) -> Result<BackupsPage, Response> {
    let cfg = Config::load().map_err(|e| {
        eprintln!("posthold panel: {e}");
        message(StatusCode::INTERNAL_SERVER_ERROR, "posthold.toml unreadable", "See `journalctl -u posthold-panel`.")
    })?;
    let saved = panel::load_status();
    Ok(BackupsPage::new(
        user,
        csrf,
        &cfg,
        panel::running(&p.queue),
        &panel::load_outcomes(),
        saved.as_ref(),
        &backup::load_runs(),
        panel::now(),
    ))
}

#[derive(Deserialize)]
pub(super) struct Csrf {
    csrf: String,
}

#[derive(Deserialize)]
pub(super) struct Switch {
    csrf: String,
    on: bool,
}

pub(super) async fn back_up(State(p): State<Arc<Panel>>, headers: HeaderMap, Form(form): Form<Csrf>) -> Response {
    ask(&p, &headers, &form.csrf, Request::Backup)
}

pub(super) async fn local(State(p): State<Arc<Panel>>, headers: HeaderMap, Form(form): Form<Switch>) -> Response {
    ask(&p, &headers, &form.csrf, Request::SetLocalBackup { on: form.on })
}

/// Queues `request`, or shows the page again with why not: another request
/// runs, or root would refuse it.
fn ask(p: &Panel, headers: &HeaderMap, csrf: &str, request: Request) -> Response {
    let Some(session) = p.post_session(headers, csrf) else { return p.refused(headers) };
    let refused = match wait_for(panel::running(&p.queue).as_ref()) {
        Some(why) => Some(why),
        None => match Config::load() {
            Ok(cfg) => request.refused(&cfg),
            Err(e) => Some(e),
        },
    };
    if let Some(why) = refused {
        let csrf = p.session(headers).map(|(_, cookie)| p.csrf(&cookie)).unwrap_or_default();
        return match load(p, session.user, csrf) {
            Ok(mut page) => {
                page.refused = Some(format!("Not done: {why}"));
                (StatusCode::CONFLICT, render(page)).into_response()
            }
            Err(r) => r,
        };
    }
    let doing = request.doing();
    if let Err(e) = panel::enqueue(&p.queue, &session.user, request) {
        eprintln!("posthold panel: cannot queue a backup request: {e}");
        return message(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Not done",
            "The request could not be queued; see `journalctl -u posthold-panel`.",
        );
    }
    eprintln!("posthold panel: {} asked: {doing}", session.user);
    Redirect::to("/backups").into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        backup::{Saved, SavedLock},
        findings::Report,
    };

    fn cfg() -> Config {
        toml::from_str(include_str!("../../../posthold.example.toml")).unwrap()
    }

    fn saved(added: u64, kept: usize) -> Option<Saved> {
        Some(Saved { snapshot: "abcd1234".into(), added, total: 5 << 30, kept })
    }

    #[test]
    fn each_copy_shows_its_latest_run() {
        let now = 100_000;
        let runs = vec![
            Run {
                at: now - 3 * 3600,
                error: Some("bucket refused".into()),
                copies: vec![
                    CopyRun { copy: Copy::Local, saved: saved(12 << 20, 14), lock: None, error: None },
                    CopyRun { copy: Copy::OffSite, saved: None, lock: None, error: Some("bucket refused".into()) },
                ],
            },
            Run { at: now - 27 * 3600, error: Some("stalwart: down".into()), copies: vec![] },
        ];
        let local = card(Copy::Local, true, &runs, now);
        assert_eq!((local.class, local.title.as_str()), ("ok", "Saved 3 hours ago"));
        assert_eq!(local.detail, "12.0 MiB new, 5.0 GiB in total. 14 snapshots kept.");
        let off = card(Copy::OffSite, true, &runs, now);
        assert_eq!((off.class, off.title.as_str(), off.detail.as_str()), ("fail", "Failed 3 hours ago", "bucket refused"));
        assert_eq!(card(Copy::Local, false, &runs, now).title, "Off");
        assert_eq!(card(Copy::OffSite, true, &[], now).title, "No backup yet");

        // A newer run that stopped before copying failed both copies.
        let stopped = [vec![Run { at: now - 60, error: Some("stalwart: down".into()), copies: vec![] }], runs.clone()].concat();
        let local = card(Copy::Local, true, &stopped, now);
        assert_eq!((local.class, local.title.as_str(), local.detail.as_str()), ("fail", "Failed 1 minute ago", "stalwart: down"));
        // A newer run made while the off-site copy was off does not hide its latest.
        let only_local =
            Run { at: now - 60, error: None, copies: vec![CopyRun { copy: Copy::Local, saved: saved(1, 1), lock: None, error: None }] };
        let later = [vec![only_local], runs.clone()].concat();
        assert_eq!(card(Copy::OffSite, true, &later, now).title, "Failed 3 hours ago");

        let locked = [Run {
            at: now,
            error: None,
            copies: vec![CopyRun {
                copy: Copy::OffSite,
                saved: saved(0, 1),
                lock: Some(SavedLock { mode: "GOVERNANCE".into(), days: 30 }),
                error: None,
            }],
        }];
        assert!(card(Copy::OffSite, true, &locked, now).detail.ends_with("1 snapshot kept. Locked 30 days (governance)."));
    }

    #[test]
    fn page_lists_problems_and_runs() {
        let c = cfg();
        let now = 100_000;
        let runs = vec![Run { at: now - 60, error: Some("stalwart: down".into()), copies: vec![] }];
        let mut r = Report::default();
        r.push(Level::Ok, "backup", "nightly timer enabled");
        r.push(Level::Fail, "backup", "S3: no snapshot yet").help("There is no off-site copy yet", "The first one is made at 03:30.");
        r.push(Level::Fail, "dns", "something else");
        let status = panel::Status { at: now, by: None, report: r };
        let outcomes = [Outcome {
            applied: None,
            at: now - 120,
            user: "a".into(),
            request: Request::SetLocalBackup { on: false },
            error: Some("no".into()),
        }];
        let page = BackupsPage::new("a".into(), "t".into(), &c, None, &outcomes, Some(&status), &runs, now);
        assert_eq!(page.problems.len(), 1);
        assert_eq!(page.problems[0].title, "There is no off-site copy yet");
        assert_eq!(page.runs[0].lines, [(false, "Stopped before copying: stalwart: down".to_string())]);
        assert_eq!(page.last.as_ref().map(|l| l.text.as_str()), Some("Not changed, 2 minutes ago: no"));
        assert!(page.bucket.as_ref().is_some_and(|b| b.starts_with("example-posthold-backups at https://fsn1.your-objectstorage.com")));
        let html = page.render().unwrap();
        assert!(html.contains("Back up now") && html.contains("Turn off") && html.contains(paths::LOCAL_REPO));

        let failed =
            [Outcome { applied: None, at: now - 60, user: "a".into(), request: Request::Backup, error: Some("exit status 1".into()) }];
        assert_eq!(last(&failed, now).map(|l| l.text), Some("Backing up failed, 1 minute ago. Why is under Recent runs.".into()));

        // The only copy: no Turn off.
        let alone = c.with(|f| f.backup.s3 = None);
        let page = BackupsPage::new("a".into(), "t".into(), &alone, None, &[], None, &[], now);
        assert!(!page.can_turn_off && !page.render().unwrap().contains("Turn off"));

        let busy = BackupsPage::new("a".into(), "t".into(), &c, Some(Request::Backup), &[], None, &[], now);
        assert!(busy.render().unwrap().contains("Backing up…"));
    }
}
