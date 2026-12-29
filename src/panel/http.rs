//! The panel at `admin.<primary domain>`: sign-in through Stalwart, the
//! status page, and redirects to Stalwart's own web apps.
//!
//! Sign-in is OAuth with PKCE against Stalwart, which shows its own login
//! page; the panel never sees a password. After sign-in the panel asks
//! Stalwart, with the user's token, for the system settings: only an
//! administrator may read them. Then it drops the token and keeps a signed
//! cookie for [`SESSION_SECS`]. The token is not revoked: it never left the
//! server, it expires within the hour, and revoking it would also delete
//! Stalwart's record of the user's consent, asking for it at every sign-in.
//!
//! Signing out ends every session of that user, in every browser: the panel
//! counts each user's sign-outs in [`paths::PANEL_SESSIONS`], each cookie
//! carries the count from its sign-in, and a cookie with an older count is
//! refused. A count, not a time, so a clock that moves back changes nothing.
//! The cookies are `__Host-`, so no other name under the domain, such as a
//! website on it, can set them.

mod backups;
mod dns;
mod websites;

use crate::{
    config::Fqdn,
    findings::{Ds, Finding, Fix, Level},
    panel::{self, Request},
    paths,
    stalwart::Stalwart,
};
use askama::Template;
use axum::{
    Form, Router,
    extract::{Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::{path::PathBuf, sync::Arc};

/// How long a sign-in lasts.
const SESSION_SECS: u64 = 12 * 3600;
/// How long Stalwart's login page may take.
const SIGNIN_SECS: u64 = 10 * 60;
const SESSION_COOKIE: &str = "__Host-posthold_session";
const SIGNIN_COOKIE: &str = "__Host-posthold_signin";
/// [`paths::PANEL_SIGN_OUTS`], in the sessions folder.
const SIGN_OUTS: &str = "sign-outs.json";
/// `openid` plus Stalwart's full access: reading the system settings needs it.
const SCOPE: &str = "openid urn:stalwart:oauth:scope:full";

pub struct Panel {
    /// Stalwart's hostname: its login page and web apps.
    server: Fqdn,
    /// This panel's hostname.
    name: Fqdn,
    /// The cookie key; `None` until `apply` has made one.
    key: Option<Vec<u8>>,
    queue: PathBuf,
    /// Where the sign-outs are kept. Read on each request, not kept in
    /// memory: the file is the record, and a repair of it counts at once.
    sessions: PathBuf,
    /// One sign-out writes at a time, so two cannot lose a count.
    writing: std::sync::Mutex<()>,
}

/// `posthold panel`: the panel on [`paths::PANEL_SOCKET`], where nginx
/// sends `admin.<primary domain>`. It binds no port and holds no
/// capability. The socket is `0660`, group `www-data`, so only nginx's
/// workers reach it. `posthold.toml` is read once: `apply` restarts the
/// unit when the file changes.
pub fn run() -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let cfg = crate::config::Config::load()?;
    // Without a panel name nginx sends nothing here; the router still needs one.
    let name = panel::hostname(&cfg).unwrap_or_else(|| cfg.primary().child(crate::config::HostLabel::PANEL));
    let app = router(&cfg.hostname, &name);
    let path = paths::PANEL_SOCKET;
    // Left by a process that did not exit cleanly.
    let _ = std::fs::remove_file(path);
    let listener = std::os::unix::net::UnixListener::bind(path).map_err(|e| format!("{path}: {e}"))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660)).map_err(|e| format!("{path}: {e}"))?;
    std::os::unix::fs::chown(path, None, Some(crate::system::gid(paths::NGINX_USER)?)).map_err(|e| format!("{path}: {e}"))?;
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().map_err(|e| e.to_string())?;
    runtime.block_on(async {
        let listener = tokio::net::UnixListener::from_std(listener).map_err(|e| e.to_string())?;
        eprintln!("posthold panel: {name} on {path}");
        axum::serve(listener, app).await.map_err(|e| e.to_string())
    })
}

/// The router for the panel's hostname.
pub fn router(server: &Fqdn, name: &Fqdn) -> Router {
    let key = std::fs::read_to_string(paths::PANEL_KEY).ok().map(|k| k.trim().as_bytes().to_vec()).filter(|k| !k.is_empty());
    let panel = Arc::new(Panel::new(server, name, key, PathBuf::from(paths::PANEL_QUEUE), PathBuf::from(paths::PANEL_SESSIONS)));
    let app = |path: &'static str| {
        let to = format!("https://{server}{path}");
        get(move || async move { Redirect::to(&to) })
    };
    Router::new()
        .route("/", get(status))
        .route("/signin", get(signin))
        .route("/signin/done", get(signin_done))
        .route("/signout", post(signout))
        .route("/check", post(run_check))
        .route("/dns", get(dns::page))
        .route("/dns/add", post(dns::add))
        .route("/dns/remove", post(dns::remove))
        .route("/websites", get(websites::page))
        .route("/websites/renew", post(websites::renew))
        .route("/websites/add", post(websites::add))
        .route("/backups", get(backups::page))
        .route("/backups/run", post(backups::back_up))
        .route("/backups/local", post(backups::local))
        .route("/webmail", app("/webmail"))
        .route("/users", app("/admin"))
        .route("/account", app("/account"))
        .route("/assets/{*path}", get(asset))
        .fallback(|| async { StatusCode::NOT_FOUND })
        .layer(axum::middleware::map_response(headers))
        .with_state(panel)
}

/// No framing, no caching, nothing loaded from elsewhere.
async fn headers(mut res: Response) -> Response {
    let h = res.headers_mut();
    // Fonts set their own; every page is fresh.
    h.entry(header::CACHE_CONTROL).or_insert(HeaderValue::from_static("no-store"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    // Not no-referrer: with it, browsers send `Origin: null` on the panel's own form posts.
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("same-origin"));
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'self'; font-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        ),
    );
    h.insert(header::STRICT_TRANSPORT_SECURITY, HeaderValue::from_static("max-age=31536000"));
    res
}

// ---------- pages ----------

#[derive(Template)]
#[template(path = "panel/status.html")]
struct StatusPage {
    user: String,
    csrf: String,
    running: bool,
    /// The button's text: "Checking…" during a check, else "Run check now".
    button: &'static str,
    headline: String,
    subline: String,
    /// The pigeon: `ok`, `wait` or `fail`.
    mood: &'static str,
    mood_label: &'static str,
    error: Option<String>,
    problems: Vec<Item>,
    waiting: Vec<Item>,
    registrar: Vec<Ds>,
    passing_title: String,
    areas: Vec<Area>,
}

#[derive(Template)]
#[template(path = "panel/message.html")]
struct MessagePage<'a> {
    title: &'a str,
    text: &'a str,
}

/// A finding that needs the admin or waits, in plain words where its check has them.
struct Item {
    class: &'static str,
    level: &'static str,
    title: String,
    detail: Option<String>,
    /// The line `check` prints, shown under the title unless it is the title.
    raw: String,
    show_raw: bool,
    command: Option<String>,
    url: Option<String>,
}

impl From<&Finding> for Item {
    fn from(f: &Finding) -> Item {
        let (class, level) = match f.level {
            Level::Fail => ("fail", "FAIL"),
            Level::Warn => ("warn", "WARN"),
            Level::Wait => ("wait", "WAIT"),
            Level::Ok => ("ok", "OK"),
            Level::Info => ("info", "INFO"),
        };
        let raw = format!("{}: {}", f.component, f.message);
        let (title, detail, fix) = match &f.help {
            Some(h) => (h.title.clone(), Some(h.detail.clone()), h.fix.clone()),
            None => (raw.clone(), None, None),
        };
        let (command, url) = match fix {
            Some(Fix::Run { command }) => (Some(command), None),
            Some(Fix::Open { url }) => (None, Some(url)),
            None => (None, None),
        };
        Item { class, level, show_raw: f.help.is_some(), title, detail, raw, command, url }
    }
}

/// The checks that pass, by area, behind "Show all".
struct Area {
    label: &'static str,
    lines: Vec<AreaLine>,
}

struct AreaLine {
    /// A passing check; otherwise an `info` note.
    ok: bool,
    text: String,
}

/// Where a finding's component belongs on the page. Components that are a
/// domain name are its DS line, which [`Report::ds`] also records.
fn area(component: &str) -> &'static str {
    match component {
        "dns" | "dnssec" => "DNS",
        "stalwart" | "dkim" | "mail" => "Mail",
        "web" => "Websites",
        "backup" => "Backups",
        "panel" => "Panel",
        "blocklist" => "Reputation",
        _ => "System",
    }
}

const AREAS: [&str; 7] = ["DNS", "Mail", "Websites", "Backups", "Panel", "Reputation", "System"];

/// One, two, … nine: a headline reads better in words.
fn count(n: usize) -> String {
    const WORDS: [&str; 10] = ["No", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine"];
    WORDS.get(n).map_or_else(|| n.to_string(), |w| w.to_string())
}

impl StatusPage {
    fn new(user: String, csrf: String, running: Option<Request>, saved: Option<panel::Status>, now: u64) -> StatusPage {
        let (mut problems, mut waiting, mut registrar) = (Vec::new(), Vec::new(), Vec::new());
        let mut areas: Vec<Area> = AREAS.iter().map(|&label| Area { label, lines: Vec::new() }).collect();
        let mut passing = 0;
        let mut error = None;
        if let Some(s) = &saved {
            for f in &s.report.findings {
                match f.level {
                    Level::Fail | Level::Warn => problems.push(Item::from(f)),
                    Level::Wait => waiting.push(Item::from(f)),
                    Level::Ok | Level::Info => {
                        let is_ds = f.level == Level::Info && s.report.registrar.iter().any(|d| d.domain == f.component);
                        if is_ds {
                            continue;
                        }
                        passing += usize::from(f.level == Level::Ok);
                        let label = area(&f.component);
                        if let Some(a) = areas.iter_mut().find(|a| a.label == label) {
                            a.lines.push(AreaLine { ok: f.level == Level::Ok, text: f.message.clone() });
                        }
                    }
                }
            }
            // Failures first, then warnings.
            problems.sort_by_key(|i| i.class != "fail");
            registrar = s.report.registrar.clone();
            error = s.report.error.clone();
        }
        areas.retain(|a| !a.lines.is_empty());

        let when = saved.as_ref().map(|s| {
            let by = match s.by {
                Some(panel::By::Nightly) => ", by the nightly check",
                Some(panel::By::Panel) => ", from this panel",
                None => "",
            };
            format!("Checked {}{by}.", ago(now.saturating_sub(s.at)))
        });
        let (headline, subline, mood) = if let Some(r) = &running {
            let wait = if *r == Request::Check { "About half a minute. " } else { "" };
            (r.doing().to_string(), format!("{wait}This page updates when it is done."), "wait")
        } else if let Some(when) = when {
            if error.is_some() {
                ("The check stopped early".to_string(), when, "fail")
            } else if !problems.is_empty() {
                let n = problems.len();
                (format!("{} {} you", count(n), if n == 1 { "thing needs" } else { "things need" }), when, "fail")
            } else if !waiting.is_empty() {
                (
                    "Almost there".to_string(),
                    format!(
                        "Nothing needs you; {} still {}. {when}",
                        count(waiting.len()).to_lowercase(),
                        if waiting.len() == 1 { "waits" } else { "wait" }
                    ),
                    "wait",
                )
            } else {
                ("Everything checks out".to_string(), format!("All {passing} checks pass. {when}"), "ok")
            }
        } else {
            ("Not checked yet".to_string(), "The nightly check runs at 04:30, server time. Or run one now.".to_string(), "wait")
        };
        let mood_label = match mood {
            "ok" => "A happy pigeon",
            "fail" => "A worried pigeon",
            _ => "A waiting pigeon",
        };
        StatusPage {
            user,
            csrf,
            button: if running == Some(Request::Check) { "Checking…" } else { "Run check now" },
            running: running.is_some(),
            headline,
            subline,
            mood,
            mood_label,
            error,
            problems,
            waiting,
            registrar,
            passing_title: format!("{passing} check{} pass{}", if passing == 1 { "" } else { "s" }, if passing == 1 { "es" } else { "" }),
            areas,
        }
    }
}

fn render(t: impl Template) -> Response {
    match t.render() {
        Ok(html) => Html(html).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, format!("page error: {e}")).into_response(),
    }
}

fn message(status: StatusCode, title: &str, text: &str) -> Response {
    (status, render(MessagePage { title, text })).into_response()
}

// ---------- handlers ----------

async fn status(State(p): State<Arc<Panel>>, headers: HeaderMap) -> Response {
    let Some((session, cookie)) = p.session(&headers) else { return Redirect::to("/signin").into_response() };
    let csrf = p.csrf(&cookie);
    render(StatusPage::new(session.user, csrf, panel::running(&p.queue), panel::load_status(), panel::now()))
}

/// Changes with each release, so browsers fetch the new stylesheet.
pub const ASSET_VERSION: &str = env!("CARGO_PKG_VERSION");

/// The stylesheet and fonts, compiled in. The fonts are under the SIL Open
/// Font License 1.1; their licenses are beside them in `assets/fonts`.
async fn asset(axum::extract::Path(path): axum::extract::Path<String>) -> Response {
    let (bytes, kind): (&'static [u8], &str) = match path.as_str() {
        "panel.css" => (include_bytes!("../../assets/panel.css"), "text/css; charset=utf-8"),
        "fonts/alegreya-sans-400.woff2" => (include_bytes!("../../assets/fonts/alegreya-sans-400.woff2"), "font/woff2"),
        "fonts/alegreya-sans-700.woff2" => (include_bytes!("../../assets/fonts/alegreya-sans-700.woff2"), "font/woff2"),
        "fonts/alegreya-sans-800.woff2" => (include_bytes!("../../assets/fonts/alegreya-sans-800.woff2"), "font/woff2"),
        "fonts/fraunces.woff2" => (include_bytes!("../../assets/fonts/fraunces.woff2"), "font/woff2"),
        "fonts/gwendolyn-700.woff2" => (include_bytes!("../../assets/fonts/gwendolyn-700.woff2"), "font/woff2"),
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    ([(header::CONTENT_TYPE, kind), (header::CACHE_CONTROL, "public, max-age=604800")], bytes).into_response()
}

/// Sends the browser to Stalwart's login page.
async fn signin(State(p): State<Arc<Panel>>) -> Response {
    let Some(key) = &p.key else { return not_set_up() };
    let (Ok(state), Ok(verifier)) = (panel::random::<16>(), panel::random::<32>()) else {
        return message(StatusCode::INTERNAL_SERVER_ERROR, "Sign-in failed", "No random source.");
    };
    let attempt = Attempt { state: B64.encode(state), verifier: B64.encode(verifier), expires: panel::now() + SIGNIN_SECS };
    let challenge = B64.encode(Sha256::digest(attempt.verifier.as_bytes()));
    let query = [
        ("response_type", "code"),
        ("client_id", panel::CLIENT_ID),
        ("redirect_uri", &panel::redirect_uri(&p.name)),
        ("scope", SCOPE),
        ("state", &attempt.state),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
    ]
    .iter()
    .map(|(k, v)| format!("{k}={}", encode(v)))
    .collect::<Vec<_>>()
    .join("&");
    let cookie = cookie(SIGNIN_COOKIE, &seal(key, SIGNIN_COOKIE, &attempt), SIGNIN_SECS);
    ([(header::SET_COOKIE, cookie)], Redirect::to(&format!("https://{}/login?{query}", p.server))).into_response()
}

#[derive(Deserialize)]
struct Done {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

/// Stalwart sends the browser back here with a code.
async fn signin_done(State(p): State<Arc<Panel>>, headers: HeaderMap, Query(done): Query<Done>) -> Response {
    let Some(key) = &p.key else { return not_set_up() };
    let attempt: Option<Attempt> =
        read_cookie(&headers, SIGNIN_COOKIE).and_then(|c| open(key, SIGNIN_COOKIE, c)).filter(|a: &Attempt| a.expires > panel::now());
    let clear = cookie(SIGNIN_COOKIE, "", 0);
    let fail = |text: &str| {
        eprintln!("posthold panel: sign-in refused: {text}");
        ([(header::SET_COOKIE, clear.clone())], message(StatusCode::FORBIDDEN, "Not signed in", text)).into_response()
    };
    if let Some(error) = &done.error {
        // It comes from the address bar: no control characters into the journal, and short.
        let error: String = error.chars().filter(|c| !c.is_control()).take(100).collect();
        return fail(&format!("Stalwart ended the sign-in ({error})."));
    }
    let (Some(attempt), Some(code), Some(state)) = (attempt, done.code, done.state) else {
        return fail("The sign-in expired or came from another browser. Try again.");
    };
    if state != attempt.state {
        return fail("The sign-in did not match this browser. Try again.");
    }
    let redirect = panel::redirect_uri(&p.name);
    let who = tokio::task::spawn_blocking(move || -> Result<(String, bool), String> {
        let token = Stalwart::redeem_code(panel::CLIENT_ID, &code, &attempt.verifier, &redirect)?;
        let s = Stalwart::bearer(&token);
        s.username().and_then(|user| s.is_admin().map(|admin| (user, admin)))
    })
    .await
    .map_err(|e| e.to_string())
    .and_then(|r| r);
    match who {
        Ok((user, true)) => {
            eprintln!("posthold panel: {user} signed in");
            let Some(sign_outs) = p.sign_outs(&user) else {
                return fail("The panel cannot read its record of sign-outs; see `journalctl -u posthold-panel`.");
            };
            let session = Session { user, expires: panel::now() + SESSION_SECS, sign_outs };
            let set = cookie(SESSION_COOKIE, &seal(key, SESSION_COOKIE, &session), SESSION_SECS);
            let mut res = Redirect::to("/").into_response();
            res.headers_mut().append(header::SET_COOKIE, HeaderValue::from_str(&set).expect("cookie is ASCII"));
            res.headers_mut().append(header::SET_COOKIE, HeaderValue::from_str(&clear).expect("cookie is ASCII"));
            res
        }
        Ok((user, false)) => fail(&format!("{user} is not an administrator of this server.")),
        Err(e) => {
            eprintln!("posthold panel: sign-in failed: {e}");
            fail("Stalwart did not confirm the sign-in. Try again.")
        }
    }
}

#[derive(Deserialize)]
struct Csrf {
    csrf: String,
}

async fn signout(State(p): State<Arc<Panel>>, headers: HeaderMap, Form(form): Form<Csrf>) -> Response {
    // Signed, current and posted from the panel, even if the record of
    // sign-outs cannot be read: this browser's cookie goes either way.
    let Some(session) = p.posted(&headers, &form.csrf, p.signed_cookie(&headers)) else { return p.refused(&headers) };
    let clear = cookie(SESSION_COOKIE, "", 0);
    let text = match p.sign_out(&session) {
        Ok(false) => "You are signed out of the panel.",
        Ok(true) => {
            eprintln!("posthold panel: {} signed out", session.user);
            "You are signed out of the panel, in every browser."
        }
        Err(e) => {
            eprintln!("posthold panel: cannot record the sign-out of {}: {e}", session.user);
            "You are signed out in this browser. Other browsers may still be signed in: the sign-out could not be saved."
        }
    };
    ([(header::SET_COOKIE, clear)], message(StatusCode::OK, "Signed out", text)).into_response()
}

async fn run_check(State(p): State<Arc<Panel>>, headers: HeaderMap, Form(form): Form<Csrf>) -> Response {
    let Some(session) = p.post_session(&headers, &form.csrf) else { return p.refused(&headers) };
    if !panel::busy(&p.queue) {
        match panel::enqueue(&p.queue, &session.user, Request::Check) {
            Ok(()) => eprintln!("posthold panel: {} asked for a check", session.user),
            Err(e) => {
                eprintln!("posthold panel: cannot queue a check: {e}");
                return message(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Check not started",
                    "The request could not be queued; see `journalctl -u posthold-panel`.",
                );
            }
        }
    }
    Redirect::to("/").into_response()
}

fn not_set_up() -> Response {
    message(StatusCode::SERVICE_UNAVAILABLE, "Panel not set up", "Run `posthold apply` on the server.")
}

// ---------- sessions ----------

#[derive(Serialize, Deserialize)]
struct Session {
    #[serde(rename = "u")]
    user: String,
    #[serde(rename = "e")]
    expires: u64,
    /// The user's sign-outs when it was made: a sign-out since ends it.
    #[serde(rename = "n")]
    sign_outs: u64,
}

/// One sign-in in progress: what the browser must bring back.
#[derive(Serialize, Deserialize)]
struct Attempt {
    #[serde(rename = "s")]
    state: String,
    #[serde(rename = "v")]
    verifier: String,
    #[serde(rename = "e")]
    expires: u64,
}

impl Panel {
    fn new(server: &Fqdn, name: &Fqdn, key: Option<Vec<u8>>, queue: PathBuf, sessions: PathBuf) -> Panel {
        Panel { server: server.clone(), name: name.clone(), key, queue, sessions, writing: std::sync::Mutex::new(()) }
    }

    /// Every user's sign-outs. `apply` creates the file with the key, so a
    /// missing or unreadable one is an error, which refuses every session
    /// rather than bringing back ones that were ended; `apply` then replaces
    /// the key.
    fn read_sign_outs(&self) -> Result<SignOuts, String> {
        let path = self.sessions.join(SIGN_OUTS);
        let read = std::fs::read(&path)
            .map_err(|e| format!("{}: {e}; `posthold apply` makes a new one and signs everyone out", path.display()))
            .and_then(|bytes| serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", path.display())));
        if let Err(e) = &read {
            eprintln!("posthold panel: every session refused until this is fixed: {e}");
        }
        read
    }

    /// How many times `user` signed out; `None` when that is unknown.
    fn sign_outs(&self, user: &str) -> Option<u64> {
        Some(self.read_sign_outs().ok()?.get(user).copied().unwrap_or(0))
    }

    /// The signed-in session and its cookie, if the cookie is valid and
    /// current, and its user has not signed out since.
    fn session(&self, headers: &HeaderMap) -> Option<(Session, String)> {
        let (s, c) = self.signed_cookie(headers)?;
        (s.sign_outs == self.sign_outs(&s.user)?).then_some((s, c))
    }

    /// The session cookie, if this panel signed it and it has not expired;
    /// sign-outs are not looked at.
    fn signed_cookie(&self, headers: &HeaderMap) -> Option<(Session, String)> {
        let key = self.key.as_ref()?;
        let c = read_cookie(headers, SESSION_COOKIE)?;
        let s: Session = open(key, SESSION_COOKIE, c)?;
        (s.expires > panel::now()).then(|| (s, c.to_string()))
    }

    /// Ends every session of the user made until now, on disk before it
    /// says so, so a power loss right after cannot bring them back. A session
    /// already ended, such as an old page's form, ends nothing more:
    /// `Ok(false)`.
    fn sign_out(&self, session: &Session) -> Result<bool, String> {
        let _writing = self.writing.lock().map_err(|e| e.to_string())?;
        let mut next = self.read_sign_outs()?;
        let count = next.entry(session.user.clone()).or_insert(0);
        if *count != session.sign_outs {
            return Ok(false);
        }
        *count += 1;
        let text = serde_json::to_vec(&next).map_err(|e| e.to_string())?;
        let path = self.sessions.join(SIGN_OUTS);
        let staged = self.sessions.join(format!("{SIGN_OUTS}.new"));
        let failed = |e: std::io::Error| format!("{}: {e}", path.display());
        let mut file = std::fs::File::create(&staged).map_err(failed)?;
        std::io::Write::write_all(&mut file, &text).and_then(|()| file.sync_all()).map_err(failed)?;
        std::fs::rename(&staged, &path).map_err(failed)?;
        std::fs::File::open(&self.sessions).and_then(|d| d.sync_all()).map_err(failed)?;
        Ok(true)
    }

    /// The session for a form post: the cookie, the form's CSRF token, and,
    /// when the browser sends one, an Origin of this panel. `Origin: null`
    /// (privacy settings, some extensions) proves nothing either way, so the
    /// CSRF token decides.
    fn post_session(&self, headers: &HeaderMap, csrf: &str) -> Option<Session> {
        self.posted(headers, csrf, self.session(headers))
    }

    /// `session`, if the post came from this panel with its CSRF token.
    fn posted(&self, headers: &HeaderMap, csrf: &str, session: Option<(Session, String)>) -> Option<Session> {
        if let Some(origin) = headers.get(header::ORIGIN)
            && origin.as_bytes() != b"null"
            && origin.as_bytes() != format!("https://{}", self.name).as_bytes()
        {
            return None;
        }
        let (session, cookie) = session?;
        verify(self.key.as_ref()?, "csrf", cookie.as_bytes(), &B64.decode(csrf).ok()?).then_some(session)
    }

    /// A refused form post: said plainly when the user is signed in, so a
    /// stale page is not mistaken for a click that did nothing.
    fn refused(&self, headers: &HeaderMap) -> Response {
        match self.session(headers) {
            Some(_) => message(
                StatusCode::FORBIDDEN,
                "Form expired",
                "The page was out of date or came from another site. Reload the panel and try again.",
            ),
            None => Redirect::to("/").into_response(),
        }
    }

    /// The CSRF token for forms in a page served with this session cookie.
    fn csrf(&self, cookie: &str) -> String {
        self.key.as_ref().map(|k| B64.encode(mac(k, "csrf", cookie.as_bytes()))).unwrap_or_default()
    }
}

/// HMAC-SHA256 of `data`, bound to `purpose`.
fn hmac(key: &[u8], purpose: &str, data: &[u8]) -> Hmac<Sha256> {
    let mut m = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes any key length");
    m.update(purpose.as_bytes());
    m.update(b"\0");
    m.update(data);
    m
}

fn mac(key: &[u8], purpose: &str, data: &[u8]) -> Vec<u8> {
    hmac(key, purpose, data).finalize().into_bytes().to_vec()
}

/// Compares in constant time.
fn verify(key: &[u8], purpose: &str, data: &[u8], tag: &[u8]) -> bool {
    hmac(key, purpose, data).verify_slice(tag).is_ok()
}

/// `value` as `<payload>.<mac>`, bound to `purpose` so a cookie of one kind
/// is never accepted as another.
fn seal<T: Serialize>(key: &[u8], purpose: &str, value: &T) -> String {
    let payload = B64.encode(serde_json::to_vec(value).expect("serializable"));
    let tag = B64.encode(mac(key, purpose, payload.as_bytes()));
    format!("{payload}.{tag}")
}

fn open<T: DeserializeOwned>(key: &[u8], purpose: &str, sealed: &str) -> Option<T> {
    let (payload, tag) = sealed.split_once('.')?;
    if !verify(key, purpose, payload.as_bytes(), &B64.decode(tag).ok()?) {
        return None;
    }
    serde_json::from_slice(&B64.decode(payload).ok()?).ok()
}

fn read_cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|c| c.trim().split_once('='))
        .find(|(n, _)| *n == name)
        .map(|(_, v)| v)
}

/// Lax, so the browser brings it back from Stalwart's login page when the
/// mail hostname is on another site than the panel. `__Host-` cookies need
/// `Path=/`, `Secure` and no `Domain`.
fn cookie(name: &str, value: &str, max_age: u64) -> String {
    format!("{name}={value}; Path=/; Max-Age={max_age}; HttpOnly; Secure; SameSite=Lax")
}

/// Each user's sign-outs, as `sign-outs.json` holds them.
type SignOuts = std::collections::HashMap<String, u64>;

/// Percent-encodes everything but the unreserved characters.
fn encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// One change at a time: a form posted while another request waits or runs
/// is refused, and says so, rather than dropped.
fn wait_for(running: Option<&Request>) -> Option<String> {
    running.map(|r| format!("Another request is running ({}). Try again when it is done.", r.doing()))
}

/// "3 minutes ago", for the status page.
fn ago(secs: u64) -> String {
    let (n, unit) = match secs {
        0..60 => return "just now".into(),
        60..3600 => (secs / 60, "minute"),
        3600..86400 => (secs / 3600, "hour"),
        _ => (secs / 86400, "day"),
    };
    format!("{n} {unit}{} ago", if n == 1 { "" } else { "s" })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_values_are_bound_to_key_and_purpose() {
        let s = Session { user: "admin".into(), expires: 9, sign_outs: 0 };
        let sealed = seal(b"key", SESSION_COOKIE, &s);
        let back: Session = open(b"key", SESSION_COOKIE, &sealed).unwrap();
        assert_eq!((back.user.as_str(), back.expires), ("admin", 9));
        assert!(open::<Session>(b"other", SESSION_COOKIE, &sealed).is_none());
        assert!(open::<Attempt>(b"key", SIGNIN_COOKIE, &sealed).is_none());
        let (payload, tag) = sealed.split_once('.').unwrap();
        let forged = format!("{}.{tag}", B64.encode(br#"{"u":"root","e":9}"#));
        assert!(open::<Session>(b"key", SESSION_COOKIE, &forged).is_none());
        assert!(open::<Session>(b"key", SESSION_COOKIE, payload).is_none());
    }

    #[test]
    fn posts_need_the_session_csrf_and_origin() {
        let dir = std::env::temp_dir().join(format!("posthold-sessions-posts-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(SIGN_OUTS), "{}").unwrap();
        let p = Panel::new(&name("mail.example.org"), &name("admin.example.org"), Some(b"key".to_vec()), PathBuf::new(), dir.clone());
        let c = seal(b"key", SESSION_COOKIE, &Session { user: "admin".into(), expires: u64::MAX, sign_outs: 0 });
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, HeaderValue::from_str(&format!("other=1; {SESSION_COOKIE}={c}")).unwrap());
        let token = p.csrf(&c);
        assert!(p.post_session(&h, &token).is_some());
        assert!(p.post_session(&h, "AAAA").is_none());
        h.insert(header::ORIGIN, HeaderValue::from_static("https://evil.example"));
        assert!(p.post_session(&h, &token).is_none());
        h.insert(header::ORIGIN, HeaderValue::from_static("https://admin.example.org"));
        assert!(p.post_session(&h, &token).is_some());
        // Some browsers send `Origin: null`: the token still decides.
        h.insert(header::ORIGIN, HeaderValue::from_static("null"));
        assert!(p.post_session(&h, &token).is_some());
        assert!(p.post_session(&h, "AAAA").is_none());
        let expired = seal(b"key", SESSION_COOKIE, &Session { user: "admin".into(), expires: 1, sign_outs: 0 });
        h.insert(header::COOKIE, HeaderValue::from_str(&format!("{SESSION_COOKIE}={expired}")).unwrap());
        assert!(p.session(&h).is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn signing_out_ends_every_session_of_that_user() {
        let dir = std::env::temp_dir().join(format!("posthold-sessions-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let panel =
            || Panel::new(&name("mail.example.org"), &name("admin.example.org"), Some(b"key".to_vec()), PathBuf::new(), dir.clone());
        // No record at all refuses everyone: `apply` makes one with the key.
        let _ = std::fs::remove_file(dir.join(SIGN_OUTS));
        assert_eq!(panel().sign_outs("admin"), None);
        std::fs::write(dir.join(SIGN_OUTS), "{}").unwrap();
        let p = panel();
        let headers = |user: &str, sign_outs| {
            let c = seal(b"key", SESSION_COOKIE, &Session { user: user.into(), expires: u64::MAX, sign_outs });
            let mut h = HeaderMap::new();
            h.insert(header::COOKIE, HeaderValue::from_str(&format!("{SESSION_COOKIE}={c}")).unwrap());
            h
        };
        let (here, elsewhere, other) = (headers("admin", 0), headers("admin", 0), headers("other", 0));
        assert!(p.session(&here).is_some());
        let session = |user: &str, sign_outs| Session { user: user.into(), expires: u64::MAX, sign_outs };
        assert!(p.sign_out(&session("admin", 0)).unwrap());
        assert!(!p.sign_out(&session("admin", 0)).unwrap(), "an old page's form ends nothing more");
        assert!(p.session(&here).is_none() && p.session(&elsewhere).is_none());
        assert!(p.session(&other).is_some(), "another user stays signed in");
        assert_eq!(p.sign_outs("admin"), Some(1));
        assert!(p.session(&headers("admin", 1)).is_some(), "a new sign-in works");
        // A restarted panel remembers.
        let again = panel();
        assert!(again.session(&here).is_none() && again.session(&other).is_some());
        // An unreadable record refuses everyone rather than forgetting sign-outs,
        // in a running panel too, and a repair counts at once.
        let good = std::fs::read(dir.join(SIGN_OUTS)).unwrap();
        std::fs::write(dir.join(SIGN_OUTS), "not json").unwrap();
        assert!(p.session(&other).is_none() && p.session(&headers("admin", 1)).is_none());
        assert!(p.sign_out(&session("other", 0)).is_err());
        assert_eq!(std::fs::read_to_string(dir.join(SIGN_OUTS)).unwrap(), "not json", "a sign-out does not overwrite it");
        std::fs::write(dir.join(SIGN_OUTS), good).unwrap();
        assert!(p.session(&headers("admin", 1)).is_some() && p.session(&other).is_some());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_failed_sign_out_changes_nothing() {
        let dir = std::env::temp_dir().join(format!("posthold-sessions-failed-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(SIGN_OUTS), "{}").unwrap();
        // The staged file cannot be made: a folder is in its place.
        std::fs::create_dir_all(dir.join(format!("{SIGN_OUTS}.new"))).unwrap();
        let p = Panel::new(&name("mail.example.org"), &name("admin.example.org"), Some(b"key".to_vec()), PathBuf::new(), dir.clone());
        assert!(p.sign_out(&Session { user: "admin".into(), expires: u64::MAX, sign_outs: 0 }).is_err());
        assert_eq!(p.sign_outs("admin"), Some(0), "nothing was recorded");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn cookies_are_host_only() {
        for name in [SESSION_COOKIE, SIGNIN_COOKIE] {
            let c = cookie(name, "v", 60);
            assert!(name.starts_with("__Host-") && c.contains("; Path=/;") && c.contains("Secure") && !c.contains("Domain"), "{c}");
        }
    }

    #[test]
    fn helpers() {
        assert_eq!(encode("https://a.b/c d"), "https%3A%2F%2Fa.b%2Fc%20d");
        assert_eq!(ago(5), "just now");
        assert_eq!(ago(61), "1 minute ago");
        assert_eq!(ago(7200), "2 hours ago");
        assert_eq!(ago(3 * 86400), "3 days ago");
    }

    /// A server with one failing backup, a pending certificate and DKIM key, and the rest passing.
    fn sample() -> panel::Status {
        use crate::findings::{Fix, Report};
        let mut r = Report::default();
        r.check(true, "dns", "posthold.org NS served");
        r.check(true, "dns", "Knot answers on 203.0.113.10 over UDP");
        r.ds("posthold.org", "23131 13 2 ABCDEF");
        r.check(true, "stalwart", "certificate for mail.posthold.org, 74 days left");
        r.check(true, "dkim", "posthold.org: key 202612r active");
        r.push(Level::Wait, "dkim", "example.org: key 202612e pending; mail from example.org is unsigned until a key is active").help(
            "example.org's signing key is pending",
            "Mail from example.org goes out unsigned until Stalwart sees the key in DNS and turns it on.",
        );
        r.check(true, "web", "nginx running");
        r.push(Level::Wait, "web", "example.org: the certificate waits until resolvers see this server's nameservers").help(
            "example.org's certificate waits for its nameservers",
            "Resolvers don't see this server as example.org's nameserver yet.",
        );
        r.check(true, "backup", "local: newest snapshot is 13 h old (limit 26 h)");
        r.check(false, "backup", "S3: newest snapshot is 61 h old (limit 26 h)")
            .help("The off-site copy is 61 hours old", "The nightly backup should keep it under 26 hours. Its log says why it didn't.")
            .fix(Fix::run("journalctl -u posthold-backup"));
        r.push(Level::Warn, "blocklist", "203.0.113.10 is listed on PSBL; ask for removal at https://psbl.org/")
            .help("203.0.113.10 is on the PSBL blocklist", "Some receivers reject mail from listed addresses.")
            .fix(Fix::Open { url: "https://psbl.org/".into() });
        r.check(false, "firewall", "posthold ruleset loaded");
        r.push(Level::Info, "blocklist", "could not check URIBL: timed out");
        r.check(true, "system", "hostname is mail.posthold.org");
        panel::Status { at: 1000, by: Some(panel::By::Nightly), report: r }
    }

    fn page(running: bool, saved: Option<panel::Status>) -> StatusPage {
        let running = running.then_some(Request::Check);
        StatusPage::new("admin@posthold.org".into(), "token".into(), running, saved, 1000 + 3 * 3600)
    }

    #[test]
    fn status_puts_problems_first_in_plain_words() {
        let p = page(false, Some(sample()));
        assert_eq!(p.headline, "Three things need you");
        assert_eq!(p.subline, "Checked 3 hours ago, by the nightly check.");
        assert_eq!(p.mood, "fail");
        let titles: Vec<&str> = p.problems.iter().map(|i| i.title.as_str()).collect();
        // Failures before warnings; without help, the raw line is the title.
        assert_eq!(
            titles,
            ["The off-site copy is 61 hours old", "firewall: posthold ruleset loaded", "203.0.113.10 is on the PSBL blocklist"]
        );
        assert_eq!(p.problems[0].command.as_deref(), Some("journalctl -u posthold-backup"));
        assert!(p.problems[0].show_raw && !p.problems[1].show_raw);
        assert_eq!(p.problems[2].url.as_deref(), Some("https://psbl.org/"));
        assert_eq!(p.waiting.len(), 2);
        assert_eq!(p.registrar, [Ds { domain: "posthold.org".into(), record: "23131 13 2 ABCDEF".into() }]);
        // DS lines go to the registrar box, not the list; info notes do not count as passing.
        assert_eq!(p.passing_title, "7 checks pass");
        let labels: Vec<&str> = p.areas.iter().map(|a| a.label).collect();
        assert_eq!(labels, ["DNS", "Mail", "Websites", "Backups", "Reputation", "System"]);
        assert!(p.areas.iter().all(|a| a.lines.iter().all(|l| !l.text.starts_with("DS "))));
        let html = p.render().unwrap();
        assert!(html.contains("journalctl -u posthold-backup") && html.contains("For your registrar") && !html.contains("style="));
    }

    #[test]
    fn status_headlines() {
        assert_eq!(page(true, Some(sample())).headline, "Checking your server…");
        let backing_up = StatusPage::new("a".into(), "t".into(), Some(Request::Backup), Some(sample()), 1000);
        assert_eq!(
            (backing_up.headline.as_str(), backing_up.subline.as_str(), backing_up.button),
            ("Backing up…", "This page updates when it is done.", "Run check now")
        );
        assert!(backing_up.running);
        assert_eq!(page(false, None).headline, "Not checked yet");
        let mut waiting = sample();
        waiting.report.findings.retain(|f| !matches!(f.level, Level::Fail | Level::Warn));
        assert_eq!(page(false, Some(waiting.clone())).headline, "Almost there");
        waiting.report.findings.retain(|f| f.level != Level::Wait);
        let clear = page(false, Some(waiting));
        assert_eq!((clear.headline.as_str(), clear.mood), ("Everything checks out", "ok"));
        let mut stopped = sample();
        stopped.report.error = Some("JMAP request failed".into());
        stopped.by = None;
        let p = page(false, Some(stopped));
        assert_eq!((p.headline.as_str(), p.subline.as_str()), ("The check stopped early", "Checked 3 hours ago."));
    }

    #[tokio::test]
    async fn assets_are_served_and_others_are_not() {
        let css = asset(axum::extract::Path("panel.css".into())).await;
        assert_eq!(css.headers()[header::CONTENT_TYPE], "text/css; charset=utf-8");
        let font = asset(axum::extract::Path("fonts/fraunces.woff2".into())).await;
        assert_eq!(font.headers()[header::CONTENT_TYPE], "font/woff2");
        assert_eq!(asset(axum::extract::Path("../Cargo.toml".into())).await.status(), StatusCode::NOT_FOUND);
    }

    /// Writes the status page in each state, with its assets, for a look in a
    /// browser: `POSTHOLD_PREVIEW=/some/dir cargo test preview -- --ignored`.
    #[test]
    #[ignore]
    fn preview() {
        let Ok(dir) = std::env::var("POSTHOLD_PREVIEW") else { return };
        let dir = std::path::Path::new(&dir);
        std::fs::create_dir_all(dir.join("assets/fonts")).unwrap();
        std::fs::copy("assets/panel.css", dir.join("assets/panel.css")).unwrap();
        for f in std::fs::read_dir("assets/fonts").unwrap() {
            let f = f.unwrap();
            std::fs::copy(f.path(), dir.join("assets/fonts").join(f.file_name())).unwrap();
        }
        let mut clear = sample();
        clear.report.findings.retain(|f| matches!(f.level, Level::Ok | Level::Info));
        for (name, p) in [
            ("problems", page(false, Some(sample()))),
            ("running", page(true, Some(sample()))),
            ("clear", page(false, Some(clear))),
            ("never", page(false, None)),
        ] {
            std::fs::write(dir.join(format!("{name}.html")), p.render().unwrap()).unwrap();
        }
        std::fs::write(
            dir.join("message.html"),
            MessagePage { title: "Not signed in", text: "admin@example.net is not an administrator of this server." }.render().unwrap(),
        )
        .unwrap();
    }

    fn name(s: &str) -> Fqdn {
        Fqdn::try_from(s.to_string()).unwrap()
    }
}
