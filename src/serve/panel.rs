//! The panel at `admin.<primary domain>`: sign-in through Stalwart, the
//! status page, and redirects to Stalwart's own web apps.
//!
//! Sign-in is OAuth with PKCE against Stalwart, which shows its own login
//! page; the panel never sees a password. After sign-in the panel asks
//! Stalwart, with the user's token, for the system settings: only an
//! administrator may read them. Then it revokes the token and keeps a signed
//! cookie for [`SESSION_SECS`].
//!
//! Every change goes to root through the queue (see [`crate::panel`]).

use crate::{
    config::Fqdn,
    findings::{Finding, Level},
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
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::{path::PathBuf, sync::Arc};

/// How long a sign-in lasts.
const SESSION_SECS: u64 = 12 * 3600;
/// How long Stalwart's login page may take.
const SIGNIN_SECS: u64 = 10 * 60;
const SESSION_COOKIE: &str = "posthold_session";
const SIGNIN_COOKIE: &str = "posthold_signin";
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
}

/// The router for the panel's hostname.
pub fn router(server: &Fqdn, name: &Fqdn) -> Router {
    let key = std::fs::read_to_string(paths::PANEL_KEY).ok().map(|k| k.trim().as_bytes().to_vec()).filter(|k| !k.is_empty());
    let panel = Arc::new(Panel { server: server.clone(), name: name.clone(), key, queue: PathBuf::from(paths::PANEL_QUEUE) });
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
        .route("/webmail", app("/webmail"))
        .route("/users", app("/admin"))
        .route("/account", app("/account"))
        .fallback(|| async { StatusCode::NOT_FOUND })
        .layer(axum::middleware::map_response(headers))
        .with_state(panel)
}

/// No framing, no caching, nothing loaded from elsewhere.
async fn headers(mut res: Response) -> Response {
    let h = res.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    // Not no-referrer: with it, browsers send `Origin: null` on the panel's own form posts.
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("same-origin"));
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"),
    );
    h.insert(header::STRICT_TRANSPORT_SECURITY, HeaderValue::from_static("max-age=31536000"));
    res
}

// ---------- pages ----------

#[derive(Template)]
#[template(path = "panel/status.html")]
struct StatusPage {
    server: String,
    user: String,
    csrf: String,
    checked: Option<String>,
    running: bool,
    error: Option<String>,
    problems: Vec<Line>,
    waiting: Vec<Line>,
    all: Vec<Line>,
}

#[derive(Template)]
#[template(path = "panel/message.html")]
struct MessagePage<'a> {
    server: &'a str,
    title: &'a str,
    text: &'a str,
}

/// One finding as the page shows it.
struct Line {
    class: &'static str,
    level: &'static str,
    component: String,
    message: String,
}

impl From<&Finding> for Line {
    fn from(f: &Finding) -> Line {
        let (class, level) = match f.level {
            Level::Ok => ("ok", "ok"),
            Level::Fail => ("fail", "fail"),
            Level::Warn => ("warn", "warn"),
            Level::Wait => ("wait", "wait"),
            Level::Info => ("info", "info"),
        };
        Line { class, level, component: f.component.clone(), message: f.message.clone() }
    }
}

fn render(t: impl Template) -> Response {
    match t.render() {
        Ok(html) => Html(html).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, format!("page error: {e}")).into_response(),
    }
}

fn message(p: &Panel, status: StatusCode, title: &str, text: &str) -> Response {
    (status, render(MessagePage { server: p.server.as_str(), title, text })).into_response()
}

// ---------- handlers ----------

async fn status(State(p): State<Arc<Panel>>, headers: HeaderMap) -> Response {
    let Some((session, cookie)) = p.session(&headers) else { return Redirect::to("/signin").into_response() };
    let running = panel::busy(&p.queue);
    let saved = panel::load_status();
    let now = panel::now();
    let (mut problems, mut waiting, mut all) = (Vec::new(), Vec::new(), Vec::new());
    if let Some(s) = &saved {
        for f in &s.report.findings {
            match f.level {
                Level::Fail | Level::Warn => problems.push(Line::from(f)),
                Level::Wait => waiting.push(Line::from(f)),
                _ => {}
            }
            all.push(Line::from(f));
        }
        // Failures first, then warnings.
        problems.sort_by_key(|l| l.level != "fail");
    }
    render(StatusPage {
        server: p.server.to_string(),
        user: session.user,
        csrf: p.csrf(&cookie),
        checked: saved.as_ref().map(|s| ago(now.saturating_sub(s.at))),
        running,
        error: saved.and_then(|s| s.report.error),
        problems,
        waiting,
        all,
    })
}

/// Sends the browser to Stalwart's login page.
async fn signin(State(p): State<Arc<Panel>>) -> Response {
    let Some(key) = &p.key else { return not_set_up(&p) };
    let (Ok(state), Ok(verifier)) = (panel::random::<16>(), panel::random::<32>()) else {
        return message(&p, StatusCode::INTERNAL_SERVER_ERROR, "Sign-in failed", "No random source.");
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
    let cookie = cookie(SIGNIN_COOKIE, &seal(key, SIGNIN_COOKIE, &attempt), "/signin", SIGNIN_SECS);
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
    let Some(key) = &p.key else { return not_set_up(&p) };
    let attempt: Option<Attempt> = read_cookie(&headers, SIGNIN_COOKIE).and_then(|c| open(key, SIGNIN_COOKIE, c)).filter(|a: &Attempt| a.expires > panel::now());
    let clear = cookie(SIGNIN_COOKIE, "", "/signin", 0);
    let fail = |text: &str| ([(header::SET_COOKIE, clear.clone())], message(&p, StatusCode::FORBIDDEN, "Not signed in", text)).into_response();
    if done.error.is_some() {
        return fail("Sign-in was cancelled.");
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
        let found = s.username().and_then(|user| s.is_admin().map(|admin| (user, admin)));
        // The panel keeps its own session; the token is not needed past this point.
        if let Err(e) = Stalwart::revoke(panel::CLIENT_ID, &token) {
            eprintln!("posthold serve: panel: token not revoked: {e}");
        }
        found
    })
    .await
    .map_err(|e| e.to_string())
    .and_then(|r| r);
    match who {
        Ok((user, true)) => {
            eprintln!("posthold serve: panel: {user} signed in");
            let session = Session { user, expires: panel::now() + SESSION_SECS };
            let set = cookie(SESSION_COOKIE, &seal(key, SESSION_COOKIE, &session), "/", SESSION_SECS);
            let mut res = Redirect::to("/").into_response();
            res.headers_mut().append(header::SET_COOKIE, HeaderValue::from_str(&set).expect("cookie is ASCII"));
            res.headers_mut().append(header::SET_COOKIE, HeaderValue::from_str(&clear).expect("cookie is ASCII"));
            res
        }
        Ok((user, false)) => {
            eprintln!("posthold serve: panel: {user} is not an administrator");
            fail(&format!("{user} is not an administrator of this server."))
        }
        Err(e) => {
            eprintln!("posthold serve: panel: sign-in failed: {e}");
            fail("Stalwart did not confirm the sign-in. Try again.")
        }
    }
}

#[derive(Deserialize)]
struct Csrf {
    csrf: String,
}

async fn signout(State(p): State<Arc<Panel>>, headers: HeaderMap, Form(form): Form<Csrf>) -> Response {
    if p.post_session(&headers, &form.csrf).is_none() {
        return p.refused(&headers);
    }
    let clear = cookie(SESSION_COOKIE, "", "/", 0);
    ([(header::SET_COOKIE, clear)], message(&p, StatusCode::OK, "Signed out", "You are signed out of the panel.")).into_response()
}

async fn run_check(State(p): State<Arc<Panel>>, headers: HeaderMap, Form(form): Form<Csrf>) -> Response {
    let Some(session) = p.post_session(&headers, &form.csrf) else { return p.refused(&headers) };
    if !panel::busy(&p.queue) {
        match panel::enqueue(&p.queue, Request::Check) {
            Ok(()) => eprintln!("posthold serve: panel: {} asked for a check", session.user),
            Err(e) => {
                eprintln!("posthold serve: panel: cannot queue a check: {e}");
                return message(&p, StatusCode::INTERNAL_SERVER_ERROR, "Check not started", "The request could not be queued; see `journalctl -u posthold-serve`.");
            }
        }
    }
    Redirect::to("/").into_response()
}

fn not_set_up(p: &Panel) -> Response {
    message(p, StatusCode::SERVICE_UNAVAILABLE, "Panel not set up", "Run `posthold apply` on the server.")
}

// ---------- sessions ----------

#[derive(Serialize, Deserialize)]
struct Session {
    #[serde(rename = "u")]
    user: String,
    #[serde(rename = "e")]
    expires: u64,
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
    /// The signed-in session and its cookie, if the cookie is valid and current.
    fn session(&self, headers: &HeaderMap) -> Option<(Session, String)> {
        let key = self.key.as_ref()?;
        let c = read_cookie(headers, SESSION_COOKIE)?;
        let s: Session = open(key, SESSION_COOKIE, c)?;
        (s.expires > panel::now()).then(|| (s, c.to_string()))
    }

    /// The session for a form post: the cookie, the form's CSRF token, and,
    /// when the browser sends one, an Origin of this panel. `Origin: null`
    /// (privacy settings, some extensions) proves nothing either way, so the
    /// CSRF token decides.
    fn post_session(&self, headers: &HeaderMap, csrf: &str) -> Option<Session> {
        if let Some(origin) = headers.get(header::ORIGIN)
            && origin.as_bytes() != b"null"
            && origin.as_bytes() != format!("https://{}", self.name).as_bytes()
        {
            return None;
        }
        let (session, cookie) = self.session(headers)?;
        verify(self.key.as_ref()?, "csrf", cookie.as_bytes(), &B64.decode(csrf).ok()?).then_some(session)
    }

    /// A refused form post: said plainly when the user is signed in, so a
    /// stale page is not mistaken for a click that did nothing.
    fn refused(&self, headers: &HeaderMap) -> Response {
        match self.session(headers) {
            Some(_) => message(self, StatusCode::FORBIDDEN, "Form expired", "The page was out of date or came from another site. Reload the panel and try again."),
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
/// mail hostname is on another site than the panel.
fn cookie(name: &str, value: &str, path: &str, max_age: u64) -> String {
    format!("{name}={value}; Path={path}; Max-Age={max_age}; HttpOnly; Secure; SameSite=Lax")
}

/// Percent-encodes everything but the unreserved characters.
fn encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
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
        let s = Session { user: "admin".into(), expires: 9 };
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
        let p = Panel { server: name("mail.example.org"), name: name("admin.example.org"), key: Some(b"key".to_vec()), queue: PathBuf::new() };
        let c = seal(b"key", SESSION_COOKIE, &Session { user: "admin".into(), expires: u64::MAX });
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
        let expired = seal(b"key", SESSION_COOKIE, &Session { user: "admin".into(), expires: 1 });
        h.insert(header::COOKIE, HeaderValue::from_str(&format!("{SESSION_COOKIE}={expired}")).unwrap());
        assert!(p.session(&h).is_none());
    }

    #[test]
    fn helpers() {
        assert_eq!(encode("https://a.b/c d"), "https%3A%2F%2Fa.b%2Fc%20d");
        assert_eq!(ago(5), "just now");
        assert_eq!(ago(61), "1 minute ago");
        assert_eq!(ago(7200), "2 hours ago");
        assert_eq!(ago(3 * 86400), "3 days ago");
    }

    fn name(s: &str) -> Fqdn {
        Fqdn::try_from(s.to_string()).unwrap()
    }
}
