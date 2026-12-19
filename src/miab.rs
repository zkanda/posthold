//! `posthold migrate`: imports a Mail-in-a-Box STORAGE_ROOT (`/home/user-data`).
//!
//! Reads the data where Mail-in-a-Box keeps it:
//!   mail/users.sqlite         users (SHA512-CRYPT hashes), aliases
//!   mail/mailboxes/<d>/<u>/   Dovecot Maildir++ (folders as `.Name`, flags in file names)
//!   owncloud/owncloud.db      Nextcloud contacts and calendars
//!   dns/custom.yaml           custom DNS records (reported, see design doc)
//! and writes it through the same typed Stalwart interface as `posthold apply`.
//! Passwords move as hashes: users keep their passwords, Posthold never sees them.

use crate::{
    config::Config,
    stalwart::{Stalwart, id, id_str},
};
use registry::{
    schema::structs::{Account, Credential, Domain, EmailAlias, MailingList, PasswordCredential, UserAccount, UserRoles},
    types::{list::List, map::Map},
};
use rusqlite::Connection;
use serde_json::{Value, json};
use std::{collections::BTreeMap, fs, path::Path, time::Instant};

type Result<T> = std::result::Result<T, String>;

struct MiabUser {
    email: String,
    hash: String,
    admin: bool,
    quota_bytes: Option<u64>,
    totp: Option<String>,
}

enum AliasPlan {
    /// One local destination: an alias address on that user.
    OnUser { user: String },
    /// `@domain` to one local user.
    CatchAll { user: String },
    /// Several or external destinations: a Stalwart mailing list.
    List { recipients: Vec<String> },
    /// No destination (send-only address): not migrated.
    SendOnly,
}

pub fn migrate(cfg: &Config, s: &Stalwart, root: &str) -> Result<()> {
    let t0 = Instant::now();
    let root = Path::new(root);
    let db = Connection::open(root.join("mail/users.sqlite")).map_err(|e| format!("users.sqlite: {e}"))?;
    let users = read_users(&db)?;
    let aliases = read_aliases(&db)?;
    let local: Vec<&str> = users.iter().map(|u| u.email.as_str()).collect();

    // Every domain must already be in posthold.toml: Posthold owns domains.
    let mut needed: Vec<String> = users.iter().map(|u| domain_of(&u.email).to_string()).collect();
    needed.extend(aliases.iter().map(|(src, _, _)| domain_of(src).to_string()));
    needed.sort();
    needed.dedup();
    let missing: Vec<&String> = needed.iter().filter(|d| !cfg.domains.iter().any(|c| c.as_str() == *d)).collect();
    if !missing.is_empty() {
        return Err(format!("add these domains to posthold.toml and run `posthold apply` first: {missing:?}"));
    }
    let domains = s.get::<Domain>("Domain")?;
    let domain_id = |d: &str| -> Result<String> {
        domains.iter().find(|o| o.value.name == d).map(|o| o.id.clone()).ok_or(format!("domain {d} not in Stalwart"))
    };

    // Plan aliases before users, so alias addresses are created with their user.
    let mut plans = Vec::new();
    for (src, dst, senders) in &aliases {
        let dests: Vec<String> = dst.split(',').map(|d| d.trim().to_lowercase()).filter(|d| !d.is_empty()).collect();
        let plan = match dests.as_slice() {
            [] => AliasPlan::SendOnly,
            [one] if local.contains(&one.as_str()) && src.starts_with('@') => AliasPlan::CatchAll { user: one.clone() },
            [one] if local.contains(&one.as_str()) => AliasPlan::OnUser { user: one.clone() },
            many => AliasPlan::List { recipients: many.to_vec() },
        };
        plans.push((src.clone(), plan, senders.clone()));
    }

    // Users.
    let existing = s.get::<Account>("Account")?;
    let mut account_ids: BTreeMap<String, String> = BTreeMap::new();
    // Users this run created: their aliases came with them.
    let mut created: Vec<&str> = Vec::new();
    let mut report = Report::default();
    for u in &users {
        let (name, dom) = split(&u.email);
        let did = domain_id(dom)?;
        if let Some(o) = existing.iter().find(|o| matches!(&o.value, Account::User(a) if a.name == name && id_str(&a.domain_id) == did)) {
            account_ids.insert(u.email.clone(), o.id.clone());
            report.skipped.push(format!("user {} exists", u.email));
            continue;
        }
        let mut credentials = List::default();
        credentials.push(Credential::Password(PasswordCredential {
            secret: u.hash.clone(),
            // Not `otp_url`: in Stalwart a TOTP on the password also gates IMAP and
            // SMTP logins, while Mail-in-a-Box only used it for its control panel.
            ..Default::default()
        }));
        if u.totp.is_some() {
            report.manual.push(format!("{}: TOTP not migrated; re-enroll in Stalwart after creating app passwords", u.email));
        }
        let mut alias_list = List::default();
        for (src, plan, _) in &plans {
            if let AliasPlan::OnUser { user } = plan
                && user == &u.email
            {
                let (an, ad) = split(src);
                alias_list.push(EmailAlias { enable: true, name: an.to_string(), domain_id: id(&domain_id(ad)?)?, ..Default::default() });
            }
        }
        let account = Account::User(UserAccount {
            name: name.to_string(),
            domain_id: id(&did)?,
            credentials,
            aliases: alias_list,
            roles: if u.admin { UserRoles::Admin } else { UserRoles::User },
            quotas: serde_json::from_value(match u.quota_bytes {
                Some(b) => json!({ "maxDiskQuota": b }),
                None => json!({}),
            })
            .map_err(|e| e.to_string())?,
            ..Default::default()
        });
        let aid = s.create("Account", &account)?;
        account_ids.insert(u.email.clone(), aid);
        report.users += 1;
        created.push(&u.email);
    }

    // Aliases that are not plain addresses on a user.
    let lists = s.get::<MailingList>("MailingList")?;
    for (src, plan, senders) in &plans {
        if senders.is_some() {
            report.manual.push(format!("{src}: permitted senders are not migrated"));
        }
        match plan {
            AliasPlan::OnUser { user } if created.contains(&user.as_str()) => report.aliases += 1,
            AliasPlan::OnUser { .. } => {}
            AliasPlan::CatchAll { user } => {
                s.update("Domain", &domain_id(domain_of(src))?, json!({ "catchAllAddress": user }))?;
                report.aliases += 1;
            }
            AliasPlan::List { recipients } => {
                let (name, dom) = split(src);
                let did = domain_id(dom)?;
                if lists.iter().any(|l| l.value.name == name && id_str(&l.value.domain_id) == did) {
                    report.skipped.push(format!("list {src} exists"));
                    continue;
                }
                let list = MailingList {
                    name: name.to_string(),
                    domain_id: id(&did)?,
                    recipients: Map::new(recipients.clone()),
                    ..Default::default()
                };
                match s.create("MailingList", &list) {
                    Ok(_) => report.aliases += 1,
                    Err(e) => report.manual.push(format!("{src}: {e}")),
                }
            }
            AliasPlan::SendOnly => report.manual.push(format!("{src}: send-only address, no Stalwart equivalent")),
        }
    }

    // Mail.
    let t_mail = Instant::now();
    for u in &users {
        let (name, dom) = split(&u.email);
        let dir = root.join("mail/mailboxes").join(dom).join(name);
        if dir.is_dir() {
            report.messages += import_maildir(s, &account_ids[&u.email], &dir, &mut report)?;
        }
    }
    let mail_secs = t_mail.elapsed().as_secs_f64();

    // Contacts and calendars from Nextcloud.
    let oc = root.join("owncloud/owncloud.db");
    if oc.exists() {
        let (cards, events) = import_dav(s, &oc, &mut report)?;
        report.cards = cards;
        report.events = events;
    }

    // Custom DNS: Posthold has no zone files; these go into posthold.toml.
    if let Ok(text) = fs::read_to_string(root.join("dns/custom.yaml")) {
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            report.manual.push(format!("custom DNS: {}", line.trim()));
        }
    }
    if root.join("mail/dkim/mail.private").exists() {
        report.manual.push("DKIM selector `mail`: replaced by Stalwart's keys once DNS points at Posthold".into());
    }

    if report.already > 0 {
        report.skipped.push(format!("{} messages an earlier run imported", report.already));
    }
    println!(
        "migrated: {} users, {} aliases, {} messages ({:.0} msg/s), {} contacts, {} events in {:.1}s",
        report.users,
        report.aliases,
        report.messages,
        report.messages as f64 / mail_secs.max(0.001),
        report.cards,
        report.events,
        t0.elapsed().as_secs_f64()
    );
    for m in &report.skipped {
        println!("skipped: {m}");
    }
    for m in &report.manual {
        println!("manual:  {m}");
    }
    Ok(())
}

#[derive(Default)]
struct Report {
    users: usize,
    aliases: usize,
    messages: usize,
    /// Messages an earlier run imported, skipped this time.
    already: usize,
    cards: usize,
    events: usize,
    skipped: Vec<String>,
    manual: Vec<String>,
}

fn read_users(db: &Connection) -> Result<Vec<MiabUser>> {
    let mut stmt = db
        .prepare(
            "SELECT u.email, u.password, u.privileges, u.quota, \
             (SELECT secret FROM mfa m WHERE m.user_id = u.id AND m.type = 'totp' LIMIT 1) \
             FROM users u ORDER BY u.id",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], |r| {
            let hash: String = r.get(1)?;
            let privileges: String = r.get(2)?;
            let quota: String = r.get(3)?;
            Ok(MiabUser {
                email: r.get::<_, String>(0)?.to_lowercase(),
                // Dovecot scheme prefix; Stalwart reads the bare crypt string.
                hash: hash.strip_prefix("{SHA512-CRYPT}").unwrap_or(&hash).to_string(),
                admin: privileges.split('\n').any(|p| p == "admin"),
                quota_bytes: parse_quota(&quota),
                totp: r.get(4)?,
            })
        })
        .map_err(|e| e.to_string())?;
    rows.collect::<std::result::Result<_, _>>().map_err(|e| e.to_string())
}

/// User-defined aliases only. `auto_aliases` (postmaster, abuse, admin) are
/// recreated by Stalwart itself.
fn read_aliases(db: &Connection) -> Result<Vec<(String, String, Option<String>)>> {
    let mut stmt = db.prepare("SELECT source, destination, permitted_senders FROM aliases ORDER BY id").map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?.to_lowercase(), r.get(1)?, r.get(2)?))).map_err(|e| e.to_string())?;
    rows.collect::<std::result::Result<_, _>>().map_err(|e| e.to_string())
}

/// Mail-in-a-Box quotas: "0" (none), or a number with an optional K/M/G/T suffix.
fn parse_quota(q: &str) -> Option<u64> {
    let q = q.trim().to_uppercase();
    let (num, mult) = match q.chars().last()? {
        'K' => (&q[..q.len() - 1], 1u64 << 10),
        'M' => (&q[..q.len() - 1], 1 << 20),
        'G' => (&q[..q.len() - 1], 1 << 30),
        'T' => (&q[..q.len() - 1], 1 << 40),
        _ => (q.as_str(), 1),
    };
    num.parse::<u64>().ok().filter(|n| *n > 0).map(|n| n * mult)
}

fn import_maildir(s: &Stalwart, account: &str, dir: &Path, report: &mut Report) -> Result<usize> {
    let mut mailboxes = MailboxMap::load(s, account)?;
    // Inbox is the Maildir root; folders are `.A`, `.A.B`, ...
    let mut folders = vec![(dir.to_path_buf(), Vec::<String>::new())];
    for e in fs::read_dir(dir).map_err(|e| e.to_string())?.flatten() {
        let n = e.file_name().to_string_lossy().to_string();
        if let Some(rest) = n.strip_prefix('.')
            && e.path().is_dir()
            && !rest.is_empty()
        {
            folders.push((e.path(), rest.split('.').map(str::to_string).collect()));
        }
    }
    folders.sort_by(|a, b| a.1.len().cmp(&b.1.len()).then(a.1.cmp(&b.1)));

    let mut count = 0;
    for (path, parts) in folders {
        let mailbox = mailboxes.ensure(s, account, &parts)?;
        // What an earlier run imported: a repeat run, after the cutover, adds only
        // mail that reached the old server in between.
        let have = imported(s, account, &mailbox)?;
        let mut batch = serde_json::Map::new();
        for sub in ["cur", "new"] {
            let Ok(entries) = fs::read_dir(path.join(sub)) else { continue };
            for e in entries.flatten() {
                let file = e.path();
                let bytes = fs::read(&file).map_err(|e| e.to_string())?;
                let name = e.file_name().to_string_lossy().to_string();
                let mtime = e.metadata().ok().and_then(|m| m.modified().ok());
                if have.contains(&Seen::of(&bytes, &rfc3339(mtime))) {
                    report.already += 1;
                    continue;
                }
                let blob = s.upload(account, "message/rfc822", &bytes)?;
                let mut keywords = serde_json::Map::new();
                if let Some((_, flags)) = name.rsplit_once(":2,") {
                    for (c, k) in [('S', "$seen"), ('F', "$flagged"), ('R', "$answered"), ('D', "$draft")] {
                        if flags.contains(c) {
                            keywords.insert(k.into(), Value::Bool(true));
                        }
                    }
                }
                batch.insert(
                    format!("m{}", batch.len()),
                    json!({ "blobId": blob, "mailboxIds": { &mailbox: true }, "keywords": keywords, "receivedAt": rfc3339(mtime) }),
                );
                if batch.len() == 50 {
                    count += flush(s, account, &mut batch, report)?;
                }
            }
        }
        count += flush(s, account, &mut batch, report)?;
    }
    Ok(count)
}

/// How a repeat run recognizes a message it imported before: its
/// Message-ID, or, without one, when it arrived and its size.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Seen {
    MessageId(String),
    Arrival(String, u64),
}

impl Seen {
    fn of(message: &[u8], received_at: &str) -> Seen {
        match message_id(message) {
            Some(id) => Seen::MessageId(id),
            None => Seen::Arrival(received_at.to_string(), message.len() as u64),
        }
    }
}

/// The Message-ID header's value without angle brackets, as JMAP's
/// `messageId` gives it. Header lines end at the first empty line; a line
/// starting with a space or tab continues the one before.
fn message_id(message: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(message);
    let mut current: Option<String> = None;
    let mut found = None;
    for line in text.split('\n').map(|l| l.trim_end_matches('\r')) {
        if line.starts_with([' ', '\t']) {
            if let Some(c) = current.as_mut() {
                c.push_str(line);
            }
            continue;
        }
        if let Some(field) = current.take()
            && let Some((name, value)) = field.split_once(':')
            && name.trim().eq_ignore_ascii_case("message-id")
        {
            found = Some(value.to_string());
            break;
        }
        if line.is_empty() {
            break;
        }
        current = Some(line.to_string());
    }
    let value = found?;
    let id = value.trim().trim_start_matches('<').split('>').next()?.trim();
    (!id.is_empty()).then(|| id.to_string())
}

/// What `mailbox` already holds, as [`Seen`] keys, a page at a time.
fn imported(s: &Stalwart, account: &str, mailbox: &str) -> Result<std::collections::BTreeSet<Seen>> {
    const PAGE: usize = 500;
    let mut out = std::collections::BTreeSet::new();
    for position in (0..).step_by(PAGE) {
        let resp = s.call(json!([
            ["Email/query", { "accountId": account, "filter": { "inMailbox": mailbox }, "position": position, "limit": PAGE }, "q"],
            ["Email/get", {
                "accountId": account,
                "#ids": { "resultOf": "q", "name": "Email/query", "path": "/ids" },
                "properties": ["messageId", "receivedAt", "size"]
            }, "g"]
        ]))?;
        let list = resp.get(1).and_then(|g| g["list"].as_array()).cloned().unwrap_or_default();
        for e in &list {
            out.insert(match e["messageId"][0].as_str() {
                Some(id) => Seen::MessageId(id.to_string()),
                None => Seen::Arrival(e["receivedAt"].as_str().unwrap_or_default().to_string(), e["size"].as_u64().unwrap_or_default()),
            });
        }
        if list.len() < PAGE {
            break;
        }
    }
    Ok(out)
}

fn flush(s: &Stalwart, account: &str, batch: &mut serde_json::Map<String, Value>, report: &mut Report) -> Result<usize> {
    if batch.is_empty() {
        return Ok(0);
    }
    let emails = std::mem::take(batch);
    let resp = s.call(json!([["Email/import", { "accountId": account, "emails": emails }, "0"]]))?;
    if let Some(failed) = resp[0]["notCreated"].as_object() {
        for (k, v) in failed {
            report.manual.push(format!("message {k} not imported: {v}"));
        }
    }
    Ok(resp[0]["created"].as_object().map_or(0, |c| c.len()))
}

/// Maps Maildir folder paths to Stalwart mailbox ids, creating missing ones.
struct MailboxMap {
    by_path: BTreeMap<Vec<String>, String>,
}

impl MailboxMap {
    fn load(s: &Stalwart, account: &str) -> Result<Self> {
        let resp = s.call(json!([["Mailbox/get", { "accountId": account, "properties": ["name", "role", "parentId"] }, "0"]]))?;
        let by_path = mailbox_paths(resp[0]["list"].as_array().map_or(&[], Vec::as_slice));
        Ok(MailboxMap { by_path })
    }

    fn ensure(&mut self, s: &Stalwart, account: &str, parts: &[String]) -> Result<String> {
        if let Some(id) = self.by_path.get(parts) {
            return Ok(id.clone());
        }
        let parent = if parts.len() > 1 { Some(self.ensure(s, account, &parts[..parts.len() - 1])?) } else { None };
        let mut create = json!({ "name": parts.last().cloned().unwrap_or_default(), "parentId": parent });
        if parts == ["Archive"] {
            create["role"] = json!("archive");
        }
        let resp = s.call(json!([["Mailbox/set", { "accountId": account, "create": { "m": create } }, "0"]]))?;
        let id = resp[0]["created"]["m"]["id"].as_str().ok_or_else(|| format!("mailbox {parts:?}: {}", resp[0]["notCreated"]))?.to_string();
        self.by_path.insert(parts.to_vec(), id.clone());
        Ok(id)
    }
}

/// Every mailbox's id by its Maildir path, nested ones included: a repeat
/// run must find the folders the first one created.
fn mailbox_paths(list: &[Value]) -> BTreeMap<Vec<String>, String> {
    fn path(m: &Value, by_id: &BTreeMap<&str, &Value>) -> Option<Vec<String>> {
        // Dovecot's special folders map to Stalwart's roles, not to new names.
        let special = match m["role"].as_str() {
            Some("inbox") => return Some(vec![]),
            Some("sent") => Some("Sent"),
            Some("drafts") => Some("Drafts"),
            Some("trash") => Some("Trash"),
            Some("junk") => Some("Spam"),
            Some("archive") => Some("Archive"),
            _ => None,
        };
        if let Some(name) = special {
            return Some(vec![name.into()]);
        }
        let mut parts = match m["parentId"].as_str() {
            None => vec![],
            // A folder inside the inbox has no Maildir path: `.A` is a top-level `A`.
            Some(parent) => path(by_id.get(parent)?, by_id).filter(|p| !p.is_empty())?,
        };
        parts.push(m["name"].as_str()?.to_string());
        Some(parts)
    }
    let by_id: BTreeMap<&str, &Value> = list.iter().filter_map(|m| Some((m["id"].as_str()?, m))).collect();
    by_id.iter().filter_map(|(id, m)| Some((path(m, &by_id)?, id.to_string()))).collect()
}

/// Each user's own contacts and calendars. Nextcloud's system address book
/// (`principals/system/system`, its list of accounts) is not one: it holds
/// no one's contacts, and Stalwart has no user to take it.
fn import_dav(s: &Stalwart, oc: &Path, report: &mut Report) -> Result<(usize, usize)> {
    let db = Connection::open(oc).map_err(|e| e.to_string())?;
    let mut put = |sql: &str, kind: &str, ctype: &str| -> Result<usize> {
        let mut stmt = db.prepare(sql).map_err(|e| e.to_string())?;
        let rows: Vec<(String, String, Vec<u8>)> = stmt
            .query_map([], |r| {
                // Nextcloud stores card and calendar data as BLOB; older installs as TEXT.
                let data = match r.get_ref(2)? {
                    rusqlite::types::ValueRef::Blob(b) => b.to_vec(),
                    rusqlite::types::ValueRef::Text(t) => t.to_vec(),
                    _ => Vec::new(),
                };
                Ok((r.get(0)?, r.get(1)?, data))
            })
            .map_err(|e| e.to_string())?
            .collect::<std::result::Result<_, _>>()
            .map_err(|e| e.to_string())?;
        let mut n = 0;
        for (principal, uri, data) in rows {
            let user = principal.rsplit('/').next().unwrap_or_default();
            let path = format!("/dav/{kind}/{user}/default/{uri}");
            match s.dav("PUT", &path, ctype, &data)? {
                200..=204 => n += 1,
                code => report.manual.push(format!("{path}: HTTP {code}")),
            }
        }
        Ok(n)
    };
    let cards = put(
        "SELECT a.principaluri, c.uri, c.carddata FROM oc_cards c JOIN oc_addressbooks a ON a.id = c.addressbookid \
         WHERE a.principaluri LIKE 'principals/users/%'",
        "card",
        "text/vcard; charset=utf-8",
    )?;
    let events = put(
        "SELECT k.principaluri, o.uri, o.calendardata FROM oc_calendarobjects o JOIN oc_calendars k ON k.id = o.calendarid \
         WHERE k.principaluri LIKE 'principals/users/%'",
        "cal",
        "text/calendar; charset=utf-8",
    )?;
    Ok((cards, events))
}

fn domain_of(addr: &str) -> &str {
    addr.rsplit_once('@').map_or(addr, |(_, d)| d)
}

fn split(addr: &str) -> (&str, &str) {
    addr.rsplit_once('@').unwrap_or((addr, ""))
}

/// UTC RFC 3339 timestamp from a file time (falls back to the epoch).
fn rfc3339(t: Option<std::time::SystemTime>) -> String {
    let secs = t.and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs() as i64);
    let (days, rem) = (secs.div_euclid(86400), secs.rem_euclid(86400));
    // Civil-from-days (Howard Hinnant).
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Mail-in-a-Box's schema, as in tests/make_miab_fixture.py.
    fn fixture() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT NOT NULL UNIQUE, password TEXT NOT NULL, extra, privileges TEXT NOT NULL DEFAULT '', quota TEXT NOT NULL DEFAULT '0');
             CREATE TABLE aliases (id INTEGER PRIMARY KEY AUTOINCREMENT, source TEXT NOT NULL UNIQUE, destination TEXT NOT NULL, permitted_senders TEXT);
             CREATE TABLE mfa (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, type TEXT NOT NULL, secret TEXT NOT NULL, mru_token TEXT, label TEXT);
             INSERT INTO users (email, password, privileges, quota) VALUES
               ('Alice@Example.test', '{SHA512-CRYPT}$6$salt$hash', 'admin', '0'),
               ('bob@example.test', '$6$salt$hash2', '', '1G');
             INSERT INTO mfa (user_id, type, secret) VALUES (2, 'totp', 'SECRET');
             INSERT INTO aliases (source, destination, permitted_senders) VALUES
               ('Info@Example.test', 'alice@example.test', NULL),
               ('@example.test', 'bob@example.test', 'bob@example.test');",
        )
        .unwrap();
        db
    }

    #[test]
    fn finds_nested_mailboxes() {
        let list = [
            json!({ "id": "a", "name": "Inbox", "role": "inbox", "parentId": null }),
            json!({ "id": "b", "name": "Sent Items", "role": "sent", "parentId": null }),
            json!({ "id": "e", "name": "2026", "role": null, "parentId": "f" }),
            json!({ "id": "f", "name": "Projects", "role": null, "parentId": null }),
            json!({ "id": "g", "name": "Old", "role": null, "parentId": "b" }),
            json!({ "id": "h", "name": "Projects", "role": null, "parentId": "a" }),
        ];
        let paths = mailbox_paths(&list);
        let id = |p: &[&str]| paths.get(&p.iter().map(|s| s.to_string()).collect::<Vec<_>>()).map(String::as_str);
        assert_eq!(id(&[]), Some("a"));
        assert_eq!(id(&["Sent"]), Some("b"));
        assert_eq!(id(&["Projects", "2026"]), Some("e"));
        assert_eq!(id(&["Sent", "Old"]), Some("g"));
        // Not the one inside the inbox.
        assert_eq!(id(&["Projects"]), Some("f"));
        assert_eq!(paths.len(), 5);
    }

    #[test]
    fn message_id_from_headers() {
        let id = |m: &str| message_id(m.as_bytes());
        assert_eq!(id("From: a@b\r\nMessage-ID: <x1@host>\r\nSubject: s\r\n\r\nbody"), Some("x1@host".into()));
        assert_eq!(id("message-id:<x2@host>\n\n"), Some("x2@host".into()));
        // Folded onto the next line, and as the last header.
        assert_eq!(id("Subject: s\nMessage-Id:\n <x3@host>\n\nbody"), Some("x3@host".into()));
        // None in the headers; one in the body doesn't count.
        assert_eq!(id("Subject: s\n\nMessage-ID: <body@host>\n"), None);
        assert_eq!(id("Message-ID: <>\n\n"), None);
    }

    #[test]
    fn seen_falls_back_to_arrival_and_size() {
        assert_eq!(Seen::of(b"Message-ID: <a@b>\n\nx", "2026-12-05T01:38:10Z"), Seen::MessageId("a@b".into()));
        assert_eq!(Seen::of(b"Subject: s\n\nx", "2026-12-05T01:38:10Z"), Seen::Arrival("2026-12-05T01:38:10Z".into(), 13));
    }

    #[test]
    fn reads_users() {
        let users = read_users(&fixture()).unwrap();
        assert_eq!(users.len(), 2);
        assert_eq!(users[0].email, "alice@example.test");
        assert_eq!(users[0].hash, "$6$salt$hash");
        assert!(users[0].admin);
        assert_eq!(users[0].quota_bytes, None);
        assert_eq!(users[0].totp, None);
        assert!(!users[1].admin);
        assert_eq!(users[1].quota_bytes, Some(1 << 30));
        assert_eq!(users[1].totp.as_deref(), Some("SECRET"));
    }

    #[test]
    fn reads_aliases() {
        let aliases = read_aliases(&fixture()).unwrap();
        assert_eq!(
            aliases,
            vec![
                ("info@example.test".to_string(), "alice@example.test".to_string(), None),
                ("@example.test".to_string(), "bob@example.test".to_string(), Some("bob@example.test".to_string())),
            ]
        );
    }
}
