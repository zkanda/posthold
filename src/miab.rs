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
    paths, s3,
    stalwart::{Stalwart, id, id_str},
    system,
};
use registry::{
    schema::structs::{Account, Credential, Domain, EmailAlias, MailingList, PasswordCredential, UserAccount, UserRoles},
    types::{list::List, map::Map},
};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
    time::Instant,
};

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

/// What earlier runs brought over. A repeat run leaves all of it alone, so
/// what users changed, moved or deleted here since stays that way.
#[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
struct Migrated {
    users: BTreeMap<String, UserDone>,
    /// Lists and catch-alls, by their Mail-in-a-Box source.
    aliases: BTreeSet<String>,
}

#[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
struct UserDone {
    /// By Maildir folder (`Projects.2026`; the inbox is empty).
    messages: BTreeMap<String, BTreeSet<Seen>>,
    /// Contacts and events: `card/<book>/<file>`, `cal/<calendar>/<file>`.
    items: BTreeSet<String>,
}

impl Migrated {
    /// No file yet means nothing; one that can't be read is an error: taken
    /// for empty, deleted things would come back.
    fn load() -> Result<Self> {
        match fs::read_to_string(paths::MIGRATED_STATE) {
            Ok(text) => serde_json::from_str(&text).map_err(|e| format!("{}: {e}", paths::MIGRATED_STATE)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(format!("{}: {e}", paths::MIGRATED_STATE)),
        }
    }

    fn save(&self) -> Result<()> {
        let text = serde_json::to_string(self).map_err(|e| e.to_string())?;
        system::write_file(paths::MIGRATED_STATE, &text, 0o600, system::ROOT).map(|_| ())
    }
}

pub fn migrate(cfg: &Config, s: &Stalwart, root: &str) -> Result<()> {
    let mut done = Migrated::load()?;
    let result = import(cfg, s, root, &mut done);
    // After a failure too: what did come over must not come again.
    let saved = done.save();
    result.and(saved)
}

fn import(cfg: &Config, s: &Stalwart, root: &str, done: &mut Migrated) -> Result<()> {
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
    // None of the users here: a new server, whatever the record says.
    let is_here = |u: &MiabUser| {
        let (name, dom) = split(&u.email);
        domain_id(dom)
            .is_ok_and(|did| existing.iter().any(|o| matches!(&o.value, Account::User(a) if a.name == name && id_str(&a.domain_id) == did)))
    };
    if !users.iter().any(is_here) {
        *done = Migrated::default();
    }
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
        // A new, empty account: an earlier one's record doesn't count.
        done.users.remove(&u.email);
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
            AliasPlan::CatchAll { .. } | AliasPlan::List { .. } if done.aliases.contains(src) => {
                report.skipped.push(format!("{src}: an earlier run brought it over"));
            }
            AliasPlan::CatchAll { user } => {
                let domain = domains.iter().find(|d| d.value.name == domain_of(src));
                match domain.and_then(|d| d.value.catch_all_address.as_deref()).filter(|a| !a.is_empty()) {
                    Some(set) => report.skipped.push(format!("{src}: the domain's catch-all is already {set}")),
                    None => {
                        s.update("Domain", &domain_id(domain_of(src))?, json!({ "catchAllAddress": user }))?;
                        report.aliases += 1;
                    }
                }
                done.aliases.insert(src.clone());
            }
            AliasPlan::List { recipients } => {
                let (name, dom) = split(src);
                let did = domain_id(dom)?;
                if lists.iter().any(|l| l.value.name == name && id_str(&l.value.domain_id) == did) {
                    report.skipped.push(format!("list {src} exists"));
                    done.aliases.insert(src.clone());
                    continue;
                }
                let list = MailingList {
                    name: name.to_string(),
                    domain_id: id(&did)?,
                    recipients: Map::new(recipients.clone()),
                    ..Default::default()
                };
                match s.create("MailingList", &list) {
                    Ok(_) => {
                        report.aliases += 1;
                        done.aliases.insert(src.clone());
                    }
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
            report.messages +=
                import_maildir(s, &account_ids[&u.email], &dir, done.users.entry(u.email.clone()).or_default(), &mut report)?;
        }
    }
    let mail_secs = t_mail.elapsed().as_secs_f64();

    // Contacts and calendars from Nextcloud.
    let oc = root.join("owncloud/owncloud.db");
    if oc.exists() {
        import_dav(s, &oc, done, &mut report)?;
    }

    report.manual.extend(filters(root, &local));

    // Custom DNS: Posthold has no zone files; these go into posthold.toml.
    if let Ok(text) = fs::read_to_string(root.join("dns/custom.yaml")) {
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            report.manual.push(format!("custom DNS: {}", line.trim()));
        }
    }
    if root.join("mail/dkim/mail.private").exists() {
        report.manual.push("DKIM selector `mail`: replaced by Stalwart's keys once DNS points at Posthold".into());
    }

    for (n, what) in [(report.already, "messages"), (report.already_items, "contacts and events")] {
        if n > 0 {
            report.skipped.push(format!("{n} {what} an earlier run imported"));
        }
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
    /// The same for contacts and events.
    already_items: usize,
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

/// The Sieve scripts Mail-in-a-Box keeps for its users, one line for each
/// user with any. `<user>.sieve` is the active one, a link into `<user>/`.
fn filters(root: &Path, users: &[&str]) -> Vec<String> {
    let scripts = |dir: &str| -> Vec<String> {
        let entries = fs::read_dir(root.join(dir)).into_iter().flatten().flatten();
        let mut names: Vec<String> = entries
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.ends_with(".sieve"))
            .map(|n| format!("{dir}/{n}"))
            .collect();
        names.sort();
        names
    };
    let mut out = Vec::new();
    for email in users {
        let (name, domain) = split(email);
        let mut found = scripts(&format!("mail/sieve/{domain}/{name}"));
        let active = format!("mail/sieve/{domain}/{name}.sieve");
        // A link made on the old server may lead nowhere here; it still counts.
        if found.is_empty() && root.join(&active).symlink_metadata().is_ok() {
            found.push(active);
        }
        if !found.is_empty() {
            out.push(format!("{email}: mail filters not migrated; set them up again from {}", found.join(", ")));
        }
    }
    for dir in ["mail/sieve/global_before", "mail/sieve/global_after"] {
        let found = scripts(dir);
        if !found.is_empty() {
            out.push(format!("mail filters for every user not migrated: {}", found.join(", ")));
        }
    }
    out
}

fn import_maildir(s: &Stalwart, account: &str, dir: &Path, done: &mut UserDone, report: &mut Report) -> Result<usize> {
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
        let folder = parts.join(".");
        // A folder an earlier run made and its user removed comes back only
        // for new mail.
        let mut mailbox = match mailboxes.by_path.get(&parts) {
            None if done.messages.contains_key(&folder) => None,
            _ => Some(mailboxes.ensure(s, account, &parts)?),
        };
        let done = done.messages.entry(folder).or_default();
        // What an earlier run imported: a repeat run, after the cutover, adds only
        // mail that reached the old server in between. The mailbox counts too,
        // for a run that was cut off before it kept its record.
        if let Some(mailbox) = &mailbox {
            done.extend(imported(s, account, mailbox)?);
        }
        let have = done.clone();
        let mut batch = Vec::new();
        for sub in ["cur", "new"] {
            let Ok(entries) = fs::read_dir(path.join(sub)) else { continue };
            for e in entries.flatten() {
                let file = e.path();
                let bytes = fs::read(&file).map_err(|e| e.to_string())?;
                let name = e.file_name().to_string_lossy().to_string();
                let mtime = e.metadata().ok().and_then(|m| m.modified().ok());
                let seen = Seen::of(&bytes, &rfc3339(mtime));
                if have.contains(&seen) {
                    report.already += 1;
                    continue;
                }
                let mailbox = match &mailbox {
                    Some(id) => id,
                    None => mailbox.insert(mailboxes.ensure(s, account, &parts)?),
                };
                let blob = s.upload(account, "message/rfc822", &bytes)?;
                let mut keywords = serde_json::Map::new();
                if let Some((_, flags)) = name.rsplit_once(":2,") {
                    for (c, k) in [('S', "$seen"), ('F', "$flagged"), ('R', "$answered"), ('D', "$draft")] {
                        if flags.contains(c) {
                            keywords.insert(k.into(), Value::Bool(true));
                        }
                    }
                }
                batch.push((
                    seen,
                    json!({ "blobId": blob, "mailboxIds": { mailbox: true }, "keywords": keywords, "receivedAt": rfc3339(mtime) }),
                ));
                if batch.len() == 50 {
                    count += flush(s, account, &mut batch, done, report)?;
                }
            }
        }
        count += flush(s, account, &mut batch, done, report)?;
    }
    Ok(count)
}

/// How a repeat run recognizes a message it imported before: its
/// Message-ID, or, without one, when it arrived and its size.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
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
fn imported(s: &Stalwart, account: &str, mailbox: &str) -> Result<BTreeSet<Seen>> {
    const PAGE: usize = 500;
    let mut out = BTreeSet::new();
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

/// Imports `batch` and adds what Stalwart took to `done`.
fn flush(s: &Stalwart, account: &str, batch: &mut Vec<(Seen, Value)>, done: &mut BTreeSet<Seen>, report: &mut Report) -> Result<usize> {
    if batch.is_empty() {
        return Ok(0);
    }
    let (seen, emails): (Vec<Seen>, Vec<Value>) = std::mem::take(batch).into_iter().unzip();
    let emails: serde_json::Map<String, Value> = emails.into_iter().enumerate().map(|(i, e)| (format!("m{i}"), e)).collect();
    let resp = s.call(json!([["Email/import", { "accountId": account, "emails": emails }, "0"]]))?;
    if let Some(failed) = resp[0]["notCreated"].as_object() {
        for (k, v) in failed {
            report.manual.push(format!("message {k} not imported: {v}"));
        }
    }
    let created = resp[0]["created"].as_object();
    let count = created.map_or(0, |c| c.len());
    done.extend(seen.into_iter().enumerate().filter(|(i, _)| created.is_some_and(|c| c.contains_key(&format!("m{i}")))).map(|(_, s)| s));
    Ok(count)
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

/// A contact or an event in Nextcloud.
#[derive(Debug, PartialEq)]
struct DavItem {
    user: String,
    /// The address book or calendar it is in, as Nextcloud's URL names it.
    book: String,
    /// What the user calls it.
    book_name: String,
    file: String,
    data: Vec<u8>,
}

impl DavItem {
    fn key(&self, kind: DavKind) -> String {
        format!("{}/{}/{}", kind.path(), self.book, self.file)
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum DavKind {
    Card,
    Cal,
}

impl DavKind {
    fn path(self) -> &'static str {
        match self {
            DavKind::Card => "card",
            DavKind::Cal => "cal",
        }
    }

    fn content_type(self) -> &'static str {
        match self {
            DavKind::Card => "text/vcard; charset=utf-8",
            DavKind::Cal => "text/calendar; charset=utf-8",
        }
    }

    /// Where a Nextcloud book goes: the one Nextcloud gives each user becomes
    /// Stalwart's default one, any other keeps its own name.
    fn target(self, book: &str) -> &str {
        match (self, book) {
            (DavKind::Card, "contacts") | (DavKind::Cal, "personal") => "default",
            (_, "default") => "nextcloud-default",
            (_, other) => other,
        }
    }

    /// The request that creates a book called `name`.
    fn create(self, name: &str) -> (&'static str, String) {
        let name = name.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
        match self {
            DavKind::Card => (
                "MKCOL",
                format!(
                    r#"<?xml version="1.0" encoding="utf-8"?><D:mkcol xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav"><D:set><D:prop><D:resourcetype><D:collection/><C:addressbook/></D:resourcetype><D:displayname>{name}</D:displayname></D:prop></D:set></D:mkcol>"#
                ),
            ),
            DavKind::Cal => (
                "MKCALENDAR",
                format!(
                    r#"<?xml version="1.0" encoding="utf-8"?><C:mkcalendar xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:set><D:prop><D:displayname>{name}</D:displayname></D:prop></D:set></C:mkcalendar>"#
                ),
            ),
        }
    }
}

/// Each user's own contacts or events. Nextcloud's system address book
/// (`principals/system/system`, its list of accounts) is not one: it holds
/// no one's contacts, and Stalwart has no user to take it. Nor is its trash,
/// or the copies it keeps of calendars subscribed to elsewhere.
fn read_dav(db: &Connection, kind: DavKind) -> rusqlite::Result<Vec<DavItem>> {
    // Older Nextclouds have no trash and no such copies.
    let has = |table: &str, column: &str| -> rusqlite::Result<bool> {
        db.query_row("SELECT COUNT(*) FROM pragma_table_info(?1) WHERE name = ?2", [table, column], |r| r.get::<_, i64>(0)).map(|n| n > 0)
    };
    let mut sql = match kind {
        DavKind::Card => {
            "SELECT b.principaluri, b.uri, b.displayname, o.uri, o.carddata FROM oc_cards o \
             JOIN oc_addressbooks b ON b.id = o.addressbookid"
        }
        DavKind::Cal => {
            "SELECT b.principaluri, b.uri, b.displayname, o.uri, o.calendardata FROM oc_calendarobjects o \
             JOIN oc_calendars b ON b.id = o.calendarid"
        }
    }
    .to_string();
    sql += " WHERE b.principaluri LIKE 'principals/users/%'";
    if kind == DavKind::Cal {
        for (table, column, only) in [
            ("oc_calendarobjects", "deleted_at", " AND o.deleted_at IS NULL"),
            ("oc_calendars", "deleted_at", " AND b.deleted_at IS NULL"),
            ("oc_calendarobjects", "calendartype", " AND o.calendartype = 0"),
        ] {
            if has(table, column)? {
                sql += only;
            }
        }
    }
    sql += " ORDER BY o.id";
    db.prepare(&sql)?
        .query_map([], |r| {
            // Nextcloud stores card and calendar data as BLOB; older installs as TEXT.
            let data = match r.get_ref(4)? {
                rusqlite::types::ValueRef::Blob(b) => b.to_vec(),
                rusqlite::types::ValueRef::Text(t) => t.to_vec(),
                _ => Vec::new(),
            };
            let book: String = r.get(1)?;
            Ok(DavItem {
                user: r.get::<_, String>(0)?.rsplit('/').next().unwrap_or_default().to_string(),
                book_name: r.get::<_, Option<String>>(2)?.filter(|n| !n.is_empty()).unwrap_or_else(|| book.clone()),
                book,
                file: r.get(3)?,
                data,
            })
        })?
        .collect()
}

/// Adds the contacts and events no earlier run brought over, without
/// inviting the events' guests again.
fn import_dav(s: &Stalwart, oc: &Path, done: &mut Migrated, report: &mut Report) -> Result<()> {
    let db = Connection::open(oc).map_err(|e| e.to_string())?;
    let mut items = Vec::new();
    for kind in [DavKind::Card, DavKind::Cal] {
        for item in read_dav(&db, kind).map_err(|e| format!("owncloud.db: {e}"))? {
            if done.users.get(&item.user).is_some_and(|u| u.items.contains(&item.key(kind))) {
                report.already_items += 1;
            } else {
                items.push((kind, item));
            }
        }
    }
    if items.is_empty() {
        return Ok(());
    }
    let tomorrow = std::time::SystemTime::now() + std::time::Duration::from_secs(86_400);
    let (quiet, login) = s.without_invitations(&rfc3339(Some(tomorrow)))?;
    let result = put_dav(&quiet, &items, done, report);
    let removed = s.destroy("AppPassword", &login);
    result.and(removed)
}

/// Writes `items`. One that is already here is never written again.
fn put_dav(s: &Stalwart, items: &[(DavKind, DavItem)], done: &mut Migrated, report: &mut Report) -> Result<()> {
    let mut ready = BTreeSet::new();
    for (kind, item) in items {
        let target = kind.target(&item.book);
        let book = format!("/dav/{}/{}/{}", kind.path(), s3::encode(&item.user, true), s3::encode(target, true));
        if target != "default" && ready.insert(book.clone()) {
            let (method, body) = kind.create(&item.book_name);
            match s.dav(method, &book, &[("Content-Type", "application/xml; charset=utf-8")], body.as_bytes())? {
                // 405: it exists, from an earlier run.
                200..=206 | 405 => {}
                code => report.manual.push(format!("{}: {:?} not created: HTTP {code}", item.user, item.book_name)),
            }
        }
        let path = format!("{book}/{}", s3::encode(&item.file, true));
        match s.dav("PUT", &path, &[("Content-Type", kind.content_type()), ("If-None-Match", "*")], &item.data)? {
            200..=204 if *kind == DavKind::Card => report.cards += 1,
            200..=204 => report.events += 1,
            // 412 is "already here", but also "not a valid event".
            412 if s.dav("GET", &path, &[], &[])? == 200 => report.already_items += 1,
            code => {
                report.manual.push(format!("{}: {} in {:?} not imported: HTTP {code}", item.user, item.file, item.book_name));
                continue;
            }
        }
        done.users.entry(item.user.clone()).or_default().items.insert(item.key(*kind));
    }
    Ok(())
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

    #[test]
    fn reads_nextcloud() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE oc_addressbooks (id INTEGER, principaluri TEXT, displayname TEXT, uri TEXT);
             CREATE TABLE oc_cards (id INTEGER, addressbookid INTEGER, carddata BLOB, uri TEXT);
             CREATE TABLE oc_calendars (id INTEGER, principaluri TEXT, displayname TEXT, uri TEXT);
             CREATE TABLE oc_calendarobjects (id INTEGER, calendarid INTEGER, calendardata BLOB, uri TEXT);
             INSERT INTO oc_addressbooks VALUES (1, 'principals/system/system', 'system', 'system'), (2, 'principals/users/a@b.test', NULL, 'contacts');
             INSERT INTO oc_cards VALUES (1, 1, 'sys', 's.vcf'), (2, 2, 'card', 'c.vcf');
             INSERT INTO oc_calendars VALUES (1, 'principals/users/a@b.test', 'Personal', 'personal'), (2, 'principals/users/a@b.test', 'Work', 'work');
             INSERT INTO oc_calendarobjects VALUES (1, 1, 'one', 'e.ics'), (2, 2, 'two', 'e.ics'), (3, 2, 'trash', 't.ics'), (4, 2, 'copy', 'x.ics');",
        )
        .unwrap();
        let keys = |kind| read_dav(&db, kind).unwrap().iter().map(|i| format!("{} {}", i.key(kind), i.book_name)).collect::<Vec<_>>();
        assert_eq!(keys(DavKind::Card), ["card/contacts/c.vcf contacts"]);
        // An old Nextcloud: no trash to leave out.
        assert_eq!(keys(DavKind::Cal).len(), 4);
        db.execute_batch(
            "ALTER TABLE oc_calendarobjects ADD deleted_at INTEGER;
             ALTER TABLE oc_calendarobjects ADD calendartype INTEGER NOT NULL DEFAULT 0;
             ALTER TABLE oc_calendars ADD deleted_at INTEGER;
             UPDATE oc_calendarobjects SET deleted_at = 1760000000 WHERE id = 3;
             UPDATE oc_calendarobjects SET calendartype = 1 WHERE id = 4;",
        )
        .unwrap();
        assert_eq!(keys(DavKind::Cal), ["cal/personal/e.ics Personal", "cal/work/e.ics Work"]);
        db.execute_batch("UPDATE oc_calendars SET deleted_at = 1760000000 WHERE id = 2").unwrap();
        assert_eq!(keys(DavKind::Cal), ["cal/personal/e.ics Personal"]);
    }

    #[test]
    fn books_keep_their_names() {
        assert_eq!(DavKind::Cal.target("personal"), "default");
        assert_eq!(DavKind::Card.target("contacts"), "default");
        assert_eq!(DavKind::Cal.target("work"), "work");
        // Not mixed into Stalwart's default one.
        assert_eq!(DavKind::Cal.target("default"), "nextcloud-default");
        assert!(DavKind::Cal.create("R&D <x>").1.contains("<D:displayname>R&amp;D &lt;x&gt;</D:displayname>"));
    }

    #[test]
    fn record_round_trips() {
        let mut done = Migrated::default();
        done.aliases.insert("@example.test".into());
        let user = done.users.entry("a@b.test".into()).or_default();
        user.messages
            .entry(String::new())
            .or_default()
            .extend([Seen::MessageId("x@y".into()), Seen::Arrival("2026-12-05T01:38:10Z".into(), 13)]);
        user.items.insert("cal/work/e.ics".into());
        assert_eq!(serde_json::from_str::<Migrated>(&serde_json::to_string(&done).unwrap()).unwrap(), done);
    }
}
