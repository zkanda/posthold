//! `posthold migrate`: imports a Mail-in-a-Box STORAGE_ROOT (`/home/user-data`).
//!
//! Reads the data where Mail-in-a-Box keeps it:
//!   mail/users.sqlite         users (SHA512-CRYPT hashes), aliases
//!   mail/mailboxes/<d>/<u>/   Dovecot Maildir++ (folders as `.Name`, flags in file names)
//!   owncloud/owncloud.db      Nextcloud contacts and calendars
//!   dns/custom.yaml           custom DNS records (reported, see design doc)
//!   ssl/                      the old server's own name (kept pointing here)
//! and writes it through the same typed Stalwart interface as `posthold apply`.
//! Passwords move as hashes: users keep their passwords, Posthold never sees them.

use crate::{
    acme, apply,
    changes::ApplyReport,
    config::{Config, ConfigEdit, Fqdn},
    paths,
    records::{DnsRecord, RecordData},
    s3,
    stalwart::{DomainPatch, Id, Keyword, Mail, Mailbox, MailboxId, NewMessage, Role, Stalwart, StoredMessage},
    system, web,
};
use registry::{
    schema::structs::{Account, Credential, Domain, EmailAlias, MailingList, PasswordCredential, UserAccount, UserRoles},
    types::{list::List, map::Map},
};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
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
    let domains = s.get::<Domain>()?;
    let domain_id = |d: &str| -> Result<Id<Domain>> {
        domains.iter().find(|o| o.value.name == d).map(|o| o.id).ok_or(format!("domain {d} not in Stalwart"))
    };

    // Before the mail, which can take hours: other servers may use the name already.
    let mut report = Report::default();
    keep_old_name(cfg, root, &mut report);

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
    let existing = s.get::<Account>()?;
    let mut account_ids: BTreeMap<String, Id<Account>> = BTreeMap::new();
    // Users this run created: their aliases came with them.
    let mut created: Vec<&str> = Vec::new();
    // None of the users here: a new server, whatever the record says.
    let is_here = |u: &MiabUser| {
        let (name, dom) = split(&u.email);
        domain_id(dom)
            .is_ok_and(|did| existing.iter().any(|o| matches!(&o.value, Account::User(a) if a.name == name && a.domain_id == did.raw())))
    };
    if !users.iter().any(is_here) {
        *done = Migrated::default();
    }
    for u in &users {
        let (name, dom) = split(&u.email);
        let did = domain_id(dom)?;
        if let Some(o) = existing.iter().find(|o| matches!(&o.value, Account::User(a) if a.name == name && a.domain_id == did.raw())) {
            account_ids.insert(u.email.clone(), o.id);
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
                alias_list.push(EmailAlias { enable: true, name: an.to_string(), domain_id: domain_id(ad)?.raw(), ..Default::default() });
            }
        }
        let account = Account::User(UserAccount {
            name: name.to_string(),
            domain_id: did.raw(),
            credentials,
            aliases: alias_list,
            roles: if u.admin { UserRoles::Admin } else { UserRoles::User },
            quotas: u.quota_bytes.into_iter().map(|bytes| (registry::schema::enums::StorageQuota::MaxDiskQuota, bytes)).collect(),
            ..Default::default()
        });
        let aid = s.create(&account)?;
        account_ids.insert(u.email.clone(), aid);
        // A new, empty account: an earlier one's record doesn't count.
        done.users.remove(&u.email);
        report.users += 1;
        created.push(&u.email);
    }

    // Aliases that are not plain addresses on a user.
    let lists = s.get::<MailingList>()?;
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
                        s.update(domain_id(domain_of(src))?, &DomainPatch::CatchAllAddress(user))?;
                        report.aliases += 1;
                    }
                }
                done.aliases.insert(src.clone());
            }
            AliasPlan::List { recipients } => {
                let (name, dom) = split(src);
                let did = domain_id(dom)?;
                if lists.iter().any(|l| l.value.name == name && l.value.domain_id == did.raw()) {
                    report.skipped.push(format!("list {src} exists"));
                    done.aliases.insert(src.clone());
                    continue;
                }
                let list = MailingList {
                    name: name.to_string(),
                    domain_id: did.raw(),
                    recipients: Map::new(recipients.clone()),
                    ..Default::default()
                };
                match s.create(&list) {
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
            let mail = s.mail(account_ids[&u.email]);
            report.messages += import_maildir(&mail, &dir, done.users.entry(u.email.clone()).or_default(), &mut report)?;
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

/// What the old server's name needs, so mail that still goes there arrives here.
#[derive(Debug, PartialEq, Eq)]
enum OldName {
    /// This server answers it already, without a `[[record]]`.
    Here,
    /// The records still missing to point it here; none when all are in `posthold.toml`.
    Records(Vec<DnsRecord>),
    /// A `[[record]]` that sends it somewhere else.
    Conflict(DnsRecord),
    /// Its DNS is not on this server.
    Elsewhere,
}

/// Mail-in-a-Box names itself in every domain's MX record, and resolvers keep
/// that record for up to a day after the nameservers change. Without the
/// name, senders that still have the old record can't deliver.
fn old_name(cfg: &Config, old: &Fqdn) -> Result<OldName> {
    let route = web::routes(cfg).iter().find(|(name, _)| *name == old).map(|(_, route)| route);
    if route.is_some_and(|r| !matches!(r, web::Route::OldName(_))) || cfg.delegation(cfg.primary()).nameservers.contains(old) {
        return Ok(OldName::Here);
    }
    if cfg.zone_of(old).is_none() {
        return Ok(OldName::Elsewhere);
    }
    let wanted = DnsRecord::pointing_here(cfg, old)?;
    let there: Vec<&DnsRecord> = cfg.records.iter().filter(|r| r.name.as_str() == old.as_str()).collect();
    let address = |r: &DnsRecord| matches!(r.data, RecordData::A { .. } | RecordData::Aaaa { .. } | RecordData::Cname { .. });
    // An alias of the hostname needs no addresses, and can't have any beside it.
    if there.iter().any(|r| matches!(r.data, RecordData::Cname { .. }) && r.points_at(cfg)) {
        return Ok(OldName::Records(vec![]));
    }
    if let Some(other) = there.iter().find(|r| address(r) && !r.points_at(cfg)) {
        return Ok(OldName::Conflict((*other).clone()));
    }
    Ok(OldName::Records(wanted.into_iter().filter(|w| !there.iter().any(|r| r.data == w.data)).collect()))
}

/// Points the old server's name here. Never stops the migration.
fn keep_old_name(cfg: &Config, root: &Path, report: &mut Report) {
    // Said at once too: the import may fail before it prints its report.
    let mut problem = |text: String| {
        println!("{text}");
        report.manual.push(text);
    };
    let host = &cfg.hostname;
    let old = match hostname(root, &cfg.domains) {
        Ok(old) => old,
        Err(e) => {
            return problem(format!(
                "old server's name not found ({e}): add [[record]] tables that point it at {}, unless it is {host}, and set up contacts and \
                 calendars again on every device with server {host}",
                cfg.ipv4
            ));
        }
    };
    let add = || -> Result<OldName> {
        let plan = old_name(cfg, &old)?;
        if let OldName::Records(missing) = &plan {
            let edited = missing.iter().try_fold(cfg.clone(), |cfg, r| cfg.edited(&ConfigEdit::AddRecord(r.clone())))?;
            if !missing.is_empty() {
                edited.save()?;
            }
            // With none missing too: an earlier run may have saved them and failed here.
            apply::execute(&edited, &mut ApplyReport::echoing())
                .map_err(|e| format!("{e}; its records are in posthold.toml, so run `posthold apply`"))?;
        }
        Ok(plan)
    };
    match add() {
        Ok(OldName::Records(missing)) => {
            if !missing.is_empty() {
                println!(
                    "{old}: the old server's name points here now, for senders and mail apps that still use it.\n  \
                     Webmail there moves to https://{host}/webmail/.\n  \
                     Remove its [[record]] tables once nobody uses it; keep them for a week at least."
                );
            }
            if !cfg.mail_certificate_covers(&old) {
                problem(format!(
                    "{old}: no certificate here covers this name, so mail apps that use it show a warning, and strict senders wait until \
                     they learn the new name, within a day or so"
                ));
            }
        }
        Ok(OldName::Here) => {
            if cfg.domains.contains(&old) && old != *host {
                println!("{old}: a hosted domain with its own website now, so webmail is at https://{host}/webmail/ only");
                // The policy is public: it doesn't list the domains hosted here.
                if cfg.zones().any(|z| *z == old) {
                    problem(format!(
                        "{old}: strict senders, such as Gmail, that still know it as the mail server wait until they learn {host}, within a day or so"
                    ));
                }
            }
        }
        Ok(OldName::Conflict(record)) => problem(format!(
            "{old}: posthold.toml has `{record}`, so mail sent to the old server's name doesn't arrive here. Point it at {} and run `posthold apply`",
            cfg.ipv4
        )),
        Ok(OldName::Elsewhere) => {
            problem(format!("{old}: point the old server's name at {} where its DNS is, so mail sent to it arrives", cfg.ipv4))
        }
        Err(e) => problem(format!("{old}: the old server's name could not be pointed here: {e}")),
    }
    if web::routes(cfg).iter().any(|(name, route)| *name == old && *route == web::Route::Stalwart) {
        report.manual.push(format!(
            "contacts and calendars: this server keeps the old name, {old}. Before the nameservers change, remove the old server's \
             contacts and calendars from phones and mail apps: Stalwart takes their requests for an attack and blocks the address. \
             Add them again with server {host}; `posthold unblock <address>` lifts a block"
        ));
    } else {
        report.manual.push(format!(
            "contacts and calendars: phones and mail apps that sync with {old} stop syncing. Remove that account there and add it again with server {host}"
        ));
    }
}

/// The old server's name, from the files in `ssl/`.
fn hostname(root: &Path, hosted: &[Fqdn]) -> Result<Fqdn> {
    let ssl = root.join("ssl");
    let link = ssl.join("ssl_certificate.pem");
    // Mail-in-a-Box links it by absolute path, which leads nowhere in a copy.
    let path = fs::read_link(&link).ok().and_then(|to| to.file_name().map(|f| ssl.join(f))).unwrap_or(link);
    let pem = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let files: Vec<String> = fs::read_dir(&ssl).into_iter().flatten().flatten().filter_map(|f| f.file_name().into_string().ok()).collect();
    server_name(&files, &acme::parse(&pem)?.names, hosted)
}

/// Setup names its first certificate `<server>-selfsigned-<date>.pem`. The one
/// in use names the server among the domains of its zone, so it only confirms
/// that, or tells when one name is left that is no domain or service of one.
fn server_name(files: &[String], names: &BTreeSet<String>, hosted: &[Fqdn]) -> Result<Fqdn> {
    let first = files.iter().filter_map(|f| f.strip_suffix(".pem")?.split_once("-selfsigned-")).max_by_key(|(_, date)| *date);
    if let Some((name, _)) = first.filter(|(name, _)| names.is_empty() || names.contains(*name)) {
        return name.to_string().try_into();
    }
    let service = |n: &str| ["www.", "autoconfig.", "autodiscover.", "mta-sts."].iter().any(|s| n.starts_with(s));
    let left: Vec<&String> = names.iter().filter(|n| !service(n) && !hosted.iter().any(|d| d.as_str() == *n)).collect();
    match left.as_slice() {
        [one] => one.to_string().try_into(),
        _ => Err("its certificate doesn't tell".into()),
    }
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

fn import_maildir(mail: &Mail, dir: &Path, done: &mut UserDone, report: &mut Report) -> Result<usize> {
    let mut mailboxes = MailboxMap::load(mail)?;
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
            _ => Some(mailboxes.ensure(mail, &parts)?),
        };
        let done = done.messages.entry(folder).or_default();
        // What an earlier run imported: a repeat run, after the cutover, adds only
        // mail that reached the old server in between. The mailbox counts too,
        // for a run that was cut off before it kept its record.
        if let Some(mailbox) = &mailbox {
            done.extend(mail.messages(mailbox)?.into_iter().map(Seen::from));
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
                let received_at = rfc3339(mtime);
                let seen = Seen::of(&bytes, &received_at);
                if have.contains(&seen) {
                    report.already += 1;
                    continue;
                }
                let mailbox = match &mailbox {
                    Some(id) => id,
                    None => mailbox.insert(mailboxes.ensure(mail, &parts)?),
                };
                let message = NewMessage {
                    blob: mail.upload(&bytes)?,
                    mailbox: mailbox.clone(),
                    keywords: keywords(&name),
                    received_at: Some(received_at),
                };
                batch.push((seen, message));
                if batch.len() == 50 {
                    count += flush(mail, &mut batch, done, report)?;
                }
            }
        }
        count += flush(mail, &mut batch, done, report)?;
    }
    Ok(count)
}

/// The flags in a Maildir file name, after `:2,`.
fn keywords(file: &str) -> BTreeSet<Keyword> {
    let flags = file.rsplit_once(":2,").map_or("", |(_, flags)| flags);
    [('S', Keyword::Seen), ('F', Keyword::Flagged), ('R', Keyword::Answered), ('D', Keyword::Draft)]
        .into_iter()
        .filter(|(flag, _)| flags.contains(*flag))
        .map(|(_, keyword)| keyword)
        .collect()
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

impl From<StoredMessage> for Seen {
    fn from(m: StoredMessage) -> Seen {
        match m.message_id.and_then(|ids| ids.into_iter().next()) {
            Some(id) => Seen::MessageId(id),
            None => Seen::Arrival(m.received_at, m.size),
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

/// Imports `batch` and adds what Stalwart took to `done`.
fn flush(mail: &Mail, batch: &mut Vec<(Seen, NewMessage)>, done: &mut BTreeSet<Seen>, report: &mut Report) -> Result<usize> {
    if batch.is_empty() {
        return Ok(0);
    }
    let (seen, messages): (Vec<Seen>, Vec<NewMessage>) = std::mem::take(batch).into_iter().unzip();
    let mut count = 0;
    for (i, (seen, outcome)) in seen.into_iter().zip(mail.import(&messages)?).enumerate() {
        match outcome {
            Ok(_) => {
                count += 1;
                done.insert(seen);
            }
            Err(e) => report.manual.push(format!("message m{i} not imported: {e}")),
        }
    }
    Ok(count)
}

/// Maps Maildir folder paths to Stalwart mailbox ids, creating missing ones.
struct MailboxMap {
    by_path: BTreeMap<Vec<String>, MailboxId>,
}

impl MailboxMap {
    fn load(mail: &Mail) -> Result<Self> {
        Ok(MailboxMap { by_path: mailbox_paths(&mail.mailboxes()?) })
    }

    fn ensure(&mut self, mail: &Mail, parts: &[String]) -> Result<MailboxId> {
        if let Some(id) = self.by_path.get(parts) {
            return Ok(id.clone());
        }
        let Some((name, above)) = parts.split_last() else { return Err("the account has no inbox".into()) };
        let parent = if above.is_empty() { None } else { Some(self.ensure(mail, above)?) };
        let role = (parts == ["Archive"]).then_some(Role::Archive);
        let id = mail.create_mailbox(name, parent.as_ref(), role).map_err(|e| format!("mailbox {parts:?}: {e}"))?;
        self.by_path.insert(parts.to_vec(), id.clone());
        Ok(id)
    }
}

/// Every mailbox's id by its Maildir path, nested ones included: a repeat
/// run must find the folders the first one created.
fn mailbox_paths(list: &[Mailbox]) -> BTreeMap<Vec<String>, MailboxId> {
    fn path(m: &Mailbox, by_id: &BTreeMap<&MailboxId, &Mailbox>) -> Option<Vec<String>> {
        // Dovecot's special folders map to Stalwart's roles, not to new names.
        let special = match m.role {
            Some(Role::Inbox) => return Some(vec![]),
            Some(Role::Sent) => Some("Sent"),
            Some(Role::Drafts) => Some("Drafts"),
            Some(Role::Trash) => Some("Trash"),
            Some(Role::Junk) => Some("Spam"),
            Some(Role::Archive) => Some("Archive"),
            Some(Role::Other) | None => None,
        };
        if let Some(name) = special {
            return Some(vec![name.into()]);
        }
        let mut parts = match &m.parent_id {
            None => vec![],
            // A folder inside the inbox has no Maildir path: `.A` is a top-level `A`.
            Some(parent) => path(by_id.get(parent)?, by_id).filter(|p| !p.is_empty())?,
        };
        parts.push(m.name.clone());
        Some(parts)
    }
    let by_id: BTreeMap<&MailboxId, &Mailbox> = list.iter().map(|m| (&m.id, m)).collect();
    by_id.iter().filter_map(|(id, m)| Some((path(m, &by_id)?, (*id).clone()))).collect()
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
    let removed = s.destroy(login);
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
        let list: Vec<Mailbox> = serde_json::from_str(
            r#"[
                { "id": "a", "name": "Inbox", "role": "inbox", "parentId": null },
                { "id": "b", "name": "Sent Items", "role": "sent", "parentId": null },
                { "id": "e", "name": "2026", "role": null, "parentId": "f" },
                { "id": "f", "name": "Projects", "role": null, "parentId": null },
                { "id": "g", "name": "Old", "role": null, "parentId": "b" },
                { "id": "h", "name": "Projects", "role": null, "parentId": "a" }
            ]"#,
        )
        .unwrap();
        let paths = mailbox_paths(&list);
        let is = |p: &[&str], id: &str| {
            let path: Vec<String> = p.iter().map(|s| s.to_string()).collect();
            assert_eq!(paths.get(&path), Some(&MailboxId::try_from(id.to_string()).unwrap()), "{p:?}");
        };
        is(&[], "a");
        is(&["Sent"], "b");
        is(&["Projects", "2026"], "e");
        is(&["Sent", "Old"], "g");
        // Not the one inside the inbox.
        is(&["Projects"], "f");
        assert_eq!(paths.len(), 5);
    }

    #[test]
    fn flags_become_keywords() {
        assert_eq!(keywords("1700000000.M1P1.box:2,FS"), [Keyword::Seen, Keyword::Flagged].into());
        assert_eq!(keywords("1700000000.M1P1.box:2,DRT"), [Keyword::Answered, Keyword::Draft].into());
        assert!(keywords("1700000000.SFRD.box").is_empty());
    }

    #[test]
    fn a_stored_message_is_recognized() {
        let seen = |wire: &str| Seen::from(serde_json::from_str::<StoredMessage>(wire).unwrap());
        let at = "2026-12-05T01:38:10Z";
        let with_id = seen(r#"{ "id": "m", "messageId": ["a@b"], "receivedAt": "2026-12-05T01:38:10Z", "size": 20 }"#);
        assert_eq!(with_id, Seen::of(b"Message-ID: <a@b>\n\nx", at));
        let without = seen(r#"{ "id": "m", "messageId": null, "receivedAt": "2026-12-05T01:38:10Z", "size": 13 }"#);
        assert_eq!(without, Seen::of(b"Subject: s\n\nx", at));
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
    fn the_old_servers_name() {
        let name = |s: &str| Fqdn::try_from(s.to_string()).unwrap();
        let hosted = [name("example.com"), name("example.org")];
        let from = |files: &[&str], names: &[&str]| {
            let files: Vec<String> = files.iter().map(|f| f.to_string()).collect();
            server_name(&files, &names.iter().map(|n| n.to_string()).collect(), &hosted)
        };
        // As Mail-in-a-Box orders it: the zone's domains and the server together.
        let zone = ["example.com", "www.example.com", "mta-sts.example.com", "box.example.com", "mta-sts.box.example.com"];
        let first = "box.example.com-selfsigned-20240131.pem";
        assert_eq!(from(&["ssl_private_key.pem", first], &zone), Ok(name("box.example.com")));
        assert_eq!(from(&[], &zone), Ok(name("box.example.com")));
        // The first certificate itself has no names besides its subject.
        assert_eq!(from(&[first], &[]), Ok(name("box.example.com")));
        // Set up again under another name; and renamed since.
        assert_eq!(from(&[first, "mx.example.com-selfsigned-20250131.pem"], &[]), Ok(name("mx.example.com")));
        assert_eq!(from(&["old.example.com-selfsigned-20240131.pem"], &zone), Ok(name("box.example.com")));
        // Never a guess, and never the domain itself.
        assert!(from(&[], &["example.com", "www.example.com"]).is_err());
        assert!(from(&[], &["example.com", "blog.example.com", "box.example.com"]).is_err());
        assert!(from(&[], &[]).is_err());

        let cfg = Config::hosting("mail.example.com", &["example.com", "example.org"]);
        let plan = |cfg: &Config, old: &str| old_name(cfg, &name(old)).unwrap();
        let OldName::Records(records) = plan(&cfg, "box.example.org") else { panic!("not added") };
        assert_eq!(records[0].to_string(), format!("box.example.org A {}", cfg.ipv4));
        assert_eq!(records.len(), 1 + usize::from(cfg.ipv6.is_some()));
        // Names this server answers for already.
        for here in ["mail.example.com", "example.org", "www.example.org", "admin.example.com", "ns1.mail.example.com"] {
            assert_eq!(plan(&cfg, here), OldName::Here, "{here}");
        }
        assert_eq!(plan(&cfg, "box.example.net"), OldName::Elsewhere);
        // A second run finds nothing missing. Another type there changes nothing; another address does.
        let with = |more: &[DnsRecord]| cfg.with(|f| f.records = more.to_vec());
        assert_eq!(plan(&with(&records), "box.example.org"), OldName::Records(vec![]));
        let other = |rtype: &str, value: &str| -> DnsRecord {
            toml::from_str(&format!("name = \"box.example.org\"\ntype = \"{rtype}\"\nvalue = \"{value}\"")).unwrap()
        };
        assert_eq!(plan(&with(&[other("TXT", "hello")]), "box.example.org"), OldName::Records(records));
        assert_eq!(plan(&with(&[other("CNAME", "mail.example.com")]), "box.example.org"), OldName::Records(vec![]));
        let away = other("A", "203.0.113.9");
        assert_eq!(plan(&with(std::slice::from_ref(&away)), "box.example.org"), OldName::Conflict(away));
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
