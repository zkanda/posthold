//! The websites' certificates: Let's Encrypt, proven with DNS-01 records
//! that Posthold writes into Knot itself. One certificate per hosted domain
//! covers its website and `www.` name (see [`web::Routes::certs`]).
//!
//! `apply` and the hourly `posthold renew` call [`ensure`]; nginx serves the
//! files, and the panel reads the certificates (not the keys) for its
//! Websites page. Until a domain has one, `apply` writes a self-signed
//! [`placeholder`] in the same place, so nginx always has a file to load.

use crate::{
    config::{Config, Fqdn},
    dns,
    knot::Knot,
    paths, system,
    web::{self, CertPlan},
};
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, LetsEncrypt, NewAccount, NewOrder, Order, OrderStatus,
    Problem, RetryPolicy,
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, time::Duration};

pub type Result<T> = std::result::Result<T, String>;

/// The TTL of Posthold's challenge values: Stalwart's for its own, at the
/// same names. One RRset with two TTLs makes Knot's journal unloadable.
const CHALLENGE_TTL: u32 = 300;

/// Tests point these at a Pebble server; a server always uses Let's Encrypt.
const DIRECTORY_ENV: &str = "POSTHOLD_ACME_DIRECTORY";
const ROOT_ENV: &str = "POSTHOLD_ACME_ROOT";

/// A certificate on disk: the names it covers and when it is valid, in Unix seconds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertInfo {
    pub names: BTreeSet<String>,
    /// The issuer's organization, else its common name: "Let's Encrypt".
    pub issuer: String,
    pub not_before: i64,
    pub not_after: i64,
    /// Its own issuer: the placeholder [`placeholder`] writes, not one from Let's Encrypt.
    pub self_signed: bool,
}

/// One decision for ordering, the panel and check. During the first half of
/// the renewal window an order is due but the certificate is still healthy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertificateState {
    WrongNames,
    Current,
    Due,
    Overdue,
    Expired,
}

impl CertInfo {
    pub fn state(&self, plan: &CertPlan, now: i64) -> CertificateState {
        if !self.covers(plan) {
            CertificateState::WrongNames
        } else if now >= self.not_after {
            CertificateState::Expired
        } else if now >= self.overdue_after() {
            CertificateState::Overdue
        } else if now >= self.renew_after() {
            CertificateState::Due
        } else {
            CertificateState::Current
        }
    }

    /// Renewal starts with a third of the lifetime left: day 60 of a 90-day certificate.
    pub fn renew_after(&self) -> i64 {
        self.not_after - (self.not_after - self.not_before) / 3
    }

    /// Past this, renewal has failed for half its window: `check` fails.
    pub fn overdue_after(&self) -> i64 {
        self.not_after - (self.not_after - self.not_before) / 6
    }

    pub fn covers(&self, plan: &CertPlan) -> bool {
        plan.names.iter().all(|n| self.names.contains(n.as_str()))
    }

    pub fn days_left(&self, now: i64) -> i64 {
        (self.not_after - now) / 86_400
    }
}

/// `<domain>.crt` (the chain) and `<domain>.key`.
pub fn files(domain: &Fqdn) -> (String, String) {
    (format!("{}/{domain}.crt", paths::CERTS_DIR), format!("{}/{domain}.key", paths::CERTS_DIR))
}

/// The certificate issued for `domain`, if any. The self-signed placeholder
/// counts as none.
pub fn read(domain: &Fqdn) -> Result<Option<CertInfo>> {
    Ok(stored(domain)?.filter(|info| !info.self_signed))
}

/// Whatever certificate is stored for `domain`, the placeholder included.
fn stored(domain: &Fqdn) -> Result<Option<CertInfo>> {
    let (crt, _) = files(domain);
    match std::fs::read(&crt) {
        Ok(pem) => parse(&pem).map(Some).map_err(|e| format!("{crt}: {e}")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{crt}: {e}")),
    }
}

/// Writes a self-signed certificate for `plan` unless one is stored: an
/// issued one, or a placeholder that covers every name. nginx refuses to
/// start without the files it names, and browsers then warn and show the
/// site. `true` when it wrote one. An unreadable file is replaced.
pub fn placeholder(plan: &CertPlan) -> Result<bool> {
    match stored(&plan.domain) {
        Ok(Some(info)) if !info.self_signed || info.covers(plan) => return Ok(false),
        _ => {}
    }
    let (chain, key) = self_signed(plan)?;
    store(&plan.domain, &chain, &key)?;
    Ok(true)
}

/// A self-signed certificate for every name of `plan`, and its key, PEM.
fn self_signed(plan: &CertPlan) -> Result<(String, String)> {
    let mut params =
        rcgen::CertificateParams::new(plan.names.iter().map(|n| n.to_string()).collect::<Vec<_>>()).map_err(|e| e.to_string())?;
    params.distinguished_name.push(rcgen::DnType::CommonName, plan.domain.as_str());
    let key = rcgen::KeyPair::generate().map_err(|e| e.to_string())?;
    let cert = params.self_signed(&key).map_err(|e| e.to_string())?;
    Ok((cert.pem(), key.serialize_pem()))
}

/// The first certificate of a PEM chain.
pub(crate) fn parse(pem: &[u8]) -> Result<CertInfo> {
    let (_, pem) = x509_parser::pem::parse_x509_pem(pem).map_err(|e| e.to_string())?;
    parse_der(&pem.contents)
}

/// One certificate, DER.
pub(crate) fn parse_der(der: &[u8]) -> Result<CertInfo> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).map_err(|e| e.to_string())?;
    let mut names = BTreeSet::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for n in &san.value.general_names {
            if let x509_parser::extensions::GeneralName::DNSName(d) = n {
                names.insert(d.to_ascii_lowercase());
            }
        }
    }
    let issuer = cert.issuer();
    let issuer = issuer.iter_organization().chain(issuer.iter_common_name()).find_map(|a| a.as_str().ok()).unwrap_or_default().to_string();
    let v = cert.validity();
    let self_signed = cert.issuer().as_raw() == cert.subject().as_raw();
    Ok(CertInfo { names, issuer, not_before: v.not_before.timestamp(), not_after: v.not_after.timestamp(), self_signed })
}

pub fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

/// What [`ensure`] did for one hosted domain.
#[derive(Debug)]
pub enum Outcome {
    /// The stored certificate covers every name and is not due.
    Current,
    Issued(CertInfo),
    /// Resolvers do not see this server's nameservers for the domain yet, so
    /// Let's Encrypt could not see the proof. Tried again every hour.
    NotDelegated,
    Failed(String),
}

/// Orders the certificates that are missing, due, or missing a name.
pub fn ensure(cfg: &Config) -> Vec<(Fqdn, Outcome)> {
    let now = now();
    let mut out = Vec::new();
    let mut due = Vec::new();
    for plan in web::routes(cfg).certs() {
        match read(&plan.domain) {
            Ok(Some(info)) if info.state(&plan, now) == CertificateState::Current => out.push((plan.domain.clone(), Outcome::Current)),
            Err(e) => out.push((plan.domain.clone(), Outcome::Failed(e))),
            Ok(_) if !delegated(cfg, &plan.domain) => out.push((plan.domain.clone(), Outcome::NotDelegated)),
            Ok(_) => due.push(plan),
        }
    }
    // Hourly through `renew`, whether or not anything is due.
    remove_leftovers();
    if due.is_empty() {
        return out;
    }
    let runtime = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(r) => r,
        Err(e) => {
            out.extend(due.into_iter().map(|p| (p.domain, Outcome::Failed(e.to_string()))));
            return out;
        }
    };
    runtime.block_on(async {
        let account = match account().await {
            Ok(a) => a,
            Err(e) => {
                out.extend(due.into_iter().map(|p| (p.domain, Outcome::Failed(format!("ACME account: {e}")))));
                return;
            }
        };
        for plan in due {
            let zone = cfg.zone_of(&plan.domain).unwrap_or(&plan.domain).clone();
            let outcome = match issue(&account, &plan, &zone).await.and_then(|(chain, key)| store(&plan.domain, &chain, &key)) {
                Ok(info) => Outcome::Issued(info),
                Err(e) => Outcome::Failed(e),
            };
            out.push((plan.domain, outcome));
        }
    });
    out
}

/// Whether resolvers already send `domain`'s queries to this server's Knot:
/// the NS records of the zone that serves it. A subdomain in its parent's
/// zone has none of its own.
pub(crate) fn delegated(cfg: &Config, domain: &Fqdn) -> bool {
    let ns1 = cfg.desired().nameservers[0].to_string();
    let zone = cfg.zone_of(domain).unwrap_or(domain);
    dns::ns(zone.as_str()).is_ok_and(|ns| ns.contains(&ns1))
}

/// The stored account, for the directory in use.
#[derive(Serialize, Deserialize)]
struct StoredAccount {
    directory: String,
    credentials: AccountCredentials,
}

/// The ACME directory in use: Let's Encrypt, unless a test points elsewhere.
/// The ACME directory both Posthold and Stalwart order from: Let's Encrypt,
/// unless `POSTHOLD_ACME_DIRECTORY` names another (the test bed's Pebble).
pub fn directory() -> String {
    std::env::var(DIRECTORY_ENV).unwrap_or_else(|_| LetsEncrypt::Production.url().to_string())
}

/// The CAA issuer name for an ACME directory: its host's last two labels,
/// `letsencrypt.org` for Let's Encrypt, as Stalwart derives it.
pub fn caa_issuer(directory: &str) -> String {
    let host = directory.split("://").nth(1).unwrap_or(directory).split(['/', ':']).next().unwrap_or_default();
    let labels: Vec<&str> = host.split('.').collect();
    labels[labels.len().saturating_sub(2)..].join(".")
}

/// Posthold's account URI and CAA issuer, if the account exists already.
pub fn stored_account() -> Option<(String, String)> {
    let text = std::fs::read_to_string(paths::ACME_ACCOUNT).ok()?;
    let stored: serde_json::Value = serde_json::from_str(&text).ok()?;
    let directory = directory();
    if stored["directory"].as_str() != Some(directory.as_str()) {
        return None;
    }
    Some((stored["credentials"]["id"].as_str()?.to_string(), caa_issuer(&directory)))
}

/// Posthold's account URI and CAA issuer, registering the account first if needed.
pub fn ensure_account() -> Result<(String, String)> {
    if let Some(known) = stored_account() {
        return Ok(known);
    }
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?;
    let account = runtime.block_on(account()).map_err(|e| format!("ACME account: {e}"))?;
    Ok((account.id().to_string(), caa_issuer(&directory())))
}

async fn account() -> Result<Account> {
    let directory = directory();
    let builder = || match std::env::var(ROOT_ENV) {
        Ok(root) => Account::builder_with_root(root),
        Err(_) => Account::builder(),
    };
    if let Ok(text) = std::fs::read_to_string(paths::ACME_ACCOUNT)
        && let Ok(stored) = serde_json::from_str::<StoredAccount>(&text)
        && stored.directory == directory
    {
        return builder().map_err(|e| e.to_string())?.from_credentials(stored.credentials).await.map_err(|e| e.to_string());
    }
    // No contact address: Let's Encrypt no longer sends expiry mail, and `check` reports expiry.
    let new = NewAccount { contact: &[], terms_of_service_agreed: true, only_return_existing: false };
    let (account, credentials) =
        builder().map_err(|e| e.to_string())?.create(&new, directory.clone(), None).await.map_err(|e| e.to_string())?;
    let text = serde_json::to_string(&StoredAccount { directory, credentials }).map_err(|e| e.to_string())?;
    system::write_file(paths::ACME_ACCOUNT, &text, 0o600, system::ROOT)?;
    Ok(account)
}

/// One order: a TXT record per name, then the certificate. The records are
/// removed again whether or not the order succeeds.
/// `zone` is the zone that serves the plan's names, where the DNS-01 records go.
async fn issue(account: &Account, plan: &CertPlan, zone: &Fqdn) -> Result<(String, String)> {
    let ids: Vec<Identifier> = plan.names.iter().map(|n| Identifier::Dns(n.to_string())).collect();
    let mut order = account.new_order(&NewOrder::new(&ids)).await.map_err(|e| e.to_string())?;
    let mut records = Vec::new();
    let result = async {
        let mut auths = order.authorizations();
        while let Some(auth) = auths.next().await {
            let mut auth = auth.map_err(|e| e.to_string())?;
            match auth.status {
                AuthorizationStatus::Pending => {}
                AuthorizationStatus::Valid => continue,
                other => return Err(format!("authorization is {other:?}")),
            }
            let mut challenge = auth.challenge(ChallengeType::Dns01).ok_or("Let's Encrypt offered no DNS-01 challenge")?;
            let owner = format!("_acme-challenge.{}", challenge.identifier());
            let value = challenge.key_authorization().dns_value();
            let left = Challenge { zone: zone.clone(), owner: owner.clone(), value: value.clone() };
            // Recorded before it is added, so an interruption leaves it findable.
            let mut pending = pending()?;
            pending.push(left);
            save_pending(&pending)?;
            Knot.add_txt(zone, &owner, CHALLENGE_TTL, &value)?;
            records.push((owner, value));
            challenge.set_ready().await.map_err(|e| e.to_string())?;
        }
        let policy = RetryPolicy::new().timeout(Duration::from_secs(120));
        let status = order.poll_ready(&policy).await.map_err(|e| e.to_string())?;
        if status != OrderStatus::Ready {
            return Err(format!("order is {status:?}: {}", why_not_ready(&mut order).await));
        }
        let key = order.finalize().await.map_err(|e| e.to_string())?;
        let chain = order.poll_certificate(&policy).await.map_err(|e| e.to_string())?;
        Ok((chain, key))
    }
    .await;
    // The order's own result is what counts. Only Posthold's own values go:
    // Stalwart may have a challenge of its own at the same name.
    for (owner, value) in records {
        match Knot.remove_txt(zone, &owner, &value) {
            Ok(_) => {
                let saved = pending().and_then(|mut pending| {
                    pending.retain(|c| !(c.zone == *zone && c.owner == owner && c.value == value));
                    save_pending(&pending)
                });
                if let Err(e) = saved {
                    println!("acme: {e}");
                }
            }
            Err(e) => println!("acme: {owner} TXT not removed: {e}; the next run tries again"),
        }
    }
    result
}

/// What the CA said about an order that did not become ready: the order's
/// own error, else each failed challenge's, such as a CAA refusal.
async fn why_not_ready(order: &mut Order) -> String {
    let mut reasons: Vec<String> = order.state().error.iter().map(problem_text).collect();
    if reasons.is_empty() {
        let mut auths = order.authorizations();
        while let Some(Ok(mut auth)) = auths.next().await {
            if let Ok(state) = auth.refresh().await {
                reasons.extend(state.challenges.iter().filter_map(|c| c.error.as_ref()).map(problem_text));
            }
        }
    }
    reasons.dedup();
    if reasons.is_empty() { "the CA gave no reason".into() } else { reasons.join("; ") }
}

fn problem_text(p: &Problem) -> String {
    let mut text = p.detail.clone().or_else(|| p.r#type.clone()).unwrap_or_else(|| "unknown problem".into());
    for sub in &p.subproblems {
        if let Some(detail) = &sub.detail {
            text.push_str(&format!("; {detail}"));
        }
    }
    text
}

/// Writes the chain and key, root only, the key first.
fn store(domain: &Fqdn, chain: &str, key: &str) -> Result<CertInfo> {
    let info = parse(chain.as_bytes())?;
    let (crt, key_file) = files(domain);
    // The key for nginx's master process, which runs as root; the chain for the panel too.
    system::write_file(&key_file, key, 0o600, system::ROOT)?;
    system::write_file(&crt, chain, 0o640, system::PANEL_READS)?;
    Ok(info)
}

/// A challenge value Posthold put in a zone; see [`paths::ACME_CHALLENGES`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Challenge {
    zone: Fqdn,
    owner: String,
    value: String,
}

/// The values not removed yet. A missing file means none. An unreadable
/// one is an error, and is left as it is: it may be the only note of values
/// to remove.
fn pending() -> Result<Vec<Challenge>> {
    let path = paths::ACME_CHALLENGES;
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| format!("{path}: {e}")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(format!("{path}: {e}")),
    }
}

fn save_pending(pending: &[Challenge]) -> Result<()> {
    let text = serde_json::to_string(pending).map_err(|e| e.to_string())?;
    system::write_file(paths::ACME_CHALLENGES, &text, 0o600, system::ROOT).map(|_| ())
}

/// Whether a recorded challenge is one Posthold could have added: a valid
/// TXT value at an `_acme-challenge` name in its zone. Anything else in the
/// record is not acted on.
fn is_challenge(c: &Challenge) -> bool {
    c.owner.strip_prefix("_acme-challenge.").and_then(|name| Fqdn::try_from(name.to_string()).ok()).is_some_and(|name| name.is_in(&c.zone))
        && crate::config::TxtValue::try_from(c.value.clone()).is_ok()
}

/// Removes the values an interrupted run left, before new orders add theirs
/// and before a backup takes the zones. Only values Posthold recorded go;
/// another writer's at the same name stay.
pub(crate) fn remove_leftovers() {
    let pending = match pending() {
        Ok(p) => p,
        Err(e) => return println!("acme: {e}; leftover challenge values are not removed"),
    };
    if pending.is_empty() {
        return;
    }
    let mut left = Vec::new();
    for c in pending {
        if !is_challenge(&c) {
            println!("acme: {}: not a challenge value, left alone: {} {}", paths::ACME_CHALLENGES, c.owner, c.value);
            left.push(c);
            continue;
        }
        match Knot.remove_txt(&c.zone, &c.owner, &c.value) {
            Ok(true) => println!("acme: removed a challenge value left at {}", c.owner),
            Ok(false) => {}
            Err(e) => {
                println!("acme: {} TXT not removed: {e}", c.owner);
                left.push(c);
            }
        }
    }
    if let Err(e) = save_pending(&left) {
        println!("acme: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::{CertInfo, parse};
    use crate::{config::Fqdn, web::CertPlan};

    #[test]
    fn challenges_use_stalwarts_ttl() {
        // Posthold leaves the TTL of Stalwart's DNS server entry at its default.
        let stalwart = registry::schema::structs::DnsServerTsig::default().ttl;
        assert_eq!(stalwart.into_inner().as_secs(), u64::from(super::CHALLENGE_TTL));
    }

    #[test]
    fn reads_names_and_validity() {
        let mut params = rcgen::CertificateParams::new(vec!["example.org".to_string(), "www.example.org".to_string()]).unwrap();
        params.not_before = rcgen::date_time_ymd(2026, 1, 1);
        params.not_after = rcgen::date_time_ymd(2026, 4, 1);
        let key = rcgen::KeyPair::generate().unwrap();
        let pem = params.self_signed(&key).unwrap().pem();
        let info = parse(pem.as_bytes()).unwrap();
        assert_eq!(info.names.iter().map(String::as_str).collect::<Vec<_>>(), ["example.org", "www.example.org"]);
        assert_eq!(info.not_after - info.not_before, 90 * 86_400);
        assert_eq!(info.not_after - info.renew_after(), 30 * 86_400);
        assert_eq!(info.not_after - info.overdue_after(), 15 * 86_400);

        let plan = |names: &[&str]| CertPlan {
            domain: Fqdn::try_from("example.org".to_string()).unwrap(),
            names: names.iter().map(|n| Fqdn::try_from(n.to_string()).unwrap()).collect(),
        };
        assert!(info.covers(&plan(&["example.org", "www.example.org"])));
        assert!(!info.covers(&plan(&["example.org", "shop.example.org"])));
        assert!(info.self_signed);
        let _: CertInfo = info;
    }

    #[test]
    fn the_placeholder_covers_the_plan_and_names_itself() {
        let name = |s: &str| Fqdn::try_from(s.to_string()).unwrap();
        let plan = CertPlan { domain: name("example.org"), names: vec![name("example.org"), name("www.example.org")] };
        let (chain, key) = super::self_signed(&plan).unwrap();
        let info = parse(chain.as_bytes()).unwrap();
        assert!(info.covers(&plan) && info.self_signed);
        assert!(key.contains("PRIVATE KEY"));
    }
}
