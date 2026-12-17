//! The websites' certificates: Let's Encrypt, proven with DNS-01 records
//! that Posthold writes into Knot itself. One certificate per hosted domain
//! covers its website and `www.` name (see [`web::Routes::certs`]).
//!
//! `apply` and the hourly `posthold renew` call [`ensure`]; `posthold serve`
//! only reads the files.

use crate::{
    config::{Config, Fqdn},
    dns,
    knot::Knot,
    paths, system,
    web::{self, CertPlan},
};
use instant_acme::{Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, LetsEncrypt, NewAccount, NewOrder, OrderStatus, RetryPolicy};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, time::Duration};

pub type Result<T> = std::result::Result<T, String>;

/// Tests point these at a Pebble server; a server always uses Let's Encrypt.
const DIRECTORY_ENV: &str = "POSTHOLD_ACME_DIRECTORY";
const ROOT_ENV: &str = "POSTHOLD_ACME_ROOT";

/// A certificate on disk: the names it covers and when it is valid, in Unix seconds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertInfo {
    pub names: BTreeSet<String>,
    pub not_before: i64,
    pub not_after: i64,
}

impl CertInfo {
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

/// The certificate stored for `domain`, if any.
pub fn read(domain: &Fqdn) -> Result<Option<CertInfo>> {
    let (crt, _) = files(domain);
    match std::fs::read(&crt) {
        Ok(pem) => parse(&pem).map(Some).map_err(|e| format!("{crt}: {e}")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{crt}: {e}")),
    }
}

/// The first certificate of a PEM chain.
pub(crate) fn parse(pem: &[u8]) -> Result<CertInfo> {
    let (_, pem) = x509_parser::pem::parse_x509_pem(pem).map_err(|e| e.to_string())?;
    let cert = pem.parse_x509().map_err(|e| e.to_string())?;
    let mut names = BTreeSet::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for n in &san.value.general_names {
            if let x509_parser::extensions::GeneralName::DNSName(d) = n {
                names.insert(d.to_ascii_lowercase());
            }
        }
    }
    let v = cert.validity();
    Ok(CertInfo { names, not_before: v.not_before.timestamp(), not_after: v.not_after.timestamp() })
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
            Ok(Some(info)) if info.covers(&plan) && now < info.renew_after() => out.push((plan.domain.clone(), Outcome::Current)),
            Err(e) => out.push((plan.domain.clone(), Outcome::Failed(e))),
            Ok(_) if !delegated(cfg, &plan.domain) => out.push((plan.domain.clone(), Outcome::NotDelegated)),
            Ok(_) => due.push(plan),
        }
    }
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
            let outcome = match issue(&account, &plan).await.and_then(|(chain, key)| store(&plan.domain, &chain, &key)) {
                Ok(info) => Outcome::Issued(info),
                Err(e) => Outcome::Failed(e),
            };
            out.push((plan.domain, outcome));
        }
    });
    out
}

/// Whether resolvers already send `domain`'s queries to this server's Knot.
fn delegated(cfg: &Config, domain: &Fqdn) -> bool {
    let ns1 = cfg.hostname.child("ns1").to_string();
    dns::ns(domain.as_str()).is_ok_and(|ns| ns.contains(&ns1))
}

/// The stored account, for the directory in use.
#[derive(Serialize, Deserialize)]
struct StoredAccount {
    directory: String,
    credentials: AccountCredentials,
}

async fn account() -> Result<Account> {
    let directory = std::env::var(DIRECTORY_ENV).unwrap_or_else(|_| LetsEncrypt::Production.url().to_string());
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
    let (account, credentials) = builder().map_err(|e| e.to_string())?.create(&new, directory.clone(), None).await.map_err(|e| e.to_string())?;
    let text = serde_json::to_string(&StoredAccount { directory, credentials }).map_err(|e| e.to_string())?;
    system::write_file(paths::ACME_ACCOUNT, &text, 0o600, system::ROOT)?;
    Ok(account)
}

/// One order: a TXT record per name, then the certificate. The records are
/// removed again whether or not the order succeeds.
async fn issue(account: &Account, plan: &CertPlan) -> Result<(String, String)> {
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
            Knot.set_txt(&plan.domain, &owner, 60, &challenge.key_authorization().dns_value())?;
            records.push(owner);
            challenge.set_ready().await.map_err(|e| e.to_string())?;
        }
        let policy = RetryPolicy::new().timeout(Duration::from_secs(120));
        let status = order.poll_ready(&policy).await.map_err(|e| e.to_string())?;
        if status != OrderStatus::Ready {
            return Err(format!("order is {status:?}: Let's Encrypt could not see the _acme-challenge records"));
        }
        let key = order.finalize().await.map_err(|e| e.to_string())?;
        let chain = order.poll_certificate(&policy).await.map_err(|e| e.to_string())?;
        Ok((chain, key))
    }
    .await;
    for owner in records {
        let _ = Knot.remove(&plan.domain, &owner, "TXT");
    }
    result
}

/// Writes the chain and key, root only, the key first.
fn store(domain: &Fqdn, chain: &str, key: &str) -> Result<CertInfo> {
    let info = parse(chain.as_bytes())?;
    let (crt, key_file) = files(domain);
    system::write_file(&key_file, key, 0o600, system::ROOT)?;
    system::write_file(&crt, chain, 0o600, system::ROOT)?;
    Ok(info)
}

#[cfg(test)]
mod tests {
    use super::{CertInfo, parse};
    use crate::{config::Fqdn, web::CertPlan};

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
        let _: CertInfo = info;
    }
}
