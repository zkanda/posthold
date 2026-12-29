//! Typed JMAP client for Stalwart's registry (`x:` methods).
//!
//! Every object is (de)serialized with Stalwart's own `registry` crate, pinned
//! to the Stalwart release Posthold ships, so the wire format is checked by the
//! compiler instead of by hand-written JSON.

use crate::{http, paths, system};
use base64::Engine;
use registry::{
    schema::{
        enums::{MtaIpStrategy, NetworkListenerProtocol, OAuthGrantType, OAuthScope, PolicyEnforcement, ServiceProtocol},
        prelude::Id as RegistryId,
        structs::{
            Account, AcmeProvider, Application, BlockedIp, Certificate, CertificateManagement, DkimSignature, DnsManagement, DnsServer,
            Domain, MailExchanger, MailingList, MtaConnectionIpHost, MtaConnectionStrategy, MtaRoute, NetworkListener, OAuthClient,
        },
    },
    types::{datetime::UTCDateTime, ipmask::IpAddrOrMask, list::List, map::Map},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    marker::PhantomData,
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use ureq::http::Request;

mod dns;
mod mailbox;
pub use mailbox::*;
mod tasks;

pub use tasks::TaskOutcome;

/// A kind of registry object, bound to the name its `x:` methods carry.
pub trait Object {
    const NAME: &'static str;
    /// Properties only Stalwart fills in, besides [`SERVER_SET`]: a create
    /// that includes them is refused.
    const SERVER_SET: &'static [&'static str] = &[];
}

macro_rules! objects {
    ($($object:ident),* $(,)?) => {
        $(impl Object for $object {
            const NAME: &'static str = stringify!($object);
        })*
    };
}

objects!(
    Account,
    AppPassword,
    Application,
    BlockedIp,
    Certificate,
    DkimSignature,
    DnsServer,
    Domain,
    MailingList,
    MtaConnectionStrategy,
    MtaRoute,
    NetworkListener,
    OAuthClient,
);

impl Object for AcmeProvider {
    const NAME: &'static str = "AcmeProvider";
    // Filled when Stalwart registers the account.
    const SERVER_SET: &'static [&'static str] = &["accountKey", "accountUri", "accountHashPrefix", "caaIdentities", "issuerDomainNames"];
}

/// `x:AppPassword`, which Posthold knows only by id.
pub enum AppPassword {}

use registry::schema::structs::Task;
impl Object for Task {
    const NAME: &'static str = "Task";
    const SERVER_SET: &'static [&'static str] = &["status"];
}

/// The id of a `T` in the registry. One kind's id does not pass for another's.
pub struct Id<T>(RegistryId, PhantomData<fn() -> T>);

impl<T> Id<T> {
    pub fn parse(s: &str) -> Result<Self> {
        if s.is_empty() {
            return Err("empty Stalwart id".into());
        }
        id(s).map(|id| Id(id, PhantomData))
    }

    /// The id as the registry's own types hold it, to refer to the object from another.
    pub fn raw(self) -> RegistryId {
        self.0
    }
}

impl<T> Clone for Id<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for Id<T> {}

impl<T> PartialEq for Id<T> {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl<T> Eq for Id<T> {}

impl<T> fmt::Display for Id<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&id_str(&self.0))
    }
}

impl<T> fmt::Debug for Id<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Id({self})")
    }
}

/// New values for some properties of a `Self::Of`, as `update` sends them:
/// it serializes to an object of property names and values.
pub trait Patch: Serialize {
    type Of: Object;
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum DomainPatch<'a> {
    DnsManagement(&'a DnsManagement),
    CertificateManagement(&'a CertificateManagement),
    CatchAllAddress(&'a str),
}

impl Patch for DomainPatch<'_> {
    type Of = Domain;
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum AcmeProviderPatch {
    ReuseKey(bool),
}

impl Patch for AcmeProviderPatch {
    type Of = AcmeProvider;
}

/// A certificate in Stalwart's registry, without its private key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredCertificate {
    pub id: Id<Certificate>,
    /// Its names; a wildcard as `*.example.com`.
    pub names: Vec<String>,
    /// Seconds since 1970.
    pub expires: i64,
}

impl StoredCertificate {
    fn parse(item: &Value) -> Result<Self> {
        let bad = |what: &str| format!("x:Certificate/get: {what}");
        let names = item["subjectAlternativeNames"].as_object().ok_or_else(|| bad("no names"))?;
        let expires: UTCDateTime =
            serde_json::from_value(item["notValidAfter"].clone()).map_err(|e| bad(&format!("notValidAfter: {e}")))?;
        Ok(StoredCertificate { id: id_in(Certificate::NAME, item)?, names: names.keys().cloned().collect(), expires: expires.timestamp() })
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum MailingListPatch<'a> {
    Recipients(&'a Map<String>),
}

impl Patch for MailingListPatch<'_> {
    type Of = MailingList;
}

/// For an MX route: only those have the property.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum MtaRoutePatch<'a> {
    IpLookupStrategy(&'a MtaIpStrategy),
}

impl Patch for MtaRoutePatch<'_> {
    type Of = MtaRoute;
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum MtaConnectionStrategyPatch<'a> {
    LocalIps(&'a List<MtaConnectionIpHost>),
}

impl Patch for MtaConnectionStrategyPatch<'_> {
    type Of = MtaConnectionStrategy;
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApplicationPatch {
    pub resource_url: String,
    pub enable: bool,
}

impl Patch for ApplicationPatch {
    type Of = Application;
}

/// A public client's settings. It has no secret: with one, Stalwart would
/// demand it.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OAuthClientPatch<'a> {
    description: &'a Option<String>,
    redirect_uris: &'a Map<String>,
    scopes: &'a Map<OAuthScope>,
    grant_types: &'a Map<OAuthGrantType>,
    secret: (),
}

impl<'a> OAuthClientPatch<'a> {
    pub fn public(want: &'a OAuthClient) -> Self {
        OAuthClientPatch {
            description: &want.description,
            redirect_uris: &want.redirect_uris,
            scopes: &want.scopes,
            grant_types: &want.grant_types,
            secret: (),
        }
    }
}

impl Patch for OAuthClientPatch<'_> {
    type Of = OAuthClient;
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkListenerPatch {
    protocol: NetworkListenerProtocol,
    bind: BTreeMap<String, bool>,
    override_proxy_trusted_networks: BTreeMap<String, bool>,
}

impl NetworkListenerPatch {
    /// Bound to `bind` alone, taking PROXY headers from `proxy_from` alone.
    pub fn new(protocol: NetworkListenerProtocol, bind: SocketAddr, proxy_from: Option<IpAddr>) -> Self {
        NetworkListenerPatch {
            protocol,
            bind: [(bind.to_string(), true)].into(),
            override_proxy_trusted_networks: proxy_from.map(|ip| (ip.to_string(), true)).into_iter().collect(),
        }
    }
}

impl Patch for NetworkListenerPatch {
    type Of = NetworkListener;
}

/// Whether `patch` would change `have`: the comparison `apply` updates on and
/// `check` reports.
pub fn differs<P: Patch>(have: &P::Of, patch: &P) -> bool
where
    P::Of: Serialize,
{
    let (Ok(Value::Object(have)), Ok(Value::Object(patch))) = (serde_json::to_value(have), serde_json::to_value(patch)) else {
        return true;
    };
    patch.iter().any(|(property, value)| have.get(property) != Some(value))
}

/// Where Stalwart's own backup task writes: `DataRetention.backupTarget`.
#[derive(Debug, PartialEq, Eq)]
pub enum BackupTarget {
    Disabled,
    Directory(String),
    /// A kind Posthold never sets, such as Stalwart's own S3 target.
    Other,
}

impl BackupTarget {
    fn parse(target: &Value) -> Result<Self> {
        match (target["@type"].as_str(), target["path"].as_str()) {
            (Some("Disabled"), _) => Ok(BackupTarget::Disabled),
            (Some("FileSystem"), Some(path)) => Ok(BackupTarget::Directory(path.to_string())),
            (Some("FileSystem"), None) => Err("x:DataRetention/get: a backup directory without a path".into()),
            (Some(_), _) => Ok(BackupTarget::Other),
            (None, _) => Err("x:DataRetention/get: no backupTarget".into()),
        }
    }
}

pub struct Stalwart {
    base: String,
    api: String,
    auth: String,
    /// Loopback only: never through a proxy.
    agent: ureq::Agent,
}

/// Stalwart's administrator, as the bootstrap call returned it.
#[derive(Serialize, Deserialize)]
pub struct AdminCredential {
    pub username: String,
    pub secret: String,
}

/// One registry object: its server id and its typed value.
pub struct Obj<T> {
    pub id: Id<T>,
    pub value: T,
    /// Properties the server sent that the pinned types do not know.
    pub unknown: Vec<String>,
}

pub type Result<T> = std::result::Result<T, String>;

/// Why a JMAP call failed, for the callers that decide something on it.
/// Everything else reads it as text, through [`Stalwart::call`].
#[derive(Debug)]
enum CallError {
    /// Stalwart refused the request: HTTP 401 or 403.
    Denied(u16),
    /// A method-level JMAP error, such as `forbidden` or `unknownMethod`.
    Method(Value),
    /// Anything else: no answer, another status, a body that is not JMAP.
    Other(String),
}

impl fmt::Display for CallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CallError::Denied(code) => write!(f, "JMAP request failed: status code {code}"),
            CallError::Method(e) => write!(f, "JMAP error: {e}"),
            CallError::Other(e) => f.write_str(e),
        }
    }
}

impl Stalwart {
    pub fn new(url: &str, user: &str, password: &str) -> Self {
        let token = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"));
        Self::with_auth(url, format!("Basic {token}"))
    }

    /// The local Stalwart, as whoever holds this OAuth access token.
    pub fn bearer(token: &str) -> Self {
        Self::with_auth(&paths::stalwart_url(), format!("Bearer {token}"))
    }

    fn with_auth(url: &str, auth: String) -> Self {
        let base = url.trim_end_matches('/').to_string();
        // Bounded, so a hung Stalwart makes Posthold fail with an error instead of hanging.
        let agent = http::config()
            .proxy(None)
            .timeout_connect(Some(Duration::from_secs(5)))
            .timeout_per_read(Some(Duration::from_secs(60)))
            .timeout_per_write(Some(Duration::from_secs(60)))
            // WebDAV's, such as MKCALENDAR.
            .allow_non_standard_methods(true)
            .build()
            .new_agent();
        Stalwart { api: format!("{base}/jmap/"), base, auth, agent }
    }

    /// Redeems an authorization code from Stalwart's sign-in page for an
    /// access token. The panel is a public client: PKCE, no secret.
    pub fn redeem_code(client_id: &str, code: &str, verifier: &str, redirect_uri: &str) -> Result<String> {
        let s = Self::with_auth(&paths::stalwart_url(), String::new());
        let resp = s.agent.post(&format!("{}/auth/token", s.base)).send_form([
            ("grant_type", "authorization_code"),
            ("client_id", client_id),
            ("code", code),
            ("code_verifier", verifier),
            ("redirect_uri", redirect_uri),
        ]);
        let body: Value = match resp {
            Ok(r) if r.status().is_success() => http::json(r).map_err(|e| format!("token response is not JSON: {e}"))?,
            Ok(r) => http::json(r).unwrap_or_default(),
            Err(e) => return Err(format!("token request failed: {e}")),
        };
        body["access_token"]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| format!("Stalwart refused the sign-in: {}", body["error"].as_str().unwrap_or("no access token")))
    }

    /// Whether this account administers the server: only an administrator
    /// may read the system settings.
    /// A refusal means no; any other failure is an error, never a yes.
    pub fn is_admin(&self) -> Result<bool> {
        match self.try_call(Self::singleton_call("SystemSettings", &["id"])) {
            Ok(resp) => Self::singleton_of("SystemSettings", &resp).map(|_| true),
            Err(CallError::Denied(_) | CallError::Method(_)) => Ok(false),
            Err(e) => Err(e.to_string()),
        }
    }

    /// The local Stalwart, as Posthold's administrator.
    pub fn local() -> Result<Self> {
        let path = paths::STALWART_ADMIN;
        let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
        let c: AdminCredential = toml::from_str(&text).map_err(|e| format!("{path}: {e}"))?;
        Ok(Stalwart::new(&paths::stalwart_url(), &c.username, &c.secret))
    }

    /// Waits until Stalwart answers JMAP with these credentials.
    pub fn wait_ready(&self, secs: u64) -> Result<()> {
        system::wait_for("Stalwart", secs, || {
            match self.try_call(json!([["x:Bootstrap/get", {}, "0"]])) {
                // Outside bootstrap mode the method does not exist; any JMAP answer means ready.
                Ok(_) | Err(CallError::Method(_)) => Ok(()),
                Err(e) => Err(e.to_string()),
            }
        })
        .map(|_| ())
    }

    /// The JMAP session of the signed-in account: its mail account id and its username.
    pub fn mail_account(&self) -> Result<(String, String)> {
        let session = self.session()?;
        let account = session["primaryAccounts"]["urn:ietf:params:jmap:mail"].as_str().ok_or("JMAP session: no mail account")?;
        Ok((account.to_string(), Self::username_of(&session)?))
    }

    /// The signed-in account's name.
    pub fn username(&self) -> Result<String> {
        Self::username_of(&self.session()?)
    }

    fn session(&self) -> Result<Value> {
        let resp = self
            .agent
            .get(&format!("{}/jmap/session", self.base))
            .header("Authorization", &self.auth)
            .call()
            .map_err(|e| format!("JMAP session: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("JMAP session: status {}", resp.status()));
        }
        http::json(resp).map_err(|e| format!("JMAP session is not JSON: {e}"))
    }

    fn username_of(session: &Value) -> Result<String> {
        session["username"].as_str().map(str::to_string).ok_or_else(|| "JMAP session: no username".to_string())
    }

    /// Uploads a blob into `account` and returns its blob id.
    fn upload(&self, account: &str, content_type: &str, bytes: &[u8]) -> Result<String> {
        let resp = self
            .agent
            .post(&format!("{}/jmap/upload/{account}/", self.base))
            .header("Authorization", &self.auth)
            .header("Content-Type", content_type)
            .send(bytes)
            .map_err(|e| format!("upload failed: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("upload failed: status {}", resp.status()));
        }
        let resp: Value = http::json(resp).map_err(|e| e.to_string())?;
        resp["blobId"].as_str().map(str::to_string).ok_or_else(|| format!("upload: no blobId in {resp}"))
    }

    /// A login of this account's that can't send calendar invitations, and
    /// its id for [`Self::destroy`]. Over CalDAV Stalwart
    /// invites an upcoming event's guests on every new copy, unless the login
    /// lacks this permission. It ends at `expires` (RFC 3339) by itself.
    pub fn without_invitations(&self, expires: &str) -> Result<(Self, Id<AppPassword>)> {
        let login = json!({
            "description": "posthold migrate",
            "expiresAt": expires,
            "permissions": { "@type": "Disable", "permissions": { "calendarSchedulingSend": true } }
        });
        let made = self.set(AppPassword::NAME, Change::Create(login))?;
        let secret = made["secret"].as_str().ok_or("x:AppPassword/set create: no secret")?;
        Ok((Self::new(&self.base, &self.username()?, secret), id_in(AppPassword::NAME, &made)?))
    }

    /// WebDAV request against `/dav/...`; returns the status code.
    pub fn dav(&self, method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> Result<u16> {
        let mut req = Request::builder().method(method).uri(format!("{}{path}", self.base)).header("Authorization", &self.auth);
        for (name, value) in headers {
            req = req.header(*name, *value);
        }
        let resp = req.body(body).map_err(ureq::Error::from).and_then(|r| self.agent.run(r));
        resp.map(|r| r.status().as_u16()).map_err(|e| format!("{method} {path}: {e}"))
    }

    /// Sends method calls and returns each response's arguments, in order:
    /// one for each call, or an error.
    fn call(&self, calls: Value) -> Result<Vec<Value>> {
        self.try_call(calls).map_err(|e| e.to_string())
    }

    fn try_call(&self, calls: Value) -> std::result::Result<Vec<Value>, CallError> {
        let body = json!({
            "using": ["urn:ietf:params:jmap:core", "urn:stalwart:jmap",
                      "urn:ietf:params:jmap:mail", "urn:ietf:params:jmap:submission"],
            "methodCalls": calls,
        });
        let resp = self
            .agent
            .post(&self.api)
            .header("Authorization", &self.auth)
            .send_json(&body)
            .map_err(|e| CallError::Other(format!("JMAP request failed: {e}")))?;
        match resp.status().as_u16() {
            200..300 => {}
            code @ (401 | 403) => return Err(CallError::Denied(code)),
            _ => return Err(CallError::Other(format!("JMAP request failed: status {}", resp.status()))),
        }
        let resp: Value = http::json(resp).map_err(|e| CallError::Other(format!("JMAP response is not JSON: {e}")))?;
        answers(&body["methodCalls"], resp)
    }

    /// Every `T` in the registry. All of them parse, or it is an error: what
    /// `apply` and `check` compare is never part of the truth.
    pub fn get<T: Object + DeserializeOwned + Serialize>(&self) -> Result<Vec<Obj<T>>> {
        objects_in(&self.call(json!([[format!("x:{}/get", T::NAME), {}, "0"]]))?)
    }

    /// The ids of every `T`, and nothing else of them, such as an ACME account's key.
    pub fn ids<T: Object>(&self) -> Result<Vec<Id<T>>> {
        let resp = self.call(json!([[format!("x:{}/get", T::NAME), {"properties": ["id"]}, "0"]]))?;
        list_in(T::NAME, &resp)?.iter().map(|item| id_in(T::NAME, item)).collect()
    }

    pub fn create<T: Object + Serialize>(&self, value: &T) -> Result<Id<T>> {
        id_in(T::NAME, &self.set(T::NAME, Change::Create(to_create(value)?))?)
    }

    /// Sets the properties in `patch`, and no others.
    pub fn update<P: Patch>(&self, id: Id<P::Of>, patch: &P) -> Result<()> {
        let patch = serde_json::to_value(patch).map_err(|e| e.to_string())?;
        self.set(<P::Of as Object>::NAME, Change::Update(&id.to_string(), patch)).map(|_| ())
    }

    pub fn destroy<T: Object>(&self, id: Id<T>) -> Result<()> {
        self.set(T::NAME, Change::Destroy(&id.to_string())).map(|_| ())
    }

    /// One change through `x:<object>/set`, and what the server says it made.
    fn set(&self, object: &str, change: Change) -> Result<Value> {
        let resp = self.call(json!([[format!("x:{object}/set"), change.arguments(), "0"]]))?;
        change.confirmed(object, resp.first().unwrap_or(&Value::Null))
    }

    /// Where Stalwart's own backup task writes.
    pub fn backup_target(&self) -> Result<BackupTarget> {
        BackupTarget::parse(&self.singleton("DataRetention", &["backupTarget"])?["backupTarget"])
    }

    /// Has Stalwart's own backup task write into `directory`, uncompressed,
    /// or turns it off.
    pub fn set_backup_target(&self, directory: Option<&str>) -> Result<()> {
        let patch = match directory {
            Some(path) => json!({ "backupTarget": { "@type": "FileSystem", "path": path }, "backupCompression": "none" }),
            None => json!({ "backupTarget": { "@type": "Disabled" } }),
        };
        self.set("DataRetention", Change::Update(SINGLETON, patch)).map(|_| ())
    }

    /// The ACME providers, and whether each keeps a certificate's key when it renews.
    pub fn acme_providers(&self) -> Result<Vec<(Id<AcmeProvider>, bool)>> {
        // Named properties: the account's key stays in Stalwart.
        let resp = self.call(json!([["x:AcmeProvider/get", {"properties": ["id", "reuseKey"]}, "0"]]))?;
        list_in(AcmeProvider::NAME, &resp)?.iter().map(|p| Ok((id_in(AcmeProvider::NAME, p)?, p["reuseKey"] == true))).collect()
    }

    /// Every certificate Stalwart holds, without its private key.
    pub fn certificates(&self) -> Result<Vec<StoredCertificate>> {
        let properties = ["id", "subjectAlternativeNames", "notValidAfter"];
        let resp = self.call(json!([["x:Certificate/get", {"properties": properties}, "0"]]))?;
        list_in(Certificate::NAME, &resp)?.iter().map(StoredCertificate::parse).collect()
    }

    /// The certificate for a client that names no server, or one Stalwart has none for.
    pub fn default_certificate(&self) -> Result<Option<Id<Certificate>>> {
        self.singleton("SystemSettings", &["defaultCertificateId"])?["defaultCertificateId"].as_str().map(Id::parse).transpose()
    }

    pub fn set_default_certificate(&self, id: Id<Certificate>) -> Result<()> {
        self.set("SystemSettings", Change::Update(SINGLETON, json!({ "defaultCertificateId": id.to_string() })))?;
        self.act("ReloadTlsCertificates")
    }

    /// The MTA-STS policy set for every domain. No names stand for [`Self::mail_exchangers`].
    pub fn mta_sts(&self) -> Result<StsPolicy> {
        let set = self.singleton("MtaSts", &["mode", "mxHosts"])?;
        let failed = |e: serde_json::Error| format!("x:MtaSts/get: {e}");
        let hosts: Map<String> = serde_json::from_str(&set["mxHosts"].to_string()).map_err(failed)?;
        Ok(StsPolicy { mode: serde_json::from_value(set["mode"].clone()).map_err(failed)?, mx: hosts.into_inner().into_iter().collect() })
    }

    /// The policy other servers read. It is the one set only after a reload.
    pub fn served_mta_sts(&self) -> Result<StsPolicy> {
        let url = format!("{}/.well-known/mta-sts.txt", self.base);
        let mut resp = self.agent.get(&url).call().map_err(|e| format!("GET {url}: {e}"))?;
        if resp.status().as_u16() == 404 {
            return Ok(StsPolicy { mode: PolicyEnforcement::Disable, mx: BTreeSet::new() });
        }
        StsPolicy::parse(&resp.body_mut().read_to_string().map_err(|e| format!("GET {url}: {e}"))?)
    }

    pub fn set_mta_sts(&self, policy: &StsPolicy) -> Result<()> {
        let hosts = Map::new(policy.mx.iter().cloned().collect());
        self.set("MtaSts", Change::Update(SINGLETON, json!({ "mode": policy.mode, "mxHosts": hosts })))?;
        self.act("ReloadSettings")
    }

    /// The names Stalwart publishes in every domain's MX records.
    pub fn mail_exchangers(&self) -> Result<BTreeSet<String>> {
        let settings = self.singleton("SystemSettings", &["defaultHostname", "mailExchangers"])?;
        let host = settings["defaultHostname"].as_str().ok_or("x:SystemSettings/get: no defaultHostname")?;
        let list: List<MailExchanger> =
            serde_json::from_str(&settings["mailExchangers"].to_string()).map_err(|e| format!("x:SystemSettings/get: {e}"))?;
        Ok(list.iter().map(|mx| mx.hostname.as_deref().unwrap_or(host).to_string()).collect())
    }

    /// Those of `protocols` that Stalwart advertises, in SRV records and autoconfig.
    pub fn advertised(&self, protocols: &[ServiceProtocol]) -> Result<Vec<ServiceProtocol>> {
        let settings = self.singleton("SystemSettings", &["services"])?;
        let services = settings["services"].as_object().ok_or("x:SystemSettings/get: no services")?;
        Ok(protocols.iter().filter(|p| services.contains_key(&wire_name(*p))).copied().collect())
    }

    /// Takes `protocols` off the services Stalwart advertises. It reads them when it starts.
    pub fn stop_advertising(&self, protocols: &[ServiceProtocol]) -> Result<()> {
        let patch = protocols.iter().map(|p| (format!("services/{}", wire_name(p)), Value::Null)).collect();
        self.set("SystemSettings", Change::Update(SINGLETON, Value::Object(patch))).map(|_| ())
    }

    /// `properties` of a singleton object, such as `SystemSettings`, as JSON.
    fn singleton(&self, object: &str, properties: &[&str]) -> Result<Value> {
        Self::singleton_of(object, &self.call(Self::singleton_call(object, properties))?)
    }

    fn singleton_call(object: &str, properties: &[&str]) -> Value {
        json!([[format!("x:{object}/get"), {"ids": [SINGLETON], "properties": properties}, "0"]])
    }

    fn singleton_of(object: &str, resp: &[Value]) -> Result<Value> {
        match list_in(object, resp)?.as_slice() {
            [one] if one.is_object() => Ok(one.clone()),
            _ => Err(format!("x:{object}/get: no singleton")),
        }
    }

    /// Leaves bootstrap mode with the given settings and returns the
    /// administrator Stalwart created. Only valid in bootstrap mode.
    pub fn bootstrap(&self, settings: &registry::schema::structs::Bootstrap) -> Result<AdminCredential> {
        let mut value = serde_json::to_value(settings).map_err(|e| e.to_string())?;
        strip_server_set(&mut value);
        let made = self.set("Bootstrap", Change::Update(SINGLETON, value))?;
        match (made["username"].as_str(), made["secret"].as_str()) {
            (Some(username), Some(secret)) => Ok(AdminCredential { username: username.into(), secret: secret.into() }),
            _ => Err("x:Bootstrap/set: no administrator in the answer".into()),
        }
    }

    /// The status a page of a web application answers, without signing in.
    pub fn page(&self, path: &str) -> Result<u16> {
        match self.agent.get(&format!("{}{path}", self.base)).call() {
            Ok(r) => Ok(r.status().as_u16()),
            Err(e) => Err(format!("GET {path}: {e}")),
        }
    }

    /// Has Stalwart load its web applications again.
    pub fn update_apps(&self) -> Result<()> {
        self.act("UpdateApps")
    }

    /// Removes every block that covers `ip`, and returns them. The running
    /// server keeps its own copy of the list, so it loads that again.
    pub fn unblock(&self, ip: IpAddr) -> Result<Vec<String>> {
        let blocks: Vec<_> = self.blocks()?.into_iter().filter(|b| covers(&b.value.address, ip)).collect();
        for b in &blocks {
            self.destroy(b.id)?;
        }
        // Also when none is listed: one removed in Stalwart's admin may still be in force.
        self.act("ReloadBlockedIps")?;
        Ok(blocks.iter().map(|b| b.value.address.to_string()).collect())
    }

    /// Every block. They have no end date, so there can be more than Stalwart
    /// returns to one `get`.
    fn blocks(&self) -> Result<Vec<Obj<BlockedIp>>> {
        const PAGE: usize = 100;
        let mut all = Vec::new();
        loop {
            let query = json!({ "position": all.len(), "limit": PAGE });
            let page = self.call(json!([["x:BlockedIp/query", query, "0"]]))?;
            let ids = page.first().and_then(|p| p["ids"].as_array()).ok_or("x:BlockedIp/query: no ids")?;
            if ids.is_empty() {
                return Ok(all);
            }
            let found = objects_in(&self.call(json!([["x:BlockedIp/get", { "ids": ids }, "0"]]))?)?;
            // One that ended in between is missing; its place still counts, or the loop would not end.
            if found.len() < ids.len() {
                return Err("the list of blocks changed while it was read; run it again".into());
            }
            all.extend(found);
        }
    }

    fn act(&self, action: &str) -> Result<()> {
        self.set("Action", Change::Create(json!({ "@type": action }))).map(|_| ())
    }
}

/// Whether a block of `net` covers `ip`. Stalwart blocks IPv6 by /64.
fn covers(net: &IpAddrOrMask, ip: IpAddr) -> bool {
    match (net, ip.to_canonical()) {
        (IpAddrOrMask::V4 { addr, mask }, IpAddr::V4(ip)) => addr.to_bits() & mask == ip.to_bits() & mask,
        (IpAddrOrMask::V6 { addr, mask }, IpAddr::V6(ip)) => addr.to_bits() & mask == ip.to_bits() & mask,
        _ => false,
    }
}

/// An MTA-STS policy (RFC 8461): how strict, and for which mail servers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StsPolicy {
    pub mode: PolicyEnforcement,
    pub mx: BTreeSet<String>,
}

impl StsPolicy {
    fn parse(text: &str) -> Result<Self> {
        let values = |key: &'static str| text.lines().filter_map(move |l| l.strip_prefix(key)).map(str::trim);
        let mode = match values("mode:").next() {
            Some("enforce") => PolicyEnforcement::Enforce,
            Some("testing") => PolicyEnforcement::Testing,
            Some("none") => PolicyEnforcement::Disable,
            other => return Err(format!("the MTA-STS policy has mode {other:?}")),
        };
        Ok(StsPolicy { mode, mx: values("mx:").map(str::to_string).collect() })
    }
}

/// The id JMAP gives an object there is only one of.
const SINGLETON: &str = "singleton";

/// One change in a `/set` call.
enum Change<'a> {
    Create(Value),
    Update(&'a str, Value),
    Destroy(&'a str),
}

impl Change<'_> {
    fn arguments(&self) -> Value {
        match self {
            Change::Create(value) => json!({ "create": { "n": value } }),
            Change::Update(id, patch) => json!({ "update": { *id: patch } }),
            Change::Destroy(id) => json!({ "destroy": [id] }),
        }
    }

    /// What the answer lists under this change. A change the answer does not
    /// confirm did not happen, whether or not it says why.
    fn confirmed(&self, object: &str, answer: &Value) -> Result<Value> {
        let (what, refused, made) = match self {
            Change::Create(_) => ("create".to_string(), &answer["notCreated"]["n"], answer["created"].get("n").cloned()),
            Change::Update(id, _) => (format!("update {id}"), &answer["notUpdated"][*id], answer["updated"].get(*id).cloned()),
            Change::Destroy(id) => {
                let gone = answer["destroyed"].as_array().is_some_and(|ids| ids.iter().any(|d| d == id));
                (format!("destroy {id}"), &answer["notDestroyed"][*id], gone.then_some(Value::Null))
            }
        };
        match made {
            _ if !refused.is_null() => Err(format!("x:{object}/set {what} refused: {refused}")),
            Some(made) => Ok(made),
            None => Err(format!("x:{object}/set {what}: the answer does not confirm it")),
        }
    }
}

/// The arguments of each call's response, in order. Every call has exactly one
/// response, under its own name and id; anything else is not an answer to
/// these calls, and reading it as one would take missing data for none.
fn answers(calls: &Value, resp: Value) -> std::result::Result<Vec<Value>, CallError> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Envelope {
        method_responses: Vec<(String, Value, String)>,
    }
    let bad = |why: String| CallError::Other(format!("JMAP response: {why}"));
    let envelope: Envelope = serde_json::from_value(resp).map_err(|e| bad(e.to_string()))?;
    let calls = calls.as_array().map_or(&[][..], Vec::as_slice);
    let mut out = Vec::with_capacity(calls.len());
    for (i, (name, arguments, id)) in envelope.method_responses.into_iter().enumerate() {
        let Some(call) = calls.get(i) else {
            return Err(bad(format!("{name} answers no call")));
        };
        if call[2].as_str() != Some(id.as_str()) {
            return Err(bad(format!("{name} answers call {id:?}, not {}", call[2])));
        }
        if name == "error" {
            return Err(CallError::Method(arguments));
        }
        if call[0].as_str() != Some(name.as_str()) {
            return Err(bad(format!("{name} answers {}", call[0])));
        }
        out.push(arguments);
    }
    if out.len() != calls.len() {
        return Err(bad(format!("{} answers to {} calls", out.len(), calls.len())));
    }
    Ok(out)
}

/// The `list` of an `x:<object>/get` answer.
fn list_in<'a>(object: &str, resp: &'a [Value]) -> Result<&'a Vec<Value>> {
    let answer = resp.first().ok_or_else(|| format!("x:{object}/get: no answer"))?;
    match answer["notFound"].as_array() {
        Some(missing) if !missing.is_empty() => Err(format!("x:{object}/get: not found: {}", answer["notFound"])),
        _ => answer["list"].as_array().ok_or_else(|| format!("x:{object}/get: no list")),
    }
}

/// The id an object in an answer carries.
fn id_in<T>(object: &str, item: &Value) -> Result<Id<T>> {
    let id = item["id"].as_str().ok_or_else(|| format!("x:{object}: an object without an id"))?;
    Id::parse(id).map_err(|e| format!("x:{object}: {e}"))
}

fn objects_in<T: Object + DeserializeOwned + Serialize>(resp: &[Value]) -> Result<Vec<Obj<T>>> {
    let object = T::NAME;
    let mut seen = BTreeSet::new();
    list_in(object, resp)?
        .iter()
        .map(|item| {
            let id: Id<T> = id_in(object, item)?;
            if !seen.insert(id.to_string()) {
                return Err(format!("x:{object}/get: {id} listed twice"));
            }
            // The registry types borrow some strings (dates, IP addresses), so they
            // parse from JSON text, not from an owned `Value`.
            let mismatch = |e: serde_json::Error| format!("x:{object} {id}: does not match the pinned types: {e}");
            let value: T = serde_json::from_str(&item.to_string()).map_err(mismatch)?;
            let unknown = unknown_keys(item, &serde_json::to_value(&value).map_err(mismatch)?);
            Ok(Obj { id, value, unknown })
        })
        .collect()
}

/// A new object as `create` sends it: without what only the server may set.
fn to_create<T: Object + Serialize>(value: &T) -> Result<Value> {
    let mut value = serde_json::to_value(value).map_err(|e| e.to_string())?;
    if let Some(properties) = value.as_object_mut() {
        properties.retain(|k, _| !T::SERVER_SET.contains(&k.as_str()));
    }
    strip_server_set(&mut value);
    Ok(value)
}

/// The registry's name for a value it carries as a string: an enum's
/// variant, such as `smtp`, or an id. Empty for anything else.
pub fn wire_name<T: Serialize>(value: &T) -> String {
    serde_json::to_value(value).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default()
}

/// A registry set holding `key` alone.
pub fn set_of<T: DeserializeOwned>(key: &str) -> Result<T> {
    serde_json::from_value(json!({ key: true })).map_err(|e| format!("{key}: {e}"))
}

/// Whether a registry set holds `key`.
pub fn set_contains<T: Serialize>(set: &T, key: &str) -> bool {
    serde_json::to_value(set).is_ok_and(|s| s.get(key).is_some())
}

/// The registry types also carry properties only the server may set; a create
/// that includes them is refused ("Cannot modify server set property").
const SERVER_SET: [&str; 2] = ["createdAt", "credentialId"];

/// A registry id from the string JMAP carries it as. The one conversion.
/// Through JSON text: `Id` deserializes only from borrowed input.
pub fn id(s: &str) -> Result<RegistryId> {
    serde_json::from_str(&Value::String(s.to_string()).to_string()).map_err(|e| format!("invalid Stalwart id {s:?}: {e}"))
}

/// The string JMAP carries a registry id as.
pub fn id_str(id: &RegistryId) -> String {
    wire_name(id)
}

fn strip_server_set(v: &mut Value) {
    match v {
        Value::Object(m) => {
            m.retain(|k, _| !SERVER_SET.contains(&k.as_str()));
            m.values_mut().for_each(strip_server_set);
        }
        Value::Array(a) => a.iter_mut().for_each(strip_server_set),
        _ => {}
    }
}

/// Top-level keys the server sent that re-serializing the typed value drops.
fn unknown_keys(wire: &Value, typed: &Value) -> Vec<String> {
    let (Some(w), Some(t)) = (wire.as_object(), typed.as_object()) else { return vec![] };
    w.keys().filter(|k| *k != "id" && !t.contains_key(*k)).cloned().collect()
}

#[cfg(test)]
mod tests {
    /// Answers one HTTP request on a local port with `status` and `body`.
    fn answer_once(status: &str, body: &'static str) -> String {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let status = status.to_string();
        std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut buf = vec![0u8; 65536];
            let mut got = Vec::new();
            // Headers, then as much body as Content-Length says.
            loop {
                let n = conn.read(&mut buf).unwrap();
                got.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&got);
                if let Some(end) = text.find("\r\n\r\n") {
                    let len = text
                        .lines()
                        .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap()))
                        .unwrap_or(0);
                    if got.len() >= end + 4 + len || n == 0 {
                        break;
                    }
                }
            }
            write!(
                conn,
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        });
        format!("http://{addr}")
    }

    #[test]
    fn is_admin_reads_the_answer_not_its_wording() {
        let is_admin = |status, body| super::Stalwart::new(&answer_once(status, body), "u", "p").is_admin();
        let settings = r#"{"methodResponses":[["x:SystemSettings/get",{"list":[{"id":"singleton"}]},"0"]]}"#;
        assert_eq!(is_admin("200 OK", settings), Ok(true));
        assert_eq!(is_admin("403 Forbidden", "{}"), Ok(false));
        assert_eq!(is_admin("401 Unauthorized", "{}"), Ok(false));
        let forbidden = r#"{"methodResponses":[["error",{"type":"forbidden"},"0"]]}"#;
        assert_eq!(is_admin("200 OK", forbidden), Ok(false));
        // Anything else is an error, never a yes.
        assert!(is_admin("500 Internal Server Error", "{}").is_err());
        assert!(is_admin("200 OK", r#"{"methodResponses":[]}"#).is_err());
        assert!(is_admin("200 OK", "not json").is_err());
    }

    use super::*;

    #[test]
    fn a_block_covers_its_network() {
        let covers = |net: &str, ip: &str| super::covers(&net.parse().unwrap(), ip.parse().unwrap());
        assert!(covers("192.0.2.7", "192.0.2.7") && covers("192.0.2.7", "::ffff:192.0.2.7"));
        assert!(!covers("192.0.2.7", "192.0.2.8") && !covers("192.0.2.7", "2001:db8::1"));
        assert!(covers("192.0.2.0/24", "192.0.2.8"));
        assert!(covers("2001:db8:1:2::/64", "2001:db8:1:2:3::4") && !covers("2001:db8:1:2::/64", "2001:db8:1:3::4"));
    }

    #[test]
    fn ids_round_trip() {
        assert_eq!(id_str(&id("b").unwrap()), "b");
        let domain: Id<Domain> = Id::parse("b").unwrap();
        assert_eq!((domain.to_string(), id_str(&domain.raw())), ("b".to_string(), "b".to_string()));
        assert!(Id::<Domain>::parse("").is_err());
    }

    fn two_calls() -> Value {
        json!([["x:Domain/get", {}, "a"], ["x:MailingList/get", {}, "b"]])
    }

    #[test]
    fn every_call_has_its_own_answer() {
        let read = |responses: Value| answers(&two_calls(), json!({ "methodResponses": responses, "sessionState": "0" }));
        let whole = json!([["x:Domain/get", { "list": [] }, "a"], ["x:MailingList/get", { "list": [1] }, "b"]]);
        assert_eq!(read(whole).unwrap(), [json!({ "list": [] }), json!({ "list": [1] })]);
        for partial in [
            json!([]),
            json!([["x:Domain/get", {}, "a"]]),
            // Out of order, another method's, one too many, not a triple.
            json!([["x:MailingList/get", {}, "b"], ["x:Domain/get", {}, "a"]]),
            json!([["x:Domain/get", {}, "a"], ["x:Account/get", {}, "b"]]),
            json!([["x:Domain/get", {}, "a"], ["x:MailingList/get", {}, "b"], ["x:Domain/get", {}, "c"]]),
            json!([["x:Domain/get", {}], ["x:MailingList/get", {}, "b"]]),
            Value::Null,
        ] {
            assert!(matches!(read(partial.clone()), Err(CallError::Other(_))), "{partial}");
        }
        // One call's error fails the whole read; an error for no call of ours is no answer.
        let failed = json!([["x:Domain/get", {}, "a"], ["error", { "type": "forbidden" }, "b"]]);
        assert!(matches!(read(failed), Err(CallError::Method(_))));
        assert!(matches!(read(json!([["error", {}, "z"]])), Err(CallError::Other(_))));
    }

    /// `T`'s defaults as the server would send them, under `id`.
    fn sent<T: Default + Serialize>(id: &str) -> Value {
        let mut v = serde_json::to_value(T::default()).unwrap();
        v["id"] = json!(id);
        v
    }

    #[test]
    fn objects_are_read_whole_or_not_at_all() {
        let read = |list: Value| objects_in::<MailingList>(&[json!({ "list": list })]);
        let mut newer = sent::<MailingList>("c");
        newer["fromTheFuture"] = json!(1);
        let got = read(json!([sent::<MailingList>("b"), newer.clone()])).unwrap();
        assert_eq!(got.iter().map(|o| o.id.to_string()).collect::<Vec<_>>(), ["b", "c"]);
        assert!(got[0].unknown.is_empty());
        assert_eq!(got[1].unknown, ["fromTheFuture"]);

        let mut nameless = newer.clone();
        nameless.as_object_mut().unwrap().remove("id");
        assert!(read(json!([newer.clone(), nameless])).is_err());
        assert!(read(json!([newer.clone(), newer])).is_err());
        assert!(read(Value::Null).is_err());
        assert!(objects_in::<MailingList>(&[json!({ "list": [], "notFound": ["b"] })]).is_err());
        assert!(objects_in::<MailingList>(&[]).is_err());
    }

    #[test]
    fn a_change_counts_only_when_confirmed() {
        let create = Change::Create(json!({}));
        assert_eq!(create.confirmed("Domain", &json!({ "created": { "n": { "id": "b" } } })).unwrap()["id"], "b");
        let refused = create.confirmed("Domain", &json!({ "notCreated": { "n": { "type": "invalidPatch" } } })).unwrap_err();
        assert_eq!(refused, "x:Domain/set create refused: {\"type\":\"invalidPatch\"}");

        let update = Change::Update("b", json!({ "x": 1 }));
        assert_eq!(update.arguments(), json!({ "update": { "b": { "x": 1 } } }));
        // JMAP confirms an update with null when the server changed nothing else.
        assert!(update.confirmed("Domain", &json!({ "updated": { "b": null } })).is_ok());
        assert!(update.confirmed("Domain", &json!({ "notUpdated": { "b": {} } })).is_err());

        let destroy = Change::Destroy("b");
        assert!(destroy.confirmed("Domain", &json!({ "destroyed": ["b"] })).is_ok());
        assert!(destroy.confirmed("Domain", &json!({ "destroyed": ["c"] })).is_err());
        for change in [create, update, destroy] {
            assert!(change.confirmed("Domain", &json!({})).is_err());
        }
    }

    #[test]
    fn patches_name_only_the_properties_they_set() {
        let dns = DnsManagement::Automatic(Default::default());
        assert_eq!(serde_json::to_value(DomainPatch::DnsManagement(&dns)).unwrap(), json!({ "dnsManagement": dns }));
        assert_eq!(serde_json::to_value(DomainPatch::CatchAllAddress("a@b.c")).unwrap(), json!({ "catchAllAddress": "a@b.c" }));
        let list = Map::new(vec!["a@b.c".to_string()]);
        assert_eq!(serde_json::to_value(MailingListPatch::Recipients(&list)).unwrap(), json!({ "recipients": { "a@b.c": true } }));
        let strategy = MtaRoutePatch::IpLookupStrategy(&MtaIpStrategy::V4Only);
        assert_eq!(serde_json::to_value(strategy).unwrap(), json!({ "ipLookupStrategy": MtaIpStrategy::V4Only }));
        let ips: List<MtaConnectionIpHost> = List::default();
        assert_eq!(serde_json::to_value(MtaConnectionStrategyPatch::LocalIps(&ips)).unwrap(), json!({ "localIps": ips }));
        assert_eq!(serde_json::to_value(AcmeProviderPatch::ReuseKey(true)).unwrap(), json!({ "reuseKey": true }));
        let stored = json!({ "id": "b", "subjectAlternativeNames": { "*.a.b": true }, "notValidAfter": "2027-03-16T20:18:05Z" });
        let stored = StoredCertificate::parse(&stored).unwrap();
        assert_eq!((stored.names, stored.expires), (vec!["*.a.b".to_string()], 1_805_228_285));
        assert_eq!(
            StsPolicy::parse("version: STSv1\r\nmode: enforce\r\nmax_age: 604800\r\nmx: a.b\r\nmx: c.b\r\n"),
            Ok(StsPolicy { mode: PolicyEnforcement::Enforce, mx: ["a.b".to_string(), "c.b".to_string()].into() })
        );
        assert!(StsPolicy::parse("version: STSv1").is_err());
        assert!(StoredCertificate::parse(&json!({ "id": "b", "subjectAlternativeNames": {} })).is_err());
        let app = ApplicationPatch { resource_url: "file:///x".into(), enable: true };
        assert_eq!(serde_json::to_value(app).unwrap(), json!({ "resourceUrl": "file:///x", "enable": true }));
        let listener =
            NetworkListenerPatch::new(NetworkListenerProtocol::Http, "127.0.0.1:8443".parse().unwrap(), "127.0.0.1".parse().ok());
        assert_eq!(
            serde_json::to_value(listener).unwrap(),
            json!({ "protocol": NetworkListenerProtocol::Http, "bind": { "127.0.0.1:8443": true }, "overrideProxyTrustedNetworks": { "127.0.0.1": true } })
        );
        let client = serde_json::to_value(OAuthClientPatch::public(&OAuthClient::default())).unwrap();
        let mut names: Vec<&str> = client.as_object().unwrap().keys().map(String::as_str).collect();
        names.sort_unstable();
        assert_eq!(names, ["description", "grantTypes", "redirectUris", "scopes", "secret"]);
        assert!(client["secret"].is_null());
    }

    #[test]
    fn differs_compares_only_what_the_patch_sets() {
        let want = Map::new(vec!["a@b.c".to_string()]);
        let mut have = MailingList { name: "postmaster".into(), recipients: Map::new(vec!["a@b.c".to_string()]), ..Default::default() };
        assert!(!differs(&have, &MailingListPatch::Recipients(&want)));
        have.name = "other".into();
        assert!(!differs(&have, &MailingListPatch::Recipients(&want)));
        have.recipients = Map::new(vec!["a@b.c".to_string(), "x@y.z".to_string()]);
        assert!(differs(&have, &MailingListPatch::Recipients(&want)));
    }

    #[test]
    fn a_new_acme_provider_leaves_the_account_to_stalwart() {
        let value = to_create(&AcmeProvider { directory: "https://acme.test/dir".into(), ..Default::default() }).unwrap();
        assert_eq!(value["directory"], "https://acme.test/dir");
        for property in AcmeProvider::SERVER_SET {
            assert!(value.get(property).is_none(), "{property}");
        }
    }

    #[test]
    fn backup_target_is_read_or_refused_never_guessed() {
        assert_eq!(BackupTarget::parse(&json!({ "@type": "Disabled" })), Ok(BackupTarget::Disabled));
        let directory = json!({ "@type": "FileSystem", "path": "/var/backups" });
        assert_eq!(BackupTarget::parse(&directory), Ok(BackupTarget::Directory("/var/backups".into())));
        assert_eq!(BackupTarget::parse(&json!({ "@type": "S3" })), Ok(BackupTarget::Other));
        assert!(BackupTarget::parse(&json!({ "@type": "FileSystem" })).is_err());
        assert!(BackupTarget::parse(&Value::Null).is_err());
    }
}
