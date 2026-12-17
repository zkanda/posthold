//! Typed JMAP client for Stalwart's registry (`x:` methods).
//!
//! Every object is (de)serialized with Stalwart's own `registry` crate, pinned
//! to the Stalwart release Posthold ships, so the wire format is checked by the
//! compiler instead of by hand-written JSON.

use base64::Engine;
use crate::{paths, system};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::time::Duration;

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
    pub id: String,
    pub value: T,
    /// Properties the server sent that the pinned types do not know.
    pub unknown: Vec<String>,
}

pub type Result<T> = std::result::Result<T, String>;

impl Stalwart {
    pub fn new(url: &str, user: &str, password: &str) -> Self {
        let token = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"));
        Self::with_auth(url, format!("Basic {token}"))
    }

    /// The local Stalwart, as whoever holds this OAuth access token.
    pub fn bearer(token: &str) -> Self {
        Self::with_auth(paths::STALWART_URL, format!("Bearer {token}"))
    }

    fn with_auth(url: &str, auth: String) -> Self {
        let base = url.trim_end_matches('/').to_string();
        // Bounded, so a hung Stalwart makes Posthold fail with an error instead of hanging.
        let agent = ureq::AgentBuilder::new()
            .try_proxy_from_env(false)
            .timeout_connect(Duration::from_secs(5))
            .timeout_read(Duration::from_secs(60))
            .timeout_write(Duration::from_secs(60))
            .build();
        Stalwart { api: format!("{base}/jmap/"), base, auth, agent }
    }

    /// Redeems an authorization code from Stalwart's sign-in page for an
    /// access token. The panel is a public client: PKCE, no secret.
    pub fn redeem_code(client_id: &str, code: &str, verifier: &str, redirect_uri: &str) -> Result<String> {
        let s = Self::with_auth(paths::STALWART_URL, String::new());
        let resp = s.agent.post(&format!("{}/auth/token", s.base)).send_form(&[
            ("grant_type", "authorization_code"),
            ("client_id", client_id),
            ("code", code),
            ("code_verifier", verifier),
            ("redirect_uri", redirect_uri),
        ]);
        let body: Value = match resp {
            Ok(r) => r.into_json().map_err(|e| format!("token response is not JSON: {e}"))?,
            Err(ureq::Error::Status(_, r)) => r.into_json().unwrap_or_default(),
            Err(e) => return Err(format!("token request failed: {e}")),
        };
        body["access_token"].as_str().map(str::to_string).ok_or_else(|| format!("Stalwart refused the sign-in: {}", body["error"].as_str().unwrap_or("no access token")))
    }

    /// Ends an access token's grant, once the panel no longer needs it.
    pub fn revoke(client_id: &str, token: &str) -> Result<()> {
        let s = Self::with_auth(paths::STALWART_URL, String::new());
        s.agent
            .post(&format!("{}/auth/revoke", s.base))
            .send_form(&[("client_id", client_id), ("token", token)])
            .map(|_| ())
            .map_err(|e| format!("revoke: {e}"))
    }

    /// Whether this account administers the server: only an administrator
    /// may read the system settings.
    pub fn is_admin(&self) -> Result<bool> {
        match self.singleton("SystemSettings", &["id"]) {
            Ok(_) => Ok(true),
            Err(e) if e.starts_with("JMAP error") || e.contains("status code 401") || e.contains("status code 403") => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// The local Stalwart, as Posthold's administrator.
    pub fn local() -> Result<Self> {
        let path = paths::STALWART_ADMIN;
        let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
        let c: AdminCredential = toml::from_str(&text).map_err(|e| format!("{path}: {e}"))?;
        Ok(Stalwart::new(paths::STALWART_URL, &c.username, &c.secret))
    }

    /// Waits until Stalwart answers JMAP with these credentials.
    pub fn wait_ready(&self, secs: u64) -> Result<()> {
        system::wait_for("Stalwart", secs, || self.call(json!([["x:Bootstrap/get", {}, "0"]])).or_else(|e| {
            // Outside bootstrap mode the method does not exist; any JMAP answer means ready.
            if e.starts_with("JMAP error") { Ok(vec![]) } else { Err(e) }
        }))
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
        self.agent
            .get(&format!("{}/jmap/session", self.base))
            .set("Authorization", &self.auth)
            .call()
            .map_err(|e| format!("JMAP session: {e}"))?
            .into_json()
            .map_err(|e| format!("JMAP session is not JSON: {e}"))
    }

    fn username_of(session: &Value) -> Result<String> {
        session["username"].as_str().map(str::to_string).ok_or_else(|| "JMAP session: no username".to_string())
    }

    /// Uploads a blob into `account` and returns its blob id.
    pub fn upload(&self, account: &str, content_type: &str, bytes: &[u8]) -> Result<String> {
        let resp: Value = self.agent.post(&format!("{}/jmap/upload/{account}/", self.base))
            .set("Authorization", &self.auth)
            .set("Content-Type", content_type)
            .send_bytes(bytes)
            .map_err(|e| format!("upload failed: {e}"))?
            .into_json()
            .map_err(|e| e.to_string())?;
        resp["blobId"].as_str().map(str::to_string).ok_or_else(|| format!("upload: no blobId in {resp}"))
    }

    /// WebDAV request against `/dav/...`; returns the status code.
    pub fn dav(&self, method: &str, path: &str, content_type: &str, body: &[u8]) -> Result<u16> {
        let req = self.agent.request(method, &format!("{}{path}", self.base))
            .set("Authorization", &self.auth)
            .set("Content-Type", content_type);
        match req.send_bytes(body) {
            Ok(r) => Ok(r.status()),
            Err(ureq::Error::Status(code, _)) => Ok(code),
            Err(e) => Err(format!("{method} {path}: {e}")),
        }
    }

    /// Sends method calls and returns each response's arguments, in order.
    pub fn call(&self, calls: Value) -> Result<Vec<Value>> {
        let body = json!({
            "using": ["urn:ietf:params:jmap:core", "urn:stalwart:jmap",
                      "urn:ietf:params:jmap:mail", "urn:ietf:params:jmap:submission"],
            "methodCalls": calls,
        });
        let resp: Value = self.agent.post(&self.api)
            .set("Authorization", &self.auth)
            .send_json(body)
            .map_err(|e| format!("JMAP request failed: {e}"))?
            .into_json()
            .map_err(|e| format!("JMAP response is not JSON: {e}"))?;
        let mut out = Vec::new();
        for r in resp["methodResponses"].as_array().ok_or("no methodResponses")? {
            if r[0] == "error" {
                return Err(format!("JMAP error: {}", r[1]));
            }
            out.push(r[1].clone());
        }
        Ok(out)
    }

    /// `x:<object>/get` for all objects, each parsed into `T`.
    pub fn get<T: DeserializeOwned + Serialize>(&self, object: &str) -> Result<Vec<Obj<T>>> {
        let resp = self.call(json!([[format!("x:{object}/get"), {}, "0"]]))?;
        let list = resp[0]["list"].as_array().ok_or_else(|| format!("x:{object}/get: no list"))?;
        list.iter()
            .map(|item| {
                let id = item["id"].as_str().unwrap_or_default().to_string();
                // The registry types borrow some strings (dates, IP addresses), so they
                // parse from JSON text, not from an owned `Value`.
                let text = item.to_string();
                let value: T = serde_json::from_str(&text)
                    .map_err(|e| format!("x:{object} {id}: does not match the pinned types: {e}"))?;
                let unknown = unknown_keys(item, &serde_json::to_value(&value).unwrap_or_default());
                Ok(Obj { id, value, unknown })
            })
            .collect()
    }

    /// `properties` of a singleton object, such as `SystemSettings`, as JSON.
    pub fn singleton(&self, object: &str, properties: &[&str]) -> Result<Value> {
        let resp = self.call(json!([[format!("x:{object}/get"), {"ids": ["singleton"], "properties": properties}, "0"]]))?;
        resp[0]["list"][0].as_object().map(|o| Value::Object(o.clone())).ok_or_else(|| format!("x:{object}/get: no singleton"))
    }

    pub fn create<T: Serialize>(&self, object: &str, value: &T) -> Result<String> {
        let mut value = serde_json::to_value(value).map_err(|e| e.to_string())?;
        strip_server_set(&mut value);
        let resp = self.call(json!([[format!("x:{object}/set"), {"create": {"n": value}}, "0"]]))?;
        resp[0]["created"]["n"]["id"]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| format!("x:{object}/set create refused: {}", resp[0]["notCreated"]["n"]))
    }

    /// Partial update: `patch` maps property names to new values.
    pub fn update(&self, object: &str, id: &str, patch: Value) -> Result<()> {
        let resp = self.call(json!([[format!("x:{object}/set"), {"update": {id: patch}}, "0"]]))?;
        match resp[0]["notUpdated"].get(id) {
            None => Ok(()),
            Some(err) => Err(format!("x:{object}/set update {id} refused: {err}")),
        }
    }

    pub fn destroy(&self, object: &str, id: &str) -> Result<()> {
        let resp = self.call(json!([[format!("x:{object}/set"), {"destroy": [id]}, "0"]]))?;
        match resp[0]["notDestroyed"].get(id) {
            None => Ok(()),
            Some(err) => Err(format!("x:{object}/set destroy {id} refused: {err}")),
        }
    }

    /// Leaves bootstrap mode with the given settings and returns the
    /// administrator Stalwart created. Only valid in bootstrap mode.
    pub fn bootstrap(&self, settings: &registry::schema::structs::Bootstrap) -> Result<AdminCredential> {
        let mut value = serde_json::to_value(settings).map_err(|e| e.to_string())?;
        strip_server_set(&mut value);
        let resp = self.call(json!([["x:Bootstrap/set", {"update": {"singleton": value}}, "0"]]))?;
        let made = &resp[0]["updated"]["singleton"];
        match (made["username"].as_str(), made["secret"].as_str()) {
            (Some(username), Some(secret)) => Ok(AdminCredential { username: username.into(), secret: secret.into() }),
            _ => Err(format!("x:Bootstrap/set refused: {}", resp[0]["notUpdated"])),
        }
    }

    /// Runs a registry action, such as `UpdateApps`.
    pub fn action(&self, kind: &str) -> Result<()> {
        let resp = self.call(json!([["x:Action/set", {"create": {"a": {"@type": kind}}}, "0"]]))?;
        match resp[0]["created"].get("a") {
            Some(_) => Ok(()),
            None => Err(format!("action {kind} refused: {}", resp[0]["notCreated"])),
        }
    }
}

/// The registry types also carry properties only the server may set; a create
/// that includes them is refused ("Cannot modify server set property").
const SERVER_SET: [&str; 2] = ["createdAt", "credentialId"];

/// A registry id from the string JMAP carries it as. The one conversion.
/// Through JSON text: `Id` deserializes only from borrowed input.
pub fn id(s: &str) -> Result<registry::schema::prelude::Id> {
    serde_json::from_str(&Value::String(s.to_string()).to_string()).map_err(|e| format!("invalid Stalwart id {s:?}: {e}"))
}

/// The string JMAP carries a registry id as.
pub fn id_str(id: &registry::schema::prelude::Id) -> String {
    serde_json::to_value(id).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default()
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
    use super::*;

    #[test]
    fn ids_round_trip() {
        assert_eq!(id_str(&id("b").unwrap()), "b");
    }
}
