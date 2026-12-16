//! Typed JMAP client for Stalwart's registry (`x:` methods).
//!
//! Every object is (de)serialized with Stalwart's own `registry` crate, pinned
//! to the Stalwart release Posthold ships, so the wire format is checked by the
//! compiler instead of by hand-written JSON.

use base64::Engine;
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};

pub struct Stalwart {
    base: String,
    api: String,
    auth: String,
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
        let base = url.trim_end_matches('/').to_string();
        Stalwart { api: format!("{base}/jmap/"), base, auth: format!("Basic {token}") }
    }

    /// Uploads a blob into `account` and returns its blob id.
    pub fn upload(&self, account: &str, content_type: &str, bytes: &[u8]) -> Result<String> {
        let resp: Value = ureq::post(&format!("{}/jmap/upload/{account}/", self.base))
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
        let req = ureq::request(method, &format!("{}{path}", self.base))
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
        let resp: Value = ureq::post(&self.api)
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
