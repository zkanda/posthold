//! The few S3 bucket calls OpenDAL does not make: versioning, object lock,
//! lifecycle and per-object retention. Path-style requests signed with
//! AWS Signature Version 4, as OpenDAL sends them.

use crate::{config::BackupTarget, http};
use base64::Engine;
use hmac::{Hmac, KeyInit, Mac};
use md5::Md5;
use rustic_core::jiff::{Timestamp, ToSpan};
use sha2::{Digest, Sha256};
use std::{fmt, time::Duration};
use ureq::http::Request;

/// Why an S3 call failed. Callers that decide on the failure match on this,
/// not on its text.
#[derive(Debug, Clone, PartialEq)]
pub enum S3Error {
    /// No HTTP answer: name lookup, connection, TLS or timeout.
    Unreachable { request: String, error: String },
    /// An HTTP error, with S3's error code (`NoSuchBucket`, `AccessDenied`,
    /// ...) when the answer carried one.
    Refused { request: String, status: u16, code: String },
    /// An answer Posthold could not read.
    Unreadable(String),
}

impl S3Error {
    /// S3's error code, for a refused request.
    pub fn code(&self) -> Option<&str> {
        match self {
            S3Error::Refused { code, .. } => Some(code),
            _ => None,
        }
    }
}

impl fmt::Display for S3Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            S3Error::Unreachable { request, error } => write!(f, "{request}: {error}"),
            S3Error::Refused { request, status, code } => write!(f, "{request}: HTTP {status} {code}"),
            S3Error::Unreadable(e) => f.write_str(e),
        }
    }
}

impl From<S3Error> for String {
    fn from(e: S3Error) -> String {
        e.to_string()
    }
}

pub type Result<T> = std::result::Result<T, S3Error>;

pub struct Bucket<'a> {
    target: &'a BackupTarget,
    access_key_id: &'a str,
    secret_access_key: &'a str,
    agent: ureq::Agent,
}

/// The bucket's object lock: its default retention for new objects.
#[derive(Debug, PartialEq)]
pub enum LockState {
    /// Object lock was not enabled when the bucket was created.
    Off,
    /// Enabled, with no default retention: new objects are not locked.
    NoDefault,
    Default(Lock),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Lock {
    pub mode: String,
    pub days: u32,
}

impl<'a> Bucket<'a> {
    pub fn new(target: &'a BackupTarget, access_key_id: &'a str, secret_access_key: &'a str) -> Self {
        let agent =
            http::config().timeout_connect(Some(Duration::from_secs(10))).timeout_global(Some(Duration::from_secs(60))).build().new_agent();
        Bucket { target, access_key_id, secret_access_key, agent }
    }

    /// Whether versioning is on. Object lock needs it.
    pub fn versioning(&self) -> Result<bool> {
        let body = self.call("GET", "", "versioning", None)?;
        Ok(tag(&body, "Status").as_deref() == Some("Enabled"))
    }

    /// The bucket's object lock. It can only be turned on when the bucket is created.
    pub fn lock(&self) -> Result<LockState> {
        let body = match self.call("GET", "", "object-lock", None) {
            Err(e) if e.code() == Some("ObjectLockConfigurationNotFound") => return Ok(LockState::Off),
            r => r?,
        };
        if tag(&body, "ObjectLockEnabled").as_deref() != Some("Enabled") {
            return Ok(LockState::Off);
        }
        let mode = tag(&body, "Mode");
        let days = tag(&body, "Days").and_then(|d| d.parse().ok());
        Ok(mode.zip(days).map_or(LockState::NoDefault, |(mode, days)| LockState::Default(Lock { mode, days })))
    }

    pub fn set_lock(&self, lock: &Lock) -> Result<()> {
        let body = format!(
            "<ObjectLockConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><ObjectLockEnabled>Enabled</ObjectLockEnabled>\
             <Rule><DefaultRetention><Mode>{}</Mode><Days>{}</Days></DefaultRetention></Rule></ObjectLockConfiguration>",
            lock.mode, lock.days
        );
        self.call("PUT", "", "object-lock", Some(&body)).map(|_| ())
    }

    /// Under `prefix`: removes versions a day after they stop being current
    /// (S3 keeps locked ones until their lock ends), and uploads left
    /// unfinished. Replaces the bucket's lifecycle rules.
    ///
    /// No `ExpiredObjectDeleteMarker`: Backblaze B2 refuses it unless an
    /// `Expiration` by days pairs it, which would hide current backup data
    /// (HTTP 400 MalformedXML). B2 removes orphan delete markers itself;
    /// elsewhere they stay, hold no data, and restic never lists them.
    pub fn set_lifecycle(&self, prefix: &str) -> Result<()> {
        let body = format!(
            "<LifecycleConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Rule><ID>posthold</ID><Filter><Prefix>{prefix}</Prefix></Filter>\
             <Status>Enabled</Status><NoncurrentVersionExpiration><NoncurrentDays>1</NoncurrentDays></NoncurrentVersionExpiration>\
             <AbortIncompleteMultipartUpload><DaysAfterInitiation>7</DaysAfterInitiation></AbortIncompleteMultipartUpload></Rule></LifecycleConfiguration>"
        );
        self.call("PUT", "", "lifecycle", Some(&body)).map(|_| ())
    }

    /// Whether the lifecycle rule `set_lifecycle` writes is there.
    pub fn has_lifecycle(&self) -> Result<bool> {
        match self.call("GET", "", "lifecycle", None) {
            Ok(body) => Ok(body.contains("<ID>posthold</ID>") && body.contains("<NoncurrentDays>1</NoncurrentDays>")),
            Err(e) if e.code() == Some("NoSuchLifecycleConfiguration") => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Current objects under `prefix`, with their last-modified time.
    pub fn list(&self, prefix: &str) -> Result<Vec<(String, Timestamp)>> {
        let mut out = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let mut query = vec![("list-type".to_string(), "2".to_string()), ("prefix".to_string(), prefix.to_string())];
            if let Some(t) = &token {
                query.push(("continuation-token".to_string(), t.clone()));
            }
            let body = self.call("GET", "", &query_string(&query), None)?;
            for item in body.split("<Contents>").skip(1) {
                let unreadable = |what: &str| S3Error::Unreadable(format!("S3 list: an object without a {what}"));
                let key = tag(item, "Key").map(|k| unescape(&k)).ok_or_else(|| unreadable("key"))?;
                let modified = tag(item, "LastModified").and_then(|t| t.parse().ok()).ok_or_else(|| unreadable("time"))?;
                out.push((key, modified));
            }
            token = tag(&body, "NextContinuationToken").map(|t| unescape(&t));
            if token.is_none() {
                return Ok(out);
            }
        }
    }

    /// When the current version of `key` stops being locked, if it is.
    pub fn retention(&self, key: &str) -> Result<Option<Timestamp>> {
        match self.call("GET", key, "retention", None) {
            Ok(body) => Ok(tag(&body, "RetainUntilDate").and_then(|t| t.parse().ok())),
            Err(e) if e.code() == Some("NoSuchObjectLockConfiguration") => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Locks the current version of `key` until `until`. Extending is always
    /// allowed; S3 refuses to shorten.
    pub fn set_retention(&self, key: &str, mode: &str, until: Timestamp) -> Result<()> {
        let body = format!(
            "<Retention xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Mode>{mode}</Mode><RetainUntilDate>{}</RetainUntilDate></Retention>",
            until.strftime("%Y-%m-%dT%H:%M:%SZ")
        );
        self.call("PUT", key, "retention", Some(&body)).map(|_| ())
    }

    /// One signed request. `key` is an object key or empty for the bucket;
    /// `query` is already in canonical form (sorted, encoded).
    fn call(&self, method: &str, key: &str, query: &str, body: Option<&str>) -> Result<String> {
        let endpoint = self.target.endpoint.to_string();
        let endpoint = endpoint.trim_end_matches('/');
        let host = endpoint.split_once("://").map_or(endpoint, |(_, h)| h);
        let path =
            if key.is_empty() { format!("/{}", self.target.bucket) } else { format!("/{}/{}", self.target.bucket, encode(key, false)) };
        let query = canonical_query(query);
        let payload = body.unwrap_or("");
        let payload_hash = hex(&Sha256::digest(payload.as_bytes()));
        let now = Timestamp::now();
        let amz_date = now.strftime("%Y%m%dT%H%M%SZ").to_string();
        let date = &amz_date[..8];

        let mut headers =
            vec![("host", host.to_string()), ("x-amz-content-sha256", payload_hash.clone()), ("x-amz-date", amz_date.clone())];
        if body.is_some() {
            // Required on object lock, lifecycle and retention writes.
            headers.push(("content-md5", base64::engine::general_purpose::STANDARD.encode(Md5::digest(payload.as_bytes()))));
        }
        headers.sort();
        let signed: Vec<&str> = headers.iter().map(|(k, _)| *k).collect();
        let signed = signed.join(";");
        let canonical_headers: String = headers.iter().map(|(k, v)| format!("{k}:{}\n", v.trim())).collect();
        let request = format!("{method}\n{path}\n{query}\n{canonical_headers}\n{signed}\n{payload_hash}");
        let scope = format!("{date}/{}/s3/aws4_request", self.target.region);
        let to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}", hex(&Sha256::digest(request.as_bytes())));
        let mut key = hmac(format!("AWS4{}", self.secret_access_key).as_bytes(), date.as_bytes());
        for part in [self.target.region.as_str(), "s3", "aws4_request"] {
            key = hmac(&key, part.as_bytes());
        }
        let signature = hex(&hmac(&key, to_sign.as_bytes()));
        let auth = format!("AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed}, Signature={signature}", self.access_key_id);

        let url = if query.is_empty() { format!("{endpoint}{path}") } else { format!("{endpoint}{path}?{query}") };
        let mut req = Request::builder().method(method).uri(&url).header("authorization", &auth);
        for (k, v) in &headers {
            if *k != "host" {
                req = req.header(*k, v);
            }
        }
        let resp = match body {
            Some(b) => req.body(b).map_err(ureq::Error::from).and_then(|r| self.agent.run(r)),
            None => req.body(()).map_err(ureq::Error::from).and_then(|r| self.agent.run(r)),
        };
        let request = format!("S3 {method} {path}?{query}");
        match resp {
            Ok(r) if r.status().is_success() => r.into_body().read_to_string().map_err(|e| S3Error::Unreadable(format!("{request}: {e}"))),
            Ok(r) => {
                let status = r.status().as_u16();
                let text = r.into_body().read_to_string().unwrap_or_default();
                Err(S3Error::Refused { request, status, code: tag(&text, "Code").unwrap_or_default() })
            }
            Err(e) => Err(S3Error::Unreachable { request, error: e.to_string() }),
        }
    }
}

/// Days from now, as a timestamp.
pub fn days_from_now(days: i64) -> Timestamp {
    Timestamp::now() + (days * 24).hours()
}

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// URI encoding as SigV4 wants it: unreserved characters stay, the rest is %XX;
/// `/` stays in paths.
pub fn encode(s: &str, slash: bool) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            b'/' if !slash => out.push('/'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn query_string(pairs: &[(String, String)]) -> String {
    pairs.iter().map(|(k, v)| format!("{}={}", encode(k, true), encode(v, true))).collect::<Vec<_>>().join("&")
}

/// Sorts the query's pairs and gives a bare subresource (`versioning`) its `=`.
fn canonical_query(query: &str) -> String {
    if query.is_empty() {
        return String::new();
    }
    let mut pairs: Vec<String> = query.split('&').map(|p| if p.contains('=') { p.to_string() } else { format!("{p}=") }).collect();
    pairs.sort();
    pairs.join("&")
}

/// The text of the first `<name>` element.
fn tag(xml: &str, name: &str) -> Option<String> {
    let start = xml.find(&format!("<{name}>"))? + name.len() + 2;
    let end = xml[start..].find(&format!("</{name}>"))? + start;
    Some(xml[start..end].to_string())
}

fn unescape(s: &str) -> String {
    s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical() {
        assert_eq!(canonical_query("versioning"), "versioning=");
        assert_eq!(canonical_query("prefix=a&list-type=2"), "list-type=2&prefix=a");
        assert_eq!(encode("posthold/data/ab cd", false), "posthold/data/ab%20cd");
        assert_eq!(encode("a/b", true), "a%2Fb");
        assert_eq!(tag("<A><Days>30</Days></A>", "Days").as_deref(), Some("30"));
    }

    /// The example from AWS's Signature Version 4 documentation: the
    /// signing key and signature for its GET Object request.
    #[test]
    fn sigv4_signing_key() {
        let secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        let mut key = hmac(format!("AWS4{secret}").as_bytes(), b"20130524");
        for part in ["us-east-1", "s3", "aws4_request"] {
            key = hmac(&key, part.as_bytes());
        }
        let to_sign = "AWS4-HMAC-SHA256\n20130524T000000Z\n20130524/us-east-1/s3/aws4_request\n7344ae5b7ee6c3e7e6b0fe0640412a37625d1fbfff95c48bbb2dc43964946972";
        assert_eq!(hex(&hmac(&key, to_sign.as_bytes())), "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41");
    }
}
