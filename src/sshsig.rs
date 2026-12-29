//! SSH signatures, as `ssh-keygen -Y sign` writes them: how releases are
//! signed. The format is OpenSSH's `PROTOCOL.sshsig`; only ed25519 keys and
//! SHA-512, `ssh-keygen`'s default, are accepted.

use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};
use base64::Engine;
use sha2::{Digest, Sha512};
use std::str::FromStr;

pub type Result<T> = std::result::Result<T, String>;

const MAGIC: &[u8] = b"SSHSIG";
const ED25519_NAME: &[u8] = b"ssh-ed25519";
const HASH: &[u8] = b"sha512";

/// An ed25519 public key, from an `authorized_keys` line:
/// `ssh-ed25519 AAAA... [comment]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey([u8; 32]);

impl FromStr for PublicKey {
    type Err = String;
    fn from_str(line: &str) -> Result<Self> {
        let mut words = line.split_whitespace();
        let (Some("ssh-ed25519"), Some(b64)) = (words.next(), words.next()) else {
            return Err(format!("{line:?} is not an ssh-ed25519 public key"));
        };
        let blob = base64::engine::general_purpose::STANDARD.decode(b64).map_err(|e| format!("public key: {e}"))?;
        Self::from_blob(&blob)
    }
}

impl PublicKey {
    /// The key in SSH wire format: string "ssh-ed25519", string key.
    fn from_blob(blob: &[u8]) -> Result<Self> {
        let mut r = Reader(blob);
        if r.string()? != ED25519_NAME {
            return Err("public key: not ssh-ed25519".into());
        }
        let key = r.string()?.try_into().map_err(|_| "public key: not 32 bytes".to_string())?;
        r.end()?;
        Ok(PublicKey(key))
    }
}

/// Checks `armored`, a `-----BEGIN SSH SIGNATURE-----` block, over `message`:
/// made by `key`, in `namespace`.
pub fn verify(key: &PublicKey, namespace: &str, message: &[u8], armored: &str) -> Result<()> {
    let blob = unarmor(armored)?;
    let mut r = Reader(&blob);
    if r.take(MAGIC.len())? != MAGIC {
        return Err("signature: not an SSH signature".into());
    }
    if r.u32()? != 1 {
        return Err("signature: unknown version".into());
    }
    if PublicKey::from_blob(r.string()?)? != *key {
        return Err("signature: made by another key".into());
    }
    let ns = r.string()?;
    if ns != namespace.as_bytes() {
        return Err(format!("signature: namespace {:?}, not {namespace:?}", String::from_utf8_lossy(ns)));
    }
    let reserved = r.string()?;
    if r.string()? != HASH {
        return Err("signature: hash is not sha512".into());
    }
    let mut sig = Reader(r.string()?);
    r.end()?;
    if sig.string()? != ED25519_NAME {
        return Err("signature: not ssh-ed25519".into());
    }
    let sig_bytes = sig.string()?;
    sig.end()?;

    let mut signed = MAGIC.to_vec();
    for field in [namespace.as_bytes(), reserved, HASH, &Sha512::digest(message)] {
        put_string(&mut signed, field);
    }
    UnparsedPublicKey::new(&ED25519, key.0).verify(&signed, sig_bytes).map_err(|_| "signature does not match".to_string())
}

fn unarmor(armored: &str) -> Result<Vec<u8>> {
    let mut lines = armored.lines().map(str::trim).filter(|l| !l.is_empty());
    if lines.next() != Some("-----BEGIN SSH SIGNATURE-----") {
        return Err("signature: no BEGIN SSH SIGNATURE line".into());
    }
    let mut b64 = String::new();
    for line in lines.by_ref() {
        if line == "-----END SSH SIGNATURE-----" {
            if lines.next().is_some() {
                return Err("signature: text after END SSH SIGNATURE".into());
            }
            return base64::engine::general_purpose::STANDARD.decode(&b64).map_err(|e| format!("signature: {e}"));
        }
        b64.push_str(line);
    }
    Err("signature: no END SSH SIGNATURE line".into())
}

fn put_string(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

/// SSH wire format: big-endian u32s and length-prefixed strings.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.0.len() < n {
            return Err("signature: truncated".into());
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }
    fn u32(&mut self) -> Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn string(&mut self) -> Result<&'a [u8]> {
        let n = self.u32()? as usize;
        self.take(n)
    }
    fn end(&self) -> Result<()> {
        if self.0.is_empty() { Ok(()) } else { Err("signature: trailing bytes".into()) }
    }
}

#[cfg(test)]
mod tests {
    use super::{PublicKey, verify};
    use std::str::FromStr;

    // A throwaway key: `ssh-keygen -Y sign -n posthold-release` over MESSAGE.
    const KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICtteFMgPRYStrj9Ypj3ZC7sYjUdBQrJwTUuGFe7gTN9 test";
    const MESSAGE: &[u8] = b"hello posthold\n";
    const SIG: &str = "-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgK214UyA9FhK2uP1imPdkLuxiNR
0FCsnBNS4YV7uBM30AAAAQcG9zdGhvbGQtcmVsZWFzZQAAAAAAAAAGc2hhNTEyAAAAUwAA
AAtzc2gtZWQyNTUxOQAAAEBBpbZOYDn6F0sRWfTHeTu879cmTqK/Ttg2djM6HmK90kP84x
8cD21v3lr8dgP8Ov7sjdwoEDVoGNukfRz/jRAK
-----END SSH SIGNATURE-----
";

    fn key() -> PublicKey {
        PublicKey::from_str(KEY).unwrap()
    }

    #[test]
    fn accepts_ssh_keygen_signature() {
        verify(&key(), "posthold-release", MESSAGE, SIG).unwrap();
    }

    #[test]
    fn refuses_other_message_namespace_or_key() {
        assert!(verify(&key(), "posthold-release", b"hello posthold!\n", SIG).is_err());
        assert!(verify(&key(), "file", MESSAGE, SIG).is_err());
        let other = PublicKey::from_str("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBrX/VK5ERN7NJejIRi+0Egu7xsGj0tgtI1EeOvm31C6").unwrap();
        assert!(verify(&other, "posthold-release", MESSAGE, SIG).is_err());
    }

    #[test]
    fn refuses_damaged_signatures() {
        assert!(verify(&key(), "posthold-release", MESSAGE, "").is_err());
        assert!(verify(&key(), "posthold-release", MESSAGE, &SIG.replace("8cD21v", "8cD21w")).is_err());
        assert!(verify(&key(), "posthold-release", MESSAGE, &SIG.replace("-----END SSH SIGNATURE-----\n", "")).is_err());
        assert!(verify(&key(), "posthold-release", MESSAGE, &format!("{SIG}more\n")).is_err());
    }

    #[test]
    fn public_keys_parse() {
        assert!(PublicKey::from_str("ssh-rsa AAAAB3NzaC1yc2E").is_err());
        assert!(PublicKey::from_str("ssh-ed25519").is_err());
        assert!(PublicKey::from_str("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICtteFMgPRYStrj9Ypj3ZC7sYjUdBQrJwTUuGFe7gT").is_err());
    }
}
