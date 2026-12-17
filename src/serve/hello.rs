//! Reads a TLS ClientHello without decrypting anything, to learn the server
//! name (SNI) the client asked for. The bytes read are kept: they are
//! replayed to Stalwart, or to rustls, unchanged.

use tokio::io::{AsyncRead, AsyncReadExt};

/// The largest ClientHello buffered. Post-quantum key shares make hellos of
/// 1.5 to 2 KB common; 16 KB leaves room for any extension a browser sends.
const MAX: usize = 16 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub enum Hello {
    /// A ClientHello, with its server name if it carried one.
    Tls { sni: Option<String> },
    /// Not a TLS handshake: plain HTTP, or garbage.
    NotTls,
}

enum Parsed {
    Need,
    Done(Hello),
}

/// Reads from `r` into `buf` until a whole ClientHello is buffered.
pub async fn read<R: AsyncRead + Unpin>(r: &mut R, buf: &mut Vec<u8>) -> std::io::Result<Hello> {
    let mut chunk = [0u8; 4096];
    loop {
        if let Parsed::Done(h) = parse(buf) {
            return Ok(h);
        }
        if buf.len() >= MAX {
            return Ok(Hello::NotTls);
        }
        let n = r.read(&mut chunk).await?;
        if n == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// The handshake bytes of the leading TLS records, once they hold a whole
/// ClientHello. A hello may span several records.
fn parse(buf: &[u8]) -> Parsed {
    let mut handshake = Vec::new();
    let mut pos = 0;
    while pos + 5 <= buf.len() {
        if buf[pos] != 0x16 || buf[pos + 1] != 0x03 {
            return Parsed::Done(Hello::NotTls);
        }
        let len = u16::from_be_bytes([buf[pos + 3], buf[pos + 4]]) as usize;
        if len == 0 {
            return Parsed::Done(Hello::NotTls);
        }
        let Some(body) = buf.get(pos + 5..pos + 5 + len) else { break };
        handshake.extend_from_slice(body);
        pos += 5 + len;
        if handshake.len() >= 4 {
            if handshake[0] != 0x01 {
                return Parsed::Done(Hello::NotTls);
            }
            let msg = u32::from_be_bytes([0, handshake[1], handshake[2], handshake[3]]) as usize;
            if let Some(hello) = handshake.get(4..4 + msg) {
                return Parsed::Done(Hello::Tls { sni: server_name(hello) });
            }
        }
    }
    if pos == 0 && buf.len() >= 2 && (buf[0] != 0x16 || buf[1] != 0x03) { Parsed::Done(Hello::NotTls) } else { Parsed::Need }
}

/// The host name in a ClientHello body's `server_name` extension.
fn server_name(b: &[u8]) -> Option<String> {
    let mut i = 2 + 32; // legacy_version, random
    i += 1 + *b.get(i)? as usize; // session id
    i += 2 + be16(b, i)?; // cipher suites
    i += 1 + *b.get(i)? as usize; // compression methods
    let end = i + 2 + be16(b, i)?;
    i += 2;
    while i + 4 <= end.min(b.len()) {
        let (kind, len) = (be16(b, i)?, be16(b, i + 2)?);
        let ext = b.get(i + 4..i + 4 + len)?;
        if kind == 0 {
            // server_name_list: (name_type, length-prefixed name)*
            let mut j = 2;
            while j + 3 <= ext.len() {
                let n = be16(ext, j + 1)?;
                let name = ext.get(j + 3..j + 3 + n)?;
                if ext[j] == 0 {
                    return std::str::from_utf8(name).ok().map(|s| s.to_ascii_lowercase());
                }
                j += 3 + n;
            }
            return None;
        }
        i += 4 + len;
    }
    None
}

fn be16(b: &[u8], i: usize) -> Option<usize> {
    Some(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]) as usize)
}

#[cfg(test)]
mod tests {
    use super::{Hello, read};

    /// A ClientHello as rustls sends it, for `name`.
    fn client_hello(name: Option<&str>) -> Vec<u8> {
        use rustls::{ClientConfig, ClientConnection, RootCertStore, pki_types::ServerName};
        use std::sync::Arc;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth();
        let mut config = config;
        config.enable_sni = name.is_some();
        let server = ServerName::try_from(name.unwrap_or("ignored.example").to_string()).unwrap();
        let mut conn = ClientConnection::new(Arc::new(config), server).unwrap();
        let mut out = Vec::new();
        conn.write_tls(&mut out).unwrap();
        out
    }

    async fn sni(bytes: &[u8]) -> Hello {
        let mut buf = Vec::new();
        read(&mut &bytes[..], &mut buf).await.unwrap()
    }

    #[tokio::test]
    async fn reads_the_server_name() {
        let hello = client_hello(Some("Example.ORG"));
        assert_eq!(sni(&hello).await, Hello::Tls { sni: Some("example.org".into()) });
        // With bytes after the hello (early data): still the same hello.
        let mut more = hello.clone();
        more.extend([0x17, 0x03, 0x03, 0x00, 0x01, 0xff]);
        assert_eq!(sni(&more).await, Hello::Tls { sni: Some("example.org".into()) });
    }

    #[tokio::test]
    async fn no_server_name() {
        assert_eq!(sni(&client_hello(None)).await, Hello::Tls { sni: None });
    }

    #[tokio::test]
    async fn split_across_records_and_reads() {
        // The same handshake message cut into two TLS records.
        let hello = client_hello(Some("www.example.net"));
        let body = &hello[5..];
        let cut = 40;
        let mut split = Vec::new();
        for part in [&body[..cut], &body[cut..]] {
            split.extend([0x16, 0x03, 0x01]);
            split.extend((part.len() as u16).to_be_bytes());
            split.extend(part);
        }
        assert_eq!(sni(&split).await, Hello::Tls { sni: Some("www.example.net".into()) });

        // Arriving a few bytes at a time.
        let (mut client, mut server) = tokio::io::duplex(64);
        let sender = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            for b in hello.chunks(7) {
                client.write_all(b).await.unwrap();
            }
            client
        });
        let mut buf = Vec::new();
        assert_eq!(read(&mut server, &mut buf).await.unwrap(), Hello::Tls { sni: Some("www.example.net".into()) });
        drop(sender.await.unwrap());
    }

    #[tokio::test]
    async fn not_tls() {
        assert_eq!(sni(b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n").await, Hello::NotTls);
        assert_eq!(sni(&[0x16, 0x03, 0x01, 0x00, 0x00]).await, Hello::NotTls);
        // A handshake record that is not a ClientHello.
        assert_eq!(sni(&[0x16, 0x03, 0x01, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00]).await, Hello::NotTls);
        // Truncated: the connection closes before the hello is whole.
        let hello = client_hello(Some("example.org"));
        let mut buf = Vec::new();
        assert!(read(&mut &hello[..20], &mut buf).await.is_err());
        // Garbage inside a well-framed hello: no name, never a panic.
        let mut bad = hello.clone();
        for b in bad.iter_mut().skip(9) {
            *b = 0xff;
        }
        assert!(matches!(sni(&bad).await, Hello::Tls { .. } | Hello::NotTls));
    }
}
