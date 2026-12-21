//! `check`'s view of this server's TLS from inside: which certificate each
//! name gets on ports 443 and 993, and what a plain GET answers. The
//! handshake accepts any certificate, so `check` can compare it with the
//! stored one; [`tls_chain`] then says whether the system's roots trust it.

use rustls::{
    ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature},
    pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject},
};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

pub type Result<T> = std::result::Result<T, String>;

/// What `GET path` over https answered.
pub struct Probe {
    pub status: u16,
    /// The certificate presented, DER.
    pub leaf: Vec<u8>,
}

/// `GET https://<name><path>`, sent to this server's port 443.
pub fn probe(name: &str, path: &str) -> Result<Probe> {
    run(async {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyCert(provider)))
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let server = ServerName::try_from(name.to_string()).map_err(|e| e.to_string())?;
        let tcp = TcpStream::connect(crate::services::Service::Https.local()).await.map_err(|e| format!("connect: {e}"))?;
        let mut tls =
            tokio_rustls::TlsConnector::from(Arc::new(config)).connect(server, tcp).await.map_err(|e| format!("TLS handshake: {e}"))?;
        let leaf = tls.get_ref().1.peer_certificates().and_then(|c| c.first()).map(|c| c.to_vec()).unwrap_or_default();
        let status = get(&mut tls, name, path).await?.0;
        Ok(Probe { status, leaf })
    })
}

/// The chain a TLS server at `addr` presents for `name`, leaf first, and
/// whether this system's root certificates trust it for `name` now: the
/// verdict mail clients reach. `Err` in the verdict says why not.
pub fn tls_chain(addr: &str, name: &str) -> Result<(Vec<Vec<u8>>, Result<()>)> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let chain: Vec<CertificateDer<'static>> = run(async {
        let config = ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyCert(provider.clone())))
            .with_no_client_auth();
        let server = ServerName::try_from(name.to_string()).map_err(|e| e.to_string())?;
        let tcp = TcpStream::connect(addr).await.map_err(|e| format!("connect: {e}"))?;
        let tls =
            tokio_rustls::TlsConnector::from(Arc::new(config)).connect(server, tcp).await.map_err(|e| format!("TLS handshake: {e}"))?;
        Ok(tls.get_ref().1.peer_certificates().unwrap_or_default().iter().map(|c| c.clone().into_owned()).collect())
    })?;
    let verdict = (|| {
        let (leaf, intermediates) = chain.split_first().ok_or("no certificate presented")?;
        let mut roots = RootCertStore::empty();
        roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
        let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider).build().map_err(|e| e.to_string())?;
        let server = ServerName::try_from(name.to_string()).map_err(|e| e.to_string())?;
        verifier.verify_server_cert(leaf, intermediates, &server, &[], UnixTime::now()).map(|_| ()).map_err(|e| e.to_string())
    })();
    Ok((chain.iter().map(|c| c.to_vec()).collect(), verdict))
}

/// `GET http://<name>/` on port 80: the redirect's target.
pub fn probe_http(name: &str) -> Result<String> {
    run(async {
        let mut tcp = TcpStream::connect(crate::services::Service::Http.local()).await.map_err(|e| format!("connect: {e}"))?;
        let (status, location) = get(&mut tcp, name, "/").await?;
        if (300..400).contains(&status) { Ok(location) } else { Err(format!("answered {status}, not a redirect")) }
    })
}

/// The first certificate of a PEM chain, DER.
pub fn leaf_der(pem: &[u8]) -> Option<Vec<u8>> {
    CertificateDer::pem_slice_iter(pem).next()?.ok().map(|c| c.to_vec())
}

fn run<T>(f: impl Future<Output = Result<T>>) -> Result<T> {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?;
    rt.block_on(async { timeout(Duration::from_secs(10), f).await.map_err(|_| "timed out".to_string())? })
}

/// One HTTP/1.1 request; returns the status and the Location header.
async fn get<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S, host: &str, path: &str) -> Result<(u16, String)> {
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: posthold-check\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).await.map_err(|e| e.to_string())?;
    let mut head = Vec::new();
    let mut buf = [0u8; 2048];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") && head.len() < 16 * 1024 {
        let n = s.read(&mut buf).await.map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        head.extend_from_slice(&buf[..n]);
    }
    let text = String::from_utf8_lossy(&head);
    let status =
        text.split_whitespace().nth(1).and_then(|c| c.parse().ok()).ok_or_else(|| format!("no HTTP response ({} bytes)", head.len()))?;
    let location = text
        .lines()
        .find_map(|l| l.split_once(':').filter(|(k, _)| k.eq_ignore_ascii_case("location")).map(|(_, v)| v.trim().to_string()))
        .unwrap_or_default();
    Ok((status, location))
}

/// Accepts any certificate; signatures are still checked, so the handshake is real.
#[derive(Debug)]
struct AnyCert(Arc<CryptoProvider>);

impl ServerCertVerifier for AnyCert {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(msg, cert, dss, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(msg, cert, dss, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}
