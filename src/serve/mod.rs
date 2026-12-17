//! `posthold serve`: the daemon on ports 443 and 80.
//!
//! Port 443: it reads the server name of each TLS connection, then either
//! passes the connection to Stalwart still encrypted, or decrypts it and
//! serves a website. Port 80 only redirects to https. The routes come from
//! [`web::routes`], the same function `apply` and `check` use. SIGHUP
//! reloads `posthold.toml` and the certificates; a failed reload keeps the
//! previous ones. Its unit mounts `posthold.toml` as one file, so a replaced
//! file is seen only after a restart, which `apply` does when they differ.

mod hello;
mod panel;
mod probe;
mod proxy;
mod site;

pub use probe::{leaf_der, probe, probe_http, tls_chain};

use crate::{
    acme,
    config::{Config, Fqdn},
    paths,
    web::{self, CertPlan, Route, Routes},
};
use axum::Router;
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto,
    service::TowerToHyperService,
};
use rustls::{
    ServerConfig,
    crypto::CryptoProvider,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, RwLock},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

pub type Result<T> = std::result::Result<T, String>;

/// A client has this long to send its ClientHello, and to finish the handshake.
const HANDSHAKE: Duration = Duration::from_secs(10);

/// Everything one connection needs, swapped whole on reload.
struct Loaded {
    routes: Arc<Routes>,
    tls: Arc<ServerConfig>,
    apps: HashMap<Fqdn, Router>,
}

type Shared = Arc<RwLock<Arc<Loaded>>>;

pub fn run() -> Result<()> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().map_err(|e| e.to_string())?;
    runtime.block_on(serve(provider))
}

async fn serve(provider: Arc<CryptoProvider>) -> Result<()> {
    let shared: Shared = Arc::new(RwLock::new(Arc::new(load(&provider)?)));
    let https = listen(443).await?;
    let http = listen(80).await?;
    eprintln!("posthold serve: listening on ports 443 and 80; Stalwart at {}", paths::STALWART_HTTPS);

    let reload = {
        let shared = shared.clone();
        async move {
            let mut hup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).map_err(|e| e.to_string())?;
            while hup.recv().await.is_some() {
                match load(&provider) {
                    Ok(l) => {
                        *shared.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(l);
                        eprintln!("posthold serve: reloaded");
                    }
                    Err(e) => eprintln!("posthold serve: reload failed, keeping the previous configuration: {e}"),
                }
            }
            Ok::<(), String>(())
        }
    };
    tokio::select! {
        r = accept(https, shared.clone(), true) => r,
        r = accept(http, shared.clone(), false) => r,
        r = reload => r,
    }
}

/// Both address families on one socket where the host has IPv6; IPv4 alone otherwise.
async fn listen(port: u16) -> Result<TcpListener> {
    match TcpListener::bind(SocketAddr::from(([0u16; 8], port))).await {
        Ok(l) => Ok(l),
        Err(_) => TcpListener::bind(SocketAddr::from(([0u8; 4], port))).await.map_err(|e| format!("port {port}: {e}")),
    }
}

async fn accept(listener: TcpListener, shared: Shared, tls: bool) -> Result<()> {
    loop {
        let (stream, _) = match listener.accept().await {
            Ok(c) => c,
            Err(e) => {
                // Out of file descriptors, or similar: pause rather than spin.
                eprintln!("posthold serve: accept: {e}");
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
        };
        let loaded = shared.read().unwrap_or_else(|e| e.into_inner()).clone();
        tokio::spawn(async move {
            let _ = stream.set_nodelay(true);
            if tls {
                let _ = https_connection(stream, loaded).await;
            } else {
                let app = site::http(loaded.routes.clone());
                let _ = serve_http(TokioIo::new(stream), app).await;
            }
        });
    }
}

async fn https_connection(mut stream: TcpStream, loaded: Arc<Loaded>) -> io::Result<()> {
    let mut read = Vec::new();
    let sni = match timeout(HANDSHAKE, hello::read(&mut stream, &mut read)).await {
        Ok(Ok(hello::Hello::Tls { sni })) => sni,
        _ => return Ok(()),
    };
    match loaded.routes.route(sni.as_deref()) {
        Route::Stalwart => {
            let upstream: SocketAddr = paths::STALWART_HTTPS.parse().map_err(io::Error::other)?;
            proxy::pass(stream, &read, upstream).await
        }
        _ => {
            let app = sni.and_then(|n| Fqdn::try_from(n).ok()).and_then(|n| loaded.apps.get(&n).cloned()).ok_or(io::ErrorKind::NotFound)?;
            let acceptor = TlsAcceptor::from(loaded.tls.clone());
            let tls = timeout(HANDSHAKE, acceptor.accept(Replay { read, at: 0, stream })).await.map_err(|_| io::ErrorKind::TimedOut)??;
            serve_http(TokioIo::new(tls), app).await
        }
    }
}

async fn serve_http<I>(io: TokioIo<I>, app: Router) -> io::Result<()>
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    auto::Builder::new(TokioExecutor::new()).serve_connection(io, TowerToHyperService::new(app)).await.map_err(io::Error::other)
}

/// The client's stream with the bytes already read put back in front.
struct Replay {
    read: Vec<u8>,
    at: usize,
    stream: TcpStream,
}

impl AsyncRead for Replay {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if self.at < self.read.len() {
            let n = (self.read.len() - self.at).min(buf.remaining());
            let at = self.at;
            buf.put_slice(&self.read[at..at + n]);
            self.at += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Replay {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// Reads `posthold.toml` and the certificates. A missing certificate is not
/// an error: its names fail the handshake until `posthold renew` gets one,
/// and Stalwart's names keep working.
fn load(provider: &Arc<CryptoProvider>) -> Result<Loaded> {
    let cfg = Config::load()?;
    let routes = web::routes(&cfg);
    let mut by_name = HashMap::new();
    for plan in routes.certs() {
        match certified_key(&plan.domain, provider) {
            Ok(key) => {
                for name in &plan.names {
                    by_name.insert(name.to_string(), key.clone());
                }
            }
            Err(e) => {
                // Until Let's Encrypt issues one, browsers get a warning and then the
                // site, not a failed handshake.
                eprintln!("posthold serve: {}: no certificate yet, using a self-signed one ({e})", plan.domain);
                let key = self_signed(&plan, provider)?;
                for name in &plan.names {
                    by_name.insert(name.to_string(), key.clone());
                }
            }
        }
    }
    let mut tls = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Certs(by_name)));
    tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let apps = routes
        .iter()
        .filter(|(_, r)| **r != Route::Stalwart)
        .map(|(n, r)| {
            let app = match r {
                Route::Panel(_) => panel::router(&cfg.hostname, n),
                r => site::https(r, paths::WWW_DIR),
            };
            (n.clone(), app)
        })
        .collect();
    Ok(Loaded { routes: Arc::new(routes), tls: Arc::new(tls), apps })
}

fn certified_key(domain: &Fqdn, provider: &CryptoProvider) -> Result<Arc<CertifiedKey>> {
    let (crt, key) = acme::files(domain);
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&crt)
        .map_err(|e| format!("{crt}: {e}"))?
        .collect::<std::result::Result<_, _>>()
        .map_err(|e| format!("{crt}: {e}"))?;
    let key = PrivateKeyDer::from_pem_file(&key).map_err(|e| format!("{key}: {e}"))?;
    CertifiedKey::from_der(chain, key, provider).map(Arc::new).map_err(|e| e.to_string())
}

/// A throwaway certificate for `plan`, made fresh on each load.
fn self_signed(plan: &CertPlan, provider: &CryptoProvider) -> Result<Arc<CertifiedKey>> {
    let mut params =
        rcgen::CertificateParams::new(plan.names.iter().map(|n| n.to_string()).collect::<Vec<_>>()).map_err(|e| e.to_string())?;
    params.distinguished_name.push(rcgen::DnType::CommonName, plan.domain.as_str());
    let key = rcgen::KeyPair::generate().map_err(|e| e.to_string())?;
    let cert = params.self_signed(&key).map_err(|e| e.to_string())?;
    let key = PrivateKeyDer::try_from(key.serialize_der()).map_err(|e| e.to_string())?;
    CertifiedKey::from_der(vec![cert.der().clone()], key, provider).map(Arc::new).map_err(|e| e.to_string())
}

/// The certificate for each name this daemon decrypts.
#[derive(Debug)]
struct Certs(HashMap<String, Arc<CertifiedKey>>);

impl ResolvesServerCert for Certs {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.0.get(&hello.server_name()?.to_ascii_lowercase()).cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::self_signed;
    use crate::{config::Fqdn, web::CertPlan};

    #[test]
    fn self_signed_covers_the_plan() {
        let name = |s: &str| Fqdn::try_from(s.to_string()).unwrap();
        let plan = CertPlan { domain: name("example.org"), names: vec![name("example.org"), name("www.example.org")] };
        let key = self_signed(&plan, &rustls::crypto::aws_lc_rs::default_provider()).unwrap();
        let info = crate::acme::parse(pem(key.end_entity_cert().unwrap()).as_bytes()).unwrap();
        assert!(info.covers(&plan));
    }

    fn pem(der: &[u8]) -> String {
        use base64::Engine;
        format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", base64::engine::general_purpose::STANDARD.encode(der))
    }
}
