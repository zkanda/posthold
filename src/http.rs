//! What every HTTP client of Posthold's has in common: the system's root
//! certificates, and an answer of any status as an answer, not an error.

use serde::de::DeserializeOwned;
use ureq::{
    Agent, Body,
    config::ConfigBuilder,
    http::Response,
    tls::{RootCerts, TlsConfig},
    typestate::AgentScope,
};

/// Without time limits: each client sets its own.
pub fn config() -> ConfigBuilder<AgentScope> {
    Agent::config_builder().http_status_as_error(false).tls_config(TlsConfig::builder().root_certs(RootCerts::PlatformVerifier).build())
}

/// The answer's body as JSON, whatever its size: ureq stops at 10 MB unless
/// told otherwise, and a mailbox's listing can be larger.
pub fn json<T: DeserializeOwned>(resp: Response<Body>) -> Result<T, ureq::Error> {
    resp.into_body().into_with_config().limit(u64::MAX).read_json()
}

#[cfg(test)]
mod tests {
    use super::{config, json};
    use std::{
        io::{Read, Write},
        net::TcpListener,
    };

    /// Answers one request with `status` and `body`; returns its URL.
    fn answering(status: &'static str, body: String) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let _ = s.read(&mut [0; 4096]).unwrap();
            write!(s, "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
        });
        url
    }

    #[test]
    fn a_refusal_is_an_answer_with_its_body() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let agent = config().proxy(None).build().new_agent();
        let resp = agent.get(answering("403 Forbidden", r#"{"error":"no"}"#.into())).call().unwrap();
        assert_eq!(resp.status().as_u16(), 403);
        assert_eq!(json::<serde_json::Value>(resp).unwrap()["error"], "no");
    }

    #[test]
    fn json_may_be_larger_than_ureqs_limit() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let agent = config().proxy(None).build().new_agent();
        let text = "a".repeat(11 << 20);
        let resp = agent.get(answering("200 OK", format!("\"{text}\""))).call().unwrap();
        assert_eq!(json::<String>(resp).unwrap().len(), text.len());
    }
}
