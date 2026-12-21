//! Network endpoints shared by the firewall, listeners and probes.
//! SSH is discovered on the host. Internal HTTP endpoints never enter the public set.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Service {
    Smtp,
    Submission,
    Imaps,
    Dns,
    Http,
    Https,
    Registry,
    MailHttps,
}

impl Service {
    pub const ALL: [Self; 8] =
        [Self::Smtp, Self::Submission, Self::Imaps, Self::Dns, Self::Http, Self::Https, Self::Registry, Self::MailHttps];

    pub const fn port(self) -> u16 {
        match self {
            Self::Smtp => 25,
            Self::Submission => 465,
            Self::Imaps => 993,
            Self::Dns => 53,
            Self::Http => 80,
            Self::Https => 443,
            Self::Registry => 8080,
            Self::MailHttps => 8443,
        }
    }

    pub const fn public(self) -> bool {
        match self {
            Self::Registry | Self::MailHttps => false,
            Self::Smtp | Self::Submission | Self::Imaps | Self::Dns | Self::Http | Self::Https => true,
        }
    }

    pub const fn local(self) -> SocketAddr {
        SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), self.port())
    }

    pub const fn mail_bind(self) -> SocketAddr {
        if self.public() { SocketAddr::new(std::net::IpAddr::V6(Ipv6Addr::UNSPECIFIED), self.port()) } else { self.local() }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn internal_services_stay_on_loopback() {
        let mut ports = Service::ALL.into_iter().filter(|s| s.public()).map(Service::port).collect::<Vec<_>>();
        ports.sort();
        assert_eq!(ports, [25, 53, 80, 443, 465, 993]);
        for s in [Service::Registry, Service::MailHttps] {
            assert!(s.mail_bind().ip().is_loopback());
        }
    }
}
