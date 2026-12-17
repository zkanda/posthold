//! Passes a connection to Stalwart still encrypted. A PROXY protocol v2
//! header goes first, so Stalwart sees the client's address, not loopback.

use std::net::{IpAddr, SocketAddr};
use tokio::{
    io::{AsyncWriteExt, copy_bidirectional},
    net::TcpStream,
};

/// The v2 signature every header starts with.
const SIGNATURE: [u8; 12] = [0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a];

/// A PROXY v2 header for a TCP connection from `src` to `dst`. Addresses are
/// IPv4 when both are IPv4 or IPv4-mapped, IPv6 otherwise.
pub fn header(src: SocketAddr, dst: SocketAddr) -> Vec<u8> {
    let mut h = SIGNATURE.to_vec();
    h.push(0x21); // version 2, PROXY command
    match (plain(src.ip()), plain(dst.ip())) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            h.push(0x11); // TCP over IPv4
            h.extend(12u16.to_be_bytes());
            h.extend(s.octets());
            h.extend(d.octets());
        }
        (s, d) => {
            h.push(0x21); // TCP over IPv6
            h.extend(36u16.to_be_bytes());
            h.extend(v6(s).octets());
            h.extend(v6(d).octets());
        }
    }
    h.extend(src.port().to_be_bytes());
    h.extend(dst.port().to_be_bytes());
    h
}

/// An IPv4-mapped IPv6 address as the IPv4 address it is.
fn plain(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v) => v.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

fn v6(ip: IpAddr) -> std::net::Ipv6Addr {
    match ip {
        IpAddr::V4(v) => v.to_ipv6_mapped(),
        IpAddr::V6(v) => v,
    }
}

/// Connects to Stalwart at `upstream`, sends the header and the bytes already
/// read from the client, then copies both ways until either side closes.
pub async fn pass(mut client: TcpStream, read: &[u8], upstream: SocketAddr) -> std::io::Result<()> {
    let (peer, local) = (client.peer_addr()?, client.local_addr()?);
    let mut server = TcpStream::connect(upstream).await?;
    server.set_nodelay(true)?;
    let mut first = header(peer, local);
    first.extend_from_slice(read);
    server.write_all(&first).await?;
    copy_bidirectional(&mut client, &mut server).await.map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::header;

    #[test]
    fn ipv4_header() {
        let h = header("203.0.113.7:51234".parse().unwrap(), "[::ffff:45.10.20.30]:443".parse().unwrap());
        assert_eq!(&h[12..16], &[0x21, 0x11, 0, 12]);
        assert_eq!(&h[16..20], &[203, 0, 113, 7]);
        assert_eq!(&h[20..24], &[45, 10, 20, 30]);
        assert_eq!(&h[24..], &[0xc8, 0x22, 0x01, 0xbb]);
        assert_eq!(h.len(), 28);
    }

    #[test]
    fn ipv6_header() {
        let h = header("[2001:db8::1]:40000".parse().unwrap(), "45.10.20.30:443".parse().unwrap());
        assert_eq!(&h[12..16], &[0x21, 0x21, 0, 36]);
        assert_eq!(&h[16..32], &"2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap().octets());
        assert_eq!(&h[32..48], &"::ffff:45.10.20.30".parse::<std::net::Ipv6Addr>().unwrap().octets());
        assert_eq!(h.len(), 52);
    }
}
