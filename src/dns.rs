//! A minimal DNS client. Install's network checks run before any package is
//! installed: PTR and MX lookups over UDP through /etc/resolv.conf. `check`
//! asks Knot directly over UDP and TCP, and blocklists at their own
//! nameservers (`a_at`).

use std::{
    fmt,
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket},
    time::Duration,
};

pub type Result<T> = std::result::Result<T, String>;

const A: u16 = 1;
pub const SOA: u16 = 6;
const NS: u16 = 2;
const PTR: u16 = 12;
const MX: u16 = 15;

/// The names in the PTR records of `ip`; empty if it has none.
pub fn ptr(ip: IpAddr) -> Result<Vec<String>> {
    Ok(query(&reverse_name(ip), PTR)?.into_iter().map(|(_, n)| n).collect())
}

/// The name a PTR record for `ip` lives at: `in-addr.arpa`, or one nibble per label under `ip6.arpa`.
fn reverse_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa")
        }
        IpAddr::V6(v6) => {
            let nibbles: Vec<String> = v6.octets().iter().rev().flat_map(|b| [b & 0xf, b >> 4]).map(|n| format!("{n:x}")).collect();
            format!("{}.ip6.arpa", nibbles.join("."))
        }
    }
}

/// The mail exchangers of `domain`, most preferred first; empty if it has none.
pub fn mx(domain: &str) -> Result<Vec<String>> {
    let mut answers = query(domain, MX)?;
    answers.sort();
    Ok(answers.into_iter().map(|(_, n)| n).collect())
}

/// The IPv4 addresses of `name`; empty if it has none.
pub fn a(name: &str) -> Result<Vec<Ipv4Addr>> {
    Ok(query(name, A)?.into_iter().filter_map(|(_, a)| a.parse().ok()).collect())
}

/// The A records `server` holds for `name`, asked without recursion; empty
/// for NXDOMAIN. An answer the server is not authoritative for, such as a
/// referral, is an error.
pub fn a_at(server: Ipv4Addr, name: &str) -> Result<Vec<Ipv4Addr>> {
    let id = random_id()?;
    let mut packet = encode(id, name, A);
    packet[2] = 0; // no recursion
    let reply = ask(&SocketAddr::new(server.into(), 53), &packet).map_err(|e| describe(&e))?;
    if reply.get(..2) != Some(&id.to_be_bytes()[..]) {
        return Err("mismatched reply".into());
    }
    if be16(&reply, 2)? & 0x0400 == 0 {
        return Err("not authoritative".into());
    }
    Ok(parse(&reply, A)?.into_iter().filter_map(|(_, a)| a.parse().ok()).collect())
}

/// The nameservers `domain` is delegated to, lowercase, as resolvers see them.
pub fn ns(domain: &str) -> Result<Vec<String>> {
    Ok(query(domain, NS)?.into_iter().map(|(_, n)| n.to_ascii_lowercase()).collect())
}

#[derive(Debug, Clone, Copy)]
pub enum Transport {
    Udp,
    Tcp,
}

impl fmt::Display for Transport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Transport::Udp => "UDP",
            Transport::Tcp => "TCP",
        })
    }
}

/// How many `qtype` records `server` answers for `name`, asked directly over `transport`.
pub fn count_at(server: SocketAddr, transport: Transport, name: &str, qtype: u16) -> Result<usize> {
    let id = random_id()?;
    let packet = encode(id, name, qtype);
    let reply = match transport {
        Transport::Udp => ask(&server, &packet),
        Transport::Tcp => ask_tcp(&server, &packet),
    }
    .map_err(|e| describe(&e))?;
    if reply.get(..2) != Some(&id.to_be_bytes()[..]) {
        return Err("mismatched reply".into());
    }
    Ok(parse(&reply, qtype)?.len())
}

fn random_id() -> Result<u16> {
    let mut id = [0u8; 2];
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut id)).map_err(|e| e.to_string())?;
    Ok(u16::from_be_bytes(id))
}

fn describe(e: &std::io::Error) -> String {
    match e.kind() {
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => "timed out".into(),
        _ => e.to_string(),
    }
}

fn nameservers() -> Vec<SocketAddr> {
    std::fs::read_to_string("/etc/resolv.conf")
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.trim().strip_prefix("nameserver"))
        .filter_map(|a| a.trim().parse::<IpAddr>().ok())
        .map(|ip| SocketAddr::new(ip, 53))
        .collect()
}

/// Asks each nameserver in turn; returns `(preference, name)` pairs, with
/// preference 0 for record types that have none.
fn query(name: &str, qtype: u16) -> Result<Vec<(u16, String)>> {
    let servers = nameservers();
    if servers.is_empty() {
        return Err("no nameserver in /etc/resolv.conf".into());
    }
    let id = random_id()?;
    let packet = encode(id, name, qtype);
    let mut last = String::new();
    for server in &servers {
        for _ in 0..2 {
            match ask(server, &packet) {
                Ok(reply) if reply.get(..2) == Some(&id.to_be_bytes()[..]) => return parse(&reply, qtype),
                Ok(_) => last = format!("{server}: mismatched reply"),
                Err(e) => last = format!("{server}: {}", describe(&e)),
            }
        }
    }
    Err(format!("no answer for {name} ({last})"))
}

fn ask(server: &SocketAddr, packet: &[u8]) -> std::io::Result<Vec<u8>> {
    let socket = UdpSocket::bind(if server.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" })?;
    socket.connect(server)?;
    socket.set_read_timeout(Some(Duration::from_secs(3)))?;
    socket.send(packet)?;
    let mut buf = vec![0u8; 1500];
    let n = socket.recv(&mut buf)?;
    buf.truncate(n);
    Ok(buf)
}

/// DNS over TCP: each message is preceded by its two-byte length.
fn ask_tcp(server: &SocketAddr, packet: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut conn = TcpStream::connect_timeout(server, Duration::from_secs(3))?;
    conn.set_read_timeout(Some(Duration::from_secs(3)))?;
    let mut msg = (packet.len() as u16).to_be_bytes().to_vec();
    msg.extend(packet);
    conn.write_all(&msg)?;
    let mut len = [0u8; 2];
    conn.read_exact(&mut len)?;
    let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
    conn.read_exact(&mut buf)?;
    Ok(buf)
}

fn encode(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut q = Vec::with_capacity(64);
    q.extend(id.to_be_bytes());
    q.extend([0x01, 0x00]); // recursion desired
    q.extend([0, 1, 0, 0, 0, 0, 0, 0]); // one question
    for label in name.trim_end_matches('.').split('.') {
        q.push(label.len() as u8);
        q.extend(label.as_bytes());
    }
    q.push(0);
    q.extend(qtype.to_be_bytes());
    q.extend([0, 1]); // class IN
    q
}

fn be16(m: &[u8], i: usize) -> Result<u16> {
    m.get(i..i + 2).map(|b| u16::from_be_bytes([b[0], b[1]])).ok_or_else(|| "short reply".into())
}

fn parse(m: &[u8], qtype: u16) -> Result<Vec<(u16, String)>> {
    let flags = be16(m, 2)?;
    match flags & 0x000f {
        0 => {}
        3 => return Ok(Vec::new()), // NXDOMAIN
        rcode => return Err(format!("nameserver answered with rcode {rcode}")),
    }
    if flags & 0x0200 != 0 {
        return Err("truncated reply".into());
    }
    let mut i = 12;
    for _ in 0..be16(m, 4)? {
        i = skip_name(m, i)? + 4;
    }
    let mut out = Vec::new();
    for _ in 0..be16(m, 6)? {
        i = skip_name(m, i)?;
        let (rtype, len) = (be16(m, i)?, be16(m, i + 8)? as usize);
        let rdata = i + 10;
        if m.len() < rdata + len {
            return Err("short reply".into());
        }
        if rtype == qtype && qtype == A {
            if let Some(b) = m.get(rdata..rdata + 4).filter(|_| len == 4) {
                out.push((0, Ipv4Addr::new(b[0], b[1], b[2], b[3]).to_string()));
            }
        } else if rtype == qtype {
            out.push(if qtype == MX { (be16(m, rdata)?, read_name(m, rdata + 2)?) } else { (0, read_name(m, rdata)?) });
        }
        i = rdata + len;
    }
    Ok(out)
}

fn skip_name(m: &[u8], mut i: usize) -> Result<usize> {
    loop {
        let len = *m.get(i).ok_or("short reply")? as usize;
        match len {
            0 => return Ok(i + 1),
            l if l & 0xc0 == 0xc0 => return Ok(i + 2),
            l => i += 1 + l,
        }
    }
}

/// Reads a possibly compressed name, lowercased, without the trailing dot.
fn read_name(m: &[u8], mut i: usize) -> Result<String> {
    let mut labels = Vec::new();
    for _ in 0..128 {
        let len = *m.get(i).ok_or("short reply")? as usize;
        match len {
            0 => return Ok(labels.join(".").to_ascii_lowercase()),
            l if l & 0xc0 == 0xc0 => i = ((l & 0x3f) << 8) | *m.get(i + 1).ok_or("short reply")? as usize,
            l => {
                labels.push(String::from_utf8_lossy(m.get(i + 1..i + 1 + l).ok_or("short reply")?).into_owned());
                i += 1 + l;
            }
        }
    }
    Err("name compression loop".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A reply to `q` with the given answer records, each pointing its owner at the question name.
    fn reply(q: &[u8], rcode: u8, answers: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut m = q.to_vec();
        m[2] = 0x81;
        m[3] = 0x80 | rcode;
        m[7] = answers.len() as u8;
        for (rtype, rdata) in answers {
            m.extend([0xc0, 12]);
            m.extend(rtype.to_be_bytes());
            m.extend([0, 1, 0, 0, 0x0e, 0x10]);
            m.extend((rdata.len() as u16).to_be_bytes());
            m.extend(rdata);
        }
        m
    }

    #[test]
    fn ptr_answer() {
        let q = encode(7, "30.20.10.45.in-addr.arpa", PTR);
        let m = reply(&q, 0, &[(PTR, b"\x04Mail\x07example\x03net\x00".to_vec())]);
        assert_eq!(parse(&m, PTR).unwrap(), vec![(0, "mail.example.net".to_string())]);
    }

    #[test]
    fn mx_answer_with_compression() {
        let q = encode(7, "gmail.com", MX);
        // "alt1" then a pointer to "gmail.com" in the question at offset 12.
        let mut rdata = vec![0, 20, 4];
        rdata.extend(b"alt1");
        rdata.extend([0xc0, 12]);
        let m = reply(&q, 0, &[(MX, rdata), (MX, b"\x00\x05\x02mx\xc0\x0c".to_vec())]);
        let mut got = parse(&m, MX).unwrap();
        got.sort();
        assert_eq!(got, vec![(5, "mx.gmail.com".to_string()), (20, "alt1.gmail.com".to_string())]);
    }

    #[test]
    fn nxdomain_is_empty() {
        let q = encode(7, "1.0.0.10.in-addr.arpa", PTR);
        assert!(parse(&reply(&q, 3, &[]), PTR).unwrap().is_empty());
    }

    #[test]
    fn servfail_is_error() {
        let q = encode(7, "gmail.com", MX);
        assert!(parse(&reply(&q, 2, &[]), MX).is_err());
    }

    #[test]
    fn a_answer() {
        let q = encode(7, "2.0.0.127.zen.spamhaus.org", A);
        let m = reply(&q, 0, &[(A, vec![127, 0, 0, 2]), (A, vec![127, 0, 0, 10])]);
        assert_eq!(parse(&m, A).unwrap(), vec![(0, "127.0.0.2".to_string()), (0, "127.0.0.10".to_string())]);
    }

    #[test]
    fn pointer_loop_is_error() {
        assert!(read_name(&[0xc0, 0], 0).is_err());
    }

    #[test]
    fn reverse_names() {
        assert_eq!(reverse_name("45.89.0.10".parse().unwrap()), "10.0.89.45.in-addr.arpa");
        assert_eq!(
            reverse_name("2a01:4f8:c17::1".parse().unwrap()),
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.7.1.c.0.8.f.4.0.1.0.a.2.ip6.arpa"
        );
    }
}
