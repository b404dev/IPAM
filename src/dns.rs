//! Minimal unicast DNS PTR lookups for LAN names the system resolver misses.
//! Rootless and std-only: query the default gateway (usually dnsmasq with the
//! DHCP leases) plus any non-loopback nameservers from /etc/resolv.conf, with
//! a short timeout. Every failure just means "no local name" — never an error.

use std::fs;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const PTR: u16 = 12;
const DNS_PORT: u16 = 53;
const TIMEOUT: Duration = Duration::from_millis(450);
const MAX_PACKET: usize = 1500;

/// Reverse-resolve through local DHCP/DNS servers. The system resolver often
/// points at upstream DNS (or a stub that only forwards), so LAN lease names
/// are invisible to it; dnsmasq on the gateway knows them.
pub fn local_ptr(ip: Ipv4Addr) -> Option<String> {
    for server in servers() {
        if let Some(name) = ptr_via(SocketAddr::from((server, DNS_PORT)), ip) {
            return Some(name);
        }
    }
    None
}

/// Default gateway first, then non-loopback nameservers from resolv.conf.
fn servers() -> Vec<Ipv4Addr> {
    // Keep the gateway first: it is usually the DHCP/DNS server, and a
    // public upstream must not delay it with a timeout on every lookup.
    let mut out: Vec<Ipv4Addr> = Vec::new();
    if let Some(gw) = default_gateway() {
        out.push(gw);
    }
    for path in ["/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"] {
        let Ok(text) = fs::read_to_string(path) else {
            continue;
        };
        for line in text.lines() {
            let Some(rest) = line.trim().strip_prefix("nameserver") else {
                continue;
            };
            if let Ok(ip) = rest.trim().parse::<Ipv4Addr>() {
                if !ip.is_loopback() && !out.contains(&ip) {
                    out.push(ip);
                }
            }
        }
    }
    out.truncate(3);
    out
}

/// Gateway from /proc/net/route (fields are little-endian hex).
fn default_gateway() -> Option<Ipv4Addr> {
    let text = fs::read_to_string("/proc/net/route").ok()?;
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 3 || f[1] != "00000000" {
            continue;
        }
        let raw = u32::from_str_radix(f[2], 16).ok()?;
        return Some(Ipv4Addr::from(raw.swap_bytes()));
    }
    None
}

fn ptr_via(server: SocketAddr, ip: Ipv4Addr) -> Option<String> {
    let id = query_id(ip);
    let pkt = ptr_query(id, ip)?;
    let sock = UdpSocket::bind(("0.0.0.0", 0)).ok()?;
    sock.set_read_timeout(Some(TIMEOUT)).ok()?;
    sock.send_to(&pkt, server).ok()?;
    let mut buf = [0u8; MAX_PACKET];
    let (n, from) = sock.recv_from(&mut buf).ok()?;
    if from.ip() != server.ip() {
        return None;
    }
    parse_ptr(&buf[..n], id)
}

fn query_id(ip: Ipv4Addr) -> u16 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or_default();
    (std::process::id() as u16) ^ (now as u16) ^ (ip.to_bits() as u16)
}

fn ptr_query(id: u16, ip: Ipv4Addr) -> Option<Vec<u8>> {
    let o = ip.octets();
    let name = format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0]);
    let mut pkt = Vec::with_capacity(12 + name.len() + 6);
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // recursion desired
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    pkt.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // AN/NS/AR
    pkt.extend_from_slice(&encode_name(&name)?);
    pkt.extend_from_slice(&PTR.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
    Some(pkt)
}

fn parse_ptr(data: &[u8], id: u16) -> Option<String> {
    if data.len() < 12 || u16::from_be_bytes([data[0], data[1]]) != id {
        return None;
    }
    let flags = u16::from_be_bytes([data[2], data[3]]);
    if flags & 0x8000 == 0 {
        return None;
    }
    let qd = u16::from_be_bytes([data[4], data[5]]) as usize;
    let an = u16::from_be_bytes([data[6], data[7]]) as usize;
    let mut off = 12;
    for _ in 0..qd {
        read_name(data, &mut off)?;
        off += 4;
        if off > data.len() {
            return None;
        }
    }
    for _ in 0..an {
        read_name(data, &mut off)?;
        if off + 10 > data.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([data[off], data[off + 1]]);
        let rdlen = u16::from_be_bytes([data[off + 8], data[off + 9]]) as usize;
        off += 10;
        let end = off.checked_add(rdlen)?;
        if end > data.len() {
            return None;
        }
        if rtype == PTR {
            let mut ro = off;
            if let Some(name) = read_name(data, &mut ro) {
                if let Some(clean) = clean_name(&name) {
                    return Some(clean);
                }
            }
        }
        off = end;
    }
    None
}

fn clean_name(name: &str) -> Option<String> {
    let name = name.trim().trim_end_matches('.');
    if name.is_empty() || name.eq_ignore_ascii_case("localhost") || name.parse::<Ipv4Addr>().is_ok()
    {
        return None;
    }
    Some(name.to_string())
}

/// DNS wire-format name: length-prefixed labels, root terminator.
/// None for invalid names (empty or over-long labels).
pub(crate) fn encode_name(name: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for label in name.trim_end_matches('.').split('.') {
        let b = label.as_bytes();
        if b.is_empty() || b.len() > 63 {
            return None;
        }
        out.push(b.len() as u8);
        out.extend_from_slice(b);
    }
    out.push(0);
    Some(out)
}

/// Read a (possibly compressed) DNS name at `off`, advancing `off` past it.
/// Compression pointers may jump anywhere in the packet; hops are bounded so
/// a malicious loop can't hang us. None on any malformed input.
pub(crate) fn read_name(data: &[u8], off: &mut usize) -> Option<String> {
    let mut labels: Vec<String> = Vec::new();
    let mut pos = *off;
    let mut jumped = false;
    let mut hops = 0usize;
    let mut total = 0usize;
    loop {
        let len = *data.get(pos)?;
        if len == 0 {
            if !jumped {
                *off = pos + 1;
            }
            break;
        }
        if len & 0xC0 == 0xC0 {
            let ptr = ((len as usize & 0x3F) << 8) | *data.get(pos + 1)? as usize;
            if !jumped {
                *off = pos + 2;
            }
            jumped = true;
            hops += 1;
            if hops > 32 || ptr >= data.len() {
                return None;
            }
            pos = ptr;
            continue;
        }
        if len & 0xC0 != 0 {
            return None; // reserved label types
        }
        let l = len as usize;
        let end = pos + 1 + l;
        if end > data.len() {
            return None;
        }
        total += l + 1;
        if total > 255 || labels.len() > 127 {
            return None;
        }
        labels.push(String::from_utf8_lossy(&data[pos + 1..end]).into_owned());
        pos = end;
        if !jumped {
            *off = pos;
        }
    }
    Some(labels.join("."))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reverse_query_shape() {
        let pkt = ptr_query(0x1234, "192.168.0.15".parse().unwrap()).unwrap();
        assert_eq!(u16::from_be_bytes([pkt[0], pkt[1]]), 0x1234);
        assert_eq!(u16::from_be_bytes([pkt[2], pkt[3]]), 0x0100);
        assert_eq!(u16::from_be_bytes([pkt[4], pkt[5]]), 1);
        let wire = &pkt[12..];
        assert!(wire.windows(3).any(|w| w == b"\x0215"));
        assert!(wire.windows(4).any(|w| w == b"\x03192"));
    }

    #[test]
    fn ptr_response_parsing() {
        let id: u16 = 0xabcd;
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&id.to_be_bytes());
        pkt.extend_from_slice(&0x8180u16.to_be_bytes()); // QR + RD + RA
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QD
        pkt.extend_from_slice(&1u16.to_be_bytes()); // AN
        pkt.extend_from_slice(&[0, 0, 0, 0]); // NS/AR
        pkt.extend_from_slice(&encode_name("15.0.168.192.in-addr.arpa").unwrap());
        pkt.extend_from_slice(&PTR.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&encode_name("15.0.168.192.in-addr.arpa").unwrap());
        pkt.extend_from_slice(&PTR.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&0u32.to_be_bytes()); // TTL
        let rdata = encode_name("iPhone.").unwrap();
        pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&rdata);
        assert_eq!(parse_ptr(&pkt, id).as_deref(), Some("iPhone"));
        assert_eq!(parse_ptr(&pkt, id ^ 1), None);
    }

    #[test]
    fn ignores_numeric_and_localhost() {
        assert_eq!(clean_name("192.168.0.15."), None);
        assert_eq!(clean_name("localhost."), None);
        assert_eq!(clean_name("nas.lan.").as_deref(), Some("nas.lan"));
    }

    #[test]
    fn gateway_hex_is_little_endian() {
        // /proc/net/route uses 0100A8C0 for 192.168.0.1.
        let raw = u32::from_str_radix("0100A8C0", 16).unwrap();
        assert_eq!(
            Ipv4Addr::from(raw.swap_bytes()),
            Ipv4Addr::new(192, 168, 0, 1)
        );
    }
}
