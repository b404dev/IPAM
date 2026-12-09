//! Best-effort mDNS hostname harvest — rootless, no new dependencies.
//!
//! Queries go out from an ephemeral port with the QU (unicast-response) bit
//! set (RFC 6762 §5.4), so responders reply straight to us: no need to bind
//! :5353 and fight avahi/systemd-resolved. Two phases: enumerate service
//! types, then browse each discovered type — some devices (e.g. Hue bridges)
//! only include their A record in per-service answers. A records map
//! IP → hostname. Any failure yields an empty map: mDNS never fails a scan.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, UdpSocket};
use std::thread;
use std::time::{Duration, Instant};

use crate::dns::{encode_name, read_name};

const MDNS_GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const MDNS_PORT: u16 = 5353;
/// QCLASS = IN | QU (unicast-response) bit.
const QU_CLASS: u16 = 0x8001;
const PTR: u16 = 12;
const A: u16 = 1;
/// Keep query packets under the 1500-byte Ethernet MTU.
const MAX_PACKET: usize = 1400;
/// Cap on phase-2 service types (diminishing returns beyond this).
const MAX_TYPES: usize = 40;
/// Service-type enumeration name (RFC 6763 §9).
const ENUM_NAME: &str = "_services._dns-sd._udp.local";

/// Common homelab service types, queried directly in phase 1 as a fallback
/// for responders that don't implement service-type enumeration.
const COMMON_SERVICES: &[&str] = &[
    "_workstation._tcp.local",
    "_http._tcp.local",
    "_https._tcp.local",
    "_ssh._tcp.local",
    "_sftp-ssh._tcp.local",
    "_smb._tcp.local",
    "_afpovertcp._tcp.local",
    "_ipp._tcp.local",
    "_ipps._tcp.local",
    "_printer._tcp.local",
    "_rfb._tcp.local",
    "_googlecast._tcp.local",
    "_airplay._tcp.local",
    "_raop._tcp.local",
    "_spotify-connect._tcp.local",
    "_homekit._tcp.local",
    "_hap._tcp.local",
    "_matter._tcp.local",
    "_esphomelib._tcp.local",
    "_sonos._tcp.local",
    "_plexmediaserver._tcp.local",
    "_companion-link._tcp.local",
    "_sleep-proxy._udp.local",
    "_device-info._tcp.local",
    "_meshcop._udp.local",
    "_hue._tcp.local",
];

/// Harvest mDNS hostnames on every local IPv4 link, in parallel.
/// Best-effort: returns whatever answered within the budget (~1.2 s/link).
pub fn harvest() -> BTreeMap<Ipv4Addr, String> {
    let mut ips: Vec<Ipv4Addr> = if_addrs::get_if_addrs()
        .map(|addrs| {
            addrs
                .iter()
                .filter(|a| !a.is_loopback())
                .filter_map(|a| match a.ip() {
                    std::net::IpAddr::V4(v4) => Some(v4),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    ips.sort_unstable();
    ips.dedup();
    let handles: Vec<_> = ips
        .into_iter()
        .map(|ip| thread::spawn(move || harvest_on(ip)))
        .collect();
    let mut out = BTreeMap::new();
    for h in handles {
        if let Ok(names) = h.join() {
            for (ip, name) in names {
                out.entry(ip).or_insert(name);
            }
        }
    }
    out
}

/// Two-phase harvest on one interface (socket bound to its IPv4 address).
fn harvest_on(bind_ip: Ipv4Addr) -> BTreeMap<Ipv4Addr, String> {
    let mut names = BTreeMap::new();
    let Ok(sock) = UdpSocket::bind((bind_ip, 0)) else {
        return names;
    };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(100)));

    let mut services: Vec<String> = COMMON_SERVICES.iter().map(|s| s.to_string()).collect();
    services.push(ENUM_NAME.to_string());
    send_query(&sock, &services);
    let mut types = BTreeSet::new();
    drain(&sock, Duration::from_millis(400), &mut names, &mut types);

    // Browse the enumerated types: per-service answers carry the A records
    // that enumeration replies omit.
    let discovered: Vec<String> = types.into_iter().take(MAX_TYPES).collect();
    if !discovered.is_empty() {
        send_query(&sock, &discovered);
        drain(
            &sock,
            Duration::from_millis(800),
            &mut names,
            &mut BTreeSet::new(),
        );
    }
    names
}

fn send_query(sock: &UdpSocket, services: &[String]) {
    let pkt = query_packet(services);
    let _ = sock.send_to(&pkt, (MDNS_GROUP, MDNS_PORT));
}

/// Collect responses until the budget runs out. Read timeouts and transient
/// socket errors just keep the loop waiting; malformed packets are ignored.
fn drain(
    sock: &UdpSocket,
    budget: Duration,
    names: &mut BTreeMap<Ipv4Addr, String>,
    types: &mut BTreeSet<String>,
) {
    let start = Instant::now();
    let mut buf = [0u8; 9000];
    while start.elapsed() < budget {
        if let Ok((n, _)) = sock.recv_from(&mut buf) {
            parse_response(&buf[..n], names, types);
        }
    }
}

/// One DNS query packet: PTR questions for each service name, QU class.
/// Questions that would overflow the MTU are dropped.
fn query_packet(services: &[String]) -> Vec<u8> {
    let mut pkt = vec![0u8; 12]; // header; QDCOUNT filled at the end
    let mut qd: u16 = 0;
    for s in services {
        let Some(q) = question(s) else { continue };
        if pkt.len() + q.len() > MAX_PACKET {
            break;
        }
        pkt.extend_from_slice(&q);
        qd += 1;
    }
    pkt[4..6].copy_from_slice(&qd.to_be_bytes());
    pkt
}

fn question(name: &str) -> Option<Vec<u8>> {
    let mut q = encode_name(name)?;
    q.extend_from_slice(&PTR.to_be_bytes());
    q.extend_from_slice(&QU_CLASS.to_be_bytes());
    Some(q)
}

/// Fold A records (IP → name) and service-type PTRs out of one response.
/// Malformed packets are ignored, never panic.
fn parse_response(
    data: &[u8],
    names: &mut BTreeMap<Ipv4Addr, String>,
    types: &mut BTreeSet<String>,
) {
    if data.len() < 12 {
        return;
    }
    let qd = u16::from_be_bytes([data[4], data[5]]) as usize;
    let records = u16::from_be_bytes([data[6], data[7]]) as usize
        + u16::from_be_bytes([data[8], data[9]]) as usize
        + u16::from_be_bytes([data[10], data[11]]) as usize;
    let mut off = 12usize;
    for _ in 0..qd {
        if read_name(data, &mut off).is_none() {
            return;
        }
        off += 4; // QTYPE + QCLASS
        if off > data.len() {
            return;
        }
    }
    for _ in 0..records {
        let Some(name) = read_name(data, &mut off) else {
            return;
        };
        if off + 10 > data.len() {
            return;
        }
        let rtype = u16::from_be_bytes([data[off], data[off + 1]]);
        let rdlen = u16::from_be_bytes([data[off + 8], data[off + 9]]) as usize;
        off += 10;
        let rd = off;
        if rd + rdlen > data.len() {
            return;
        }
        off = rd + rdlen;
        match rtype {
            A if rdlen == 4 && !name.is_empty() => {
                let ip = Ipv4Addr::new(data[rd], data[rd + 1], data[rd + 2], data[rd + 3]);
                // Deterministic pick when several names claim one IP:
                // shortest, then lexicographic — so rescans don't flip names.
                let better = match names.get(&ip) {
                    Some(old) => (name.len(), name.as_str()) < (old.len(), old.as_str()),
                    None => true,
                };
                if better {
                    names.insert(ip, name);
                }
            }
            PTR if name == ENUM_NAME => {
                let mut rd_off = rd;
                if let Some(t) = read_name(data, &mut rd_off) {
                    if !t.is_empty() {
                        types.insert(t);
                    }
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enc(name: &str) -> Vec<u8> {
        encode_name(name).unwrap()
    }

    /// Response header: QR set, given question/answer counts.
    fn header(qd: u16, an: u16) -> Vec<u8> {
        let mut h = vec![0u8; 12];
        h[2] = 0x84; // QR + AA
        h[4..6].copy_from_slice(&qd.to_be_bytes());
        h[6..8].copy_from_slice(&an.to_be_bytes());
        h
    }

    /// One resource record: name, type, class IN, TTL 120, rdata.
    fn rr(name: &[u8], rtype: u16, rdata: &[u8]) -> Vec<u8> {
        let mut r = name.to_vec();
        r.extend_from_slice(&rtype.to_be_bytes());
        r.extend_from_slice(&1u16.to_be_bytes());
        r.extend_from_slice(&120u32.to_be_bytes());
        r.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        r.extend_from_slice(rdata);
        r
    }

    fn parse(pkt: &[u8]) -> (BTreeMap<Ipv4Addr, String>, BTreeSet<String>) {
        let mut names = BTreeMap::new();
        let mut types = BTreeSet::new();
        parse_response(pkt, &mut names, &mut types);
        (names, types)
    }

    #[test]
    fn query_packet_shape() {
        let services = vec![ENUM_NAME.to_string(), "_http._tcp.local".to_string()];
        let pkt = query_packet(&services);
        assert_eq!(&pkt[..4], &[0, 0, 0, 0]); // ID 0, standard query
        assert_eq!(u16::from_be_bytes([pkt[4], pkt[5]]), 2); // QDCOUNT
        assert!(pkt.windows(9).any(|w| w == b"_services"));
        // Every question ends with PTR + QU class.
        assert!(pkt.windows(4).any(|w| w == [0, 12, 0x80, 0x01]));
        assert!(pkt.len() <= MAX_PACKET);
    }

    #[test]
    fn query_packet_respects_mtu() {
        let services: Vec<String> = (0..200).map(|i| format!("_svc{i}._tcp.local")).collect();
        let pkt = query_packet(&services);
        assert!(pkt.len() <= MAX_PACKET);
        let qd = u16::from_be_bytes([pkt[4], pkt[5]]);
        assert!(qd > 0 && qd < 200);
    }

    #[test]
    fn a_record_extraction() {
        let mut pkt = header(1, 1);
        pkt.extend(enc("_http._tcp.local"));
        pkt.extend_from_slice(&PTR.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend(rr(&enc("mac-mini.local"), A, &[192, 168, 0, 87]));
        let (names, _) = parse(&pkt);
        assert_eq!(names[&Ipv4Addr::new(192, 168, 0, 87)], "mac-mini.local");
    }

    #[test]
    fn compressed_name_pointer() {
        let mut pkt = header(1, 1);
        let qname_off = pkt.len() as u8;
        pkt.extend(enc("mac-mini.local"));
        pkt.extend_from_slice(&PTR.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        // Answer name is a pointer back to the question name.
        pkt.extend(rr(&[0xC0, qname_off], A, &[192, 168, 0, 87]));
        let (names, _) = parse(&pkt);
        assert_eq!(names[&Ipv4Addr::new(192, 168, 0, 87)], "mac-mini.local");
    }

    #[test]
    fn service_enumeration_ptrs() {
        let mut pkt = header(0, 2);
        pkt.extend(rr(&enc(ENUM_NAME), PTR, &enc("_hue._tcp.local")));
        pkt.extend(rr(&enc(ENUM_NAME), PTR, &enc("_ssh._tcp.local")));
        let (_, types) = parse(&pkt);
        assert!(types.contains("_hue._tcp.local"));
        assert!(types.contains("_ssh._tcp.local"));
    }

    #[test]
    fn deterministic_name_pick() {
        let ip = [10, 0, 0, 1];
        let long = rr(&enc("zzz-long-name.local"), A, &ip);
        let short = rr(&enc("a.local"), A, &ip);
        let mut fwd = header(0, 2);
        fwd.extend(&long);
        fwd.extend(&short);
        let mut rev = header(0, 2);
        rev.extend(&short);
        rev.extend(&long);
        assert_eq!(parse(&fwd).0[&Ipv4Addr::new(10, 0, 0, 1)], "a.local");
        assert_eq!(parse(&rev).0[&Ipv4Addr::new(10, 0, 0, 1)], "a.local");
    }

    #[test]
    fn malformed_packets_ignored() {
        // Truncated header.
        assert!(parse(&[0u8; 5]).0.is_empty());
        // Counts promise records that aren't there.
        let mut pkt = header(0, 100);
        pkt.extend(rr(&enc("x.local"), A, &[1, 2, 3, 4]));
        assert_eq!(parse(&pkt).0.len(), 1); // parses what exists, stops cleanly
                                            // Self-referential compression pointer: bounded, no hang.
        let mut pkt = header(0, 1);
        pkt.extend(rr(&[0xC0, 12], A, &[1, 2, 3, 4]));
        assert!(parse(&pkt).0.is_empty());
        // Reserved label type.
        let mut pkt = header(0, 1);
        pkt.extend(rr(&[0x40, 0], A, &[1, 2, 3, 4]));
        assert!(parse(&pkt).0.is_empty());
        // RDLENGTH overruns the packet.
        let mut pkt = header(0, 1);
        pkt.extend(enc("x.local"));
        pkt.extend_from_slice(&A.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&120u32.to_be_bytes());
        pkt.extend_from_slice(&999u16.to_be_bytes());
        assert!(parse(&pkt).0.is_empty());
    }
}
