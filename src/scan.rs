//! Rootless LAN discovery: parallel `ping` sweep, then harvest the kernel
//! ARP table (catches hosts that ignore ICMP), then reverse DNS. mDNS
//! hostnames are harvested alongside the sweep and win over rDNS; if both
//! miss, the gateway's DHCP/DNS PTR and finally the host's TLS cert are tried.
//! Results stream out as `ScanEvent`s so the TUI never blocks.

use std::collections::BTreeMap;
use std::fs;
use std::net::Ipv4Addr;
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;

use anyhow::{bail, Context, Result};
use ipnet::Ipv4Net;

use crate::model::{now, Host};

const PING_WORKERS: usize = 64;
const DNS_WORKERS: usize = 8;
/// Auto-detected subnets bigger than this are skipped (e.g. docker bridges).
const MAX_AUTO_HOSTS: u64 = 4096; // /20
/// Explicit --cidr may go up to this.
const MAX_EXPLICIT_HOSTS: u64 = 65536; // /16

pub enum ScanEvent {
    Progress { done: usize, total: usize },
    Found(Box<Host>),
    Failed(String),
    Finished,
}

pub fn host_count(net: &Ipv4Net) -> u64 {
    1u64 << (32 - net.prefix_len())
}

/// Local IPv4 subnets, loopback and oversized (virtual) ones excluded.
/// Silent — safe to call from the TUI. Use `local_subnets_noted` for CLI warnings.
pub fn local_subnets() -> Vec<Ipv4Net> {
    local_subnets_noted().0
}

/// Same, plus human-readable notes about skipped interfaces.
pub fn local_subnets_noted() -> (Vec<Ipv4Net>, Vec<String>) {
    let mut nets: Vec<Ipv4Net> = Vec::new();
    let mut notes = Vec::new();
    let Ok(addrs) = if_addrs::get_if_addrs() else {
        return (nets, notes);
    };
    for a in addrs {
        if a.is_loopback() {
            continue;
        }
        if let if_addrs::IfAddr::V4(v4) = a.addr {
            if let Ok(net) = Ipv4Net::with_netmask(v4.ip, v4.netmask) {
                let net = net.trunc();
                if host_count(&net) > MAX_AUTO_HOSTS {
                    notes.push(format!(
                        "skipping {} ({net} is bigger than /20; use --cidr to scan it)",
                        a.name
                    ));
                    continue;
                }
                if !nets.contains(&net) {
                    nets.push(net);
                }
            }
        }
    }
    (nets, notes)
}

/// Is this IP one of our own interfaces? (Those never appear in ARP.)
pub fn is_local_ip(ip: std::net::IpAddr) -> bool {
    if_addrs::get_if_addrs()
        .map(|addrs| addrs.iter().any(|a| a.ip() == ip))
        .unwrap_or(false)
}

/// Resolve the subnets to scan: explicit --cidr, or auto-detect.
pub fn resolve_subnets(cidr: Option<&str>) -> Result<Vec<Ipv4Net>> {
    match cidr {
        Some(s) => {
            let net: Ipv4Net = s.parse().with_context(|| format!("invalid CIDR '{s}'"))?;
            let net = net.trunc();
            if host_count(&net) > MAX_EXPLICIT_HOSTS {
                bail!("{net} is too large to scan (max /16)");
            }
            Ok(vec![net])
        }
        None => {
            let (nets, notes) = local_subnets_noted();
            for n in notes {
                eprintln!("ipam: {n}");
            }
            if nets.is_empty() {
                bail!("no scannable local subnets found; pass --cidr");
            }
            Ok(nets)
        }
    }
}

/// Run a scan on a background thread; consume events from the returned channel.
pub fn spawn_scan(nets: Vec<Ipv4Net>) -> Receiver<ScanEvent> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        if let Err(e) = scan(&nets, &tx) {
            let _ = tx.send(ScanEvent::Failed(format!("{e:#}")));
        }
        let _ = tx.send(ScanEvent::Finished);
    });
    rx
}

fn scan(nets: &[Ipv4Net], tx: &Sender<ScanEvent>) -> Result<()> {
    let mut ips: Vec<Ipv4Addr> = nets.iter().flat_map(|n| n.hosts()).collect();
    ips.sort_unstable();
    ips.dedup();
    let total = ips.len();
    let _ = tx.send(ScanEvent::Progress { done: 0, total });
    if total == 0 {
        return Ok(());
    }

    // mDNS harvest overlaps the ping sweep (its ~1.2 s window hides inside
    // the sweep). Join before the ARP read so unicast mDNS replies have
    // populated ARP for ICMP-blocking hosts too.
    let mdns_thread = thread::spawn(crate::mdns::harvest);
    let alive = ping_sweep(&ips, total, tx);
    let mdns = Arc::new(mdns_thread.join().unwrap_or_default());
    let arp = read_arp();

    // Discovered = ping responders + ARP entries inside the scanned subnets.
    let mut found: BTreeMap<Ipv4Addr, (Option<String>, Option<f64>)> = BTreeMap::new();
    for (ip, rtt) in alive {
        found.insert(ip, (arp.get(&ip).cloned(), rtt));
    }
    for (ip, mac) in &arp {
        if nets.iter().any(|n| n.contains(ip)) {
            found
                .entry(*ip)
                .or_insert_with(|| (Some(mac.clone()), None));
        }
    }

    // Hostnames on a small pool; stream each host as soon as it resolves.
    // mDNS wins, then reverse DNS, then the host's own TLS cert (appliances).
    let (job_tx, job_rx) = mpsc::channel::<(Ipv4Addr, Option<String>, Option<f64>)>();
    let job_rx = Arc::new(Mutex::new(job_rx));
    let mut handles = Vec::new();
    for _ in 0..DNS_WORKERS.min(found.len()) {
        let rx = Arc::clone(&job_rx);
        let tx = tx.clone();
        let mdns = Arc::clone(&mdns);
        handles.push(thread::spawn(move || loop {
            let job = rx.lock().unwrap().recv();
            let Ok((ip, mac, rtt)) = job else { break };
            let hostname = mdns
                .get(&ip)
                .cloned()
                .or_else(|| {
                    dns_lookup::lookup_addr(&std::net::IpAddr::V4(ip))
                        .ok()
                        .filter(|s| !s.is_empty())
                })
                // System DNS is often upstream-only; dnsmasq on the gateway
                // knows DHCP lease names the system resolver never sees.
                .or_else(|| crate::dns::local_ptr(ip))
                .or_else(|| crate::tls::hostname(ip));
            let mut h = Host::new(std::net::IpAddr::V4(ip));
            h.vendor = mac
                .as_deref()
                .and_then(crate::net::vendor)
                .map(String::from);
            h.mac = mac;
            h.hostname = hostname;
            h.rtt_ms = rtt;
            h.online = true;
            h.last_seen = Some(now());
            let _ = tx.send(ScanEvent::Found(Box::new(h)));
        }));
    }
    for (ip, (mac, rtt)) in found {
        let _ = job_tx.send((ip, mac, rtt));
    }
    drop(job_tx);
    for h in handles {
        let _ = h.join();
    }
    Ok(())
}

/// Bounded pool of `ping -c1 -W1` subprocesses. No raw sockets, no root.
/// Returns responders with their round-trip time in ms.
type PingResults = Arc<Mutex<Vec<(Ipv4Addr, Option<f64>)>>>;

fn ping_sweep(
    ips: &[Ipv4Addr],
    total: usize,
    tx: &Sender<ScanEvent>,
) -> Vec<(Ipv4Addr, Option<f64>)> {
    let (job_tx, job_rx) = mpsc::sync_channel::<Ipv4Addr>(PING_WORKERS * 2);
    let job_rx = Arc::new(Mutex::new(job_rx));
    let alive: PingResults = Arc::new(Mutex::new(Vec::new()));
    let done = Arc::new(std::sync::atomic::AtomicUsize::new(0));

    let mut handles = Vec::new();
    for _ in 0..PING_WORKERS.min(total) {
        let rx = Arc::clone(&job_rx);
        let alive = Arc::clone(&alive);
        let done = Arc::clone(&done);
        let tx = tx.clone();
        handles.push(thread::spawn(move || loop {
            let job = rx.lock().unwrap().recv();
            let Ok(ip) = job else { break };
            if let Some(rtt) = ping(ip) {
                alive.lock().unwrap().push((ip, rtt));
            }
            let d = done.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
            let _ = tx.send(ScanEvent::Progress { done: d, total });
        }));
    }
    for ip in ips {
        let _ = job_tx.send(*ip);
    }
    drop(job_tx);
    for h in handles {
        let _ = h.join();
    }
    let mut alive = alive.lock().unwrap().clone();
    alive.sort_unstable_by_key(|(ip, _)| *ip);
    alive
}

/// One ping; Some(rtt_ms) if the host answered. rtt is None if unparseable.
fn ping(ip: Ipv4Addr) -> Option<Option<f64>> {
    let out = Command::new("ping")
        .args(["-c", "1", "-W", "1", &ip.to_string()])
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    Some(parse_rtt(&text))
}

/// Extract "time=0.42 ms" from ping output.
fn parse_rtt(text: &str) -> Option<f64> {
    let start = text.find("time=")? + 5;
    let rest = &text[start..];
    let end = rest.find(|c: char| !c.is_ascii_digit() && c != '.')?;
    rest[..end].parse().ok()
}

fn read_arp() -> BTreeMap<Ipv4Addr, String> {
    fs::read_to_string("/proc/net/arp")
        .map(|t| parse_arp(&t))
        .unwrap_or_default()
}

/// Parse /proc/net/arp, keeping only complete entries with a real MAC.
fn parse_arp(text: &str) -> BTreeMap<Ipv4Addr, String> {
    let mut out = BTreeMap::new();
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 4 || f[2] == "0x0" || f[3] == "00:00:00:00:00:00" {
            continue;
        }
        if let Ok(ip) = f[0].parse::<Ipv4Addr>() {
            out.insert(ip, f[3].to_lowercase());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arp_parsing() {
        let text = "IP address       HW type     Flags       HW address            Mask     Device\n\
                    192.168.0.1      0x1         0x2         AA:BB:CC:DD:EE:FF     *        ens18\n\
                    192.168.0.9      0x1         0x0         00:00:00:00:00:00     *        ens18\n";
        let arp = parse_arp(text);
        assert_eq!(arp.len(), 1);
        assert_eq!(
            arp[&"192.168.0.1".parse::<Ipv4Addr>().unwrap()],
            "aa:bb:cc:dd:ee:ff"
        );
    }

    #[test]
    fn rtt_parsing() {
        assert_eq!(
            parse_rtt("64 bytes from 1.2.3.4: icmp_seq=1 ttl=64 time=0.42 ms"),
            Some(0.42)
        );
        assert_eq!(parse_rtt("time=12 ms"), Some(12.0));
        assert_eq!(parse_rtt("no time here"), None);
    }

    #[test]
    fn size_guards() {
        let small: Ipv4Net = "192.168.0.0/24".parse().unwrap();
        let big: Ipv4Net = "172.17.0.0/16".parse().unwrap();
        assert_eq!(host_count(&small), 256);
        assert!(host_count(&big) > MAX_AUTO_HOSTS);
        assert!(host_count(&big) <= MAX_EXPLICIT_HOSTS);
        assert!(resolve_subnets(Some("10.0.0.0/8")).is_err());
        assert!(resolve_subnets(Some("not-a-cidr")).is_err());
        assert_eq!(
            resolve_subnets(Some("192.168.0.77/24")).unwrap()[0].to_string(),
            "192.168.0.0/24"
        );
    }
}
