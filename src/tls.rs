//! Best-effort hostname from a host's own TLS certificate — the last resort
//! for web appliances (Proxmox, NAS, …) that publish no mDNS/rDNS name.
//!
//! Rootless and dependency-free: a quick TCP connect, then `openssl s_client`
//! piped into `openssl x509` (subprocesses, like the `ping` sweep). Skipped
//! silently when openssl is absent. CONSERVATIVE by design: a cert name is
//! only trusted when the cert also lists the host's own IP in its SAN, and
//! only single-label or `.local` DNS names are accepted — so cloud certs
//! (Blink → …blink.com) and fake certs (k8s ingress.local, no IP SAN) are
//! rejected instead of mislabelling the host.

use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::process::{Command, Stdio};
use std::time::Duration;

/// TLS ports worth probing, most common first. Connect timeout is short so
/// closed/filtered ports cost little; openssl only runs after a TCP connect.
const TLS_PORTS: &[u16] = &[443, 8006, 8443, 5001];
const CONNECT_TIMEOUT: Duration = Duration::from_millis(250);
const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const END: &str = "-----END CERTIFICATE-----";

/// Try the common TLS ports; return the first trustworthy cert hostname.
pub fn hostname(ip: Ipv4Addr) -> Option<String> {
    for &port in TLS_PORTS {
        let addr = SocketAddr::new(IpAddr::V4(ip), port);
        if TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT).is_err() {
            continue;
        }
        if let Some(name) = cert_hostname(ip, port) {
            return Some(name);
        }
    }
    None
}

/// Fetch the server cert on one port and extract a hostname from its SAN.
fn cert_hostname(ip: Ipv4Addr, port: u16) -> Option<String> {
    let out = Command::new("openssl")
        .args(["s_client", "-connect", &format!("{ip}:{port}")])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let pem = extract_pem(&text)?;

    let mut child = Command::new("openssl")
        .args(["x509", "-noout", "-ext", "subjectAltName"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    child.stdin.as_mut()?.write_all(pem.as_bytes()).ok()?;
    drop(child.stdin.take()); // close stdin so x509 reads EOF
    let san = child.wait_with_output().ok()?;
    pick_hostname(&String::from_utf8_lossy(&san.stdout), ip)
}

/// The first PEM certificate block in `openssl s_client` output.
fn extract_pem(out: &str) -> Option<&str> {
    let start = out.find(BEGIN)?;
    let end = out.find(END)? + END.len();
    (end > start).then_some(&out[start..end])
}

/// Pick a hostname from `openssl x509 -ext subjectAltName` output.
/// Requires the host's IP in the SAN; accepts only single-label or `.local`
/// DNS names (never "localhost" or public domains). Shortest wins, then
/// lexicographic, so the choice is deterministic.
fn pick_hostname(san: &str, ip: Ipv4Addr) -> Option<String> {
    let want_ip = ip.to_string();
    let mut has_ip = false;
    let mut dns: Vec<&str> = Vec::new();
    for entry in san.split([',', '\n', '\r']) {
        let e = entry.trim();
        if let Some(v) = e.strip_prefix("IP Address:") {
            if v.trim() == want_ip {
                has_ip = true;
            }
        } else if let Some(v) = e.strip_prefix("DNS:") {
            let v = v.trim().trim_end_matches('.');
            if !v.is_empty() && v != "localhost" {
                dns.push(v);
            }
        }
    }
    if !has_ip {
        return None;
    }
    let shortest = |a: &&str, b: &&str| a.len().cmp(&b.len()).then(a.cmp(b));
    dns.iter()
        .copied()
        .filter(|d| !d.contains('.'))
        .min_by(shortest)
        .or_else(|| {
            dns.iter()
                .copied()
                .filter(|d| d.ends_with(".local"))
                .min_by(shortest)
        })
        .map(|d| d.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip() -> Ipv4Addr {
        "192.168.0.100".parse().unwrap()
    }

    #[test]
    fn proxmox_cert_yields_hostname() {
        let san = "X509v3 Subject Alternative Name: \n    \
                   DNS:proxmox, DNS:proxmox.local, DNS:localhost, \
                   IP Address:192.168.0.100, IP Address:127.0.0.1";
        assert_eq!(pick_hostname(san, ip()).as_deref(), Some("proxmox"));
    }

    #[test]
    fn rejects_cert_without_host_ip() {
        // k8s ingress fake cert: .local name but no IP SAN → not the device.
        let san = "X509v3 Subject Alternative Name: \n    DNS:ingress.local";
        assert_eq!(pick_hostname(san, ip()), None);
        // Blink cloud cert: public domain, no IP SAN.
        let san = "X509v3 Subject Alternative Name: \n    DNS:823087.sm.blink.com";
        assert_eq!(pick_hostname(san, ip()), None);
    }

    #[test]
    fn rejects_public_domain_even_with_ip() {
        let san = "X509v3 Subject Alternative Name: \n    \
                   DNS:device.example.com, IP Address:192.168.0.100";
        assert_eq!(pick_hostname(san, ip()), None);
    }

    #[test]
    fn prefers_single_label_over_local() {
        let san = "X509v3 Subject Alternative Name: \n    \
                   DNS:nas.local, DNS:nas, IP Address:192.168.0.100";
        assert_eq!(pick_hostname(san, ip()).as_deref(), Some("nas"));
    }

    #[test]
    fn local_only_fallback() {
        let san = "X509v3 Subject Alternative Name: \n    \
                   DNS:box.local, IP Address:192.168.0.100";
        assert_eq!(pick_hostname(san, ip()).as_deref(), Some("box.local"));
    }

    #[test]
    fn pem_extraction() {
        let out = "CONNECTED(00000003)\n---\nCertificate chain\n\
                   -----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n---\n";
        assert_eq!(
            extract_pem(out),
            Some("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----")
        );
        assert_eq!(extract_pem("no cert here"), None);
    }
}
