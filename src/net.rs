//! Small network utilities, all std: OUI vendor lookup (curated offline
//! table), rootless TCP port probing, ping stats, TCP connect/banner checks,
//! and Wake-on-LAN magic packets.

use std::io::{self, Read};
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};

/// Curated OUI prefixes for vendors common in homelabs. Offline, no downloads.
/// Prefix = first 3 octets, uppercase hex, no separators.
const OUI: &[(&str, &str)] = &[
    // virtualization / SBCs
    ("BC2411", "Proxmox"),
    ("525400", "QEMU/KVM"),
    ("000569", "VMware"),
    ("000C29", "VMware"),
    ("001C14", "VMware"),
    ("005056", "VMware"),
    ("080027", "VirtualBox"),
    ("00163E", "Xen"),
    ("00155D", "Hyper-V"),
    ("B827EB", "Raspberry Pi"),
    ("DCA632", "Raspberry Pi"),
    ("E45F01", "Raspberry Pi"),
    ("D83ADD", "Raspberry Pi"),
    ("2CCF67", "Raspberry Pi"),
    ("001E06", "Hardkernel"),
    ("00044B", "NVIDIA"),
    // servers / PCs
    ("001B21", "Intel"),
    ("001E67", "Intel"),
    ("3CF862", "Intel"),
    ("A44CC8", "Intel"),
    ("6805CA", "Intel"),
    ("0024D7", "Intel"),
    ("001422", "Dell"),
    ("0026B9", "Dell"),
    ("180373", "Dell"),
    ("F8BC12", "Dell"),
    ("24B6FD", "Dell"),
    ("34E6D7", "Dell"),
    ("44A842", "Dell"),
    ("509A4C", "Dell"),
    ("B083FE", "Dell"),
    ("0001E6", "HP"),
    ("0001E7", "HP"),
    ("080009", "HP"),
    ("00306E", "HP"),
    ("0060B0", "HP"),
    ("3C4A92", "HP"),
    ("78E7D1", "HP"),
    ("3CD92B", "HP"),
    ("9457A5", "HPE"),
    ("98F2B3", "HPE"),
    ("D4C9EF", "HPE"),
    ("F4CE46", "HPE"),
    ("002590", "Supermicro"),
    ("0CC47A", "Supermicro"),
    ("AC1F6B", "Supermicro"),
    ("28D244", "Lenovo"),
    ("507B9D", "Lenovo"),
    ("68F728", "Lenovo"),
    ("70F1A1", "Lenovo"),
    ("8C1645", "Lenovo"),
    ("C85B76", "Lenovo"),
    ("E82A44", "Lenovo"),
    ("F0DEF1", "Lenovo"),
    ("8C89A5", "MSI"),
    ("1C1B0D", "Gigabyte"),
    ("408D5C", "Gigabyte"),
    ("50E549", "Gigabyte"),
    ("74D435", "Gigabyte"),
    ("94DE80", "Gigabyte"),
    ("B42E99", "Gigabyte"),
    ("FC3497", "Gigabyte"),
    ("00E04C", "Realtek"),
    ("6C4B90", "LiteON"),
    // phones / consumer
    ("001CB3", "Apple"),
    ("3C0754", "Apple"),
    ("A483E7", "Apple"),
    ("F01898", "Apple"),
    ("149877", "Apple"),
    ("6C4008", "Apple"),
    ("8866A5", "Apple"),
    ("ACBC32", "Apple"),
    ("F45C89", "Apple"),
    ("002500", "Apple"),
    ("7CD1C3", "Apple"),
    ("DCA904", "Apple"),
    ("48D705", "Apple"),
    ("04F7E4", "Apple"),
    ("34363B", "Apple"),
    ("C869CD", "Apple"),
    ("0016CB", "Apple"),
    ("001FF3", "Apple"),
    ("002312", "Apple"),
    ("0026BB", "Apple"),
    ("E80688", "Apple"),
    ("CC08E0", "Apple"),
    ("58B035", "Apple"),
    ("F0B479", "Apple"),
    ("A886DD", "Apple"),
    ("002119", "Samsung"),
    ("5C0A5B", "Samsung"),
    ("8425DB", "Samsung"),
    ("A8F274", "Samsung"),
    ("00166B", "Samsung"),
    ("001D25", "Samsung"),
    ("380195", "Samsung"),
    ("5001BB", "Samsung"),
    ("001A11", "Google"),
    ("3C5AB4", "Google"),
    ("546009", "Google"),
    ("94EB2C", "Google"),
    ("F4F5D8", "Google"),
    ("A47733", "Google"),
    ("20DFB9", "Google"),
    ("48D6D5", "Google"),
    ("40B4CD", "Amazon"),
    ("44650D", "Amazon"),
    ("6854FD", "Amazon"),
    ("74C246", "Amazon"),
    ("A002DC", "Amazon"),
    ("F0272D", "Amazon"),
    ("0C47C9", "Amazon"),
    ("34D270", "Amazon"),
    ("AC63BE", "Amazon"),
    ("6837E9", "Amazon"),
    ("6813F3", "Amazon"),
    ("90395F", "Amazon"),
    ("000D3A", "Microsoft"),
    ("00125A", "Microsoft"),
    ("6045BD", "Microsoft"),
    ("7C1E52", "Microsoft"),
    ("FC0FE6", "Sony"),
    ("30F9ED", "Sony"),
    ("78843C", "Sony"),
    ("045D4B", "Sony"),
    ("001E75", "LG"),
    ("0026E2", "LG"),
    ("10683F", "LG"),
    ("2021A5", "LG"),
    ("344DF7", "LG"),
    ("64995D", "LG"),
    ("A823FE", "LG"),
    ("002709", "Nintendo"),
    ("2C10C1", "Nintendo"),
    ("34AF2C", "Nintendo"),
    ("40D28A", "Nintendo"),
    ("58BDA3", "Nintendo"),
    ("78A2A0", "Nintendo"),
    ("8CCDE8", "Nintendo"),
    ("98B6E9", "Nintendo"),
    ("A4C0E1", "Nintendo"),
    ("B8AE6E", "Nintendo"),
    ("CCFB65", "Nintendo"),
    ("D86BF7", "Nintendo"),
    ("E00C7F", "Nintendo"),
    ("E84ECE", "Nintendo"),
    ("C84805", "Nintendo"),
    ("009EC8", "Xiaomi"),
    ("185936", "Xiaomi"),
    ("34CE00", "Xiaomi"),
    ("640980", "Xiaomi"),
    ("742344", "Xiaomi"),
    ("7C1DD9", "Xiaomi"),
    ("98FAE3", "Xiaomi"),
    ("F8A45F", "Xiaomi"),
    ("286C07", "Xiaomi"),
    ("64B473", "Xiaomi"),
    ("F0B429", "Xiaomi"),
    ("0C1DAF", "Xiaomi"),
    ("14F65A", "Xiaomi"),
    ("508F50", "Xiaomi"),
    ("001E10", "Huawei"),
    ("00259E", "Huawei"),
    ("00E0FC", "Huawei"),
    ("2008ED", "Huawei"),
    ("70723C", "Huawei"),
    ("E0247F", "Huawei"),
    ("344B50", "ZTE"),
    // IoT
    ("240AC4", "Espressif"),
    ("246F28", "Espressif"),
    ("30AEA4", "Espressif"),
    ("84F3EB", "Espressif"),
    ("A4CF12", "Espressif"),
    ("ECFABC", "Espressif"),
    ("2CF432", "Espressif"),
    ("7C9EBD", "Espressif"),
    ("807D3A", "Espressif"),
    ("CC50E3", "Espressif"),
    ("A020A6", "Espressif"),
    ("001788", "Philips Hue"),
    ("000E58", "Sonos"),
    ("5CAAFD", "Sonos"),
    ("7828CA", "Sonos"),
    ("B8E937", "Sonos"),
    // NAS
    ("001132", "Synology"),
    ("00089B", "QNAP"),
    ("245EBE", "QNAP"),
    // network gear
    ("001D0F", "TP-Link"),
    ("0023CD", "TP-Link"),
    ("14CC20", "TP-Link"),
    ("50C7BF", "TP-Link"),
    ("60E327", "TP-Link"),
    ("90F652", "TP-Link"),
    ("B0BE76", "TP-Link"),
    ("C025E9", "TP-Link"),
    ("E8DE27", "TP-Link"),
    ("F4F26D", "TP-Link"),
    ("30B5C2", "TP-Link"),
    ("54E6FC", "TP-Link"),
    ("98DAC4", "TP-Link"),
    ("C46E1F", "TP-Link"),
    ("C83A35", "Tenda"),
    ("00156D", "Ubiquiti"),
    ("002722", "Ubiquiti"),
    ("0418D6", "Ubiquiti"),
    ("24A43C", "Ubiquiti"),
    ("44D9E7", "Ubiquiti"),
    ("687251", "Ubiquiti"),
    ("788A20", "Ubiquiti"),
    ("802AA8", "Ubiquiti"),
    ("B4FBE4", "Ubiquiti"),
    ("DC9FDB", "Ubiquiti"),
    ("F09FC2", "Ubiquiti"),
    ("7483C2", "Ubiquiti"),
    ("245A4C", "Ubiquiti"),
    ("E063DA", "Ubiquiti"),
    ("70A741", "Ubiquiti"),
    ("FCECDA", "Ubiquiti"),
    ("942A6F", "Ubiquiti"),
    ("18E829", "Ubiquiti"),
    ("68D79A", "Ubiquiti"),
    ("000C42", "MikroTik"),
    ("085531", "MikroTik"),
    ("18FD74", "MikroTik"),
    ("488F5A", "MikroTik"),
    ("64D154", "MikroTik"),
    ("6C3B6B", "MikroTik"),
    ("744D28", "MikroTik"),
    ("B869F4", "MikroTik"),
    ("C4AD34", "MikroTik"),
    ("CC2DE0", "MikroTik"),
    ("D4CA6D", "MikroTik"),
    ("E48D8C", "MikroTik"),
    ("4C5E0C", "MikroTik"),
    ("789A18", "MikroTik"),
    ("00095B", "Netgear"),
    ("000FB5", "Netgear"),
    ("00146C", "Netgear"),
    ("00184D", "Netgear"),
    ("001B2F", "Netgear"),
    ("001E2A", "Netgear"),
    ("001F33", "Netgear"),
    ("00223F", "Netgear"),
    ("0024B2", "Netgear"),
    ("0026F2", "Netgear"),
    ("04A151", "Netgear"),
    ("08BD43", "Netgear"),
    ("100D7F", "Netgear"),
    ("204E7F", "Netgear"),
    ("28C68E", "Netgear"),
    ("2CB05D", "Netgear"),
    ("30469A", "Netgear"),
    ("4494FC", "Netgear"),
    ("6CB0CE", "Netgear"),
    ("841B5E", "Netgear"),
    ("9CD36D", "Netgear"),
    ("A00460", "Netgear"),
    ("A021B7", "Netgear"),
    ("A42B8C", "Netgear"),
    ("B03956", "Netgear"),
    ("C03F0E", "Netgear"),
    ("C40415", "Netgear"),
    ("C43DC7", "Netgear"),
    ("E0469A", "Netgear"),
    ("E091F5", "Netgear"),
    ("E4F4C6", "Netgear"),
    ("E8FCAF", "Netgear"),
    ("002618", "Asus"),
    ("049226", "Asus"),
    ("08606E", "Asus"),
    ("10BF48", "Asus"),
    ("14DAE9", "Asus"),
    ("1C872C", "Asus"),
    ("20CF30", "Asus"),
    ("2C56DC", "Asus"),
    ("305A3A", "Asus"),
    ("38D547", "Asus"),
    ("40167E", "Asus"),
    ("485B39", "Asus"),
    ("50465D", "Asus"),
    ("5404A6", "Asus"),
    ("6045CB", "Asus"),
    ("704D74", "Asus"),
    ("74D02B", "Asus"),
    ("88D7F6", "Asus"),
    ("90E6BA", "Asus"),
    ("AC220B", "Asus"),
    ("B06EBF", "Asus"),
    ("C86000", "Asus"),
    ("D017C2", "Asus"),
    ("D850E6", "Asus"),
    ("E03F49", "Asus"),
    ("F07959", "Asus"),
    ("F46D04", "Asus"),
    ("00055D", "D-Link"),
    ("000D88", "D-Link"),
    ("001195", "D-Link"),
    ("0015E9", "D-Link"),
    ("00179A", "D-Link"),
    ("00195B", "D-Link"),
    ("001B11", "D-Link"),
    ("001CF0", "D-Link"),
    ("001E58", "D-Link"),
    ("002191", "D-Link"),
    ("0022B0", "D-Link"),
    ("002401", "D-Link"),
    ("00265A", "D-Link"),
    ("14D64D", "D-Link"),
    ("1C7EE5", "D-Link"),
    ("28107B", "D-Link"),
    ("340804", "D-Link"),
    ("84C9B2", "D-Link"),
    ("9094E4", "D-Link"),
    ("B8A386", "D-Link"),
    ("C8BE19", "D-Link"),
    ("F07D68", "D-Link"),
    ("001349", "Zyxel"),
    ("0019CB", "Zyxel"),
    ("0023F8", "Zyxel"),
    ("28285D", "Zyxel"),
    ("404A03", "Zyxel"),
    ("5067F0", "Zyxel"),
    ("5CF4AB", "Zyxel"),
    ("90EF68", "Zyxel"),
    ("B0B2DC", "Zyxel"),
    ("C86C87", "Zyxel"),
    ("CC5D4E", "Zyxel"),
    ("EC43F6", "Zyxel"),
    ("00000C", "Cisco"),
    ("001D7E", "Linksys"),
    ("00226B", "Linksys"),
    ("20AA4B", "Linksys"),
    ("586D8F", "Linksys"),
    ("687F74", "Linksys"),
    ("0024FE", "AVM"),
    ("0896D7", "AVM"),
    ("5C4979", "AVM"),
    ("BC0543", "AVM"),
    ("C80E14", "AVM"),
    ("E0286D", "AVM"),
    ("000740", "Buffalo"),
    ("0024A5", "Buffalo"),
    ("4CE676", "Buffalo"),
    ("74DA38", "Edimax"),
    ("88DC96", "EnGenius"),
    ("0014D1", "TRENDnet"),
    ("0002C9", "Mellanox"),
    ("7CFE90", "Mellanox"),
    ("E41D2D", "Mellanox"),
    ("0C42A1", "Mellanox"),
    ("00090F", "Fortinet"),
    ("704CA5", "Fortinet"),
    ("906CAC", "Fortinet"),
    ("2C6BF5", "Juniper"),
    ("40B4F0", "Juniper"),
    ("44F477", "Juniper"),
    ("88E0F3", "Juniper"),
    ("001C73", "Arista"),
    ("000B86", "Aruba"),
    ("00246C", "Aruba"),
    ("04BD88", "Aruba"),
    ("186472", "Aruba"),
    ("24DEC6", "Aruba"),
    ("6CF37F", "Aruba"),
    ("84D47E", "Aruba"),
    ("9C1C12", "Aruba"),
    ("ACA31E", "Aruba"),
    ("D8C7C8", "Aruba"),
    ("F05C19", "Aruba"),
    // cameras
    ("1868CB", "Hikvision"),
    ("4419B6", "Hikvision"),
    ("C056E3", "Hikvision"),
    ("C42F90", "Hikvision"),
    ("3CEF8C", "Dahua"),
    ("E0508B", "Dahua"),
    ("00408C", "Axis"),
    ("0002D1", "Vivotek"),
    ("00626E", "Foscam"),
];

/// Vendor for a MAC address, from the curated OUI table.
pub fn vendor(mac: &str) -> Option<&'static str> {
    let clean: String = mac.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if clean.len() < 6 {
        return None;
    }
    let prefix = clean[..6].to_uppercase();
    OUI.iter().find(|(p, _)| *p == prefix).map(|(_, v)| *v)
}

/// Human label for well-known ports (homelab flavored).
pub fn port_name(port: u16) -> Option<&'static str> {
    Some(match port {
        21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 => "smtp",
        53 => "dns",
        80 => "http",
        110 => "pop3",
        139 => "netbios",
        143 => "imap",
        443 => "https",
        445 => "smb",
        548 => "afp",
        554 => "rtsp",
        631 => "ipp",
        873 => "rsync",
        993 => "imaps",
        995 => "pop3s",
        1883 => "mqtt",
        2049 => "nfs",
        3000 => "grafana",
        3306 => "mysql",
        3389 => "rdp",
        5000 => "synology",
        5432 => "postgres",
        5900 => "vnc",
        6379 => "redis",
        8006 => "proxmox",
        9000 => "portainer",
        9090 => "prometheus",
        9100 => "node-exporter",
        10000 => "webmin",
        32400 => "plex",
        _ => return None,
    })
}

/// Rootless TCP connect probe. Returns open ports, sorted.
pub fn scan_ports(ip: IpAddr, ports: &[u16], timeout: Duration) -> Vec<u16> {
    const WORKERS: usize = 16;
    let (job_tx, job_rx) = mpsc::channel::<u16>();
    let job_rx = Arc::new(Mutex::new(job_rx));
    let open: Arc<Mutex<Vec<u16>>> = Arc::new(Mutex::new(Vec::new()));
    let mut handles = Vec::new();
    for _ in 0..WORKERS.min(ports.len().max(1)) {
        let rx = Arc::clone(&job_rx);
        let open = Arc::clone(&open);
        handles.push(thread::spawn(move || loop {
            let job = rx.lock().unwrap().recv();
            let Ok(port) = job else { break };
            let addr = SocketAddr::new(ip, port);
            if TcpStream::connect_timeout(&addr, timeout).is_ok() {
                open.lock().unwrap().push(port);
            }
        }));
    }
    for p in ports {
        let _ = job_tx.send(*p);
    }
    drop(job_tx);
    for h in handles {
        let _ = h.join();
    }
    let mut out = open.lock().unwrap().clone();
    out.sort_unstable();
    out.dedup();
    out
}

/// Parse a MAC into 6 bytes. Accepts aa:bb:.., aa-bb-.., or aabbccddeeff.
pub fn mac_bytes(mac: &str) -> Option<[u8; 6]> {
    let clean: String = mac.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if clean.len() != 12 {
        return None;
    }
    let mut out = [0u8; 6];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// Result of a multi-packet ping.
#[derive(Clone, Copy, Debug)]
pub struct PingStats {
    pub sent: u32,
    pub received: u32,
    /// Average round-trip in milliseconds from the ping summary.
    pub avg_ms: Option<f64>,
}

/// Ping `ip` `count` times (rootless subprocess). None means ping could not
/// be executed at all (missing binary/spawn failure), so callers can tell
/// "tool broken" apart from "host did not answer".
pub fn ping(ip: IpAddr, count: u8) -> Option<PingStats> {
    let count = count.max(1) as u32;
    let mut cmd = Command::new("ping");
    if ip.is_ipv6() {
        cmd.arg("-6");
    }
    let out = cmd
        .args(["-c", &count.to_string(), "-W", "1", &ip.to_string()])
        .stderr(Stdio::null())
        .output()
        .ok()?;
    Some(parse_ping(&String::from_utf8_lossy(&out.stdout), count))
}

/// One TCP connect attempt: Ok(elapsed) when open, Err with the OS reason.
pub fn tcp_probe(ip: IpAddr, port: u16, timeout: Duration) -> io::Result<Duration> {
    let start = Instant::now();
    TcpStream::connect_timeout(&SocketAddr::new(ip, port), timeout)?;
    Ok(start.elapsed())
}

/// TCP-connect and read one passive service banner (up to ~240 bytes).
/// Empty string = connected but silent; Err = connect/read failure.
pub fn tcp_banner(ip: IpAddr, port: u16, timeout: Duration) -> io::Result<String> {
    let mut stream = TcpStream::connect_timeout(&SocketAddr::new(ip, port), timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    let mut buf = [0u8; 512];
    match stream.read(&mut buf) {
        Ok(n) => Ok(sanitize_banner(&buf[..n])),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) =>
        {
            Ok(String::new())
        }
        Err(e) => Err(e),
    }
}

fn parse_ping(text: &str, sent: u32) -> PingStats {
    let avg_ms = rtt_summary(text).or_else(|| {
        let times: Vec<f64> = text
            .match_indices("time=")
            .filter_map(|(i, _)| {
                let rest = &text[i + 5..];
                let end = rest
                    .find(|c: char| !c.is_ascii_digit() && c != '.')
                    .unwrap_or(rest.len());
                rest[..end].parse().ok()
            })
            .collect();
        (!times.is_empty()).then(|| times.iter().sum::<f64>() / times.len() as f64)
    });
    let received = loss_pct(text)
        .map(|loss| sent.saturating_sub((sent as f64 * loss / 100.0).round() as u32))
        .unwrap_or_else(|| text.match_indices("time=").count() as u32)
        .min(sent);
    PingStats {
        sent,
        received,
        avg_ms,
    }
}

/// "rtt min/avg/max/mdev = 1.1/1.2/1.3/0.1 ms" / BusyBox "round-trip …".
fn rtt_summary(text: &str) -> Option<f64> {
    let rest = &text[text.find("min/avg/max")?..];
    let rest = &rest[rest.find('=')? + 1..];
    rest.split_whitespace()
        .next()?
        .split('/')
        .nth(1)?
        .parse()
        .ok()
}

/// "0% packet loss" → 0.0. Works for iputils and BusyBox wording.
fn loss_pct(text: &str) -> Option<f64> {
    let before = &text[..text.find("packet loss")?];
    before
        .split_whitespace()
        .last()?
        .trim_end_matches('%')
        .parse()
        .ok()
}

/// One printable line; non-printable telnet/IAC bytes become dots.
fn sanitize_banner(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut dots = 0;
    for &b in bytes.iter().take(240) {
        let c = if (0x20..0x7f).contains(&b) {
            b as char
        } else {
            '.'
        };
        if c == '.' {
            dots += 1;
            if dots > 2 {
                continue;
            }
        } else {
            dots = 0;
        }
        out.push(c);
    }
    out.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .trim_matches(|c: char| c == '.' || c == ' ')
        .to_string()
}

/// Send a Wake-on-LAN magic packet (broadcast UDP :9 and :7).
pub fn wake(mac: &str) -> Result<()> {
    let bytes = mac_bytes(mac).with_context(|| format!("invalid MAC '{mac}'"))?;
    let mut packet = vec![0xffu8; 6];
    for _ in 0..16 {
        packet.extend_from_slice(&bytes);
    }
    let sock = UdpSocket::bind("0.0.0.0:0").context("binding UDP socket")?;
    sock.set_broadcast(true).context("enabling broadcast")?;
    let mut sent = false;
    for port in [9u16, 7] {
        if sock
            .send_to(&packet, SocketAddr::from(([255, 255, 255, 255], port)))
            .is_ok()
        {
            sent = true;
        }
    }
    if !sent {
        bail!("could not send magic packet");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vendor_lookup() {
        assert_eq!(vendor("bc:24:11:00:00:01"), Some("Proxmox"));
        assert_eq!(vendor("B8-27-EB-12-34-56"), Some("Raspberry Pi"));
        assert_eq!(vendor("b827eb123456"), Some("Raspberry Pi"));
        assert_eq!(vendor("c8:48:05:00:00:01"), Some("Nintendo"));
        assert_eq!(vendor("68:13:f3:00:00:01"), Some("Amazon"));
        assert_eq!(vendor("90:39:5f:00:00:01"), Some("Amazon"));
        assert_eq!(vendor("6c:4b:90:00:00:01"), Some("LiteON"));
        assert_eq!(vendor("zz:zz"), None);
        assert_eq!(vendor("01:02:03:04:05:06"), None);
    }

    #[test]
    fn mac_parsing() {
        assert_eq!(
            mac_bytes("aa:bb:cc:dd:ee:ff"),
            Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff])
        );
        assert_eq!(
            mac_bytes("aabbccddeeff"),
            Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff])
        );
        assert_eq!(mac_bytes("nope"), None);
    }

    #[test]
    fn port_names() {
        assert_eq!(port_name(8006), Some("proxmox"));
        assert_eq!(port_name(22), Some("ssh"));
        assert_eq!(port_name(12345), None);
    }

    #[test]
    fn ping_output_parsing() {
        let iputils = "3 packets transmitted, 3 received, 0% packet loss, time 2002ms\n\
                       rtt min/avg/max/mdev = 1.100/1.200/1.300/0.100 ms";
        let s = parse_ping(iputils, 3);
        assert_eq!((s.sent, s.received), (3, 3));
        assert!((s.avg_ms.unwrap() - 1.2).abs() < f64::EPSILON);

        let loss = "3 packets transmitted, 0 received, 100% packet loss, time 2002ms";
        let s = parse_ping(loss, 3);
        assert_eq!(s.received, 0);
        assert_eq!(s.avg_ms, None);

        let busybox = "3 packets transmitted, 3 packets received, 0% packet loss\n\
                       round-trip min/avg/max = 0.400/0.500/0.600 ms";
        let s = parse_ping(busybox, 3);
        assert_eq!(s.received, 3);
        assert!((s.avg_ms.unwrap() - 0.5).abs() < f64::EPSILON);

        // No summary line: fall back to the per-packet time= values.
        let one = "64 bytes from 1.2.3.4: icmp_seq=1 ttl=64 time=0.42 ms\n\
                   1 packets transmitted, 1 received, 0% packet loss, time 0ms";
        let s = parse_ping(one, 1);
        assert_eq!(s.received, 1);
        assert!((s.avg_ms.unwrap() - 0.42).abs() < f64::EPSILON);
    }

    #[test]
    fn tcp_banner_reads_greeting() {
        use std::io::Write;
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let _ = s.write_all(b"220 test-ready\r\n");
        });
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let banner = tcp_banner(ip, port, Duration::from_millis(500)).unwrap();
        assert_eq!(banner, "220 test-ready");
        handle.join().unwrap();
    }

    #[test]
    fn banner_sanitizing() {
        assert_eq!(sanitize_banner(b"SSH-2.0-OpenSSH\r\n"), "SSH-2.0-OpenSSH");
        assert!(sanitize_banner(b"\xff\xfd\x01hello").ends_with("hello"));
    }
}
