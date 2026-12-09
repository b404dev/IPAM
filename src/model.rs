//! Core data: one `Host` record and an in-memory `Cache` keyed by IP.
//!
//! JSON field names here are a public contract (jq consumers depend on them).
//! Add fields, never rename or remove them.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};

use crate::net;

/// Unix seconds, right now.
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Host {
    pub ip: IpAddr,
    #[serde(default)]
    pub mac: Option<String>,
    #[serde(default)]
    pub hostname: Option<String>,
    /// User-assigned friendly name.
    #[serde(default)]
    pub name: Option<String>,
    /// User-assigned free-form note.
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    /// User-marked as reserved/static.
    #[serde(default)]
    pub reserved: bool,
    #[serde(default)]
    pub online: bool,
    /// Unix seconds of the last successful scan sighting.
    #[serde(default)]
    pub last_seen: Option<u64>,
    // --- additive fields (v0.2) ---
    /// Vendor derived from the MAC OUI.
    #[serde(default)]
    pub vendor: Option<String>,
    /// Ping round-trip in milliseconds from the last scan.
    #[serde(default)]
    pub rtt_ms: Option<f64>,
    /// Unix seconds of the first ever sighting.
    #[serde(default)]
    pub first_seen: Option<u64>,
    /// How many scans have seen this host.
    #[serde(default)]
    pub seen_count: u64,
    /// Open TCP ports from the last port probe.
    #[serde(default)]
    pub ports: Vec<u16>,
    /// Unix seconds of the last port probe.
    #[serde(default)]
    pub ports_at: Option<u64>,
    /// Tombstone: forgotten by the user, hidden everywhere, but annotations
    /// are kept so a rescan restores them. Additive field (v0.2.1).
    #[serde(default)]
    pub forgotten: bool,
    // --- additive fields (v0.2.6, router integration) ---
    /// Router that last provided this host's reservation/observation.
    #[serde(default)]
    pub source_router: Option<String>,
    /// Unix seconds of the last router sync that touched this host.
    #[serde(default)]
    pub last_sync: Option<u64>,
    /// Unix seconds the router last reported this device as connected.
    #[serde(default)]
    pub last_observed: Option<u64>,
}

impl Host {
    pub fn new(ip: IpAddr) -> Self {
        Self {
            ip,
            mac: None,
            hostname: None,
            name: None,
            note: None,
            tags: Vec::new(),
            reserved: false,
            online: false,
            last_seen: None,
            vendor: None,
            rtt_ms: None,
            first_seen: None,
            seen_count: 0,
            ports: Vec::new(),
            ports_at: None,
            forgotten: false,
            source_router: None,
            last_sync: None,
            last_observed: None,
        }
    }

    /// Case-insensitive substring match across everything a human would search.
    pub fn matches(&self, filter: &str) -> bool {
        let f = filter.to_lowercase();
        let hay = [
            self.ip.to_string(),
            self.mac.clone().unwrap_or_default(),
            self.hostname.clone().unwrap_or_default(),
            self.name.clone().unwrap_or_default(),
            self.note.clone().unwrap_or_default(),
            self.vendor.clone().unwrap_or_default(),
            self.tags.join(" "),
        ];
        hay.iter().any(|s| s.to_lowercase().contains(&f))
    }
}

#[derive(Clone, Default)]
pub struct Cache {
    pub hosts: BTreeMap<IpAddr, Host>,
}

impl Cache {
    /// Fold a scan result in, keeping user annotations intact.
    pub fn merge_scan(&mut self, found: Host) {
        let ts = found.last_seen.unwrap_or_else(now);
        let h = self
            .hosts
            .entry(found.ip)
            .or_insert_with(|| Host::new(found.ip));
        if found.mac.is_some() {
            h.vendor = found.mac.as_deref().and_then(net::vendor).map(String::from);
            h.mac = found.mac;
        }
        if found.hostname.is_some() {
            h.hostname = found.hostname;
        }
        h.rtt_ms = found.rtt_ms;
        h.online = found.online;
        if found.online {
            h.last_seen = Some(ts);
            h.seen_count += 1;
            h.first_seen.get_or_insert(ts);
            h.forgotten = false; // rediscovery restores annotations
        }
    }

    /// Fold an imported host in: annotations from the file win, scan data
    /// fills gaps, local sightings are kept if newer. The forgotten flag is
    /// only carried when the file explicitly contains it — old exports and
    /// minimal imports must not resurrect tombstones.
    pub fn merge_import(&mut self, other: Host, carry_forgotten: bool) {
        let h = self
            .hosts
            .entry(other.ip)
            .or_insert_with(|| Host::new(other.ip));
        if other.name.is_some() {
            h.name = other.name;
        }
        if other.note.is_some() {
            h.note = other.note;
        }
        if !other.tags.is_empty() {
            h.tags = other.tags;
        }
        h.reserved = other.reserved;
        if h.mac.is_none() {
            h.mac = other.mac;
            h.vendor = other.vendor;
        }
        if h.hostname.is_none() {
            h.hostname = other.hostname;
        }
        if h.ports.is_empty() && !other.ports.is_empty() {
            h.ports = other.ports;
            h.ports_at = other.ports_at;
        }
        if h.last_seen.unwrap_or(0) < other.last_seen.unwrap_or(0) {
            h.last_seen = other.last_seen;
            h.online = other.online;
        }
        h.first_seen = match (h.first_seen, other.first_seen) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        h.seen_count = h.seen_count.max(other.seen_count);
        if carry_forgotten {
            h.forgotten = other.forgotten;
        }
        // Router provenance: carry a source router if we don't already know
        // one, and keep the newest sync/observation timestamps.
        if h.source_router.is_none() {
            h.source_router = other.source_router;
        }
        h.last_sync = match (h.last_sync, other.last_sync) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        h.last_observed = match (h.last_observed, other.last_observed) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
    }

    /// Hosts matching `filter` (empty = all), optionally online only, sorted by IP.
    /// Forgotten (tombstoned) hosts are hidden.
    pub fn filtered(&self, filter: &str, online_only: bool) -> Vec<&Host> {
        self.hosts
            .values()
            .filter(|h| {
                !h.forgotten
                    && (!online_only || h.online)
                    && (filter.is_empty() || h.matches(filter))
            })
            .collect()
    }

    /// Before a scan: everything in the scanned subnets is presumed offline
    /// until a `Found` event proves otherwise.
    pub fn mark_subnets_offline(&mut self, nets: &[Ipv4Net]) {
        for h in self.hosts.values_mut() {
            if let IpAddr::V4(v4) = h.ip {
                if nets.iter().any(|n| n.contains(&v4)) {
                    h.online = false;
                }
            }
        }
    }

    /// First unallocated address across the subnets: not in the cache at all
    /// (forgotten tombstones don't count). Known-but-offline hosts still count
    /// as allocated (their IP is taken).
    pub fn next_free(&self, nets: &[Ipv4Net]) -> Option<IpAddr> {
        for net in nets {
            for ip in net.hosts() {
                let addr = IpAddr::V4(ip);
                match self.hosts.get(&addr) {
                    None => return Some(addr),
                    Some(h) if h.forgotten => return Some(addr),
                    _ => {}
                }
            }
        }
        None
    }

    /// Per-subnet utilization for `ipam stats`.
    pub fn stats(&self, nets: &[Ipv4Net]) -> Vec<SubnetStats> {
        nets.iter()
            .map(|net| {
                let mut s = SubnetStats {
                    net: *net,
                    usable: net.hosts().count() as u64,
                    known: 0,
                    online: 0,
                    reserved: 0,
                    free: 0,
                    used_pct: 0,
                };
                for h in self.hosts.values() {
                    if h.forgotten {
                        continue;
                    }
                    if let IpAddr::V4(v4) = h.ip {
                        if net.contains(&v4) {
                            s.known += 1;
                            s.online += u64::from(h.online);
                            s.reserved += u64::from(h.reserved);
                        }
                    }
                }
                s.free = s.usable.saturating_sub(s.known);
                s.used_pct = (s.known * 100).checked_div(s.usable).unwrap_or(0);
                s
            })
            .collect()
    }
}

#[derive(Clone, Copy, Debug, Serialize)]
pub struct SubnetStats {
    pub net: Ipv4Net,
    pub usable: u64,
    pub known: u64,
    pub online: u64,
    pub reserved: u64,
    pub free: u64,
    pub used_pct: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn merge_keeps_annotations_and_tracks_history() {
        let mut c = Cache::default();
        let mut h = Host::new(ip("192.168.0.5"));
        h.name = Some("nas".into());
        h.tags = vec!["infra".into()];
        h.reserved = true;
        c.hosts.insert(h.ip, h);

        let mut found = Host::new(ip("192.168.0.5"));
        found.mac = Some("00:11:32:aa:bb:cc".into());
        found.online = true;
        found.last_seen = Some(42);
        found.rtt_ms = Some(0.5);
        c.merge_scan(found.clone());
        c.merge_scan(found);

        let h = &c.hosts[&ip("192.168.0.5")];
        assert_eq!(h.name.as_deref(), Some("nas"));
        assert_eq!(h.tags, vec!["infra"]);
        assert!(h.reserved && h.online);
        assert_eq!(h.vendor.as_deref(), Some("Synology"));
        assert_eq!(h.seen_count, 2);
        assert_eq!(h.first_seen, Some(42));
        assert_eq!(h.rtt_ms, Some(0.5));
    }

    #[test]
    fn filter_matches_every_field() {
        let mut h = Host::new(ip("192.168.0.5"));
        h.name = Some("NAS".into());
        assert!(h.matches("nas"));
        assert!(h.matches("0.5"));
        assert!(!h.matches("printer"));
        h.tags = vec!["rack2".into()];
        assert!(h.matches("RACK"));
        h.vendor = Some("Synology".into());
        assert!(h.matches("syno"));
    }

    #[test]
    fn next_free_skips_known_hosts() {
        let net: Ipv4Net = "192.168.0.0/29".parse().unwrap(); // usable .1-.6
        let mut c = Cache::default();
        assert_eq!(c.next_free(&[net]), Some(ip("192.168.0.1")));
        c.hosts
            .insert(ip("192.168.0.1"), Host::new(ip("192.168.0.1")));
        let mut offline = Host::new(ip("192.168.0.2"));
        offline.online = false;
        c.hosts.insert(offline.ip, offline);
        assert_eq!(c.next_free(&[net]), Some(ip("192.168.0.3")));
    }

    #[test]
    fn import_merges_annotations() {
        let mut c = Cache::default();
        let mut local = Host::new(ip("192.168.0.5"));
        local.last_seen = Some(100);
        local.online = true;
        c.hosts.insert(local.ip, local);

        let mut imported = Host::new(ip("192.168.0.5"));
        imported.name = Some("from-file".into());
        imported.last_seen = Some(50);
        imported.ports = vec![22, 80];
        c.merge_import(imported, true);

        let h = &c.hosts[&ip("192.168.0.5")];
        assert_eq!(h.name.as_deref(), Some("from-file"));
        assert_eq!(h.last_seen, Some(100), "newer local sighting wins");
        assert!(h.online);
        assert_eq!(h.ports, vec![22, 80]);
        assert!(!h.forgotten, "import carries the forgotten flag");
    }

    #[test]
    fn import_without_flag_keeps_tombstone() {
        let mut c = Cache::default();
        let mut h = Host::new(ip("192.168.0.5"));
        h.forgotten = true;
        h.name = Some("kept".into());
        c.hosts.insert(h.ip, h);
        // Minimal import (no forgotten field) must not resurrect.
        let minimal: Host = serde_json::from_str(r#"{"ip": "192.168.0.5"}"#).unwrap();
        c.merge_import(minimal, false);
        assert!(c.hosts[&ip("192.168.0.5")].forgotten);
    }

    #[test]
    fn stats_counts() {
        let net: Ipv4Net = "192.168.0.0/29".parse().unwrap();
        let mut c = Cache::default();
        let mut h = Host::new(ip("192.168.0.1"));
        h.online = true;
        h.reserved = true;
        c.hosts.insert(h.ip, h);
        let s = &c.stats(&[net])[0];
        assert_eq!(s.usable, 6);
        assert_eq!(s.known, 1);
        assert_eq!(s.online, 1);
        assert_eq!(s.reserved, 1);
        assert_eq!(s.free, 5);
    }

    #[test]
    fn forget_tombstone_restores_on_rediscovery() {
        let mut c = Cache::default();
        let mut h = Host::new(ip("192.168.0.5"));
        h.name = Some("nas".into());
        h.reserved = true;
        c.hosts.insert(h.ip, h);

        // forget = tombstone, annotations kept
        c.hosts.get_mut(&ip("192.168.0.5")).unwrap().forgotten = true;
        assert!(c.filtered("", false).is_empty());
        let net: Ipv4Net = "192.168.0.0/29".parse().unwrap();
        assert_eq!(c.next_free(&[net]), Some(ip("192.168.0.1")));

        // rescan restores it with annotations intact
        let mut found = Host::new(ip("192.168.0.5"));
        found.online = true;
        found.last_seen = Some(99);
        c.merge_scan(found);
        let h = &c.hosts[&ip("192.168.0.5")];
        assert!(!h.forgotten);
        assert_eq!(h.name.as_deref(), Some("nas"));
        assert!(h.reserved);
        assert_eq!(c.filtered("", false).len(), 1);
    }
}
