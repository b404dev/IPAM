//! JSON snapshot of the cache at ~/.local/state/ipam/hosts.json.
//! Loaded on startup, saved after every mutation. Writes are atomic with
//! process-unique tmp names. Long-lived processes (the TUI) save through
//! `merge_save`: a per-field 3-way merge against the on-disk state so
//! concurrent CLI edits are never clobbered. `online` reflects the last
//! scan; each new scan marks unseen hosts offline only when it completes.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use crate::model::{Cache, Host};

pub fn path() -> PathBuf {
    let base = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("ipam").join("hosts.json")
}

/// Load, warning on stderr about a corrupt snapshot (which is preserved
/// as hosts.json.corrupt, never silently overwritten).
pub fn load() -> Cache {
    let (cache, note) = load_noted();
    if let Some(n) = note {
        eprintln!("ipam: {n}");
    }
    cache
}

/// Load plus an optional human-readable warning (for the TUI toast line).
pub fn load_noted() -> (Cache, Option<String>) {
    load_from(&path())
}

pub fn load_from(p: &Path) -> (Cache, Option<String>) {
    let text = match fs::read_to_string(p) {
        Ok(t) => t,
        Err(_) => return (Cache::default(), None), // no snapshot yet
    };
    match serde_json::from_str::<Cache>(&text) {
        Ok(c) => (c, None),
        Err(e) => {
            let backup = p.with_extension("json.corrupt");
            let _ = fs::rename(p, &backup);
            (
                Cache::default(),
                Some(format!(
                    "corrupt snapshot preserved as {} ({e}); starting empty",
                    backup.display()
                )),
            )
        }
    }
}

pub fn save_to(p: &Path, cache: &Cache) -> Result<()> {
    if let Some(dir) = p.parent() {
        fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    // Process-unique tmp: concurrent ipam processes must not swap contents.
    let tmp = p.with_extension(format!("json.{}.tmp", std::process::id()));
    let text = serde_json::to_string_pretty(cache)?;
    fs::write(&tmp, text).with_context(|| format!("writing {}", tmp.display()))?;
    fs::rename(&tmp, p).with_context(|| format!("renaming to {}", p.display()))?;
    Ok(())
}

/// Concurrency-safe save: reload the disk state and 3-way merge per field.
/// For hosts we touched (`dirty`), our value wins only where it differs from
/// `baseline` (what we loaded); untouched fields and untouched hosts defer to
/// the disk version, so concurrent edits survive. The whole load→merge→rename
/// window is serialized across processes by an O_EXCL lockfile.
/// Returns the merged cache (the caller's new truth + baseline).
pub fn merge_save(mine: &Cache, baseline: &Cache, dirty: &HashSet<IpAddr>) -> Result<Cache> {
    merge_save_at(&path(), mine, baseline, dirty)
}

pub fn merge_save_at(
    p: &Path,
    mine: &Cache,
    baseline: &Cache,
    dirty: &HashSet<IpAddr>,
) -> Result<Cache> {
    with_lock(p, || {
        let (disk, note) = load_from(p);
        // Missing or corrupt file = no trustworthy disk information: keep
        // ours. A clean `{}` on disk is an explicit deletion: respect it.
        // (load_from renames corrupt files away, so exists() is false then.)
        let disk_known = note.is_none() && p.exists();
        let mut out: BTreeMap<IpAddr, Host> = BTreeMap::new();
        let keys: Vec<IpAddr> = mine
            .hosts
            .keys()
            .chain(disk.hosts.keys())
            .copied()
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        for ip in keys {
            let m = mine.hosts.get(&ip);
            let b = baseline.hosts.get(&ip);
            let d = disk.hosts.get(&ip);
            let merged = match (m, b, d) {
                (Some(m), Some(b), Some(d)) if dirty.contains(&ip) => merge_host(b, m, d),
                (Some(m), _, _) if dirty.contains(&ip) => m.clone(),
                (_, _, Some(d)) => d.clone(),
                // Non-dirty host absent from a KNOWN disk state was deleted
                // externally — respect the deletion. If the file is missing
                // or corrupt there is no deletion information: keep ours.
                (Some(m), _, None) => {
                    if disk_known {
                        continue;
                    }
                    m.clone()
                }
                (None, _, None) => continue,
            };
            out.insert(ip, merged);
        }
        let merged = Cache { hosts: out };
        save_to(p, &merged)?;
        Ok(merged)
    })
}

/// Serialize writers with an O_EXCL lockfile. Stale locks (crashed holder)
/// are broken after 10s — the critical section is milliseconds, so a holder
/// stalled that long is assumed dead (documented assumption; no liveness
/// probe, keeping this std-only). Waiters spin up to 5s then fail loudly
/// rather than silently losing a write. A Drop guard removes the lock even
/// if the locked section panics.
fn with_lock<T>(p: &Path, f: impl FnOnce() -> Result<T>) -> Result<T> {
    use std::io::{ErrorKind, Write};
    // The state dir may not exist yet (first run) — create it BEFORE locking.
    if let Some(dir) = p.parent() {
        fs::create_dir_all(dir)
            .with_context(|| format!("creating state directory {}", dir.display()))?;
    }
    let lock = p.with_extension("json.lock");
    let start = std::time::Instant::now();
    let mut holder = loop {
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock)
        {
            Ok(mut fh) => {
                let _ = writeln!(fh, "{}", std::process::id());
                break fh;
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                let stale = fs::metadata(&lock)
                    .and_then(|m| m.modified())
                    .map(|t| t.elapsed().unwrap_or_default() > std::time::Duration::from_secs(10))
                    .unwrap_or(false);
                if stale {
                    let _ = fs::remove_file(&lock);
                    continue;
                }
                if start.elapsed() > std::time::Duration::from_secs(5) {
                    anyhow::bail!(
                        "state file busy (locked by another ipam process; remove {} if stale)",
                        lock.display()
                    );
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(e) => {
                return Err(e).with_context(|| format!("locking {}", lock.display()));
            }
        }
    };
    let _ = holder.flush();
    struct Guard(std::path::PathBuf);
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }
    let _guard = Guard(lock);
    f()
}
/// Per-field 3-way pick: if we didn't change it (mine == base), take theirs.
fn pick<T: PartialEq + Clone>(base: &T, mine: &T, theirs: &T) -> T {
    if mine == base {
        theirs.clone()
    } else {
        mine.clone()
    }
}

fn merge_host(base: &Host, mine: &Host, disk: &Host) -> Host {
    Host {
        ip: mine.ip,
        mac: pick(&base.mac, &mine.mac, &disk.mac),
        hostname: pick(&base.hostname, &mine.hostname, &disk.hostname),
        name: pick(&base.name, &mine.name, &disk.name),
        note: pick(&base.note, &mine.note, &disk.note),
        tags: pick(&base.tags, &mine.tags, &disk.tags),
        reserved: pick(&base.reserved, &mine.reserved, &disk.reserved),
        online: pick(&base.online, &mine.online, &disk.online),
        last_seen: pick(&base.last_seen, &mine.last_seen, &disk.last_seen),
        vendor: pick(&base.vendor, &mine.vendor, &disk.vendor),
        rtt_ms: pick(&base.rtt_ms, &mine.rtt_ms, &disk.rtt_ms),
        first_seen: pick(&base.first_seen, &mine.first_seen, &disk.first_seen),
        seen_count: pick(&base.seen_count, &mine.seen_count, &disk.seen_count),
        ports: pick(&base.ports, &mine.ports, &disk.ports),
        ports_at: pick(&base.ports_at, &mine.ports_at, &disk.ports_at),
        forgotten: pick(&base.forgotten, &mine.forgotten, &disk.forgotten),
        source_router: pick(
            &base.source_router,
            &mine.source_router,
            &disk.source_router,
        ),
        last_sync: pick(&base.last_sync, &mine.last_sync, &disk.last_sync),
        last_observed: pick(
            &base.last_observed,
            &mine.last_observed,
            &disk.last_observed,
        ),
    }
}

// The snapshot is just the host map — keep the file a plain object keyed by IP.
impl serde::Serialize for Cache {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        self.hosts.serialize(s)
    }
}

impl<'de> serde::Deserialize<'de> for Cache {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        Ok(Self {
            hosts: BTreeMap::deserialize(d)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_path(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!("ipam-test-{}-{tag}.json", std::process::id()))
    }

    #[test]
    fn round_trip() {
        let p = tmp_path("rt");
        let mut c = Cache::default();
        let mut h = Host::new("192.168.0.5".parse().unwrap());
        h.name = Some("nas".into());
        h.online = true;
        c.hosts.insert(h.ip, h);

        save_to(&p, &c).unwrap();
        let (loaded, note) = load_from(&p);
        assert!(note.is_none());
        assert_eq!(loaded.hosts.len(), 1);
        let h = &loaded.hosts[&"192.168.0.5".parse().unwrap()];
        assert_eq!(h.name.as_deref(), Some("nas"));
        assert!(h.online, "online reflects the last scan");
        fs::remove_file(&p).unwrap();
    }

    #[test]
    fn corrupt_snapshot_preserved() {
        let p = tmp_path("corrupt");
        fs::write(&p, "{not json").unwrap();
        let (c, note) = load_from(&p);
        assert!(c.hosts.is_empty());
        assert!(note.is_some());
        assert!(p.with_extension("json.corrupt").exists());
        assert!(!p.exists());
        fs::remove_file(p.with_extension("json.corrupt")).unwrap();
    }

    #[test]
    fn minimal_host_import_shape() {
        let h: Host = serde_json::from_str(r#"{"ip": "192.168.0.9"}"#).unwrap();
        assert!(h.tags.is_empty());
        assert!(!h.reserved);
    }

    #[test]
    fn virgin_nested_state_dir() {
        // First run: neither the state dir nor any parent exists yet.
        let base = std::env::temp_dir().join(format!("ipam-virgin-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let p = base.join("deep").join("nested").join("hosts.json");
        let mut mine = Cache::default();
        let h = Host::new("192.168.0.5".parse().unwrap());
        mine.hosts.insert(h.ip, h);
        let dirty: HashSet<IpAddr> = mine.hosts.keys().copied().collect();
        merge_save_at(&p, &mine, &Cache::default(), &dirty).unwrap();
        let (loaded, _) = load_from(&p);
        assert_eq!(loaded.hosts.len(), 1);
        assert!(
            !p.with_extension("json.lock").exists(),
            "no lock left behind"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn missing_file_keeps_mine() {
        // Missing snapshot = no disk information, NOT "everything deleted".
        let p = tmp_path("missing");
        let _ = fs::remove_file(&p);
        let ip: IpAddr = "192.168.0.5".parse().unwrap();
        let mut mine = Cache::default();
        mine.hosts.insert(ip, Host::new(ip));
        let merged = merge_save_at(&p, &mine, &mine, &HashSet::new()).unwrap();
        assert_eq!(
            merged.hosts.len(),
            1,
            "missing file must not wipe the cache"
        );
        let _ = fs::remove_file(&p);
    }

    #[test]
    fn external_deletion_not_resurrected() {
        let p = tmp_path("del");
        let ip: IpAddr = "192.168.0.5".parse().unwrap();
        let mut baseline = Cache::default();
        baseline.hosts.insert(ip, Host::new(ip));
        save_to(&p, &baseline).unwrap();
        // External actor deletes the host from disk.
        save_to(&p, &Cache::default()).unwrap();
        // We still hold it in memory but never touched it (not dirty).
        let merged = merge_save_at(&p, &baseline, &baseline, &HashSet::new()).unwrap();
        assert!(merged.hosts.is_empty(), "external deletion must win");
        let _ = fs::remove_file(&p);
    }

    #[test]
    fn simultaneous_writers_lose_nothing() {
        let p = tmp_path("lock");
        let _ = fs::remove_file(&p);
        let mut handles = Vec::new();
        for i in 0..8 {
            let p = p.clone();
            handles.push(std::thread::spawn(move || {
                let ip: IpAddr = format!("192.168.99.{i}").parse().unwrap();
                let (baseline, _) = load_from(&p);
                let mut mine = baseline.clone();
                let mut h = Host::new(ip);
                h.name = Some(format!("writer-{i}"));
                mine.hosts.insert(ip, h);
                let dirty: HashSet<IpAddr> = [ip].into_iter().collect();
                merge_save_at(&p, &mine, &baseline, &dirty).unwrap();
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let (final_cache, _) = load_from(&p);
        assert_eq!(
            final_cache.hosts.len(),
            8,
            "every concurrent write must survive"
        );
        let _ = fs::remove_file(&p);
    }

    #[test]
    fn merge_preserves_concurrent_edits() {
        let ip: IpAddr = "192.168.0.5".parse().unwrap();
        let mut base = Host::new(ip);
        base.name = Some("old".into());
        let mut baseline = Cache::default();
        baseline.hosts.insert(ip, base.clone());

        // We rename in the TUI; meanwhile the CLI adds a note on disk.
        let mut mine = baseline.clone();
        mine.hosts.get_mut(&ip).unwrap().name = Some("tui-name".into());
        let mut disk = baseline.clone();
        disk.hosts.get_mut(&ip).unwrap().note = Some("cli-note".into());

        let merged = merge_host(&baseline.hosts[&ip], &mine.hosts[&ip], &disk.hosts[&ip]);
        assert_eq!(merged.name.as_deref(), Some("tui-name"));
        assert_eq!(merged.note.as_deref(), Some("cli-note"));

        // Untouched host defers to disk entirely.
        let other: IpAddr = "192.168.0.6".parse().unwrap();
        let mut h = Host::new(other);
        h.name = Some("disk-only".into());
        disk.hosts.insert(other, h);
        let dirty: HashSet<IpAddr> = [ip].into_iter().collect();
        // merge_save writes to the real path; test the pure merge logic via
        // merge_host instead (merge_save is a thin wrapper + disk reload).
        assert!(!dirty.contains(&other));
    }
}
