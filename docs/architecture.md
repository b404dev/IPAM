# Architecture

ipam is deliberately small. This page maps the modules, walks the scan
pipeline, and explains the one piece of non-trivial machinery — merge-safe
persistence.

## Design principles

1. **KISS is the prime directive.** Flat modules, no nesting, no trait
   abstractions unless two callers exist.
2. **No async runtime.** std threads + `mpsc` channels only. Blocking where
   blocking is fine, threaded where it isn't.
3. **No new dependency without a one-line justification.** Prefer std; the
   current toolkit is lean and deliberate.
4. **Rootless by design.** Subprocesses (`ping`, `openssl`), kernel tables
   (`/proc/net/arp`), TCP connects, and UDP broadcast/multicast. No raw
   sockets, no sudo, no nmap.
5. **Every user action gives visible feedback** — a toast line in the TUI,
   output in the CLI. No silent failures.
6. **A stable JSON contract.** Add fields, never rename or remove them.

## Module map

| File | Responsibility |
|---|---|
| `src/main.rs` | Entry + CLI command handlers; exit codes `0` ok / `1` error / `2` usage |
| `src/cli.rs` | clap derive definitions only — no logic |
| `src/clip.rs` | OSC 52 copy-to-clipboard (write-only, hand-rolled base64, no deps) |
| `src/model.rs` | `Host` + `Cache`; filter/merge/import, `next_free`, `stats` |
| `src/store.rs` | JSON snapshot at `~/.local/state/ipam/hosts.json`, atomic write + lockfile + 3-way merge |
| `src/scan.rs` | Subnet detection, 64-worker ping sweep, `/proc/net/arp` harvest, hostname orchestration; streams `ScanEvent` over `mpsc` |
| `src/mdns.rs` | Best-effort two-phase mDNS harvest (QU unicast from ephemeral ports); A-record IP→hostname map |
| `src/dns.rs` | Unicast PTR fallback for LAN names: gateway first, then resolv.conf servers |
| `src/tls.rs` | Hostname from a host's TLS cert SAN via `openssl` subprocess; conservative (requires IP in SAN, single-label/`.local` only) |
| `src/net.rs` | Curated OUI vendor table, 16-worker TCP probe, ping stats, TCP connect/banner, Wake-on-LAN, port names |
| `src/output.rs` | Themed comfy-table tables, JSON, CSV, `ago()` |
| `src/theme.rs` | 12 static themes (midnight default), `by_name()`, `mix()` tint helper |
| `src/config.rs` | `~/.config/ipam/config.json`: theme, ports, auto-rescan, routers |
| `src/virgin.rs` | Virgin Media router integration (HTTP auth, DHCP import, device enrichment, per-router lock, secret redaction) |
| `src/tui.rs` | ratatui app: table + status + keybar; overlays help/edit/theme/copy/confirm; mouse; sorting; bulk ops |

## Data model

One `Host` record per address, keyed by IP in a `BTreeMap`:

```rust
pub struct Host {
    pub ip: IpAddr,
    pub mac: Option<String>,          // from ARP harvest
    pub hostname: Option<String>,     // mDNS > rDNS > gateway PTR > TLS cert
    pub name: Option<String>,         // your annotation
    pub note: Option<String>,         // your annotation
    pub tags: Vec<String>,            // your labels
    pub reserved: bool,               // static/★ mark
    pub online: bool,                 // as of the last completed scan
    pub last_seen: Option<u64>,
    pub vendor: Option<String>,       // OUI lookup
    pub rtt_ms: Option<f64>,          // ping RTT
    pub first_seen: Option<u64>,
    pub seen_count: u64,
    pub ports: Vec<u16>,              // open TCP ports
    pub ports_at: Option<u64>,
    pub forgotten: bool,              // tombstone
    pub source_router: Option<String>, // router provenance
    pub last_sync: Option<u64>,
    pub last_observed: Option<u64>,
}
```

Every field carries `#[serde(default)]`, so any older snapshot loads against
any newer binary. See [JSON contract](json-contract.md) for the full field
semantics.

## The scan pipeline

`scan::spawn_scan(nets)` is the single scan entry point (used by both the CLI's
`cmd_scan` and the TUI's `App::drain_scan`). It streams `ScanEvent`s —
`Progress`, `Found(Box<Host>)`, `Failed(String)`, `Finished` — over an `mpsc`
channel, so the TUI never blocks.

```mermaid
flowchart TD
    A[detect subnets] --> B{too large?}
    B -- "auto > /20" --> B2[skip, warn]
    B -- ok --> C[ping sweep<br/>64 workers, capture RTT]
    C --> D[mDNS harvest<br/>parallel, ~1.2s/link]
    C --> E[read /proc/net/arp<br/>catch ICMP blockers + MACs]
    D --> E
    E --> F[union: ping responders ∪ ARP entries]
    F --> G[hostname resolution<br/>8 workers]
    G --> G1[mDNS name] --> H
    G --> G2[system rDNS] --> H
    G --> G3[gateway/DHCP PTR] --> H
    G --> G4[TLS cert SAN] --> H
    H[Host { mac, vendor, hostname, rtt, online }]
    H --> I[merge_scan into cache]
    I --> J[Stream Found events]
```

### Notes on each stage

- **Subnet detection** walks `if_addrs`, skipping loopback and anything bigger
  than `/20` (docker bridges). `--cidr` allows up to `/16`.
- **Ping sweep** runs `ping -c1 -W1` in a bounded pool of 64 subprocesses and
  parses `time=` for RTT. It reports progress via an atomic counter.
- **mDNS** runs *alongside* the sweep (its ~1.2 s/link window hides inside the
  sweep) and is joined before the ARP read, so unicast replies populate ARP
  for ICMP-blocking hosts too. It's best-effort: any failure yields fewer
  names, never a failed scan. It only *names* hosts already proven online —
  never creates entries from possibly-stale A records.
- **ARP harvest** catches hosts that block ICMP but answered ARP, and supplies
  MACs.
- **Vendor lookup** matches the first three octets against a curated offline
  OUI table — only verified prefixes, never guessed.
- **Hostname order** is mDNS → system rDNS → `dns::local_ptr` (gateway/DHCP
  PTR, because resolv.conf often points only upstream) → `tls::hostname`
  (conservative: requires the host's own IP in the cert SAN and a
  single-label/`.local` name, so cloud certs and fake certs are rejected).

`merge_scan` folds a `Found` host into the cache without touching user
annotations, and **un-sees** nothing until `Finished` — so a mid-scan quit
persists no misleading offline state.

## Persistence & concurrency

Both faces save through `store::merge_save` — the one piece of real machinery
worth understanding.

```mermaid
sequenceDiagram
    participant T as TUI (App)
    participant D as Disk (hosts.json)
    participant C as CLI (other process)
    Note over T,D: TUI holds `baseline` (what it loaded) and `dirty` (IPs it touched)
    T->>D: merge_save(mine, baseline, dirty)
    D->>D: O_EXCL lockfile (10s stale, 5s spin)
    D->>D: reload disk state
    D->>D: per-field 3-way merge
    Note over D: if mine == baseline, take disk's value (their edit wins)<br/>else take mine (my edit wins)
    D->>D: atomic write (tmp + rename)
    D-->>T: merged cache
    loop ~2s
        T->>D: poll mtime → adopt non-dirty changes
    end
```

Rules that keep it correct:

- **Per-field 3-way merge.** For each host in the union of (mine ∪ disk), and
  each field: if my value differs from my baseline, I changed it — my value
  wins. Otherwise the disk's value wins. Two processes editing *different*
  fields of the *same* host both survive.
- **`dirty` scoping.** Only IPs this session touched may override disk.
  Untouched hosts defer to disk entirely.
- **External deletion is respected.** A clean `{}` on disk means an explicit
  external delete (keep it deleted). A *missing or corrupt* file means no
  trustworthy disk info (keep ours). A corrupt file is first preserved as
  `hosts.json.corrupt`.
- **The lockfile** (`hosts.json.lock`) is created with `O_EXCL`; a stale lock
  (crashed holder) is broken after 10 s, and a `Drop` guard removes it even on
  panic. The state directory is created *before* locking, so first-run in a
  nested dir works.

The TUI keeps `baseline`/`dirty` on `App`, saves via `persist()`, and polls
the snapshot mtime every ~2 s to adopt CLI changes for non-dirty hosts. The
CLI uses the same `merge_save` through `main.rs::save_merged`.

## Forget semantics

`forget` sets the `forgotten` tombstone flag. A forgotten host is:

- hidden from every view and from `list`/`show`,
- treated as *released* by `next-free`,
- kept in the snapshot with annotations intact,
- restored (annotations and all) by `merge_scan` when rediscovered,
- included in `export`, and only carried by `import` when the file explicitly
  contains the flag — so old backups never resurrect tombstones.

## Router integration

`src/virgin.rs` is a clean, self-contained backend. The HTTP layer is a single
`Api` trait so tests substitute a `FakeApi` and exercise session cleanup
without a router. Orchestration — log in, read, always log out (retrying once
on an expired token), per-router locking, and merge-save — is shared and
backend-agnostic. Credentials are held in a redacting `Secret`. See
[Router integrations](router-integration.md) and
[Contributing](contributing.md#adding-a-router-backend).

## The TUI

`src/tui.rs` is the largest module but structurally simple: an `App` struct
holding cache + baseline + dirty + UI state, an event loop that drains four
background channels (scan, ports, net tools, reservations) each tick, and a
`render_*` function per surface. Overlays are plain `Option<…>` fields, and
`on_key` dispatches in a strict priority order (password → confirm → help →
picker → copy-menu → edit → net → filter → global).

## Testing

- **Unit tests** cover the model (merge/import/stats/forget), store
  (round-trip, corruption, concurrent writers, external deletion), scan
  (ARP/RTT parsing, size guards), mDNS (packet parse, compression pointers,
  malformed input), DNS (PTR parse), TLS (SAN policy), net (vendor, ping,
  banner sanitising), the JSON contract, and the router integration (parsing,
  idempotent import, conflicts, secret redaction, session cleanup).
- **`scripts/tui_smoke.py`** drives the real binary through a pty and asserts
  against *reconstructed* screens — because ratatui renders diffs, raw-byte
  substring checks give false negatives. It is hermetic (throwaway XDG dirs),
  so it never touches your real snapshot or config.

```sh
cargo test
cargo clippy -- -D warnings
cargo fmt
python3 scripts/tui_smoke.py
```
