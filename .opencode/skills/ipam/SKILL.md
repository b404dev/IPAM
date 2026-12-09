---
name: ipam
description: Maintain and extend the ipam Rust project in this repo — build, test, lint, add CLI subcommands or TUI keys, protect the JSON output contract, and run the pty TUI smoke test. Use when working on ipam code, fixing ipam bugs, or answering how ipam works.
---

# ipam maintenance

Homelab IPAM: one Rust binary, two faces (jq-friendly CLI + themed ratatui TUI)
over one in-memory cache with a JSON snapshot. KISS is the prime directive —
read the rules at the bottom before any change.

## Commands

```sh
cargo build                      # dev build
cargo test                       # unit tests (model, store, scan, mdns, tls, net, JSON contract)
cargo clippy -- -D warnings      # must be clean before committing
cargo fmt                        # always format
cargo install --path .           # put `ipam` on PATH (~/.cargo/bin)
cargo run -- scan                # smoke test against the real LAN
python3 scripts/tui_smoke.py     # pty-driven TUI regression test (see below)
```

Toolchain lives in `~/.cargo` (rustup). If `cargo` is missing from PATH:
`. "$HOME/.cargo/env"`. Linking needs system `gcc` (already installed).

## Architecture map

| File | Responsibility |
|---|---|
| `src/main.rs` | entry + CLI command handlers; exit codes 0 ok / 1 error / 2 usage (clap) |
| `src/cli.rs` | clap derive definitions only — no logic |
| `src/clip.rs` | OSC 52 copy-to-clipboard (write-only, hand-rolled base64, no deps) |
| `src/model.rs` | `Host` + `Cache`, filter/merge/import, `next_free`, `stats` |
| `src/store.rs` | JSON snapshot at `~/.local/state/ipam/hosts.json`, atomic write; `online` reflects the last scan (scans mark subnets offline first) |
| `src/scan.rs` | subnet detection, 64-worker ping sweep (captures RTT), /proc/net/arp harvest, mDNS join, 8-worker hostname resolution (mDNS > rDNS > TLS cert); streams `ScanEvent` over mpsc |
| `src/mdns.rs` | best-effort two-phase mDNS harvest (QU unicast queries from ephemeral ports, one socket per IPv4 link); A-record IP→hostname map; never fails a scan |
| `src/dns.rs` | unicast PTR fallback for LAN names: default gateway first, then non-loopback resolv.conf servers; catches dnsmasq/DHCP lease names the system resolver misses |
| `src/tls.rs` | hostname from a host's TLS cert SAN via openssl subprocess; CONSERVATIVE — requires host IP in SAN, accepts only single-label/.local names; last-resort name source |
| `src/net.rs` | curated OUI vendor table, 16-worker TCP port probe, ping stats, TCP connect/banner checks, Wake-on-LAN magic packet, port names |
| `src/output.rs` | themed comfy-table tables, JSON, CSV, `ago()` |
| `src/theme.rs` | 12 static themes (midnight default), `by_name()`, `mix()` tint helper |
| `src/config.rs` | `~/.config/ipam/config.json`: theme, ports, auto_rescan_secs, routers |
| `src/virgin.rs` | Virgin Media router integration: HTTP auth (ureq/rustls), DHCP reservation import, device enrichment, per-router lock + secret redaction |
| `src/tui.rs` | ratatui app: table + status line + keybar; overlays help/edit/theme-picker/copy/confirm; mouse; sorting; multi-select bulk ops; OSC 52 copy |

Data flow: `scan::spawn_scan(nets) -> Receiver<ScanEvent>` is the single scan
entry point (CLI `cmd_scan` + TUI `App::drain_scan`). Events: `Progress`,
`Found(Box<Host>)`, `Failed(String)`, `Finished`. Port probes use a separate
one-shot channel drained by `App::drain_ports`.

TUI layout (top→bottom): header (counts + scan age + auto + theme) · scan
gauge (only while scanning) · table (+ adaptive details pane) · filter line
(when active) · **status/toast line** (8s TTL) · width-aware keybar. The toast
has its own line — never append it to the keybar (clipping bug, fixed once).
The keybar drops low-priority pairs on narrow terminals, ALWAYS keeps `?`/`q`,
and falls back to keys-only glyphs when even those don't fit. Help is
word-wrapped to the popup width and scrolls by visual lines. Header-click
sorting maps columns with `Layout::horizontal(widths).spacing(1)` — the
spacing MUST match Table's column_spacing or clicks hit the wrong column.

Persistence: BOTH faces save through `store::merge_save` — a per-field 3-way
merge against disk (baseline = load-time state, dirty = touched IPs),
serialized across processes by an O_EXCL lockfile (`with_lock`, 10s stale
timeout, 5s waiter spin). The TUI keeps `baseline`/`dirty` on `App`, saves via
`persist()`, and polls snapshot mtime every ~2s (`refresh_from_disk`) to adopt
CLI changes for non-dirty hosts. CLI handlers use `main.rs::save_merged`.
There is no plain whole-cache save anymore — never add one. Deletion
semantics: a clean `{}` on disk means explicit external deletion (respect it);
a MISSING or corrupt file means no trustworthy disk info (keep ours) —
`disk_known` in `merge_save_at` and the note/exists guard in
`refresh_from_disk` must stay symmetric. Scans mark unseen
hosts offline only on `Finished`, so quitting mid-scan persists nothing
misleading. Forget = `forgotten` tombstone field: hidden from views,
annotations kept, `merge_scan` restores on rediscovery, export includes it,
`next_free` treats it as released, and `merge_import(h, carry)` only carries
the flag when the source JSON explicitly contains it.

## TUI key map (keep in sync with keybar + help overlay)

s scan · a auto-rescan · / filter · enter details · e edit (←→ home/end
ctrl-u/w inside fields) · i net tools (p ping · t/enter tcp · b banner, port
field) · r reserve/unreserve (router when configured) · d forget (tombstone) · p ports (honors selection) · w
wake · n next-free · y copy IP (or all selected IPs) · Y copy-as menu
(ip/mac/hostname/name/ssh/json) · space select · ctrl-a select all ·
o/O sort cycle (resets asc)/reverse · click header to sort · t theme picker ·
Tab cycles hosts/dhcp/network-map views (tab pills in header) ·
j/k/g/G/PgUp/PgDn navigate · esc unwind (selection→pane→filter→quit) ·
? help (j/k scrolls) · q quit · mouse click/wheel. Cursor is pinned to host
IP across live re-sorts (`cursor_ip` + restore/sync each loop).

Overlay key priority in `on_key`: confirm > help > picker > copy-menu > edit >
filter > global. Bulk ops: `targets()` = selection if non-empty else cursor row.

## Recipes

### Add a CLI subcommand
1. Variant in `src/cli.rs` (doc comment = help text).
2. Handle in `main.rs::run_command`. Load `store::load()`, mutate,
   `store::save()`, output via `output::*` honoring `json`.
3. JSON branch prints ONLY JSON to stdout; human branch uses tables/detail.
4. Add/extend a unit test if logic was added.

### Add a TUI key
1. Match arm in `tui.rs::App::on_key` (respect overlay priority).
2. Add to `keybar` pairs AND the help overlay — an undocumented key doesn't
   exist UX-wise.
3. Mutations must `store::save` and set a toast (`self.toast(msg, Toast::…)`).

### Add a Host field
1. Add to `Host` in `src/model.rs` with `#[serde(default)]` (old snapshots
   must load). Never rename/remove fields.
2. Handle it in `merge_scan` and `merge_import` if scan/import should carry it.
3. Surface in `output::host_detail`, TUI detail pane, edit overlay / `ipam set`
   if user-editable, and `hosts_csv`.
4. Extend `json_contract_fields` test in `src/output.rs`.

### Add a theme
Append a `Theme` entry in `src/theme.rs` (all colors `rgb(0x…)`). The picker,
`ipam themes`, and `--theme` pick it up automatically.

## JSON output contract (public API)

`--json` consumers pipe into jq. Therefore:
- stdout carries ONLY JSON; progress/logs/errors go to stderr.
- Host fields: `ip, mac, hostname, name, note, tags, reserved, online,
  last_seen, vendor, rtt_ms, first_seen, seen_count, ports, ports_at,
  forgotten, source_router, last_sync, last_observed`. Additive changes only —
  never rename, remove, or change a field's type.
- Shapes: `scan`/`list` → array; `show`/`set`/`ports` → object; `forget` →
  `{"forgotten": ip}`; `wake` → `{"woken": ip, "mac": …}`; `next-free` →
  `{"ip": …}`; `stats` → array of `{net, usable, known, online, reserved,
  free, used_pct}`; `import` → `{"imported": n}`; `themes` → array of names.

## Scanning notes

- Rootless by design: `ping -c1 -W1` subprocesses + /proc/net/arp + TCP
  connects + UDP broadcast/multicast. Do NOT add raw sockets, sudo, or nmap
  deps. mDNS uses the QU (unicast-response) bit from an ephemeral port —
  never bind :5353 (avahi/systemd-resolved own it).
- Auto-detect skips subnets bigger than /20 (docker bridges); explicit
  `--cidr` allows up to /16. Guards: `scan.rs` constants.
- ARP presence inside a scanned subnet counts as online (catches ICMP
  blockers). rDNS failures ignored. Vendors come from the curated OUI table
  in `net.rs` — only add prefixes you can verify, never guess.
- Hostname order is mDNS > system rDNS > `dns::local_ptr` (gateway/DHCP PTR)
  > TLS SAN. The local PTR step exists because resolv.conf often points only
  at upstream DNS; dnsmasq on the gateway knows the DHCP lease names. Keep it
  after the system lookup and before TLS, with a short (~450 ms) timeout.
- mDNS (`mdns.rs`) only NAMES hosts already found by ping/ARP — it never
  creates `online` entries from possibly stale A records. Two phases:
  service-type enumeration, then per-service browse (Hue bridges etc. only
  answer the second). ~1.2 s/link, overlapped with the ping sweep; joined
  before the ARP read so unicast replies populate ARP. Hand-rolled DNS
  encode/parse, std UDP only — no new dependency. Malformed packets ignored.
- TLS-cert names (`tls.rs`) are the LAST resort (after mDNS + rDNS), for web
  appliances only. `openssl s_client | openssl x509 -ext subjectAltName`
  subprocesses (like ping); skipped if openssl absent. Trust a name ONLY when
  the cert SAN also lists the host's own IP AND the name is single-label or
  `.local` — this rejects cloud certs (Blink) and fake certs (k8s ingress).
  Silent devices (consoles, speakers, randomized-MAC phones) publish no name
  by any rootless protocol; they need the manual `name` field, not more code.

## TUI testing (important gotcha)

ratatui renders **diffs**: only changed cells are emitted, with cursor jumps.
Raw-stream substring checks give false negatives. `scripts/tui_smoke.py`
contains a small ANSI screen reconstructor — assert against reconstructed
screens, never the raw byte stream. TWO pty gotchas cost real debugging time:
(1) while waiting, keep DRAINING the pty (`session.drain(secs)`), never
`time.sleep` — a full pty buffer blocks the app's writes and freezes the loop;
(2) locate header labels with word boundaries (`\bNAME\b`), not substrings
(NAME matches inside HOSTNAME). Run it after any TUI change:

```sh
python3 .opencode/skills/ipam/scripts/tui_smoke.py   # uses target/debug/ipam
```

It drives a real pty through 22 checks: scan, mouse row IDENTITY, header-click
sort (incl. a right-side column located by regex from the reconstructed
screen — `\bNAME\b`, not a substring that matches HOSTNAME), theme picker,
truthful sort toasts, anchored bulk reserve/unreserve, port probe + bulk
probe summary, help, copy IP + copy-as menu (OSC 52 swallowed by the
reconstructor), 80-col keybar, concurrent CLI edit survival,
quit-mid-scan state, and forget-tombstone restore. It is HERMETIC: runs under
a throwaway XDG_STATE_HOME/XDG_CONFIG_HOME seeded with annotations, so it
never touches the user's real snapshot/config (scans still hit the real LAN).
First-run/virgin-dir persistence is covered by the `virgin_nested_state_dir`
unit test — the lockfile must create the state dir BEFORE locking.

## KISS rules

- No async runtime. std threads + mpsc only.
- No new dependency without a one-line justification; prefer std. Current
  toolkit: clap, clap_complete (shell completions), ratatui, crossterm, serde,
  serde_json, comfy-table, ipnet (serde feature), if-addrs, dns-lookup, anyhow.
- Flat modules, no nesting, no trait abstractions unless two callers exist.
- Every user action gives visible feedback (toast line / CLI output).
- Every key is documented in the footer or help overlay.
- Destructive bulk actions need a confirm overlay listing the target IPs;
  single forget is a tombstone (annotations survive, rescan restores).
- Every save from the TUI goes through `persist()` (merge_save) and toasts
  failures. No `let _ = store::save(...)` anywhere.
- Before finishing any change: `cargo fmt`, `cargo clippy -- -D warnings`,
  `cargo test` all pass; TUI changes also pass `scripts/tui_smoke.py`.