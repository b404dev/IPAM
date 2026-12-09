<div align="center">

# ◆ ipam

**Your network, finally legible.**

A tiny, rootless **IP address manager** for **homelabbers and small network
operators**. Scan your LAN, name and tag every device, probe ports, wake
machines, and reserve addresses — from a gorgeous terminal UI or a
`jq`-friendly CLI. One binary. One JSON file. No root, no daemon, no database.

![ipam TUI — synthwave theme](docs/tui.svg)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust 1.85+](https://img.shields.io/badge/Rust-1.85%2B-orange.svg)](https://rust-lang.org)
[![Rootless](https://img.shields.io/badge/root-not%20required-brightgreen.svg)](#how-scanning-works)
[![No async](https://img.shields.io/badge/async%20runtime-none-success.svg)](#design--quality)
[![Tests](https://img.shields.io/badge/tests-71%20passing-success.svg)](#design--quality)

*Scan · identify · annotate · allocate. All from your terminal, all yours.*

</div>

---

## Why ipam?

You know your network. You just can't *see* it.

The router's DHCP table is a walled garden you can't script. `nmap` needs root
and flags you don't remember. That one Raspberry Pi keeps changing its address.
And "which IP is free for this new VM?" is a question nobody's DNS can answer.

**ipam** is the missing layer for people who run networks at home and in small
ops environments. It is not a heavyweight NMS and not a one-shot scanner — it
is a **persistent address book for your LAN**, with a live terminal UI and a
scripting surface to match.

- 🔍 **Rootless discovery** — a 64-worker ping sweep, an ARP harvest, mDNS,
  reverse DNS, and TLS-cert name recovery find everything on your subnet in
  ~5 seconds, *including hosts that ignore ping*.
- 🏷️ **An address book, not just a scanner** — names, notes, tags, and
  reserved ★ marks that survive rescans, restarts, and imports.
- 🎨 **A TUI you'll actually enjoy** — 12 themes, mouse support, sortable
  columns, bulk operations, live scan progress, zero modal maze.
- 🧰 **A CLI that plays nice with your stack** — every command speaks JSON on
  stdout and logs on stderr, so `ipam … --json | jq …` always works.
- 🔌 **Homelab superpowers** — TCP port probing, Wake-on-LAN, OUI vendor
  lookup, next-free-IP allocation, and per-subnet utilization stats.
- 🪶 **KISS to the bone** — one binary, no async runtime, no database, no
  daemon, no root. State is a single human-readable JSON file you can `grep`,
  back up, and version.

> **Who it's for.** Homelabbers with a rack of Proxmox nodes, a NAS, and a
> dozen IoT gadgets. Small network operators who need to know what's on a
> flat `/24`, what's exposed, and what's free — without standing up NetBox.

## Install

**Requirements:** Linux, Rust 1.85+ (to build), and the standard `ping`
utility. No root, no nmap, no extra services. `openssl` is optional and only
used for a last-resort hostname recovery step.

```sh
git clone https://github.com/b404dev/IPAM.git && cd IPAM
cargo install --path .
```

The binary lands in `~/.cargo/bin/ipam`. Shell completions:

```sh
ipam completions bash > ~/.local/share/bash-completion/completions/ipam
ipam completions zsh  > ~/.zfunc/_ipam
ipam completions fish > ~/.config/fish/completions/ipam.fish
```

> Prefer not to build? `cargo install --path .` is the whole story — there are
> no system libraries to chase down. See
> **[docs/getting-started.md](docs/getting-started.md)** for details.

## 60-second quickstart

```sh
ipam                          # open the TUI, press s to scan, ? for help
ipam scan                     # …or scan straight from the CLI
ipam set 192.168.0.11 --name nas-01 --tag storage --reserved
ipam list --online            # who's awake right now?
ipam ports 192.168.0.11       # what's it running?
ipam next-free                # grab an IP for the new VM
```

## The TUI

One screen. Everything one keystroke away. A width-aware footer that never
drops `?` or `q`, a status line that always tells you what just happened, and
a live theme picker.

```
ipam
```

| Key | Action |
|---|---|
| `s` | Scan local subnets — live progress gauge, rows stream in |
| `a` | Toggle auto-rescan (interval from config, default 5 min) |
| `/` | Filter across ip, mac, hostname, name, note, vendor, tags |
| `enter` | Toggle the details pane (ports, history, RTT, everything) |
| `e` | Edit name / note / tags (full cursor: `←→` `home/end` `ctrl-u/w`) |
| `i` | Network tools: ping, TCP connect, passive banner grab |
| `r` | Reserve / unreserve (on the router when one is configured) |
| `d` | Forget host — annotations are kept; a rescan restores it |
| `p` | Probe TCP ports (acts on the selection too) |
| `w` | Wake-on-LAN the selected host |
| `n` | Show the next free IP address |
| `y` / `Y` | Copy IP (or all selected) / copy-as menu (ip · mac · hostname · name · `ssh …` · json) |
| `space` · `ctrl-a` | Select host / select all visible (bulk ops) |
| `o` / `O` | Cycle sort column / reverse direction (or click a header) |
| `Tab` | Switch views: hosts · DHCP reservations · network map |
| `t` | Theme picker with **live preview** |
| `j/k` `g/G` `PgUp/PgDn` | Navigate |
| `esc` | Clear selection → close pane → clear filter → quit |
| `?` / `q` | Help / quit |

Mouse works too: click a row to select, click a header to sort, scroll to move.
**Copy-to-clipboard** uses OSC 52 — no external tool, works over SSH/tmux on
kitty, alacritty, wezterm, foot, and ghostty.

The full key map, the three views (hosts / DHCP / network map), and every
overlay are documented in **[docs/tui-guide.md](docs/tui-guide.md)**.

### Themes

Twelve built-in themes, switchable live with `t` (preview as you move, `enter`
saves to config) — `midnight` *(default)*, `dracula`, `nord`, `gruvbox`,
`catppuccin`, `solarized`, `synthwave`, `matrix`, `rose-pine`, `kanagawa`,
`everforest`, and `paper`. Themes apply to the CLI tables too:
`ipam --theme nord list`.

![ipam theme gallery](docs/themes.svg)

## The CLI

Every command takes `--json`. **stdout is JSON only; progress and logs go to
stderr** — pipelines never break.

| Command | What it does |
|---|---|
| `ipam` / `ipam tui` | Launch the TUI |
| `ipam scan [--cidr X]` | Sweep subnets, refresh the cache |
| `ipam list [--online] [FILTER]` | Cached hosts, pretty table |
| `ipam show <ip>` | Everything known about one host |
| `ipam set <ip> [--name] [--note] [--tag …] [--mac …] [--reserved\|--unreserved]` | Annotate (creates unknown hosts; `""` clears a field) |
| `ipam forget <ip>` | Hide from cache (annotations kept; rescan restores) |
| `ipam ports <ip> [--ports 22,80,…]` | Rootless TCP connect probe |
| `ipam wake <ip>` | Wake-on-LAN magic packet (MAC from cache) |
| `ipam next-free [--cidr X]` | First unallocated address |
| `ipam stats [--cidr X]` | Per-subnet utilization |
| `ipam export [--csv] [FILE]` | Full cache → JSON or CSV |
| `ipam import <FILE>` | Merge a JSON export back in |
| `ipam themes` | List themes |
| `ipam router …` | Manage router integrations (below) |
| `ipam completions <shell>` | bash / zsh / fish / elvish / powershell |

```sh
# every IP that's up right now
ipam scan --json | jq -r '.[].ip'

# name + vendor of all reserved (static) infrastructure
ipam list --json | jq -r '.[] | select(.reserved) | "\(.name)\t\(.vendor)"'

# hosts with SSH open
ipam list --json | jq -r '.[] | select(.ports | index(22)) | .ip'

# utilization as a monitoring check (e.g. cron + alerting)
ipam stats --json | jq '.[] | select(.free < 20) | .net'
```

Exit codes are `0` success · `1` error · `2` usage — script-safe. Full
reference: **[docs/cli-reference.md](docs/cli-reference.md)**.

## Router integrations

> **⚠️ Scope:** the current release ships **one router backend — Virgin Media
> hubs** (Liberty Global / Sagemcom REST API, Hub 3/4/5 and similar). It is
> cleanly isolated behind a trait, and we'd love support for your make and
> model. **Want your router supported?** It's a ~200-line module — see
> **[docs/contributing.md](docs/contributing.md#adding-a-router-backend)**.

ipam can pull DHCP reservations and connected devices straight from the router,
and reserve an address as a static lease — all read/written from the backend so
credentials never touch logs, the snapshot, or the frontend.

```sh
ipam router list            # which routers are configured?
ipam router test virgin     # can we reach it and log in?
ipam router sync virgin     # import reservations + enrich with devices
ipam router reserve 192.168.0.200 --mac aa:bb:cc:dd:ee:ff
```

`sync` is idempotent and safe to cron: it imports each reservation as a
reserved ★ host, enriches matching devices with the hostname the router knows
(only when the host has none — your `name`/`note`/`tags` are never touched),
and **surfaces IP↔MAC conflicts for review instead of overwriting them**. It
never deletes records, never marks hosts offline, and always logs out — even
when a read fails.

Credentials come from `VIRGIN_ROUTER_PASSWORD` (or `--password`); they are
**never** stored in config or the snapshot. Full setup, security model, and
troubleshooting: **[docs/router-integration.md](docs/router-integration.md)**.

## How scanning works

Rootless by design — no raw sockets, no sudo, no capabilities, no nmap.

1. **Detect subnets** from your interfaces (loopback and oversized virtual
   bridges like docker's `/16` are skipped; `--cidr` overrides, up to `/16`).
2. **Ping sweep** — 64 parallel `ping -c1 -W1` subprocesses, capturing RTT.
3. **mDNS harvest** runs alongside the sweep (~1.2 s/link, hidden inside it)
   and collects `.local` names from ephemeral-port unicast queries — never
   fighting avahi/systemd-resolved for `:5353`.
4. **ARP harvest** — read `/proc/net/arp` to catch hosts that block ICMP, and
   to get MACs.
5. **Vendor lookup** — MAC OUI matched against a curated offline table
   (~250 verified prefixes: Proxmox, Raspberry Pi, Synology, Ubiquiti, …).
6. **Hostnames** — mDNS wins, then system reverse DNS, then the gateway's
   DHCP/DNS server (dnsmasq lease names the resolver can't see), then the
   host's own TLS certificate as a conservative last resort.

`online` reflects the **last completed scan**, not a live probe — and a
completed scan marks unseen hosts offline, so stale entries can't masquerade
as up. Quit mid-scan and your previous state survives.

The full pipeline and data-flow are diagrammed in
**[docs/architecture.md](docs/architecture.md)**.

## Design & quality

ipam is opinionated about being small and trustworthy:

- **No async runtime.** std threads + channels only. No new dependency without
  a one-line justification.
- **One JSON file.** `hosts.json` *is* the database — atomic writes, a
  cross-process lockfile, and a per-field 3-way merge so the TUI and concurrent
  CLI commands never clobber each other.
- **A stable JSON contract.** Host fields are only ever *added*, never renamed
  or removed — `jq` pipelines keep working forever. See
  **[docs/json-contract.md](docs/json-contract.md)**.
- **Secrets stay secret.** The router password and session token live behind a
  redacting type; they never appear in logs, errors, config files, or the
  snapshot.
- **Every action gives visible feedback.** Toast line in the TUI, output in the
  CLI. No silent failures.

**Quality bar:** `cargo fmt` clean, `cargo clippy -- -D warnings` clean, and
**71 unit tests passing** (model, store, scan, mDNS, DNS, TLS, net, JSON
contract, and the router integration), plus a pty-driven TUI smoke test. Every
change is verified against this bar — details in
**[docs/contributing.md](docs/contributing.md)**.

## Documentation

| | |
|---|---|
| [Getting started](docs/getting-started.md) | Install, first scan, daily workflows |
| [TUI guide](docs/tui-guide.md) | Key map, views, overlays, bulk ops |
| [CLI reference](docs/cli-reference.md) | Every command, flag, and JSON shape |
| [JSON contract](docs/json-contract.md) | The stable public API |
| [Router integrations](docs/router-integration.md) | Virgin Media setup + adding your own |
| [Architecture](docs/architecture.md) | Modules, scan pipeline, persistence |
| [Contributing](docs/contributing.md) | Build, test, and extend ipam |

## FAQ

**Does it need root?** No. Ever. Ping/openssl subprocesses + the kernel ARP
table + TCP connects + UDP broadcast/multicast (mDNS, Wake-on-LAN) are all
unprivileged.

**macOS / Windows?** Linux today (uses `/proc/net/arp` and Linux ping flags).
The scan layer is isolated in `src/scan.rs` if you want to port it.

**Will it flood my network?** A `/24` sweep is 254 single pings over ~5 s,
one ARP read, a brief mDNS burst, and a few short TLS connects per host. Port
probes hit only the host you ask (37 connects max by default). Be considerate
on networks you don't own.

**Where's the database?** There isn't one. `~/.local/state/ipam/hosts.json`
is the database — readable, greppable, back-up-able, and atomically rewritten
on save.

**Can I script the TUI's data?** Yes — the TUI and CLI share the same snapshot.
Saves are merged per-field under an exclusive lockfile, so even truly
simultaneous writers lose nothing, and the TUI picks up CLI changes live
(~2 s). Annotate in the TUI while cron runs `ipam scan --json`; neither
clobbers the other.

**Does it support my router?** Right now, Virgin Media hubs only. Adding your
router is a small, well-trodden path — see
**[docs/contributing.md](docs/contributing.md#adding-a-router-backend)**.

## License

[MIT](LICENSE) — do whatever, just don't blame us when your printer still
won't tell you its name.
