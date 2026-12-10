# TUI guide

The terminal UI is ipam's front door: one screen, every action a keystroke or
a click away. Launch it with `ipam` (or `ipam tui`), or pass a theme up front
with `ipam --theme synthwave`.

On launch a splash screen shows the block-letter logo, version, theme, and
cached host counts for a moment — press any key or click to dismiss it at
once (that first keypress is swallowed), or it disappears by itself after
about 2.5 seconds (`ctrl-c` still quits straight away).

## Layout

Top to bottom, the screen is:

```
┌ header ─────────────────────────────────────────────────────────────┐
│  ◆ ipam  [ hosts ] [ dhcp ] [ map ]  21 hosts · ● 19 up · ★ 3 res  │
├ scan gauge ────────────────────────────────────────────────────────┤  ← only while scanning
│  ⠼ scanning 132/254 (52%)                                          │
├ table ─────────────────────────────────────────────────────────────┤
│  ● 10.0.0.1      aa:bb:…  gateway    router ★   infra   0.4  12s   │
│  ○ 10.0.0.15     cc:dd:…  —          —          —       —     2m   │
│  …                                                                │
│  (an adaptive details pane docks below when you press enter)       │
├ filter line ──────────────────────────────────────────────────────┤  ← only when filtering
│  / prox▏  4 match(es)                                              │
├ status / toast line ──────────────────────────────────────────────┤
│  ✔ scan done — 19 host(s) up                                       │
├ keybar ───────────────────────────────────────────────────────────┤
│  s scan │ / filter │ e edit │ r reserve │ d forget │ ? help │ q quit │
└────────────────────────────────────────────────────────────────────┘
```

The header shows live counts (hosts, up, reserved, selected), the age of the
last scan, an auto-rescan badge, and the current theme. The **status line is
its own row** — every action reports back here, with an 8-second lifespan, and
errors stay sticky so a missed "save failed" can't slip past you.

## Key map

### Navigation & view

| Key | Action |
|---|---|
| `j` / `k` (or `↓` / `↑`) | Move down / up |
| `g` / `G` | First / last row |
| `PgUp` / `PgDn` | Page up / down |
| `enter` | Toggle the details pane |
| `Tab` | Cycle view: **hosts → DHCP reservations → network map** |
| `esc` | Unwind: clear selection → close pane → clear filter → quit |
| `q` (or `ctrl-c`) | Quit (saves merge-safely) |

### Scanning & network

| Key | Action |
|---|---|
| `s` | Scan local subnets (live progress gauge) |
| `a` | Toggle auto-rescan (interval from config, default 5 min) |
| `p` | Probe TCP ports (acts on the selection) |
| `w` | Wake-on-LAN (MAC from the cache) |
| `n` | Show the next free IP address |

### Edit & organise

| Key | Action |
|---|---|
| `e` | Edit name / note / tags (bulk mode edits tags only) |
| `r` | Reserve / unreserve — on the router when one is configured, locally otherwise |
| `d` | Forget (tombstone: annotations kept, rescan restores) |

### Filter, sort, search

| Key | Action |
|---|---|
| `/` | Enter filter mode (matches ip, mac, hostname, name, note, vendor, tags) |
| `o` / `O` | Cycle sort column / reverse direction |
| *(click header)* | Sort by that column (click again to reverse) |

### Copy & select

| Key | Action |
|---|---|
| `y` | Copy the cursor host's IP (or every selected IP, one per line) |
| `Y` | Copy-as menu: ip · mac · hostname · name · `ssh …` · full JSON |
| `space` | Select / deselect the cursor host |
| `ctrl-a` | Select all visible (press again to clear) |

### Overlays

| Key | Action |
|---|---|
| `t` | Theme picker with **live preview** |
| `i` | Network tools console (ping / TCP / banner) |
| `?` | Help overlay (`j`/`k` scroll, any other key closes) |

## The three views

Press `Tab` to cycle between three tables of the same data.

**hosts** — the canonical table. Every known host, sortable by status, IP,
name, hostname, vendor, MAC, RTT, or last-seen. The `NAME` column appends a ★
for reserved hosts.

**dhcp** — router DHCP reservations only (hosts with `reserved` **and** a
`source_router`). This is where `ipam router sync` materialises: hostname,
vendor, and last-sync time, straight from the router. Empty until you sync.

**map** — the *entire* subnet, every usable address, free vs. used. Free
addresses are grey dots you can still select (and `y`-copy an IP from) when
you're about to assign one. Reserved hosts show ★, online show ●, offline ○.

## The details pane

`enter` docks a pane below the table with everything known about the cursor
host: ip, mac (+vendor), status (online + RTT), open ports, name, hostname,
tags, note, reserved, router provenance (`source`, `synced`, `observed`), and
history (`first seen`, scan count, `last seen`). The pane is adaptive-height
and always leaves the table at least five rows; on a short terminal it politely
tells you to resize taller.

## Bulk operations

Select with `space` (or `ctrl-a` for all visible), then act on the whole set:

- `e` — replaces **tags** on all selected (the overlay says so explicitly)
- `r` — reserves / unreserves them all on the router
- `d` — forgets them all, behind a **confirmation listing exactly which hosts**
- `p` — probes ports on all of them
- `w` — wakes all of them
- `y` — copies every selected IP, one per line

The header shows `◉ N selected`; `esc` clears the selection. If a bulk action
would skip some hosts (e.g. wake with no MAC), the toast tells you how many.

## Copy to clipboard

`y` and `Y` write to your clipboard via **OSC 52** — no external tool, and it
survives SSH and tmux on kitty, alacritty, wezterm, foot, and ghostty.
Terminals that don't speak OSC 52 (xterm, VTE) ignore the sequence silently.
The copy-as menu (`Y`) lets you yank a MAC, a hostname, an `ssh …` command, or
the host's full JSON.

## Network tools console

`i` opens an inline console for the selected host(s). Type a port (default 22),
then:

| Key | Action |
|---|---|
| `p` | Ping 3× (shows replies + average RTT) |
| `t` (or `enter`) | TCP connect to the port field |
| `b` | Connect and read a passive service banner (SSH, SMTP, telnet, …) |

Checks run in the background (bounded batches of 16) so the TUI stays live;
`esc` hides the panel while results keep streaming. Probed ports also surface
in the `PORTS` column and in `ipam list`.

## Edit overlay

`e` opens a three-field editor (name, note, tags-as-CSV). It's a real line
editor: `←→` move, `home`/`end` jump, `ctrl-u` clears the line, `ctrl-w`
deletes the previous word, `tab`/`shift-tab` move between fields, `enter`
saves, `esc` cancels. Tags are comma-separated.

## Theme picker

`t` opens a scrollable list of the 12 themes. As you move with `j`/`k`, the
**whole UI repaints live** — you see the theme before you commit. `enter`
saves it to config; `esc` reverts to your original theme.

## Safety model

- **Quitting mid-scan** keeps your previous online state — unseen hosts are
  marked offline only when a scan *finishes*.
- **Forget is a tombstone**, not a delete: annotations survive, the IP is
  released for `next-free`, and a rescan restores the host if it's still alive.
- **Concurrent CLI edits** are adopted live (~2 s) and merged per-field on
  save, so running `ipam scan --json` from cron while you annotate in the TUI
  loses nothing.
- **Bulk forget always confirms** and lists the exact targets.
