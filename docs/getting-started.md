# Getting started

This guide takes you from a fresh clone to a named, tagged, and searchable
picture of your network in about five minutes.

## Who this is for

ipam is built for **homelabbers** and **small network operators** — anyone who
runs a flat home or small-office network and wants:

- to *see* everything on it (including devices that ignore ping),
- to *name and tag* the things that matter,
- to know *what's free* when provisioning a new VM or device,
- to *script* all of the above from cron or CI without a heavyweight NMS.

It deliberately is **not** a NetBox, a monitoring stack, or an NMS. It is the
missing middle: a persistent, scriptable address book for your LAN.

## Requirements

| Requirement | Why |
|---|---|
| **Linux** | Uses `/proc/net/arp` and Linux `ping` flags (the scan layer is isolated if you want to port it) |
| **Rust 1.85+** | To build from source |
| **`ping`** | The rootless sweep uses `ping -c1 -W1` subprocesses |
| **`openssl`** *(optional)* | Only for the last-resort TLS-cert hostname recovery; skipped silently if absent |

No root, no nmap, no system libraries, no database, no daemon.

## Install

### From source (recommended)

```sh
git clone https://github.com/b404dev/IPAM.git && cd IPAM
cargo install --path .
```

The binary lands in `~/.cargo/bin/ipam`. Verify:

```sh
ipam --version
ipam --help
```

### Shell completions

```sh
ipam completions bash > ~/.local/share/bash-completion/completions/ipam
ipam completions zsh  > ~/.zfunc/_ipam
ipam completions fish > ~/.config/fish/completions/ipam.fish
ipam completions elvish > ~/.config/elvish/lib/ipam.elv
```

## Your first scan

```sh
ipam scan
```

That's it. `ipam scan` auto-detects your local subnets, sweeps them in a few
seconds, and refreshes the cache. You'll see a table of every host it found,
with vendor guesses (from the MAC OUI) and any `.local`/reverse-DNS names it
could recover.

Now open the TUI to explore interactively:

```sh
ipam
```

Press `s` to rescan, `?` for help, and `q` to quit. See the
[TUI guide](tui-guide.md) for the full key map.

### Scanning a specific subnet

Auto-detection skips anything bigger than a `/20` (docker bridges, and other
virtual giants). Scan an explicit range instead:

```sh
ipam scan --cidr 192.168.1.0/24
ipam scan --cidr 10.0.0.0/16     # explicit scans may go up to /16
```

## Give devices names and tags

The whole point of ipam is that the names *stick* — they survive rescans,
restarts, and imports.

```sh
# name it, tag it, and mark it reserved/static
ipam set 192.168.0.11 --name nas-01 --tag storage --tag synology --reserved

# add a note
ipam set 192.168.0.11 --note "backup target, off between 02:00-06:00"

# clear a field with an empty string
ipam set 192.168.0.11 --name ""
```

`ipam set` creates a host entry if the address isn't in the cache yet, so you
can pre-name an address before the device even appears.

In the TUI, select a host and press `e` to edit name/note/tags inline.

## Answer everyday questions

```sh
ipam list --online              # who's awake right now?
ipam show 192.168.0.11          # everything known about one host
ipam list synology              # case-insensitive search across every field
ipam list infra                 # matches tags too (filter scans every field)
ipam stats                      # per-subnet utilization
ipam next-free                  # the next unallocated address
```

Filtering (`ipam list <term>`) matches case-insensitively against **ip, mac,
hostname, name, note, vendor, and tags** — one search box, every field.

## Homelab workflows

**A new device appeared — what is it?**

```sh
ipam scan && ipam list --online
ipam show 192.168.0.48          # vendor from OUI, open ports, history
ipam ports 192.168.0.48
ipam set 192.168.0.48 --name "kitchen-esp" --tag iot
```

**Provisioning a new VM and need a static IP:**

```sh
ipam next-free                  # → 192.168.0.23
ipam set 192.168.0.23 --name vm-03 --tag compute --reserved
```

**Wake the NAS before the backup job:**

```sh
ipam wake 192.168.0.50 && sleep 30 && ipam ports 192.168.0.50 --ports 22,445
```

**Audit what's exposed on your LAN:**

```sh
for ip in $(ipam list --json --online | jq -r '.[].ip'); do
  ipam ports "$ip" --json | jq -c '{ip, ports}'
done
```

**Get alerted when address space runs low (cron):**

```sh
# 0 6 * * *  ipam stats --json | jq -e '.[] | select(.free < 20)' >/dev/null && notify-send "ipam: subnet running low"
```

## Back up and move your address book

Everything lives in one JSON file, so backups are trivial — but ipam also
understands its own format:

```sh
ipam export hosts.json          # annotations + history + ports
ipam import hosts.json          # on the new machine (merges per-field)
ipam export --csv hosts.csv     # for the spreadsheet people
```

`export` includes tombstones (forgotten hosts) so a backup round-trips
losslessly; `import` merges rather than replaces, so importing onto an existing
cache won't clobber newer local data.

## Configuration

ipam works with zero config. Everything optional lives in
`~/.config/ipam/config.json` (honoring `XDG_CONFIG_HOME`):

```json
{
  "theme": "nord",
  "ports": [22, 80, 443, 8006, 9090],
  "auto_rescan_secs": 300,
  "routers": [
    { "name": "virgin", "url": "https://192.168.0.1", "verify_tls": false }
  ]
}
```

| Key | Meaning |
|---|---|
| `theme` | Default theme (see `ipam themes`) |
| `ports` | Port list used by `ipam ports` and TUI `p` |
| `auto_rescan_secs` | Auto-rescan interval in the TUI (`a` to toggle) |
| `routers` | Router integrations — see [Router integrations](router-integration.md) |

A corrupt or missing config simply falls back to defaults (with a warning), so
a typo can never brick ipam.

## Where your data lives

| File | Purpose |
|---|---|
| `~/.local/state/ipam/hosts.json` | The cache snapshot — hosts, annotations, history. Atomic writes. |
| `~/.config/ipam/config.json` | Theme, port list, auto-rescan interval, routers |

Both honor `XDG_STATE_HOME` / `XDG_CONFIG_HOME`.

## Next steps

- [TUI guide](tui-guide.md) — master the interactive UI
- [CLI reference](cli-reference.md) — every command and JSON shape
- [Router integrations](router-integration.md) — pull reservations from a Virgin Media hub
- [JSON contract](json-contract.md) — script against the stable API
