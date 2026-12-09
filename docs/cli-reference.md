# CLI reference

Every command shares the same contract: with `--json`, **stdout carries only
JSON** and everything else goes to stderr, so `ipam … --json | jq …` always
works. Colors auto-disable when piped. Exit codes are `0` success · `1` error
· `2` usage (clap).

```
ipam [--json] [--theme NAME] <command> [args]
```

## Global flags

| Flag | Meaning |
|---|---|
| `--json` | Emit JSON on stdout (logs/progress go to stderr) |
| `--theme NAME` | Override the color theme for this invocation (`ipam themes` lists names) |

With **no subcommand** (or `ipam tui`), ipam launches the TUI.

## Commands

### `scan`

Sweep local subnets (or one `--cidr`) and refresh the cache.

```sh
ipam scan
ipam scan --cidr 192.168.1.0/24
```

Auto-detect skips subnets larger than `/20` (docker bridges); an explicit
`--cidr` may go up to `/16`.

- **JSON:** an array of host objects (the merged cache view, sorted by IP).

### `list`

Cached hosts, as a themed table (or JSON).

```sh
ipam list
ipam list --online
ipam list synology          # case-insensitive match across every field
```

- `--online` — only hosts up as of the last scan.
- positional `FILTER` — free-text match on ip/mac/hostname/name/note/vendor/tags.
- **JSON:** an array of host objects.

### `show`

Everything known about one host, as a detail block (or JSON object).

```sh
ipam show 192.168.0.11
```

- **JSON:** a single host object.

### `set`

Annotate a host — creating it if unknown. Multiple flags may be combined.

```sh
ipam set <ip> [--name N] [--note N] [--tag T]… [--mac M] [--reserved | --unreserved]
```

| Flag | Meaning |
|---|---|
| `--name` | Friendly name (`""` clears) |
| `--note` | Free-form note (`""` clears) |
| `--tag` | Tag, repeatable — **replaces** the existing tag set (`--tag ""` clears) |
| `--mac` | Set the MAC manually (`aa:bb:cc:dd:ee:ff`; `""` clears). Handy for local interfaces, which never appear in ARP |
| `--reserved` | Mark reserved/static |
| `--unreserved` | Clear the reserved mark |

Setting a MAC also recomputes the vendor from the OUI table. Setting any
annotation un-forgets a tombstoned host.

- **JSON:** the updated host object.

### `forget`

Hide a host (tombstone). Annotations are kept; a rescan restores it.

```sh
ipam forget 192.168.0.48
```

- **JSON:** `{"forgotten": "<ip>"}`.

### `ports`

Rootless TCP connect probe of a host's ports.

```sh
ipam ports 192.168.0.11                       # default homelab port list
ipam ports 192.168.0.11 --ports 22,80,443
```

- `--ports a,b,c` — comma-separated (default: `ports` from config).
- **JSON:** the updated host object (with fresh `ports`/`ports_at`).

### `wake`

Send a Wake-on-LAN magic packet. The MAC is taken from the cache.

```sh
ipam wake 192.168.0.50
```

- **JSON:** `{"woken": "<ip>", "mac": "<mac>"}`.

### `next-free`

The first unallocated address in the local subnets (or a `--cidr`). Forgotten
hosts count as released; known-but-offline hosts still count as allocated.

```sh
ipam next-free
ipam next-free --cidr 10.0.0.0/24
```

- **JSON:** `{"ip": "<ip>"}`.

### `stats`

Per-subnet utilization.

```sh
ipam stats
ipam stats --cidr 192.168.1.0/24
```

- **JSON:** an array of `{net, usable, known, online, reserved, free, used_pct}`.

### `export`

Dump the full cache as JSON (default) or CSV, to stdout or a file. Includes
tombstones, so it round-trips losslessly.

```sh
ipam export
ipam export hosts.json
ipam export --csv hosts.csv
```

### `import`

Merge a JSON export back in. Imports merge per-field — annotations from the
file win, scan data fills gaps, and newer local sightings are kept. The
`forgotten` flag is only carried when the file explicitly contains it, so old
backups never resurrect tombstones.

```sh
ipam import hosts.json
```

- **JSON:** `{"imported": <n>}`.

### `themes`

List the built-in themes (the configured one is marked `●`).

```sh
ipam themes
```

- **JSON:** an array of theme names.

### `completions`

Generate shell completions.

```sh
ipam completions bash
ipam completions zsh
ipam completions fish
ipam completions elvish
ipam completions powershell
```

### `router`

Manage router integrations. See [Router integrations](router-integration.md)
for setup, security, and troubleshooting.

```sh
ipam router list
ipam router test [NAME] [--password …]
ipam router sync [NAME] [--password …]
ipam router reserve <IP> [NAME] [--mac …] [--password …]
ipam router unreserve <MAC> [NAME] [--password …]
```

- `NAME` defaults to `virgin`.
- **JSON:**
  - `list` → array of `{name, url, verify_tls, timeout_seconds}`
  - `test` → the test report object (`{router, base_url, reachable, authenticated, login_details, message}`)
  - `sync` → the sync report object (`{router, reservations_found, devices_found, records_created, records_updated, conflicts, errors, dhcp}`)
  - `reserve` → `{"reserved": ip, "mac": mac, "router": name}`
  - `unreserve` → `{"unreserved": mac, "router": name}`

## jq recipes

```sh
# every IP that's up right now
ipam scan --json | jq -r '.[].ip'

# name + vendor of all reserved (static) infrastructure
ipam list --json | jq -r '.[] | select(.reserved) | "\(.name)\t\(.vendor)"'

# hosts with SSH open
ipam list --json | jq -r '.[] | select(.ports | index(22)) | .ip'

# wifi-ish devices: RTT over 3ms
ipam list --json | jq -r '.[] | select(.rtt_ms > 3) | "\(.ip) \(.rtt_ms)ms"'

# utilization as a monitoring check
ipam stats --json | jq '.[] | select(.free < 20) | .net'

# diff your network against yesterday
ipam export yesterday.json
ipam scan --json | jq -r '.[].ip' | sort > today.txt
jq -r '.[].ip' yesterday.json | sort | comm -13 - today.txt   # new devices

# count devices per vendor
ipam list --json | jq -r '.[].vendor // "unknown"' | sort | uniq -c | sort -rn

# a compact host → name → tags mapping
ipam list --json | jq -r '.[] | "\(.ip)\t\(.name // "-")\t\(.tags | join(","))"'
```

## Exit codes & scripting

```sh
ipam stats --json > /tmp/stats.json || {
  case $? in
    1) echo "runtime error" ;;
    2) echo "usage error"   ;;
  esac
}
```

All JSON output is pretty-printed with a trailing newline and is safe to pipe.
Progress and warnings never touch stdout — they go to stderr, so redirection
into files or `jq` is always clean.
