# JSON contract

ipam's JSON output is a **stable public API**. `jq` pipelines, shell scripts,
and integrations depend on it — so it changes only *additively*.

> **Rule:** fields are only ever **added**. Nothing is renamed, removed, or
> re-typed. Old snapshots and old scripts keep working against new binaries.

## Why a contract matters

Most tools' JSON is an afterthought that drifts between releases. ipam treats
it as the primary interface for scripting:

- `--json` puts **only JSON on stdout** — progress, warnings, and errors go to
  stderr, so pipes and redirections never break.
- The **on-disk snapshot** (`hosts.json`) uses the same field names as the
  API, so `export` and the cache are interchangeable.
- A unit test (`json_contract_fields`) asserts every field is present on a
  freshly-created host — regressions fail the build.

## The `Host` object

This is the shape of every host, in `scan`, `list`, `show`, `set`, `ports`,
`export`, and the on-disk snapshot.

| Field | Type | Meaning |
|---|---|---|
| `ip` | string | Address (the cache key) |
| `mac` | string \| null | From the ARP harvest (lowercase `aa:bb:cc:dd:ee:ff`) |
| `hostname` | string \| null | mDNS `.local` name → reverse DNS → gateway DHCP/DNS → TLS cert |
| `name` | string \| null | Your friendly name |
| `note` | string \| null | Your free-form note |
| `tags` | string[] | Your labels |
| `reserved` | bool | Static/reserved ★ mark |
| `online` | bool | As of the last completed scan |
| `last_seen` | number \| null | Unix seconds of the last scan sighting |
| `vendor` | string \| null | OUI lookup (curated offline table) |
| `rtt_ms` | number \| null | Ping round-trip (ms) from the last scan |
| `first_seen` | number \| null | Unix seconds of the first sighting |
| `seen_count` | number | In how many scans this host appeared |
| `ports` | number[] | Open TCP ports from the last probe |
| `ports_at` | number \| null | Unix seconds of the last probe |
| `forgotten` | bool | Tombstone — hidden everywhere, annotations kept |
| `source_router` | string \| null | Router that last provided a reservation/observation |
| `last_sync` | number \| null | Unix seconds of the last router sync touching this host |
| `last_observed` | number \| null | Unix seconds the router last reported it connected |

Every field carries `#[serde(default)]`, so a snapshot written by any older
version still loads — missing fields become `null`/`false`/`[]`, never a crash.

### Example

```json
{
  "ip": "192.168.0.11",
  "mac": "bc:24:11:00:00:01",
  "hostname": null,
  "name": "node-01",
  "note": null,
  "tags": ["infra", "proxmox"],
  "reserved": true,
  "online": true,
  "last_seen": 1796646128,
  "vendor": "Proxmox",
  "rtt_ms": 0.12,
  "first_seen": 1796645128,
  "seen_count": 14,
  "ports": [22, 8006],
  "ports_at": 1796646130,
  "forgotten": false,
  "source_router": "virgin",
  "last_sync": 1796646000,
  "last_observed": 1796646120
}
```

## Output shapes by command

| Command | JSON shape |
|---|---|
| `scan` | **array** of host objects |
| `list` | **array** of host objects |
| `show` | **object** (one host) |
| `set` | **object** (one host, after the edit) |
| `ports` | **object** (one host, with fresh `ports`/`ports_at`) |
| `forget` | `{"forgotten": "<ip>"}` |
| `wake` | `{"woken": "<ip>", "mac": "<mac>"}` |
| `next-free` | `{"ip": "<ip>"}` |
| `stats` | **array** of `{net, usable, known, online, reserved, free, used_pct}` |
| `export` | **array** of host objects (includes tombstones) |
| `import` | `{"imported": <n>}` |
| `themes` | **array** of theme-name strings |
| `router list` | **array** of `{name, url, verify_tls, timeout_seconds}` |
| `router test` | `{router, base_url, reachable, authenticated, login_details, message}` |
| `router sync` | `{router, reservations_found, devices_found, records_created, records_updated, conflicts[], errors[], dhcp}` |
| `router reserve` | `{"reserved": ip, "mac": mac, "router": name}` |
| `router unreserve` | `{"unreserved": mac, "router": name}` |

## `stats` objects

```json
{ "net": "192.168.0.0/24", "usable": 254, "known": 21, "online": 19,
  "reserved": 3, "free": 233, "used_pct": 8 }
```

| Field | Meaning |
|---|---|
| `net` | Subnet (CIDR) |
| `usable` | Addressable hosts in the subnet |
| `known` | Hosts in the cache (forgotten excluded) |
| `online` | Of those, up as of the last scan |
| `reserved` | Of those, marked reserved ★ |
| `free` | `usable - known` |
| `used_pct` | `known / usable` (integer percent) |

## The on-disk snapshot

`~/.local/state/ipam/hosts.json` is a plain JSON **array** of `Host` objects
(the same shape as `export`). It's human-readable, atomic (written to a
process-unique temp file then renamed), and the single source of truth for
both the TUI and the CLI.

- A corrupt snapshot is renamed to `hosts.json.corrupt` (never silently
  overwritten) and ipam starts empty with a warning.
- Writes are serialized across processes by an `O_EXCL` lockfile, and merged
  per-field against disk — so two simultaneous writers lose nothing.

## CSV export

`ipam export --csv` emits an RFC-4180-ish header row:

```
ip,mac,vendor,hostname,name,note,tags,reserved,online,rtt_ms,ports,ports_at,first_seen,last_seen,seen_count,forgotten,source_router,last_sync,last_observed
```

List-valued fields (`tags`, `ports`) are joined with `;`. Values containing
commas, quotes, or newlines are quoted.

## Stability guarantees

1. **Field names and types are forever.** Adding a field is fine; changing one
   is a breaking change that must not happen.
2. **Null vs. absent.** A nullable field is `null` when unknown, never omitted.
3. **The snapshot and the API agree.** `export` and the cache are the same
   shape, so backups are interchangeable with the API.
4. **Noise never pollutes stdout.** Logs, progress, and warnings are stderr.

If you're extending ipam, read the field-addition recipe in
[Contributing](contributing.md#adding-a-host-field) — it walks through every
place a new field must be wired, including this contract test.
