# Router integrations

ipam can talk to your router: import DHCP reservations as reserved hosts,
enrich them with the connected-device names the router knows, and reserve an
address as a static lease — all without leaving the terminal.

> **⚠️ Current scope.** This release ships **one backend: Virgin Media hubs**
> (the Liberty Global / Sagemcom REST API — Hub 3, 4, 5, and similar). The
> backend is isolated behind a single trait, so adding your make and model is
> a well-defined, ~200-line task. **If you'd like your router supported, see
> [Contributing → Adding a router backend](contributing.md#adding-a-router-backend).**

## What the integration does

- **Read-only by default.** `sync` and `test` never change router settings.
- **Runs from the backend.** Every request is made by ipam itself — nothing is
  scraped from a browser, so credentials and tokens never pass through a
  frontend, and can be kept out of config files entirely.
- **Idempotent.** `sync` is safe to re-run and safe to cron.

## Supported routers

| Make | API | Notes |
|---|---|---|
| Virgin Media Hub 3 / 4 / 5 | Liberty Global / Sagemcom REST (`/rest/v1/…`) | Fully supported (sync + reserve + unreserve) |

The built-in default router is named `virgin` and targets `https://192.168.0.1`
— the hub's default address.

## Configuration

Routers live in `~/.config/ipam/config.json` under `routers`:

```json
{
  "theme": "nord",
  "ports": [22, 80, 443, 8006, 9090],
  "auto_rescan_secs": 300,
  "routers": [
    {
      "name": "virgin",
      "url": "https://192.168.0.1",
      "verify_tls": false,
      "timeout_seconds": 15,
      "env_prefix": "VIRGIN_ROUTER"
    }
  ]
}
```

| Field | Meaning |
|---|---|
| `name` | Short name used by `ipam router test/sync <name>` |
| `url` | Base URL (no trailing slash) |
| `verify_tls` | Verify the router's TLS cert. Set `false` for self-signed hubs |
| `timeout_seconds` | Per-request timeout (default 15) |
| `env_prefix` | Env-var prefix for `_URL`, `_VERIFY_TLS`, `_TIMEOUT_SECONDS`, `_PASSWORD` |

### Credentials

The settings password is **never** stored in config. It is resolved, in order,
from:

1. `--password` on the command line,
2. the ` <env_prefix>_PASSWORD` environment variable,
3. a `.env` file (current directory, then `~/.config/ipam/.env`).

```sh
export VIRGIN_ROUTER_PASSWORD='…'
ipam router sync virgin
```

A ready-to-fill template ships as [`.env.example`](../.env.example) — copy it
to `.env` (gitignored) and fill in your password. Environment variables also
override `url`, `verify_tls`, and `timeout_seconds` via
`VIRGIN_ROUTER_URL`, `VIRGIN_ROUTER_VERIFY_TLS`, and
`VIRGIN_ROUTER_TIMEOUT_SECONDS`.

With **no** `routers` configured, the built-in `virgin` entry is used, driven
entirely by those `VIRGIN_ROUTER_*` variables.

## Commands

```sh
ipam router list                          # which routers are configured?
ipam router test virgin                   # can we reach it and log in?
ipam router sync virgin                   # import reservations + enrich with devices
ipam router sync --json | jq '{created: .records_created, conflicts: .conflicts}'
ipam router reserve 192.168.0.200 --mac aa:bb:cc:dd:ee:ff
ipam router unreserve aa:bb:cc:dd:ee:ff
```

### `router test`

Reaches the router, attempts a login, and reports:

```
router:        virgin
url:           https://192.168.0.1
reachable:     true
authenticated: true
```

Authentication outcomes (bad password, another admin session active) are
*reported*, not errors, so `test` is a clean diagnostic. Only transport-level
failures return a non-zero exit.

### `router sync`

Logs in, reads, and **always logs out** — even when a read fails or the
session expires mid-flight (retried once). For each DHCP reservation:

- imports it as a reserved ★ host (MAC + IP), matched against the router's
  DHCP pool;
- enriches a matching host with the device hostname the router reports —
  **only when the host has none**, so your `name`/`note`/`tags` are untouched;
- records `source_router` and `last_sync`/`last_observed`;
- **never** deletes records, marks hosts offline, or treats a connected device
  as proof of a static assignment (observations only enrich);
- surfaces conflicting IP↔MAC mappings for review instead of silently
  overwriting them.

```
router:       virgin
reservations: 3
devices:      2
created:      2
updated:      1
dhcp pool:    192.168.0.10 - 192.168.0.254  (mask 255.255.255.0, lease 86400s, enabled)
```

Reservations appear in the TUI's **DHCP view** (press `Tab` to switch).

### `router reserve` / `router unreserve`

`reserve` adds a static DHCP lease (the one write the integration performs) and
reflects it in the cache immediately. The MAC may be explicit, or taken from
the cache:

```sh
ipam router reserve 192.168.0.200 --mac aa:bb:cc:dd:ee:ff
ipam router reserve 192.168.0.200          # MAC from the cache
```

The MAC is validated — must be a six-octet **unicast** address (the router
rejects multicast) — and IPv4-only. `unreserve` removes a reservation by MAC
and clears the local `reserved` flag on any host carrying it.

In the TUI, `r` reserves the selected host(s) on the router (and `r` again
unreserves). If the password isn't in the environment, the TUI prompts once
and keeps it in memory for the session — it is never persisted or logged.

## Security model

- **Secrets are redacted at the type level.** The password and the session
  token live inside a `Secret` whose `Debug`/`Display` print `<redacted>`;
  the raw value is reachable only at the exact call site that needs it. Tests
  assert a token can never leak into an error message.
- **The logout URL embeds the token** in its path, so it is constructed but
  never logged.
- **`verify_tls` is scoped** to that router's HTTP client only — never global.
- **Operations are serialized per router** by a lockfile, so concurrent
  `sync`/`test`/`reserve` runs can't collide.

## Troubleshooting

| Symptom | Cause & fix |
|---|---|
| `a user is already logged in to the router's admin interface` | The hub allows one admin session (HTTP 503). Log out of the router's web UI and retry. |
| `TLS verification failed … self-signed certificate` | Set `verify_tls: false` for this router (or `VIRGIN_ROUTER_VERIFY_TLS=false`). |
| `invalid settings password` | Wrong settings password — check `<env_prefix>_PASSWORD`. |
| `router request timed out` | Raise `timeout_seconds`, or confirm the hub is reachable at `url`. |
| `no settings password for router 'virgin'` | Set `VIRGIN_ROUTER_PASSWORD`, pass `--password`, or add it to `.env`. |
| `another sync is already running for router 'virgin'` | A concurrent op holds the per-router lock. It clears on its own; a stale lock is auto-broken after 10 minutes. |
| `another admin session is active (HTTP 503)` | The hub rejects a second login — close the web UI session. |
| `conflict: IP … is already mapped to MAC …` | ipam found a mismatch between the router and your cache and left your data untouched — review and resolve manually. |

## Adding your own router

The backend is a single trait (`Api`) with six methods (`login`, `reservations`,
`hosts`, `dhcp`, `reserve`, `unreserve`, `logout`), and the orchestration
(session cleanup, retry-on-expiry, locking, merge-save) is shared and
backend-agnostic. Implementing a new router is mostly HTTP + JSON parsing. The
full walkthrough, including a stub to copy and how to wire it into the CLI, is
in [Contributing → Adding a router backend](contributing.md#adding-a-router-backend).
