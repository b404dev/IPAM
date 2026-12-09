# ipam documentation

Everything you need to run, script, and extend **ipam** — a rootless IP
address manager for homelabbers and small network operators.

## Guides

| Document | What's inside |
|---|---|
| [Getting started](getting-started.md) | Install, first scan, and daily homelab workflows |
| [TUI guide](tui-guide.md) | The terminal UI: key map, views, overlays, bulk operations |
| [CLI reference](cli-reference.md) | Every command, flag, and JSON output shape |

## Reference

| Document | What's inside |
|---|---|
| [JSON contract](json-contract.md) | The stable public API — host fields and output shapes |
| [Router integrations](router-integration.md) | Virgin Media setup, security model, and adding your own router |
| [Architecture](architecture.md) | Module map, the scan pipeline, and merge-safe persistence |
| [Contributing](contributing.md) | The code-quality bar, change recipes, and extension guides |

## The 30-second mental model

ipam is **one Rust binary with two faces** — a `ratatui` TUI and a
`jq`-friendly CLI — over a single in-memory cache backed by one JSON snapshot:

```
        ┌─────────────┐        ┌─────────────┐
        │  TUI (ratatui) │      │  CLI (clap) │
        └──────┬──────┘        └──────┬──────┘
               │     merge_save       │
               └──────────┬───────────┘
                          ▼
             ~/.local/state/ipam/hosts.json   (atomic, locked, 3-way merge)
                          ▲
                          │
        ┌─────────────────┴─────────────────┐
        │  scan (ping/ARP/mDNS/rDNS/TLS)    │
        │  router sync (Virgin Media REST)  │
        └───────────────────────────────────┘
```

Start with [Getting started](getting-started.md), or jump straight to the
[architecture](architecture.md) if you want to understand how it works before
you use it.
