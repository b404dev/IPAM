# Contributing

ipam is built to be **extended**, and the bar for merging is deliberately
high: this is a small tool whose users trust it with their network. Thank you
for helping keep it that way.

## The code-quality bar

Every change — no matter how small — must leave the tree clean:

```sh
cargo fmt                        # always format
cargo clippy -- -D warnings      # zero warnings, treated as errors
cargo test                       # 71 tests, all passing
```

If you touched the TUI (`src/tui.rs`), also run the pty smoke test:

```sh
python3 scripts/tui_smoke.py
```

A change isn't done until all four are green. Toolchain lives in `~/.cargo`
(rustup); if `cargo` isn't on your `PATH`, `. "$HOME/.cargo/env"`.

## Project rules (KISS)

- **No async runtime.** std threads + `mpsc` only.
- **No new dependency without a one-line justification** in `Cargo.toml`.
  Prefer std.
- **Flat modules, no nesting.** No trait abstraction unless two callers exist.
- **Every user action gives visible feedback** — a toast line in the TUI,
  output in the CLI.
- **Every key is documented** in the footer **and** the help overlay.
- **Destructive bulk actions confirm** and list their targets; single `forget`
  is a tombstone (annotations survive, rescan restores).
- **Every TUI save goes through `persist()`** (merge-save) and toasts failures.
  Never `let _ = store::save(…)`.
- **The JSON contract is additive.** Add fields, never rename or remove them.

## How to add things

These recipes are the fastest path from idea to merged code.

### Add a CLI subcommand

1. Add a variant in `src/cli.rs` (the doc comment becomes the help text).
2. Handle it in `main.rs::run_command`. Load with `store::load()`, mutate,
   `save_merged(...)`, output via `output::*` honoring `--json`.
3. JSON branch prints **only** JSON to stdout; the human branch uses tables.
4. Add a unit test if you added logic.

### Add a TUI key

1. Add a match arm in `tui.rs::App::on_key`, respecting overlay priority.
2. Add it to the `keybar` pairs **and** the help overlay — an undocumented key
   doesn't exist UX-wise.
3. Mutations must persist (via `persist()`) and set a toast.

### Add a `Host` field

1. Add the field to `Host` in `src/model.rs` with `#[serde(default)]` (old
   snapshots must load). Never rename or remove a field.
2. Handle it in `merge_scan` and `merge_import` if scan/import should carry it.
3. Surface it in `output::host_detail`, the TUI detail pane, the edit overlay /
   `ipam set` (if user-editable), and `hosts_csv`.
4. Extend the `json_contract_fields` test in `src/output.rs` — this is what
   keeps the public API honest.

### Add a theme

Append a `Theme` entry in `src/theme.rs` (all colors `rgb(0x…)`). The picker,
`ipam themes`, and `--theme` pick it up automatically.

## Screenshots & demo data

Screenshots are generated from a **synthetic network**, never a real one:

```sh
python3 scripts/make_demo_screenshots.py              # regenerate docs/tui.svg + docs/themes.svg
python3 scripts/make_demo_screenshots.py --dump-demo  # write demo/hosts.json
```

The script seeds a throwaway `XDG_STATE_HOME` with the curated demo network,
runs the real TUI in a pty at a fixed size, reconstructs the screen (with
colors) from the ANSI stream, and emits SVG. The demo dataset uses only
**documentation IPs** (`192.0.2.0/24`, RFC 5737 TEST-NET-1) and **synthetic MAC
suffixes** (a real public OUI prefix + `:00:00:0X`), so a screenshot can never
leak a real device.

Rules:

- **Never screenshot a real network.** Real MACs, IPs, and hostnames must not
  appear in any committed image.
- **Regenerate, don't hand-edit.** When the TUI changes, re-run the script so
  the screenshots stay truthful and deterministic.
- **Extend the demo dataset** in `scripts/make_demo_screenshots.py` (the single
  source of truth), then re-dump `demo/hosts.json`.

## Adding a router backend

This is the most-requested extension. It's deliberately tractable: the router
HTTP layer is a single trait, and all the hard parts (session cleanup, retry-on-
expiry, per-router locking, merge-save) are already shared.

### 1. Understand the seam

In `src/virgin.rs`, `Api` is the contract:

```rust
trait Api {
    fn login(&self) -> Result<Session, RouterError>;
    fn reservations(&self, session: &Session) -> Result<Vec<Reservation>, RouterError>;
    fn hosts(&self, session: &Session) -> Result<Vec<Device>, RouterError>;
    fn dhcp(&self, session: &Session) -> Result<DhcpSettings, RouterError>;
    fn reserve(&self, session: &Session, mac: &str, ip: &str) -> Result<(), RouterError>;
    fn unreserve(&self, session: &Session, mac: &str) -> Result<(), RouterError>;
    fn logout(&self, session: &Session);
}
```

`run_authed`, `with_session_write`, and `apply_sync` sit *above* this trait and
don't care which router is underneath. `apply_sync` folds `Reservation`s and
`Device`s into the cache with the correct semantics (never delete, never mark
offline, surface conflicts) — you get that for free.

### 2. Add your backend

Create `src/<make>.rs` modelled on `src/virgin.rs`:

- A `Client` that talks HTTP (or whatever protocol your router speaks) and
  implements `Api`. For HTTP, `ureq` + `rustls`/`ring` is already a
  dependency — reuse it.
- Parsers that turn your router's responses into `Reservation`, `Device`, and
  `DhcpSettings`. Make them tolerant: the router is often inconsistent (see
  `str_of`, which accepts string-or-number fields).
- Keep credentials in a `Secret` (see the next section) — copy the redaction
  pattern exactly.

### 3. Wire it into the CLI and config

- Add a `RouterConfig` entry flow: extend `resolve_router` (or add a parallel
  resolver) so `ipam router sync <name>` finds your backend by name.
- Extend the `RouterCommand` match arms in `main.rs` to call your backend's
  `sync_router` / `reserve_router` / `unreserve_router` equivalents, reusing
  the same `SyncReport`/`TestReport` shapes so `--json` stays consistent.
- Document it in `docs/router-integration.md` and `.env.example`.

### 4. Test it like `virgin.rs` is tested

`virgin.rs`'s tests are the model to copy: fixture JSON from real responses,
a `FakeApi` for session-cleanup assertions, idempotence, conflict handling,
and **secret-redaction** tests that assert no token/password leaks into a
`Debug` or error string.

## Security discipline

If your change touches credentials, endpoints, or the snapshot:

- **Passwords and tokens never appear in logs, errors, config files, or the
  snapshot.** Wrap them in `Secret` and only `expose()` at the exact call site
  that needs them.
- **Never echo a response body on a failure path** — a success-shaped body can
  carry a token.
- **Always log out**, even on read/write failure and after a re-login (there's
  a shared helper for this — reuse it).
- **Scope TLS verification per router**, never globally.
- Serialize operations with the per-router lockfile so concurrent runs can't
  collide.

## Reporting issues

Found a bug or want a feature? Open an issue with:

1. `ipam --version` and your Linux distro.
2. The command you ran (or the TUI keystroke), and the output.
3. If it's about scanning or routers, what you saw vs. what you expected.

**Please don't paste your real snapshot or config** — they contain MACs and
hostnames, and config may reference credentials. Redact first, or reproduce
with `export` output scrubbed.
