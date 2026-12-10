//! ipam — tiny IPAM for your LAN. One binary, two faces:
//! a jq-friendly CLI and a ratatui TUI over the same in-memory cache.

mod cli;
mod clip;
mod config;
mod dns;
mod mdns;
mod model;
mod net;
mod output;
mod scan;
mod splash;
mod store;
mod theme;
mod tls;
mod tui;
mod virgin;

use std::io::{self, IsTerminal, Write};
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::Parser;

use cli::{Cli, Command, RouterCommand};
use model::Host;
use scan::ScanEvent;
use theme::Theme;

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ipam: {e:#}");
            ExitCode::FAILURE
        }
    }
}

/// Resolve the theme: --theme flag > config > default.
fn resolve_theme(flag: Option<&str>, cfg: &config::Config) -> Result<&'static Theme> {
    let name = flag.unwrap_or(&cfg.theme);
    theme::by_name(name).with_context(|| {
        format!(
            "unknown theme '{name}' (available: {})",
            theme::THEMES
                .iter()
                .map(|t| t.name)
                .collect::<Vec<_>>()
                .join(", ")
        )
    })
}

fn run(cli: Cli) -> Result<()> {
    let cfg = config::load();
    match cli.command {
        None | Some(Command::Tui) => tui::run(cli.theme.as_deref()),
        Some(ref cmd) => {
            let t = resolve_theme(cli.theme.as_deref(), &cfg)?;
            run_command(cmd, cli.json, t, &cfg)
        }
    }
}

fn run_command(cmd: &Command, json: bool, t: &Theme, cfg: &config::Config) -> Result<()> {
    match cmd {
        Command::Scan { cidr } => cmd_scan(cidr.as_deref(), json, t),
        Command::List { online, filter } => {
            let cache = store::load();
            let hosts = cache.filtered(filter.as_deref().unwrap_or(""), *online);
            if json {
                output::hosts_json(&hosts)?;
            } else {
                output::hosts_table(&hosts, t);
            }
            Ok(())
        }
        Command::Show { ip } => {
            let cache = store::load();
            if cache.hosts.get(ip).is_some_and(|h| h.forgotten) {
                bail!("{ip} is forgotten — run `ipam scan` to restore it (annotations kept)");
            }
            let h = cache
                .hosts
                .get(ip)
                .filter(|h| !h.forgotten)
                .ok_or_else(|| anyhow::anyhow!("{ip} not in cache — run `ipam scan` first"))?;
            if json {
                output::host_json(h)?;
            } else {
                output::host_detail(h, t);
            }
            Ok(())
        }
        Command::Set {
            ip,
            name,
            note,
            tag,
            mac,
            reserved,
            unreserved,
        } => {
            let mut cache = store::load();
            let baseline = cache.clone();
            let h = cache.hosts.entry(*ip).or_insert_with(|| Host::new(*ip));
            if let Some(n) = name {
                h.name = non_empty(n.clone());
            }
            if let Some(n) = note {
                h.note = non_empty(n.clone());
            }
            if !tag.is_empty() {
                // --tag "" clears the tag set; blank entries are dropped.
                h.tags = tag
                    .iter()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
            if let Some(m) = mac {
                if m.trim().is_empty() {
                    h.mac = None;
                    h.vendor = None;
                } else {
                    let bytes = net::mac_bytes(m).ok_or_else(|| {
                        anyhow::anyhow!("invalid MAC '{m}' (expected aa:bb:cc:dd:ee:ff)")
                    })?;
                    let canon = bytes
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<Vec<_>>()
                        .join(":");
                    h.vendor = net::vendor(&canon).map(String::from);
                    h.mac = Some(canon);
                }
            }
            if *reserved {
                h.reserved = true;
            }
            if *unreserved {
                h.reserved = false;
            }
            h.forgotten = false; // setting annotations un-forgets
            let h = h.clone();
            save_merged(&cache, &baseline, &[*ip])?;
            if json {
                output::host_json(&h)?;
            } else {
                output::host_detail(&h, t);
            }
            Ok(())
        }
        Command::Forget { ip } => {
            let mut cache = store::load();
            let baseline = cache.clone();
            let h = cache
                .hosts
                .get_mut(ip)
                .filter(|h| !h.forgotten)
                .ok_or_else(|| anyhow::anyhow!("{ip} not in cache"))?;
            // Tombstone: hide the host but keep annotations so a rescan
            // restores them.
            h.forgotten = true;
            h.online = false;
            save_merged(&cache, &baseline, &[*ip])?;
            if json {
                println!("{{\"forgotten\": \"{ip}\"}}");
            } else {
                println!("forgot {ip} — annotations kept, rescan restores");
            }
            Ok(())
        }
        Command::Ports { ip, ports } => {
            let mut cache = store::load();
            let baseline = cache.clone();
            let ports = if ports.is_empty() {
                cfg.ports.clone()
            } else {
                ports.clone()
            };
            if !json && io::stderr().is_terminal() {
                eprintln!("probing {} ports on {ip}…", ports.len());
            }
            let open = net::scan_ports(*ip, &ports, Duration::from_millis(400));
            let h = cache.hosts.entry(*ip).or_insert_with(|| Host::new(*ip));
            h.ports = open.clone();
            h.ports_at = Some(model::now());
            let h = h.clone();
            save_merged(&cache, &baseline, &[*ip])?;
            if json {
                output::host_json(&h)?;
            } else if open.is_empty() {
                println!("{ip}: no open ports found ({} probed)", ports.len());
            } else {
                println!("{ip}: {} open port(s)", open.len());
                for p in &open {
                    match net::port_name(*p) {
                        Some(n) => println!("  {p:>5}/tcp  {n}"),
                        None => println!("  {p:>5}/tcp"),
                    }
                }
            }
            Ok(())
        }
        Command::Wake { ip } => {
            let cache = store::load();
            let h = cache
                .hosts
                .get(ip)
                .filter(|h| !h.forgotten)
                .ok_or_else(|| anyhow::anyhow!("{ip} not in cache — run `ipam scan` first"))?;
            let mac = match h.mac.as_deref() {
                Some(m) => m,
                None if scan::is_local_ip(*ip) => bail!(
                    "{ip} is a local interface — its MAC never appears in ARP. \
                     Set it manually first: ipam set {ip} --mac aa:bb:cc:dd:ee:ff"
                ),
                None => bail!("no MAC known for {ip} — run `ipam scan` first"),
            };
            net::wake(mac)?;
            if json {
                println!("{{\"woken\": \"{ip}\", \"mac\": \"{mac}\"}}");
            } else {
                println!("magic packet sent to {mac} ({ip})");
            }
            Ok(())
        }
        Command::NextFree { cidr } => {
            let nets = scan::resolve_subnets(cidr.as_deref())?;
            let cache = store::load();
            let ip = cache
                .next_free(&nets)
                .ok_or_else(|| anyhow::anyhow!("no free addresses in the scanned subnets"))?;
            if json {
                println!("{{\"ip\": \"{ip}\"}}");
            } else {
                println!("{ip}");
            }
            Ok(())
        }
        Command::Stats { cidr } => {
            let nets = scan::resolve_subnets(cidr.as_deref())?;
            let cache = store::load();
            let stats = cache.stats(&nets);
            if json {
                let out = io::stdout();
                serde_json::to_writer_pretty(out.lock(), &stats)?;
                println!();
            } else {
                output::stats_table(&stats, t);
            }
            Ok(())
        }
        Command::Export { csv, path } => {
            let cache = store::load();
            // Include tombstones: export is a backup, and forgotten hosts
            // carry annotations worth preserving.
            let hosts: Vec<&Host> = cache.hosts.values().collect();
            let text = if *csv {
                output::hosts_csv(&hosts)
            } else {
                serde_json::to_string_pretty(&hosts)? + "\n"
            };
            match path {
                Some(p) => {
                    std::fs::write(p, text).with_context(|| format!("writing {}", p.display()))?;
                    if !json {
                        eprintln!("exported {} host(s) to {}", hosts.len(), p.display());
                    }
                }
                None => print!("{text}"),
            }
            Ok(())
        }
        Command::Import { path } => {
            let text = std::fs::read_to_string(path)
                .with_context(|| format!("reading {}", path.display()))?;
            let values: Vec<serde_json::Value> = serde_json::from_str(&text)
                .with_context(|| format!("parsing {}", path.display()))?;
            let mut cache = store::load();
            let baseline = cache.clone();
            let n = values.len();
            let mut dirty = Vec::new();
            for v in values {
                // Only carry the forgotten flag when the file explicitly has
                // it — old exports / minimal imports must not resurrect.
                let carry = v.get("forgotten").is_some();
                let h: Host = serde_json::from_value(v)
                    .with_context(|| format!("parsing {}", path.display()))?;
                dirty.push(h.ip);
                cache.merge_import(h, carry);
            }
            save_merged(&cache, &baseline, &dirty)?;
            if json {
                println!("{{\"imported\": {n}}}");
            } else {
                println!("imported {n} host(s)");
            }
            Ok(())
        }
        Command::Router { command } => match command {
            RouterCommand::List => cmd_router_list(cfg, json),
            RouterCommand::Test { name, password } => {
                cmd_router_test(name, password.as_deref(), cfg, json)
            }
            RouterCommand::Sync { name, password } => {
                cmd_router_sync(name, password.as_deref(), cfg, json)
            }
            RouterCommand::Reserve {
                name,
                ip,
                mac,
                password,
            } => cmd_router_reserve(name, *ip, mac.as_deref(), password.as_deref(), cfg, json),
            RouterCommand::Unreserve {
                name,
                mac,
                password,
            } => cmd_router_unreserve(name, mac, password.as_deref(), cfg, json),
        },
        Command::Themes => {
            if json {
                let names: Vec<&str> = theme::THEMES.iter().map(|t| t.name).collect();
                println!("{}", serde_json::to_string(&names)?);
            } else {
                for th in theme::THEMES {
                    let mark = if th.name == cfg.theme { "●" } else { "○" };
                    println!("  {mark} {}", th.name);
                }
                println!("\nset via TUI (t) or ~/.config/ipam/config.json; override with --theme");
            }
            Ok(())
        }
        Command::Completions { shell } => {
            let mut cmd = <Cli as clap::CommandFactory>::command();
            clap_complete::generate(*shell, &mut cmd, "ipam", &mut io::stdout());
            Ok(())
        }
        Command::Tui => unreachable!(),
    }
}

fn non_empty(s: String) -> Option<String> {
    if s.trim().is_empty() {
        None
    } else {
        Some(s)
    }
}

/// CLI saves go through the same 3-way merge as the TUI: baseline is the
/// load-time cache, dirty is just what this command touched. Concurrent
/// edits from other ipam processes survive.
fn save_merged(
    cache: &model::Cache,
    baseline: &model::Cache,
    dirty: &[std::net::IpAddr],
) -> Result<()> {
    let set: std::collections::HashSet<_> = dirty.iter().copied().collect();
    store::merge_save(cache, baseline, &set)?;
    Ok(())
}

fn cmd_scan(cidr: Option<&str>, json: bool, t: &Theme) -> Result<()> {
    let nets = scan::resolve_subnets(cidr)?;
    let mut cache = store::load();
    let baseline = cache.clone();
    cache.mark_subnets_offline(&nets);

    let rx = scan::spawn_scan(nets.clone());
    let show_progress = !json && io::stderr().is_terminal();
    let mut found: Vec<Host> = Vec::new();
    for ev in rx {
        match ev {
            ScanEvent::Progress { done, total } => {
                if show_progress {
                    eprint!("\rscanning {done}/{total}   ");
                    let _ = io::stderr().flush();
                }
            }
            ScanEvent::Found(h) => {
                cache.merge_scan((*h).clone());
                found.push(*h);
            }
            ScanEvent::Failed(msg) => bail!(msg),
            ScanEvent::Finished => break,
        }
    }
    if show_progress {
        eprintln!();
    }
    // Everything inside the scanned subnets was touched (offline-marking +
    // sightings); merge-save so concurrent edits elsewhere survive.
    let dirty: Vec<std::net::IpAddr> = cache
        .hosts
        .values()
        .filter(|h| match h.ip {
            std::net::IpAddr::V4(v4) => nets.iter().any(|n| n.contains(&v4)),
            _ => false,
        })
        .map(|h| h.ip)
        .collect();
    save_merged(&cache, &baseline, &dirty)?;

    found.sort_by_key(|h| h.ip);
    // Show the merged cache view so annotations on known hosts appear too.
    let refs: Vec<&Host> = found
        .iter()
        .filter_map(|h| cache.hosts.get(&h.ip))
        .collect();
    if json {
        output::hosts_json(&refs)?;
    } else if refs.is_empty() {
        println!("no hosts responded");
    } else {
        output::hosts_table(&refs, t);
        eprintln!("{} host(s) up", refs.len());
    }
    Ok(())
}

fn cmd_router_list(cfg: &config::Config, json: bool) -> Result<()> {
    let mut routers = cfg.routers.clone();
    if routers.is_empty() {
        routers.push(config::RouterConfig::default());
    }
    if json {
        let list: Vec<serde_json::Value> = routers
            .iter()
            .map(|r| {
                serde_json::json!({
                    "name": r.name,
                    "url": r.url,
                    "verify_tls": r.verify_tls,
                    "timeout_seconds": r.timeout_seconds,
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&list)?);
    } else {
        for r in &routers {
            println!(
                "  {:<12} {:<24} verify_tls={:<5} timeout={}s",
                r.name, r.url, r.verify_tls, r.timeout_seconds
            );
        }
        let prefix = routers
            .first()
            .map(|r| r.env_prefix.as_str())
            .unwrap_or("VIRGIN_ROUTER");
        println!("\nsettings password comes from {prefix}_PASSWORD (never stored in config)");
    }
    Ok(())
}

fn cmd_router_test(
    name: &str,
    password: Option<&str>,
    cfg: &config::Config,
    json: bool,
) -> Result<()> {
    let conn = virgin::resolve_router(name, cfg, password)?;
    let report = virgin::test_router(&conn)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("router:        {}", report.router);
        println!("url:           {}", report.base_url);
        println!("reachable:     {}", report.reachable);
        println!("authenticated: {}", report.authenticated);
        if let Some(d) = &report.login_details {
            println!(
                "login diagnostics: {} contiguous failures · {} lockout",
                d.contiguous_failures, d.lockout_time
            );
        }
    }
    if !report.authenticated {
        bail!("{}", report.message);
    }
    Ok(())
}

fn cmd_router_sync(
    name: &str,
    password: Option<&str>,
    cfg: &config::Config,
    json: bool,
) -> Result<()> {
    let conn = virgin::resolve_router(name, cfg, password)?;
    let report = virgin::sync_router(&conn)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("router:       {}", report.router);
        println!("reservations: {}", report.reservations_found);
        println!("devices:      {}", report.devices_found);
        println!("created:      {}", report.records_created);
        println!("updated:      {}", report.records_updated);
        if let Some(d) = &report.dhcp {
            println!(
                "dhcp pool:    {}  (mask {}, lease {}s, {})",
                d.pool,
                d.subnet_mask,
                d.lease_time,
                if d.enabled { "enabled" } else { "disabled" }
            );
        }
        for c in &report.conflicts {
            eprintln!("conflict: {} → {} ({})", c.mac, c.ip, c.message);
        }
        for e in &report.errors {
            eprintln!("warning: {e}");
        }
    }
    Ok(())
}

fn cmd_router_reserve(
    name: &str,
    ip: std::net::IpAddr,
    mac: Option<&str>,
    password: Option<&str>,
    cfg: &config::Config,
    json: bool,
) -> Result<()> {
    // Resolve and validate the MAC first, so bad input fails without needing
    // the router password.
    let mac = match mac {
        Some(m) => m.to_string(),
        None => {
            let cache = store::load();
            cache
                .hosts
                .get(&ip)
                .and_then(|h| h.mac.clone())
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "no MAC known for {ip} — pass --mac aa:bb:cc:dd:ee:ff or run `ipam scan` first"
                    )
                })?
        }
    };
    let canonical = virgin::validate_reservation(&mac, &ip)?;
    let conn = virgin::resolve_router(name, cfg, password)?;
    virgin::reserve_router(&conn, &canonical, &ip)?;
    if json {
        println!(
            "{}",
            serde_json::json!({ "reserved": ip.to_string(), "mac": canonical, "router": name })
        );
    } else {
        println!("reserved {ip} → {canonical} on router {name}");
    }
    Ok(())
}

fn cmd_router_unreserve(
    name: &str,
    mac: &str,
    password: Option<&str>,
    cfg: &config::Config,
    json: bool,
) -> Result<()> {
    let canonical = virgin::normalize_mac(mac)
        .ok_or_else(|| anyhow::anyhow!("invalid MAC '{mac}' (expected aa:bb:cc:dd:ee:ff)"))?;
    let conn = virgin::resolve_router(name, cfg, password)?;
    virgin::unreserve_router(&conn, &canonical)?;
    if json {
        println!(
            "{}",
            serde_json::json!({ "unreserved": canonical, "router": name })
        );
    } else {
        println!("removed reservation {canonical} on router {name}");
    }
    Ok(())
}
