//! Presentation: themed tables for humans, JSON for jq, CSV for spreadsheets.
//! Rule: with --json, stdout carries ONLY JSON; logs/progress go to stderr.

use std::io::{self, IsTerminal, Write};

use anyhow::Result;
use comfy_table::presets::UTF8_FULL_CONDENSED;
use comfy_table::{Cell, Color as CtColor, Table};
use ratatui::style::Color;

use crate::model::{now, Host, SubnetStats};
use crate::net;
use crate::theme::Theme;

/// Truncate to a display width (CJK-aware), ending with … when cut.
pub fn ellipsize(s: &str, max: usize) -> String {
    use unicode_width::UnicodeWidthChar;
    if max == 0 {
        return String::new();
    }
    if dwidth(s) <= max {
        return s.to_string();
    }
    let mut w = 0;
    let mut out = String::new();
    for c in s.chars() {
        let cw = c.width().unwrap_or(0);
        if w + cw > max - 1 {
            break;
        }
        w += cw;
        out.push(c);
    }
    out.push('…');
    out
}

/// Display width of a string (CJK counts 2).
pub fn dwidth(s: &str) -> usize {
    use unicode_width::UnicodeWidthStr;
    s.width()
}

pub fn hosts_json(hosts: &[&Host]) -> Result<()> {
    let out = io::stdout();
    let mut lock = out.lock();
    serde_json::to_writer_pretty(&mut lock, hosts)?;
    writeln!(lock)?;
    Ok(())
}

pub fn host_json(host: &Host) -> Result<()> {
    let out = io::stdout();
    let mut lock = out.lock();
    serde_json::to_writer_pretty(&mut lock, host)?;
    writeln!(lock)?;
    Ok(())
}

/// ratatui color -> comfy-table color.
fn ct(c: Color) -> CtColor {
    match c {
        Color::Rgb(r, g, b) => CtColor::Rgb { r, g, b },
        Color::Black => CtColor::Black,
        Color::Red => CtColor::Red,
        Color::Green => CtColor::Green,
        Color::Yellow => CtColor::Yellow,
        Color::Blue => CtColor::Blue,
        Color::Magenta => CtColor::Magenta,
        Color::Cyan => CtColor::Cyan,
        Color::Gray => CtColor::Grey,
        Color::DarkGray => CtColor::DarkGrey,
        Color::White => CtColor::White,
        _ => CtColor::Reset,
    }
}

fn styled_table() -> Table {
    let mut table = Table::new();
    table.load_preset(UTF8_FULL_CONDENSED);
    if let Ok((w, _)) = crossterm::terminal::size() {
        table.set_width(w);
    }
    table
}

pub fn hosts_table(hosts: &[&Host], t: &Theme) {
    if hosts.is_empty() {
        println!("no hosts — run `ipam scan` first");
        return;
    }
    let mut table = styled_table();
    table.set_header(
        [
            "", "IP", "MAC", "VENDOR", "HOSTNAME", "NAME", "PORTS", "TAGS", "RTT", "SEEN",
        ]
        .iter()
        .map(|h| Cell::new(h).fg(ct(t.muted)))
        .collect::<Vec<_>>(),
    );
    for h in hosts {
        let (dot, color) = if h.online {
            ("●", t.online)
        } else {
            ("○", t.offline)
        };
        let name = match (&h.name, h.reserved) {
            (Some(n), true) => format!("{n} ★"),
            (Some(n), false) => n.clone(),
            (None, true) => "★".into(),
            (None, false) => String::new(),
        };
        table.add_row(vec![
            Cell::new(dot).fg(ct(color)),
            Cell::new(h.ip.to_string()),
            Cell::new(h.mac.as_deref().unwrap_or("—")),
            Cell::new(h.vendor.as_deref().unwrap_or("")),
            Cell::new(h.hostname.as_deref().unwrap_or("")),
            Cell::new(name).fg(ct(t.accent2)),
            Cell::new(if h.ports.is_empty() {
                "—".to_string()
            } else {
                h.ports
                    .iter()
                    .map(|p| p.to_string())
                    .collect::<Vec<_>>()
                    .join(",")
            }),
            Cell::new(h.tags.join(", ")),
            Cell::new(
                h.rtt_ms
                    .map(|r| format!("{r:.1}"))
                    .unwrap_or_else(|| "—".into()),
            ),
            Cell::new(h.last_seen.map(ago).unwrap_or_else(|| "—".into())).fg(ct(t.muted)),
        ]);
    }
    println!("{table}");
}

pub fn host_detail(h: &Host, t: &Theme) {
    let color = io::stdout().is_terminal();
    let label = |s: &str| -> String {
        if color {
            use crossterm::style::Stylize;
            let c = match t.accent {
                Color::Rgb(r, g, b) => crossterm::style::Color::Rgb { r, g, b },
                _ => crossterm::style::Color::Cyan,
            };
            format!("{}", s.with(c))
        } else {
            s.to_string()
        }
    };
    let ports = if h.ports.is_empty() {
        "—".to_string()
    } else {
        h.ports
            .iter()
            .map(|p| match net::port_name(*p) {
                Some(n) => format!("{p}/{n}"),
                None => format!("{p}"),
            })
            .collect::<Vec<_>>()
            .join(" ")
    };
    let rows = [
        ("ip", h.ip.to_string()),
        ("mac", h.mac.clone().unwrap_or_else(|| "—".into())),
        ("vendor", h.vendor.clone().unwrap_or_else(|| "—".into())),
        ("hostname", h.hostname.clone().unwrap_or_else(|| "—".into())),
        ("name", h.name.clone().unwrap_or_else(|| "—".into())),
        ("note", h.note.clone().unwrap_or_else(|| "—".into())),
        (
            "tags",
            if h.tags.is_empty() {
                "—".into()
            } else {
                h.tags.join(", ")
            },
        ),
        ("reserved", if h.reserved { "yes ★" } else { "no" }.into()),
        ("online", if h.online { "yes ●" } else { "no ○" }.into()),
        (
            "rtt",
            h.rtt_ms
                .map(|r| format!("{r:.2} ms"))
                .unwrap_or_else(|| "—".into()),
        ),
        ("ports", ports),
        (
            "source",
            h.source_router.clone().unwrap_or_else(|| "—".into()),
        ),
        (
            "synced",
            h.last_sync.map(ago).unwrap_or_else(|| "never".into()),
        ),
        (
            "observed",
            h.last_observed.map(ago).unwrap_or_else(|| "never".into()),
        ),
        (
            "first seen",
            h.first_seen.map(ago).unwrap_or_else(|| "never".into()),
        ),
        ("seen", format!("{} scan(s)", h.seen_count)),
        (
            "last seen",
            h.last_seen.map(ago).unwrap_or_else(|| "never".into()),
        ),
    ];
    for (k, v) in rows {
        println!("{} {v}", label(&format!("{k:>10}:")));
    }
}

pub fn stats_table(stats: &[SubnetStats], t: &Theme) {
    let mut table = styled_table();
    table.set_header(
        [
            "SUBNET", "USABLE", "KNOWN", "UP", "RESERVED", "FREE", "USED%",
        ]
        .iter()
        .map(|h| Cell::new(h).fg(ct(t.muted)))
        .collect::<Vec<_>>(),
    );
    for s in stats {
        table.add_row(vec![
            Cell::new(s.net.to_string()),
            Cell::new(s.usable),
            Cell::new(s.known),
            Cell::new(s.online).fg(ct(t.online)),
            Cell::new(s.reserved).fg(ct(t.warn)),
            Cell::new(s.free).fg(ct(t.accent)),
            Cell::new(format!("{}%", s.used_pct)),
        ]);
    }
    println!("{table}");
}

/// RFC-4180-ish CSV of the full host list.
pub fn hosts_csv(hosts: &[&Host]) -> String {
    let mut out = String::from(
        "ip,mac,vendor,hostname,name,note,tags,reserved,online,rtt_ms,ports,ports_at,first_seen,last_seen,seen_count,forgotten,source_router,last_sync,last_observed\n",
    );
    for h in hosts {
        let fields = [
            h.ip.to_string(),
            h.mac.clone().unwrap_or_default(),
            h.vendor.clone().unwrap_or_default(),
            h.hostname.clone().unwrap_or_default(),
            h.name.clone().unwrap_or_default(),
            h.note.clone().unwrap_or_default(),
            h.tags.join(";"),
            h.reserved.to_string(),
            h.online.to_string(),
            h.rtt_ms.map(|r| format!("{r:.2}")).unwrap_or_default(),
            h.ports
                .iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(";"),
            h.ports_at.map(|t| t.to_string()).unwrap_or_default(),
            h.first_seen.map(|t| t.to_string()).unwrap_or_default(),
            h.last_seen.map(|t| t.to_string()).unwrap_or_default(),
            h.seen_count.to_string(),
            h.forgotten.to_string(),
            h.source_router.clone().unwrap_or_default(),
            h.last_sync.map(|t| t.to_string()).unwrap_or_default(),
            h.last_observed.map(|t| t.to_string()).unwrap_or_default(),
        ];
        out.push_str(
            &fields
                .iter()
                .map(|f| csv_escape(f))
                .collect::<Vec<_>>()
                .join(","),
        );
        out.push('\n');
    }
    out
}

fn csv_escape(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

/// Compact relative time: "4s", "3m", "2h", "5d".
pub fn ago(ts: u64) -> String {
    let d = now().saturating_sub(ts);
    match d {
        0..=59 => format!("{d}s"),
        60..=3599 => format!("{}m", d / 60),
        3600..=86399 => format!("{}h", d / 3600),
        _ => format!("{}d", d / 86400),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_contract_fields() {
        let h = Host::new("192.168.0.5".parse().unwrap());
        let v: serde_json::Value = serde_json::to_value(&h).unwrap();
        for key in [
            "ip",
            "mac",
            "hostname",
            "name",
            "note",
            "tags",
            "reserved",
            "online",
            "last_seen",
            "vendor",
            "rtt_ms",
            "first_seen",
            "seen_count",
            "ports",
            "ports_at",
            "forgotten",
            "source_router",
            "last_sync",
            "last_observed",
        ] {
            assert!(v.get(key).is_some(), "missing JSON field: {key}");
        }
    }

    #[test]
    fn ellipsis_is_width_aware() {
        assert_eq!(ellipsize("hello", 10), "hello");
        assert_eq!(ellipsize("hello world", 6), "hello…");
        assert_eq!(ellipsize("日本語テキスト", 7), "日本語…");
        assert_eq!(dwidth("日本"), 4);
    }

    #[test]
    fn stats_json_shape() {
        let net: ipnet::Ipv4Net = "192.168.0.0/24".parse().unwrap();
        let c = crate::model::Cache::default();
        let s = &c.stats(&[net])[0];
        let v = serde_json::to_value(s).unwrap();
        for key in [
            "net", "usable", "known", "online", "reserved", "free", "used_pct",
        ] {
            assert!(v.get(key).is_some(), "missing stats field: {key}");
        }
        assert_eq!(v["free"], 254);
    }

    #[test]
    fn csv_escaping() {
        assert_eq!(csv_escape("plain"), "plain");
        assert_eq!(csv_escape("a,b"), "\"a,b\"");
        assert_eq!(csv_escape("say \"hi\""), "\"say \"\"hi\"\"\"");
        let h = Host::new("192.168.0.5".parse().unwrap());
        let csv = hosts_csv(&[&h]);
        assert!(csv.starts_with("ip,mac,vendor"));
        assert_eq!(csv.lines().count(), 2);
    }
}
