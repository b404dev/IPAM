//! User config at ~/.config/ipam/config.json — theme, port list, auto-rescan.
//! Missing file = defaults; corrupt file = warn + defaults.

use std::fs;
use std::path::PathBuf;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

/// Homelab-flavored default TCP ports for `ipam ports` / TUI `p`.
pub const DEFAULT_PORTS: &[u16] = &[
    21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 548, 554, 631, 873, 993, 995, 1883, 2049,
    3000, 3306, 3389, 5000, 5432, 5900, 6379, 8000, 8006, 8080, 8081, 8443, 8888, 9000, 9090, 9100,
    10000, 32400,
];

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub theme: String,
    pub ports: Vec<u16>,
    pub auto_rescan_secs: u64,
    pub routers: Vec<RouterConfig>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            theme: "midnight".into(),
            ports: DEFAULT_PORTS.to_vec(),
            auto_rescan_secs: 300,
            routers: Vec::new(),
        }
    }
}

/// A router integration (e.g. a Virgin Media hub). The settings password is
/// intentionally NOT stored here — it is read from the environment
/// (`<env_prefix>_PASSWORD`) or passed on the command line, so credentials
/// never land in config files or source control.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct RouterConfig {
    /// Display name, used by `ipam router test/sync <name>`.
    pub name: String,
    /// Base URL, e.g. "https://192.168.0.1" (no trailing slash).
    pub url: String,
    /// Verify the router's TLS certificate. Disable for self-signed routers.
    pub verify_tls: bool,
    /// Per-request timeout in seconds.
    pub timeout_seconds: u64,
    /// Environment-variable prefix for connection overrides and the password,
    /// e.g. "VIRGIN_ROUTER" → `VIRGIN_ROUTER_PASSWORD`, `VIRGIN_ROUTER_URL`.
    pub env_prefix: String,
}

impl Default for RouterConfig {
    fn default() -> Self {
        Self {
            name: "virgin".into(),
            url: "https://192.168.0.1".into(),
            verify_tls: false,
            timeout_seconds: 15,
            env_prefix: "VIRGIN_ROUTER".into(),
        }
    }
}

pub fn path() -> PathBuf {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("ipam").join("config.json")
}

/// Resolve an environment variable, falling back to `.env` files when it is
/// not set in the process environment. Process env wins over `.env`.
pub fn env_get(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .filter(|v| !v.is_empty())
        .or_else(|| dotenv_get(key))
}

/// Read a `KEY=VALUE` from `.env` files (current directory, then the config
/// directory). Values may be quoted; `export ` prefixes and `#` comments are
/// ignored. No external dependency — a tiny hand-rolled parser.
pub fn dotenv_get(key: &str) -> Option<String> {
    for p in dotenv_paths() {
        if let Ok(text) = std::fs::read_to_string(&p) {
            if let Some(v) = dotenv_lookup(&text, key) {
                return Some(v);
            }
        }
    }
    None
}

/// Look up `key` in `.env`-style text. Returns `None` when absent.
fn dotenv_lookup(text: &str, key: &str) -> Option<String> {
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        let (k, v) = line.split_once('=')?;
        if k.trim() == key {
            return Some(strip_quotes(v.trim()).to_string());
        }
    }
    None
}

fn strip_quotes(v: &str) -> &str {
    if v.len() >= 2 {
        let first = v.as_bytes()[0];
        let last = v.as_bytes()[v.len() - 1];
        if (first == b'"' && last == b'"') || (first == b'\'' && last == b'\'') {
            return &v[1..v.len() - 1];
        }
    }
    v
}

/// `.env` search paths, in precedence order: cwd first, then the config dir.
fn dotenv_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        paths.push(cwd.join(".env"));
    }
    if let Some(dir) = path().parent() {
        paths.push(dir.join(".env"));
    }
    paths
}

pub fn load() -> Config {
    let p = path();
    let Ok(text) = fs::read_to_string(&p) else {
        return Config::default();
    };
    match serde_json::from_str(&text) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("ipam: ignoring corrupt config {}: {e}", p.display());
            Config::default()
        }
    }
}

impl Config {
    pub fn save(&self) -> Result<()> {
        let p = path();
        if let Some(dir) = p.parent() {
            fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        }
        let tmp = p.with_extension("json.tmp");
        fs::write(&tmp, serde_json::to_string_pretty(self)?)?;
        fs::rename(&tmp, &p)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dotenv_parsing() {
        let text = "\
# a comment
VIRGIN_ROUTER_URL=https://192.168.0.1
export VIRGIN_ROUTER_PASSWORD=hunter2
VIRGIN_ROUTER_VERIFY_TLS=false
VIRGIN_ROUTER_TIMEOUT_SECONDS=15
QUOTED=\"with spaces\"
SINGLE='also quoted'
";
        assert_eq!(
            dotenv_lookup(text, "VIRGIN_ROUTER_URL").as_deref(),
            Some("https://192.168.0.1")
        );
        assert_eq!(
            dotenv_lookup(text, "VIRGIN_ROUTER_PASSWORD").as_deref(),
            Some("hunter2")
        );
        assert_eq!(
            dotenv_lookup(text, "QUOTED").as_deref(),
            Some("with spaces")
        );
        assert_eq!(
            dotenv_lookup(text, "SINGLE").as_deref(),
            Some("also quoted")
        );
        assert_eq!(dotenv_lookup(text, "MISSING"), None);
    }
}
