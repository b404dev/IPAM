//! CLI surface. `ipam` with no subcommand launches the TUI.
//! Global --json: stdout is JSON only, everything else goes to stderr.

use std::net::IpAddr;
use std::path::PathBuf;

use clap::{Parser, Subcommand};
use clap_complete::Shell;
#[derive(Parser)]
#[command(
    name = "ipam",
    version,
    about = "Tiny IPAM: scan your LAN, manage hosts. No subcommand = TUI.",
    after_help = "Examples:\n  ipam                              # interactive TUI\n  ipam scan                         # sweep local subnets\n  ipam scan --cidr 192.168.0.0/24\n  ipam list --online\n  ipam scan --json | jq '.[].ip'\n  ipam set 192.168.0.5 --name nas --tag infra --reserved\n  ipam ports 192.168.0.5            # what services are running?\n  ipam wake 192.168.0.5             # wake-on-lan\n  ipam next-free                    # first unallocated IP\n  ipam stats                        # subnet utilization\n  ipam export --csv > hosts.csv\n  ipam completions bash > /etc/bash_completion.d/ipam"
)]
pub struct Cli {
    /// Emit JSON on stdout (logs go to stderr) — pipe straight into jq
    #[arg(long, global = true)]
    pub json: bool,

    /// Color theme for tables/TUI (see `ipam themes`)
    #[arg(long, global = true, value_name = "NAME")]
    pub theme: Option<String>,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Subcommand)]
pub enum Command {
    /// Scan local subnets (or --cidr) and refresh the cache
    Scan {
        /// Subnet to scan, e.g. 192.168.0.0/24 (default: auto-detect local subnets)
        #[arg(long)]
        cidr: Option<String>,
    },
    /// List cached hosts
    List {
        /// Only hosts currently online
        #[arg(long)]
        online: bool,
        /// Case-insensitive match on ip/mac/hostname/name/note/vendor/tags
        filter: Option<String>,
    },
    /// Show everything known about one host
    Show { ip: IpAddr },
    /// Annotate a host (creates it if unknown)
    Set {
        ip: IpAddr,
        /// Friendly name (pass "" to clear)
        #[arg(long)]
        name: Option<String>,
        /// Free-form note (pass "" to clear)
        #[arg(long)]
        note: Option<String>,
        /// Tag, repeatable (replaces the existing tag set; --tag "" clears it)
        #[arg(long)]
        tag: Vec<String>,
        /// Set the MAC manually (aa:bb:cc:dd:ee:ff; "" clears) — useful for local interfaces
        #[arg(long)]
        mac: Option<String>,
        /// Mark as reserved/static
        #[arg(long, conflicts_with = "unreserved")]
        reserved: bool,
        /// Clear the reserved mark
        #[arg(long)]
        unreserved: bool,
    },
    /// Hide a host (annotations kept; a rescan restores it)
    Forget { ip: IpAddr },
    /// Probe common TCP ports on a host (rootless connect scan)
    Ports {
        ip: IpAddr,
        /// Comma-separated ports (default: homelab port list from config)
        #[arg(long, value_delimiter = ',')]
        ports: Vec<u16>,
    },
    /// Send a Wake-on-LAN magic packet (MAC taken from the cache)
    Wake { ip: IpAddr },
    /// First unallocated IP in the local subnets
    NextFree {
        /// Subnet to search (default: auto-detect)
        #[arg(long)]
        cidr: Option<String>,
    },
    /// Per-subnet utilization: known/up/reserved/free
    Stats {
        /// Subnet to report on (default: auto-detect)
        #[arg(long)]
        cidr: Option<String>,
    },
    /// Export the full cache (JSON by default, --csv for spreadsheets)
    Export {
        /// Write CSV instead of JSON
        #[arg(long)]
        csv: bool,
        /// Output file (default: stdout)
        path: Option<PathBuf>,
    },
    /// Import hosts from a JSON export (annotations merge in)
    Import { path: PathBuf },
    /// List available color themes
    Themes,
    /// Generate shell completions
    Completions {
        /// Target shell
        shell: Shell,
    },
    /// Manage router integrations (Virgin Media hubs, …)
    Router {
        #[command(subcommand)]
        command: RouterCommand,
    },
    /// Launch the interactive TUI (same as no subcommand)
    Tui,
}

#[derive(Subcommand)]
pub enum RouterCommand {
    /// List configured routers
    List,
    /// Test connection + authentication to a router
    Test {
        /// Router name (from config.json "routers", or the built-in "virgin")
        #[arg(default_value = "virgin")]
        name: String,
        /// Settings password (defaults to <PREFIX>_PASSWORD env var)
        #[arg(long)]
        password: Option<String>,
    },
    /// Import DHCP reservations + connected devices from a router
    Sync {
        /// Router name (from config.json "routers", or the built-in "virgin")
        #[arg(default_value = "virgin")]
        name: String,
        /// Settings password (defaults to <PREFIX>_PASSWORD env var)
        #[arg(long)]
        password: Option<String>,
    },
    /// Reserve an IP → MAC on the router (a static DHCP lease)
    Reserve {
        /// IP address to reserve
        ip: std::net::IpAddr,
        /// Router name (from config.json "routers", or the built-in "virgin")
        #[arg(default_value = "virgin")]
        name: String,
        /// MAC address (aa:bb:cc:dd:ee:ff); defaults to the MAC known for <ip>
        #[arg(long)]
        mac: Option<String>,
        /// Settings password (defaults to <PREFIX>_PASSWORD env var)
        #[arg(long)]
        password: Option<String>,
    },
    /// Remove a DHCP reservation from the router (by MAC)
    Unreserve {
        /// MAC address of the reservation to remove
        mac: String,
        /// Router name (from config.json "routers", or the built-in "virgin")
        #[arg(default_value = "virgin")]
        name: String,
        /// Settings password (defaults to <PREFIX>_PASSWORD env var)
        #[arg(long)]
        password: Option<String>,
    },
}
