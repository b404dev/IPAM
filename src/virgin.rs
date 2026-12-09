//! Virgin Media router integration: authenticate to the hub's REST API,
//! import DHCP reservations as reserved hosts, enrich them with connected-device
//! observations, and read DHCP pool settings. Read-only against the router.
//!
//! Credentials (the settings password and the session token) never appear in
//! logs, error messages, or the snapshot: the password is read from the
//! environment (or `--password`) at runtime, and the token lives only inside a
//! [`Secret`] whose `Debug`/`Display` are redacted. The logout URL embeds the
//! token in its path, so it is constructed but never logged.
//!
//! HTTP is blocking (`ureq` + `rustls`/`ring`), matching the crate's
//! no-async-runtime rule. TLS verification is disabled per router via the
//! router config, never globally.

use std::collections::HashSet;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde::Serialize;
use serde_json::json;
use ureq::tls::{TlsConfig, TlsProvider};

use crate::config::{Config, RouterConfig};
use crate::model::{now, Cache, Host};
use crate::net;

// ---------------------------------------------------------------------------
// Secret handling
// ---------------------------------------------------------------------------

/// A value that must never leak into logs, errors, or the snapshot. `Debug`
/// and `Display` print `<redacted>`; the raw value is only reachable via
/// [`Secret::expose`] at the exact call site that needs it.
#[derive(Clone)]
pub struct Secret(String);

impl Secret {
    pub fn new(s: impl Into<String>) -> Self {
        Secret(s.into())
    }

    fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl fmt::Display for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

// ---------------------------------------------------------------------------
// Connection configuration
// ---------------------------------------------------------------------------

/// A fully-resolved router connection. The password is held in a [`Secret`].
#[derive(Clone)]
pub struct Connection {
    pub name: String,
    pub base_url: String,
    pub verify_tls: bool,
    pub timeout_secs: u64,
    password: Secret,
}

impl fmt::Debug for Connection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connection")
            .field("name", &self.name)
            .field("base_url", &self.base_url)
            .field("verify_tls", &self.verify_tls)
            .field("timeout_secs", &self.timeout_secs)
            .field("password", &self.password)
            .finish()
    }
}

impl Connection {
    pub fn new(
        name: &str,
        base_url: &str,
        verify_tls: bool,
        timeout_secs: u64,
        password: &str,
    ) -> Self {
        Connection {
            name: name.to_string(),
            base_url: normalize_base_url(base_url),
            verify_tls,
            timeout_secs,
            password: Secret::new(password),
        }
    }
}

/// Strip a trailing slash so paths can be appended directly.
pub fn normalize_base_url(url: &str) -> String {
    url.trim_end_matches('/').to_string()
}

/// Resolve a router connection by name: a configured entry in `cfg.routers`
/// wins; otherwise the built-in `virgin` entry is used (configured from
/// `VIRGIN_ROUTER_*` environment variables). The password is read from
/// `<env_prefix>_PASSWORD` unless an explicit `--password` is supplied.
pub fn resolve_router(
    name: &str,
    cfg: &Config,
    password_override: Option<&str>,
) -> Result<Connection> {
    let configured = cfg
        .routers
        .iter()
        .find(|r| r.name.eq_ignore_ascii_case(name));

    let is_virgin_default = name.eq_ignore_ascii_case("virgin") || cfg.routers.is_empty();

    let base = match configured {
        Some(r) => r.clone(),
        None if is_virgin_default => RouterConfig::default(),
        None => bail!(
            "no router '{name}' configured — add it to ~/.config/ipam/config.json (routers) \
             or use the built-in \"virgin\" router with VIRGIN_ROUTER_* environment variables"
        ),
    };

    // Environment variables override the file for URL / TLS / timeout.
    let url = env_var(&format!("{}_URL", base.env_prefix)).unwrap_or(base.url);
    let verify_tls = env_var(&format!("{}_VERIFY_TLS", base.env_prefix))
        .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
        .unwrap_or(base.verify_tls);
    let timeout_secs = env_var(&format!("{}_TIMEOUT_SECONDS", base.env_prefix))
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&t| t > 0)
        .unwrap_or(base.timeout_seconds.max(1));

    let password = password_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| env_var(&format!("{}_PASSWORD", base.env_prefix)))
        .ok_or_else(|| {
            anyhow::anyhow!(
                "no settings password for router '{name}' — set {}_PASSWORD or pass --password",
                base.env_prefix
            )
        })?;

    Ok(Connection::new(
        name,
        &url,
        verify_tls,
        timeout_secs,
        &password,
    ))
}

fn env_var(name: &str) -> Option<String> {
    crate::config::env_get(name)
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Errors surfaced by the router integration. All messages are safe to show:
/// they never contain the password or session token.
#[derive(Debug)]
pub enum RouterError {
    /// The router refuses login because another admin session is active.
    ActiveSession,
    /// The settings password was rejected.
    InvalidCredentials,
    /// A previously valid session was rejected (401) during a read.
    Expired,
    /// A non-success HTTP status with an (optionally) safe message.
    Http {
        status: u16,
        message: Option<String>,
    },
    /// A request exceeded the configured timeout.
    Timeout,
    /// TLS handshake/verification failure.
    Tls(String),
    /// The router returned something that did not parse as expected.
    Malformed(String),
    /// Any other transport-level failure.
    Other(String),
}

impl fmt::Display for RouterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RouterError::ActiveSession => write!(
                f,
                "a user is already logged in to the router's admin interface — \
                 log out of the router web UI and retry"
            ),
            RouterError::InvalidCredentials => write!(f, "invalid settings password"),
            RouterError::Expired => write!(f, "router session expired during sync"),
            RouterError::Http {
                status,
                message: Some(m),
            } => write!(f, "router returned HTTP {status}: {m}"),
            RouterError::Http {
                status,
                message: None,
            } => {
                write!(f, "router returned HTTP {status}")
            }
            RouterError::Timeout => write!(f, "router request timed out"),
            RouterError::Tls(m) => write!(
                f,
                "TLS verification failed: {m} (the router may use a self-signed \
                 certificate — set verify_tls=false for this router)"
            ),
            RouterError::Malformed(m) => write!(f, "unexpected router response: {m}"),
            RouterError::Other(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for RouterError {}

fn map_ureq_err(e: ureq::Error) -> RouterError {
    match e {
        ureq::Error::Timeout(_) => RouterError::Timeout,
        ureq::Error::Tls(msg) => RouterError::Tls(msg.to_string()),
        ureq::Error::HostNotFound => RouterError::Other("router host not found".into()),
        ureq::Error::Io(io) => RouterError::Other(format!("network error: {io}")),
        other => RouterError::Other(other.to_string()),
    }
}

/// A safe, length-capped message from an error response body.
fn safe_message(body: &str) -> Option<String> {
    let t = body.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.chars().take(200).collect())
    }
}

// ---------------------------------------------------------------------------
// Parsed API data
// ---------------------------------------------------------------------------

/// One DHCP reservation rule from the router.
#[derive(Debug, Clone, Serialize)]
pub struct Reservation {
    pub mac_address: String,
    pub ip_address: String,
}

/// One connected-device observation. Only used to enrich matching reservations;
/// a connected device is never proof of a static assignment.
#[derive(Debug, Clone, Serialize)]
pub struct Device {
    pub mac_address: String,
    pub hostname: String,
    pub device_name: String,
    pub device_type: String,
    pub interface: String,
    pub ipv4: String,
}

impl Device {
    /// Non-blank hostname, if the router reported one.
    fn hostname_clean(&self) -> Option<String> {
        let t = self.hostname.trim();
        (!t.is_empty()).then(|| t.to_string())
    }
}

/// DHCP server settings; `min_address`/`max_address` are the pool boundaries.
#[derive(Debug, Clone, Serialize)]
pub struct DhcpSettings {
    pub enable: bool,
    pub min_address: String,
    pub max_address: String,
    pub subnet_mask: String,
    pub lease_time: u64,
}

impl DhcpSettings {
    fn pool(&self) -> Option<(Ipv4Addr, Ipv4Addr)> {
        let min: Ipv4Addr = self.min_address.parse().ok()?;
        let max: Ipv4Addr = self.max_address.parse().ok()?;
        Some((min, max))
    }
}

/// Optional login diagnostics (`GET /rest/v1/user/login`).
#[derive(Debug, Clone, Serialize)]
pub struct LoginDetails {
    pub contiguous_failures: String,
    pub lockout_time: String,
}

/// An authenticated session.
#[derive(Clone)]
struct Session {
    token: Secret,
    user_id: Option<String>,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("token", &self.token)
            .field("user_id", &self.user_id)
            .finish()
    }
}

/// Read a JSON field that may be a string or a number (the router is
/// inconsistent about `userId`).
fn str_of(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn parse_session(body: &str) -> Result<Session, RouterError> {
    let v: serde_json::Value = serde_json::from_str(body)
        .map_err(|e| RouterError::Malformed(format!("login response is not JSON: {e}")))?;
    let created = v
        .get("created")
        .ok_or_else(|| RouterError::Malformed("login response missing \"created\"".into()))?;
    let token = str_of(&created["token"])
        .filter(|s| !s.is_empty())
        .ok_or_else(|| RouterError::Malformed("login response missing token".into()))?;
    let user_id = str_of(&created["userId"]).filter(|s| !s.is_empty());
    Ok(Session {
        token: Secret::new(token),
        user_id,
    })
}

fn parse_reservations(body: &str) -> Result<Vec<Reservation>, RouterError> {
    let v: serde_json::Value = serde_json::from_str(body)
        .map_err(|e| RouterError::Malformed(format!("reservations response is not JSON: {e}")))?;
    let rules = v
        .get("rules")
        .and_then(|r| r.as_array())
        .ok_or_else(|| RouterError::Malformed("reservations response missing \"rules\"".into()))?;
    Ok(rules
        .iter()
        .map(|r| Reservation {
            mac_address: str_of(&r["macAddress"]).unwrap_or_default(),
            ip_address: str_of(&r["ipAddress"]).unwrap_or_default(),
        })
        .collect())
}

fn parse_hosts(body: &str) -> Result<Vec<Device>, RouterError> {
    let v: serde_json::Value = serde_json::from_str(body)
        .map_err(|e| RouterError::Malformed(format!("hosts response is not JSON: {e}")))?;
    let arr = v
        .get("hosts")
        .and_then(|h| h.get("hosts"))
        .and_then(|a| a.as_array())
        .or_else(|| v.get("hosts").and_then(|a| a.as_array()))
        .ok_or_else(|| RouterError::Malformed("hosts response missing \"hosts\"".into()))?;
    Ok(arr
        .iter()
        .map(|h| {
            let cfg = &h["config"];
            Device {
                mac_address: str_of(&h["macAddress"]).unwrap_or_default(),
                hostname: str_of(&cfg["hostname"]).unwrap_or_default(),
                device_name: str_of(&cfg["deviceName"]).unwrap_or_default(),
                device_type: str_of(&cfg["deviceType"]).unwrap_or_default(),
                interface: str_of(&cfg["interface"]).unwrap_or_default(),
                ipv4: str_of(&cfg["ipv4"]["address"]).unwrap_or_default(),
            }
        })
        .collect())
}

fn parse_dhcp(body: &str) -> Result<DhcpSettings, RouterError> {
    let v: serde_json::Value = serde_json::from_str(body)
        .map_err(|e| RouterError::Malformed(format!("dhcp response is not JSON: {e}")))?;
    let d = &v["dhcp"];
    Ok(DhcpSettings {
        enable: d["enable"].as_bool().unwrap_or(false),
        min_address: str_of(&d["minAddress"]).unwrap_or_default(),
        max_address: str_of(&d["maxAddress"]).unwrap_or_default(),
        subnet_mask: str_of(&d["subnetMask"]).unwrap_or_default(),
        lease_time: d["leaseTime"].as_u64().unwrap_or(0),
    })
}

fn parse_login_details(body: &str) -> Result<LoginDetails, RouterError> {
    let v: serde_json::Value = serde_json::from_str(body)
        .map_err(|e| RouterError::Malformed(format!("login-details response is not JSON: {e}")))?;
    let d = &v["loginDetails"];
    Ok(LoginDetails {
        contiguous_failures: str_of(&d["numberOfContiguousFailures"]).unwrap_or_default(),
        lockout_time: str_of(&d["lockoutTime"]).unwrap_or_default(),
    })
}

/// Canonical lowercase `aa:bb:cc:dd:ee:ff` form, or `None` if not a MAC.
pub fn normalize_mac(mac: &str) -> Option<String> {
    let bytes = net::mac_bytes(mac)?;
    Some(
        bytes
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(":"),
    )
}

/// Whether a canonical MAC is a multicast/broadcast address (LSB of the first
/// octet set). The router refuses to reserve these.
pub fn is_multicast_mac(canonical: &str) -> bool {
    net::mac_bytes(canonical)
        .map(|b| b[0] & 0x01 != 0)
        .unwrap_or(false)
}

/// Validate a reservation before writing it to the router. Returns the
/// canonical MAC. Rejects unparseable MACs, multicast MACs, and non-IPv4 IPs.
pub fn validate_reservation(mac: &str, ip: &IpAddr) -> Result<String> {
    let canonical = normalize_mac(mac)
        .ok_or_else(|| anyhow::anyhow!("invalid MAC '{mac}' (expected aa:bb:cc:dd:ee:ff)"))?;
    if is_multicast_mac(&canonical) {
        bail!("MAC {canonical} is a multicast address and cannot be reserved");
    }
    if !ip.is_ipv4() {
        bail!("only IPv4 addresses can be reserved on this router");
    }
    Ok(canonical)
}

fn mac_eq(h: &Host, canonical: &str) -> bool {
    h.mac.as_deref().and_then(normalize_mac).as_deref() == Some(canonical)
}

/// Pure-Rust crypto provider for rustls. `aws-lc-rs` would require `cmake`
/// (absent in minimal build environments) and `default_provider` is deprecated
/// only for lacking post-quantum algorithms — an acceptable trade-off for a
/// homelab router client, so the deprecation is scoped here.
#[allow(deprecated)]
fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

// ---------------------------------------------------------------------------
// HTTP client (the `Api` implementation)
// ---------------------------------------------------------------------------

/// The router API surface. Kept as a trait so tests can substitute a fixture
/// implementation and exercise session cleanup without a real router.
trait Api {
    fn login(&self) -> Result<Session, RouterError>;
    fn reservations(&self, session: &Session) -> Result<Vec<Reservation>, RouterError>;
    fn hosts(&self, session: &Session) -> Result<Vec<Device>, RouterError>;
    fn dhcp(&self, session: &Session) -> Result<DhcpSettings, RouterError>;
    fn reserve(&self, session: &Session, mac: &str, ip: &str) -> Result<(), RouterError>;
    fn unreserve(&self, session: &Session, mac: &str) -> Result<(), RouterError>;
    fn logout(&self, session: &Session);
}

struct Client {
    agent: ureq::Agent,
    conn: Connection,
}

impl Client {
    fn new(conn: Connection) -> Self {
        let crypto = ring_provider();
        let tls = TlsConfig::builder()
            .provider(TlsProvider::Rustls)
            .unversioned_rustls_crypto_provider(crypto)
            .disable_verification(!conn.verify_tls)
            .build();
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(conn.timeout_secs)))
            .http_status_as_error(false)
            .tls_config(tls)
            .build()
            .new_agent();
        Client { agent, conn }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.conn.base_url, path)
    }

    fn get(&self, path: &str, session: &Session) -> Result<(u16, String), RouterError> {
        let mut resp = self
            .agent
            .get(&self.url(path))
            .header(
                "Authorization",
                format!("Bearer {}", session.token.expose()),
            )
            .call()
            .map_err(map_ureq_err)?;
        Ok((
            resp.status().as_u16(),
            resp.body_mut().read_to_string().unwrap_or_default(),
        ))
    }

    /// DELETE is only ever used for logout; its URL embeds the token in the
    /// path, so the URL is never logged and failures are discarded by the
    /// caller (best-effort session cleanup).
    fn delete(&self, path: &str, session: &Session) -> Result<(u16, String), RouterError> {
        let mut resp = self
            .agent
            .delete(&self.url(path))
            .header(
                "Authorization",
                format!("Bearer {}", session.token.expose()),
            )
            .call()
            .map_err(map_ureq_err)?;
        Ok((
            resp.status().as_u16(),
            resp.body_mut().read_to_string().unwrap_or_default(),
        ))
    }

    fn post_json(
        &self,
        path: &str,
        session: Option<&Session>,
        body: serde_json::Value,
    ) -> Result<(u16, String), RouterError> {
        let mut req = self
            .agent
            .post(&self.url(path))
            .header("Content-Type", "application/json");
        if let Some(s) = session {
            req = req.header("Authorization", format!("Bearer {}", s.token.expose()));
        }
        let mut resp = req
            .send(serde_json::to_string(&body).unwrap_or_default())
            .map_err(map_ureq_err)?;
        Ok((
            resp.status().as_u16(),
            resp.body_mut().read_to_string().unwrap_or_default(),
        ))
    }

    fn put_json(
        &self,
        path: &str,
        session: &Session,
        body: serde_json::Value,
    ) -> Result<(u16, String), RouterError> {
        let mut resp = self
            .agent
            .put(&self.url(path))
            .header("Content-Type", "application/json")
            .header(
                "Authorization",
                format!("Bearer {}", session.token.expose()),
            )
            .send(serde_json::to_string(&body).unwrap_or_default())
            .map_err(map_ureq_err)?;
        Ok((
            resp.status().as_u16(),
            resp.body_mut().read_to_string().unwrap_or_default(),
        ))
    }

    /// Optional, unauthenticated diagnostics endpoint.
    fn login_details(&self) -> Result<LoginDetails, RouterError> {
        let mut resp = self
            .agent
            .get(&self.url("/rest/v1/user/login"))
            .call()
            .map_err(map_ureq_err)?;
        let status = resp.status().as_u16();
        let body = resp.body_mut().read_to_string().unwrap_or_default();
        if status != 200 {
            return Err(RouterError::Http {
                status,
                message: safe_message(&body),
            });
        }
        parse_login_details(&body)
    }
}

fn authed_status(status: u16, body: &str) -> Result<(), RouterError> {
    if (200..300).contains(&status) {
        Ok(())
    } else if status == 401 {
        Err(RouterError::Expired)
    } else {
        Err(RouterError::Http {
            status,
            message: safe_message(body),
        })
    }
}

/// Interpret a login response. The hub returns HTTP 201 (not 200) on success,
/// so the whole 2xx range is accepted. The body is never echoed on a failure
/// path: a success-shaped body carries the session token, and any other body
/// could too.
fn login_result(status: u16, body: &str) -> Result<Session, RouterError> {
    match status {
        s if (200..300).contains(&s) => parse_session(body),
        503 => Err(RouterError::ActiveSession),
        401 | 403 => Err(RouterError::InvalidCredentials),
        _ => Err(RouterError::Http {
            status,
            message: None,
        }),
    }
}

impl Api for Client {
    fn login(&self) -> Result<Session, RouterError> {
        let (status, body) = self.post_json(
            "/rest/v1/user/login",
            None,
            json!({ "password": self.conn.password.expose() }),
        )?;
        login_result(status, &body)
    }

    fn reservations(&self, session: &Session) -> Result<Vec<Reservation>, RouterError> {
        let (status, body) = self.get("/rest/v1/network/reservedipaddresses", session)?;
        authed_status(status, &body)?;
        parse_reservations(&body)
    }

    fn hosts(&self, session: &Session) -> Result<Vec<Device>, RouterError> {
        let (status, body) = self.get("/rest/v1/network/hosts?connectedOnly=true", session)?;
        authed_status(status, &body)?;
        parse_hosts(&body)
    }

    fn dhcp(&self, session: &Session) -> Result<DhcpSettings, RouterError> {
        let (status, body) = self.get("/rest/v1/network/ipv4/dhcp", session)?;
        authed_status(status, &body)?;
        parse_dhcp(&body)
    }

    fn reserve(&self, session: &Session, mac: &str, ip: &str) -> Result<(), RouterError> {
        // The hub's own UI adds a reservation with a per-rule PUT:
        //   PUT /rest/v1/network/reservedipaddresses  {"rule":{"macAddress":…,"ipAddress":…}}
        let (status, body) = self.put_json(
            "/rest/v1/network/reservedipaddresses",
            session,
            json!({ "rule": { "macAddress": mac, "ipAddress": ip } }),
        )?;
        authed_status(status, &body)
    }

    fn unreserve(&self, session: &Session, mac: &str) -> Result<(), RouterError> {
        // The hub's own UI removes a reservation by MAC:
        //   DELETE /rest/v1/network/reservedipaddresses/{mac}
        let (status, body) = self.delete(
            &format!("/rest/v1/network/reservedipaddresses/{mac}"),
            session,
        )?;
        authed_status(status, &body)
    }

    fn logout(&self, session: &Session) {
        // Best-effort; the URL contains the token and must never be logged.
        if let Some(user_id) = session.user_id.as_deref() {
            let _ = self.delete(
                &format!("/rest/v1/user/{}/token/{}", user_id, session.token.expose()),
                session,
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Sync orchestration
// ---------------------------------------------------------------------------

/// Data gathered during an authenticated pass, with best-effort partial reads.
struct AuthedData {
    reservations: Vec<Reservation>,
    devices: Vec<Device>,
    dhcp: Option<DhcpSettings>,
    errors: Vec<String>,
}

fn read_authed(api: &dyn Api, session: &Session) -> Result<AuthedData, RouterError> {
    let mut errors = Vec::new();
    // Reservations are the core import: a failure here aborts (and may retry
    // once on an expired token from the caller).
    let reservations = api.reservations(session)?;
    // Connected devices and DHCP settings are enrichment: failures degrade
    // gracefully instead of aborting the whole sync.
    let devices = match api.hosts(session) {
        Ok(d) => d,
        Err(e) => {
            errors.push(format!("connected devices: {e}"));
            Vec::new()
        }
    };
    let dhcp = match api.dhcp(session) {
        Ok(d) => Some(d),
        Err(e) => {
            errors.push(format!("dhcp settings: {e}"));
            None
        }
    };
    Ok(AuthedData {
        reservations,
        devices,
        dhcp,
        errors,
    })
}

/// Log in, read the router, and always log out — including when a read fails
/// or the token expires (which triggers a single re-login + retry).
fn run_authed(api: &dyn Api) -> Result<AuthedData, RouterError> {
    let mut sessions: Vec<Session> = Vec::new();
    let result = (|| {
        let session = api.login()?;
        sessions.push(session);
        match read_authed(api, sessions.last().expect("just pushed")) {
            Ok(data) => Ok(data),
            Err(RouterError::Expired) => {
                let session = api.login()?;
                sessions.push(session);
                read_authed(api, sessions.last().expect("just pushed"))
            }
            Err(e) => Err(e),
        }
    })();
    for session in &sessions {
        api.logout(session);
    }
    result
}

/// Log in, run a single write, and always log out (with a single re-login +
/// retry if the token expired). Shared by reserve and unreserve.
fn with_session_write(
    api: &dyn Api,
    op: impl Fn(&dyn Api, &Session) -> Result<(), RouterError>,
) -> Result<(), RouterError> {
    let mut sessions: Vec<Session> = Vec::new();
    let result = (|| {
        let session = api.login()?;
        sessions.push(session);
        match op(api, sessions.last().expect("just pushed")) {
            Ok(()) => Ok(()),
            Err(RouterError::Expired) => {
                let session = api.login()?;
                sessions.push(session);
                op(api, sessions.last().expect("just pushed"))
            }
            Err(e) => Err(e),
        }
    })();
    for session in &sessions {
        api.logout(session);
    }
    result
}

fn reserve_with_api(api: &dyn Api, mac: &str, ip: &str) -> Result<(), RouterError> {
    with_session_write(api, |a, s| a.reserve(s, mac, ip))
}

fn unreserve_with_api(api: &dyn Api, mac: &str) -> Result<(), RouterError> {
    with_session_write(api, |a, s| a.unreserve(s, mac))
}

// ---------------------------------------------------------------------------
// Sync report
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct Conflict {
    pub mac: String,
    pub ip: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DhcpSummary {
    pub enabled: bool,
    pub pool: String,
    pub subnet_mask: String,
    pub lease_time: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SyncReport {
    pub router: String,
    pub reservations_found: usize,
    pub devices_found: usize,
    pub records_created: usize,
    pub records_updated: usize,
    pub conflicts: Vec<Conflict>,
    pub errors: Vec<String>,
    pub dhcp: Option<DhcpSummary>,
}

/// Pure merge logic: fold reservations + device observations into the cache.
/// Never deletes anything, never marks hosts offline, and never overwrites a
/// manually-maintained field. Conflicts are reported instead of overwritten.
pub fn apply_sync(
    cache: &mut Cache,
    reservations: &[Reservation],
    devices: &[Device],
    dhcp: Option<&DhcpSettings>,
    read_errors: &[String],
    router_name: &str,
    now: u64,
) -> (SyncReport, HashSet<IpAddr>) {
    let mut report = SyncReport {
        router: router_name.to_string(),
        reservations_found: reservations.len(),
        devices_found: devices.len(),
        records_created: 0,
        records_updated: 0,
        conflicts: Vec::new(),
        errors: read_errors.to_vec(),
        dhcp: dhcp.map(|d| DhcpSummary {
            enabled: d.enable,
            pool: format!("{} - {}", d.min_address, d.max_address),
            subnet_mask: d.subnet_mask.clone(),
            lease_time: d.lease_time,
        }),
    };
    let mut dirty: HashSet<IpAddr> = HashSet::new();
    let pool = dhcp.and_then(DhcpSettings::pool);

    // Pass 1: reservations → reserved hosts (create/update).
    for r in reservations {
        let mac = match normalize_mac(&r.mac_address) {
            Some(m) => m,
            None => {
                report.errors.push(format!(
                    "skipped reservation with invalid MAC {:?}",
                    r.mac_address
                ));
                continue;
            }
        };
        let ip = match r.ip_address.parse::<IpAddr>() {
            Ok(ip) => ip,
            Err(_) => {
                report.errors.push(format!(
                    "skipped reservation {mac} with invalid IP {:?}",
                    r.ip_address
                ));
                continue;
            }
        };
        if let (Some((min, max)), IpAddr::V4(v4)) = (pool, ip) {
            if v4 < min || v4 > max {
                report.errors.push(format!(
                    "reservation {mac} → {ip} is outside the router DHCP pool ({min} - {max})"
                ));
                continue;
            }
        }

        // Conflict: this IP already belongs to a different MAC.
        if let Some(existing) = cache.hosts.get(&ip) {
            if let Some(ex_mac) = existing.mac.as_deref() {
                if !mac_eq(existing, &mac) {
                    report.conflicts.push(Conflict {
                        mac,
                        ip: ip.to_string(),
                        message: format!("IP {ip} is already mapped to MAC {ex_mac}"),
                    });
                    continue;
                }
            }
        }
        // Conflict: this MAC is already mapped to a different IP.
        if let Some(other) = cache.hosts.values().find(|h| h.ip != ip && mac_eq(h, &mac)) {
            report.conflicts.push(Conflict {
                mac: mac.clone(),
                ip: ip.to_string(),
                message: format!("MAC {mac} is already mapped to IP {}", other.ip),
            });
            continue;
        }

        let created = !cache.hosts.contains_key(&ip);
        let h = cache.hosts.entry(ip).or_insert_with(|| Host::new(ip));
        h.mac = Some(mac.clone());
        h.vendor = net::vendor(&mac).map(String::from);
        h.reserved = true;
        h.source_router = Some(router_name.to_string());
        h.last_sync = Some(now);
        dirty.insert(ip);
        if created {
            report.records_created += 1;
        } else {
            report.records_updated += 1;
        }
    }

    // Pass 2: connected devices → enrich matching hosts by MAC. Observations
    // alone never create a record or flip `reserved`/`online`.
    for d in devices {
        let Some(mac) = normalize_mac(&d.mac_address) else {
            continue;
        };
        let Some(ip) = cache.hosts.values().find(|h| mac_eq(h, &mac)).map(|h| h.ip) else {
            continue;
        };
        let Some(h) = cache.hosts.get_mut(&ip) else {
            continue;
        };
        if h.hostname.is_none() {
            if let Some(hn) = d.hostname_clean() {
                h.hostname = Some(hn);
            }
        }
        if h.source_router.is_none() {
            h.source_router = Some(router_name.to_string());
        }
        h.last_observed = Some(now);
        dirty.insert(ip);
    }

    (report, dirty)
}

fn sync_with_api(
    api: &dyn Api,
    cache: &mut Cache,
    router_name: &str,
) -> Result<(SyncReport, HashSet<IpAddr>), RouterError> {
    let data = run_authed(api)?;
    Ok(apply_sync(
        cache,
        &data.reservations,
        &data.devices,
        data.dhcp.as_ref(),
        &data.errors,
        router_name,
        now(),
    ))
}

// ---------------------------------------------------------------------------
// Serialization (one operation per router at a time)
// ---------------------------------------------------------------------------

fn state_dir() -> PathBuf {
    crate::store::path()
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn sanitize_name(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn router_lock_path(name: &str) -> PathBuf {
    state_dir().join(format!("router-{}.lock", sanitize_name(name)))
}

/// Cross-process serialization per router. Fails fast (no spinning) if another
/// sync/test for the same router is already running; breaks stale locks
/// (> 10 minutes, well beyond a worst-case 4×timeout sync).
fn with_router_lock<T>(name: &str, f: impl FnOnce() -> Result<T>) -> Result<T> {
    let p = router_lock_path(name);
    if let Some(dir) = p.parent() {
        fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    match OpenOptions::new().write(true).create_new(true).open(&p) {
        Ok(mut fh) => {
            let _ = writeln!(fh, "{}", std::process::id());
            let _ = fh.flush();
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let stale = fs::metadata(&p)
                .and_then(|m| m.modified())
                .map(|t| t.elapsed().unwrap_or_default() > Duration::from_secs(600))
                .unwrap_or(false);
            if stale {
                let _ = fs::remove_file(&p);
            } else {
                bail!(
                    "another sync is already running for router '{name}' \
                     (remove {} if this is stale)",
                    p.display()
                );
            }
            // Retry the create after breaking a stale lock.
            match OpenOptions::new().write(true).create_new(true).open(&p) {
                Ok(mut fh) => {
                    let _ = writeln!(fh, "{}", std::process::id());
                    let _ = fh.flush();
                }
                Err(e) => return Err(e).with_context(|| format!("locking {}", p.display())),
            }
        }
        Err(e) => return Err(e).with_context(|| format!("locking {}", p.display())),
    }
    struct Guard(PathBuf);
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }
    let _guard = Guard(p);
    f()
}

// ---------------------------------------------------------------------------
// Public entry points
// ---------------------------------------------------------------------------

/// Import DHCP reservations and enrich with connected devices. Loads and
/// merge-saves the cache; on any failure nothing is persisted.
pub fn sync_router(conn: &Connection) -> Result<SyncReport> {
    with_router_lock(&conn.name, || {
        let client = Client::new(conn.clone());
        let mut cache = crate::store::load();
        let baseline = cache.clone();
        let (report, dirty) =
            sync_with_api(&client, &mut cache, &conn.name).map_err(|e| anyhow::anyhow!(e))?;
        crate::store::merge_save(&cache, &baseline, &dirty)?;
        Ok(report)
    })
}

/// Write a reservation to the router only (no local cache changes). Used by
/// the TUI, which manages its own in-memory cache.
pub fn reserve_on_router(conn: &Connection, mac: &str, ip: &IpAddr) -> Result<()> {
    with_router_lock(&conn.name, || {
        let client = Client::new(conn.clone());
        reserve_with_api(&client, mac, &ip.to_string()).map_err(|e| anyhow::anyhow!(e))
    })
}

/// Remove a reservation from the router by MAC (no local cache changes).
pub fn unreserve_on_router(conn: &Connection, mac: &str) -> Result<()> {
    with_router_lock(&conn.name, || {
        let client = Client::new(conn.clone());
        unreserve_with_api(&client, mac).map_err(|e| anyhow::anyhow!(e))
    })
}

/// Reserve `ip` → `mac` on the router (a static DHCP lease). After the router
/// write succeeds, the local cache is updated to match so IPAM reflects the
/// reservation without waiting for the next sync.
pub fn reserve_router(conn: &Connection, mac: &str, ip: &IpAddr) -> Result<()> {
    reserve_on_router(conn, mac, ip)?;
    let mut cache = crate::store::load();
    let baseline = cache.clone();
    let h = cache.hosts.entry(*ip).or_insert_with(|| Host::new(*ip));
    h.mac = Some(mac.to_string());
    h.vendor = net::vendor(mac).map(String::from);
    h.reserved = true;
    h.source_router = Some(conn.name.clone());
    h.last_sync = Some(now());
    let mut dirty: HashSet<IpAddr> = HashSet::new();
    dirty.insert(*ip);
    crate::store::merge_save(&cache, &baseline, &dirty)?;
    Ok(())
}

/// Remove a reservation from the router and clear the local reserved flag on
/// any host carrying that MAC.
pub fn unreserve_router(conn: &Connection, mac: &str) -> Result<()> {
    unreserve_on_router(conn, mac)?;
    let mut cache = crate::store::load();
    let baseline = cache.clone();
    let mut dirty: HashSet<IpAddr> = HashSet::new();
    for h in cache.hosts.values_mut() {
        if h.mac.as_deref().and_then(normalize_mac).as_deref() == Some(mac) {
            h.reserved = false;
            dirty.insert(h.ip);
        }
    }
    if !dirty.is_empty() {
        crate::store::merge_save(&cache, &baseline, &dirty)?;
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
pub struct TestReport {
    pub router: String,
    pub base_url: String,
    pub reachable: bool,
    pub authenticated: bool,
    pub login_details: Option<LoginDetails>,
    pub message: String,
}

/// Verify connectivity and authentication, then log out. Authentication
/// outcomes (invalid password, another active session) are reported rather
/// than raised; only transport-level failures are returned as errors.
pub fn test_router(conn: &Connection) -> Result<TestReport> {
    with_router_lock(&conn.name, || {
        let client = Client::new(conn.clone());
        let login_details = client.login_details().ok();
        match client.login() {
            Ok(session) => {
                client.logout(&session);
                Ok(TestReport {
                    router: conn.name.clone(),
                    base_url: conn.base_url.clone(),
                    reachable: true,
                    authenticated: true,
                    login_details,
                    message: "authenticated OK".into(),
                })
            }
            Err(RouterError::ActiveSession) => Ok(TestReport {
                router: conn.name.clone(),
                base_url: conn.base_url.clone(),
                reachable: true,
                authenticated: false,
                login_details,
                message: "a user is already logged in to the router's admin interface — \
                          log out of the router web UI and retry"
                    .into(),
            }),
            Err(RouterError::InvalidCredentials) => Ok(TestReport {
                router: conn.name.clone(),
                base_url: conn.base_url.clone(),
                reachable: true,
                authenticated: false,
                login_details,
                message: "invalid settings password".into(),
            }),
            Err(e) => Err(anyhow::anyhow!(e)),
        }
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn host_with_mac(ip: &str, mac: &str) -> Host {
        let mut h = Host::new(ip.parse().unwrap());
        h.mac = Some(mac.to_string());
        h
    }

    // ---- fixtures (from the verified API responses in the task) ----

    const LOGIN_OK: &str = r#"{
        "created": {"token": "s3cret-token", "userId": "42", "userLevel": "admin"}
    }"#;

    const LOGIN_ACTIVE: &str =
        r#"{"status":503,"message":"A user is logged in!","errorCode":65545}"#;

    const RESERVATIONS: &str = r#"{
        "rules": [
            {"macAddress":"aa:bb:cc:dd:ee:01","ipAddress":"10.10.10.100"},
            {"macAddress":"AA:BB:CC:DD:EE:02","ipAddress":"10.10.10.102"},
            {"macAddress":"aa:bb:cc:dd:00:03","ipAddress":"10.10.10.166"}
        ]
    }"#;

    const HOSTS: &str = r#"{
        "hosts": {"hosts": [
            {"macAddress":"aa:bb:cc:dd:ee:01","config":{
                "connected":true,"deviceName":"","deviceType":"unknown",
                "hostname":"nas","interface":"wifi",
                "ipv4":{"address":"10.10.10.100","leaseTimeRemaining":84900}}},
            {"macAddress":"aa:bb:cc:dd:00:03","config":{
                "connected":true,"deviceName":"cam","deviceType":"camera",
                "hostname":"","interface":"ethernet",
                "ethernet":{"port":1},
                "ipv4":{"address":"10.10.10.166"}}}
        ]}
    }"#;

    const DHCP: &str = r#"{
        "dhcp":{"enable":true,"minAddress":"10.10.10.10","maxAddress":"10.10.10.254",
                "subnetMask":"255.255.255.0","leaseTime":86400,"maxIps":254,
                "allowedIps":[],"blockedIps":[]}
    }"#;

    // ---- response parsing ----

    #[test]
    fn parses_login_session() {
        let s = parse_session(LOGIN_OK).unwrap();
        assert_eq!(s.user_id.as_deref(), Some("42"));
        assert_eq!(format!("{s:?}").contains("token"), true);
        assert!(
            !format!("{s:?}").contains("s3cret-token"),
            "token must be redacted"
        );
    }

    #[test]
    fn parses_login_with_numeric_user_id() {
        let s = parse_session(r#"{"created":{"token":"t","userId":42}}"#).unwrap();
        assert_eq!(s.user_id.as_deref(), Some("42"));
    }

    #[test]
    fn login_accepts_201_created() {
        // The real hub returns HTTP 201 for a successful login.
        let s = login_result(201, LOGIN_OK).unwrap();
        assert_eq!(s.user_id.as_deref(), Some("42"));
        assert!(login_result(200, LOGIN_OK).is_ok());
    }

    #[test]
    fn login_failures_never_leak_the_token() {
        // A 5xx body that contains a token must not surface it in the error.
        let err =
            login_result(500, r#"{"created":{"token":"LEAK-TOKEN","userId":3}}"#).unwrap_err();
        let msg = err.to_string();
        assert!(
            !msg.contains("LEAK-TOKEN"),
            "token leaked into error: {msg}"
        );
        assert!(matches!(
            err,
            RouterError::Http {
                status: 500,
                message: None
            }
        ));
        assert!(matches!(
            login_result(503, LOGIN_ACTIVE),
            Err(RouterError::ActiveSession)
        ));
        assert!(matches!(
            login_result(401, "{}"),
            Err(RouterError::InvalidCredentials)
        ));
    }

    #[test]
    fn parses_reservations_normalizes_mac() {
        let rs = parse_reservations(RESERVATIONS).unwrap();
        assert_eq!(rs.len(), 3);
        assert_eq!(
            normalize_mac(&rs[1].mac_address).unwrap(),
            "aa:bb:cc:dd:ee:02"
        );
    }

    #[test]
    fn parses_hosts_and_dhcp() {
        let ds = parse_hosts(HOSTS).unwrap();
        assert_eq!(ds.len(), 2);
        assert_eq!(ds[0].hostname_clean().as_deref(), Some("nas"));
        assert_eq!(ds[1].hostname_clean(), None, "blank hostname is None");
        let dhcp = parse_dhcp(DHCP).unwrap();
        assert!(dhcp.enable);
        assert_eq!(
            dhcp.pool(),
            Some((
                "10.10.10.10".parse().unwrap(),
                "10.10.10.254".parse().unwrap()
            ))
        );
    }

    #[test]
    fn malformed_json_is_rejected() {
        assert!(matches!(
            parse_session("not json"),
            Err(RouterError::Malformed(_))
        ));
        assert!(matches!(
            parse_reservations("{}"),
            Err(RouterError::Malformed(_))
        ));
    }

    // ---- MAC matching ----

    #[test]
    fn mac_normalization_handles_formats() {
        assert_eq!(
            normalize_mac("AA:BB:CC:DD:EE:FF").unwrap(),
            "aa:bb:cc:dd:ee:ff"
        );
        assert_eq!(
            normalize_mac("aa-bb-cc-dd-ee-ff").unwrap(),
            "aa:bb:cc:dd:ee:ff"
        );
        assert_eq!(normalize_mac("aabbccddeeff").unwrap(), "aa:bb:cc:dd:ee:ff");
        assert_eq!(normalize_mac("nope"), None);
    }

    // ---- idempotent import ----

    #[test]
    fn import_is_idempotent_and_preserves_annotations() {
        let rs = parse_reservations(RESERVATIONS).unwrap();
        let ds = parse_hosts(HOSTS).unwrap();
        let dhcp = parse_dhcp(DHCP).unwrap();

        let mut cache = Cache::default();
        let mut annotated = Host::new(ip("10.10.10.100"));
        annotated.name = Some("my-nas".into());
        annotated.note = Some("keep me".into());
        annotated.tags = vec!["infra".into()];
        cache.hosts.insert(annotated.ip, annotated);

        let (r1, dirty1) = apply_sync(&mut cache, &rs, &ds, Some(&dhcp), &[], "virgin", 1000);
        assert_eq!(r1.conflicts.len(), 0);
        assert_eq!(r1.records_created, 2);
        assert_eq!(r1.records_updated, 1);
        assert_eq!(r1.devices_found, 2);

        // Hostname enriched from device, annotations preserved.
        let h = &cache.hosts[&ip("10.10.10.100")];
        assert_eq!(h.hostname.as_deref(), Some("nas"));
        assert_eq!(h.name.as_deref(), Some("my-nas"));
        assert_eq!(h.note.as_deref(), Some("keep me"));
        assert_eq!(h.tags, vec!["infra"]);
        assert!(h.reserved);
        assert_eq!(h.source_router.as_deref(), Some("virgin"));

        // Second run: no conflicts, no new records, same state.
        let before = cache.clone();
        let (r2, _dirty2) = apply_sync(&mut cache, &rs, &ds, Some(&dhcp), &[], "virgin", 2000);
        assert_eq!(r2.conflicts.len(), 0);
        assert_eq!(r2.records_created, 0);
        assert_eq!(r2.records_updated, 3);
        for (k, v) in &before.hosts {
            assert_eq!(cache.hosts[k].mac, v.mac);
            assert_eq!(cache.hosts[k].reserved, v.reserved);
        }
        // last_sync advances (it is a timestamp), nothing else changes.
        assert_eq!(cache.hosts[&ip("10.10.10.100")].last_sync, Some(2000));
        let _ = dirty1;
    }

    #[test]
    fn devices_do_not_create_records_or_reserve() {
        let ds = parse_hosts(HOSTS).unwrap();
        let mut cache = Cache::default();
        let (r, dirty) = apply_sync(&mut cache, &[], &ds, None, &[], "virgin", 1000);
        assert_eq!(r.records_created, 0);
        assert!(
            cache.hosts.is_empty(),
            "observations are not proof of a reservation"
        );
        assert!(dirty.is_empty());
    }

    // ---- conflicts ----

    #[test]
    fn conflicting_ip_and_mac_are_surfaced_not_overwritten() {
        let rs = parse_reservations(RESERVATIONS).unwrap();
        let mut cache = Cache::default();
        // .100 is already taken by a different MAC.
        cache.hosts.insert(
            ip("10.10.10.100"),
            host_with_mac("10.10.10.100", "00:11:22:33:44:55"),
        );
        let (r, _) = apply_sync(&mut cache, &rs, &[], None, &[], "virgin", 1000);
        assert_eq!(r.conflicts.len(), 1);
        assert_eq!(r.conflicts[0].ip, "10.10.10.100");
        // Original mapping untouched.
        assert_eq!(
            cache.hosts[&ip("10.10.10.100")].mac.as_deref(),
            Some("00:11:22:33:44:55")
        );
        // The other two imported fine.
        assert_eq!(r.records_created, 2);
    }

    #[test]
    fn mac_bound_elsewhere_is_a_conflict() {
        let rs = parse_reservations(RESERVATIONS).unwrap();
        let mut cache = Cache::default();
        // Same MAC as reservation #1 but on a different IP.
        cache.hosts.insert(
            ip("10.10.10.99"),
            host_with_mac("10.10.10.99", "aa:bb:cc:dd:ee:01"),
        );
        let (r, _) = apply_sync(&mut cache, &rs, &[], None, &[], "virgin", 1000);
        assert!(r.conflicts.iter().any(|c| c.mac == "aa:bb:cc:dd:ee:01"));
        assert_eq!(
            cache.hosts[&ip("10.10.10.99")].mac.as_deref(),
            Some("aa:bb:cc:dd:ee:01")
        );
    }

    // ---- partial failures ----

    #[test]
    fn malformed_reservations_are_skipped_without_aborting() {
        let bad = parse_reservations(
            r#"{"rules":[
                {"macAddress":"zz:zz","ipAddress":"10.10.10.10"},
                {"macAddress":"aa:bb:cc:dd:ee:01","ipAddress":"not-an-ip"},
                {"macAddress":"aa:bb:cc:dd:ee:01","ipAddress":"10.10.10.100"}
            ]}"#,
        )
        .unwrap();
        let mut cache = Cache::default();
        let (r, _) = apply_sync(
            &mut cache,
            &bad,
            &[],
            None,
            &["read failed".to_string()],
            "virgin",
            1000,
        );
        assert_eq!(r.errors.len(), 3, "two malformed entries + one read error");
        assert_eq!(r.records_created, 1);
        assert!(cache.hosts.contains_key(&ip("10.10.10.100")));
        assert!(!cache.hosts.contains_key(&ip("10.10.10.10")));
    }

    #[test]
    fn out_of_pool_reservation_is_reported() {
        let rs = parse_reservations(
            r#"{"rules":[{"macAddress":"aa:bb:cc:dd:ee:01","ipAddress":"10.0.0.5"}]}"#,
        )
        .unwrap();
        let dhcp = parse_dhcp(DHCP).unwrap();
        let mut cache = Cache::default();
        let (r, _) = apply_sync(&mut cache, &rs, &[], Some(&dhcp), &[], "virgin", 1000);
        assert_eq!(r.records_created, 0);
        assert_eq!(r.errors.len(), 1);
    }

    // ---- session cleanup (fake Api) ----

    struct FakeApi {
        logout_calls: std::cell::RefCell<usize>,
        fail_reservations: bool,
        expire_once: bool,
        logins: std::cell::RefCell<usize>,
        reservation_calls: std::cell::RefCell<usize>,
        reserve_calls: std::cell::RefCell<Vec<(String, String)>>,
        fail_reserve: bool,
        unreserve_calls: std::cell::RefCell<Vec<String>>,
    }

    impl FakeApi {
        fn new() -> Self {
            FakeApi {
                logout_calls: std::cell::RefCell::new(0),
                fail_reservations: false,
                expire_once: false,
                logins: std::cell::RefCell::new(0),
                reservation_calls: std::cell::RefCell::new(0),
                reserve_calls: std::cell::RefCell::new(Vec::new()),
                fail_reserve: false,
                unreserve_calls: std::cell::RefCell::new(Vec::new()),
            }
        }
        fn session() -> Session {
            Session {
                token: Secret::new("t"),
                user_id: Some("42".into()),
            }
        }
    }

    impl Api for FakeApi {
        fn login(&self) -> Result<Session, RouterError> {
            *self.logins.borrow_mut() += 1;
            Ok(Self::session())
        }
        fn reservations(&self, _: &Session) -> Result<Vec<Reservation>, RouterError> {
            let n = {
                let mut c = self.reservation_calls.borrow_mut();
                *c += 1;
                *c
            };
            if self.fail_reservations {
                return Err(RouterError::Http {
                    status: 500,
                    message: None,
                });
            }
            if self.expire_once && n == 1 {
                return Err(RouterError::Expired);
            }
            Ok(vec![Reservation {
                mac_address: "aa:bb:cc:dd:ee:01".into(),
                ip_address: "10.10.10.100".into(),
            }])
        }
        fn hosts(&self, _: &Session) -> Result<Vec<Device>, RouterError> {
            Ok(Vec::new())
        }
        fn dhcp(&self, _: &Session) -> Result<DhcpSettings, RouterError> {
            Ok(DhcpSettings {
                enable: true,
                min_address: "10.10.10.10".into(),
                max_address: "10.10.10.254".into(),
                subnet_mask: "255.255.255.0".into(),
                lease_time: 86400,
            })
        }
        fn reserve(&self, _: &Session, mac: &str, ip: &str) -> Result<(), RouterError> {
            self.reserve_calls
                .borrow_mut()
                .push((mac.to_string(), ip.to_string()));
            if self.fail_reserve {
                return Err(RouterError::Http {
                    status: 400,
                    message: Some("duplicate IP".into()),
                });
            }
            Ok(())
        }
        fn unreserve(&self, _: &Session, mac: &str) -> Result<(), RouterError> {
            self.unreserve_calls.borrow_mut().push(mac.to_string());
            Ok(())
        }
        fn logout(&self, _: &Session) {
            *self.logout_calls.borrow_mut() += 1;
        }
    }

    #[test]
    fn logout_always_attempted_after_success() {
        let api = FakeApi::new();
        let mut cache = Cache::default();
        sync_with_api(&api, &mut cache, "virgin").unwrap();
        assert_eq!(*api.logout_calls.borrow(), 1);
        assert!(cache.hosts.contains_key(&ip("10.10.10.100")));
    }

    #[test]
    fn logout_attempted_when_reservations_read_fails() {
        let mut api = FakeApi::new();
        api.fail_reservations = true;
        let mut cache = Cache::default();
        let err = sync_with_api(&api, &mut cache, "virgin").unwrap_err();
        assert!(matches!(err, RouterError::Http { status: 500, .. }));
        assert_eq!(*api.logout_calls.borrow(), 1, "logout even on read failure");
        assert!(cache.hosts.is_empty(), "no partial writes on failure");
    }

    #[test]
    fn expired_session_relogs_in_once_and_logs_out_both() {
        let mut api = FakeApi::new();
        api.expire_once = true;
        let mut cache = Cache::default();
        sync_with_api(&api, &mut cache, "virgin").unwrap();
        assert_eq!(*api.logins.borrow(), 2, "one re-login");
        assert_eq!(*api.logout_calls.borrow(), 2, "both sessions logged out");
        assert!(cache.hosts.contains_key(&ip("10.10.10.100")));
    }

    #[test]
    fn base_url_normalization() {
        assert_eq!(
            normalize_base_url("https://10.10.10.1/"),
            "https://10.10.10.1"
        );
        assert_eq!(
            normalize_base_url("https://10.10.10.1"),
            "https://10.10.10.1"
        );
    }

    #[test]
    fn secret_never_leaks_in_debug() {
        let c = Connection::new("virgin", "https://10.10.10.1", false, 15, "hunter2");
        let s = format!("{c:?}");
        assert!(!s.contains("hunter2"), "password must be redacted: {s}");
        assert!(s.contains("<redacted>"));
    }

    #[test]
    fn validate_reservation_rejects_multicast_and_bad_input() {
        assert_eq!(
            validate_reservation("AA:BB:CC:DD:EE:FF", &ip("10.10.10.200")).unwrap(),
            "aa:bb:cc:dd:ee:ff"
        );
        assert!(validate_reservation("nope", &ip("10.10.10.200")).is_err());
        // Multicast: least-significant bit of the first octet is set.
        assert!(validate_reservation("01:00:5e:00:00:01", &ip("10.10.10.200")).is_err());
        assert!(validate_reservation("33:33:00:00:00:01", &ip("10.10.10.200")).is_err());
        // IPv6 is not reservable on this router.
        assert!(validate_reservation("aa:bb:cc:dd:ee:ff", &ip("fe80::1")).is_err());
    }

    #[test]
    fn reserve_logs_out_after_success() {
        let api = FakeApi::new();
        reserve_with_api(&api, "aa:bb:cc:dd:ee:ff", "10.10.10.200").unwrap();
        assert_eq!(api.reserve_calls.borrow().len(), 1);
        assert_eq!(
            api.reserve_calls.borrow()[0],
            ("aa:bb:cc:dd:ee:ff".to_string(), "10.10.10.200".to_string())
        );
        assert_eq!(*api.logout_calls.borrow(), 1);
    }

    #[test]
    fn reserve_logs_out_after_failure() {
        let mut api = FakeApi::new();
        api.fail_reserve = true;
        let err = reserve_with_api(&api, "aa:bb:cc:dd:ee:ff", "10.10.10.200").unwrap_err();
        assert!(matches!(err, RouterError::Http { status: 400, .. }));
        assert_eq!(
            *api.logout_calls.borrow(),
            1,
            "logout even on reserve failure"
        );
    }

    #[test]
    fn unreserve_logs_out_and_deletes_by_mac() {
        let api = FakeApi::new();
        unreserve_with_api(&api, "aa:bb:cc:dd:ee:ff").unwrap();
        assert_eq!(
            api.unreserve_calls.borrow().as_slice(),
            ["aa:bb:cc:dd:ee:ff"]
        );
        assert_eq!(*api.logout_calls.borrow(), 1);
    }
}
