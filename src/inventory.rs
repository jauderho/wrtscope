//! The config file: which devices exist and how to reach them.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;
use thiserror::Error;

use crate::action::Refuse;
use crate::moving::Owner;
use crate::quiet::Quiet;
use crate::registry::Target;
use crate::thresholds::Thresholds;
use crate::transport::{DeviceAccess, TlsPolicy, parse_base_url};
use crate::types::{Mac, Site};

const PASSWORD_VAR: &str = "WRTSCOPE_PASSWORD";
const DEFAULT_USERNAME: &str = "wrtscope";
const APPLY_PASSWORD_VAR: &str = "WRTSCOPE_APPLY_PASSWORD";
const DEFAULT_APPLY_USERNAME: &str = "wrtscope-apply";
const DEFAULT_TIMEOUT_S: u64 = 10;
const MAX_TIMEOUT_S: u64 = 120;
const MAX_NAME_LEN: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Router,
    Ap,
    Switch,
}

impl Role {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Router => "router",
            Role::Ap => "ap",
            Role::Switch => "switch",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    pub name: String,
    pub url: http::Uri,
    pub role: Role,
    pub username: String,
    pub tls: TlsPolicy,
    pub uplink_port: Option<String>,
    /// User name of the login that can write. `None`: wrtscope never changes this device.
    pub apply_username: Option<String>,
    /// What this router pings at each collect. `None`: it sends no ping.
    pub ping: Option<Target>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Inventory {
    pub site: Site,
    pub data_dir: PathBuf,
    pub timeout: Duration,
    /// Share of airtime used by others, in percent, that the owner calls a problem.
    pub airtime_limit: Option<f64>,
    /// Retry index of a radio, in percent, that the owner calls a problem.
    pub retry_limit: Option<f64>,
    /// A client that its AP hears at this level or weaker, in dBm, is a problem for the owner.
    pub signal_limit: Option<f64>,
    /// The owner permits a radio to refuse clients that it hears weaker than this, in dBm.
    pub refuse_limit: Option<i8>,
    /// Share of the time, in percent, that a 2.4 GHz radio can be busy before the owner calls it a
    /// problem.
    pub busy_limit: Option<f64>,
    /// The limits of the rules of `check`. `propose` does not use them.
    pub thresholds: Thresholds,
    pub quiet: Vec<Quiet>,
    /// Which clients move, such as a phone or a watch. That they roam is not a problem.
    pub clients: Owner,
    pub devices: Vec<Device>,
}

#[derive(Debug, Error)]
pub enum InventoryError {
    #[error("cannot read {path}: {source}")]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("{path}: {reason}")]
    Invalid { path: PathBuf, reason: String },
    #[error("no password for device {device}: set {device_var} or {site_var}")]
    NoPassword {
        device: String,
        device_var: String,
        site_var: &'static str,
    },
    #[error("changes are not permitted on {0}: it has no changes = \"ask\" in the config")]
    NoChanges(String),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawInventory {
    site: String,
    data_dir: Option<PathBuf>,
    timeout_s: Option<u64>,
    #[serde(default)]
    moving_clients: Vec<String>,
    #[serde(default)]
    settled_clients: Vec<String>,
    #[serde(default)]
    improve: RawImprove,
    #[serde(default)]
    thresholds: BTreeMap<String, f64>,
    #[serde(default)]
    quiet: Vec<RawQuiet>,
    #[serde(default)]
    device: Vec<RawDevice>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawImprove {
    airtime_not_self_pct: Option<f64>,
    radio_retry_pct: Option<f64>,
    client_signal_dbm: Option<f64>,
    refuse_weaker_than_dbm: Option<i8>,
    radio_busy_pct: Option<f64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawQuiet {
    rule: String,
    #[serde(rename = "match")]
    text: Option<String>,
    why: String,
    until: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDevice {
    name: String,
    url: String,
    role: String,
    username: Option<String>,
    uplink_port: Option<String>,
    tls_pin: Option<String>,
    changes: Option<String>,
    apply_username: Option<String>,
    ping: Option<String>,
    #[serde(default)]
    tls_insecure: bool,
    #[serde(default)]
    allow_http: bool,
}

/// `$<var>/wrtscope` if `var` is an absolute path, else `$HOME/<fallback>/wrtscope`.
#[must_use]
pub fn xdg_dir(var: &str, fallback: &str, env: &dyn Fn(&str) -> Option<String>) -> Option<PathBuf> {
    let base = env(var)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            env("HOME")
                .filter(|h| !h.is_empty())
                .map(|h| Path::new(&h).join(fallback))
        })?;
    Some(base.join("wrtscope"))
}

impl Inventory {
    pub fn load(path: &Path) -> Result<Self, InventoryError> {
        let text = std::fs::read_to_string(path).map_err(|source| InventoryError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        parse(&text).map_err(|reason| InventoryError::Invalid {
            path: path.to_path_buf(),
            reason,
        })
    }
}

/// Error text never quotes a line or a value of the file: it can hold a password.
fn toml_reason(text: &str, error: &toml::de::Error) -> String {
    let line = error.span().map_or(1, |span| {
        let start = span.start.min(text.len());
        1 + text.as_bytes()[..start]
            .iter()
            .filter(|b| **b == b'\n')
            .count()
    });
    let message = error.message();
    if message.starts_with("unknown field `password`") {
        return format!(
            "line {line}: passwords do not go in the config file, set {PASSWORD_VAR} or \
             {PASSWORD_VAR}_<NAME> in the environment"
        );
    }
    // serde quotes the bad value in these messages, so keep only what was expected.
    if ["invalid type", "invalid value", "unknown variant"]
        .iter()
        .any(|p| message.starts_with(p))
    {
        let expected = message.rsplit_once(", expected ").map_or("", |(_, e)| e);
        return format!("line {line}: wrong value, expected {expected}");
    }
    format!("line {line}: {message}")
}

fn parse(text: &str) -> Result<Inventory, String> {
    let raw: RawInventory = toml::from_str(text).map_err(|e| toml_reason(text, &e))?;
    let site = Site::parse(&raw.site).map_err(|e| format!("site: {e}"))?;
    let data_dir = match raw.data_dir {
        Some(dir) => dir,
        None => xdg_dir("XDG_DATA_HOME", ".local/share", &|k| std::env::var(k).ok())
            .ok_or("data_dir is not set, and neither is HOME")?,
    };
    let timeout_s = raw.timeout_s.unwrap_or(DEFAULT_TIMEOUT_S);
    if !(1..=MAX_TIMEOUT_S).contains(&timeout_s) {
        return Err(format!("timeout_s must be 1 to {MAX_TIMEOUT_S}"));
    }
    let clients = Owner {
        moving: macs("moving_clients", &raw.moving_clients)?,
        settled: macs("settled_clients", &raw.settled_clients)?,
    };
    if !clients.moving.is_disjoint(&clients.settled) {
        return Err("a client is in moving_clients and in settled_clients".to_string());
    }
    let airtime_limit = raw.improve.airtime_not_self_pct;
    if airtime_limit.is_some_and(|p| !(1.0..=100.0).contains(&p)) {
        return Err("airtime_not_self_pct must be 1 to 100".to_string());
    }
    let retry_limit = raw.improve.radio_retry_pct;
    if retry_limit.is_some_and(|p| !(1.0..=100.0).contains(&p)) {
        return Err("radio_retry_pct must be 1 to 100".to_string());
    }
    let signal_limit = raw.improve.client_signal_dbm;
    if signal_limit.is_some_and(|d| !(-95.0..=-40.0).contains(&d)) {
        return Err("client_signal_dbm must be -95 to -40".to_string());
    }
    let refuse_limit = raw.improve.refuse_weaker_than_dbm;
    if refuse_limit.is_some_and(|d| !Refuse::RANGE.contains(&d)) {
        return Err("refuse_weaker_than_dbm must be a whole number from -90 to -75".to_string());
    }
    let busy_limit = raw.improve.radio_busy_pct;
    if busy_limit.is_some_and(|p| !(1.0..=100.0).contains(&p)) {
        return Err("radio_busy_pct must be 1 to 100".to_string());
    }
    let thresholds = Thresholds::new(&raw.thresholds)?;
    let mut quiet = Vec::with_capacity(raw.quiet.len());
    for (index, q) in raw.quiet.into_iter().enumerate() {
        let rule = Quiet::new(q.rule, q.text, q.why, q.until);
        quiet.push(rule.map_err(|e| format!("quiet {}: {e}", index + 1))?);
    }
    if raw.device.is_empty() {
        return Err("no [[device]] is listed".to_string());
    }

    let mut devices = Vec::with_capacity(raw.device.len());
    let mut variables: HashMap<String, String> = HashMap::new();
    let mut origins = HashSet::new();
    for (index, entry) in raw.device.into_iter().enumerate() {
        let device = device(entry).map_err(|e| format!("device {}: {e}", index + 1))?;
        if let Some(other) = variables.insert(password_var(&device.name), device.name.clone()) {
            return Err(if other == device.name {
                format!("two devices are named {other}")
            } else {
                format!(
                    "devices {other} and {} use the same password variable {}",
                    device.name,
                    password_var(&device.name)
                )
            });
        }
        if !origins.insert(origin(&device.url)) {
            return Err(format!("device {}: its URL is used twice", device.name));
        }
        devices.push(device);
    }
    Ok(Inventory {
        site,
        data_dir,
        timeout: Duration::from_secs(timeout_s),
        airtime_limit,
        retry_limit,
        signal_limit,
        refuse_limit,
        busy_limit,
        thresholds,
        quiet,
        clients,
        devices,
    })
}

fn macs(key: &str, list: &[String]) -> Result<BTreeSet<Mac>, String> {
    let parse = |(index, text): (usize, &String)| {
        Mac::parse(text).map_err(|_| format!("{key} {}: no MAC", index + 1))
    };
    list.iter().enumerate().map(parse).collect()
}

/// Two spellings of one address give the same text.
fn origin(url: &http::Uri) -> String {
    let scheme = url.scheme_str().unwrap_or("https");
    let default = if scheme == "http" { 80 } else { 443 };
    format!(
        "{scheme}://{}:{}",
        url.host().unwrap_or_default().to_ascii_lowercase(),
        url.port_u16().unwrap_or(default)
    )
}

fn device(raw: RawDevice) -> Result<Device, String> {
    let name_ok = (1..=MAX_NAME_LEN).contains(&raw.name.len())
        && raw
            .name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c));
    if !name_ok {
        return Err(format!(
            "name must be 1 to {MAX_NAME_LEN} of A-Z, a-z, 0-9, '.', '_', '-'"
        ));
    }
    let url = parse_base_url(&raw.url, raw.allow_http).map_err(|e| format!("url: {e}"))?;
    let role = match raw.role.as_str() {
        "router" => Role::Router,
        "ap" => Role::Ap,
        "switch" => Role::Switch,
        _ => return Err("role must be router, ap or switch".to_string()),
    };
    let username = raw.username.unwrap_or_else(|| DEFAULT_USERNAME.to_string());
    if username.is_empty() {
        return Err("username is empty".to_string());
    }
    let tls = match (raw.tls_pin, raw.tls_insecure) {
        (Some(_), true) => return Err("set tls_pin or tls_insecure, not both".to_string()),
        (Some(pin), false) => TlsPolicy::Pin(parse_pin(&pin)?),
        (None, true) => TlsPolicy::Insecure,
        (None, false) => TlsPolicy::Verify,
    };
    let apply_username = match (raw.changes.as_deref(), raw.apply_username) {
        (Some("ask"), name) => {
            let name = name.unwrap_or_else(|| DEFAULT_APPLY_USERNAME.to_string());
            // Its password can change the Wi-Fi keys.
            if url.scheme_str() != Some("https") || raw.tls_insecure {
                return Err("changes = \"ask\" needs https and a checked certificate".to_string());
            }
            if name.is_empty() || name == username {
                return Err("apply_username must be another login than username".to_string());
            }
            Some(name)
        }
        (None | Some("never"), None) => None,
        (None | Some("never"), Some(_)) => {
            return Err("apply_username needs changes = \"ask\"".to_string());
        }
        _ => return Err("changes must be never or ask".to_string()),
    };
    let ping = match raw.ping {
        Some(_) if role != Role::Router => {
            return Err("ping is only for the role router".to_string());
        }
        Some(text) => Some(text.parse().map_err(|e| format!("ping {e}"))?),
        None => None,
    };
    Ok(Device {
        name: raw.name,
        url,
        role,
        username,
        tls,
        uplink_port: raw.uplink_port,
        apply_username,
        ping,
    })
}

fn parse_pin(raw: &str) -> Result<[u8; 32], String> {
    const BAD: &str = "tls_pin must be sha256: and 64 hex digits";
    let hex: Vec<u8> = raw
        .strip_prefix("sha256:")
        .ok_or(BAD)?
        .bytes()
        .filter(|b| *b != b':')
        .collect();
    let mut pin = [0u8; 32];
    if hex.len() != 2 * pin.len() || !hex.iter().all(u8::is_ascii_hexdigit) {
        return Err(BAD.to_string());
    }
    for (byte, pair) in pin.iter_mut().zip(hex.as_chunks::<2>().0) {
        let pair = std::str::from_utf8(pair).map_err(|_| BAD)?;
        *byte = u8::from_str_radix(pair, 16).map_err(|_| BAD)?;
    }
    Ok(pin)
}

fn password_var(name: &str) -> String {
    variable(PASSWORD_VAR, name)
}

fn variable(base: &str, name: &str) -> String {
    let suffix: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    format!("{base}_{suffix}")
}

impl Device {
    /// Adds the password from the environment. `env` is a parameter so tests need no process
    /// state.
    pub fn access(
        &self,
        timeout: Duration,
        env: &dyn Fn(&str) -> Option<String>,
    ) -> Result<DeviceAccess, InventoryError> {
        self.login(&self.username, PASSWORD_VAR, timeout, env)
    }

    /// The login that can write. Its password has a variable of its own, and the one of the
    /// read-only login is never tried.
    pub fn apply_access(
        &self,
        timeout: Duration,
        env: &dyn Fn(&str) -> Option<String>,
    ) -> Result<DeviceAccess, InventoryError> {
        let Some(username) = &self.apply_username else {
            return Err(InventoryError::NoChanges(self.name.clone()));
        };
        self.login(username, APPLY_PASSWORD_VAR, timeout, env)
    }

    fn login(
        &self,
        username: &str,
        site_var: &'static str,
        timeout: Duration,
        env: &dyn Fn(&str) -> Option<String>,
    ) -> Result<DeviceAccess, InventoryError> {
        let device_var = variable(site_var, &self.name);
        let set = |var: &str| env(var).filter(|v| !v.is_empty());
        let Some(password) = set(&device_var).or_else(|| set(site_var)) else {
            return Err(InventoryError::NoPassword {
                device: self.name.clone(),
                device_var,
                site_var,
            });
        };
        Ok(DeviceAccess {
            url: self.url.clone(),
            username: username.to_string(),
            password,
            tls: self.tls.clone(),
            timeout,
        })
    }
}
