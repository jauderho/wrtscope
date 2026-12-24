//! The config file: which devices exist and how to reach them.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;
use thiserror::Error;

use crate::transport::{DeviceAccess, TlsPolicy, parse_base_url};
use crate::types::Site;

const PASSWORD_VAR: &str = "WRTSCOPE_PASSWORD";
const DEFAULT_USERNAME: &str = "wrtscope";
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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inventory {
    pub site: Site,
    pub data_dir: PathBuf,
    pub timeout: Duration,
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
    #[error("no password for device {device}: set {device_var} or WRTSCOPE_PASSWORD")]
    NoPassword { device: String, device_var: String },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawInventory {
    site: String,
    data_dir: Option<PathBuf>,
    timeout_s: Option<u64>,
    #[serde(default)]
    device: Vec<RawDevice>,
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
        devices,
    })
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
    Ok(Device {
        name: raw.name,
        url,
        role,
        username,
        tls,
        uplink_port: raw.uplink_port,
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
    format!("{PASSWORD_VAR}_{suffix}")
}

impl Device {
    /// Adds the password from the environment. `env` is a parameter so tests need no process
    /// state.
    pub fn access(
        &self,
        timeout: Duration,
        env: &dyn Fn(&str) -> Option<String>,
    ) -> Result<DeviceAccess, InventoryError> {
        let device_var = password_var(&self.name);
        let set = |var: &str| env(var).filter(|v| !v.is_empty());
        let Some(password) = set(&device_var).or_else(|| set(PASSWORD_VAR)) else {
            return Err(InventoryError::NoPassword {
                device: self.name.clone(),
                device_var,
            });
        };
        Ok(DeviceAccess {
            url: self.url.clone(),
            username: self.username.clone(),
            password,
            tls: self.tls.clone(),
            timeout,
        })
    }
}
