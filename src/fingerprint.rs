//! Replaces secret values with keyed fingerprints before anything reaches the disk.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;

use hmac::{Hmac, Mac};
use serde_json::Value;
use sha2::Sha256;
use thiserror::Error;

const KEY_LEN: usize = 32;

/// Option names that are always secret, after lower case and `-` to `_`.
const EXACT: &[&str] = &[
    "key",
    "key1",
    "key2",
    "key3",
    "key4",
    "psk",
    "sae",
    "password",
    "passwd",
    "pass",
    "pwd",
    "secret",
    "token",
    "pin",
    "iv",
    "shared_key",
    "private_key",
    "preshared_key",
    "wpa_psk",
    "wpa_passphrase",
    "passphrase",
    "sae_password",
    "auth_secret",
    "acct_secret",
    "dae_secret",
    "priv_key_pwd",
    "priv_key2_pwd",
    "r0kh",
    "r1kh",
    "wps_pin",
    "mesh_key",
    "wep_key",
    "community",
    "pincode",
    "apikey",
    "api_key",
];
const CONTAINS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "secret",
    "private_key",
    "preshared",
    "shared_key",
    "token",
];
const SUFFIXES: &[&str] = &["_psk", "_key", "_pwd", "_pin", "_pass"];
const PUBLIC: &[&str] = &["public_key", "pubkey", "host_key"];

#[derive(Debug, Error)]
pub enum SecretsError {
    #[error("cannot use the fingerprint key {path}: {reason}")]
    Key { path: String, reason: String },
}

/// Holds the local HMAC key. `Debug` does not show it.
pub struct Fingerprinter {
    mac: Hmac<Sha256>,
}

impl std::fmt::Debug for Fingerprinter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Fingerprinter").finish_non_exhaustive()
    }
}

impl Fingerprinter {
    /// Reads the 32-byte key at `path`, or creates it (mode 0600, never overwritten). Refuses a
    /// key file of the wrong size, a symlink, or one that others can read.
    pub fn load_or_create(path: &Path) -> Result<Self, SecretsError> {
        let fail = |reason: String| SecretsError::Key {
            path: format!("{path:?}"),
            reason,
        };
        match fs::symlink_metadata(path) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                create_key(path).map_err(|e| fail(format!("cannot create it: {e}")))?;
            }
            Err(e) => return Err(fail(e.to_string())),
        }
        read_key(path).map(Self::from_key).map_err(fail)
    }

    #[must_use]
    pub fn from_key(key: [u8; 32]) -> Self {
        // HMAC pads a short key with zeros to the block size. This form cannot fail.
        let mut block = [0u8; 64];
        block[..KEY_LEN].copy_from_slice(&key);
        Fingerprinter {
            mac: <Hmac<Sha256> as Mac>::new(&block.into()),
        }
    }

    /// `hmac:` and 32 hex digits. Equal input gives equal output.
    #[must_use]
    pub fn fingerprint(&self, secret: &str) -> String {
        let mut mac = self.mac.clone();
        mac.update(secret.as_bytes());
        let digest = mac.finalize().into_bytes();
        let hex: String = digest[..16].iter().map(|b| format!("{b:02x}")).collect();
        format!("hmac:{hex}")
    }

    /// Replaces every secret in a ubus reply, at any depth. Returns how many were replaced.
    ///
    /// Call this once on each reply. A second call fingerprints the fingerprints, because a
    /// device can send text that looks like one.
    pub fn protect(&self, body: &mut Value) -> usize {
        match body {
            Value::Object(map) => map
                .iter_mut()
                .map(|(name, value)| match keep_list(name) {
                    // A UCI section can have a secret-like name. Its options are checked one by one.
                    Some(keep) if value.get(".type").is_none() => self.hide(value, keep),
                    _ => self.protect(value),
                })
                .sum(),
            Value::Array(items) => items.iter_mut().map(|v| self.protect(v)).sum(),
            Value::String(text) => self.protect_urls(text) + self.protect_options(text),
            Value::Null | Value::Bool(_) | Value::Number(_) => 0,
        }
    }

    /// Fingerprints every string and number below a secret name, except those in `keep`.
    fn hide(&self, value: &mut Value, keep: &[&str]) -> usize {
        let text = match value {
            Value::Object(map) => return map.values_mut().map(|v| self.hide(v, keep)).sum(),
            Value::Array(items) => return items.iter_mut().map(|v| self.hide(v, keep)).sum(),
            Value::String(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            Value::Null | Value::Bool(_) => return 0,
        };
        if text.is_empty() || keep.contains(&text.as_str()) {
            return 0;
        }
        *value = Value::String(self.fingerprint(&text));
        1
    }

    /// Replaces the password in each `scheme://user:password@host` inside `text`.
    fn protect_urls(&self, text: &mut String) -> usize {
        let mut count = 0;
        let mut from = 0;
        while let Some(found) = text[from..].find("://") {
            let slash = from + found;
            let start = slash + 3;
            from = start;
            if !text[..slash].ends_with(|c: char| c.is_ascii_alphanumeric()) {
                continue;
            }
            let rest = &text[start..];
            let token = rest
                .find(|c: char| matches!(c, '"' | '\'') || c.is_whitespace())
                .map_or(rest, |end| &rest[..end]);
            let authority = token
                .find(['/', '?', '#'])
                .map_or(token, |end| &token[..end]);
            // Text after the colon that is not a port is a password with a raw `/`, `?` or `#`.
            let raw_password = !authority.starts_with('[')
                && authority
                    .split_once(':')
                    .is_some_and(|(_, port)| !port.bytes().all(|b| b.is_ascii_digit()));
            let at = authority
                .rfind('@')
                .or_else(|| token.rfind('@').filter(|_| raw_password));
            let Some(at) = at else {
                continue;
            };
            let Some(colon) = rest[..at].find(':') else {
                continue;
            };
            let password = start + colon + 1..start + at;
            if password.is_empty() {
                continue;
            }
            let replacement = self.fingerprint(&text[password.clone()]);
            from = password.start + replacement.len();
            text.replace_range(password, &replacement);
            count += 1;
        }
        count
    }

    /// Replaces the value in each `name=value` line with a secret name, as in the UCI list
    /// `hostapd_options`. The value goes to the end of the line, because it can contain spaces.
    fn protect_options(&self, text: &mut String) -> usize {
        let mut count = 0;
        let mut from = 0;
        while let Some(found) = text[from..].find('=') {
            let equals = from + found;
            from = equals + 1;
            let before = text[..equals].trim_end_matches([' ', '\t']);
            let name = before
                .rfind(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-')))
                .map_or(before, |i| &before[i..])
                .trim_start_matches(|c: char| !c.is_ascii_alphanumeric());
            let Some(keep) = keep_list(name) else {
                continue;
            };
            let end = text[from..]
                .find(['\n', '\r'])
                .map_or(text.len(), |i| from + i);
            let value = text[from..end].trim();
            if value.is_empty() || keep.contains(&value) {
                continue;
            }
            let replacement = self.fingerprint(value);
            text.replace_range(from..end, &replacement);
            from += replacement.len();
            count += 1;
        }
        count
    }
}

/// `None` when `name` is not secret. Otherwise the values that are settings, not secrets.
fn keep_list(name: &str) -> Option<&'static [&'static str]> {
    let name = name.to_ascii_lowercase().replace('-', "_");
    // `wep_key0` is as secret as `wep_key`.
    let stem = name.trim_end_matches(|c: char| c.is_ascii_digit());
    let secret = !PUBLIC.contains(&stem)
        && (EXACT.contains(&name.as_str())
            || CONTAINS.iter().any(|p| name.contains(p))
            || SUFFIXES.iter().any(|p| stem.ends_with(p)));
    if !secret {
        None
    } else if name == "key" {
        // On/off, or the index of the WEP key in use.
        Some(&["0", "1", "2", "3", "4"])
    } else if name.starts_with("ft_psk") {
        Some(&["0", "1"])
    } else {
        Some(&[])
    }
}

/// Writes a new key to a temporary file, then links it into place. The link never replaces a
/// file, so all processes that race here read the same key.
fn create_key(path: &Path) -> io::Result<()> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let mut dirs = fs::DirBuilder::new();
    dirs.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut dirs, 0o700);
    dirs.create(parent)?;

    let mut random = [0u8; KEY_LEN + 8];
    getrandom::fill(&mut random).map_err(|e| io::Error::other(e.to_string()))?;
    let (key, suffix) = random.split_at(KEY_LEN);
    let suffix: String = suffix.iter().map(|b| format!("{b:02x}")).collect();
    let temp = parent.join(format!(".key-{suffix}.tmp"));

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&temp)?;
    let linked = file
        .write_all(key)
        .and_then(|()| file.sync_all())
        .and_then(|()| match fs::hard_link(&temp, path) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
            other => other,
        });
    let removed = fs::remove_file(&temp);
    linked.and(removed)?;
    #[cfg(unix)]
    File::open(parent)?.sync_all()?;
    Ok(())
}

fn read_key(path: &Path) -> Result<[u8; KEY_LEN], String> {
    let text = |e: io::Error| e.to_string();
    // Checked before open, so that a symlink or FIFO is never opened.
    if !fs::symlink_metadata(path).map_err(text)?.is_file() {
        return Err("not a regular file".to_owned());
    }
    let mut file = File::open(path).map_err(text)?;
    let meta = file.metadata().map_err(text)?;
    if meta.len() != KEY_LEN as u64 {
        return Err(format!("size is {} bytes, not {KEY_LEN}", meta.len()));
    }
    #[cfg(unix)]
    {
        let mode = std::os::unix::fs::PermissionsExt::mode(&meta.permissions());
        if mode & 0o077 != 0 {
            return Err(format!(
                "mode {:o} lets other users use it, run chmod 600",
                mode & 0o777
            ));
        }
    }
    let mut key = [0u8; KEY_LEN];
    file.read_exact(&mut key).map_err(text)?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_rules() {
        for n in EXACT.iter().copied().chain([
            "KEY",
            "Private-Key",
            "auth_password",
            "PASSWD2",
            "x_passphrase",
            "radius_secret_file",
            "preshared",
            "my-shared-key",
            "tokens",
            "a_psk",
            "tls_key",
            "cert_pwd",
            "sim_pin",
            "smtp_pass",
            "wep_key0",
        ]) {
            assert!(keep_list(n).is_some(), "{n}");
        }
        for n in [
            "public_key",
            "Public-Key",
            "pubkey",
            "host_key",
            "ssid",
            "encryption",
            "keyfile",
            "ft_psk_generate_local",
            "passive",
            "compass",
            "privacy",
        ] {
            assert!(keep_list(n).is_none(), "{n}");
        }
    }

    #[test]
    fn hmac_matches_the_standard_form() {
        let fp = Fingerprinter::from_key([7; 32]);
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&[7; 32]).unwrap();
        mac.update(b"x");
        let hex: String = mac.finalize().into_bytes()[..16]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(fp.fingerprint("x"), format!("hmac:{hex}"));
    }
}
