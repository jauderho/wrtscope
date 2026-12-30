//! Shared vocabulary types. This module depends on no other module.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Unix time in ms, or `None` when the clock is before 1970. Never a made-up number.
#[must_use]
pub fn now_unix_millis() -> Option<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{0}")]
pub struct InvalidName(pub String);

/// Canonical MAC address: lower case, colon separated.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Mac([u8; MAC_LEN]);

/// `aa:bb:cc:dd:ee:ff`. Many thousands are made and compared, so the text is not on the heap.
const MAC_LEN: usize = 17;

/// Site name. Used as a directory name, so only a safe path segment is accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Site(String);

/// Linux network interface name as sent to a device: 1-15 characters of `[A-Za-z0-9._-]`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IfName(String);

macro_rules! text_type {
    ($t:ident) => {
        impl $t {
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }
        impl std::fmt::Display for $t {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}
text_type!(Site);
text_type!(IfName);

impl std::fmt::Display for Mac {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::fmt::Debug for Mac {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Mac").field(&self.as_str()).finish()
    }
}

impl From<Mac> for String {
    fn from(m: Mac) -> Self {
        m.to_string()
    }
}

impl TryFrom<String> for Mac {
    type Error = InvalidName;
    fn try_from(s: String) -> Result<Self, InvalidName> {
        Mac::parse(&s)
    }
}

impl Mac {
    /// Accepts `aa:bb:cc:dd:ee:ff`, `AA-BB-CC-DD-EE-FF` or `aabbccddeeff`, nothing else.
    pub fn parse(raw: &str) -> Result<Self, InvalidName> {
        let bad = || InvalidName(format!("not a MAC address: {raw:?}"));
        let b = raw.as_bytes();
        let step = match b.len() {
            12 => 2,
            17 if (b[2] == b':' || b[2] == b'-') && (5..17).step_by(3).all(|i| b[i] == b[2]) => 3,
            _ => return Err(bad()),
        };
        let mut out = [b':'; MAC_LEN];
        for (pair, to) in b.chunks(step).zip(out.chunks_mut(3)) {
            if !pair[..2].iter().all(u8::is_ascii_hexdigit) {
                return Err(bad());
            }
            to[..2].copy_from_slice(&pair[..2]);
        }
        out.make_ascii_lowercase();
        Ok(Mac(out))
    }

    /// Made by the device or its software, so its start does not name a vendor.
    #[must_use]
    pub fn is_private(&self) -> bool {
        matches!(self.0[1], b'2' | b'6' | b'a' | b'e')
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        // Always ASCII.
        std::str::from_utf8(&self.0).unwrap_or_default()
    }
}

/// True when every byte is in `[A-Za-z0-9._-]`.
fn is_plain(s: &str) -> bool {
    s.bytes()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

/// Windows treats `CON`, `con.txt` and the like as devices.
fn is_windows_device(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name).to_ascii_lowercase();
    matches!(stem.as_str(), "con" | "prn" | "aux" | "nul")
        || matches!(
            stem.as_bytes(),
            [b'c', b'o', b'm', b'1'..=b'9'] | [b'l', b'p', b't', b'1'..=b'9']
        )
}

impl Site {
    /// 1-64 characters of `[A-Za-z0-9._-]`, first and last alphanumeric, no Windows device name.
    pub fn parse(raw: &str) -> Result<Self, InvalidName> {
        let alnum = |c: Option<&u8>| c.is_some_and(u8::is_ascii_alphanumeric);
        let b = raw.as_bytes();
        if b.len() <= 64
            && is_plain(raw)
            && alnum(b.first())
            && alnum(b.last())
            && !is_windows_device(raw)
        {
            Ok(Site(raw.to_owned()))
        } else {
            Err(InvalidName(format!("not a valid site name: {raw:?}")))
        }
    }
}

impl IfName {
    /// 1-15 characters of `[A-Za-z0-9._-]`, but not `.` or `..`.
    pub fn parse(raw: &str) -> Result<Self, InvalidName> {
        if (1..=15).contains(&raw.len()) && is_plain(raw) && raw != "." && raw != ".." {
            Ok(IfName(raw.to_owned()))
        } else {
            Err(InvalidName(format!("not a valid interface name: {raw:?}")))
        }
    }
}

/// Year, month and day in UTC of a unix time in ms. After Howard Hinnant's `civil_from_days`.
#[must_use]
pub fn utc_date(ms: u64) -> (u64, u64, u64) {
    // Count from 0000-03-01, so that the leap day is the last day of a year.
    let days = ms / 86_400_000 + 719_468;
    let era = days / 146_097;
    let doe = days % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + u64::from(month <= 2), month, day)
}

/// Unix ms of the start of a UTC day, the reverse of `utc_date`. `None` outside 1970 to 9999.
/// A day that the month does not have gives a day of the next month.
#[must_use]
pub fn utc_midnight(year: u64, month: u64, day: u64) -> Option<u64> {
    if !(1970..=9999).contains(&year) || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let y = year - u64::from(month <= 2);
    let yoe = y % 400;
    let doy = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let days = y / 400 * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468;
    Some(days * 86_400_000)
}

/// Unix ms as `YYYY-MM-DDThh:mm:ssZ`.
#[must_use]
pub fn utc(ms: u64) -> String {
    let secs = ms / 1000;
    let (year, month, day) = utc_date(ms);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        secs / 3600 % 24,
        secs / 60 % 60,
        secs % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_macs() {
        for (mac, private) in [
            ("02:00:00:00:00:01", true),
            ("a6:00:00:00:00:01", true),
            ("3a:00:00:00:00:01", true),
            ("fe:00:00:00:00:01", true),
            ("00:00:00:00:00:01", false),
            ("20:22:00:00:00:01", false),
            ("ac:00:00:00:00:01", false),
        ] {
            assert_eq!(Mac::parse(mac).unwrap().is_private(), private, "{mac}");
        }
    }

    #[test]
    fn mac_forms() {
        for ok in ["aa:bb:cc:dd:ee:0f", "AA-BB-CC-DD-EE-0F", "AAbbccddee0f"] {
            assert_eq!(Mac::parse(ok).unwrap().as_str(), "aa:bb:cc:dd:ee:0f");
        }
        for bad in [
            "",
            "aa:bb:cc:dd:ee",
            "aa:bb-cc:dd:ee:ff",
            "aa.bb.cc.dd.ee.ff",
            "aa:bb:cc:dd:ee:fg",
            "aabbccddeef",
            "aabbccddeeff0",
            "aa:bbcc:dd:ee:ff:",
            " aabbccddeeff",
            "aabbccddee\u{e9}",
            "a:abbcc:dd:ee:ff0",
        ] {
            assert!(Mac::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn mac_serde() {
        let m: Mac = serde_json::from_str("\"AA-BB-CC-DD-EE-FF\"").unwrap();
        assert_eq!(serde_json::to_string(&m).unwrap(), "\"aa:bb:cc:dd:ee:ff\"");
        assert!(serde_json::from_str::<Mac>("\"x\"").is_err());
    }

    #[test]
    fn site_names() {
        let long = "a".repeat(64);
        for ok in [
            "a",
            "home",
            "Lab-2.old_x",
            "console",
            "com10",
            long.as_str(),
        ] {
            assert!(Site::parse(ok).is_ok(), "{ok:?}");
        }
        let too_long = "a".repeat(65);
        for bad in [
            "",
            ".",
            "..",
            "../x",
            "a/b",
            "a\\b",
            ".hidden",
            "a.",
            "-a",
            "a_",
            "a b",
            "caf\u{e9}",
            "CON",
            "nul.txt",
            "Com1",
            "lpt9",
            "a\0",
            too_long.as_str(),
        ] {
            assert!(Site::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn interface_names() {
        for ok in [
            "br-lan",
            "phy0-ap0",
            "eth0.1",
            "a",
            "abcdefghijklmno",
            "...",
        ] {
            assert!(IfName::parse(ok).is_ok(), "{ok:?}");
        }
        for bad in [
            "",
            ".",
            "..",
            "abcdefghijklmnop",
            "a/b",
            "a b",
            "wlan0\n",
            "\u{e9}",
        ] {
            assert!(IfName::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn error_text_is_safe_to_print() {
        let e = Site::parse("\u{1b}[31m\u{202e}x").unwrap_err().to_string();
        assert!(e.chars().all(|c| c.is_ascii_graphic() || c == ' '), "{e}");
    }
}
