//! The closed list of write calls. Nothing else can be expressed. Used only by `apply` and
//! `undo`, with a login of its own.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::registry::UbusCall;
use crate::uci::Section;

/// The channel of a `wifi-device` section.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Channel {
    Auto,
    Fixed(u16),
}

impl Channel {
    /// `None` for a text that is not a channel.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "auto" => Some(Self::Auto),
            _ if text.starts_with(['+', '0']) => None,
            _ => text
                .parse()
                .ok()
                .filter(|n| (1..=233).contains(n))
                .map(Self::Fixed),
        }
    }
}

impl fmt::Display for Channel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auto => f.write_str("auto"),
            Self::Fixed(n) => write!(f, "{n}"),
        }
    }
}

/// Name of a `wifi-device` section, such as `radio0`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct RadioName(String);

impl RadioName {
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let plain = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
        ((1..=32).contains(&raw.len()) && raw.bytes().all(plain)).then(|| Self(raw.to_string()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for RadioName {
    type Error = &'static str;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        Self::parse(&raw).ok_or("not a radio name")
    }
}

impl From<RadioName> for String {
    fn from(name: RadioName) -> Self {
        name.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriteCall {
    /// Only stages the value in this session.
    SetChannel {
        radio: RadioName,
        channel: Channel,
    },
    /// Puts the staged value in effect. Without `Confirm`, the device restores the old files
    /// after `timeout_s`.
    Apply {
        timeout_s: u32,
    },
    Confirm,
    /// Restores the old files now.
    Rollback,
    /// Forgets the staged value. A rollback stages it again in this session, and each read by
    /// the session would then show it as if it were in effect.
    Revert,
}

impl WriteCall {
    #[must_use]
    pub fn call(&self) -> UbusCall {
        let (method, args) = match self {
            Self::SetChannel { radio, channel } => (
                "set",
                json!({
                    "config": "wireless",
                    "section": radio.as_str(),
                    "values": { "channel": channel.to_string() },
                }),
            ),
            Self::Apply { timeout_s } => {
                ("apply", json!({ "rollback": true, "timeout": timeout_s }))
            }
            Self::Confirm => ("confirm", json!({})),
            Self::Rollback => ("rollback", json!({})),
            Self::Revert => ("revert", json!({ "config": "wireless" })),
        };
        UbusCall {
            object: "uci".to_string(),
            method,
            args,
        }
    }
}

/// Contents of `/usr/share/rpcd/acl.d/wrtscope-apply.json`. rpcd limits writes by config file
/// and not by option, so this login could change all of `wireless`.
#[must_use]
pub fn acl() -> Value {
    json!({
        "wrtscope-apply": {
            "description": "Lets wrtscope change Wi-Fi settings that a person approved",
            "read": {
                "ubus": {
                    "hostapd.*": ["get_status"],
                    "network.wireless": ["status"],
                    "session": ["access", "destroy"],
                    "uci": ["get"],
                },
                "uci": ["wireless"],
            },
            "write": {
                "ubus": { "uci": ["apply", "confirm", "revert", "rollback", "set"] },
                "uci": ["wireless"],
            },
        }
    })
}

/// The `channel` option of a radio in the sections of `wireless`. `None` when it is not set or
/// is not a channel.
#[must_use]
pub fn channel_of(sections: &[Section], radio: &RadioName) -> Option<Channel> {
    let section = sections
        .iter()
        .find(|s| s.kind == "wifi-device" && s.key == radio.as_str())?;
    Channel::parse(&crate::uci::text(section.options.get("channel")?)?)
}
