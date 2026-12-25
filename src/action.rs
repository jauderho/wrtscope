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

/// The `htmode` of a `wifi-device` section: the mode and the channel width. It keeps the exact
/// text, so that an undo writes the same text again. It refers to a row of the list, because serde
/// cannot derive for a `&'static str` field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct HtMode(&'static Mode);

#[derive(Debug, PartialEq, Eq)]
struct Mode {
    text: &'static str,
    width: u64,
}

const fn mode(text: &'static str, width: u64) -> Mode {
    Mode { text, width }
}

const MODES: [Mode; 16] = [
    mode("HT20", 20),
    mode("HT40", 40),
    mode("HT40+", 40),
    mode("HT40-", 40),
    mode("VHT20", 20),
    mode("VHT40", 40),
    mode("VHT80", 80),
    mode("VHT160", 160),
    mode("HE20", 20),
    mode("HE40", 40),
    mode("HE80", 80),
    mode("HE160", 160),
    mode("EHT20", 20),
    mode("EHT40", 40),
    mode("EHT80", 80),
    mode("EHT160", 160),
];

impl HtMode {
    /// `None` for a mode that is not in the list. Case counts.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        MODES.iter().find(|m| m.text == text).map(Self)
    }

    /// Channel width in MHz.
    #[must_use]
    pub fn width(&self) -> u64 {
        self.0.width
    }

    /// One step down in the same family, without `+` or `-`. `None` at 20 MHz.
    #[must_use]
    pub fn narrower(&self) -> Option<Self> {
        let family = |m: &Mode| m.text.trim_end_matches(|c: char| !c.is_ascii_alphabetic());
        MODES
            .iter()
            .find(|m| {
                family(m) == family(self.0)
                    && m.width * 2 == self.0.width
                    && !m.text.ends_with(['+', '-'])
            })
            .map(Self)
    }
}

impl fmt::Display for HtMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0.text)
    }
}

impl TryFrom<String> for HtMode {
    type Error = &'static str;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        Self::parse(&raw).ok_or("not an htmode")
    }
}

impl From<HtMode> for String {
    fn from(mode: HtMode) -> Self {
        mode.0.text.to_string()
    }
}

/// The value of one option that can be changed. In JSON it is the value alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Setting {
    Channel(Channel),
    Width(HtMode),
}

impl Setting {
    /// Name of the UCI option.
    #[must_use]
    pub fn option(&self) -> &'static str {
        match self {
            Self::Channel(_) => "channel",
            Self::Width(_) => "htmode",
        }
    }
}

impl fmt::Display for Setting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Channel(channel) => channel.fmt(f),
            Self::Width(mode) => mode.fmt(f),
        }
    }
}

impl From<Channel> for Setting {
    fn from(channel: Channel) -> Self {
        Self::Channel(channel)
    }
}

impl From<HtMode> for Setting {
    fn from(mode: HtMode) -> Self {
        Self::Width(mode)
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
    Set {
        radio: RadioName,
        value: Setting,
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
            Self::Set { radio, value } => (
                "set",
                json!({
                    "config": "wireless",
                    "section": radio.as_str(),
                    "values": { (value.option()): value.to_string() },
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

/// The text of an option of a radio in the sections of `wireless`.
fn radio_option(sections: &[Section], radio: &RadioName, name: &str) -> Option<String> {
    let section = sections
        .iter()
        .find(|s| s.kind == "wifi-device" && s.key == radio.as_str())?;
    crate::uci::text(section.options.get(name)?)
}

/// The `channel` option of a radio in the sections of `wireless`. `None` when it is not set or
/// is not a channel.
#[must_use]
pub fn channel_of(sections: &[Section], radio: &RadioName) -> Option<Channel> {
    Channel::parse(&radio_option(sections, radio, "channel")?)
}

/// The present value of the option that `like` is about. `None` when it is not set or is not a
/// value of that kind.
#[must_use]
pub fn setting_like(sections: &[Section], radio: &RadioName, like: &Setting) -> Option<Setting> {
    let text = radio_option(sections, radio, like.option())?;
    match like {
        Setting::Channel(_) => Channel::parse(&text).map(Setting::Channel),
        Setting::Width(_) => HtMode::parse(&text).map(Setting::Width),
    }
}
