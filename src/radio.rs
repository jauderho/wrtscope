//! One view of each radio: what UCI asks for beside what the radio does.
//!
//! "On air" comes from hostapd only. netifd and iwinfo also report a radio as up when its
//! firmware did not load.

use std::collections::BTreeMap;

use serde_json::{Map, Value};

use crate::record::{DeviceSnapshot, FetchOutcome};
use crate::registry::{Source, UciPackage};
use crate::types::IfName;
use crate::uci;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Band {
    G2,
    G5,
    G6,
}

impl Band {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::G2 => "2.4 GHz",
            Self::G5 => "5 GHz",
            Self::G6 => "6 GHz",
        }
    }

    pub(crate) fn of_frequency(mhz: u64) -> Option<Self> {
        match mhz {
            2400..=2500 => Some(Self::G2),
            4900..=5895 => Some(Self::G5),
            5925..=7125 => Some(Self::G6),
            _ => None,
        }
    }

    /// Center frequency of a channel number.
    pub(crate) fn frequency(self, channel: u64) -> Option<u64> {
        match (self, channel) {
            (Self::G2, 14) => Some(2484),
            (Self::G2, 1..=13) => Some(2407 + 5 * channel),
            (Self::G5, 1..=177) => Some(5000 + 5 * channel),
            (Self::G6, 1..=233) => Some(5950 + 5 * channel),
            _ => None,
        }
    }
}

/// Whether an AP interface transmits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Air {
    On,
    /// hostapd waits for the end of the radar check, or still selects a channel.
    Starting(String),
    /// hostapd does not run this interface.
    Off,
    /// The recorded data cannot tell.
    Unknown(String),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Iface {
    /// UCI section name, as netifd gives it.
    pub section: String,
    pub ifname: Option<IfName>,
    /// `ap`, `sta`, `mesh` and so on.
    pub mode: String,
    pub ssid: Option<String>,
    /// The options that netifd applied. Booleans and numbers are not strings here.
    pub config: Map<String, Value>,
    /// Always `Off` for an interface that hostapd does not serve, such as `sta`.
    pub air: Air,
}

/// What the radio does now. Every field is `None` when it was not reported.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Operating {
    pub channel: Option<u64>,
    pub band: Option<Band>,
    /// Channel width in MHz.
    pub width: Option<u64>,
    /// Occupied frequency ranges in MHz, low and high. Two for 80+80.
    pub spans: Vec<(u64, u64)>,
    pub txpower_dbm: Option<i64>,
    /// Highest power that the driver and the country permit.
    pub max_txpower_dbm: Option<i64>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Radio {
    /// UCI section name, such as `radio0`.
    pub name: String,
    pub disabled: bool,
    /// Options of the `wifi-device` section. `None` when `uci.wireless` was not read.
    pub uci: Option<BTreeMap<String, Value>>,
    pub ifaces: Vec<Iface>,
    pub operating: Operating,
}

impl Radio {
    /// UCI option as text.
    #[must_use]
    pub fn option(&self, name: &str) -> Option<String> {
        uci::text(self.uci.as_ref()?.get(name)?)
    }

    /// A client or mesh interface shares this radio, so another device sets the channel.
    #[must_use]
    pub fn follows_another(&self) -> bool {
        self.ifaces
            .iter()
            .any(|i| i.mode == "sta" || i.mode == "mesh")
    }

    /// At least one AP interface transmits.
    #[must_use]
    pub fn on_air(&self) -> bool {
        self.ifaces.iter().any(|i| i.air == Air::On)
    }
}

/// Width in MHz of a mode name from UCI or iwinfo, such as `HE80`, `HT40+` or `VHT80+80`.
#[must_use]
pub fn width(mode: &str) -> Option<u64> {
    let mode = mode.to_ascii_uppercase();
    if matches!(mode.as_str(), "NOHT" | "NONE") {
        return Some(20);
    }
    let digits = mode
        .strip_prefix("EHT")
        .or_else(|| mode.strip_prefix("VHT"))
        .or_else(|| mode.strip_prefix("HE"))
        .or_else(|| mode.strip_prefix("HT"))?;
    match digits {
        "20" => Some(20),
        "40" | "40+" | "40-" => Some(40),
        "80" => Some(80),
        "160" | "80+80" => Some(160),
        "320" | "320-1" | "320-2" => Some(320),
        _ => None,
    }
}

/// Width in MHz of a global operating class, as `hostapd.get_status` reports it. `None` for a
/// class that is not in this list.
#[must_use]
pub fn op_class_width(class: u64) -> Option<u64> {
    match class {
        81 | 82 | 115 | 118 | 121 | 124 | 125 => Some(20),
        83 | 84 | 116 | 117 | 119 | 120 | 122 | 123 | 126 | 127 => Some(40),
        128 => Some(80),
        129 | 130 => Some(160),
        _ => None,
    }
}

/// The reply of a source, or why there is none. The text names the source.
pub fn reply<'a>(device: &'a DeviceSnapshot, source: &Source) -> Result<&'a Value, Missing> {
    let name = source.name();
    if let Some(error) = &device.connect_error {
        return Err(Missing::Unknown(format!("no connection: {error}")));
    }
    let record = device.records.iter().find(|r| r.source == name);
    match record.map(|r| &r.outcome) {
        Some(FetchOutcome::Ok) => device
            .responses
            .get(&name)
            .ok_or_else(|| Missing::Unknown(format!("{name}: the reply is not recorded"))),
        Some(FetchOutcome::Absent) => Err(Missing::Absent),
        Some(FetchOutcome::Denied) => Err(Missing::Unknown(format!("{name}: refused by the ACL"))),
        Some(FetchOutcome::Failed { reason }) => Err(Missing::Unknown(format!("{name}: {reason}"))),
        None => Err(Missing::Unknown(format!("{name}: not collected"))),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Missing {
    /// The device has no such object. This is a fact, not a gap.
    Absent,
    Unknown(String),
}

/// All radios of a device, by name. Empty when it has no Wi-Fi. `Err` says why they are unknown.
pub fn radios(device: &DeviceSnapshot) -> Result<Vec<Radio>, String> {
    let status = match reply(device, &Source::WirelessStatus) {
        Ok(status) => status,
        Err(Missing::Absent) => return Ok(Vec::new()),
        Err(Missing::Unknown(why)) => return Err(why),
    };
    let Some(status) = status.as_object() else {
        return Err("network.wireless.status: unexpected shape".to_string());
    };
    let configured = reply(device, &Source::Uci(UciPackage::Wireless))
        .ok()
        .and_then(uci::sections);
    status
        .iter()
        .map(|(name, body)| {
            let Some(raw) = body.get("interfaces").and_then(Value::as_array) else {
                return Err(format!("network.wireless.status: {name}: unexpected shape"));
            };
            let ifaces: Vec<Iface> = raw.iter().map(|raw| iface(device, raw)).collect();
            Ok(Radio {
                name: name.clone(),
                disabled: body.get("disabled").and_then(uci::boolean) == Some(true),
                uci: configured.as_ref().and_then(|all| {
                    all.iter()
                        .find(|s| s.kind == "wifi-device" && s.key == *name)
                        .map(|s| s.options.clone())
                }),
                operating: operating(device, &ifaces),
                ifaces,
            })
        })
        .collect()
}

fn iface(device: &DeviceSnapshot, raw: &Value) -> Iface {
    let config = raw
        .get("config")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let get = |name: &str| config.get(name).and_then(uci::text);
    let ifname = raw
        .get("ifname")
        .and_then(Value::as_str)
        .and_then(|n| IfName::parse(n).ok());
    let mode = get("mode").unwrap_or_else(|| "ap".to_string());
    let air = match &ifname {
        _ if mode != "ap" => Air::Off,
        // netifd names an interface only after its setup.
        None => Air::Off,
        Some(ifname) => match reply(device, &Source::HostapdStatus(ifname.clone())) {
            Err(Missing::Absent) => Air::Off,
            Err(Missing::Unknown(why)) => Air::Unknown(why),
            Ok(status) => on_air(status),
        },
    };
    Iface {
        section: raw
            .get("section")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        ssid: get("ssid"),
        ifname,
        mode,
        config,
        air,
    }
}

fn on_air(status: &Value) -> Air {
    let cac = status
        .get("dfs")
        .and_then(|dfs| dfs.get("cac_active"))
        .and_then(Value::as_bool);
    match status.get("status").and_then(Value::as_str) {
        _ if cac == Some(true) => Air::Starting("DFS radar check".to_string()),
        Some("ENABLED") => Air::On,
        Some("DISABLED" | "UNINITIALIZED") => Air::Off,
        Some(state) => Air::Starting(state.to_string()),
        None => Air::Unknown("hostapd.get_status: no status".to_string()),
    }
}

/// From the first interface that transmits, else from a client or mesh interface.
fn operating(device: &DeviceSnapshot, ifaces: &[Iface]) -> Operating {
    let source = ifaces
        .iter()
        .find(|i| i.air == Air::On)
        .or_else(|| ifaces.iter().find(|i| i.mode != "ap"));
    let Some(ifname) = source.and_then(|i| i.ifname.clone()) else {
        return Operating::default();
    };
    let info = reply(device, &Source::IwinfoInfo(ifname.clone())).ok();
    let hostapd = reply(device, &Source::HostapdStatus(ifname.clone())).ok();
    let number = |from: Option<&Value>, name: &str| {
        from.and_then(|v| v.get(name)?.as_u64()).filter(|n| *n > 0)
    };
    let frequency = number(hostapd, "freq").or_else(|| number(info, "frequency"));
    let band = frequency.and_then(Band::of_frequency);
    let width = info
        .and_then(|v| v.get("htmode")?.as_str())
        .and_then(self::width);
    let centers: Vec<u64> = ["center_chan1", "center_chan2"]
        .iter()
        .filter_map(|name| band?.frequency(number(info, name)?))
        .collect();
    let spans = match (width, centers.as_slice(), frequency) {
        // A known band also limits the number, which comes from the device.
        (Some(20), _, Some(f)) if band.is_some() => vec![(f - 10, f + 10)],
        (Some(160), [a, b], _) => vec![(a - 40, a + 40), (b - 40, b + 40)],
        (Some(w), [center], _) => vec![(center - w / 2, center + w / 2)],
        _ => Vec::new(),
    };
    Operating {
        channel: number(hostapd, "channel").or_else(|| number(info, "channel")),
        band,
        width,
        spans,
        txpower_dbm: info.and_then(|v| v.get("txpower")?.as_i64()),
        max_txpower_dbm: reply(device, &Source::IwinfoTxPower(ifname))
            .ok()
            .and_then(|v| {
                v.get("results")?
                    .as_array()?
                    .iter()
                    .filter_map(|row| row.get("dbm")?.as_i64())
                    .max()
            }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn widths() {
        for (mode, want) in [
            ("HT20", 20),
            ("HT40-", 40),
            ("VHT80", 80),
            ("VHT80+80", 160),
            ("HE160", 160),
            ("EHT320", 320),
            ("NOHT", 20),
        ] {
            assert_eq!(width(mode), Some(want), "{mode}");
        }
        for bad in ["", "HE", "80", "HE81", "auto"] {
            assert_eq!(width(bad), None, "{bad}");
        }
    }

    #[test]
    fn channels_and_bands() {
        assert_eq!(Band::G2.frequency(6), Some(2437));
        assert_eq!(Band::G5.frequency(42), Some(5210));
        assert_eq!(Band::G6.frequency(5), Some(5975));
        assert_eq!(Band::G2.frequency(36), None);
        assert_eq!(Band::of_frequency(5885), Some(Band::G5));
        assert_eq!(Band::of_frequency(5955), Some(Band::G6));
        assert_eq!(Band::of_frequency(900), None);
    }
}
