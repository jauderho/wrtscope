//! Rules that compare the devices of the site, and the uplink of each radio.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use super::{Node, Report, Severity, governance};
use crate::radio::{Air, Iface, Radio, reply};
use crate::registry::Source;
use crate::uci;

pub(super) const SSID_DIFFERS: &str = "roaming.ssid_settings_differ";
pub(super) const COUNTRY: &str = "governance.country_differs";
pub(super) const CLOCK: &str = "governance.clock_wrong";
pub(super) const SHARED_UPLINK: &str = "capacity.uplink_shares_radio";

/// A clock difference of this size or more is a finding.
const SKEW_MS: u64 = 30_000;
const NOT_SET: &str = "not set";

pub(super) fn run(report: &mut Report, nodes: &[Node]) {
    ssid_settings(report, nodes);
    country(report, nodes);
    clock(report, nodes);
    for node in nodes {
        uplink_shares_radio(report, node);
    }
}

fn enabled(iface: &Iface) -> bool {
    iface.config.get("disabled").and_then(uci::boolean) != Some(true)
}

/// The settings of one AP interface. `None` in a field: the value cannot be read.
struct Side<'a> {
    device: &'a str,
    /// `<device>/<radio>`.
    at: String,
    /// The encryption before `+`.
    encryption: Option<String>,
    network: Option<String>,
    roaming: Option<bool>,
    domain: Option<String>,
    /// The fingerprint of the password. Never printed.
    key: Option<&'a str>,
}

impl Side<'_> {
    fn open(&self) -> Option<bool> {
        self.encryption
            .as_deref()
            .map(|e| matches!(e, "none" | "owe"))
    }

    fn personal(&self) -> bool {
        self.encryption
            .as_deref()
            .is_some_and(|e| e.starts_with("psk") || e.starts_with("sae"))
    }
}

/// Passwords for each client or VLAN, so that `key` is not the only one.
fn many_passwords(node: &Node, radio: &Radio, index: usize, iface: &Iface) -> bool {
    let raw = reply(node.device, &Source::WirelessStatus)
        .ok()
        .and_then(|v| v.get(&radio.name)?.get("interfaces")?.get(index));
    let listed = |name: &str| match raw.and_then(|r| r.get(name)) {
        None => false,
        Some(value) => value.as_array().is_none_or(|a| !a.is_empty()),
    };
    listed("stations")
        || listed("vlans")
        || ["wpa_psk_file", "sae_password_file"]
            .iter()
            .any(|o| iface.config.contains_key(*o))
        || iface.config.get("ppsk").and_then(uci::boolean) == Some(true)
}

fn side<'a>(node: &'a Node, radio: &'a Radio, index: usize, iface: &'a Iface) -> Side<'a> {
    let get = |name: &str| iface.config.get(name);
    let encryption = match get("encryption") {
        // The OpenWrt default is an open network.
        None => Some("none".to_string()),
        Some(value) => value
            .as_str()
            .and_then(|t| t.split('+').next())
            .filter(|t| !t.is_empty())
            .map(str::to_string),
    };
    let network = match get("network") {
        None => Some(NOT_SET.to_string()),
        Some(value @ (Value::String(_) | Value::Array(_))) => {
            let names: BTreeSet<String> = uci::list(value).into_iter().collect();
            let names: Vec<String> = names.into_iter().collect();
            Some(if names.is_empty() {
                NOT_SET.to_string()
            } else {
                names.join(" ")
            })
        }
        Some(_) => None,
    };
    let domain = match get("mobility_domain") {
        None => Some(NOT_SET.to_string()),
        Some(value) => uci::text(value).map(|t| t.to_ascii_lowercase()),
    };
    let key = get("key")
        .and_then(Value::as_str)
        .filter(|k| !k.is_empty() && !many_passwords(node, radio, index, iface));
    Side {
        device: node.name(),
        at: format!("{}/{}", node.name(), radio.name),
        encryption,
        network,
        roaming: get("ieee80211r").map_or(Some(false), uci::boolean),
        domain,
        key,
    }
}

/// Where each value is used. Sides without a value are left out.
fn by_value<'a, K: Ord>(
    sides: &'a [Side],
    value: impl Fn(&'a Side) -> Option<K>,
) -> BTreeMap<K, BTreeSet<&'a str>> {
    let mut out: BTreeMap<K, BTreeSet<&str>> = BTreeMap::new();
    for side in sides {
        if let Some(value) = value(side) {
            out.entry(value).or_default().insert(&side.at);
        }
    }
    out
}

fn places(at: &BTreeSet<&str>) -> String {
    at.iter().copied().collect::<Vec<_>>().join(", ")
}

/// `<what>: <value> on <places>; ...`, when there is more than one value.
fn difference(what: &str, values: &BTreeMap<&str, BTreeSet<&str>>) -> Option<String> {
    (values.len() > 1).then(|| {
        let parts: Vec<String> = values
            .iter()
            .map(|(value, at)| format!("{value} on {}", places(at)))
            .collect();
        format!("{what}: {}", parts.join("; "))
    })
}

fn ssid_settings(report: &mut Report, nodes: &[Node]) {
    let mut ssids: BTreeMap<&str, Vec<Side>> = BTreeMap::new();
    for node in nodes {
        for radio in node.active() {
            for (index, iface) in radio.ifaces.iter().enumerate() {
                if iface.mode != "ap" || !enabled(iface) {
                    continue;
                }
                match &iface.ssid {
                    Some(ssid) => ssids
                        .entry(ssid)
                        .or_default()
                        .push(side(node, radio, index, iface)),
                    None => report.unknown(
                        SSID_DIFFERS,
                        format!("{}/{}: an SSID cannot be read", node.name(), radio.name),
                    ),
                }
            }
        }
    }
    for (ssid, sides) in ssids {
        if sides.len() > 1 {
            compare(report, ssid, &sides);
        }
    }
}

/// The parts of one SSID that cannot be compared.
fn gaps(report: &mut Report, ssid: &str, sides: &[Side]) {
    let personal = sides.iter().filter(|s| s.personal()).count();
    for side in sides {
        let parts = [
            (side.encryption.is_none(), "encryption"),
            (side.network.is_none(), "network"),
            (side.roaming.is_none(), "ieee80211r"),
            (
                side.roaming == Some(true) && side.domain.is_none(),
                "mobility_domain",
            ),
            (
                side.key.is_none()
                    && (side.encryption.is_none() || side.personal() && personal > 1),
                "password",
            ),
        ];
        for (_, part) in parts.iter().filter(|(missing, _)| *missing) {
            report.unknown(
                SSID_DIFFERS,
                format!("{} SSID \"{ssid}\": cannot compare the {part}", side.at),
            );
        }
    }
}

fn compare(report: &mut Report, ssid: &str, sides: &[Side]) {
    gaps(report, ssid, sides);
    let mut severity = Severity::Info;
    let mut evidence = Vec::new();

    let keys = by_value(sides, |s| s.key.filter(|_| s.personal()));
    if keys.len() > 1 {
        severity = Severity::Warn;
        let mut groups: Vec<String> = keys.values().map(places).collect();
        groups.sort_unstable();
        evidence.push(format!("the passwords differ: {}", groups.join("; ")));
    }

    let encryption = by_value(sides, |s| s.encryption.as_deref());
    // Open on one device and not open on another one.
    let open_differs = sides.iter().any(|a| {
        sides
            .iter()
            .any(|b| a.device != b.device && a.open() == Some(true) && b.open() == Some(false))
    });
    let what = if open_differs {
        severity = Severity::Warn;
        "encryption differs, one side is open and the other is not"
    } else {
        "encryption differs"
    };
    evidence.extend(difference(what, &encryption));
    evidence.extend(difference(
        "network differs",
        &by_value(sides, |s| s.network.as_deref()),
    ));
    let roaming = by_value(sides, |s| s.roaming.map(|on| if on { "on" } else { "off" }));
    evidence.extend(difference("802.11r differs", &roaming));
    let domains = by_value(sides, |s| {
        s.domain.as_deref().filter(|_| s.roaming == Some(true))
    });
    evidence.extend(difference("mobility_domain differs", &domains));

    if !evidence.is_empty() {
        report.find(
            SSID_DIFFERS,
            severity,
            format!("SSID \"{ssid}\": the settings are not the same on all its radios"),
            evidence,
            "A committed config with the same password, encryption, network, 802.11r setting \
             and mobility domain on all these interfaces disproves this.",
        );
    }
}

fn country(report: &mut Report, nodes: &[Node]) {
    let mut values: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for node in nodes {
        for radio in node.radios.iter().flatten().filter(|r| !r.disabled) {
            let at = format!("{}/{}", node.name(), radio.name);
            let value = match &radio.uci {
                None => Err("uci.wireless has no data for this radio"),
                Some(options) => match options.get("country") {
                    None => Ok(String::new()),
                    Some(value) => uci::text(value).ok_or("the country cannot be read"),
                },
            };
            match value {
                Err(why) => report.unknown(COUNTRY, format!("{at}: {why}")),
                Ok(code) => {
                    let code = if code.is_empty() {
                        NOT_SET.to_string()
                    } else {
                        code.to_ascii_uppercase()
                    };
                    values.entry(code).or_default().insert(at);
                }
            }
        }
    }
    let world = |code: &str| code == NOT_SET || code == "00";
    let unset = values.keys().any(|c| world(c));
    let summary = if values.len() > 1 {
        "the radios do not have the same country"
    } else if unset {
        "no country is set"
    } else {
        return;
    };
    let mut evidence: Vec<String> = values
        .iter()
        .map(|(code, at)| {
            let at: Vec<&str> = at.iter().map(String::as_str).collect();
            format!("{code}: {}", at.join(", "))
        })
        .collect();
    if unset {
        evidence.push(
            "a radio with no country, or with 00, uses the world domain: low power and few \
             channels"
                .to_string(),
        );
    }
    evidence.push("a site that moves over a border must set the country again".to_string());
    report.find(
        COUNTRY,
        Severity::Info,
        summary.to_string(),
        evidence,
        "The same country code, not 00, on all enabled radios disproves this.",
    );
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Clock {
    Good,
    Behind(u64),
    Ahead(u64),
    /// Too far off for the collector to measure.
    Wrong,
    Unknown,
}

fn clock_of(node: &Node) -> Clock {
    if let Some(skew) = node.device.clock_skew_ms {
        let size = skew.unsigned_abs();
        return match size {
            _ if size < SKEW_MS => Clock::Good,
            _ if skew < 0 => Clock::Behind(size / 1000),
            _ => Clock::Ahead(size / 1000),
        };
    }
    let name = Source::SystemInfo.name();
    let localtime = reply(node.device, &Source::SystemInfo)
        .ok()
        .and_then(|v| v.get("localtime")?.as_i64());
    let sent = node
        .device
        .records
        .iter()
        .any(|r| r.source == name && r.sent_ms.is_some());
    if localtime.is_some() && sent {
        Clock::Wrong
    } else {
        Clock::Unknown
    }
}

fn clock(report: &mut Report, nodes: &[Node]) {
    let clocks: Vec<(&str, Clock)> = nodes.iter().map(|n| (n.name(), clock_of(n))).collect();
    let all = |like: fn(Clock) -> bool| clocks.len() > 1 && clocks.iter().all(|(_, c)| like(*c));
    let collector = all(|c| matches!(c, Clock::Behind(_)))
        || all(|c| matches!(c, Clock::Ahead(_)))
        || all(|c| c == Clock::Wrong);
    for &(name, clock) in &clocks {
        let (severity, what, value) = match clock {
            Clock::Good => continue,
            Clock::Unknown => {
                let why = "the clock difference is not known";
                report.unknown(CLOCK, format!("{name}: {why}"));
                continue;
            }
            Clock::Behind(s) => (
                Severity::Info,
                "the clock differs from the collector",
                format!("{s} s behind the collector"),
            ),
            Clock::Ahead(s) => (
                Severity::Info,
                "the clock differs from the collector",
                format!("{s} s ahead of the collector"),
            ),
            Clock::Wrong => {
                let what = "the clock is wrong by more than 2 minutes, or the time zone offset \
                            is not usual";
                (Severity::Warn, what, what.to_string())
            }
        };
        let mut evidence = vec![
            value,
            "a wrong clock breaks the order of log lines between devices, certificate checks \
             and schedules"
                .to_string(),
            "a clock that is wrong by a whole multiple of 15 minutes cannot be seen here"
                .to_string(),
            "possible causes: no internet at the start, no battery clock, NTP is off".to_string(),
        ];
        if collector {
            evidence.push("all devices differ: check the clock of the collector first".to_string());
        }
        report.find(
            CLOCK,
            severity,
            format!("{name}: {what}"),
            evidence,
            "A later snapshot with a clock difference below 30 s disproves this.",
        );
    }
}

fn uplink(radio: &Radio) -> bool {
    radio
        .ifaces
        .iter()
        .any(|i| (i.mode == "sta" || i.mode == "mesh") && enabled(i))
}

fn uplink_shares_radio(report: &mut Report, node: &Node) {
    let name = node.name();
    for radio in node.active().filter(|r| uplink(r)) {
        let aps = || radio.ifaces.iter().filter(|i| i.mode == "ap" && enabled(i));
        if !aps().any(|i| i.air == Air::On) {
            if aps().any(|i| matches!(i.air, Air::Starting(_) | Air::Unknown(_))) {
                let why = "the on-air state of the AP is not known";
                report.unknown(SHARED_UPLINK, format!("{name} {}: {why}", radio.name));
            }
            continue;
        }
        let mut evidence = vec![
            "each frame between a client and the uplink is sent twice on the same channel, so \
             clients get at most about half of the air time"
                .to_string(),
            "the uplink sets the channel of this radio".to_string(),
        ];
        let free: Vec<String> = node
            .active()
            .filter(|r| !uplink(r))
            .map(|r| {
                let band =
                    governance::band(r).map_or(String::new(), |b| format!(" on {}", b.as_str()));
                format!(
                    "{}{band} has no uplink: clients there do not share the air with it",
                    r.name
                )
            })
            .collect();
        if free.is_empty() {
            evidence.push("this device has no other active radio without an uplink".to_string());
        }
        evidence.extend(free);
        evidence.push("this is normal for a repeater or a travel router".to_string());
        report.find(
            SHARED_UPLINK,
            Severity::Info,
            format!(
                "{name} {}: the uplink and the clients share one radio",
                radio.name
            ),
            evidence,
            "A radio with no client or mesh interface, or no AP on air, disproves this.",
        );
    }
}
