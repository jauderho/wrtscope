//! Rules 1 to 11: the configuration of the newest snapshot.

use std::collections::BTreeMap;

use serde_json::{Map, Value};

use super::clients::level;
use super::{Node, Report, Severity, ap_count, events};
use crate::events::DeviceLog;
use crate::radio::{self, Air, Band, Iface, Missing, Radio, reply};
use crate::record::DeviceSnapshot;
use crate::registry::{Source, UciPackage};
use crate::thresholds::Thresholds;
use crate::uci::{self, Section};

pub(super) const CHANNEL_AUTO: &str = "governance.channel_auto";
pub(super) const CHANNEL: &str = "governance.channel_not_in_effect";
pub(super) const WIDTH: &str = "governance.width_not_in_effect";
pub(super) const TX_POWER: &str = "governance.tx_power_auto_or_max";
pub(super) const BAND_IMBALANCE: &str = "governance.tx_power_band_imbalance";
pub(super) const OVERLAP_2G: &str = "governance.band_2g_overlap_risk";
pub(super) const MIN_RSSI: &str = "governance.min_rssi_active";
pub(super) const ROAMING: &str = "governance.wlan_roaming_assistant_active";
pub(super) const HYGIENE: &str = "governance.wlan_protocol_hygiene";
pub(super) const OPTIMIZER: &str = "governance.optimizer_state";
pub(super) const FIRMWARE: &str = "governance.firmware_skew";

/// This many AP SSIDs on one radio are too many.
const MANY_SSIDS: usize = 4;
const NO_UCI: &str = "uci.wireless has no data for this radio";

pub(super) fn run(report: &mut Report, nodes: &[Node], logs: &[DeviceLog], limits: &Thresholds) {
    let aps = ap_count(nodes);
    for node in nodes {
        for radio in node.active() {
            channel_auto(report, node, radio);
        }
    }
    for node in nodes {
        let radar = events::radar_note(logs, node.name());
        for radio in node.active() {
            channel_not_in_effect(report, node, radio, radar.as_deref());
        }
    }
    for node in nodes {
        for radio in node.active().filter(|r| r.on_air()) {
            width_not_in_effect(report, node, radio);
        }
    }
    if aps >= 2 {
        for node in nodes {
            for radio in node.active() {
                tx_power(report, node, radio);
            }
        }
    }
    band_imbalance(report, nodes, aps, limits.band_power_delta_db);
    for node in nodes {
        for radio in node.active() {
            overlap_2g(report, node, radio);
        }
    }
    for node in nodes {
        for radio in node.active() {
            min_rssi(report, node, radio);
        }
    }
    for node in nodes {
        roaming_assistant(report, node);
    }
    for node in nodes {
        for radio in node.active() {
            hygiene(report, node, radio);
        }
    }
    for node in nodes {
        optimizer_state(report, node);
    }
    firmware_skew(report, nodes);
}

/// `<device> <radio>`, the start of each summary and reason.
fn at(node: &Node, radio: &Radio) -> String {
    format!("{} {}", node.name(), radio.name)
}

/// The operating band, else the UCI `band`.
pub(super) fn band(radio: &Radio) -> Option<Band> {
    radio
        .operating
        .band
        .or_else(|| match radio.option("band")?.as_str() {
            "2g" => Some(Band::G2),
            "5g" => Some(Band::G5),
            "6g" => Some(Band::G6),
            _ => None,
        })
}

/// An AP interface that is not on air for a reason that the data cannot resolve.
pub(super) fn air_unknown(radio: &Radio) -> bool {
    !radio.on_air()
        && radio
            .ifaces
            .iter()
            .any(|i| matches!(i.air, Air::Starting(_) | Air::Unknown(_)))
}

fn ap_ifaces(radio: &Radio) -> impl Iterator<Item = &Iface> {
    radio
        .ifaces
        .iter()
        .filter(|i| i.mode == "ap" && i.config.get("disabled").and_then(uci::boolean) != Some(true))
}

fn ssid(iface: &Iface) -> &str {
    iface.ssid.as_deref().unwrap_or("unknown")
}

enum Channel {
    Auto,
    Fixed(u64),
}

/// The UCI channel. `Err` says why it is unknown.
fn channel(radio: &Radio) -> Result<Channel, String> {
    let options = radio.uci.as_ref().ok_or(NO_UCI)?;
    let Some(value) = options.get("channel") else {
        return Ok(Channel::Auto);
    };
    let bad = || "UCI channel is not a number or auto".to_string();
    let text = uci::text(value).ok_or_else(bad)?;
    if text == "auto" {
        return Ok(Channel::Auto);
    }
    match text.parse() {
        Ok(0) => Ok(Channel::Auto),
        Ok(n) => Ok(Channel::Fixed(n)),
        Err(_) => Err(bad()),
    }
}

fn shown(value: Option<u64>) -> String {
    value.map_or_else(|| "not known".to_string(), |v| v.to_string())
}

fn channel_auto(report: &mut Report, node: &Node, radio: &Radio) {
    let at = at(node, radio);
    match channel(radio) {
        Err(why) => report.unknown(CHANNEL_AUTO, format!("{at}: {why}")),
        Ok(Channel::Fixed(_)) => {}
        Ok(Channel::Auto) => {
            let mut evidence = vec![
                "UCI channel is auto or not set".to_string(),
                format!("operating channel: {}", shown(radio.operating.channel)),
                "hostapd selects the channel when the radio starts, not each night".to_string(),
            ];
            if radio.follows_another() {
                evidence.push(
                    "a client or mesh interface uses this radio: auto is expected here, and a \
                     fixed channel can break the uplink"
                        .to_string(),
                );
            }
            report.find(
                CHANNEL_AUTO,
                Severity::Info,
                format!("{at}: the channel is automatic"),
                evidence,
                "A committed UCI config with a channel number disproves this.",
            );
        }
    }
}

/// The netifd `up` flag of a radio, for evidence only.
fn netifd_up(device: &DeviceSnapshot, radio: &str) -> &'static str {
    let up = reply(device, &Source::WirelessStatus)
        .ok()
        .and_then(|v| v.get(radio)?.get("up")?.as_bool());
    match up {
        Some(true) => "true",
        Some(false) => "false",
        None => "not reported",
    }
}

fn channel_not_in_effect(report: &mut Report, node: &Node, radio: &Radio, radar: Option<&str>) {
    let at = at(node, radio);
    let (mut off, mut pending) = (false, false);
    // Radar explains only a 5 GHz radio, or one whose band is not known.
    let radar = radar
        .filter(|_| band(radio) != Some(Band::G2))
        .map(str::to_string);
    for iface in ap_ifaces(radio) {
        match &iface.air {
            Air::On => {}
            Air::Off => {
                off = true;
                let mut evidence = vec![
                    format!(
                        "netifd lists the interface, radio up: {}",
                        netifd_up(node.device, &radio.name)
                    ),
                    "hostapd does not run it: firmware or setup failure".to_string(),
                ];
                evidence.extend(radar.clone());
                report.find(
                    CHANNEL,
                    Severity::Warn,
                    format!("{at}: SSID \"{}\" is not on air", ssid(iface)),
                    evidence,
                    "A hostapd status of ENABLED for this interface disproves this.",
                );
            }
            Air::Starting(why) | Air::Unknown(why) => {
                pending = true;
                report.unknown(CHANNEL, format!("{at}: {why}"));
            }
        }
    }
    if off && !radio.on_air() {
        return;
    }
    let want = match channel(radio) {
        Ok(Channel::Fixed(n)) => n,
        Ok(Channel::Auto) => return,
        Err(why) => return report.unknown(CHANNEL, format!("{at}: {why}")),
    };
    let Some(got) = radio.operating.channel else {
        if !off && !pending {
            report.unknown(CHANNEL, format!("{at}: the operating channel is not known"));
        }
        return;
    };
    if got == want {
        return;
    }
    let mut evidence = vec![
        format!("UCI channel {want}, operating channel {got}"),
        "possible cause: the config is committed but not reloaded".to_string(),
    ];
    if band(radio) == Some(Band::G5) {
        evidence.push("possible cause: a radar event moved the radio".to_string());
    }
    if radio.follows_another() {
        evidence.push("possible cause: the uplink sets the channel".to_string());
    }
    evidence.extend(radar);
    report.find(
        CHANNEL,
        Severity::Warn,
        format!("{at}: the configured channel is not in effect"),
        evidence,
        "An operating channel equal to the UCI channel disproves this.",
    );
}

fn width_not_in_effect(report: &mut Report, node: &Node, radio: &Radio) {
    let at = at(node, radio);
    let Some(options) = &radio.uci else {
        return report.unknown(WIDTH, format!("{at}: {NO_UCI}"));
    };
    let Some(value) = options.get("htmode") else {
        return;
    };
    let mode = uci::text(value).unwrap_or_default();
    let Some(want) = radio::width(&mode) else {
        return report.unknown(WIDTH, format!("{at}: UCI htmode is not understood"));
    };
    let Some(got) = radio.operating.width else {
        return report.unknown(WIDTH, format!("{at}: the operating width is not known"));
    };
    if want == got {
        return;
    }
    let mut evidence = vec![format!(
        "UCI htmode {mode} ({want} MHz), operating width {got} MHz"
    )];
    if band(radio) == Some(Band::G2) {
        let noscan = options.get("noscan").and_then(uci::boolean) == Some(true);
        evidence.push(format!(
            "possible cause: 20/40 coexistence, noscan is {}",
            if noscan { "set" } else { "not set" }
        ));
    }
    report.find(
        WIDTH,
        Severity::Warn,
        format!("{at}: the configured width is not in effect"),
        evidence,
        "An operating width equal to the htmode width disproves this.",
    );
}

fn tx_power(report: &mut Report, node: &Node, radio: &Radio) {
    let at = at(node, radio);
    let mut evidence = Vec::new();
    if radio
        .uci
        .as_ref()
        .is_some_and(|o| !o.contains_key("txpower"))
    {
        evidence.push("UCI txpower is not set".to_string());
    }
    let power = radio
        .operating
        .txpower_dbm
        .zip(radio.operating.max_txpower_dbm);
    if let Some((now, max)) = power
        && now >= max
    {
        evidence.push(format!("operating power {now} dBm, maximum {max} dBm"));
    }
    if !evidence.is_empty() {
        report.find(
            TX_POWER,
            Severity::Info,
            format!("{at}: transmit power is automatic or at the maximum"),
            evidence,
            "A UCI txpower value with an operating power below the maximum disproves this.",
        );
    } else if radio.uci.is_none() {
        report.unknown(TX_POWER, format!("{at}: {NO_UCI}"));
    } else if power.is_none() {
        report.unknown(TX_POWER, format!("{at}: the transmit power is not known"));
    }
}

fn band_imbalance(report: &mut Report, nodes: &[Node], aps: usize, limit: f64) {
    let mut dual = false;
    for node in nodes {
        for radio in node.active() {
            if air_unknown(radio) || (radio.on_air() && band(radio).is_none()) {
                let why = "the band or the on-air state is not known";
                report.unknown(BAND_IMBALANCE, format!("{}: {why}", at(node, radio)));
            }
        }
        let on = |want| {
            node.active()
                .filter(move |r| r.on_air() && band(r) == Some(want))
        };
        if on(Band::G2).next().is_none() || on(Band::G5).next().is_none() {
            continue;
        }
        dual = true;
        // The strongest radio of a band. `None` if any power is missing.
        let strongest = |want| {
            on(want)
                .map(|r| r.operating.txpower_dbm.map(|p| (p, r.name.as_str())))
                .collect::<Option<Vec<_>>>()?
                .into_iter()
                .max()
        };
        let (Some((low, low_radio)), Some((high, high_radio))) =
            (strongest(Band::G2), strongest(Band::G5))
        else {
            let reason = format!("{}: a transmit power is not known", node.name());
            report.unknown(BAND_IMBALANCE, reason);
            continue;
        };
        if level(high.saturating_sub(low)) >= limit {
            continue;
        }
        report.find(
            BAND_IMBALANCE,
            if aps >= 2 {
                Severity::Warn
            } else {
                Severity::Info
            },
            format!(
                "{} {low_radio}/{high_radio}: 2.4 GHz power is high compared with 5 GHz",
                node.name()
            ),
            vec![
                format!("2.4 GHz {low} dBm, 5 GHz {high} dBm, wanted gap {limit} dB"),
                "conducted power; antenna gain is not known".to_string(),
            ],
            &format!("A 5 GHz power at least {limit} dB above the 2.4 GHz power disproves this."),
        );
    }
    if !dual {
        let reason = "no device has radios on air in both 2.4 and 5 GHz";
        report.unknown(BAND_IMBALANCE, reason.to_string());
    }
}

fn overlap_2g(report: &mut Report, node: &Node, radio: &Radio) {
    let at = at(node, radio);
    if air_unknown(radio) && band(radio) != Some(Band::G5) && band(radio) != Some(Band::G6) {
        return report.unknown(OVERLAP_2G, format!("{at}: the on-air state is not known"));
    }
    if !radio.on_air() {
        return;
    }
    match band(radio) {
        None => return report.unknown(OVERLAP_2G, format!("{at}: the band is not known")),
        Some(Band::G5 | Band::G6) => return,
        Some(Band::G2) => {}
    }
    let (Some(channel), Some(width)) = (radio.operating.channel, radio.operating.width) else {
        return report.unknown(OVERLAP_2G, format!("{at}: channel or width is not known"));
    };
    if width <= 20 && matches!(channel, 1 | 6 | 11) {
        return;
    }
    // "00" is the world domain: it names no country.
    let country = radio
        .option("country")
        .map(|c| c.to_ascii_uppercase())
        .filter(|c| !c.is_empty() && c != "00");
    let four_channel_plan = width == 20 && matches!(channel, 1 | 5 | 9 | 13);
    if four_channel_plan
        && country
            .as_deref()
            .is_some_and(|c| !matches!(c, "US" | "CA" | "TW"))
    {
        return;
    }
    let mut evidence = vec![format!(
        "channel {channel}, width {width} MHz, country {}",
        country.as_deref().unwrap_or("not known")
    )];
    if four_channel_plan && country.is_none() {
        evidence.push("possible explanation: a 1/5/9/13 channel plan".to_string());
    }
    report.find(
        OVERLAP_2G,
        Severity::Info,
        format!("{at}: the 2.4 GHz channel or width can overlap neighbors"),
        evidence,
        "Operation on channel 1, 6 or 11 with 20 MHz width disproves this.",
    );
}

/// Judges the two RSSI options of one radio or interface.
fn rssi_options<'a>(report: &mut Report, who: &str, get: impl Fn(&str) -> Option<&'a Value>) {
    let mut evidence = Vec::new();
    for option in ["rssi_reject_assoc_rssi", "rssi_ignore_probe_request"] {
        let Some(value) = get(option) else {
            continue;
        };
        match uci::text(value).and_then(|t| t.parse::<i64>().ok()) {
            Some(0) => {}
            Some(n) if n < 0 => evidence.push(format!("{option} = {n}")),
            _ => report.unknown(MIN_RSSI, format!("{who}: {option} is not zero or negative")),
        }
    }
    if evidence.is_empty() {
        return;
    }
    evidence.push("these refuse entry and never disconnect a client".to_string());
    evidence.push("the AP hears the client weaker than the client hears the AP".to_string());
    report.find(
        MIN_RSSI,
        Severity::Info,
        format!("{who}: weak clients are refused"),
        evidence,
        "A config with these options at 0 or not set disproves this.",
    );
}

fn min_rssi(report: &mut Report, node: &Node, radio: &Radio) {
    let at = at(node, radio);
    match &radio.uci {
        Some(options) => rssi_options(report, &at, |n| options.get(n)),
        None => report.unknown(MIN_RSSI, format!("{at}: {NO_UCI}")),
    }
    for iface in ap_ifaces(radio) {
        let who = format!("{at}: SSID \"{}\"", ssid(iface));
        rssi_options(report, &who, |n| iface.config.get(n));
    }
}

/// The sections of a package: `Ok(None)` if the device does not have it.
fn package(device: &DeviceSnapshot, package: UciPackage) -> Result<Option<Vec<Section>>, String> {
    let source = Source::Uci(package);
    match reply(device, &source) {
        Ok(body) => uci::sections(body)
            .map(Some)
            .ok_or_else(|| format!("{}: unexpected shape", source.name())),
        Err(Missing::Absent) => Ok(None),
        Err(Missing::Unknown(why)) => Err(why),
    }
}

#[derive(Debug, Clone, Copy)]
enum Daemon {
    Dawn,
    Usteer,
}

const DAEMONS: [Daemon; 2] = [Daemon::Dawn, Daemon::Usteer];

impl Daemon {
    fn name(self) -> &'static str {
        match self {
            Self::Dawn => "DAWN",
            Self::Usteer => "usteer",
        }
    }
}

/// The config of a steering daemon that runs. A config alone does not prove that it runs.
fn steering(device: &DeviceSnapshot, daemon: Daemon) -> Result<Option<Vec<Section>>, String> {
    let (config, probe) = match daemon {
        Daemon::Dawn => (UciPackage::Dawn, Source::DawnNetwork),
        Daemon::Usteer => (UciPackage::Usteer, Source::UsteerClients),
    };
    let Some(sections) = package(device, config)? else {
        return Ok(None);
    };
    match reply(device, &probe) {
        Ok(_) => Ok(Some(sections)),
        Err(Missing::Absent) => Ok(None),
        Err(Missing::Unknown(why)) => Err(why),
    }
}

/// Evidence that DAWN moves clients. Empty when kicking is off.
fn dawn_evidence(sections: &[Section]) -> Result<Vec<String>, String> {
    let metric = ["global", "@metric"].iter().find_map(|key| {
        sections
            .iter()
            .find(|s| s.kind == "metric" && s.key == *key)
    });
    let get = |name: &str| metric.and_then(|m| m.options.get(name));
    let mode = match get("kicking") {
        None => Some(3),
        Some(value) => uci::text(value).and_then(|t| t.parse::<u8>().ok()),
    };
    let meaning = match mode {
        Some(0) => return Ok(Vec::new()),
        Some(1) => "compares APs",
        Some(2) => "absolute RSSI",
        Some(3) => "compares APs and uses absolute RSSI",
        _ => return Err("DAWN: the kicking option is not 0 to 3".to_string()),
    };
    let mode = mode.unwrap_or_default();
    let mut evidence = vec![format!("DAWN kicking = {mode}: {meaning}")];
    for name in ["kicking_threshold", "rssi_center"] {
        if let Some(text) = get(name).and_then(uci::text) {
            evidence.push(format!("{name} = {text}"));
        }
    }
    // The sections of the bands, `802_11g` and `802_11a`, win over the global one.
    for band in sections.iter().filter(|s| s.kind == "metric") {
        if metric.is_none_or(|m| m.key != band.key)
            && let Some(text) = band.options.get("rssi_center").and_then(uci::text)
        {
            evidence.push(format!("rssi_center = {text} in {}", band.key));
        }
    }
    if mode == 2 {
        evidence.push("in this mode the DAWN request is soft".to_string());
    }
    Ok(evidence)
}

/// DAWN that neither kicks nor refuses a client only collects data.
fn idle(daemon: Daemon, sections: &[Section]) -> bool {
    let refuses = |section: &Section| {
        ["eval_probe_req", "eval_auth_req", "eval_assoc_req"]
            .into_iter()
            .filter_map(|name| section.options.get(name))
            .any(|value| uci::boolean(value) != Some(false))
    };
    matches!(daemon, Daemon::Dawn)
        && dawn_evidence(sections).is_ok_and(|e| e.is_empty())
        && !sections.iter().any(refuses)
}

/// No steering daemon runs, or it only collects data. False when this is not known.
pub(super) fn no_steering(device: &DeviceSnapshot) -> bool {
    DAEMONS
        .into_iter()
        .all(|daemon| match steering(device, daemon) {
            Ok(None) => true,
            Ok(Some(sections)) => idle(daemon, &sections),
            Err(_) => false,
        })
}

/// Evidence that usteer moves clients, and the options that cannot be read.
fn usteer_evidence(sections: &[Section]) -> (Vec<String>, Vec<String>) {
    let (mut evidence, mut bad) = (Vec::new(), Vec::new());
    for section in sections.iter().filter(|s| s.kind == "usteer") {
        for name in ["min_snr", "roam_trigger_snr"] {
            let Some(value) = section.options.get(name) else {
                continue;
            };
            match uci::text(value).and_then(|t| t.parse::<i64>().ok()) {
                Some(0) => {}
                Some(n) => evidence.push(format!("usteer {name} = {n}")),
                None => bad.push(format!("usteer: {name} is not a number")),
            }
        }
        if let Some(value) = section.options.get("load_kick_enabled") {
            match uci::boolean(value) {
                Some(true) => evidence.push("usteer load_kick_enabled = true".to_string()),
                Some(false) => {}
                None => bad.push("usteer: load_kick_enabled is not a boolean".to_string()),
            }
        }
    }
    (evidence, bad)
}

fn roaming_assistant(report: &mut Report, node: &Node) {
    let name = node.name();
    for daemon in DAEMONS {
        let sections = match steering(node.device, daemon) {
            Ok(Some(sections)) => sections,
            Ok(None) => continue,
            Err(why) => {
                report.unknown(ROAMING, format!("{name}: {why}"));
                continue;
            }
        };
        let (evidence, bad) = match daemon {
            Daemon::Dawn => match dawn_evidence(&sections) {
                Ok(evidence) => (evidence, Vec::new()),
                Err(why) => (Vec::new(), vec![why]),
            },
            Daemon::Usteer => usteer_evidence(&sections),
        };
        for why in bad {
            report.unknown(ROAMING, format!("{name}: {why}"));
        }
        if !evidence.is_empty() {
            report.find(
                ROAMING,
                Severity::Info,
                format!("{name}: {} can move clients", daemon.name()),
                evidence,
                "A config with these settings off, or a daemon that does not run, disproves this.",
            );
        }
    }
}

/// An absent option is false. `Err` when the text is not a boolean.
fn flag(config: &Map<String, Value>, name: &str) -> Result<bool, String> {
    config.get(name).map_or(Ok(false), |v| {
        uci::boolean(v).ok_or_else(|| format!("{name} is not a boolean"))
    })
}

fn number(config: &Map<String, Value>, name: &str) -> Result<Option<u64>, String> {
    config.get(name).map_or(Ok(None), |v| {
        uci::text(v)
            .and_then(|t| t.parse().ok())
            .map(Some)
            .ok_or_else(|| format!("{name} is not a number"))
    })
}

/// Evidence that a radio sends 802.11b rates.
fn slow_rates(options: &BTreeMap<String, Value>) -> Result<Vec<String>, String> {
    let mut evidence = Vec::new();
    let legacy = options.get("legacy_rates").map_or(Ok(false), |v| {
        uci::boolean(v).ok_or("legacy_rates is not a boolean")
    })?;
    if legacy && !options.contains_key("require_mode") {
        evidence.push("legacy_rates is true and require_mode is not set".to_string());
    }
    for name in ["basic_rate", "supported_rates"] {
        let mut slow = Vec::new();
        for text in options.get(name).map(uci::list).unwrap_or_default() {
            let rate: u64 = text
                .parse()
                .map_err(|_| format!("{name} is not a list of numbers"))?;
            if rate < 6000 || rate == 11000 {
                slow.push(text);
            }
        }
        if !slow.is_empty() {
            evidence.push(format!("{name} has {} kbit/s", slow.join(", ")));
        }
    }
    Ok(evidence)
}

/// Conditions c to e of one AP interface: a summary and its evidence.
fn iface_hygiene(config: &Map<String, Value>) -> Vec<Result<(&'static str, String), String>> {
    let dtim = number(config, "dtim_period").map(|n| {
        (n == Some(1)).then(|| ("uses a DTIM period of 1", "dtim_period = 1".to_string()))
    });
    let roaming = (|| {
        let fires = flag(config, "ieee80211r")?
            && !flag(config, "ieee80211k")?
            && !flag(config, "rrm_neighbor_report")?;
        Ok(fires.then(|| {
            (
                "uses 802.11r without 802.11k",
                "ieee80211r is true, ieee80211k and rrm_neighbor_report are not".to_string(),
            )
        }))
    })();
    let pmf = number(config, "ieee80211w").map(|n| {
        let encryption = config.get("encryption").and_then(uci::text)?;
        let wpa2 = encryption.starts_with("psk2") || encryption.starts_with("wpa2");
        (n == Some(2) && wpa2).then(|| {
            (
                "requires protected management frames on WPA2 only",
                format!("ieee80211w = 2, encryption = {encryption}"),
            )
        })
    });
    [dtim, roaming, pmf]
        .into_iter()
        .filter_map(Result::transpose)
        .collect()
}

fn hygiene(report: &mut Report, node: &Node, radio: &Radio) {
    const FALSIFIER: &str = "A committed config without this setting disproves this.";
    let at = at(node, radio);
    let aps: Vec<&Iface> = ap_ifaces(radio).collect();
    if aps.is_empty() {
        return;
    }
    if aps.len() >= MANY_SSIDS {
        let names: Vec<&str> = aps.iter().map(|i| ssid(i)).collect();
        report.find(
            HYGIENE,
            Severity::Info,
            format!("{at}: {} AP SSIDs on one radio", aps.len()),
            vec![format!("SSIDs: {}", names.join(", "))],
            "Fewer than 4 AP SSIDs on this radio disproves this.",
        );
    }
    match (band(radio), &radio.uci) {
        (Some(Band::G5 | Band::G6), _) => {}
        (None, _) => report.unknown(HYGIENE, format!("{at}: the band is not known")),
        (Some(Band::G2), None) => report.unknown(HYGIENE, format!("{at}: {NO_UCI}")),
        (Some(Band::G2), Some(options)) => match slow_rates(options) {
            Err(why) => report.unknown(HYGIENE, format!("{at}: {why}")),
            Ok(evidence) if evidence.is_empty() => {}
            Ok(evidence) => report.find(
                HYGIENE,
                Severity::Info,
                format!("{at}: 802.11b rates are enabled"),
                evidence,
                FALSIFIER,
            ),
        },
    }
    for iface in aps {
        let who = format!("{at}: SSID \"{}\"", ssid(iface));
        for result in iface_hygiene(&iface.config) {
            match result {
                Err(why) => report.unknown(HYGIENE, format!("{who}: {why}")),
                Ok((what, evidence)) => report.find(
                    HYGIENE,
                    Severity::Info,
                    format!("{who} {what}"),
                    vec![evidence],
                    FALSIFIER,
                ),
            }
        }
    }
}

/// Evidence for an active wifischedule, and the reasons why it cannot be judged.
fn schedule(sections: &[Section]) -> (Vec<String>, Vec<String>) {
    let mut bad = Vec::new();
    let mut enabled = |section: &Section| match section.options.get("enabled") {
        None => false,
        Some(value) => uci::boolean(value).unwrap_or_else(|| {
            bad.push(format!(
                "wifi_schedule {}: enabled is not a boolean",
                section.key
            ));
            false
        }),
    };
    let mut global = false;
    for section in sections.iter().filter(|s| s.kind == "global") {
        global |= enabled(section);
    }
    let mut entries = Vec::new();
    for section in sections.iter().filter(|s| s.kind == "entry") {
        if !enabled(section) {
            continue;
        }
        let get = |name: &str| {
            section
                .options
                .get(name)
                .map(|v| uci::list(v).join(" "))
                .unwrap_or_else(|| "not set".to_string())
        };
        entries.push(format!(
            "wifi_schedule {}: starttime {}, stoptime {}, daysofweek {}",
            section.key,
            get("starttime"),
            get("stoptime"),
            get("daysofweek")
        ));
    }
    if !global {
        entries.clear();
    }
    (entries, bad)
}

fn optimizer_state(report: &mut Report, node: &Node) {
    let name = node.name();
    let mut evidence = Vec::new();
    match package(node.device, UciPackage::WifiSchedule) {
        Err(why) => report.unknown(OPTIMIZER, format!("{name}: {why}")),
        Ok(None) => {}
        Ok(Some(sections)) => {
            let (entries, bad) = schedule(&sections);
            evidence.extend(entries);
            for why in bad {
                report.unknown(OPTIMIZER, format!("{name}: {why}"));
            }
        }
    }
    for radio in node.active() {
        match channel(radio) {
            Ok(Channel::Auto) => evidence.push(format!("{}: the channel is automatic", radio.name)),
            Ok(Channel::Fixed(_)) => {}
            Err(why) => report.unknown(OPTIMIZER, format!("{}: {why}", at(node, radio))),
        }
    }
    for daemon in DAEMONS {
        match steering(node.device, daemon) {
            Ok(Some(sections)) if idle(daemon, &sections) => {}
            Ok(Some(_)) => evidence.push(format!("{} runs", daemon.name())),
            Ok(None) => {}
            Err(why) => report.unknown(OPTIMIZER, format!("{name}: {why}")),
        }
    }
    if !evidence.is_empty() {
        report.find(
            OPTIMIZER,
            Severity::Info,
            format!("{name}: radios can change without a person"),
            evidence,
            "No schedule, fixed channels and no active steering daemon disprove this.",
        );
    }
}

fn firmware_skew(report: &mut Report, nodes: &[Node]) {
    // Board name, then firmware, then device names.
    let mut boards: BTreeMap<&str, BTreeMap<String, Vec<&str>>> = BTreeMap::new();
    for node in nodes {
        let name = node.name();
        let board = match reply(node.device, &Source::SystemBoard) {
            Ok(board) => board,
            Err(missing) => {
                let why = match missing {
                    Missing::Absent => "system.board is absent".to_string(),
                    Missing::Unknown(why) => why,
                };
                report.unknown(FIRMWARE, format!("{name}: {why}"));
                continue;
            }
        };
        let text = |value: Option<&'_ Value>| value.and_then(Value::as_str).map(str::to_string);
        let release = board.get("release");
        let version = text(release.and_then(|r| r.get("version")));
        let revision = text(release.and_then(|r| r.get("revision")));
        let model = board.get("board_name").and_then(Value::as_str);
        let (Some(model), Some(version), Some(revision)) = (model, version, revision) else {
            let why = "system.board has no board_name, version or revision";
            report.unknown(FIRMWARE, format!("{name}: {why}"));
            continue;
        };
        boards
            .entry(model)
            .or_default()
            .entry(format!("{version} {revision}"))
            .or_default()
            .push(name);
    }
    for (board, versions) in boards {
        if versions.len() < 2 {
            continue;
        }
        let mut all = Vec::new();
        let evidence = versions
            .into_iter()
            .map(|(version, mut names)| {
                names.sort_unstable();
                all.extend_from_slice(&names);
                format!("{version}: {}", names.join(", "))
            })
            .collect();
        all.sort_unstable();
        report.find(
            FIRMWARE,
            Severity::Info,
            format!("{}: firmware differs on board {board}", all.join(", ")),
            evidence,
            "The same version and revision on all these devices disproves this.",
        );
    }
}
