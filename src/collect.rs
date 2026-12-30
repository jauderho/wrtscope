//! Runs the plan against devices and builds a snapshot.

use std::collections::HashSet;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use serde_json::{Map, Value, json};

use crate::action::RadioName;
use crate::events::LogRead;
use crate::fingerprint::Fingerprinter;
use crate::inventory::Device;
use crate::radio::{Missing, radios, reply};
use crate::record::{DeviceSnapshot, FetchOutcome, FetchRecord, SCHEMA, Snapshot};
use crate::registry::{self, ProcFile, Source};
use crate::transport::{ConnectError, Fetcher};
use crate::types::{IfName, Mac, Site};

const MAX_INTERFACES: usize = 32;
/// After this many failures in a row, nothing more is sent. Without this, a device that hangs
/// costs one timeout for each call. One hung daemon answers for three sources in a row.
const MAX_FAILURES_IN_A_ROW: usize = 5;
/// All time zone offsets are a multiple of this.
const ZONE_STEP_MS: i64 = 15 * 60 * 1000;
/// Largest offset, +14:00, in steps.
const MAX_ZONE_STEPS: u64 = 56;
const MAX_SKEW_MS: u64 = 2 * 60 * 1000;
/// Source name of the check that a radio still sends after its scan, before the interface name.
pub const SCAN_CHECK: &str = "scan.check:";
/// A radio needs some time after a scan to be back on its channel.
const BACK: Duration = Duration::from_secs(2);
/// About 30 beacons.
const BEACONS: Duration = Duration::from_secs(3);
/// Only one device scans at a time, so that clients find the others on their channels. The
/// value is true after a scan stopped a radio: then nothing more is scanned.
type Scans = Mutex<bool>;

fn blank(device: &Device) -> DeviceSnapshot {
    DeviceSnapshot {
        name: device.name.clone(),
        id: None,
        role: device.role.as_str().to_string(),
        connect_error: None,
        clock_skew_ms: None,
        planned: registry::device_plan().iter().map(Source::name).collect(),
        records: Vec::new(),
        responses: Map::new(),
    }
}

/// What is kept of one network in a scan reply. Each value must have the expected type, so
/// that the name of a network of a stranger is never stored.
fn neighbor(row: &Map<String, Value>) -> Value {
    let numbers = |from: &Map<String, Value>, keys: &[&str]| -> Map<String, Value> {
        keys.iter()
            .filter_map(|&k| {
                Some((
                    k.to_string(),
                    from.get(k).filter(|v| v.is_number())?.clone(),
                ))
            })
            .collect()
    };
    let mut out = numbers(row, &["band", "channel", "mhz", "signal"]);
    let text = |v: &&Value| v.as_str().is_some_and(|s| Mac::parse(s).is_ok());
    if let Some(bssid) = row.get("bssid").filter(text) {
        out.insert("bssid".into(), bssid.clone());
    }
    for key in [
        "ht_operation",
        "vht_operation",
        "he_operation",
        "eht_operation",
    ] {
        let Some(operation) = row.get(key).and_then(Value::as_object) else {
            continue;
        };
        let mut kept = numbers(
            operation,
            &[
                "primary_channel",
                "channel_width",
                "center_freq_1",
                "center_freq_2",
            ],
        );
        let offset = "secondary_channel_offset";
        let known = |v: &&Value| {
            matches!(
                v.as_str(),
                Some("no secondary" | "above" | "below" | "[reserved]")
            )
        };
        if let Some(value) = operation.get(offset).filter(known) {
            kept.insert(offset.into(), value.clone());
        }
        out.insert(key.into(), Value::Object(kept));
    }
    Value::Object(out)
}

/// A scan reply without all other data. A reply with no list of results stays without one.
fn neighbors(body: &Value) -> Value {
    match body.get("results").and_then(Value::as_array) {
        Some(rows) => {
            let rows: Vec<Value> = rows
                .iter()
                .filter_map(Value::as_object)
                .map(neighbor)
                .collect();
            json!({ "results": rows })
        }
        None => json!({}),
    }
}

/// An earlier reply of this read says that the device does not have it. A call would only be work
/// for the device: a third of all calls on a small access point.
fn ruled_out(out: &DeviceSnapshot, source: &Source) -> bool {
    let absent = |earlier: Source| matches!(reply(out, &earlier), Err(Missing::Absent));
    match source {
        Source::Uci(package) => {
            let list = reply(out, &Source::UciConfigs)
                .ok()
                .and_then(|v| v.get("configs")?.as_array());
            list.is_some_and(|names| {
                !names.is_empty()
                    && names.iter().all(Value::is_string)
                    && !names.iter().any(|name| name == package.config())
            })
        }
        Source::File(ProcFile::CarrierChanges(port) | ProcFile::BridgeState(port)) => {
            let ports = reply(out, &Source::DeviceStatus)
                .ok()
                .and_then(Value::as_object);
            ports.is_some_and(|all| !all.is_empty() && !all.contains_key(port.as_str()))
        }
        // The kind of a sensor says nothing without its temperature.
        Source::File(ProcFile::ThermalType(i)) => absent(Source::File(ProcFile::ThermalTemp(*i))),
        Source::File(ProcFile::HwmonName(i)) => absent(Source::File(ProcFile::HwmonTemp(*i))),
        // The same daemon gives both.
        Source::DawnNetwork => absent(Source::DawnHearingMap),
        Source::UsteerRemoteInfo => absent(Source::UsteerClients),
        _ => false,
    }
}

/// The only place where a reply body enters a snapshot, so no secret gets past `protect`
/// and no scan reply gets past `neighbors`.
fn fetch_into(
    out: &mut DeviceSnapshot,
    fetcher: &impl Fetcher,
    source: &Source,
    secrets: &Fingerprinter,
) {
    if ruled_out(out, source) {
        out.records.push(FetchRecord {
            source: source.name(),
            outcome: FetchOutcome::Absent,
            sent_ms: None,
            elapsed_ms: 0,
        });
        return;
    }
    let failed = |r: &&FetchRecord| matches!(r.outcome, FetchOutcome::Failed { .. });
    // One that was not sent says nothing about whether the device answers.
    let not_sent = |r: &&FetchRecord| r.outcome == FetchOutcome::Absent && r.sent_ms.is_none();
    let sent = out.records.iter().rev().filter(|r| !not_sent(r));
    if sent.take_while(failed).count() >= MAX_FAILURES_IN_A_ROW {
        out.records.push(FetchRecord {
            source: source.name(),
            outcome: FetchOutcome::Failed {
                reason: "not sent: the device stopped answering".to_string(),
            },
            sent_ms: None,
            elapsed_ms: 0,
        });
        return;
    }
    let fetched = fetcher.fetch(source);
    if let Some(mut body) = fetched.body {
        if matches!(source, Source::IwinfoScan(_)) {
            body = neighbors(&body);
        }
        secrets.protect(&mut body);
        out.responses.insert(source.name(), body);
    }
    out.records.push(fetched.record);
}

/// Interface names from `network.wireless.status`: valid, unique and not too many.
fn interfaces(status: Option<&Value>) -> Vec<IfName> {
    let mut seen = HashSet::new();
    status
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(Map::values)
        .filter_map(|radio| radio.get("interfaces")?.as_array())
        .flatten()
        .filter_map(|i| IfName::parse(i.get("ifname")?.as_str()?).ok())
        .filter(|name| seen.insert(name.clone()))
        .take(MAX_INTERFACES)
        .collect()
}

/// One AP interface of each radio that can scan. A scan on a radio with a client or mesh
/// interface breaks that link.
fn scan_targets(out: &DeviceSnapshot) -> Vec<(String, IfName)> {
    radios(out)
        .unwrap_or_default()
        .into_iter()
        .filter(|radio| !radio.disabled && !radio.follows_another())
        .filter_map(|radio| {
            radio
                .ifaces
                .into_iter()
                .filter(|i| i.mode == "ap")
                .find_map(|i| i.ifname)
                .map(|ifname| (radio.name, ifname))
        })
        .take(MAX_INTERFACES)
        .collect()
}

/// Whether the transmit time of the radio stands still while the channel is measured. A driver
/// that does not count both gives false. A real ath10k radio stopped sending after a scan, and
/// hostapd still said ENABLED.
fn stopped(out: &DeviceSnapshot, fetcher: &impl Fetcher, ifname: &IfName) -> bool {
    let Some(mhz) = reply(out, &Source::HostapdStatus(ifname.clone()))
        .ok()
        .and_then(|v| v.get("freq")?.as_u64())
    else {
        return false;
    };
    let times = || {
        let survey = fetcher.fetch(&Source::IwinfoSurvey(ifname.clone())).body?;
        let rows = survey.get("results")?.as_array()?;
        let row = rows.iter().find(|r| r["mhz"].as_u64() == Some(mhz))?;
        Some((
            row.get("active_time")?.as_u64()?,
            row.get("tx_time")?.as_u64()?,
        ))
    };
    fetcher.wait(BACK);
    let before = times();
    fetcher.wait(BEACONS);
    before
        .zip(times())
        .is_some_and(|((active, tx), (active2, tx2))| active2 > active && tx > 0 && tx2 == tx)
}

fn scan_all(
    out: &mut DeviceSnapshot,
    fetcher: &impl Fetcher,
    secrets: &Fingerprinter,
    scans: &Scans,
) {
    let mut halt = scans.lock().unwrap_or_else(PoisonError::into_inner);
    let fail = |out: &mut DeviceSnapshot, source: String, reason: String| {
        out.planned.push(source.clone());
        out.records.push(FetchRecord {
            source,
            outcome: FetchOutcome::Failed { reason },
            sent_ms: None,
            elapsed_ms: 0,
        });
    };
    for (radio, ifname) in scan_targets(out) {
        let source = Source::IwinfoScan(ifname.clone());
        if *halt {
            let reason = "not scanned: a radio stopped sending after its scan";
            fail(out, source.name(), reason.to_string());
            continue;
        }
        out.planned.push(source.name());
        fetch_into(out, fetcher, &source, secrets);
        // A scan that failed here can still have run on the device.
        let ran = out.records.last().is_some_and(|r| {
            r.sent_ms.is_some()
                && matches!(r.outcome, FetchOutcome::Ok | FetchOutcome::Failed { .. })
        });
        if ran && stopped(out, fetcher, &ifname) {
            *halt = true;
            // The name comes from the device and is shown as part of a command.
            let radio = RadioName::parse(&radio);
            let radio = radio.as_ref().map_or("<radio>", RadioName::as_str);
            let reason = format!(
                "the radio sends nothing since the scan. To restart it, run on the device: \
                 wifi down {radio}; wifi up {radio}"
            );
            fail(out, format!("{SCAN_CHECK}{}", ifname.as_str()), reason);
        }
    }
}

/// MAC of `br-lan`, else of the first physical port that has one.
fn device_mac(status: Option<&Value>) -> Option<Mac> {
    ["br-lan", "eth0", "lan1", "wan"]
        .iter()
        .filter_map(|port| status?.get(port)?.get("macaddr")?.as_str())
        .find_map(|raw| Mac::parse(raw).ok())
}

/// Device clock minus collector clock, **modulo 15 minutes**.
///
/// procd reports `localtime` as `time() + tm_gmtoff`, so it includes the time zone offset,
/// which the reply does not state. The nearest multiple of 15 minutes is taken to be that
/// offset. A rest of more than 2 minutes means this guess is not safe, so the skew is unknown.
/// A clock that is wrong by a whole multiple of 15 minutes cannot be seen here.
fn clock_skew(out: &DeviceSnapshot) -> Option<i64> {
    let name = Source::SystemInfo.name();
    let local_s = out.responses.get(&name)?.get("localtime")?.as_i64()?;
    let record = out
        .records
        .iter()
        .find(|r| r.source == name && r.outcome == FetchOutcome::Ok)?;
    let middle = record.sent_ms?.checked_add(record.elapsed_ms / 2)?;
    let raw = local_s
        .checked_mul(1000)?
        .checked_sub(i64::try_from(middle).ok()?)?;
    let steps = raw.checked_add(ZONE_STEP_MS / 2)?.div_euclid(ZONE_STEP_MS);
    let rest = raw.checked_sub(steps.checked_mul(ZONE_STEP_MS)?)?;
    (steps.unsigned_abs() <= MAX_ZONE_STEPS && rest.unsigned_abs() <= MAX_SKEW_MS).then_some(rest)
}

/// Collects one device. Never fails as a whole: every problem is recorded.
pub fn collect_device<F: Fetcher>(
    device: &Device,
    connect: impl FnOnce() -> Result<F, ConnectError>,
    secrets: &Fingerprinter,
    neighbors: bool,
) -> DeviceSnapshot {
    let scans = Scans::default();
    collect_with(device, connect, secrets, neighbors.then_some(&scans))
}

fn collect_with<F: Fetcher>(
    device: &Device,
    connect: impl FnOnce() -> Result<F, ConnectError>,
    secrets: &Fingerprinter,
    scans: Option<&Scans>,
) -> DeviceSnapshot {
    let mut out = blank(device);
    let fetcher = match connect() {
        Ok(fetcher) => fetcher,
        Err(error) => {
            out.connect_error = Some(error.to_string());
            return out;
        }
    };
    for source in registry::device_plan() {
        fetch_into(&mut out, &fetcher, &source, secrets);
    }
    let wireless = out.responses.get(&Source::WirelessStatus.name());
    for ifname in interfaces(wireless) {
        for source in registry::interface_plan(&ifname) {
            out.planned.push(source.name());
            fetch_into(&mut out, &fetcher, &source, secrets);
        }
    }
    if let Some(target) = device.ping {
        let source = Source::Ping(target);
        out.planned.push(source.name());
        fetch_into(&mut out, &fetcher, &source, secrets);
    }
    // Last, and one radio after the other: a scan disturbs the radio that does it.
    if let Some(scans) = scans {
        scan_all(&mut out, &fetcher, secrets, scans);
    }
    out.id = device_mac(out.responses.get(&Source::DeviceStatus.name()));
    out.clock_skew_ms = clock_skew(&out);
    out
}

/// One read of the log of one device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventRead {
    pub name: String,
    pub connected: bool,
    /// The identity of the device and its log, or why there is none.
    pub result: Result<(Mac, LogRead), String>,
}

/// Reads the log of one device. The log text goes through `protect`, as everything does.
pub fn read_events<F: Fetcher>(
    device: &Device,
    connect: impl FnOnce() -> Result<F, ConnectError>,
    secrets: &Fingerprinter,
) -> EventRead {
    let mut out = blank(device);
    let name = device.name.clone();
    let fetcher = match connect() {
        Ok(fetcher) => fetcher,
        Err(error) => {
            return EventRead {
                name,
                connected: false,
                result: Err(error.to_string()),
            };
        }
    };
    for source in registry::event_plan() {
        fetch_into(&mut out, &fetcher, &source, secrets);
    }
    EventRead {
        name,
        connected: true,
        result: log_read(&out),
    }
}

fn log_read(out: &DeviceSnapshot) -> Result<(Mac, LogRead), String> {
    let log = Source::Log;
    let body = reply(out, &log).map_err(|missing| match missing {
        Missing::Absent => format!("{} is absent", log.name()),
        Missing::Unknown(why) => why,
    })?;
    let id = device_mac(out.responses.get(&Source::DeviceStatus.name()))
        .ok_or("the MAC address of the device is not known")?;
    let sent = |source: &Source| {
        let name = source.name();
        out.records.iter().find(|r| r.source == name)?.sent_ms
    };
    let read_ms = sent(&log).ok_or("the system clock is before 1970")?;
    let boot_ms = reply(out, &Source::SystemInfo).ok().and_then(|info| {
        let uptime_s = info.get("uptime")?.as_u64()?;
        sent(&Source::SystemInfo)?.checked_sub(uptime_s.checked_mul(1000)?)
    });
    LogRead::new(body, read_ms, boot_ms, clock_skew(out))
        .map(|read| (id, read))
        .ok_or_else(|| format!("{}: unexpected shape", log.name()))
}

/// Collects all devices at the same time, one thread for each. Order follows `devices`.
pub fn collect_site<F: Fetcher>(
    site: &Site,
    taken_ms: u64,
    devices: &[Device],
    connect: impl Fn(&Device) -> Result<F, ConnectError> + Sync,
    secrets: &Fingerprinter,
    neighbors: bool,
) -> Snapshot {
    let connect = &connect;
    let scans = Scans::default();
    let scans = neighbors.then_some(&scans);
    let devices = std::thread::scope(|scope| {
        let threads: Vec<_> = devices
            .iter()
            .map(|device| {
                let thread =
                    scope.spawn(move || collect_with(device, || connect(device), secrets, scans));
                (device, thread)
            })
            .collect();
        threads
            .into_iter()
            .map(|(device, thread)| {
                thread.join().unwrap_or_else(|_| DeviceSnapshot {
                    connect_error: Some("internal error".to_string()),
                    ..blank(device)
                })
            })
            .collect()
    });
    Snapshot {
        schema: SCHEMA,
        collector: crate::collector_id(),
        site: site.to_string(),
        taken_ms,
        devices,
    }
}
