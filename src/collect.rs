//! Runs the plan against devices and builds a snapshot.

use std::collections::HashSet;

use serde_json::{Map, Value};

use crate::events::LogRead;
use crate::fingerprint::Fingerprinter;
use crate::inventory::Device;
use crate::radio::{Missing, reply};
use crate::record::{DeviceSnapshot, FetchOutcome, FetchRecord, SCHEMA, Snapshot};
use crate::registry::{self, Source};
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

/// The only place where a reply body enters a snapshot, so no secret gets past `protect`.
fn fetch_into(
    out: &mut DeviceSnapshot,
    fetcher: &impl Fetcher,
    source: &Source,
    secrets: &Fingerprinter,
) {
    let failed = |r: &&FetchRecord| matches!(r.outcome, FetchOutcome::Failed { .. });
    if out.records.iter().rev().take_while(failed).count() >= MAX_FAILURES_IN_A_ROW {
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
) -> Snapshot {
    let connect = &connect;
    let devices = std::thread::scope(|scope| {
        let threads: Vec<_> = devices
            .iter()
            .map(|device| {
                let thread =
                    scope.spawn(move || collect_device(device, || connect(device), secrets));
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
