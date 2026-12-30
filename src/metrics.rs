//! Numbers that a prediction can be about: one value for each interval or read of a subject.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::registry::{NetPort, ProcFile, Source};
use crate::series::{
    ClientDelta, Interval, Part, Shot, Sum, Track, airtime, client_counts, client_deltas,
    client_points, cpu_percent, percent, temperatures,
};

/// Fewer packets give no index for one client, or for one radio.
const CLIENT_PACKETS: u64 = 50;
const RADIO_PACKETS: u64 = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Metric {
    #[serde(rename = "airtime.busy")]
    AirtimeBusy,
    #[serde(rename = "airtime.tx")]
    AirtimeTx,
    #[serde(rename = "airtime.not_self")]
    AirtimeNotSelf,
    #[serde(rename = "radio.retry_index")]
    RadioRetry,
    #[serde(rename = "radio.clients")]
    RadioClients,
    #[serde(rename = "client.retry_index")]
    ClientRetry,
    #[serde(rename = "client.signal")]
    ClientSignal,
    #[serde(rename = "device.cpu")]
    Cpu,
    #[serde(rename = "device.temperature")]
    Temperature,
}

impl Metric {
    pub const ALL: [Self; 9] = [
        Self::AirtimeBusy,
        Self::AirtimeTx,
        Self::AirtimeNotSelf,
        Self::RadioRetry,
        Self::RadioClients,
        Self::ClientRetry,
        Self::ClientSignal,
        Self::Cpu,
        Self::Temperature,
    ];

    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::AirtimeBusy => "airtime.busy",
            Self::AirtimeTx => "airtime.tx",
            Self::AirtimeNotSelf => "airtime.not_self",
            Self::RadioRetry => "radio.retry_index",
            Self::RadioClients => "radio.clients",
            Self::ClientRetry => "client.retry_index",
            Self::ClientSignal => "client.signal",
            Self::Cpu => "device.cpu",
            Self::Temperature => "device.temperature",
        }
    }

    #[must_use]
    pub fn unit(self) -> &'static str {
        match self {
            Self::RadioClients => "clients",
            Self::ClientSignal => "dBm",
            Self::Temperature => "degrees C",
            _ => "%",
        }
    }

    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|m| m.name() == name)
    }
}

/// One value. It describes the time from `from_ms` to `at_ms`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Point {
    pub from_ms: u64,
    pub at_ms: u64,
    pub value: f64,
}

/// What a metric is about: `DEVICE`, `DEVICE/RADIO`, `DEVICE/SENSOR` or the MAC of a client.
///
/// A device is named by its inventory name. The values of a client come from all devices.
pub type Values = BTreeMap<String, Vec<Point>>;

/// The values of one interval by subject.
pub(crate) fn of_interval(
    metric: Metric,
    device: &str,
    interval: &Interval,
) -> Vec<(String, Option<f64>)> {
    let retries = |key: fn(&ClientDelta) -> String, packets: u64| {
        let mut groups: BTreeMap<String, Vec<ClientDelta>> = BTreeMap::new();
        for delta in client_deltas(interval) {
            groups.entry(key(&delta)).or_default().push(delta);
        }
        groups
            .into_iter()
            .map(|(key, deltas)| (key, Sum::of(&deltas)))
            .filter(|(_, sum)| sum.packets >= packets)
            .map(|(key, sum)| (key, sum.index()))
            .collect::<Vec<_>>()
    };
    match metric {
        Metric::Cpu => vec![(device.to_string(), cpu_percent(interval))],
        Metric::ClientRetry => retries(|d| d.mac.to_string(), CLIENT_PACKETS),
        Metric::RadioRetry => retries(|d| d.radio.clone(), RADIO_PACKETS)
            .into_iter()
            .map(|(radio, value)| (format!("{device}/{radio}"), value))
            .collect(),
        Metric::AirtimeBusy | Metric::AirtimeTx | Metric::AirtimeNotSelf => airtime(interval)
            .into_iter()
            .map(|a| {
                let value = match metric {
                    Metric::AirtimeBusy => a.busy_percent(),
                    Metric::AirtimeTx => percent(a.tx, a.active),
                    // Without `own_rx` the value is only an upper bound.
                    _ => a.own_rx.and_then(|_| a.not_self_percent()),
                };
                (format!("{device}/{}", a.radio), value)
            })
            .collect(),
        // Read in one snapshot.
        Metric::RadioClients | Metric::ClientSignal | Metric::Temperature => Vec::new(),
    }
}

/// The values of one read by subject.
fn of_shot(metric: Metric, device: &str, shot: &Shot) -> Vec<(String, Option<f64>)> {
    match metric {
        Metric::RadioClients => client_counts(shot.device)
            .into_iter()
            .map(|(radio, n)| (format!("{device}/{radio}"), Some(f64::from(n))))
            .collect(),
        Metric::ClientSignal => client_points(shot)
            .into_iter()
            .map(|p| {
                let signal = p.signal_dbm.and_then(|s| i32::try_from(s).ok());
                (p.mac.to_string(), signal.map(f64::from))
            })
            .collect(),
        Metric::Temperature => temperatures(shot.device)
            .into_iter()
            .map(|t| (format!("{device}/{}", t.sensor), Some(t.celsius)))
            .collect(),
        _ => Vec::new(),
    }
}

impl Metric {
    /// This metric needs the replies of `source`. The rest of a snapshot, most of it, does not have
    /// to be read, and a long time then fits in memory.
    #[must_use]
    pub fn uses(self, source: &str) -> bool {
        let one_of = |starts: &[&str]| starts.iter().any(|start| source.starts_with(start));
        // The time of the read and the uptime.
        source == "system.info"
            || match self {
                Self::Cpu => source == Source::File(ProcFile::Stat).name(),
                Self::Temperature => {
                    one_of(&["file:/sys/class/hwmon/", "file:/sys/class/thermal/"])
                }
                Self::RadioClients | Self::ClientSignal | Self::ClientRetry | Self::RadioRetry => {
                    one_of(RADIO_SOURCES) || one_of(&["iwinfo.assoclist:"])
                }
                Self::AirtimeBusy | Self::AirtimeTx | Self::AirtimeNotSelf => {
                    one_of(RADIO_SOURCES) || one_of(&["iwinfo.survey:"])
                }
            }
    }
}

/// What a radio does, and its clients by hostapd.
const RADIO_SOURCES: &[&str] = &["hostapd.", "iwinfo.info:", "network.wireless.status"];

/// `port_deltas` and the tables of the ports need the replies of `source`.
#[must_use]
pub fn ports_use(source: &str) -> bool {
    [
        Source::SystemInfo,
        Source::DeviceStatus,
        Source::SwitchPorts,
    ]
    .into_iter()
    .chain(NetPort::ALL.map(|port| Source::File(ProcFile::CarrierChanges(port))))
    .any(|used| used.name() == source)
}

/// The values of `metric` in one part of a track, by subject.
#[must_use]
pub fn part_values(metric: Metric, part: &Part) -> Values {
    let mut out = Values::new();
    let mut add = |found: Vec<(String, Option<f64>)>, from_ms: u64, at_ms: u64| {
        for (subject, value) in found {
            if let Some(value) = value.filter(|v| v.is_finite()) {
                out.entry(subject).or_default().push(Point {
                    from_ms,
                    at_ms,
                    value,
                });
            }
        }
    };
    for i in &part.intervals {
        add(of_interval(metric, part.name, i), i.from.at_ms, i.to.at_ms);
    }
    for shot in &part.shots {
        add(of_shot(metric, part.name, shot), shot.at_ms, shot.at_ms);
    }
    out
}

/// One list for each subject, oldest first.
#[must_use]
pub fn join(parts: impl IntoIterator<Item = Values>) -> Values {
    let mut out = Values::new();
    for (subject, points) in parts.into_iter().flatten() {
        out.entry(subject).or_default().extend(points);
    }
    for points in out.values_mut() {
        points.sort_by_key(|p| p.at_ms);
    }
    out
}

/// All values of `metric`, oldest first, by subject.
#[must_use]
pub fn values(metric: Metric, tracks: &[Track]) -> Values {
    join(tracks.iter().map(|track| {
        let part = Part {
            name: track.name,
            intervals: track.intervals().collect(),
            shots: track.shots.clone(),
        };
        part_values(metric, &part)
    }))
}

/// A statistic of some values. A tail such as `p90` is for a claim about the bad moments.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stat {
    Min,
    P10,
    Median,
    P90,
    Max,
}

impl Stat {
    /// Linear between two values. `None` when there is no value.
    #[must_use]
    pub fn of(self, values: impl IntoIterator<Item = f64>) -> Option<f64> {
        let mut all: Vec<f64> = values.into_iter().filter(|v| v.is_finite()).collect();
        all.sort_by(f64::total_cmp);
        // In hundredths of a step between two values, so that no float is used as an index.
        let position = all.len().checked_sub(1)?
            * match self {
                Self::Min => 0,
                Self::P10 => 10,
                Self::Median => 50,
                Self::P90 => 90,
                Self::Max => 100,
            };
        let low = *all.get(position / 100)?;
        let Some(high) = all.get(position / 100 + 1) else {
            return Some(low);
        };
        let part = f64::from(u8::try_from(position % 100).ok()?) / 100.0;
        Some(low + part * (high - low))
    }

    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Min => "min",
            Self::P10 => "p10",
            Self::Median => "median",
            Self::P90 => "p90",
            Self::Max => "max",
        }
    }
}
