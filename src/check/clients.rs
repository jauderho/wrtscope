//! Rules 17 to 19 and 21 to 24: airtime, and how clients are served over time.
//! Also our own rule for a radio that sends nothing.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use super::{Report, Severity, window};
use crate::radio::{Missing, Radio, radios, reply};
use crate::registry::Source;
use crate::series::{
    Airtime, ClientDelta, ClientPoint, Shot, Track, airtime, client_deltas, client_points, hourly,
    median, percent,
};
use crate::types::{IfName, Mac};

const AP_RETRY: &str = "capacity.ap_retry_share";
const RADIO_RETRY: &str = "capacity.radio_tx_retry_sustained";
const AIRTIME: &str = "capacity.airtime_not_self_sustained";
const SIGNAL: &str = "coverage.client_signal_sustained";
const LOW_RATE: &str = "throughput.client_rate_concentrated_low";
const CLIENT_RETRY: &str = "throughput.client_tx_retry_sustained";
const ALTERNATE: &str = "roaming.client_alternate_ap_observed";
const SILENT: &str = "ap_health.radio_silent";
const RULES: [&str; 8] = [
    AP_RETRY,
    RADIO_RETRY,
    AIRTIME,
    SIGNAL,
    LOW_RATE,
    CLIENT_RETRY,
    ALTERNATE,
    SILENT,
];

/// An hour with fewer packets has an index that a few retries decide.
const HOUR_PACKETS: u64 = 200;
/// One bad hour or two can be one event.
const AP_HOURS: usize = 3;
/// Above the retry level of an ordinary cell. Not yet calibrated, so Info.
const AP_RETRY_PERCENT: f64 = 10.0;
/// The same reason as for an hour, for one interval of one radio.
const RADIO_PACKETS: u64 = 100;
/// 90 minutes of traffic, so that one burst does not decide.
const RADIO_INTERVALS: usize = 6;
const RADIO_RETRY_PERCENT: f64 = 10.0;
/// 90 minutes on one channel.
const AIR_INTERVALS: usize = 6;
/// Other users hold this much of the air: our own clients notice it.
pub(super) const NOT_SELF_PERCENT: f64 = 40.0;
/// One sample says nothing about an hour.
const HOUR_SAMPLES: usize = 2;
const SIGNAL_HOURS: usize = 3;
/// Below this level high rates are not reliable. Also the weak end of rule 24.
const WEAK_DBM: i64 = -72;
/// Two hours of samples.
const RATE_SAMPLES: usize = 8;
/// The lowest OFDM rate and all CCK rates up to it.
const LOW_KBPS: u64 = 6000;
const LOW_SHARE_PERCENT: usize = 80;
/// A client that is silent this long is idle, and its last rate says nothing.
const IDLE_MS: f64 = 10_000.0;
/// Fewer packets give no index for one client.
const CLIENT_PACKETS: u64 = 50;
const CLIENT_INTERVALS: usize = 8;
/// Twice the radio level: one client is noisier than a radio.
const CLIENT_RETRY_PERCENT: f64 = 20.0;
/// A smaller difference is within the noise of signal values.
const BETTER_DB: i64 = 6;
const ALTERNATE_READS: usize = 3;
/// One interval can hold a restart of the radio.
const SILENT_INTERVALS: usize = 2;
/// Beacons alone need more: 0.3% was the least of six healthy radios.
const SILENT_PERCENT: f64 = 0.05;

const INDEX: &str = "index = retries / (packets + retries): packets are MSDUs and retries MPDUs, \
                     so this is not a share of frames";
const SAME_AS_FAILED: &str = "this driver gives almost the same number for retries and failures, \
                              so their meaning is not clear";

/// What one device showed over all its reads.
struct History<'a> {
    name: &'a str,
    deltas: Vec<ClientDelta>,
    /// Each client once in each read: the association that was active last.
    points: Vec<(usize, ClientPoint)>,
    /// Enabled radios with an AP interface in the newest read.
    radios: Result<BTreeSet<String>, String>,
    newest_hour: u64,
}

impl History<'_> {
    /// A device without an AP radio has no clients, so no rule applies to it.
    fn is_ap(&self) -> bool {
        !self.deltas.is_empty()
            || !self.points.is_empty()
            || self.radios.as_ref().is_ok_and(|r| !r.is_empty())
    }
}

fn history<'a>(track: &Track<'a>, newest: &Shot) -> History<'a> {
    let mut points = Vec::new();
    for (read, shot) in track.shots.iter().enumerate() {
        let mut one: BTreeMap<Mac, ClientPoint> = BTreeMap::new();
        for point in client_points(shot) {
            let idle = |p: &ClientPoint| p.inactive_ms.unwrap_or(u64::MAX);
            if one.get(&point.mac).is_none_or(|p| idle(&point) < idle(p)) {
                one.insert(point.mac.clone(), point);
            }
        }
        points.extend(one.into_values().map(|p| (read, p)));
    }
    History {
        name: track.name,
        deltas: track.intervals().flat_map(|i| client_deltas(&i)).collect(),
        points,
        radios: radios(newest.device).map(|all| {
            all.into_iter()
                .filter(|r| !r.disabled && r.ifaces.iter().any(|i| i.mode == "ap"))
                .map(|r| r.name)
                .collect()
        }),
        newest_hour: newest.at_ms / 3_600_000,
    }
}

fn float(n: u64) -> f64 {
    f64::from(u32::try_from(n).unwrap_or(u32::MAX))
}

fn level(dbm: i64) -> f64 {
    f64::from(i32::try_from(dbm).unwrap_or(i32::MIN))
}

/// Packets, retries and failures.
#[derive(Clone, Copy, Default)]
struct Sum {
    packets: u64,
    retries: u64,
    failed: u64,
}

impl Sum {
    fn of<'a>(deltas: impl IntoIterator<Item = &'a ClientDelta>) -> Self {
        deltas.into_iter().fold(Self::default(), |sum, d| Self {
            packets: sum.packets.saturating_add(d.tx_packets),
            retries: sum.retries.saturating_add(d.tx_retries),
            failed: sum.failed.saturating_add(d.tx_failed),
        })
    }

    fn index(self) -> Option<f64> {
        percent(self.retries, self.packets.saturating_add(self.retries))
    }
}

/// The evidence lines that all retry rules share.
fn retry_notes(used: &[Sum]) -> Vec<String> {
    let retries = used.iter().fold(0u64, |s, u| s.saturating_add(u.retries));
    let failed = used.iter().fold(0u64, |s, u| s.saturating_add(u.failed));
    let mut notes = vec![INDEX.to_string()];
    if retries.abs_diff(failed).saturating_mul(20) < retries {
        notes.push(SAME_AS_FAILED.to_string());
    }
    notes
}

fn ap_retry(report: &mut Report, device: &History) {
    let hours: Vec<(u64, Sum)> = hourly(device.deltas.iter().map(|d| (d.at_ms, d)))
        .into_iter()
        .filter(|(hour, _)| *hour < device.newest_hour)
        .map(|(hour, deltas)| (hour, Sum::of(deltas)))
        .filter(|(_, sum)| sum.packets >= HOUR_PACKETS)
        .collect();
    let name = device.name;
    if hours.len() < AP_HOURS {
        report.unknown(
            AP_RETRY,
            format!(
                "{name}: {} settled hours with {HOUR_PACKETS} packets, {AP_HOURS} are needed",
                hours.len()
            ),
        );
        return;
    }
    let Some(middle) = median(hours.iter().filter_map(|(_, s)| s.index())) else {
        return;
    };
    if middle <= AP_RETRY_PERCENT {
        return;
    }
    let used: Vec<Sum> = hours.iter().map(|(_, s)| *s).collect();
    let mut evidence = vec![
        format!(
            "median retry index {middle:.1}% of {} settled UTC hours, threshold above \
             {AP_RETRY_PERCENT:.1}%",
            used.len()
        ),
        window(
            "hour",
            hours.iter().map(|(h, _)| h.saturating_mul(3_600_000)),
        ),
    ];
    evidence.extend(retry_notes(&used));
    evidence.push(format!("it shares its inputs with {RADIO_RETRY}"));
    evidence.push(
        "possible causes: interference, weak or far clients, hidden stations, or how the driver \
         counts"
            .to_string(),
    );
    report.find(
        AP_RETRY,
        Severity::Info,
        format!("{name}: many transmissions are retried"),
        evidence,
        "Later settled hours with a median index of 10% or less disprove this.",
    );
}

/// One INDET for the device when no radio has enough, else one for each radio that has not.
fn short_radios(
    report: &mut Report,
    rule: &'static str,
    name: &str,
    counts: &BTreeMap<&str, usize>,
    needed: usize,
) {
    let short: Vec<(&str, usize)> = counts
        .iter()
        .filter(|(_, n)| **n < needed)
        .map(|(radio, n)| (*radio, *n))
        .collect();
    if short.len() == counts.len() && short.len() != 1 {
        let best = short.iter().map(|s| s.1).max().unwrap_or(0);
        report.unknown(
            rule,
            format!("{name}: {best} usable intervals, {needed} are needed"),
        );
        return;
    }
    for (radio, n) in short {
        report.unknown(
            rule,
            format!("{name} {radio}: {n} usable intervals, {needed} are needed"),
        );
    }
}

fn expected(device: &History) -> BTreeSet<String> {
    device.radios.clone().unwrap_or_default()
}

fn radio_retry(report: &mut Report, device: &History) {
    let mut intervals: BTreeMap<(&str, u64), Vec<&ClientDelta>> = BTreeMap::new();
    // All deltas of one interval have the same time.
    for delta in &device.deltas {
        intervals
            .entry((&delta.radio, delta.at_ms))
            .or_default()
            .push(delta);
    }
    let known = expected(device);
    let mut radios: BTreeMap<&str, Vec<(u64, Sum)>> =
        known.iter().map(|r| (r.as_str(), Vec::new())).collect();
    for ((radio, at_ms), deltas) in intervals {
        let sum = Sum::of(deltas);
        let used = radios.entry(radio).or_default();
        if sum.packets >= RADIO_PACKETS {
            used.push((at_ms, sum));
        }
    }
    let name = device.name;
    let counts = radios.iter().map(|(r, u)| (*r, u.len())).collect();
    short_radios(report, RADIO_RETRY, name, &counts, RADIO_INTERVALS);
    for (radio, used) in radios {
        if used.len() < RADIO_INTERVALS {
            continue;
        }
        let values: Vec<f64> = used.iter().filter_map(|(_, s)| s.index()).collect();
        let Some(middle) = median(values.iter().copied()) else {
            continue;
        };
        if middle < RADIO_RETRY_PERCENT {
            continue;
        }
        let low = values.iter().copied().fold(f64::INFINITY, f64::min);
        let high = values.iter().copied().fold(0.0, f64::max);
        let sums: Vec<Sum> = used.iter().map(|(_, s)| *s).collect();
        let mut evidence = vec![
            format!(
                "median retry index {middle:.1}% (min {low:.1}%, max {high:.1}%) of {} intervals \
                 with {RADIO_PACKETS} packets, threshold {RADIO_RETRY_PERCENT:.1}%",
                used.len()
            ),
            window("sample", used.iter().map(|(at, _)| *at)),
        ];
        evidence.extend(retry_notes(&sums));
        evidence.push(
            "possible causes: interference, weak or far clients, hidden stations, or how the \
             driver counts"
                .to_string(),
        );
        report.find(
            RADIO_RETRY,
            Severity::Info,
            format!("{name} {radio}: many transmissions are retried"),
            evidence,
            "Later intervals with a median index below 10% disprove this.",
        );
    }
}

/// Airtime samples of each radio on the frequency and width of its newest sample.
fn air_groups(track: &Track) -> BTreeMap<String, Vec<Airtime>> {
    let mut radios: BTreeMap<String, Vec<Airtime>> = BTreeMap::new();
    for sample in track.intervals().flat_map(|i| airtime(&i)) {
        radios.entry(sample.radio.clone()).or_default().push(sample);
    }
    for samples in radios.values_mut() {
        if let Some((frequency, width)) = samples.last().map(|s| (s.frequency, s.width)) {
            samples.retain(|s| s.frequency == frequency && s.width == width);
        }
    }
    radios
}

/// The rule 19 measurement of one radio.
pub(super) struct NotSelf {
    pub median: f64,
    /// Some sample has no airtime of our clients.
    pub upper_bound: bool,
    pub frequency: u64,
    pub width: Option<u64>,
    pub samples: usize,
}

fn not_self(samples: &[Airtime]) -> Option<NotSelf> {
    let newest = samples.last().filter(|_| samples.len() >= AIR_INTERVALS)?;
    Some(NotSelf {
        median: median(samples.iter().filter_map(Airtime::not_self_percent))?,
        upper_bound: samples.iter().any(|s| s.own_rx.is_none()),
        frequency: newest.frequency,
        width: newest.width,
        samples: samples.len(),
    })
}

pub(super) fn radio_not_self(track: &Track, radio: &str) -> Option<NotSelf> {
    not_self(air_groups(track).get(radio)?)
}

fn air(report: &mut Report, device: &History, track: &Track) {
    let mut groups = air_groups(track);
    for radio in expected(device) {
        groups.entry(radio).or_default();
    }
    let name = device.name;
    let counts = groups.iter().map(|(r, s)| (r.as_str(), s.len())).collect();
    short_radios(report, AIRTIME, name, &counts, AIR_INTERVALS);
    for (radio, samples) in &groups {
        let Some(found) = not_self(samples) else {
            continue;
        };
        if found.median < NOT_SELF_PERCENT {
            continue;
        }
        let of = |value: &dyn Fn(&Airtime) -> Option<f64>| {
            median(samples.iter().filter_map(value)).unwrap_or(0.0)
        };
        let width = found
            .width
            .map_or_else(|| "?".to_string(), |w| w.to_string());
        let mut evidence = vec![
            format!(
                "median air time used by others {:.1}% of {} intervals at {} MHz, {width} MHz \
                 wide, threshold {NOT_SELF_PERCENT:.1}%",
                found.median, found.samples, found.frequency
            ),
            format!(
                "median busy {:.1}%, median own tx {:.1}%",
                of(&Airtime::busy_percent),
                of(&|s| percent(s.tx, s.active))
            ),
            window("sample", samples.iter().map(|s| s.at_ms)),
        ];
        let severity = if found.upper_bound {
            evidence.push(
                "upper bound: the driver does not report the airtime of our clients".to_string(),
            );
            Severity::Info
        } else {
            Severity::Warn
        };
        evidence.push(
            "possible causes: neighbor networks, our other APs on the same channel, non-Wi-Fi \
             sources"
                .to_string(),
        );
        report.find(
            AIRTIME,
            severity,
            format!("{name} {radio}: others use much of the air time"),
            evidence,
            "Later intervals on this channel with a median below 40% disprove this.",
        );
    }
}

/// hostapd says ENABLED, but the newest intervals have almost no transmit time.
fn silent(report: &mut Report, device: &History, track: &Track) {
    let on_air = |shot: &Shot| -> BTreeSet<String> {
        radios(shot.device)
            .unwrap_or_default()
            .into_iter()
            .filter(Radio::on_air)
            .map(|r| r.name)
            .collect()
    };
    let mut radios: BTreeMap<String, Vec<Airtime>> = BTreeMap::new();
    if let Some(newest) = track.shots.last() {
        let now = on_air(newest);
        radios.extend(
            expected(device)
                .into_iter()
                .filter(|r| now.contains(r))
                .map(|r| (r, Vec::new())),
        );
    }
    if radios.is_empty() {
        return;
    }
    let mut counted: BTreeSet<String> = BTreeSet::new();
    let since = track.shots.iter().rev().nth(SILENT_INTERVALS - 1);
    for interval in track.intervals() {
        let before = on_air(&interval.from);
        for sample in airtime(&interval) {
            if sample.tx_total > 0 {
                counted.insert(sample.radio.clone());
            }
            if since.is_some_and(|s| sample.at_ms >= s.at_ms)
                && before.contains(&sample.radio)
                && let Some(samples) = radios.get_mut(&sample.radio)
            {
                samples.push(sample);
            }
        }
    }
    let name = device.name;
    let counts = radios.iter().map(|(r, s)| (r.as_str(), s.len())).collect();
    short_radios(report, SILENT, name, &counts, SILENT_INTERVALS);
    for (radio, samples) in &radios {
        let quiet = |s: &Airtime| percent(s.tx, s.active).is_some_and(|p| p < SILENT_PERCENT);
        if samples.len() < SILENT_INTERVALS || !samples.iter().all(quiet) {
            continue;
        }
        let at = format!("{name} {radio}");
        if !counted.contains(radio) {
            let why = "no transmit time in any read, so the driver may not count it";
            report.unknown(SILENT, format!("{at}: {why}"));
            continue;
        }
        let sum = |value: fn(&Airtime) -> u64| samples.iter().map(value).sum::<u64>();
        report.find(
            SILENT,
            Severity::Warn,
            format!("{at}: hostapd says ENABLED, but the radio sends almost nothing"),
            vec![
                format!(
                    "transmit time {} ms of {} ms active, threshold {SILENT_PERCENT}% in each of \
                     {} intervals",
                    sum(|s| s.tx),
                    sum(|s| s.active),
                    samples.len()
                ),
                "beacons alone need more than this".to_string(),
                window("sample", samples.iter().map(|s| s.at_ms)),
                "possible cause: the firmware or driver of the radio failed".to_string(),
            ],
            "A device that sees beacons of this radio disproves this.",
        );
    }
}

/// Points of each client of the device.
fn by_client<'a>(device: &'a History) -> BTreeMap<&'a Mac, Vec<&'a ClientPoint>> {
    let mut clients: BTreeMap<&Mac, Vec<&ClientPoint>> = BTreeMap::new();
    for (_, point) in &device.points {
        clients.entry(&point.mac).or_default().push(point);
    }
    clients
}

fn signal(report: &mut Report, device: &History) {
    let name = device.name;
    let mut best = 0;
    for (mac, points) in by_client(device) {
        let samples = points
            .iter()
            .filter_map(|p| Some((p.at_ms, level(p.signal_dbm?))));
        let hours: Vec<(u64, f64, usize)> = hourly(samples)
            .into_iter()
            .filter(|(hour, v)| *hour < device.newest_hour && v.len() >= HOUR_SAMPLES)
            .filter_map(|(hour, v)| {
                let count = v.len();
                Some((hour, median(v)?, count))
            })
            .collect();
        best = best.max(hours.len());
        if hours.len() < SIGNAL_HOURS {
            continue;
        }
        let Some(middle) = median(hours.iter().map(|h| h.1)) else {
            continue;
        };
        if middle > level(WEAK_DBM) {
            continue;
        }
        report.find(
            SIGNAL,
            Severity::Warn,
            format!("{name} {mac}: the signal of this client stays weak"),
            vec![
                format!(
                    "median of the hourly medians {middle:.1} dBm, {} samples in {} settled UTC \
                     hours, threshold {WEAK_DBM} dBm or less",
                    hours.iter().map(|h| h.2).sum::<usize>(),
                    hours.len()
                ),
                window("hour", hours.iter().map(|h| h.0.saturating_mul(3_600_000))),
                "this is how the AP hears the client, not how the client hears the AP".to_string(),
                "possible causes: distance, walls, the antenna or transmit power of the client"
                    .to_string(),
            ],
            "Later hours with a median signal above -72 dBm disprove this.",
        );
    }
    if best < SIGNAL_HOURS {
        report.unknown(
            SIGNAL,
            format!(
                "{name}: {best} settled hours with {HOUR_SAMPLES} samples for the best client, \
                 {SIGNAL_HOURS} are needed"
            ),
        );
    }
}

/// Median inactive time in ms.
fn inactive<'a>(points: impl IntoIterator<Item = &'a &'a ClientPoint>) -> Option<f64> {
    median(points.into_iter().filter_map(|p| p.inactive_ms).map(float))
}

fn low_rate(report: &mut Report, device: &History) {
    let name = device.name;
    let mut best = 0;
    for (mac, mut points) in by_client(device) {
        points.retain(|p| p.rx_rate_kbps.is_some());
        let total = points.len();
        best = best.max(total);
        if total < RATE_SAMPLES {
            continue;
        }
        let low = points
            .iter()
            .filter(|p| p.rx_rate_kbps.is_some_and(|r| r <= LOW_KBPS))
            .count();
        if low.saturating_mul(100) < total.saturating_mul(LOW_SHARE_PERCENT) {
            continue;
        }
        let Some(idle) = inactive(&points) else {
            report.unknown(
                LOW_RATE,
                format!("{name} {mac}: the inactive time is not reported"),
            );
            continue;
        };
        if idle >= IDLE_MS {
            continue;
        }
        report.find(
            LOW_RATE,
            Severity::Info,
            format!("{name} {mac}: the rate from this client stays low"),
            vec![
                format!(
                    "{low} of {total} samples are at {LOW_KBPS} kbit/s or less, threshold \
                     {LOW_SHARE_PERCENT}%"
                ),
                format!("median inactive time {:.1} s", idle / 1000.0),
                window("sample", points.iter().map(|p| p.at_ms)),
                "the last frame of an idle client is often a management or power-save frame at \
                 the lowest rate"
                    .to_string(),
                "possible causes: weak signal, interference, an old client".to_string(),
            ],
            "Later samples with more than 20% above 6000 kbit/s disprove this.",
        );
    }
    if best < RATE_SAMPLES {
        report.unknown(
            LOW_RATE,
            format!("{name}: {best} rate samples for the best client, {RATE_SAMPLES} are needed"),
        );
    }
}

fn client_retry(report: &mut Report, device: &History) {
    let name = device.name;
    let points = by_client(device);
    let mut clients: BTreeMap<&Mac, Vec<&ClientDelta>> = BTreeMap::new();
    for delta in &device.deltas {
        if delta.tx_packets >= CLIENT_PACKETS {
            clients.entry(&delta.mac).or_default().push(delta);
        }
    }
    let best = clients.values().map(Vec::len).max().unwrap_or(0);
    if best < CLIENT_INTERVALS {
        report.unknown(
            CLIENT_RETRY,
            format!(
                "{name}: {best} usable intervals for the best client, {CLIENT_INTERVALS} are \
                 needed"
            ),
        );
        return;
    }
    for (mac, deltas) in clients {
        if deltas.len() < CLIENT_INTERVALS {
            continue;
        }
        let sums: Vec<Sum> = deltas.iter().map(|d| Sum::of([*d])).collect();
        let Some(middle) = median(sums.iter().filter_map(|s| s.index())) else {
            continue;
        };
        if middle < CLIENT_RETRY_PERCENT {
            continue;
        }
        let seen = points.get(mac).map_or(&[][..], Vec::as_slice);
        let signal = median(seen.iter().filter_map(|p| p.signal_dbm).map(level))
            .map_or_else(|| "not known".to_string(), |s| format!("{s:.1} dBm"));
        let idle = inactive(seen).map_or_else(
            || "not known".to_string(),
            |ms| format!("{:.1} s", ms / 1000.0),
        );
        let mut evidence = vec![
            format!(
                "median retry index {middle:.1}% of {} intervals with {CLIENT_PACKETS} packets, \
                 threshold {CLIENT_RETRY_PERCENT:.1}%",
                deltas.len()
            ),
            window("sample", deltas.iter().map(|d| d.at_ms)),
            format!("median signal {signal}, median inactive time {idle}"),
        ];
        evidence.extend(retry_notes(&sums));
        evidence.push(
            "possible causes: weak signal, interference, power save of the client, or how the \
             driver counts"
                .to_string(),
        );
        report.find(
            CLIENT_RETRY,
            Severity::Info,
            format!("{name} {mac}: many transmissions to this client are retried"),
            evidence,
            "Later intervals with a median index below 20% disprove this.",
        );
    }
}

/// The device of each BSSID. `None` when two devices report the same one.
fn bssids(tracks: &[Track]) -> BTreeMap<Mac, Option<usize>> {
    let mut owners: BTreeMap<Mac, Option<usize>> = BTreeMap::new();
    for (index, track) in tracks.iter().enumerate() {
        for shot in &track.shots {
            let ifaces = radios(shot.device).unwrap_or_default();
            for ifname in ifaces
                .into_iter()
                .flat_map(|r| r.ifaces)
                .filter_map(|i| i.ifname)
            {
                let Some(mac) = reply(shot.device, &Source::IwinfoInfo(ifname))
                    .ok()
                    .and_then(|v| Mac::parse(v.get("bssid")?.as_str()?).ok())
                else {
                    continue;
                };
                let owner = owners.entry(mac).or_insert(Some(index));
                if *owner != Some(index) {
                    *owner = None;
                }
            }
        }
    }
    owners
}

/// SSID of each interface in one read.
fn ssids(shot: &Shot) -> BTreeMap<IfName, String> {
    radios(shot.device)
        .unwrap_or_default()
        .into_iter()
        .flat_map(|r| r.ifaces)
        .filter_map(|i| Some((i.ifname?, i.ssid?)))
        .collect()
}

/// The strongest signal at which each other device heard this client on the SSID that it uses.
/// The client cannot roam to another SSID, and another SSID is often another band.
fn heard(
    map: &serde_json::Map<String, Value>,
    ssid: &str,
    client: &Mac,
    own: usize,
    owners: &BTreeMap<Mac, Option<usize>>,
) -> BTreeMap<usize, i64> {
    let mut best: BTreeMap<usize, i64> = BTreeMap::new();
    let entries = map
        .get(ssid)
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter(|(mac, _)| Mac::parse(mac).is_ok_and(|m| m == *client))
        .filter_map(|(_, aps)| aps.as_object())
        .flatten();
    for (bssid, body) in entries {
        let owner = Mac::parse(bssid)
            .ok()
            .and_then(|m| owners.get(&m).copied().flatten());
        let signal = body
            .get("signal")
            .and_then(Value::as_i64)
            .filter(|s| *s < 0);
        if let (Some(owner), Some(signal)) = (owner, signal)
            && owner != own
        {
            let known = best.entry(owner).or_insert(signal);
            *known = signal.max(*known);
        }
    }
    best
}

/// Why no read has a hearing map.
fn no_map(track: &Track, newest: &Shot) -> String {
    let absent = |shot: &Shot| {
        matches!(
            reply(shot.device, &Source::DawnHearingMap),
            Err(Missing::Absent)
        )
    };
    if track
        .shots
        .iter()
        .any(|s| absent(s) && reply(s.device, &Source::UsteerClients).is_ok())
    {
        return "usteer replies are not read yet".to_string();
    }
    match reply(newest.device, &Source::DawnHearingMap) {
        Err(Missing::Unknown(why)) => why,
        _ => "needs DAWN".to_string(),
    }
}

/// Signals of this AP and of the other one, at one read.
type Pairs = Vec<(u64, i64, i64)>;

fn alternate(report: &mut Report, devices: &[(usize, History)], tracks: &[Track]) {
    let owners = bssids(tracks);
    for (index, device) in devices {
        let name = device.name;
        let Some((track, newest)) = tracks.get(*index).and_then(|t| Some((t, t.shots.last()?)))
        else {
            continue;
        };
        let maps: Vec<Option<&serde_json::Map<String, Value>>> = track
            .shots
            .iter()
            .map(|s| {
                reply(s.device, &Source::DawnHearingMap)
                    .ok()
                    .and_then(Value::as_object)
            })
            .collect();
        if maps.iter().all(Option::is_none) {
            let why = if track
                .shots
                .iter()
                .any(|s| reply(s.device, &Source::DawnHearingMap).is_ok())
            {
                "dawn.get_hearing_map: unexpected shape".to_string()
            } else {
                no_map(track, newest)
            };
            report.unknown(ALTERNATE, format!("{name}: {why}"));
            continue;
        }
        let other_ap = devices.iter().any(|(i, _)| i != index);
        if other_ap && !owners.values().any(|o| o.is_some_and(|o| o != *index)) {
            report.unknown(
                ALTERNATE,
                format!("{name}: no BSSID of another AP is recorded"),
            );
            continue;
        }
        let names: Vec<BTreeMap<IfName, String>> = track.shots.iter().map(ssids).collect();
        let known = |map: &serde_json::Map<String, Value>| {
            map.is_empty()
                || names
                    .iter()
                    .flat_map(BTreeMap::values)
                    .any(|n| map.contains_key(n))
        };
        // Without this, another spelling of the names would look like a healthy network.
        if !maps.iter().flatten().any(|map| known(map)) {
            report.unknown(
                ALTERNATE,
                format!("{name}: the hearing map has none of the SSIDs of this device"),
            );
            continue;
        }
        let mut seen: BTreeMap<(&Mac, usize), Pairs> = BTreeMap::new();
        for (read, point) in &device.points {
            let (Some(Some(map)), Some(own)) = (maps.get(*read), point.signal_dbm) else {
                continue;
            };
            let Some(ssid) = names.get(*read).and_then(|n| n.get(&point.ifname)) else {
                continue;
            };
            if own > WEAK_DBM {
                continue;
            }
            for (other, signal) in heard(map, ssid, &point.mac, *index, &owners) {
                if signal >= own.saturating_add(BETTER_DB) {
                    seen.entry((&point.mac, other))
                        .or_default()
                        .push((point.at_ms, own, signal));
                }
            }
        }
        // For each client the other AP with the largest median difference.
        let mut best: BTreeMap<&Mac, (f64, usize, Pairs)> = BTreeMap::new();
        for ((mac, other), pairs) in seen {
            if pairs.len() < ALTERNATE_READS {
                continue;
            }
            let differences = pairs.iter().map(|p| level(p.2.saturating_sub(p.1)));
            let Some(difference) = median(differences) else {
                continue;
            };
            if best.get(mac).is_none_or(|b| difference > b.0) {
                best.insert(mac, (difference, other, pairs));
            }
        }
        for (mac, (_, other, pairs)) in best {
            let Some(other) = tracks.get(other).map(|t| t.name) else {
                continue;
            };
            let own = median(pairs.iter().map(|p| level(p.1)));
            let there = median(pairs.iter().map(|p| level(p.2)));
            let (Some(own), Some(there)) = (own, there) else {
                continue;
            };
            report.find(
                ALTERNATE,
                Severity::Info,
                format!("{name} {mac}: {other} hears this client better"),
                vec![
                    format!(
                        "median signal at {name} {own:.1} dBm, at {other} {there:.1} dBm, in {} \
                         reads",
                        pairs.len()
                    ),
                    format!(
                        "threshold: {WEAK_DBM} dBm or less here, {BETTER_DB} dB or more better \
                         there, {ALTERNATE_READS} reads"
                    ),
                    window("sample", pairs.iter().map(|p| p.0)),
                    "the hearing map can hold old values, and shows how APs hear the client, \
                     not the reverse"
                        .to_string(),
                    "possible causes: the client keeps its AP, or the client moved".to_string(),
                ],
                "Later reads in which the other AP does not hear the client 6 dB better disprove \
                 this.",
            );
        }
    }
}

pub(super) fn run(report: &mut Report, tracks: &[Track]) {
    if tracks.is_empty() {
        for rule in RULES {
            report.unknown(rule, "no snapshot is recorded".to_string());
        }
        return;
    }
    let mut devices: Vec<(usize, History)> = Vec::new();
    for (index, track) in tracks.iter().enumerate() {
        let name = track.name;
        let Some(newest) = track.shots.last() else {
            for rule in RULES {
                report.unknown(rule, format!("{name}: no good read is recorded"));
            }
            continue;
        };
        let device = history(track, newest);
        if let Err(why) = &device.radios {
            for rule in RULES {
                report.unknown(rule, format!("{name}: {why}"));
            }
        }
        if !device.is_ap() {
            continue;
        }
        ap_retry(report, &device);
        radio_retry(report, &device);
        air(report, &device, track);
        silent(report, &device, track);
        signal(report, &device);
        low_rate(report, &device);
        client_retry(report, &device);
        devices.push((index, device));
    }
    alternate(report, &devices, tracks);
}
