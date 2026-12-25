//! Rules 17 to 19 and 21 to 24: airtime, and how clients are served over time.
//! Also our own rules for a full channel and for a radio that sends nothing.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use super::{Finding, Report, Severity, window};
use crate::radio::{Missing, Radio, radios, reply};
use crate::registry::Source;
use crate::series::{
    Airtime, ClientDelta, ClientPoint, Shot, Sum, Track, airtime, client_counts, client_deltas,
    client_points, hourly, median, percent,
};
use crate::thresholds::Thresholds;
use crate::types::{IfName, Mac};

pub(super) const AP_RETRY: &str = "capacity.ap_retry_share";
pub(super) const RADIO_RETRY: &str = "capacity.radio_tx_retry_sustained";
pub(super) const AIRTIME: &str = "capacity.airtime_not_self_sustained";
pub(super) const SIGNAL: &str = "coverage.client_signal_sustained";
pub(super) const LOW_RATE: &str = "throughput.client_rate_concentrated_low";
pub(super) const CLIENT_RETRY: &str = "throughput.client_tx_retry_sustained";
pub(super) const ALTERNATE: &str = "roaming.client_alternate_ap_observed";
pub(super) const SILENT: &str = "ap_health.radio_silent";
pub(super) const RADIO_BUSY: &str = "capacity.radio_busy_sustained";
const RULES: [&str; 9] = [
    AP_RETRY,
    RADIO_RETRY,
    AIRTIME,
    SIGNAL,
    LOW_RATE,
    CLIENT_RETRY,
    ALTERNATE,
    SILENT,
    RADIO_BUSY,
];

/// An hour with fewer packets has an index that a few retries decide.
const HOUR_PACKETS: u64 = 200;
/// One bad hour or two can be one event.
const AP_HOURS: usize = 3;
/// Above the retry level of an ordinary cell. Not yet calibrated, so Info.
/// The same reason as for an hour, for one interval of one radio.
const RADIO_PACKETS: u64 = 100;
/// 90 minutes of traffic, so that one burst does not decide.
const RADIO_INTERVALS: usize = 6;
/// 90 minutes on one channel.
pub(super) const AIR_INTERVALS: usize = 6;
/// Not calibrated. At this level the waiting time of each frame grows fast.
pub(crate) const BUSY_PERCENT: f64 = 70.0;
/// Up to this number, each affected client of a device has its own finding. Above it, the
/// device has one finding that names this many.
const NAMED_CLIENTS: usize = 5;
/// One sample says nothing about an hour.
const HOUR_SAMPLES: usize = 2;
const SIGNAL_HOURS: usize = 3;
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
/// A smaller difference is within the noise of signal values.
pub(crate) const BETTER_DB: i64 = 6;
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
        points.extend(one_each(shot).into_values().map(|p| (read, p)));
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

/// Each client of one read once: the association that was active last.
pub(crate) fn one_each(shot: &Shot) -> BTreeMap<Mac, ClientPoint> {
    let mut one: BTreeMap<Mac, ClientPoint> = BTreeMap::new();
    for point in client_points(shot) {
        let idle = |p: &ClientPoint| p.inactive_ms.unwrap_or(u64::MAX);
        if one.get(&point.mac).is_none_or(|p| idle(&point) < idle(p)) {
            one.insert(point.mac.clone(), point);
        }
    }
    one
}

fn float(n: u64) -> f64 {
    f64::from(u32::try_from(n).unwrap_or(u32::MAX))
}

pub(super) fn level(dbm: i64) -> f64 {
    f64::from(i32::try_from(dbm).unwrap_or(i32::MIN))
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

fn ap_retry(report: &mut Report, device: &History, limit: f64) {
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
    if middle <= limit {
        return;
    }
    let used: Vec<Sum> = hours.iter().map(|(_, s)| *s).collect();
    let mut evidence = vec![
        format!(
            "median retry index {middle:.1}% of {} settled UTC hours, threshold above \
             {limit:.1}%",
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
        &format!("Later settled hours with a median index of {limit}% or less disprove this."),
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

fn radio_retry(report: &mut Report, device: &History, limit: f64) {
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
        if middle < limit {
            continue;
        }
        let low = values.iter().copied().fold(f64::INFINITY, f64::min);
        let high = values.iter().copied().fold(0.0, f64::max);
        let sums: Vec<Sum> = used.iter().map(|(_, s)| *s).collect();
        let mut evidence = vec![
            format!(
                "median retry index {middle:.1}% (min {low:.1}%, max {high:.1}%) of {} intervals \
                 with {RADIO_PACKETS} packets, threshold {limit:.1}%",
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
            &format!("Later intervals with a median index below {limit}% disprove this."),
        );
    }
}

/// Airtime samples of each radio on the frequency and width of its newest sample.
pub(super) fn air_groups(track: &Track) -> BTreeMap<String, Vec<Airtime>> {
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

fn air(report: &mut Report, device: &History, track: &Track, limits: &Thresholds) {
    let mut groups = air_groups(track);
    for radio in expected(device) {
        groups.entry(radio).or_default();
    }
    let name = device.name;
    let counts = groups.iter().map(|(r, s)| (r.as_str(), s.len())).collect();
    short_radios(report, AIRTIME, name, &counts, AIR_INTERVALS);
    short_radios(report, RADIO_BUSY, name, &counts, AIR_INTERVALS);
    for (radio, samples) in &groups {
        busy(report, device, track, (radio, samples), limits);
    }
    for (radio, samples) in &groups {
        let Some(found) = not_self(samples) else {
            continue;
        };
        if found.median < limits.airtime_not_self_pct {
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
                 wide, threshold {:.1}%",
                found.median, found.samples, found.frequency, limits.airtime_not_self_pct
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
            &format!(
                "Later intervals on this channel with a median below {}% disprove this.",
                limits.airtime_not_self_pct
            ),
        );
    }
}

/// Median number of clients of `radio` in the reads that end a sample. A read with a client
/// list that was not read is left out.
fn clients_on(device: &History, track: &Track, radio: &str, samples: &[Airtime]) -> Option<f64> {
    let ends: BTreeSet<u64> = samples.iter().map(|s| s.at_ms).collect();
    let mut reads: BTreeMap<usize, u32> = track
        .shots
        .iter()
        .enumerate()
        .filter(|(_, shot)| {
            ends.contains(&shot.at_ms) && client_counts(shot.device).iter().any(|(r, _)| r == radio)
        })
        .map(|(read, _)| (read, 0))
        .collect();
    for (read, point) in &device.points {
        if point.radio == radio
            && let Some(count) = reads.get_mut(read)
        {
            *count = count.saturating_add(1);
        }
    }
    median(reads.into_values().map(f64::from))
}

/// The channel is full, no matter who fills it.
fn busy(
    report: &mut Report,
    device: &History,
    track: &Track,
    (radio, samples): (&str, &[Airtime]),
    limits: &Thresholds,
) {
    let limit = limits.radio_busy_pct;
    let Some(newest) = samples.last().filter(|_| samples.len() >= AIR_INTERVALS) else {
        return;
    };
    let of = |value: &dyn Fn(&Airtime) -> Option<f64>| median(samples.iter().filter_map(value));
    let Some(middle) = of(&Airtime::busy_percent).filter(|m| *m >= limit) else {
        return;
    };
    let (Some(tx), Some(others)) = (
        of(&|s| percent(s.tx, s.active)),
        of(&Airtime::not_self_percent),
    ) else {
        return;
    };
    let upper_bound = samples.iter().any(|s| s.own_rx.is_none());
    let rx = of(&|s| percent(s.own_rx?, s.active))
        .filter(|_| !upper_bound)
        .map_or_else(
            || "not reported by the driver".to_string(),
            |p| format!("{p:.1}%"),
        );
    let bound = if upper_bound { " (upper bound)" } else { "" };
    let width = newest
        .width
        .map_or_else(|| "?".to_string(), |w| w.to_string());
    let clients = clients_on(device, track, radio, samples)
        .map_or_else(|| "not known".to_string(), |n| format!("{n:.1}"));
    let mut evidence = vec![
        format!(
            "median busy {middle:.1}% of {} intervals at {} MHz, {width} MHz wide, threshold \
             {limit:.1}%",
            samples.len(),
            newest.frequency
        ),
        format!(
            "split: median own tx {tx:.1}%, median from our clients {rx}, median others \
             {others:.1}%{bound}"
        ),
        format!("median clients on this radio: {clients}"),
        window("sample", samples.iter().map(|s| s.at_ms)),
    ];
    // Then the rule about others is a Warn, and this one adds only that the channel is full.
    let severity = if not_self(samples)
        .is_some_and(|n| n.median >= limits.airtime_not_self_pct && !n.upper_bound)
    {
        evidence.push(format!(
            "{AIRTIME} has the main cause: others alone use much of the air time on this radio"
        ));
        Severity::Info
    } else {
        Severity::Warn
    };
    evidence.push(
        "possible causes: many clients, slow clients, many SSIDs, neighbor networks".to_string(),
    );
    report.find(
        RADIO_BUSY,
        severity,
        format!("{} {radio}: the channel is almost full", device.name),
        evidence,
        &format!("Later intervals on this channel with a median below {limit}% disprove this."),
    );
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

/// One client that a per-client rule reports.
struct Affected<'a> {
    mac: &'a Mac,
    /// The larger, the worse.
    badness: f64,
    /// Its key value, for its line in the finding of all.
    value: String,
    times: Vec<u64>,
    /// The finding for this client alone.
    summary: String,
    evidence: Vec<String>,
}

/// What the one finding of many clients says.
struct Group {
    rule: &'static str,
    severity: Severity,
    falsifier: String,
    summary: String,
    /// The clients with enough data to be judged, when that is a useful number.
    judged: Option<usize>,
    threshold: String,
    /// What the times are: "hour" or "sample".
    times: &'static str,
    notes: Vec<String>,
}

/// One finding for each client, or one for all when they are too many to read.
fn per_client(report: &mut Report, group: Group, mut affected: Vec<Affected>) {
    let count = affected.len();
    if count <= NAMED_CLIENTS {
        for one in affected {
            report.find(
                group.rule,
                group.severity,
                one.summary,
                one.evidence,
                &group.falsifier,
            );
        }
        return;
    }
    affected.sort_by(|a, b| {
        b.badness
            .total_cmp(&a.badness)
            .then_with(|| a.mac.cmp(b.mac))
    });
    let times = || affected.iter().flat_map(|a| a.times.iter().copied());
    let mut evidence = vec![
        match group.judged {
            Some(judged) => format!("{count} of {judged} clients with enough data"),
            None => format!("{count} clients"),
        },
        group.threshold,
    ];
    evidence.extend(
        affected
            .iter()
            .take(NAMED_CLIENTS)
            .map(|a| format!("{}: {}", a.mac, a.value)),
    );
    evidence.push(format!("and {} more", count - NAMED_CLIENTS));
    evidence.push(window(
        group.times,
        times().min().into_iter().chain(times().max()),
    ));
    if group
        .judged
        .is_some_and(|judged| count.saturating_mul(2) >= judged)
    {
        evidence.push(
            "half or more of the clients: look at the AP, its place and its channel before the \
             clients"
                .to_string(),
        );
    }
    evidence.extend(group.notes);
    // The number of clients changes all the time, so it does not make a new finding.
    let key = group
        .summary
        .replacen(&format!(" {count} clients"), " clients", 1);
    let finding = Finding::new(
        group.rule,
        group.severity,
        group.summary,
        evidence,
        group.falsifier,
    );
    report
        .findings
        .extend(finding.map(|f| Finding { key, ..f }));
}

fn signal(report: &mut Report, device: &History, limit: f64) {
    let name = device.name;
    let mut best = 0;
    let mut judged = 0;
    let mut affected = Vec::new();
    let heard_by = "this is how the AP hears the client, not how the client hears the AP";
    let causes = "possible causes: distance, walls, the antenna or transmit power of the client";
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
        judged += 1;
        if middle > limit {
            continue;
        }
        let times: Vec<u64> = hours
            .iter()
            .map(|h| h.0.saturating_mul(3_600_000))
            .collect();
        affected.push(Affected {
            mac,
            badness: -middle,
            value: format!("median {middle:.1} dBm"),
            summary: format!("{name} {mac}: the signal of this client stays weak"),
            evidence: vec![
                format!(
                    "median of the hourly medians {middle:.1} dBm, {} samples in {} settled UTC \
                     hours, threshold {limit} dBm or less",
                    hours.iter().map(|h| h.2).sum::<usize>(),
                    hours.len()
                ),
                window("hour", times.iter().copied()),
                heard_by.to_string(),
                causes.to_string(),
            ],
            times,
        });
    }
    let group = Group {
        rule: SIGNAL,
        severity: Severity::Warn,
        falsifier: format!("Later hours with a median signal above {limit} dBm disprove this."),
        summary: format!(
            "{name}: the signal of {} clients stays weak",
            affected.len()
        ),
        judged: Some(judged),
        threshold: format!(
            "threshold: median of the hourly medians {limit} dBm or less, in {SIGNAL_HOURS} \
             settled UTC hours or more"
        ),
        times: "hour",
        notes: vec![heard_by.to_string(), causes.to_string()],
    };
    per_client(report, group, affected);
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
    let mut judged = 0;
    let mut no_idle = 0;
    let mut affected = Vec::new();
    let idle_note = "the last frame of an idle client is often a management or power-save frame \
                     at the lowest rate";
    let causes = "possible causes: weak signal, interference, an old client";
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
            judged += 1;
            continue;
        }
        let Some(idle) = inactive(&points) else {
            no_idle += 1;
            continue;
        };
        judged += 1;
        if idle >= IDLE_MS {
            continue;
        }
        let share = format!("{low} of {total} samples");
        affected.push(Affected {
            mac,
            badness: float(low as u64) / float(total as u64),
            value: format!("{share} at {LOW_KBPS} kbit/s or less"),
            times: points.iter().map(|p| p.at_ms).collect(),
            summary: format!("{name} {mac}: the rate from this client stays low"),
            evidence: vec![
                format!("{share} are at {LOW_KBPS} kbit/s or less, threshold {LOW_SHARE_PERCENT}%"),
                format!("median inactive time {:.1} s", idle / 1000.0),
                window("sample", points.iter().map(|p| p.at_ms)),
                idle_note.to_string(),
                causes.to_string(),
            ],
        });
    }
    if no_idle > 0 {
        report.unknown(
            LOW_RATE,
            format!(
                "{name}: for {no_idle} clients with a low rate the inactive time is not reported"
            ),
        );
    }
    let group = Group {
        rule: LOW_RATE,
        severity: Severity::Info,
        falsifier: "Later samples with more than 20% above 6000 kbit/s disprove this.".to_string(),
        summary: format!("{name}: the rate from {} clients stays low", affected.len()),
        judged: Some(judged),
        threshold: format!(
            "threshold: {LOW_SHARE_PERCENT}% of {RATE_SAMPLES} samples or more at {LOW_KBPS} \
             kbit/s or less, median inactive time below {:.0} s",
            IDLE_MS / 1000.0
        ),
        times: "sample",
        notes: vec![idle_note.to_string(), causes.to_string()],
    };
    per_client(report, group, affected);
    if best < RATE_SAMPLES {
        report.unknown(
            LOW_RATE,
            format!("{name}: {best} rate samples for the best client, {RATE_SAMPLES} are needed"),
        );
    }
}

fn client_retry(report: &mut Report, device: &History, limit: f64) {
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
    let mut judged = 0;
    let mut affected = Vec::new();
    let mut all_sums = Vec::new();
    let causes = "possible causes: weak signal, interference, power save of the client, or how \
                  the driver counts";
    for (mac, deltas) in clients {
        if deltas.len() < CLIENT_INTERVALS {
            continue;
        }
        let sums: Vec<Sum> = deltas.iter().map(|d| Sum::of([*d])).collect();
        let Some(middle) = median(sums.iter().filter_map(|s| s.index())) else {
            continue;
        };
        judged += 1;
        if middle < limit {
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
                 threshold {limit:.1}%",
                deltas.len()
            ),
            window("sample", deltas.iter().map(|d| d.at_ms)),
            format!("median signal {signal}, median inactive time {idle}"),
        ];
        evidence.extend(retry_notes(&sums));
        evidence.push(causes.to_string());
        all_sums.extend(sums);
        affected.push(Affected {
            mac,
            badness: middle,
            value: format!("median retry index {middle:.1}%"),
            times: deltas.iter().map(|d| d.at_ms).collect(),
            summary: format!("{name} {mac}: many transmissions to this client are retried"),
            evidence,
        });
    }
    let mut notes = retry_notes(&all_sums);
    notes.push(causes.to_string());
    let group = Group {
        rule: CLIENT_RETRY,
        severity: Severity::Info,
        falsifier: format!("Later intervals with a median index below {limit}% disprove this."),
        summary: format!(
            "{name}: many transmissions to {} clients are retried",
            affected.len()
        ),
        judged: Some(judged),
        threshold: format!(
            "threshold: median retry index {limit:.1}% or more in \
             {CLIENT_INTERVALS} intervals or more with {CLIENT_PACKETS} packets"
        ),
        times: "sample",
        notes,
    };
    per_client(report, group, affected);
}

/// The device of each BSSID of a radio that `keep` accepts. `None` when two devices report the
/// same one.
pub(crate) fn bssids(
    tracks: &[Track],
    keep: impl Fn(&Radio) -> bool,
) -> BTreeMap<Mac, Option<usize>> {
    let mut owners: BTreeMap<Mac, Option<usize>> = BTreeMap::new();
    for (index, track) in tracks.iter().enumerate() {
        for shot in &track.shots {
            let ifaces = radios(shot.device).unwrap_or_default();
            for ifname in ifaces
                .into_iter()
                .filter(|r| keep(r))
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
pub(crate) fn ssids(shot: &Shot) -> BTreeMap<IfName, String> {
    radios(shot.device)
        .unwrap_or_default()
        .into_iter()
        .flat_map(|r| r.ifaces)
        .filter_map(|i| Some((i.ifname?, i.ssid?)))
        .collect()
}

/// The hearing map of one SSID by client. A map can spell one MAC in upper and lower case.
pub(crate) type ByClient<'a> = BTreeMap<Mac, Vec<&'a serde_json::Map<String, Value>>>;

pub(crate) fn by_mac<'a>(map: &'a serde_json::Map<String, Value>, ssid: &str) -> ByClient<'a> {
    let mut clients = ByClient::new();
    for (mac, aps) in map
        .get(ssid)
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        if let (Ok(mac), Some(aps)) = (Mac::parse(mac), aps.as_object()) {
            clients.entry(mac).or_default().push(aps);
        }
    }
    clients
}

/// The strongest signal at which each other device heard this client on the SSID that it uses.
/// The client cannot roam to another SSID, and another SSID is often another band.
pub(crate) fn heard(
    map: &ByClient,
    client: &Mac,
    own: usize,
    owners: &BTreeMap<Mac, Option<usize>>,
) -> BTreeMap<usize, i64> {
    let mut best: BTreeMap<usize, i64> = BTreeMap::new();
    let entries = map
        .get(client)
        .into_iter()
        .flatten()
        .flat_map(|aps| aps.iter());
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

fn alternate(report: &mut Report, devices: &[(usize, History)], tracks: &[Track], limit: f64) {
    let owners = bssids(tracks, |_| true);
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
        let mut indexed: BTreeMap<(usize, &str), ByClient> = BTreeMap::new();
        let mut seen: BTreeMap<(&Mac, usize), Pairs> = BTreeMap::new();
        for (read, point) in &device.points {
            let (Some(Some(map)), Some(own)) = (maps.get(*read), point.signal_dbm) else {
                continue;
            };
            let Some(ssid) = names.get(*read).and_then(|n| n.get(&point.ifname)) else {
                continue;
            };
            if level(own) > limit {
                continue;
            }
            let by_client = indexed
                .entry((*read, ssid.as_str()))
                .or_insert_with(|| by_mac(map, ssid));
            for (other, signal) in heard(by_client, &point.mac, *index, &owners) {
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
        alternate_findings(report, name, tracks, best, limit);
    }
}

/// For each client the other AP with the largest median difference, and the signal pairs.
fn alternate_findings(
    report: &mut Report,
    name: &str,
    tracks: &[Track],
    best: BTreeMap<&Mac, (f64, usize, Pairs)>,
    limit: f64,
) {
    let threshold = format!(
        "threshold: {limit} dBm or less here, {BETTER_DB} dB or more better there, \
         {ALTERNATE_READS} reads"
    );
    let old_note = "the hearing map can hold old values, and shows how APs hear the client, not \
                    the reverse";
    let causes = "possible causes: the client keeps its AP, or the client moved";
    let mut affected = Vec::new();
    for (mac, (difference, other, pairs)) in best {
        let Some(other) = tracks.get(other).map(|t| t.name) else {
            continue;
        };
        let own = median(pairs.iter().map(|p| level(p.1)));
        let there = median(pairs.iter().map(|p| level(p.2)));
        let (Some(own), Some(there)) = (own, there) else {
            continue;
        };
        affected.push(Affected {
            mac,
            badness: difference,
            value: format!("{other} hears it {difference:.1} dB better"),
            times: pairs.iter().map(|p| p.0).collect(),
            summary: format!("{name} {mac}: {other} hears this client better"),
            evidence: vec![
                format!(
                    "median signal at {name} {own:.1} dBm, at {other} {there:.1} dBm, in {} reads",
                    pairs.len()
                ),
                threshold.clone(),
                window("sample", pairs.iter().map(|p| p.0)),
                old_note.to_string(),
                causes.to_string(),
            ],
        });
    }
    let group = Group {
        rule: ALTERNATE,
        severity: Severity::Info,
        falsifier: "Later reads in which the other AP does not hear the client 6 dB better \
                    disprove this."
            .to_string(),
        summary: format!("{name}: other APs hear {} clients better", affected.len()),
        judged: None,
        threshold,
        times: "sample",
        notes: vec![old_note.to_string(), causes.to_string()],
    };
    per_client(report, group, affected);
}

pub(super) fn run(report: &mut Report, tracks: &[Track], limits: &Thresholds) {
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
        ap_retry(report, &device, limits.ap_retry_pct);
        radio_retry(report, &device, limits.radio_retry_pct);
        air(report, &device, track, limits);
        silent(report, &device, track);
        signal(report, &device, limits.client_signal_dbm);
        low_rate(report, &device);
        client_retry(report, &device, limits.client_tx_retry_pct);
        devices.push((index, device));
    }
    alternate(report, &devices, tracks, limits.client_signal_dbm);
}
