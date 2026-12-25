//! Our own rules over values over time: an uneven load of clients, a wide channel in crowded
//! air, and low memory or storage.

use std::collections::BTreeSet;

use serde_json::Value;

use super::capacity::{air_line, measured};
use super::clients::{AIR_INTERVALS, air_groups};
use super::neighbors::own_bssid_unknown;
use super::{Node, Report, Severity, window};
use crate::neighbors::{
    HEARD_DBM, Hearing, MAX_SCAN_AGE_MS, Neighbor, hearing, meets, neighbor, own_bssids, scan,
    transmitters,
};
use crate::propose::span;
use crate::radio::{Air, Band, Radio, reply};
use crate::record::Snapshot;
use crate::registry::Source;
use crate::series::{Airtime, Shot, Track, client_counts, median, percent};
use crate::thresholds::Thresholds;
use crate::types::{IfName, Mac, utc};

pub(super) const UNEVEN: &str = "capacity.client_load_uneven";
pub(super) const WIDE: &str = "capacity.wide_channel_in_crowded_air";
pub(super) const MEMORY: &str = "ap_health.memory_or_storage_low";

/// A radio with a median busy time below this has room for more clients.
const FREE_PERCENT: f64 = 40.0;
/// Fewer clients do not fill a channel by their number.
const MANY_CLIENTS: f64 = 10.0;
/// So many times the clients of the free radio is uneven.
const CLIENT_RATIO: f64 = 3.0;
/// One transmitter less can be chance.
const FEWER: usize = 2;

/// Below this share of the total, a part is low.
const LOW_PERCENT: u64 = 10;
/// Below this share, the storage is almost full.
const FULL_PERCENT: u64 = 5;
/// Memory use grows for some time after a start.
const SETTLE_S: u64 = 3600;
/// Six hours at one read each 15 minutes, and a span that a daily task does not fill.
const TREND_READS: usize = 24;
const TREND_MS: u64 = 6 * 3_600_000;
/// A smaller fall is the normal change of a cache.
const FALL_PERCENT: f64 = 5.0;
/// A later end than this is too far to read from one day of data.
const DAYS_LEFT: f64 = 14.0;

/// What one radio did on its present channel.
struct Load {
    busy: f64,
    intervals: usize,
    /// `None` when too few reads have a client list.
    clients: Option<f64>,
}

/// `None` when the air time of the present channel is measured in too few intervals.
fn load(track: &Track, radio: &Radio) -> Option<Load> {
    let now = &radio.operating;
    let samples = air_groups(track).remove(&radio.name)?;
    let newest = samples.last()?;
    let present = newest.width == now.width
        && now
            .spans
            .iter()
            .any(|(low, high)| (*low..*high).contains(&newest.frequency));
    if !present || samples.len() < AIR_INTERVALS {
        return None;
    }
    let ends: BTreeSet<u64> = samples.iter().map(|s| s.at_ms).collect();
    let counts: Vec<f64> = track
        .shots
        .iter()
        .filter(|shot| ends.contains(&shot.at_ms))
        .filter_map(|shot| {
            let all = client_counts(shot.device);
            let (_, count) = all.into_iter().find(|(name, _)| *name == radio.name)?;
            Some(f64::from(count))
        })
        .collect();
    Some(Load {
        busy: median(samples.iter().filter_map(Airtime::busy_percent))?,
        intervals: samples.len(),
        clients: median(counts.iter().copied()).filter(|_| counts.len() >= AIR_INTERVALS),
    })
}

fn ssids(radio: &Radio) -> BTreeSet<&str> {
    radio
        .ifaces
        .iter()
        .filter(|i| i.mode == "ap" && i.air == Air::On)
        .filter_map(|i| i.ssid.as_deref())
        .collect()
}

fn numbers(at: &str, load: &Load, clients: f64) -> String {
    format!(
        "{at}: median busy {:.1}% of {} intervals, median clients {clients:.1}",
        load.busy, load.intervals
    )
}

fn uneven(report: &mut Report, nodes: &[Node], tracks: &[Track], recent: &[Snapshot], limit: f64) {
    let mut radios: Vec<(usize, &Node, &Radio, Load)> = Vec::new();
    // The tracks have the order of the devices.
    for (index, (node, track)) in nodes.iter().zip(tracks).enumerate() {
        for radio in node.active().filter(|r| r.on_air()) {
            radios.extend(load(track, radio).map(|l| (index, node, radio, l)));
        }
    }
    radios.sort_by(|a, b| (a.1.name(), a.0, &a.2.name).cmp(&(b.1.name(), b.0, &b.2.name)));
    let mut unknown = BTreeSet::new();
    for (index, node, radio, full) in &radios {
        if full.busy < limit {
            continue;
        }
        let at = format!("{} {}", node.name(), radio.name);
        let short = |at: &str| {
            format!("{at}: the client list is read in fewer than {AIR_INTERVALS} of these reads")
        };
        let mut free = Vec::new();
        for (other_index, other_node, other, spare) in &radios {
            if index == other_index
                || radio.operating.band != other.operating.band
                || ssids(radio).is_disjoint(&ssids(other))
                || spare.busy >= FREE_PERCENT
            {
                continue;
            }
            let heard = match hearing(recent, (node.device, radio), (other_node.device, other)) {
                Hearing::Apart => continue,
                Hearing::Heard(level) => format!("one hears the other at {level} dBm"),
                Hearing::Unknown => "how well they hear each other is not known".to_string(),
            };
            let Some(mine) = full.clients else {
                unknown.insert(short(&at));
                continue;
            };
            if mine < MANY_CLIENTS {
                continue;
            }
            let other_at = format!("{} {}", other_node.name(), other.name);
            let Some(theirs) = spare.clients else {
                unknown.insert(short(&other_at));
                continue;
            };
            if mine >= CLIENT_RATIO * theirs.max(1.0) {
                free.push(format!("{}; {heard}", numbers(&other_at, spare, theirs)));
            }
        }
        let Some(mine) = full.clients.filter(|_| !free.is_empty()) else {
            continue;
        };
        let mut evidence = vec![numbers(&at, full, mine)];
        evidence.extend(free);
        evidence.push(format!(
            "thresholds, not calibrated: full is busy {limit}% or more with \
             {MANY_CLIENTS:.0} clients or more, free is busy below {FREE_PERCENT:.0}%, and \
             the full one has {CLIENT_RATIO:.0} times its clients or more"
        ));
        evidence.push(
            "possible causes: clients prefer the first AP that they found, transmit power, the \
             place of the APs"
                .to_string(),
        );
        evidence.push("a client selects its AP, so a change is a person's choice".to_string());
        report.find(
            UNEVEN,
            Severity::Info,
            format!("{at}: this radio is full and another AP has room"),
            evidence,
            &format!("Later intervals in which this radio is busy below {limit}% or has a like number of \
             clients as the other disprove this."),
        );
    }
    for reason in unknown {
        report.unknown(UNEVEN, reason);
    }
}

/// Width, and low and high edge in MHz.
type Block = (u64, (u64, u64));

/// Each narrower block with the primary 20 MHz channel, widest first.
fn narrower(radio: &Radio, width: u64) -> Result<Vec<Block>, String> {
    let now = &radio.operating;
    let (widths, band): (&[u64], Band) = match now.band {
        // On 2.4 GHz only the primary channel is used.
        Some(Band::G2) => (&[20], Band::G2),
        Some(Band::G5) if width <= 160 => (&[80, 40, 20], Band::G5),
        _ => {
            return Err(format!(
                "the blocks of this {width} MHz channel are not computed"
            ));
        }
    };
    let [present] = now.spans.as_slice() else {
        return Err("it uses two blocks, so the narrower ones are not computed".to_string());
    };
    let channel = now
        .channel
        .and_then(|c| u16::try_from(c).ok())
        .filter(|c| *c <= 177)
        .ok_or("the primary channel is not known")?;
    widths
        .iter()
        .filter(|w| **w < width)
        .map(|w| {
            span(band, channel, *w)
                .filter(|(low, high)| *low >= present.0 && *high <= present.1)
                .map(|block| (*w, block))
                .ok_or_else(|| {
                    "the primary channel does not fit the occupied frequencies".to_string()
                })
        })
        .collect()
}

fn wide(report: &mut Report, nodes: &[Node], tracks: &[Track], recent: &[Snapshot], limit: f64) {
    let Some(newest) = recent.last() else {
        return;
    };
    let own = own_bssids(recent);
    for (node, track) in nodes.iter().zip(tracks) {
        // The other device sets the channel of an uplink radio, and a scan breaks the link.
        for radio in node.active().filter(|r| r.on_air() && !r.follows_another()) {
            let Some(width) = radio.operating.width.filter(|w| *w >= 40) else {
                continue;
            };
            let Some(air) =
                measured(Some(track), radio).filter(|m| !m.upper_bound && m.median >= limit)
            else {
                continue;
            };
            let at = format!("{} {}", node.name(), radio.name);
            let blocks = match narrower(radio, width) {
                Ok(blocks) => blocks,
                Err(why) => {
                    report.unknown(WIDE, format!("{at}: {why}"));
                    continue;
                }
            };
            let names: Vec<IfName> = radio
                .ifaces
                .iter()
                .filter_map(|i| i.ifname.clone())
                .collect();
            let Some((scanned_ms, rows)) = scan(recent, node.device, &names)
                .filter(|(at, _)| newest.taken_ms.saturating_sub(*at) <= MAX_SCAN_AGE_MS)
            else {
                report.unknown(
                    WIDE,
                    format!("{at}: no scan of the last 24 hours at this place"),
                );
                continue;
            };
            let heard: Vec<(Mac, Neighbor)> = rows.iter().filter_map(neighbor).collect();
            if rows.is_empty() || heard.len() != rows.len() {
                let why = if rows.is_empty() {
                    "the scan shows no network"
                } else {
                    "a row of the scan cannot be read"
                };
                report.unknown(WIDE, format!("{at}: {why}"));
                continue;
            }
            let mut others = transmitters(heard.into_iter().filter(|(mac, _)| !own.contains(mac)));
            others.retain(|t| t.signal >= HEARD_DBM);
            let within = |spans: &[(u64, u64)]| {
                others
                    .iter()
                    .filter(|t| spans.iter().any(|s| meets(*s, t.span)))
                    .collect::<Vec<_>>()
            };
            let present = within(&radio.operating.spans);
            let Some(loudest) = present.iter().map(|t| t.signal).max() else {
                continue;
            };
            let Some((block_width, (low, high), count)) =
                blocks.into_iter().find_map(|(w, block)| {
                    let count = within(&[block]).len();
                    let fewer = present.len().saturating_sub(count) >= FEWER;
                    (fewer && count.saturating_mul(2) <= present.len()).then_some((w, block, count))
                })
            else {
                continue;
            };
            let spans: Vec<String> = radio
                .operating
                .spans
                .iter()
                .map(|(low, high)| format!("{low}-{high}"))
                .collect();
            let mut evidence = vec![
                format!(
                    "present: {width} MHz wide ({} MHz), {} transmitters of others at {HEARD_DBM} \
                     dBm or more, the strongest at {loudest} dBm",
                    spans.join(" and "),
                    present.len()
                ),
                format!(
                    "the {block_width} MHz block {low}-{high} MHz with the primary channel: \
                     {count} of these transmitters"
                ),
                air_line(node.name(), radio, &air),
                format!("scan of {}", utc(scanned_ms)),
                "a narrower channel has a lower top speed".to_string(),
            ];
            if own_bssid_unknown(nodes) {
                evidence.push(
                    "the BSSID of an own AP interface is not known, so one of these transmitters \
                     can be ours"
                        .to_string(),
                );
            }
            report.find(
                WIDE,
                Severity::Info,
                format!("{at}: a narrower channel meets fewer networks of others"),
                evidence,
                "A new scan in which the narrower block has more than half of the transmitters \
                 of the present channel disproves this.",
            );
        }
    }
}

/// The rules that judge radios.
pub(super) fn radio_rules(
    report: &mut Report,
    nodes: &[Node],
    tracks: &[Track],
    recent: &[Snapshot],
    limits: &Thresholds,
) {
    uneven(report, nodes, tracks, recent, limits.radio_busy_pct);
    wide(report, nodes, tracks, recent, limits.airtime_not_self_pct);
}

/// The free and total size of one part of `system.info`. `None` when the total is 0.
fn part(shot: &Shot, group: &str, free: &str) -> Option<(u64, u64)> {
    let body = reply(shot.device, &Source::SystemInfo).ok()?.get(group)?;
    let number = |name: &str| body.get(name).and_then(Value::as_u64);
    Some((number(free)?, number("total")?)).filter(|(_, total)| *total > 0)
}

fn below(free: u64, total: u64, limit: u64) -> bool {
    u128::from(free) * 100 < u128::from(total) * u128::from(limit)
}

fn share(free: u64, total: u64) -> String {
    percent(free, total).map_or_else(|| "?".to_string(), |p| format!("{p:.1}"))
}

fn kib(bytes: u64) -> f64 {
    f64::from(u32::try_from(bytes / 1024).unwrap_or(u32::MAX))
}

/// The evidence when the available memory falls fast. `Err` when there are too few reads.
fn falling(track: &Track, total: u64) -> Result<Vec<String>, String> {
    let timed = Track {
        name: track.name,
        shots: track
            .shots
            .iter()
            .filter(|s| s.uptime_s.is_some())
            .copied()
            .collect(),
    };
    let restart = timed.intervals().filter(|i| i.rebooted).last();
    let since = restart.map_or(0, |i| i.to.at_ms);
    let reads: Vec<(u64, u64)> = timed
        .shots
        .iter()
        .filter(|s| s.at_ms >= since && s.uptime_s.is_some_and(|up| up >= SETTLE_S))
        .filter_map(|s| Some((s.at_ms, part(s, "memory", "available")?.0)))
        .collect();
    let first = reads.first().map_or(0, |r| r.0);
    let ms = reads.last().map_or(0, |r| r.0.saturating_sub(first));
    if reads.len() < TREND_READS || ms < TREND_MS {
        return Err(format!(
            "{} reads over {} minutes since the last restart and its first hour, {TREND_READS} \
             reads over {} minutes are needed",
            reads.len(),
            ms / 60_000,
            TREND_MS / 60_000
        ));
    }
    let quarter = reads.len() / 4;
    let middle = |part: Option<&[(u64, u64)]>| {
        let part = part.unwrap_or_default();
        let seconds =
            |at: u64| f64::from(u32::try_from(at.saturating_sub(first) / 1000).unwrap_or(u32::MAX));
        Some((
            median(part.iter().map(|r| seconds(r.0)))?,
            median(part.iter().map(|r| kib(r.1)))?,
        ))
    };
    let (Some(early), Some(late)) = (
        middle(reads.get(..quarter)),
        middle(reads.get(reads.len() - quarter..)),
    ) else {
        return Ok(Vec::new());
    };
    let (seconds, fall) = (late.0 - early.0, early.1 - late.1);
    if seconds <= 0.0 || fall * 100.0 < kib(total) * FALL_PERCENT {
        return Ok(Vec::new());
    }
    let daily = fall * 86_400.0 / seconds;
    let days = late.1 / daily;
    if days >= DAYS_LEFT {
        return Ok(Vec::new());
    }
    Ok(vec![
        format!(
            "available memory falls: median {:.0} KiB in the first quarter and {:.0} KiB in the \
             last quarter of {} reads since the last restart",
            early.1,
            late.1,
            reads.len()
        ),
        format!(
            "{daily:.0} KiB less each day, so none is left in {days:.1} days; thresholds: a fall \
             of {FALL_PERCENT:.0}% of the total and less than {DAYS_LEFT:.0} days"
        ),
        window("trend read", reads.iter().map(|r| r.0)),
        "a leak, a new service or a cache that grows can each cause this".to_string(),
    ])
}

fn low(report: &mut Report, track: &Track, newest: &Shot) {
    let name = track.name;
    let mut severity = None;
    let mut evidence = Vec::new();
    let mut missing = Vec::new();
    match part(newest, "memory", "available") {
        Some((free, total)) => {
            if below(free, total, LOW_PERCENT) {
                severity = severity.max(Some(Severity::Warn));
                evidence.push(format!(
                    "memory: {free} of {total} bytes available ({}%), threshold below \
                     {LOW_PERCENT}%",
                    share(free, total)
                ));
            }
            match falling(track, total) {
                Ok(lines) if lines.is_empty() => {}
                Ok(lines) => {
                    severity = severity.max(Some(Severity::Info));
                    evidence.extend(lines);
                }
                Err(why) => report.unknown(MEMORY, format!("{name}: memory trend: {why}")),
            }
        }
        None => missing.push("memory"),
    }
    match part(newest, "root", "avail") {
        Some((free, total)) if below(free, total, LOW_PERCENT) => {
            let level = if below(free, total, FULL_PERCENT) {
                Severity::Warn
            } else {
                Severity::Info
            };
            severity = severity.max(Some(level));
            evidence.push(format!(
                "root: {free} of {total} KiB available ({}%), thresholds below {LOW_PERCENT}% to \
                 note and {FULL_PERCENT}% to warn",
                share(free, total)
            ));
            evidence.push(
                "when it is full, the config cannot be saved and packages cannot be installed"
                    .to_string(),
            );
            let number = |key: &str| {
                reply(newest.device, &Source::SystemInfo)
                    .ok()
                    .and_then(|v| v.get("root")?.get(key)?.as_u64())
            };
            if free == 0 && number("free") == Some(0) && number("used") == Some(total) {
                evidence.push("or the device has no writable storage".to_string());
            }
        }
        Some(_) => {}
        None => missing.push("root"),
    }
    match part(newest, "tmp", "avail") {
        Some((free, total)) if below(free, total, LOW_PERCENT) => {
            severity = severity.max(Some(Severity::Warn));
            evidence.push(format!(
                "tmp: {free} of {total} KiB available ({}%), threshold below {LOW_PERCENT}%; it \
                 uses memory",
                share(free, total)
            ));
        }
        Some(_) => {}
        None => missing.push("tmp"),
    }
    if !missing.is_empty() {
        report.unknown(
            MEMORY,
            format!(
                "{name}: not reported, or a total of 0: {}",
                missing.join(", ")
            ),
        );
    }
    if let Some(severity) = severity {
        evidence.push(window("newest read", [newest.at_ms]));
        report.find(
            MEMORY,
            severity,
            format!("{name}: memory or storage is low, or memory falls"),
            evidence,
            "Later reads with each named part above its threshold and no further fall of the \
             available memory disprove this.",
        );
    }
}

pub(super) fn memory(report: &mut Report, tracks: &[Track]) {
    if tracks.is_empty() {
        report.unknown(MEMORY, "no snapshot is recorded".to_string());
    }
    for track in tracks {
        match track.shots.last() {
            Some(newest) => low(report, track, newest),
            None => report.unknown(MEMORY, format!("{}: no good read is recorded", track.name)),
        }
    }
}
