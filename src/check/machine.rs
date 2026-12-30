//! Rules 29 to 33 and 35: ports, load, temperature, restarts and wireless uplinks over time.

use std::collections::BTreeMap;

use serde_json::Value;

use super::health::link_speed;
use super::{Report, Severity, window};
use crate::ports::switch_ports;
use crate::radio::{self, Missing, reply};
use crate::registry::{NetPort, ProcFile, Source};
use crate::series::{self, Interval, Shot, Track};
use crate::thresholds::Thresholds;
use crate::types::{IfName, Mac, utc};

pub(super) const SPEED: &str = "ap_health.port_speed_renegotiated";
pub(super) const PORT_ERRORS: &str = "ap_health.port_errors_or_flaps_climbing";
pub(super) const CPU: &str = "ap_health.cpu_elevated_above_baseline";
pub(super) const HEAT: &str = "ap_health.device_temperature_elevated";
pub(super) const REBOOT: &str = "ap_health.device_reboot_observed";
pub(super) const MESH: &str = "ap_health.mesh_backhaul_degraded";
const RULES: [&str; 6] = [SPEED, PORT_ERRORS, CPU, HEAT, REBOOT, MESH];

/// A change of speed needs a read before and a read after.
const SPEED_READS: usize = 2;
/// Errors in this many intervals are not one event, such as a cable that was plugged in.
const ERROR_INTERVALS: usize = 2;
/// This many errors are too many also in one interval.
const ERROR_SUM: u64 = 10;
/// Fewer errors than this share of the packets are normal on the link to the switch chip: two
/// healthy devices had 0.001% to 0.003%. Assumed.
const INTERNAL_PERCENT: f64 = 0.01;
/// A full receive buffer in fewer cases than this share of the received packets is normal. In
/// most windows of 25 hours, one ath79 device had 0.002% or less, and at a bad time 0.02%. Assumed.
const OVERFLOW_PERCENT: f64 = 0.01;
/// `BR_STATE_BLOCKING` of the kernel.
const BLOCKED: u8 = 4;
/// A new link is blocked for 30 seconds or less.
const BLOCKED_READS: usize = 2;
/// Down and up count separately, so this is two losses of the link.
const LINK_CHANGES: u64 = 4;
/// The limits of errors and link changes are for one day. An interval of this length has more of
/// them, when it is also `GAP_FACTOR` times longer than usual: nothing was recorded in it.
const GAP_MS: u64 = 12 * 60 * 60 * 1000;
const GAP_FACTOR: u64 = 4;
/// The newest samples that are compared with the earlier ones: 45 minutes, so that one short
/// burst does not move their median.
const RECENT: usize = 3;
/// `RECENT` samples and at least 9 earlier ones, so that the baseline is three times as long.
const BASELINE_SAMPLES: usize = 12;
/// Close to that limit, so worth a look.
const CPU_WARM: f64 = 75.0;
/// A rise by this much is more than the daily change of a room.
const HEAT_RISE: f64 = 15.0;
/// Two restarts in the window are not one planned upgrade.
const REPEATED_REBOOTS: usize = 2;
/// How many restarts the evidence lists.
const LISTED_REBOOTS: usize = 5;
/// 90 minutes of reads, so that one moment of fading does not decide.
const MESH_SAMPLES: usize = 6;
/// A wireless uplink that ends this often in `LINK_WINDOW_MS` is not one restart or one new
/// channel.
const LINK_LOSSES: usize = 3;
const LINK_WINDOW_MS: u64 = 86_400_000;
/// How many losses the evidence lists.
const LISTED_LOSSES: usize = 5;
/// Rounding of the differences of two decimals must not move a boundary.
const EPSILON: f64 = 1e-9;

pub(super) fn run(report: &mut Report, tracks: &[Track], limits: &Thresholds) {
    if tracks.is_empty() {
        for rule in RULES {
            report.unknown(rule, "no snapshot is recorded".to_string());
        }
    }
    for track in tracks {
        if track.shots.is_empty() {
            for rule in RULES {
                report.unknown(rule, format!("{}: no good read is recorded", track.name));
            }
            continue;
        }
        port_speed(report, track);
        port_errors(report, track);
        blocked_ports(report, track);
        cpu(report, track, limits.cpu_baseline_delta_pct);
        temperature(report, track, limits.device_temp_warn_c);
        reboot(report, track);
        mesh(report, track, limits.mesh_min_snr_db);
    }
}

fn reads(times: &[u64]) -> String {
    window("read", times.iter().copied())
}

fn span(intervals: &[Interval]) -> String {
    let start = intervals.first().map(|i| i.from.at_ms);
    let end = intervals.last().map(|i| i.to.at_ms);
    window("interval", start.into_iter().chain(end))
}

/// Why a source could not be read, from the newest read that says so.
fn why(shots: &[Shot], source: &Source) -> Option<String> {
    shots
        .iter()
        .rev()
        .find_map(|shot| match reply(shot.device, source) {
            Err(Missing::Unknown(why)) => Some(why),
            Err(Missing::Absent) => Some(format!("{} is absent", source.name())),
            Ok(_) => None,
        })
}

/// Speed in Mbit/s of each port with a link. `None` when the speed is not reported.
fn linked(shot: &Shot) -> Vec<(String, Option<u64>)> {
    let wired = series::wired_ports(shot.device)
        .into_iter()
        .filter(|(_, body)| body.get("carrier").and_then(Value::as_bool) == Some(true))
        .map(|(port, body)| {
            let speed = body.get("speed").and_then(Value::as_str);
            (port.to_string(), speed.and_then(link_speed))
        });
    let switched = switch_ports(shot.device)
        .unwrap_or_default()
        .into_iter()
        .filter(|(_, row)| row.get("link").and_then(Value::as_bool) == Some(true))
        .map(|(port, row)| {
            let speed = row.get("speed").and_then(Value::as_u64);
            (format!("switch port {port}"), speed.filter(|s| *s > 0))
        });
    wired.chain(switched).collect()
}

fn port_speed(report: &mut Report, track: &Track) {
    let name = track.name;
    let status = Source::DeviceStatus;
    let good = track
        .shots
        .iter()
        .filter(|s| reply(s.device, &status).is_ok())
        .count();
    if good < SPEED_READS {
        let mut reason = format!("{name}: {good} usable reads, {SPEED_READS} are needed");
        if let Some(why) = why(&track.shots, &status) {
            reason = format!("{reason}: {why}");
        }
        report.unknown(SPEED, reason);
        return;
    }
    let switch: Vec<_> = track.shots.iter().map(|s| switch_ports(s.device)).collect();
    if switch.iter().filter(|r| r.is_ok()).count() < SPEED_READS
        && let Some(Missing::Unknown(why)) = switch
            .into_iter()
            .rev()
            .filter_map(Result::err)
            .find(|e| *e != Missing::Absent)
    {
        report.unknown(SPEED, format!("{name}: {why}"));
    }

    let mut ports: BTreeMap<String, Vec<(u64, u64)>> = BTreeMap::new();
    for shot in &track.shots {
        for (port, speed) in linked(shot) {
            let seen = ports.entry(port).or_default();
            if let Some(speed) = speed {
                seen.push((shot.at_ms, speed));
            }
        }
    }
    for (port, seen) in ports {
        if seen.len() < SPEED_READS {
            report.unknown(
                SPEED,
                format!(
                    "{name} {port}: {} reads with a link speed, {SPEED_READS} are needed",
                    seen.len()
                ),
            );
            continue;
        }
        let latest = seen.windows(2).rev().find_map(|pair| match pair {
            [old, new] if old.1 != new.1 => Some((*old, *new)),
            _ => None,
        });
        let Some(((old_ms, old), (new_ms, new))) = latest.filter(|(old, new)| new.1 < old.1) else {
            continue;
        };
        let times: Vec<u64> = seen.iter().map(|(at, _)| *at).collect();
        report.find(
            SPEED,
            Severity::Info,
            format!("{name} {port}: the link speed went down"),
            vec![
                format!(
                    "{old} Mbit/s at {}, {new} Mbit/s at {}",
                    utc(old_ms),
                    utc(new_ms)
                ),
                format!("{} reads with a link speed", seen.len()),
                reads(&times),
                "threshold: the latest change of speed is downward".to_string(),
                "another or a power-saving peer gives the same result as a bad cable or connector"
                    .to_string(),
            ],
            &format!(
                "A later read of this port at {old} Mbit/s or more disproves a lasting fault."
            ),
        );
    }
}

/// One counter of a port over the window.
#[derive(Default)]
struct Tally<'a> {
    /// Intervals in which the counter was read.
    read: usize,
    increases: usize,
    sum: u64,
    largest: Option<(u64, Interval<'a>)>,
}

impl<'a> Tally<'a> {
    fn add(&mut self, value: Option<u64>, interval: Interval<'a>) {
        let Some(value) = value else {
            return;
        };
        self.read += 1;
        if value == 0 {
            return;
        }
        self.increases += 1;
        self.sum = self.sum.saturating_add(value);
        if self.largest.is_none_or(|(most, _)| value > most) {
            self.largest = Some((value, interval));
        }
    }

    fn line(&self, what: &str, threshold: &str) -> String {
        let largest = self.largest.map_or_else(String::new, |(most, i)| {
            format!(
                ", the most ({most}) from {} to {}",
                utc(i.from.at_ms),
                utc(i.to.at_ms)
            )
        });
        format!(
            "{} {what} in {} of {} intervals{largest}; threshold: {threshold}",
            self.sum, self.increases, self.read
        )
    }
}

/// Nothing was recorded for a long time in an interval that is longer than this.
fn longest_usual(lengths: impl Iterator<Item = u64>) -> u64 {
    let mut lengths: Vec<u64> = lengths.collect();
    lengths.sort_unstable();
    let usual = lengths.get(lengths.len() / 2).copied().unwrap_or(0);
    GAP_MS.max(usual.saturating_mul(GAP_FACTOR))
}

fn too_many_errors(errors: &Tally) -> bool {
    errors.increases >= ERROR_INTERVALS || errors.sum >= ERROR_SUM
}

fn port_errors(report: &mut Report, track: &Track) {
    let name = track.name;
    let switch: Vec<_> = track.shots.iter().map(|s| switch_ports(s.device)).collect();
    if switch.iter().any(Result::is_ok) {
        report.unknown(
            PORT_ERRORS,
            format!(
                "{name}: error counters and link changes of the switch ports are not available"
            ),
        );
    } else if !switch.contains(&Err(Missing::Absent))
        && let Some(why) = why(&track.shots, &Source::SwitchPorts)
    {
        report.unknown(PORT_ERRORS, format!("{name}: {why}"));
    }

    let status = Source::DeviceStatus;
    let usable: Vec<Interval> = track
        .intervals()
        .filter(|i| {
            !i.rebooted
                && reply(i.from.device, &status).is_ok()
                && reply(i.to.device, &status).is_ok()
        })
        .collect();
    if usable.is_empty() {
        let mut reason = format!("{name}: 0 usable intervals, 1 are needed");
        if let Some(why) = why(&track.shots, &status) {
            reason = format!("{reason}: {why}");
        }
        report.unknown(PORT_ERRORS, reason);
        return;
    }
    let internal = track
        .shots
        .last()
        .map(|s| series::internal_ports(s.device))
        .unwrap_or_default();
    let mut ports: BTreeMap<String, (Tally, Tally)> = BTreeMap::new();
    let mut overflows: BTreeMap<String, (Tally, u64)> = BTreeMap::new();
    // The same as `ports`, without the gaps.
    let mut recorded: BTreeMap<String, (Tally, Tally)> = BTreeMap::new();
    let longest = longest_usual(usable.iter().map(|i| i.ms));
    let mut packets: BTreeMap<String, u64> = BTreeMap::new();
    for interval in &usable {
        for delta in series::port_deltas(interval) {
            let sum = packets.entry(delta.port.clone()).or_default();
            *sum = sum.saturating_add(delta.packets.unwrap_or(0));
            let (full, received) = overflows.entry(delta.port.clone()).or_default();
            full.add(delta.overflows, *interval);
            *received = received.saturating_add(delta.received.unwrap_or(0));
            if interval.ms <= longest {
                let (errors, changes) = recorded.entry(delta.port.clone()).or_default();
                errors.add(delta.errors, *interval);
                changes.add(delta.carrier_changes, *interval);
            }
            let (errors, changes) = ports.entry(delta.port).or_default();
            errors.add(delta.errors, *interval);
            changes.add(delta.carrier_changes, *interval);
        }
    }
    for (port, (full, received)) in overflows {
        receive_overflow(report, &format!("{name} {port}"), &full, received, &usable);
    }
    for (port, (errors, changes)) in ports {
        let at = format!("{name} {port}");
        if errors.read == 0 {
            report.unknown(
                PORT_ERRORS,
                format!("{at}: error counters are not reported"),
            );
        }
        if changes.read == 0 && NetPort::ALL.iter().any(|p| p.as_str() == port) {
            report.unknown(PORT_ERRORS, format!("{at}: link changes are not collected"));
        }
        if internal.contains(port.as_str()) {
            internal_errors(report, &at, &errors, packets.get(&port).copied(), &usable);
            continue;
        }
        let bad_errors = too_many_errors(&errors);
        let flaps = changes.sum >= LINK_CHANGES;
        if !bad_errors && !flaps {
            continue;
        }
        let mut evidence = Vec::new();
        if bad_errors {
            let threshold = format!("{ERROR_INTERVALS} intervals or {ERROR_SUM} errors");
            evidence.push(errors.line("errors", &threshold));
            evidence
                .push("a bad cable, connector, peer or driver can each cause errors".to_string());
        }
        if flaps {
            evidence.push(changes.line("link changes", &format!("{LINK_CHANGES} changes")));
            evidence.push("a client that sleeps or restarts also changes the link".to_string());
        }
        let proven = recorded
            .get(&port)
            .is_some_and(|(e, c)| too_many_errors(e) || c.sum >= LINK_CHANGES);
        if !proven {
            evidence.push(
                "most of them were in a long time without a record, so this is a note and not a \
                 warning"
                    .to_string(),
            );
        }
        evidence.push(span(&usable));
        report.find(
            PORT_ERRORS,
            if proven {
                Severity::Warn
            } else {
                Severity::Info
            },
            format!("{at}: port errors or link changes are climbing"),
            evidence,
            "Later intervals with no new errors and no link change, under the same traffic, \
             disprove a lasting fault.",
        );
    }
}

fn share_percent(part: u64, whole: u64) -> f64 {
    let float = |n: u64| f64::from(u32::try_from(n).unwrap_or(u32::MAX));
    100.0 * float(part) / float(whole.max(1))
}

/// A full receive buffer is no fault of the cable: the processor did not read it in time.
fn receive_overflow(
    report: &mut Report,
    at: &str,
    full: &Tally,
    received: u64,
    usable: &[Interval],
) {
    let share = share_percent(full.sum, received);
    if full.sum < ERROR_SUM || share < OVERFLOW_PERCENT {
        return;
    }
    report.find(
        PORT_ERRORS,
        Severity::Info,
        format!("{at}: the receive buffer was full many times"),
        vec![
            full.line(
                "overflows",
                &format!("{OVERFLOW_PERCENT}% of the received packets"),
            ),
            format!("{share:.3}% of {received} received packets; not calibrated"),
            "the device was too slow for a burst, so packets were probably lost; the cable is \
             not the cause"
                .to_string(),
            span(usable),
        ],
        "Later intervals under the same traffic with a smaller share of overflows disprove this.",
    );
}

/// The link to the switch chip has no cable, so only a large share of errors says something. The
/// cables are on the switch ports, which have their own counters.
fn internal_errors(
    report: &mut Report,
    at: &str,
    errors: &Tally,
    packets: Option<u64>,
    usable: &[Interval],
) {
    let packets = packets.unwrap_or(0);
    let share = share_percent(errors.sum, packets);
    if errors.sum < ERROR_SUM || share < INTERNAL_PERCENT {
        return;
    }
    report.find(
        PORT_ERRORS,
        Severity::Info,
        format!("{at}: errors on the internal link to the switch chip"),
        vec![
            errors.line("errors", &format!("{INTERNAL_PERCENT}% of the packets")),
            format!("{share:.3}% of {packets} packets"),
            "this link has no cable: load or the driver can cause errors here".to_string(),
            span(usable),
        ],
        "Later intervals with a smaller share of errors disprove this.",
    );
}

/// Ports that the spanning tree keeps blocked. For some seconds after each new link that is normal.
fn blocked_ports(report: &mut Report, track: &Track) {
    let name = track.name;
    let state = |shot: &Shot, port: NetPort| {
        match reply(shot.device, &Source::File(ProcFile::BridgeState(port))) {
            Ok(body) => {
                let text = body.get("data").and_then(Value::as_str);
                text.and_then(|t| t.trim().parse::<u8>().ok())
                    .filter(|state| *state <= BLOCKED)
                    .map(|state| state == BLOCKED)
                    .ok_or_else(|| "unexpected shape".to_string())
            }
            // The port is in no bridge.
            Err(Missing::Absent) => Ok(false),
            Err(Missing::Unknown(why)) => Err(why),
        }
    };
    let Some(newest) = track.shots.last() else {
        return;
    };
    let mut unknown = None;
    for port in NetPort::ALL {
        if !series::wired_ports(newest.device).contains_key(port.as_str()) {
            continue;
        }
        if let Err(why) = state(newest, port) {
            unknown = Some(why);
            continue;
        }
        let run = track.shots.iter().rev();
        let mut run: Vec<u64> = run
            .take_while(|shot| state(shot, port) == Ok(true))
            .map(|shot| shot.at_ms)
            .collect();
        if run.len() < BLOCKED_READS {
            continue;
        }
        // Oldest first.
        run.reverse();
        report.find(
            PORT_ERRORS,
            Severity::Info,
            format!("{name} {}: the spanning tree blocks this port", port.as_str()),
            vec![
                format!(
                    "blocked in the newest {} reads; threshold: {BLOCKED_READS}",
                    run.len()
                ),
                reads(&run),
                "there is a second path to the same network, such as a loop or a spare cable"
                    .to_string(),
                "this is normal for a spare path: the port carries traffic when the other path fails"
                    .to_string(),
            ],
            "A later read in which the port is not blocked disproves this.",
        );
    }
    if let Some(why) = unknown {
        report.unknown(
            PORT_ERRORS,
            format!("{name}: the spanning tree state of a port is not known: {why}"),
        );
    }
}

/// The medians of the newest `RECENT` samples and of all earlier ones.
fn baseline(samples: &[(u64, f64)]) -> Option<(f64, f64)> {
    if samples.len() < BASELINE_SAMPLES {
        return None;
    }
    let (earlier, recent) = samples.split_at_checked(samples.len().checked_sub(RECENT)?)?;
    let median = |part: &[(u64, f64)]| series::median(part.iter().map(|(_, v)| *v));
    Some((median(recent)?, median(earlier)?))
}

fn reaches(value: f64, limit: f64) -> bool {
    value >= limit - EPSILON
}

fn cpu(report: &mut Report, track: &Track, limit: f64) {
    let name = track.name;
    let intervals: Vec<Interval> = track.intervals().collect();
    let mut used = Vec::new();
    let mut samples = Vec::new();
    for interval in intervals {
        if let Some(percent) = series::cpu_percent(&interval) {
            samples.push((interval.to.at_ms, percent));
            used.push(interval);
        }
    }
    let Some((recent, earlier)) = baseline(&samples) else {
        report.unknown(
            CPU,
            format!(
                "{name}: {} usable intervals, {BASELINE_SAMPLES} are needed",
                samples.len()
            ),
        );
        return;
    };
    if !reaches(recent - earlier, limit) {
        return;
    }
    report.find(
        CPU,
        Severity::Warn,
        format!("{name}: the CPU load is above its baseline"),
        vec![
            format!("median of the newest {RECENT} intervals: {recent:.1}%"),
            format!(
                "median of the {} earlier intervals: {earlier:.1}%",
                samples.len().saturating_sub(RECENT)
            ),
            format!("{} intervals", samples.len()),
            span(&used),
            format!("threshold: a rise of {limit} points"),
            "more traffic, a new service or a stuck process can each raise the load".to_string(),
            "a rise that lasts longer than half the window becomes the baseline and hides itself"
                .to_string(),
        ],
        "Later intervals with a load near the earlier median disprove a lasting rise.",
    );
}

struct Sensor {
    radio: bool,
    reads: Vec<(u64, f64)>,
}

fn temperature(report: &mut Report, track: &Track, hot: f64) {
    let name = track.name;
    let mut sensors: BTreeMap<String, Sensor> = BTreeMap::new();
    for shot in &track.shots {
        for t in series::temperatures(shot.device) {
            let sensor = sensors.entry(t.sensor).or_insert(Sensor {
                radio: t.radio,
                reads: Vec::new(),
            });
            sensor.reads.push((shot.at_ms, t.celsius));
        }
    }
    if sensors.is_empty() {
        report.unknown(HEAT, format!("{name}: no temperature sensor is read"));
        return;
    }
    let newest_read = track.shots.last().map(|s| s.at_ms);
    let mut found = false;
    let mut short: Option<usize> = None;
    for (label, sensor) in sensors {
        let Some(&(at, newest)) = sensor.reads.last() else {
            continue;
        };
        // An old value is not the temperature now.
        if Some(at) != newest_read {
            report.unknown(HEAT, format!("{name} {label}: not read in the newest read"));
            continue;
        }
        let mut evidence = Vec::new();
        let mut severity = Severity::Info;
        if !sensor.radio && reaches(newest, CPU_WARM) {
            if reaches(newest, hot) {
                severity = Severity::Warn;
            }
            evidence.push(format!(
                "newest read: {newest:.1} C at {}; thresholds: {CPU_WARM:.0} C to look, \
                 {hot} C to warn",
                utc(at)
            ));
        }
        match baseline(&sensor.reads) {
            Some((recent, earlier)) if reaches(recent - earlier, HEAT_RISE) => {
                severity = Severity::Warn;
                evidence.push(format!(
                    "median of the newest {RECENT} reads: {recent:.1} C, of the earlier reads: \
                     {earlier:.1} C; threshold: a rise of {HEAT_RISE:.0} C"
                ));
            }
            Some(_) => {}
            None => {
                let count = sensor.reads.len();
                short = Some(short.map_or(count, |least| least.min(count)));
            }
        }
        if evidence.is_empty() {
            continue;
        }
        found = true;
        let times: Vec<u64> = sensor.reads.iter().map(|(at, _)| *at).collect();
        evidence.push(format!("{} reads of this sensor", sensor.reads.len()));
        evidence.push(reads(&times));
        evidence.push(
            "a warm room, blocked air flow, high load or a wrong sensor can each cause this"
                .to_string(),
        );
        report.find(
            HEAT,
            severity,
            format!("{name} {label}: the temperature is elevated"),
            evidence,
            "Later reads below the thresholds, or an external thermometer that does not agree, \
             disprove this.",
        );
    }
    if let Some(count) = short.filter(|_| !found) {
        report.unknown(
            HEAT,
            format!("{name}: {count} usable reads, {BASELINE_SAMPLES} are needed for the baseline"),
        );
    }
}

fn reboot(report: &mut Report, track: &Track) {
    let name = track.name;
    let intervals: Vec<Interval> = track.intervals().collect();
    if intervals.is_empty() {
        report.unknown(REBOOT, format!("{name}: 0 usable intervals, 1 are needed"));
        return;
    }
    let restarts: Vec<&Interval> = intervals.iter().filter(|i| i.rebooted).collect();
    if restarts.is_empty() {
        return;
    }
    let severity = if restarts.len() >= REPEATED_REBOOTS {
        Severity::Warn
    } else {
        Severity::Info
    };
    let skip = restarts.len().saturating_sub(LISTED_REBOOTS);
    let mut evidence = vec![format!(
        "{} restarts in {} intervals; threshold: 1 to note, {REPEATED_REBOOTS} to warn",
        restarts.len(),
        intervals.len()
    )];
    for restart in restarts.iter().skip(skip) {
        let started = restart.to.uptime_s.map_or_else(
            || "unknown".to_string(),
            |up| utc(restart.to.at_ms.saturating_sub(up.saturating_mul(1000))),
        );
        evidence.push(format!(
            "restart between {} and {}, started at {started}",
            utc(restart.from.at_ms),
            utc(restart.to.at_ms)
        ));
    }
    evidence.push(span(&intervals));
    evidence.push("an upgrade or a planned restart looks the same".to_string());
    report.find(
        REBOOT,
        severity,
        format!("{name}: the device restarted"),
        evidence,
        "A record of an upgrade or a planned restart at these times explains them.",
    );
}

/// Client and mesh interfaces of one read, with their mode.
fn uplinks(shot: &Shot) -> Result<Vec<(String, Option<IfName>)>, String> {
    Ok(radio::radios(shot.device)?
        .into_iter()
        .filter(|r| !r.disabled)
        .flat_map(|r| r.ifaces)
        .filter(|i| i.mode == "sta" || i.mode == "mesh")
        .map(|i| (i.mode, i.ifname))
        .collect())
}

/// The interface is an uplink in this read, so its list holds peers and not clients.
fn is_uplink(shot: &Shot, ifname: &IfName) -> bool {
    uplinks(shot).is_ok_and(|all| all.iter().any(|(_, i)| i.as_ref() == Some(ifname)))
}

/// The link to a peer ended between two reads. `None` when the replies do not say.
fn link_lost(from: &Value, to: Option<&Value>, ms: u64) -> Option<bool> {
    // A mesh peer stays in the list while its link is down.
    let up = |row: &Value| {
        row.get("mesh plink")
            .and_then(Value::as_str)
            .is_none_or(|state| state.is_empty() || state == "ESTAB")
    };
    let Some(to) = to.filter(|row| up(row)) else {
        return up(from).then_some(true);
    };
    let known = |row: &Value| row.get("connected_time").and_then(Value::as_u64);
    // 0 is also what a driver without this counter gives.
    let known = known(from).is_some() && known(to).is_some_and(|time| time > 0);
    (known && up(from)).then(|| !series::stayed(from, to, ms))
}

/// Links of an uplink interface that end again and again. A read shows only the newest link, so
/// more losses between two reads count as one.
fn link_losses(report: &mut Report, track: &Track, mode: &str, ifname: &IfName) {
    let at = format!("{} {ifname}", track.name);
    let source = Source::IwinfoAssoc(ifname.clone());
    let start = track.shots.last().map_or(0, |s| s.at_ms);
    let start = start.saturating_sub(LINK_WINDOW_MS);
    let (mut read, mut peers) = (Vec::new(), false);
    // By mesh peer. A client has one link, and its peer can change.
    let mut losses: BTreeMap<Option<Mac>, Vec<Interval>> = BTreeMap::new();
    for interval in track.intervals().filter(|i| i.from.at_ms >= start) {
        let listed = |shot: &Shot| is_uplink(shot, ifname) && reply(shot.device, &source).is_ok();
        if interval.rebooted || !listed(&interval.from) || !listed(&interval.to) {
            continue;
        }
        let after = series::clients(interval.to.device, ifname);
        let mut judged = false;
        for (mac, from) in series::clients(interval.from.device, ifname) {
            peers = true;
            let Some(lost) = link_lost(from, after.get(&mac).copied(), interval.ms) else {
                continue;
            };
            judged = true;
            if lost {
                let peer = (mode == "mesh").then_some(mac);
                losses.entry(peer).or_default().push(interval);
            }
        }
        if judged {
            read.push(interval);
        }
    }
    if read.is_empty() && peers {
        report.unknown(
            MESH,
            format!("{at}: no two reads show how long the link is up"),
        );
    }
    for (peer, lost) in losses {
        if lost.len() < LINK_LOSSES {
            continue;
        }
        let mut evidence = vec![format!(
            "the link ended in {} of {} intervals; threshold: {LINK_LOSSES} in 24 hours",
            lost.len(),
            read.len()
        )];
        let skip = lost.len().saturating_sub(LISTED_LOSSES);
        evidence.extend(lost.iter().skip(skip).map(|i| {
            let (from, to) = (utc(i.from.at_ms), utc(i.to.at_ms));
            format!("link lost between {from} and {to}")
        }));
        evidence.push("more losses in one interval count as one".to_string());
        evidence.push(span(&read));
        evidence.push(
            "a weak signal, radar, a new channel or a restart at the other end can each cause this"
                .to_string(),
        );
        let to = peer.map_or(String::new(), |mac| format!(" to {mac}"));
        report.find(
            MESH,
            Severity::Warn,
            format!("{at}: the wireless uplink{to} loses its link again and again"),
            evidence,
            "Later reads in which the link stays up for a day disprove a lasting fault.",
        );
    }
}

/// The SNR of each peer in one read. `None` when the driver gives no noise or signal.
fn peers(shot: &Shot, ifname: &IfName) -> BTreeMap<Mac, Option<i32>> {
    let level = |row: &Value, name: &str| {
        let value = i32::try_from(row.get(name)?.as_i64()?).ok()?;
        (value < 0).then_some(value)
    };
    reply(shot.device, &Source::IwinfoAssoc(ifname.clone()))
        .ok()
        .and_then(|v| v.get("results")?.as_array())
        .into_iter()
        .flatten()
        .filter_map(|row| {
            let mac = Mac::parse(row.get("mac")?.as_str()?).ok()?;
            let snr = level(row, "signal")
                .zip(level(row, "noise"))
                .and_then(|(signal, noise)| signal.checked_sub(noise));
            Some((mac, snr))
        })
        .collect()
}

fn mesh(report: &mut Report, track: &Track, limit: f64) {
    let name = track.name;
    let Some(newest) = track.shots.last() else {
        return;
    };
    let current = match uplinks(newest) {
        Ok(current) => current,
        Err(why) => {
            report.unknown(MESH, format!("{name}: {why}"));
            return;
        }
    };
    for (mode, ifname) in current {
        let Some(ifname) = ifname else {
            report.unknown(
                MESH,
                format!("{name}: a client or mesh interface has no name"),
            );
            continue;
        };
        link_losses(report, track, &mode, &ifname);
        let mut samples: BTreeMap<Mac, Vec<(u64, f64)>> = BTreeMap::new();
        let mut rows = false;
        for shot in &track.shots {
            if !is_uplink(shot, &ifname) {
                continue;
            }
            for (mac, snr) in peers(shot, &ifname) {
                rows = true;
                if let Some(snr) = snr {
                    let seen = samples.entry(mac).or_default();
                    seen.push((shot.at_ms, f64::from(snr)));
                }
            }
        }
        let at = format!("{name} {ifname}");
        let most = samples.values().map(Vec::len).max().unwrap_or(0);
        if most < MESH_SAMPLES {
            let reason = if !rows {
                format!("{at}: no peer is recorded")
            } else if most == 0 {
                format!("{at}: the noise or signal is not reported")
            } else {
                format!("{at}: {most} usable reads, {MESH_SAMPLES} are needed")
            };
            report.unknown(MESH, reason);
            continue;
        }
        for (mac, seen) in samples {
            if seen.len() < MESH_SAMPLES {
                continue;
            }
            let Some(median) = series::median(seen.iter().map(|(_, v)| *v)) else {
                continue;
            };
            if median >= limit {
                continue;
            }
            let times: Vec<u64> = seen.iter().map(|(at, _)| *at).collect();
            report.find(
                MESH,
                Severity::Warn,
                format!("{at}: the wireless uplink to {mac} is weak"),
                vec![
                    format!("median SNR {median:.1} dB"),
                    format!("{} reads with signal and noise", seen.len()),
                    reads(&times),
                    format!(
                        "threshold: a median below {limit} dB over {MESH_SAMPLES} reads \
                         or more"
                    ),
                    "distance, walls, the antennas, a low transmit power or noise from others can \
                     each cause this"
                        .to_string(),
                ],
                &format!("A median SNR of {limit} dB or more over later reads disproves a lasting weak link."),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_gap_is_long_and_longer_than_usual() {
        let hour = 3_600_000;
        let longest = |hours: &[u64]| longest_usual(hours.iter().map(|h| h * hour)) / hour;
        assert_eq!(longest(&[]), 12);
        assert_eq!(longest(&[1, 40, 1]), 12);
        // One read each day.
        assert_eq!(longest(&[24, 24, 100, 24]), 96);
    }
}
