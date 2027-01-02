//! Rules 12, 25 and 36: what the logs of the devices show.
//!
//! A log with gaps can hide an event. So a rule that finds nothing says so only when the
//! log is almost complete.

use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use super::roam_signal::Signals;
use super::{Node, Older, Report, Severity, ap_count, governance, window};
use crate::events::{DeviceLog, Event, ParsedLog, Placed, Roam, Roams, SHORT_VISIT_MS, roams};
use crate::metrics::Stat;
use crate::moving::{Owner, Seen, Why};
use crate::parallel;
use crate::ping::{self, Ping};
use crate::radio::{self, Band, Missing, Radio, reply};
use crate::record::{DeviceSnapshot, FetchOutcome, Snapshot};
use crate::registry::{Source, Target};
use crate::series::{Track, percent};
use crate::types::{Mac, utc};

pub(super) const DFS: &str = "governance.dfs_radar_recurring";
pub(super) const PING_PONG: &str = "roaming.client_ping_pong";
pub(super) const WAN: &str = "wan.health_degraded";

/// With less of the time in the log, "nothing found" is not an answer.
const COVERED_PERCENT: u64 = 90;
const RADAR_NOTE: usize = 2;
const RADAR_WARN: usize = 3;
/// Frequency ranges in MHz that need a radar check.
const DFS_SPANS: [(u64, u64); 2] = [(5250, 5350), (5470, 5725)];
const HOUR_MS: u64 = 3_600_000;
const DAY_MS: u64 = 24 * HOUR_MS;
/// Lines of one link loss are closer together than this.
const SAME_LOSS_MS: u64 = 60_000;
/// Uptime is in whole seconds, and the calls of a snapshot take some time.
const JITTER_S: u64 = 120;
const INTERRUPTIONS_WARN: usize = 2;
/// An average round-trip time at or above this in each of `SLOW_READS` reads is slow.
const SLOW_MS: f64 = 50.0;
const SLOW_READS: usize = 3;
/// One read at or above this is slow.
const VERY_SLOW_MS: f64 = 100.0;
/// 12 reads are 60 packets in 3 hours.
const LOSS_READS: usize = 12;
const LOST_WARN: u64 = 3;
/// The usual value of a link needs this many reads: 3 hours.
const USUAL_READS: usize = 12;
/// A link with a known usual p90 is slow only above these multiples of it: in each of
/// `SLOW_READS` reads, or in one read.
const SUSTAINED_FACTOR: f64 = 1.5;
const SPIKE_FACTOR: f64 = 3.0;
/// More lost than this multiple of the usual share is a warning.
const LOSS_FACTOR: u64 = 2;
/// A read with no reply is usual when more than this share of the older reads had none.
const USUAL_SILENT_PERCENT: usize = 10;

/// The part of each log that is from `from` or later.
pub(super) fn recent(logs: &[DeviceLog], from: u64) -> Vec<ParsedLog> {
    let mut parsed = parallel::map(logs, |log| log.parsed(from));
    parsed.retain(|log| !log.proven.is_empty());
    parsed
}

fn log_of<'a>(logs: &'a [ParsedLog], name: &str) -> Option<&'a ParsedLog> {
    logs.iter().find(|l| l.name == name)
}

fn gaps(log: &ParsedLog) -> usize {
    log.proven.len().saturating_sub(1)
}

/// Why the log cannot show that nothing happened. `now` is the time of the newest snapshot,
/// so that a log that is no longer read does not count as complete.
fn incomplete(log: Option<&ParsedLog>, now: u64) -> Option<String> {
    let Some(log) = log else {
        return Some("no log is recorded".to_string());
    };
    let start = now.saturating_sub(DAY_MS);
    let proven: u64 = log
        .proven
        .iter()
        .map(|(a, b)| (*b).min(now).saturating_sub((*a).max(start)))
        .sum();
    let share = proven * 100 / DAY_MS;
    (share < COVERED_PERCENT).then(|| {
        format!(
            "the log is complete for {share}% of the last 24 hours, {} gaps",
            gaps(log)
        )
    })
}

pub(super) fn coverage(
    report: &mut Report,
    rule: &'static str,
    name: &str,
    logs: &[ParsedLog],
    now: u64,
) {
    if let Some(why) = incomplete(log_of(logs, name), now) {
        report.unknown(rule, format!("{name}: {why}"));
    }
}

struct Radar {
    mhz: Option<u64>,
    ifname: String,
    at_ms: Option<u64>,
}

fn radar(log: Option<&ParsedLog>) -> Vec<Radar> {
    log.into_iter()
        .flat_map(|log| &log.events)
        .filter_map(|Placed { at_ms, event, .. }| match event {
            Event::Radar { ifname, mhz } => Some(Radar {
                mhz: *mhz,
                ifname: ifname.to_string(),
                at_ms: *at_ms,
            }),
            _ => None,
        })
        .collect()
}

/// An evidence line for rules that a radar event can explain.
pub(super) fn radar_note(logs: &[ParsedLog], name: &str) -> Option<String> {
    let events = radar(log_of(logs, name));
    let count = events.len();
    let last = events.iter().filter_map(|e| e.at_ms).max();
    (count > 0).then(|| {
        format!(
            "radar was detected {count} times, last at {}",
            last.map_or_else(|| "a time that is not known".to_string(), utc)
        )
    })
}

/// The radio is on a DFS channel, or can be and its channel is not known.
fn can_be_dfs(radio: &Radio) -> bool {
    let spans = &radio.operating.spans;
    if spans.is_empty() {
        return matches!(governance::band(radio), None | Some(Band::G5));
    }
    spans
        .iter()
        .any(|(low, high)| DFS_SPANS.iter().any(|(a, b)| low < b && a < high))
}

fn dfs_radar(report: &mut Report, node: &Node, logs: &[ParsedLog], now: u64) {
    let name = node.name();
    let events = radar(log_of(logs, name));
    let mut by_frequency: BTreeMap<Option<u64>, Vec<&Radar>> = BTreeMap::new();
    for event in &events {
        by_frequency.entry(event.mhz).or_default().push(event);
    }
    let mut found = false;
    for (mhz, detections) in by_frequency {
        let count = detections.len();
        if count < RADAR_NOTE {
            continue;
        }
        found = true;
        let ifnames: BTreeSet<&str> = detections.iter().map(|d| d.ifname.as_str()).collect();
        let mut times: Vec<u64> = detections.iter().filter_map(|d| d.at_ms).collect();
        times.sort_unstable();
        let severity = if count >= RADAR_WARN {
            Severity::Warn
        } else {
            Severity::Info
        };
        let frequency = mhz.map_or_else(
            || "a frequency that is not known".to_string(),
            |mhz| format!("{mhz} MHz"),
        );
        report.find(
            DFS,
            severity,
            format!("{name}: radar was detected again and again on {frequency}"),
            vec![
                format!(
                    "{count} detections on {frequency}; threshold: {RADAR_NOTE} to note, \
                     {RADAR_WARN} to warn"
                ),
                format!(
                    "interface: {}",
                    ifnames.into_iter().collect::<Vec<_>>().join(", ")
                ),
                window("detection", times),
                "each detection forces a channel change".to_string(),
            ],
            "A complete log of the next 7 days with fewer than 2 detections on this frequency \
             disproves this.",
        );
    }
    if found {
        return;
    }
    let needed = !events.is_empty()
        || match &node.radios {
            Ok(_) => node.active().any(can_be_dfs),
            Err(why) => {
                report.unknown(DFS, format!("{name}: {why}"));
                false
            }
        };
    if needed {
        coverage(report, DFS, name, logs, now);
    }
}

/// A client went from one device to another and came back.
#[derive(Clone, Copy)]
struct Reversal {
    first_ms: u64,
    last_ms: u64,
}

/// The two devices of a roam, without direction.
fn pair(roam: &Roam) -> (usize, usize) {
    (roam.from.min(roam.to), roam.from.max(roam.to))
}

fn reversals(client: &Roams) -> BTreeMap<(usize, usize), Vec<Reversal>> {
    let mut out: BTreeMap<_, Vec<Reversal>> = BTreeMap::new();
    for (there, back) in client.returns() {
        out.entry(pair(there)).or_default().push(Reversal {
            first_ms: there.at_ms,
            last_ms: back.at_ms,
        });
    }
    for list in out.values_mut() {
        list.sort_by_key(|r| r.first_ms);
    }
    out
}

/// The hour with the most reversals: how many, and its first and last time.
fn peak(list: &[Reversal]) -> Option<(usize, u64, u64)> {
    let mut best: Option<(usize, u64, u64)> = None;
    for (index, start) in list.iter().enumerate() {
        let end = start.first_ms.saturating_add(HOUR_MS);
        let inside = list.iter().skip(index).take_while(|r| r.last_ms <= end);
        let (count, last) = inside.fold((0, 0), |(n, _), r| (n + 1, r.last_ms));
        if count > best.map_or(0, |b| b.0) {
            best = Some((count, start.first_ms, last));
        }
    }
    best
}

/// What is known about the clients that move.
pub(super) struct Moving<'a> {
    owner: &'a Owner,
    tracks: &'a [Track<'a>],
    older: Older<'a>,
    /// The clients that go back and forth, without those that the owner listed.
    often: OnceCell<BTreeSet<Mac>>,
    /// Only a client that goes back and forth needs it.
    seen: OnceCell<Seen>,
    expected: OnceCell<BTreeMap<Mac, Why>>,
    moved: OnceCell<BTreeMap<Mac, (String, f64)>>,
}

impl<'a> Moving<'a> {
    pub(super) fn new(owner: &'a Owner, tracks: &'a [Track<'a>], older: Older<'a>) -> Self {
        Self {
            owner,
            tracks,
            older,
            often: OnceCell::new(),
            seen: OnceCell::new(),
            expected: OnceCell::new(),
            moved: OnceCell::new(),
        }
    }

    fn seen(&self) -> &Seen {
        self.seen.get_or_init(|| {
            let often = self.often.get_or_init(BTreeSet::new);
            if often.is_empty() {
                return Seen::only(often);
            }
            let mut seen = (self.older)(often);
            seen.add_tracks(self.tracks);
            seen
        })
    }

    fn why(&self, mac: &Mac) -> Option<&Why> {
        let expected = self.expected.get_or_init(|| self.seen().moving(self.owner));
        expected.get(mac)
    }

    /// The radio and the change in dB of a client whose signal changed much.
    fn moved(&self, mac: &Mac) -> Option<&(String, f64)> {
        let moved = self.moved.get_or_init(|| self.seen().moved());
        moved.get(mac).filter(|_| !self.owner.settled.contains(mac))
    }
}

fn ping_pong(
    report: &mut Report,
    nodes: &[Node],
    logs: &[ParsedLog],
    now: u64,
    limit: f64,
    about: (&Moving, &Signals),
) {
    let aps: Vec<&Node> = nodes
        .iter()
        .filter(|n| n.radios.is_err() || ap_count(std::slice::from_ref(*n)) > 0)
        .collect();
    if ap_count(nodes) < 2 {
        for node in aps {
            if let Err(why) = &node.radios {
                report.unknown(PING_PONG, format!("{}: {why}", node.name()));
            }
        }
        return;
    }
    let mut named: BTreeSet<&str> = BTreeSet::new();
    if logs.len() >= 2 {
        let all = roams(logs);
        about.0.often.get_or_init(|| {
            let often = all.iter().filter(|(mac, client)| {
                let owner = about.0.owner;
                !owner.moving.contains(*mac)
                    && !owner.settled.contains(*mac)
                    && reversals(client)
                        .values()
                        .any(|list| peak(list).is_some_and(|(count, ..)| number(count) >= limit))
            });
            often.map(|(mac, _)| mac.clone()).collect()
        });
        for (mac, client) in all {
            ping_pong_of(
                report,
                (&mac, &client),
                nodes,
                logs,
                limit,
                about,
                &mut named,
            );
        }
    }
    for node in aps {
        if !named.contains(node.name()) {
            coverage(report, PING_PONG, node.name(), logs, now);
        }
    }
}

fn number(count: usize) -> f64 {
    f64::from(u32::try_from(count).unwrap_or(u32::MAX))
}

fn ping_pong_of<'a>(
    report: &mut Report,
    (mac, client): (&Mac, &Roams),
    nodes: &[Node],
    logs: &'a [ParsedLog],
    limit: f64,
    (moving, signals): (&Moving, &Signals),
    named: &mut BTreeSet<&'a str>,
) {
    let (mut most, mut found) = (0, false);
    for (devices, mut list) in reversals(client) {
        let mut short = list.clone();
        short.retain(|r| r.last_ms.saturating_sub(r.first_ms) <= SHORT_VISIT_MS);
        let short_peak = peak(&short).map_or(0, |(count, ..)| count);
        let all_peak = peak(&list).map_or(0, |(count, ..)| count);
        let expected = if number(all_peak) < limit {
            None
        } else {
            moving.why(mac)
        };
        if let Some(why) = expected {
            // It says why a longer visit is no finding.
            report.moving.insert(mac.clone(), why.to_string());
            list = short;
        }
        let Some((count, first, last)) = peak(&list) else {
            continue;
        };
        most = most.max(count);
        let (Some(a), Some(b)) = (logs.get(devices.0), logs.get(devices.1)) else {
            continue;
        };
        if number(count) < limit {
            continue;
        }
        found = true;
        named.extend([a.name.as_str(), b.name.as_str()]);
        let between = || {
            let all = client.chains.iter().flatten();
            all.filter(|r| pair(r) == devices)
        };
        let in_peak = between()
            .filter(|r| first <= r.at_ms && r.at_ms <= last)
            .count();
        let mut evidence = vec![
            format!("{count} reversals in one hour; threshold: {limit}"),
            format!("{in_peak} roams in that hour"),
            window("peak", [first, last]),
            format!(
                "{} roams of this client between these devices in total",
                between().count()
            ),
        ];
        let visit = SHORT_VISIT_MS / 1000;
        // A walk through the building explains a return, but not many in a very short time.
        let mut walks = expected.is_some();
        if let Some(why) = expected {
            evidence.push(format!(
                "this client is expected to move: {why}. So only visits of {visit} s or less count, \
                 and this is a note"
            ));
        } else {
            evidence.push(format!(
                "at most {short_peak} reversals in one hour were visits of {visit} s or less, \
                 which a moving client does not explain"
            ));
            if let Some((radio, change)) = moving.moved(mac) {
                walks = number(short_peak) < limit;
                evidence.push(format!(
                    "its signal at {radio} changed by {change:.0} dB (p10 to p90), so it probably \
                     moves: if that is expected, add it to moving_clients in the config"
                ));
            }
        }
        let quiet = |log: &ParsedLog| {
            let node = nodes.iter().find(|n| n.name() == log.name);
            node.is_some_and(|n| governance::no_steering(n.device))
        };
        let no_kick = quiet(a) && quiet(b);
        if no_kick {
            evidence.push(
                "no steering daemon moves clients on these devices in the newest snapshot, so a \
                 kick is not likely"
                    .to_string(),
            );
        }
        let roams: Vec<Roam> = between().cloned().collect();
        if let Some(lines) = signals.edge(mac, &roams) {
            evidence.extend(lines);
            if !no_kick {
                evidence.push("a kick by a steering daemon is not excluded".to_string());
            }
        } else {
            let (comma, kick) = if no_kick {
                (" and", "")
            } else {
                (",", " and a kick by a steering daemon")
            };
            evidence.push(format!(
                "the signal at a roam is not known, so a weak edge{comma} too much overlap{kick} look \
                 the same"
            ));
        }
        // The roams themselves are proven. A gap can hide a stay on a third device between them.
        let gap = logs.iter().any(|log| !log.covers(first, last));
        if gap {
            evidence.push(
                "a log has a gap in the peak window, so this is a note and not a warning"
                    .to_string(),
            );
        }
        report.find(
            PING_PONG,
            if gap || walks {
                Severity::Info
            } else {
                Severity::Warn
            },
            format!(
                "{mac}: the client goes back and forth between {} and {}",
                a.name, b.name
            ),
            evidence,
            &format!(
                "Complete logs in which this client has fewer than {limit} reversals in each hour \
             disprove this."
            ),
        );
    }
    if !found && client.unordered > 0 && number(most + 2 * client.unordered) >= limit {
        report.unknown(
            PING_PONG,
            format!(
                "{mac}: {} connections cannot be put in order, so ping-pong is not excluded",
                client.unordered
            ),
        );
    }
}

/// One entry of `network.interface.dump`.
struct Link<'a> {
    name: &'a str,
    up: Option<bool>,
    uptime_s: Option<u64>,
    /// It has a default route. `None` when the routes are not reported.
    default: Option<bool>,
    /// One of these is an IPv4 default route.
    ipv4: bool,
    /// The network device: `l3_device`, or else `device`.
    device: Option<&'a str>,
    body: &'a Value,
}

fn dump(device: &DeviceSnapshot) -> Result<Vec<Link<'_>>, String> {
    let source = Source::InterfaceDump;
    let shape = || format!("{}: unexpected shape", source.name());
    let body = match reply(device, &source) {
        Ok(body) => body,
        Err(Missing::Absent) => return Err(format!("{} is absent", source.name())),
        Err(Missing::Unknown(why)) => return Err(why),
    };
    let list = body.get("interface").and_then(Value::as_array);
    list.ok_or_else(shape)?
        .iter()
        .map(|body| {
            let routes = body.get("route").and_then(Value::as_array);
            let has_default = |to: &str| {
                routes.into_iter().flatten().any(|route| {
                    route.get("target").and_then(Value::as_str) == Some(to)
                        && route.get("mask").and_then(Value::as_u64) == Some(0)
                })
            };
            let ipv4 = has_default("0.0.0.0");
            let text = |key: &str| body.get(key).and_then(Value::as_str);
            Ok(Link {
                name: text("interface").ok_or_else(shape)?,
                up: body.get("up").and_then(Value::as_bool),
                uptime_s: body.get("uptime").and_then(Value::as_u64),
                default: routes.map(|_| ipv4 || has_default("::")),
                ipv4,
                device: text("l3_device").or_else(|| text("device")),
                body,
            })
        })
        .collect()
}

/// Reads after which the interface uptime is too low, and reads in which it was down.
fn breaks(track: &Track, wan: &str) -> (usize, usize) {
    let uptime = |device| {
        let link = dump(device).ok()?.into_iter().find(|l| l.name == wan)?;
        link.uptime_s.filter(|_| link.up == Some(true))
    };
    let resets = track
        .intervals()
        .filter(|i| {
            let ends = uptime(i.from.device).zip(uptime(i.to.device));
            !i.rebooted
                && ends.is_some_and(|(from, to)| {
                    to.saturating_add(JITTER_S) < from.saturating_add(i.ms / 1000)
                })
        })
        .count();
    let mut listed = false;
    let mut down = 0;
    for links in track.shots.iter().filter_map(|s| dump(s.device).ok()) {
        match links.iter().find(|l| l.name == wan) {
            Some(link) => {
                listed = true;
                down += usize::from(link.up == Some(false));
            }
            None => down += usize::from(listed),
        }
    }
    (resets, down)
}

/// Link losses of the interface in the log.
fn losses(log: Option<&ParsedLog>, wan: &str) -> usize {
    let events: Vec<&Placed> = log
        .into_iter()
        .flat_map(|log| &log.events)
        .filter(|p| matches!(&p.event, Event::InterfaceLost { interface } if interface == wan))
        .collect();
    let mut times: Vec<u64> = events.iter().filter_map(|p| p.at_ms).collect();
    times.sort_unstable();
    let mut count = 0;
    let mut before: Option<u64> = None;
    for at in times {
        if before.is_none_or(|b| at - b >= SAME_LOSS_MS) {
            count += 1;
        }
        before = Some(at);
    }
    // Without a time, two lines cannot be told apart, so they show one loss at least.
    count.max(usize::from(!events.is_empty()))
}

fn errors(link: &Link) -> impl Iterator<Item = String> {
    let list = link.body.get("errors").and_then(Value::as_array);
    list.into_iter().flatten().map(|error| {
        let text = |name: &str| error.get(name).and_then(Value::as_str).unwrap_or("unknown");
        format!("error: {} {}", text("subsystem"), text("code"))
    })
}

/// The mwan3 status of each interface. `None` when mwan3 is not installed.
fn mwan3(device: &DeviceSnapshot) -> Result<Option<&Value>, String> {
    let source = Source::Mwan3Status;
    match reply(device, &source) {
        Ok(body) => match body.get("interfaces").filter(|i| i.is_object()) {
            Some(interfaces) => Ok(Some(interfaces)),
            None => Err(format!("{}: unexpected shape", source.name())),
        },
        Err(Missing::Absent) => Ok(None),
        Err(Missing::Unknown(why)) => Err(why),
    }
}

fn read_ping(device: &DeviceSnapshot, source: &Source) -> Result<Ping, String> {
    let name = source.name();
    match reply(device, source) {
        Ok(body) => ping::parse(body).ok_or_else(|| {
            let why = if ping::no_route(body) {
                "the router had no route to the target"
            } else {
                "the reply is not readable"
            };
            format!("{name}: {why}")
        }),
        Err(Missing::Absent) => Err(format!(
            "{name} is absent: it needs rpcd-mod-file and /bin/ping"
        )),
        Err(Missing::Unknown(why)) => {
            let denied = device
                .records
                .iter()
                .any(|r| r.source == name && r.outcome == FetchOutcome::Denied);
            Err(if denied {
                format!("{why}: install the ACL from `wrtscope config acl --ping`")
            } else {
                why
            })
        }
    }
}

/// What the ping shows about latency, or about loss.
struct Symptom {
    severity: Severity,
    what: &'static str,
    evidence: Vec<String>,
    /// The part of the falsifier that is about this.
    disproof: &'static str,
}

/// The reads that show how the link usually is: the older half of the reads before the newest
/// ones, so that a link that became bad is not usual some hours later.
fn usual_part<T>(older: &[T]) -> Option<&[T]> {
    older.get(..older.len().div_ceil(2).max(USUAL_READS))
}

const FAST_AGAIN: &str = "3 later reads below 50 ms";
const WHOLE_AGAIN: &str = "fewer than 3 lost packets in 12 reads";

/// Judged against the usual latency of the link, when enough older reads give it.
/// `reads` is oldest first.
fn latency(reads: &[(u64, Ping)], newest: Option<Ping>) -> Option<Symptom> {
    let timed: Vec<(u64, f64)> = reads
        .iter()
        .filter_map(|(at, p)| Some((*at, p.avg_ms?)))
        .collect();
    let (older, last) = timed.split_at(timed.len().saturating_sub(SLOW_READS));
    let part = usual_part(older);
    let of_usual = |stat: Stat| stat.of(part?.iter().map(|(_, ms)| *ms));
    let usual = of_usual(Stat::Median).zip(of_usual(Stat::P90));
    let unusual = |ms: f64, factor: f64| usual.is_none_or(|(_, p90)| ms > factor * p90);

    let mut evidence = Vec::new();
    let mut warn = false;
    if last.len() == SLOW_READS && last.iter().all(|(_, ms)| *ms >= SLOW_MS) {
        warn |= last.iter().all(|(_, ms)| unusual(*ms, SUSTAINED_FACTOR));
        let values: Vec<String> = last.iter().map(|(_, ms)| format!("{ms:.1}")).collect();
        evidence.push(format!(
            "average of the {SLOW_READS} newest reads with a time: {} ms; threshold: {SLOW_MS} ms \
             in each",
            values.join(", ")
        ));
        evidence.push(window("latency", last.iter().map(|(at, _)| *at)));
    }
    let spike = newest.and_then(|p| p.avg_ms);
    if let Some(ms) = spike.filter(|ms| *ms >= VERY_SLOW_MS) {
        warn |= unusual(ms, SPIKE_FACTOR);
        evidence.push(format!(
            "average of the newest read: {ms:.1} ms; threshold: {VERY_SLOW_MS} ms"
        ));
    }
    if evidence.is_empty() {
        return None;
    }
    let Some(((median, p90), part)) = usual.zip(part) else {
        evidence.push(format!(
            "the usual latency of this link is not known yet: {} earlier reads, {USUAL_READS} are \
             needed",
            older.len()
        ));
        return Some(Symptom {
            severity: Severity::Warn,
            what: "is slow",
            evidence,
            disproof: FAST_AGAIN,
        });
    };
    evidence.push(format!(
        "usual latency of this link: median {median:.1} ms, p90 {p90:.1} ms in {} earlier reads",
        part.len()
    ));
    evidence.push(window("earlier reads", part.iter().map(|(at, _)| *at)));
    evidence.push(format!(
        "a warning needs more than {SUSTAINED_FACTOR} times the usual p90 in each of {SLOW_READS} \
         reads, or more than {SPIKE_FACTOR} times in the newest one"
    ));
    if warn {
        return Some(Symptom {
            severity: Severity::Warn,
            what: "is slow",
            evidence,
            disproof: "3 later reads below 50 ms or at most 1.5 times the usual p90",
        });
    }
    evidence.push(
        "this is normal for a satellite or a cellular link, and a problem for a cable or fiber \
         link"
            .to_string(),
    );
    Some(Symptom {
        severity: Severity::Info,
        what: "is slow as usual",
        evidence,
        disproof: FAST_AGAIN,
    })
}

/// Packets sent and lost.
fn packets(reads: &[(u64, Ping)]) -> (u64, u64) {
    reads.iter().fold((0, 0), |(sent, lost), (_, p)| {
        (
            sent + u64::from(p.sent),
            lost + u64::from(p.sent - p.received),
        )
    })
}

/// Judged against the usual loss of the link, when enough older reads give it.
fn loss(reads: &[(u64, Ping)], newest: Option<Ping>) -> Option<Symptom> {
    let (older, last) = reads.split_at(reads.len().saturating_sub(LOSS_READS));
    let (sent, lost) = packets(last);
    if lost < LOST_WARN {
        return None;
    }
    let mut evidence = vec![format!(
        "{lost} of {sent} packets lost in the {} newest readable reads; threshold: {LOST_WARN} \
         in {LOSS_READS} reads",
        last.len()
    )];
    let silent = newest.is_some_and(|p| p.received == 0);
    if silent {
        evidence.push("the newest read got no reply".to_string());
    }
    let (severity, what, disproof);
    if let Some(part) = usual_part(older) {
        let (usual_sent, usual_lost) = packets(part);
        let share = |lost, sent| percent(lost, sent).unwrap_or_default();
        evidence.push(format!(
            "usual loss of this link: {usual_lost} of {usual_sent} packets ({:.1}%) in {} \
             earlier reads",
            share(usual_lost, usual_sent),
            part.len()
        ));
        evidence.push(format!(
            "loss now: {:.1}%; a warning needs more than {LOSS_FACTOR} times the usual share",
            share(lost, sent)
        ));
        let was_silent = part.iter().filter(|(_, p)| p.received == 0).count();
        let new_silence = silent && was_silent * 100 <= part.len() * USUAL_SILENT_PERCENT;
        if new_silence || lost * usual_sent > LOSS_FACTOR * usual_lost * sent {
            (severity, what, disproof) = (
                Severity::Warn,
                "loses packets",
                "12 later reads with fewer than 3 lost packets, or with replies and at most 2 \
                 times the usual loss share",
            );
        } else {
            evidence.push("some loss is normal for a link that moves".to_string());
            (severity, what, disproof) = (
                Severity::Info,
                "loses packets as usual",
                "12 later reads with fewer than 3 lost packets",
            );
        }
    } else {
        evidence.push(format!(
            "the usual loss of this link is not known yet: {} earlier reads, {USUAL_READS} are \
             needed",
            older.len()
        ));
        (severity, what, disproof) = (Severity::Warn, "loses packets", WHOLE_AGAIN);
    }
    evidence.push(window("loss", last.iter().map(|(at, _)| *at)));
    Some(Symptom {
        severity,
        what,
        evidence,
        disproof,
    })
}

/// Latency and loss of one router, from the reads of the target that it pings now.
/// `true` when at least one of those reads can be used.
fn ping_health(report: &mut Report, device: &DeviceSnapshot, track: &Track) -> bool {
    // The reason is already given: there is no connection.
    if device.connect_error.is_some() {
        return false;
    }
    let name = device.name.as_str();
    let Some(target) = device.planned.iter().find_map(|s| Target::of_source(s)) else {
        report.unknown(
            WAN,
            format!(
                "{name}: latency and loss are not measured: set ping for this device in the \
                 config, and install the ACL from `wrtscope config acl --ping`"
            ),
        );
        return false;
    };
    let source = Source::Ping(target);
    let newest = read_ping(device, &source)
        .map_err(|why| report.unknown(WAN, format!("{name}: {why}")))
        .ok();
    let reads: Vec<(u64, Ping)> = track
        .shots
        .iter()
        .filter_map(|s| Some((s.at_ms, read_ping(s.device, &source).ok()?)))
        .collect();

    let slow = latency(&reads, newest);
    let lossy = loss(&reads, newest);
    // A warning about one of the two also says what keeps the other one away.
    let absent = match (&slow, &lossy) {
        (None, _) => Some(FAST_AGAIN),
        (_, None) => Some(WHOLE_AGAIN),
        _ => None,
    };
    let groups = match (slow, lossy) {
        (Some(a), Some(b)) if a.severity == b.severity => vec![vec![a, b]],
        (a, b) => a.into_iter().chain(b).map(|s| vec![s]).collect(),
    };
    for group in groups {
        let Some(severity) = group.first().map(|s| s.severity) else {
            continue;
        };
        let what: Vec<&str> = group.iter().map(|s| s.what).collect();
        let mut disproofs: Vec<&str> = group.iter().map(|s| s.disproof).collect();
        if severity == Severity::Warn && group.len() == 1 {
            match absent {
                Some(FAST_AGAIN) => disproofs.insert(0, FAST_AGAIN),
                Some(other) => disproofs.push(other),
                None => {}
            }
        }
        let mut evidence: Vec<String> = group.into_iter().flat_map(|s| s.evidence).collect();
        evidence.push("the target itself can drop or delay pings".to_string());
        report.find(
            WAN,
            severity,
            format!("{name}: the ping to {target} {}", what.join(" and ")),
            evidence,
            &format!("{} disprove this.", disproofs.join(" and ")),
        );
    }
    !reads.is_empty()
}

/// Another interface that is up now with a default route, on another network device. An
/// interface without a device name cannot be told apart, so it does not count.
fn other_uplink<'a>(
    links: &[Link<'a>],
    track: &Track,
    tracked: Option<&Value>,
    wan: &str,
) -> Option<&'a str> {
    let reads = || {
        let shots = track.shots.iter().rev();
        shots.filter_map(|s| dump(s.device).ok()?.into_iter().find(|l| l.name == wan))
    };
    let device = reads().find_map(|l| l.device)?;
    let ipv4 = reads().any(|l| l.ipv4);
    let offline = |name: &str| {
        let status = tracked.and_then(|t| t.get(name)?.get("status")?.as_str());
        matches!(status, Some("offline" | "error"))
    };
    let other = links.iter().find(|l| {
        l.up == Some(true)
            && l.default == Some(true)
            && (l.ipv4 || !ipv4)
            && l.device.is_some_and(|other| other != device)
            && !offline(l.name)
    });
    other.map(|l| l.name)
}

fn wan_health(
    report: &mut Report,
    device: &DeviceSnapshot,
    track: &Track,
    logs: &[ParsedLog],
    now: u64,
) {
    let name = device.name.as_str();
    let current = dump(device);
    let mut wans: BTreeSet<String> = BTreeSet::new();
    for shot in &track.shots {
        let links = dump(shot.device).unwrap_or_default();
        let routed = links.iter().filter(|l| l.default == Some(true));
        wans.extend(routed.map(|l| l.name.to_string()));
    }
    match &current {
        Err(why) => report.unknown(WAN, format!("{name}: {why}")),
        Ok(_) if wans.is_empty() => {
            report.unknown(WAN, format!("{name}: no interface had a default route"));
        }
        Ok(_) => {}
    }
    let tracked = if wans.is_empty() || device.connect_error.is_some() {
        None
    } else {
        mwan3(device).unwrap_or_else(|why| {
            report.unknown(WAN, format!("{name}: {why}"));
            None
        })
    };
    let measured = ping_health(report, device, track);
    let mut found = false;
    for wan in &wans {
        let at = format!("{name} {wan}");
        let mut down = false;
        let mut evidence = Vec::new();
        if let Ok(links) = &current {
            match links.iter().find(|l| l.name == wan) {
                None => {
                    down = true;
                    evidence.push("the interface is not listed now".to_string());
                }
                Some(link) => match (link.up, link.default) {
                    (Some(false), _) => {
                        down = true;
                        evidence.push("netifd: the interface is not up".to_string());
                        evidence.extend(errors(link));
                    }
                    (Some(true), Some(false)) => {
                        down = true;
                        evidence.push("up, but the default route is gone".to_string());
                        evidence.extend(errors(link));
                    }
                    (Some(true), Some(true)) => {
                        if link.uptime_s.is_none() {
                            report.unknown(WAN, format!("{at}: the uptime is not reported"));
                        }
                    }
                    _ => report.unknown(WAN, format!("{at}: the state is not reported")),
                },
            }
        }
        let (resets, reads_down) = breaks(track, wan);
        let lost = losses(log_of(logs, name), wan);
        let interruptions = lost.max(resets + reads_down);
        if interruptions > 0 {
            evidence.push(format!(
                "{interruptions} interruptions; threshold: 1 to note, {INTERRUPTIONS_WARN} to warn"
            ));
            evidence.push(format!(
                "{resets} uptime resets and {reads_down} reads down; {lost} link losses in the log"
            ));
            evidence.push(window("read", track.shots.iter().map(|s| s.at_ms)));
        }
        let mut offline = false;
        if let Some(body) = tracked.and_then(|t| t.get(wan)) {
            match body.get("status").and_then(Value::as_str) {
                Some(status @ ("offline" | "error")) => {
                    offline = true;
                    evidence.push(format!("mwan3 status: {status}"));
                }
                Some(_) => {}
                None => report.unknown(WAN, format!("{at}: mwan3 gives no status")),
            }
        }
        if evidence.is_empty() {
            continue;
        }
        found = true;
        if !measured {
            evidence.push("latency and loss are not measured".to_string());
        }
        let mut severity = if down || offline || interruptions >= INTERRUPTIONS_WARN {
            Severity::Warn
        } else {
            Severity::Info
        };
        if severity == Severity::Warn
            && let Ok(links) = &current
            && let Some(other) = other_uplink(links, track, tracked, wan)
        {
            severity = Severity::Info;
            evidence.push(format!("{other} is up and has the default route"));
        }
        let what = if down {
            "is down"
        } else if interruptions > 0 {
            "was interrupted"
        } else {
            "is not online for mwan3"
        };
        report.find(
            WAN,
            severity,
            format!("{name}: the WAN interface {wan} {what}"),
            evidence,
            "Later reads with the interface up, with a default route and with no new \
             interruption disprove this.",
        );
    }
    if !found {
        coverage(report, WAN, name, logs, now);
    }
}

pub(super) fn run(
    report: &mut Report,
    snapshots: &[Snapshot],
    logs: &[ParsedLog],
    ping_pong_limit: f64,
    moving: &Moving,
    signals: &Signals,
) {
    let newest = snapshots.last();
    let now = newest.map_or(0, |s| s.taken_ms);
    let devices = newest.map_or(&[][..], |s| &s.devices);
    if devices.is_empty() {
        let reason = match newest {
            Some(_) => "the newest snapshot has no device",
            None => "no snapshot is recorded",
        };
        for rule in [DFS, PING_PONG, WAN] {
            report.unknown(rule, reason.to_string());
        }
        return;
    }
    let nodes: Vec<Node> = devices
        .iter()
        .map(|device| Node {
            device,
            radios: radio::radios(device),
        })
        .collect();
    for node in &nodes {
        dfs_radar(report, node, logs, now);
    }
    let about = (moving, signals);
    ping_pong(report, &nodes, logs, now, ping_pong_limit, about);
    let mut routers = devices.iter().filter(|d| d.role == "router").peekable();
    if routers.peek().is_none() {
        report.unknown(
            WAN,
            "no device with the role router is recorded".to_string(),
        );
    }
    for device in routers {
        if let Some(track) = moving.tracks.iter().find(|t| t.name == device.name) {
            wan_health(report, device, track, logs, now);
        }
    }
}
