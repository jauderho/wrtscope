//! Rule 26: the signal of a client at the moment of a roam.
//!
//! The client view (how the client hears each AP) and the AP view (how each AP hears the
//! client) are different numbers, so one judgment uses one view only.
//!
//! Rule 25 uses the same levels to tell a weak edge from too much overlap.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use super::events::coverage;
use super::{Node, Report, Severity, ap_count, window};
use crate::events::{Event, ParsedLog, Roam, View, roams};
use crate::radio::{self, reply};
use crate::record::Snapshot;
use crate::registry::Source;
use crate::series::median;
use crate::types::{IfName, Mac};

pub(super) const STICKY: &str = "roaming.client_roam_sticky_or_degraded";

/// A level counts for a roam when it is at most this far from it.
const NEAR_MS: u64 = 30_000;
/// Roams with a level on both sides.
const MIN_PAIRS: usize = 3;
const STICKY_DBM: f64 = -78.0;
const DROP_DB: f64 = 5.0;
const MIN_DROPS: usize = 3;
const DROP_PERCENT: usize = 60;
/// At this level or lower, many clients look for another AP. Assumed: Apple names it for its devices.
const WEAK_DBM: f64 = -70.0;

/// Time and dBm, oldest first.
type Levels = Vec<(u64, f64)>;

#[derive(Default)]
struct Samples {
    /// By client and BSSID. Any device can log these.
    client: BTreeMap<(Mac, Mac), Levels>,
    /// By client, index of the log and interface.
    ap: BTreeMap<(Mac, usize, IfName), Levels>,
    any: bool,
}

fn samples(logs: &[ParsedLog]) -> Samples {
    let mut out = Samples::default();
    for (device, log) in logs.iter().enumerate() {
        for placed in &log.events {
            let Event::Heard {
                ifname,
                mac,
                dbm,
                view,
            } = &placed.event
            else {
                continue;
            };
            out.any = true;
            let Some(at) = placed.at_ms else {
                continue;
            };
            let list = match view {
                View::Client { bssid } => {
                    out.client.entry((mac.clone(), bssid.clone())).or_default()
                }
                View::Ap => out
                    .ap
                    .entry((mac.clone(), device, ifname.clone()))
                    .or_default(),
            };
            list.push((at, *dbm));
        }
    }
    // Stable: levels of the same time keep the order of the log.
    for list in out.client.values_mut().chain(out.ap.values_mut()) {
        list.sort_by_key(|(t, _)| *t);
    }
    out
}

/// The levels before and after one roam.
struct Pair {
    at_ms: u64,
    before: f64,
    after: f64,
}

/// The levels from `start` to `end`. A client has thousands of levels, and only few are near one roam.
fn between(levels: &Levels, start: u64, end: u64) -> impl DoubleEndedIterator<Item = &(u64, f64)> {
    let first = levels.partition_point(|(t, _)| *t < start);
    let after = levels.partition_point(|(t, _)| *t <= end);
    levels.iter().take(after).skip(first)
}

/// The newest level at or before the roam, and the level nearest to it on either side.
fn pair(at: u64, left: Option<&Levels>, joined: Option<&Levels>) -> Option<Pair> {
    let start = at.saturating_sub(NEAR_MS);
    let before = between(left?, start, at).next_back()?;
    let after = between(joined?, start, at.saturating_add(NEAR_MS))
        // At the same distance, the level after the roam is used.
        .min_by_key(|(t, _)| (t.abs_diff(at), *t < at))?;
    Some(Pair {
        at_ms: at,
        before: before.1,
        after: after.1,
    })
}

/// The BSSID of each interface in the newest snapshot, by device name and interface.
fn bssid(snapshot: &Snapshot, device: &str, ifname: &IfName) -> Option<Mac> {
    let device = snapshot.devices.iter().find(|d| d.name == device)?;
    let info = reply(device, &Source::IwinfoInfo(ifname.clone())).ok()?;
    Mac::parse(info.get("bssid")?.as_str()?).ok()
}

/// The roams of one client that have a level on both sides. `levels` gives the levels of one
/// view for a device and an interface.
fn pairs<'a>(roams: &[Roam], levels: impl Fn(usize, &IfName) -> Option<&'a Levels>) -> Vec<Pair> {
    roams
        .iter()
        .filter_map(|r| {
            pair(
                r.at_ms,
                levels(r.from, &r.from_ifname),
                levels(r.to, &r.to_ifname),
            )
        })
        .collect()
}

/// The levels in the logs, read once for all rules and only when one needs them.
pub(super) struct Signals<'a> {
    newest: Option<&'a Snapshot>,
    logs: &'a [ParsedLog],
    samples: OnceLock<Samples>,
}

impl<'a> Signals<'a> {
    pub(super) fn new(newest: Option<&'a Snapshot>, logs: &'a [ParsedLog]) -> Self {
        Self {
            newest,
            logs,
            samples: OnceLock::new(),
        }
    }

    fn samples(&self) -> &Samples {
        self.samples.get_or_init(|| samples(self.logs))
    }

    /// The roams with a level on both sides, as the client hears the APs and as they hear it.
    fn views(&self, mac: &Mac, roams: &[Roam]) -> [Vec<Pair>; 2] {
        let samples = self.samples();
        let by_client = pairs(roams, |device, ifname| {
            let bssid = bssid(self.newest?, &self.logs.get(device)?.name, ifname)?;
            samples.client.get(&(mac.clone(), bssid))
        });
        let by_ap = pairs(roams, |device, ifname| {
            samples.ap.get(&(mac.clone(), device, ifname.clone()))
        });
        [by_client, by_ap]
    }

    /// What the levels say about why a client goes back and forth in `roams`. `None` when too few
    /// roams have them.
    pub(super) fn edge(&self, mac: &Mac, roams: &[Roam]) -> Option<Vec<String>> {
        let (pairs, view) = choose(self.views(mac, roams))?;
        let count = pairs.len();
        let weak = |p: &&Pair| p.before.max(p.after) <= WEAK_DBM;
        let strong = |p: &&Pair| p.before.min(p.after) > WEAK_DBM;
        let (weak, strong) = (
            pairs.iter().filter(weak).count(),
            pairs.iter().filter(strong).count(),
        );
        let before = median(pairs.iter().map(|p| p.before))?;
        let after = median(pairs.iter().map(|p| p.after))?;
        let meaning = if weak * 2 > count {
            "most of these roams are between two weak APs, so a hole in the coverage between them is \
             likely, and less power makes it larger"
        } else if strong * 2 > count {
            "most of these roams are between two strong APs, so too much overlap is likely"
        } else {
            "the signal does not show one cause: a weak edge and too much overlap are both possible"
        };
        Some(vec![
            format!(
                "median signal at a roam: {before} dBm from the AP it left, {after} dBm from the AP \
                 it joined, {view}"
            ),
            format!(
                "both are {WEAK_DBM} dBm or lower in {weak} of {count} roams with a signal, and both \
                 are higher in {strong}"
            ),
            meaning.to_string(),
        ])
    }
}

/// One view with enough roams. The view of the client is better: the client decides.
fn choose([by_client, by_ap]: [Vec<Pair>; 2]) -> Option<(Vec<Pair>, &'static str)> {
    if by_client.len() >= MIN_PAIRS {
        Some((by_client, "as the client hears the APs"))
    } else if by_ap.len() >= MIN_PAIRS {
        Some((by_ap, "as the APs hear the client"))
    } else {
        None
    }
}

fn judge(report: &mut Report, mac: &Mac, total: usize, pairs: &[Pair], view: &str) {
    let Some(before) = median(pairs.iter().map(|p| p.before)) else {
        return;
    };
    let count = pairs.len();
    let drops = pairs
        .iter()
        .filter(|p| p.before - p.after >= DROP_DB)
        .count();
    let sticky = before <= STICKY_DBM;
    let degraded = drops >= MIN_DROPS && drops * 100 >= count * DROP_PERCENT;
    let (met, what) = match (sticky, degraded) {
        (true, true) => (
            "sticky and degraded",
            "leaves an AP late and often gets a weaker one",
        ),
        (true, false) => ("sticky", "leaves an AP late"),
        (false, true) => ("degraded", "often roams to a weaker AP"),
        (false, false) => return,
    };
    let mut times: Vec<u64> = pairs.iter().map(|p| p.at_ms).collect();
    times.sort_unstable();
    report.find(
        STICKY,
        Severity::Info,
        format!("{mac}: the client {what}"),
        vec![
            format!("condition: {met}"),
            format!(
                "median signal before a roam: {before} dBm; sticky at {STICKY_DBM} dBm or lower"
            ),
            format!(
                "{drops} of {count} roams ({}%) are {DROP_DB} dB or more weaker after; degraded \
                 at {MIN_DROPS} roams and {DROP_PERCENT}%",
                drops * 100 / count
            ),
            format!("{count} of {total} roams have a signal before and after"),
            format!("view: {view}"),
            window("roam", times),
            "a sticky client, a hole in the coverage and a kick by a steering daemon look the same"
                .to_string(),
        ],
        "3 later roams with a median before above -78 dBm and fewer than 60% drops disprove \
         this.",
    );
}

pub(super) fn run(report: &mut Report, signals: &Signals) {
    let (newest, logs) = (signals.newest, signals.logs);
    let Some(snapshot) = newest.filter(|s| !s.devices.is_empty()) else {
        let reason = match newest {
            Some(_) => "the newest snapshot has no device",
            None => "no snapshot is recorded",
        };
        report.unknown(STICKY, reason.to_string());
        return;
    };
    let nodes: Vec<Node> = snapshot
        .devices
        .iter()
        .map(|device| Node {
            device,
            radios: radio::radios(device),
        })
        .collect();
    // A device with unknown radios can be an AP.
    let aps = nodes
        .iter()
        .filter(|n| n.radios.is_err() || ap_count(std::slice::from_ref(*n)) > 0);
    if ap_count(&nodes) < 2 {
        for node in aps {
            if let Err(why) = &node.radios {
                report.unknown(STICKY, format!("{}: {why}", node.name()));
            }
        }
        return;
    }
    if !signals.samples().any {
        report.unknown(
            STICKY,
            "no log shows the signal at a roam: DAWN with 802.11k beacon reports, or usteer \
             with event_log_types, gives it. Do not install one only for this"
                .to_string(),
        );
        return;
    }
    let (mut total, mut most_client, mut most_ap, mut judged) = (0, 0, 0, false);
    for (mac, client) in roams(logs) {
        let list: Vec<Roam> = client.chains.into_iter().flatten().collect();
        total += list.len();
        let views = signals.views(&mac, &list);
        most_client = most_client.max(views[0].len());
        most_ap = most_ap.max(views[1].len());
        let Some((chosen, view)) = choose(views) else {
            continue;
        };
        judged = true;
        judge(report, &mac, list.len(), &chosen, view);
    }
    if total == 0 {
        for node in aps {
            coverage(report, STICKY, node.name(), logs, snapshot.taken_ms);
        }
    } else if !judged {
        report.unknown(
            STICKY,
            format!(
                "{total} roams, but no client has {MIN_PAIRS} with a signal before and after; \
                 most for one client: {most_client} as the client hears the APs, {most_ap} as \
                 the APs hear it"
            ),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The levels one after the other, as the text above `pair` says it.
    fn slow(at: u64, left: &Levels, joined: &Levels) -> Option<(f64, f64)> {
        let near = |t: u64| t.abs_diff(at) <= NEAR_MS;
        let before = left.iter().filter(|(t, _)| *t <= at && near(*t));
        let after = joined.iter().filter(|(t, _)| near(*t));
        Some((
            before.max_by_key(|(t, _)| *t)?.1,
            after.min_by_key(|(t, _)| (t.abs_diff(at), *t < at))?.1,
        ))
    }

    #[test]
    fn the_levels_near_a_roam_are_found() {
        // Some have the same time, and some are at the limit of 30 seconds.
        let levels = |start: u64, step: u64| -> Levels {
            (0..40u32)
                .map(|n| (start + u64::from(n / 2) * step, -f64::from(n)))
                .collect()
        };
        let lists = [
            Vec::new(),
            levels(0, 5_000),
            levels(100_000, 7_000),
            levels(70_000, 30_000),
        ];
        let mut found = 0;
        for left in &lists {
            for joined in &lists {
                for at in (0..700_000).step_by(1_000) {
                    let fast = pair(at, Some(left), Some(joined)).map(|p| (p.before, p.after));
                    assert_eq!(fast, slow(at, left, joined), "{at}");
                    found += usize::from(fast.is_some());
                }
            }
        }
        assert!(found > 500);
        assert!(pair(1, None, Some(&lists[1])).is_none());
    }
}
