//! Deterministic rules over recorded data. No I/O and no clock.

mod applied;
mod capacity;
mod clients;
pub(crate) use clients::{BETTER_DB, BUSY_PERCENT, bssids, one_each, ssids};
mod compare;
mod coverage;
mod events;
mod governance;
mod health;
mod load;
mod machine;
mod neighbors;
mod poe;
mod roam_signal;
mod site;

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::events::{DeviceLog, ParsedLog};
use crate::moving::{Owner, Seen};
use crate::parallel;
use crate::radio::{self, Radio};
use crate::record::{DeviceSnapshot, FetchOutcome, Snapshot};
use crate::registry::{self, Source};
use crate::series;
use crate::store::RunRecord;
use crate::thresholds::Thresholds;
use crate::types::Mac;
use crate::types::utc;

pub use compare::{Delta, compare};

const BEHIND: &str = "governance.collector_behind_binary";
const TRANSPORT: &str = "governance.collector_transport_failures";
/// Not a rule: a part of the record that could not be read, such as a damaged snapshot.
pub const STORE: &str = "store";
/// How many of the newest snapshots are judged: 25 hours at one each 15 minutes, so that a
/// daily pattern is seen once.
pub const WINDOW: usize = 100;
/// The collector is judged by its newest runs and snapshots only.
const COLLECTOR_WINDOW: usize = 50;
/// How far back the logs are judged. Radar and roaming problems do not show each day.
pub const EVENT_WINDOW_MS: u64 = 7 * 86_400_000;
const MIN_RUNS: usize = 5;
/// A share of failures at or above this is a finding.
const FAILURE_PERCENT: usize = 10;
/// One failure alone is never a finding.
const MIN_FAILURES: usize = 2;

/// Every rule id that `check` can report. A new rule needs a line here and a section in
/// `skills/wrtscope/references/rules.md`.
pub const RULES: [&str; 46] = [
    governance::CHANNEL_AUTO,
    governance::CHANNEL,
    governance::WIDTH,
    governance::TX_POWER,
    governance::BAND_IMBALANCE,
    governance::OVERLAP_2G,
    governance::MIN_RSSI,
    governance::ROAMING,
    governance::HYGIENE,
    governance::OPTIMIZER,
    governance::FIRMWARE,
    events::DFS,
    BEHIND,
    TRANSPORT,
    capacity::OVERLAP,
    neighbors::STRONG,
    load::UNEVEN,
    load::WIDE,
    coverage::CLASSIFICATION,
    health::UPLINK,
    poe::BUDGET,
    clients::AP_RETRY,
    clients::RADIO_RETRY,
    clients::AIRTIME,
    clients::SILENT,
    clients::RADIO_BUSY,
    clients::SIGNAL,
    clients::LOW_RATE,
    clients::CLIENT_RETRY,
    clients::ALTERNATE,
    machine::SPEED,
    machine::PORT_ERRORS,
    machine::CPU,
    machine::HEAT,
    machine::REBOOT,
    machine::MESH,
    load::MEMORY,
    events::PING_PONG,
    roam_signal::STICKY,
    events::WAN,
    site::SSID_DIFFERS,
    site::COUNTRY,
    site::CLOCK,
    site::SHARED_UPLINK,
    applied::NOT_APPLIED,
    STORE,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Warn,
}

/// A finding always says what was seen and what would prove it wrong. Private fields and one
/// constructor keep it so.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    rule: &'static str,
    severity: Severity,
    summary: String,
    evidence: Vec<String>,
    falsifier: String,
    /// What makes this the same finding as one of another day: the summary without what
    /// changes all the time.
    #[serde(skip)]
    key: String,
}

/// A rule that could not decide, and why. Never shown as healthy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Indeterminate {
    pub rule: &'static str,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct Report {
    pub findings: Vec<Finding>,
    pub indeterminate: Vec<Indeterminate>,
    /// The clients that go back and forth and are expected to move, with the reason. Their longer
    /// visits are no finding.
    pub moving: BTreeMap<Mac, String>,
}

impl Finding {
    /// `None` if `evidence` is empty, or if `falsifier` or any evidence line is blank.
    #[must_use]
    pub fn new(
        rule: &'static str,
        severity: Severity,
        summary: String,
        evidence: Vec<String>,
        falsifier: String,
    ) -> Option<Self> {
        let blank = |text: &String| text.trim().is_empty();
        if evidence.is_empty() || evidence.iter().any(blank) || blank(&falsifier) {
            return None;
        }
        Some(Self {
            rule,
            severity,
            key: summary.clone(),
            summary,
            evidence,
            falsifier,
        })
    }

    #[must_use]
    pub fn rule(&self) -> &'static str {
        self.rule
    }

    #[must_use]
    pub fn severity(&self) -> Severity {
        self.severity
    }

    #[must_use]
    pub fn summary(&self) -> &str {
        &self.summary
    }

    #[must_use]
    pub fn evidence(&self) -> &[String] {
        &self.evidence
    }

    #[must_use]
    pub fn falsifier(&self) -> &str {
        &self.falsifier
    }
}

/// The evidence line for the time span. `times` is oldest first.
fn window(what: &str, times: impl IntoIterator<Item = u64>) -> String {
    let mut times = times.into_iter();
    match times.next() {
        Some(first) => {
            let last = times.last().unwrap_or(first);
            format!("{what} window: {} to {}", utc(first), utc(last))
        }
        None => format!("{what} window: time unknown"),
    }
}

fn over_line(failed: usize, total: usize) -> bool {
    failed >= MIN_FAILURES && failed * 100 >= total * FAILURE_PERCENT
}

impl Report {
    fn find(
        &mut self,
        rule: &'static str,
        severity: Severity,
        summary: String,
        evidence: Vec<String>,
        falsifier: &str,
    ) {
        self.findings.extend(Finding::new(
            rule,
            severity,
            summary,
            evidence,
            falsifier.to_string(),
        ));
    }

    fn unknown(&mut self, rule: &'static str, reason: String) {
        self.indeterminate.push(Indeterminate { rule, reason });
    }

    /// Sources that the newest snapshot never planned: an older collector wrote it.
    fn collector_behind(&mut self, snapshots: &[Snapshot]) {
        let Some(newest) = snapshots.last() else {
            self.unknown(BEHIND, "no snapshot is recorded".to_string());
            return;
        };
        let plan: Vec<String> = registry::device_plan().iter().map(Source::name).collect();
        for device in &newest.devices {
            if device.connect_error.is_some() {
                let reason = format!("{}: the newest snapshot has no connection", device.name);
                self.unknown(BEHIND, reason);
                continue;
            }
            let planned: BTreeSet<&String> = device.planned.iter().collect();
            let missing: Vec<&str> = plan
                .iter()
                .filter(|s| !planned.contains(s))
                .map(String::as_str)
                .collect();
            if missing.is_empty() {
                continue;
            }
            self.find(
                BEHIND,
                Severity::Info,
                format!("{}: the collector is older than this binary", device.name),
                vec![
                    format!(
                        "{} of {} sources were not planned: {}",
                        missing.len(),
                        plan.len(),
                        missing.join(", ")
                    ),
                    format!(
                        "collector {}, this binary {}",
                        newest.collector,
                        crate::collector_id()
                    ),
                    window("snapshot", [newest.taken_ms]),
                ],
                "A new snapshot from the scheduled collector that plans these sources \
                 disproves this.",
            );
        }
    }

    /// Devices that too many runs could not reach.
    fn failed_runs(&mut self, runs: &[RunRecord]) {
        let mut failed: BTreeMap<&str, usize> = BTreeMap::new();
        for run in runs {
            let devices: BTreeSet<&str> = run.failed_devices.iter().map(String::as_str).collect();
            for device in devices {
                *failed.entry(device).or_default() += 1;
            }
        }
        for (device, count) in failed {
            if over_line(count, runs.len()) {
                self.find(
                    TRANSPORT,
                    Severity::Warn,
                    format!("{device}: collection runs often cannot reach it"),
                    vec![
                        format!("{count} of {} runs failed for this device", runs.len()),
                        window("run", runs.iter().filter_map(|r| r.started_ms)),
                    ],
                    "The next runs reaching the device, so that the share falls below 10%, \
                     disproves this.",
                );
            }
        }
    }

    /// Single requests that fail in transport.
    fn failed_records(&mut self, snapshots: &[Snapshot]) {
        let mut counts: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
        for device in snapshots.iter().flat_map(|s| &s.devices) {
            let entry = counts.entry(&device.name).or_default();
            for record in &device.records {
                entry.1 += 1;
                if matches!(record.outcome, FetchOutcome::Failed { .. }) {
                    entry.0 += 1;
                }
            }
        }
        for (device, (failed, total)) in counts {
            if over_line(failed, total) {
                self.find(
                    TRANSPORT,
                    Severity::Warn,
                    format!("{device}: many requests fail"),
                    vec![
                        format!("{failed} of {total} requests failed"),
                        window("snapshot", snapshots.iter().map(|s| s.taken_ms)),
                    ],
                    "Later snapshots in which fewer than 10% of requests fail disprove this.",
                );
            }
        }
    }

    /// Refused calls are not transport failures. They show that the ACL is incomplete. A later
    /// answer settles them: the ACL was changed, or the device has nothing to refuse. A failure is
    /// no answer.
    fn denied(&mut self, snapshots: &[Snapshot]) {
        let mut counts: BTreeMap<(&str, &str), usize> = BTreeMap::new();
        for device in snapshots.iter().flat_map(|s| &s.devices) {
            for record in &device.records {
                let call = (device.name.as_str(), record.source.as_str());
                match record.outcome {
                    FetchOutcome::Denied => *counts.entry(call).or_default() += 1,
                    FetchOutcome::Ok | FetchOutcome::Absent => {
                        counts.remove(&call);
                    }
                    FetchOutcome::Failed { .. } => {}
                }
            }
        }
        if counts.is_empty() {
            return;
        }
        let sources: BTreeSet<&str> = counts.keys().map(|(_, source)| *source).collect();
        let mut evidence: Vec<String> = counts
            .iter()
            .map(|((device, source), n)| format!("{device}: {source} refused {n} times"))
            .collect();
        evidence.push(window("snapshot", snapshots.iter().map(|s| s.taken_ms)));
        let summary = format!(
            "the ACL is incomplete, refused: {}",
            sources.into_iter().collect::<Vec<_>>().join(", ")
        );
        self.find(
            TRANSPORT,
            Severity::Info,
            summary,
            evidence,
            "A snapshot after the ACL from `wrtscope config acl` is installed (with --neighbors \
             or --ping if you use them), with none of these refused, disproves this.",
        );
    }
}

/// The rules that judge radios. A device with unknown radios is INDET in each.
const RADIO_RULES: [&str; 17] = [
    governance::CHANNEL_AUTO,
    governance::CHANNEL,
    governance::WIDTH,
    governance::TX_POWER,
    governance::BAND_IMBALANCE,
    governance::OVERLAP_2G,
    governance::MIN_RSSI,
    governance::HYGIENE,
    governance::OPTIMIZER,
    capacity::OVERLAP,
    neighbors::STRONG,
    site::SSID_DIFFERS,
    site::COUNTRY,
    site::SHARED_UPLINK,
    applied::NOT_APPLIED,
    load::UNEVEN,
    load::WIDE,
];
/// The rules that judge the newest snapshot only, and the radio rules that need its radios.
const SNAPSHOT_RULES: [&str; 23] = [
    governance::CHANNEL_AUTO,
    governance::CHANNEL,
    governance::WIDTH,
    governance::TX_POWER,
    governance::BAND_IMBALANCE,
    governance::OVERLAP_2G,
    governance::MIN_RSSI,
    governance::ROAMING,
    governance::HYGIENE,
    governance::OPTIMIZER,
    governance::FIRMWARE,
    capacity::OVERLAP,
    neighbors::STRONG,
    load::UNEVEN,
    load::WIDE,
    coverage::CLASSIFICATION,
    health::UPLINK,
    poe::BUDGET,
    site::SSID_DIFFERS,
    site::COUNTRY,
    site::CLOCK,
    site::SHARED_UPLINK,
    applied::NOT_APPLIED,
];

/// One device of the newest snapshot, with its radios or why they are unknown.
struct Node<'a> {
    device: &'a DeviceSnapshot,
    radios: Result<Vec<Radio>, String>,
}

impl Node<'_> {
    fn name(&self) -> &str {
        &self.device.name
    }

    /// Radios that are enabled and have an interface. Empty when the radios are unknown.
    fn active(&self) -> impl Iterator<Item = &Radio> {
        self.radios
            .iter()
            .flatten()
            .filter(|r| !r.disabled && !r.ifaces.is_empty())
    }
}

/// Devices with at least one radio that has an AP interface.
fn ap_count(nodes: &[Node]) -> usize {
    nodes
        .iter()
        .filter(|n| n.active().any(|r| r.ifaces.iter().any(|i| i.mode == "ap")))
        .count()
}

fn snapshot_rules(
    report: &mut Report,
    recent: &[Snapshot],
    tracks: &[series::Track],
    logs: &[ParsedLog],
    limits: &Thresholds,
) {
    let newest = recent.last();
    let devices = newest.map_or(&[][..], |s| &s.devices);
    if devices.is_empty() {
        let reason = match newest {
            Some(_) => "the newest snapshot has no device",
            None => "no snapshot is recorded",
        };
        for rule in SNAPSHOT_RULES {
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
    for rule in RADIO_RULES {
        for node in &nodes {
            if let Err(why) = &node.radios {
                report.unknown(rule, format!("{}: {why}", node.name()));
            }
        }
    }
    governance::run(report, &nodes, logs, limits);
    capacity::run(report, &nodes, tracks, recent, limits.airtime_not_self_pct);
    neighbors::run(report, &nodes, tracks, recent, limits);
    load::radio_rules(report, &nodes, tracks, recent, limits);
    coverage::run(report, &nodes);
    health::run(report, &nodes);
    poe::run(report, &nodes);
    site::run(report, &nodes);
    applied::run(report, &nodes);
}

/// What the snapshots between `EVENT_WINDOW_MS` and `WINDOW` show about the clients. Most reports do
/// not need it, so it is read only on demand, and only for some clients.
pub type Older<'a> = &'a (dyn Fn(&BTreeSet<Mac>) -> Seen + Sync);

/// Runs all rules with the default limits.
#[must_use]
pub fn run(snapshots: &[Snapshot], runs: &[RunRecord], logs: &[DeviceLog]) -> Report {
    run_with(
        snapshots,
        runs,
        logs,
        &Thresholds::default(),
        &Owner::default(),
    )
}

/// Runs all rules. `snapshots` and `runs` are oldest first. `logs` has the devices of the
/// newest snapshot whose log was read. `owner` says which clients move.
#[must_use]
pub fn run_with(
    snapshots: &[Snapshot],
    runs: &[RunRecord],
    logs: &[DeviceLog],
    limits: &Thresholds,
    owner: &Owner,
) -> Report {
    run_after(&Seen::only, snapshots, runs, logs, limits, owner)
}

/// As `run_with`, when there are older snapshots.
#[must_use]
pub fn run_after(
    older: Older,
    snapshots: &[Snapshot],
    runs: &[RunRecord],
    logs: &[DeviceLog],
    limits: &Thresholds,
    owner: &Owner,
) -> Report {
    let report = judge(older, snapshots, runs, logs, limits, owner);
    debug_assert_eq!(
        report,
        judge(
            older,
            &series::thinned(snapshots),
            runs,
            logs,
            limits,
            owner
        ),
        "a rule reads something that `series::Rules` leaves out"
    );
    report
}

fn judge(
    older: Older,
    snapshots: &[Snapshot],
    runs: &[RunRecord],
    logs: &[DeviceLog],
    limits: &Thresholds,
    owner: &Owner,
) -> Report {
    let recent = &snapshots[snapshots.len().saturating_sub(WINDOW)..];
    let collected = &snapshots[snapshots.len().saturating_sub(COLLECTOR_WINDOW)..];
    let runs = &runs[runs.len().saturating_sub(COLLECTOR_WINDOW)..];
    let mut report = Report::default();
    report.collector_behind(recent);
    if runs.len() < MIN_RUNS {
        report.unknown(
            TRANSPORT,
            format!("{} runs are recorded, {MIN_RUNS} are needed", runs.len()),
        );
    } else {
        report.failed_runs(runs);
        report.failed_records(collected);
    }
    report.denied(collected);
    let tracks = series::tracks(recent);
    let since = recent
        .last()
        .map_or(0, |s| s.taken_ms.saturating_sub(EVENT_WINDOW_MS));
    let logs = events::recent(logs, since);
    let signals = roam_signal::Signals::new(recent.last(), &logs);
    // They do not depend on each other. The report has their order.
    let groups: [&(dyn Fn(&mut Report) + Sync); 5] = [
        &|report| snapshot_rules(report, recent, &tracks, &logs, limits),
        &|report| clients::run(report, &tracks, limits),
        &|report| {
            machine::run(report, &tracks, limits);
            load::memory(report, &tracks);
        },
        &|report| {
            let limit = limits.roam_ping_pong_count;
            let moving = events::Moving::new(owner, &tracks, older);
            events::run(report, recent, &logs, limit, &moving, &signals);
        },
        &|report| roam_signal::run(report, &signals),
    ];
    for part in parallel::map(&groups, |rules| {
        let mut part = Report::default();
        rules(&mut part);
        part
    }) {
        report.findings.extend(part.findings);
        report.indeterminate.extend(part.indeterminate);
        report.moving.extend(part.moving);
    }
    report
}
