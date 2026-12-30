//! `wrtscope events`: what the recorded logs show, oldest first.

use std::fmt::Write as _;

use anyhow::{Result, bail};
use serde::Serialize;
use wrtscope::events::{DeviceLog, Event, Gap, ParsedLog, SAME_WRITE_MS, roams};
use wrtscope::parallel;
use wrtscope::terminal::sanitize;
use wrtscope::types::utc;

use super::diff::{DAY_MS, cutoff};
use super::{CLEAN, Ctx, identities, json, log_of};

/// Logins that are the same within this time are one line.
const REPEAT_MS: u64 = 3_600_000;
const NO_LOG: &str = "no log is recorded, run collect --events";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum What {
    Login {
        how: &'static str,
        user: String,
        address: String,
        times: usize,
    },
    Radar {
        ifname: String,
        mhz: Option<u64>,
    },
    Link {
        interface: String,
    },
    /// From the audit helper.
    Write {
        package: String,
        removed: bool,
    },
    Roam {
        mac: String,
        from_device: String,
    },
    /// `why` is `None` when a read is missing from the store.
    Gap {
        incomplete_from: Option<String>,
        incomplete_to: String,
        why: Option<Gap>,
    },
}

impl What {
    fn text(&self) -> (&'static str, String) {
        match self {
            Self::Login {
                how,
                user,
                address,
                times,
            } => {
                let mut text = format!("{how} {user} from {address}");
                if *times > 1 {
                    text = format!("{text} ({times} times)");
                }
                ("login", text)
            }
            Self::Radar { ifname, mhz } => {
                let mhz = mhz.map_or("frequency unknown".to_string(), |m| format!("{m} MHz"));
                ("radar", format!("{ifname} {mhz}"))
            }
            Self::Link { interface } => ("link", format!("{interface} lost")),
            Self::Write { package, removed } => {
                let what = if *removed { "removed" } else { "written" };
                ("write", format!("/etc/config/{package} {what}"))
            }
            Self::Roam { mac, from_device } => ("roam", format!("{mac} from {from_device}")),
            Self::Gap {
                incomplete_from,
                incomplete_to,
                why,
            } => {
                let span = match incomplete_from {
                    Some(from) => format!("from {from} to {incomplete_to}"),
                    None => format!("before {incomplete_to}"),
                };
                let why = match why {
                    Some(Gap::Lost { entries }) => format!("{entries} entries were lost"),
                    Some(Gap::Restarted) => "the log started again".to_string(),
                    None => "a read is missing".to_string(),
                };
                ("gap", format!("the log is not complete {span}: {why}"))
            }
        }
    }
}

#[derive(Serialize)]
struct Row {
    #[serde(skip)]
    time_ms: u64,
    /// `None` when only `before` is known.
    at: Option<String>,
    before: Option<String>,
    device: String,
    #[serde(flatten)]
    what: What,
}

impl Row {
    fn new(device: &str, at_ms: Option<u64>, before_ms: u64, what: What) -> Self {
        Self {
            time_ms: at_ms.unwrap_or(before_ms),
            at: at_ms.map(utc),
            before: at_ms.is_none().then(|| utc(before_ms)),
            device: device.to_string(),
            what,
        }
    }
}

#[derive(Serialize)]
struct Summary {
    device: String,
    log: bool,
    since: String,
    /// `None` when there is no log, or no time to judge.
    complete_percent: Option<u64>,
    gaps: usize,
    /// Lines of a known kind that were not understood.
    unreadable_lines: usize,
}

impl Summary {
    fn text(&self) -> String {
        let Self {
            device,
            since,
            gaps,
            unreadable_lines,
            ..
        } = self;
        if !self.log {
            return format!("{device}: no log is recorded");
        }
        let share = self
            .complete_percent
            .map_or("an unknown part".to_string(), |p| format!("{p}%"));
        let mut text =
            format!("{device}: log complete for {share} of the time since {since}, {gaps} gaps");
        if *unreadable_lines > 0 {
            text = format!("{text}, {unreadable_lines} lines not understood");
        }
        text
    }
}

#[derive(Serialize)]
struct Output {
    events: Vec<Row>,
    devices: Vec<Summary>,
}

/// The part of `since..until` that the log proves. `until` is the newest read of all logs.
/// Rounded down, so that 100 means all of it.
fn percent(log: &DeviceLog, since: u64, until: u64) -> Option<u64> {
    let mut position = since;
    let mut covered = 0;
    for (from, to) in log.proven() {
        covered += to.saturating_sub(from.max(position));
        position = position.max(to);
    }
    (covered * 100).checked_div(until.saturating_sub(since))
}

/// The breaks in the proven time, by the same rule as `DeviceLog::proven`.
fn gaps(log: &DeviceLog, since: u64) -> Vec<Row> {
    let mut rows = Vec::new();
    let mut read: Option<u64> = None;
    for batch in &log.batches {
        let before = read.replace(batch.read_ms);
        let to = batch.covers_from_ms;
        let broken = batch.gap.is_some() || before.is_some_and(|b| b != to);
        if broken && to > since {
            let from = before.map(|b| b.min(to));
            let what = What::Gap {
                incomplete_from: from.map(utc),
                incomplete_to: utc(to),
                why: batch.gap.clone(),
            };
            rows.push(Row::new(&log.name, Some(from.unwrap_or(to)), to, what));
        }
    }
    rows
}

/// The logins, writes, radar events and lost links of one device, and the number of lines that were not
/// understood.
fn entries(log: &ParsedLog, since: u64) -> (Vec<Row>, usize) {
    let mut rows = Vec::new();
    let mut unreadable = 0;
    for placed in &log.events {
        if placed.at_ms.unwrap_or(placed.before_ms) < since {
            continue;
        }
        let what = match &placed.event {
            Event::Login { user, from, how } => What::Login {
                how,
                user: user.clone(),
                address: from.clone(),
                times: 1,
            },
            Event::Radar { ifname, mhz } => What::Radar {
                ifname: ifname.to_string(),
                mhz: *mhz,
            },
            Event::InterfaceLost { interface } => What::Link {
                interface: interface.clone(),
            },
            Event::Written { package, removed } => What::Write {
                package: package.clone(),
                removed: *removed,
            },
            Event::Unreadable => {
                unreadable += 1;
                continue;
            }
            Event::Connected { .. } | Event::Disconnected { .. } | Event::Heard { .. } => continue,
        };
        rows.push(Row::new(&log.name, placed.at_ms, placed.before_ms, what));
    }
    merge_writes(&mut rows);
    (rows, unreadable)
}

/// One line for the lines of one write. `rows` are of one device, oldest first.
fn merge_writes(rows: &mut Vec<Row>) {
    rows.dedup_by(|next, first| {
        matches!(first.what, What::Write { .. })
            && first.what == next.what
            && next.time_ms.saturating_sub(first.time_ms) < SAME_WRITE_MS
    });
}

/// One line for the same login within one hour of the first. `rows` are oldest first.
fn merge_logins(rows: Vec<Row>) -> Vec<Row> {
    let mut out: Vec<Row> = Vec::new();
    for row in rows {
        let same = out.iter_mut().find_map(|first| {
            let near = first.device == row.device
                && first.at.is_some() == row.at.is_some()
                && row.time_ms.saturating_sub(first.time_ms) <= REPEAT_MS;
            match (&mut first.what, &row.what) {
                (
                    What::Login {
                        how,
                        user,
                        address,
                        times,
                    },
                    What::Login {
                        how: h,
                        user: u,
                        address: a,
                        ..
                    },
                ) if near && how == h && user == u && address == a => Some(times),
                _ => None,
            }
        });
        match same {
            Some(times) => *times += 1,
            None => out.push(row),
        }
    }
    out
}

pub(super) fn run(
    ctx: &Ctx,
    out: &mut String,
    device: Option<&str>,
    since: Option<&str>,
    as_json: bool,
) -> Result<u8> {
    let inventory = ctx.inventory()?;
    let Some(store) = ctx.store()? else {
        bail!(NO_LOG);
    };
    let list = store.list()?;
    let Some(newest) = list.last() else {
        bail!("no snapshot is recorded, run collect: the logs are found by the snapshots");
    };
    let names = inventory.devices.iter().map(|d| d.name.clone());
    let ids = identities(ctx, &store, &list, names)?;
    if let Some(name) = device
        && !ids.contains_key(name)
    {
        bail!("no device {name:?} is known");
    }
    let load = |from: u64| -> Result<Vec<DeviceLog>> {
        let mut logs = Vec::new();
        for (name, id) in &ids {
            if let Some(id) = id {
                logs.extend(log_of(&store, name, id, from)?);
            }
        }
        Ok(logs)
    };
    let mut from = newest
        .taken_ms
        .saturating_sub(wrtscope::check::EVENT_WINDOW_MS);
    let mut logs = load(from)?;
    if logs.is_empty() {
        from = 0;
        logs = load(from)?;
    }
    let read = logs.iter().filter_map(|l| l.batches.last());
    let Some(until) = read.map(|b| b.read_ms).max() else {
        bail!(NO_LOG);
    };
    let since = match since {
        Some(when) => cutoff(when, until)?,
        None => until.saturating_sub(DAY_MS),
    };
    // One day more, so that the gap before the first read is seen.
    if since.saturating_sub(DAY_MS) < from {
        logs = load(since.saturating_sub(DAY_MS))?;
    }

    let parsed = parallel::map(&logs, |log| log.parsed(0));
    let shown = |name: &str| device.is_none_or(|d| d == name);
    let mut rows = Vec::new();
    let mut devices = Vec::new();
    for name in ids.keys().filter(|n| shown(n)) {
        let mut summary = Summary {
            device: name.clone(),
            log: false,
            since: utc(since),
            complete_percent: None,
            gaps: 0,
            unreadable_lines: 0,
        };
        if let Some((log, parsed)) = logs.iter().zip(&parsed).find(|(l, _)| l.name == *name) {
            let holes = gaps(log, since);
            let (events, unreadable) = entries(parsed, since);
            summary.log = true;
            summary.complete_percent = percent(log, since, until);
            summary.gaps = holes.len();
            summary.unreadable_lines = unreadable;
            rows.extend(holes);
            rows.extend(events);
        }
        devices.push(summary);
    }
    // All logs are needed here: a roam has two devices.
    for (mac, roams) in roams(&parsed) {
        for roam in roams.chains.into_iter().flatten() {
            let name = |index: usize| logs.get(index).map(|l| l.name.as_str());
            let (Some(old), Some(new)) = (name(roam.from), name(roam.to)) else {
                continue;
            };
            if roam.at_ms >= since && (shown(old) || shown(new)) {
                let what = What::Roam {
                    mac: mac.to_string(),
                    from_device: old.to_string(),
                };
                rows.push(Row::new(new, Some(roam.at_ms), roam.at_ms, what));
            }
        }
    }
    // At the same time, "before" goes first.
    rows.sort_by(|a, b| {
        (a.time_ms, a.at.is_some(), &a.device).cmp(&(b.time_ms, b.at.is_some(), &b.device))
    });
    let events = merge_logins(rows);

    if as_json {
        json(out, &Output { events, devices })?;
    } else {
        for row in &events {
            let time = match (&row.at, &row.before) {
                (Some(at), _) => at.clone(),
                (None, before) => format!("before {}", before.as_deref().unwrap_or("unknown")),
            };
            let (kind, text) = row.what.text();
            let line = format!("{time}  {}  {kind:<9}{text}", row.device);
            writeln!(out, "{}", sanitize(&line))?;
        }
        for summary in &devices {
            writeln!(out, "{}", sanitize(&summary.text()))?;
        }
    }
    Ok(CLEAN)
}
