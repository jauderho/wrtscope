//! `wrtscope history`: every change between consecutive snapshots, oldest first.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use anyhow::{Result, bail};
use serde::Serialize;
use serde_json::Map;
use wrtscope::diff::{Change, addresses, carry, diff, is_compared, read_ms};
use wrtscope::events::DeviceLog;
use wrtscope::record::{DeviceSnapshot, Snapshot};
use wrtscope::store::{Store, StoreError, Unparsed};
use wrtscope::types::{Mac, utc};

use super::diff::{DAY_MS, Labeled, Only, cutoff, write_changes, write_limits, write_note};
use super::{CLEAN, CONTENT, Ctx, batch, json, ledger, log_of, warn};

#[derive(Serialize)]
struct Window {
    from: String,
    to: String,
    changes: Vec<Labeled>,
}

#[derive(Serialize)]
struct Output {
    windows: Vec<Window>,
    notes: Vec<String>,
}

/// The changes of one window, before the logs are loaded.
struct Found {
    start: u64,
    /// The newer snapshot, without the data that the labels do not use.
    new: Snapshot,
    changes: Vec<(Change, Option<Mac>)>,
}

/// The snapshot before, as text. Most snapshots say the same as the one before.
struct Previous {
    text: Unparsed,
    /// It also said the same as the one before it, and the two are compared. Then another one with
    /// this content gives nothing new.
    settled: bool,
    /// It was not compared, so its times are not in the older side of the next comparison yet.
    repeated: bool,
}

/// The time fields of `snapshot`. A full snapshot for each window uses too much memory.
fn times(snapshot: &Snapshot) -> Snapshot {
    let mut out = Snapshot {
        devices: Vec::new(),
        ..snapshot.clone()
    };
    for device in &snapshot.devices {
        out.devices.push(DeviceSnapshot {
            name: device.name.clone(),
            id: device.id.clone(),
            role: String::new(),
            connect_error: None,
            clock_skew_ms: None,
            planned: Vec::new(),
            records: device.records.clone(),
            responses: Map::new(),
        });
    }
    out
}

fn id_of(snapshot: &Snapshot, name: &str) -> Option<Mac> {
    snapshot.devices.iter().find(|d| d.name == name)?.id.clone()
}

/// Loads each log once, from one day before the oldest window, and labels the changes.
fn label(store: &Store, found: Vec<Found>) -> Result<Vec<Window>> {
    let from = found.iter().map(|f| f.start).min().unwrap_or_default();
    let mut logs: BTreeMap<Mac, Option<DeviceLog>> = BTreeMap::new();
    for window in &found {
        for (change, id) in &window.changes {
            if let Some(id) = id
                && !logs.contains_key(id)
            {
                let log = log_of(store, &change.device, id, from.saturating_sub(DAY_MS))?;
                logs.insert(id.clone(), log);
            }
        }
    }
    let predictions = if found.iter().any(|f| !f.changes.is_empty()) {
        ledger(store)?.0
    } else {
        Vec::new()
    };
    Ok(found
        .into_iter()
        .map(
            |Found {
                 start,
                 new,
                 changes,
             }| Window {
                from: utc(start),
                to: utc(new.taken_ms),
                changes: changes
                    .into_iter()
                    .map(|(change, id)| {
                        let id = id.as_ref();
                        let log = id.and_then(|id| logs.get(id)?.as_ref());
                        Labeled::new(change, log, &predictions, id, start, &new)
                    })
                    .collect(),
            },
        )
        .collect())
}

/// Each note once, with the first time window that had it.
#[derive(Default)]
struct Notes(Vec<(String, Option<String>)>);

impl Notes {
    fn add(&mut self, note: String, window: Option<String>) {
        if !self.0.iter().any(|(known, _)| *known == note) {
            self.0.push((note, window));
        }
    }

    fn lines(self) -> Vec<String> {
        self.0
            .into_iter()
            .map(|(note, window)| match window {
                Some(window) => format!("{note} (first {window})"),
                None => note,
            })
            .collect()
    }
}

pub(super) fn run(
    ctx: &Ctx,
    out: &mut String,
    device: Option<&str>,
    pattern: Option<&str>,
    since: Option<&str>,
    as_json: bool,
) -> Result<u8> {
    let (store, list) = ctx.snapshots()?;
    let Some(newest) = list.last().filter(|_| list.len() >= 2) else {
        bail!("fewer than two snapshots are recorded");
    };
    let cutoff = since
        .map(|when| cutoff(when, newest.taken_ms))
        .transpose()?;
    let only = match device {
        Some(name) => {
            let mut only = Only::new(name);
            // The newest MAC of this name, so that data from before a rename is included.
            for reference in list.iter().rev() {
                match store.load(reference) {
                    Ok(snapshot) => only.learn(&snapshot),
                    Err(StoreError::Damaged { .. }) => {}
                    Err(error) => return Err(error.into()),
                }
                if only.knows_an_id() {
                    break;
                }
            }
            Some(only)
        }
        None => None,
    };

    let mut last: Option<Snapshot> = None;
    let mut previous: Option<Previous> = None;
    let mut found = Vec::new();
    let mut notes = Notes::default();
    let mut readable = 0usize;
    let mut device_seen = false;
    let mut address_seen = false;
    let read = list.chunks(batch(&store, &list)).flat_map(|batch| {
        for reference in batch {
            ctx.step(&format!("loading {}", reference.path.display()));
        }
        let texts = store.read_all(batch, |reference| store.load_text(reference, is_compared));
        batch.iter().zip(texts)
    });
    for (reference, text) in read {
        let in_range = cutoff.is_none_or(|c| reference.taken_ms > c);
        let same = matches!((&text, &previous), (Ok(new), Some(old)) if old.text.same_content(new));
        let text = match (text, &mut previous) {
            (Ok(text), Some(old)) if same && (old.settled || !in_range) => {
                readable += 1;
                old.text = text;
                old.repeated = true;
                continue;
            }
            (text, _) => text,
        };
        let (text, mut snapshot) = match text.and_then(|text| Ok((text.parse()?, text))) {
            Ok((snapshot, text)) => (text, snapshot),
            Err(error @ StoreError::Damaged { .. }) => {
                warn(&format!("warn: {error}"));
                if in_range {
                    let at = utc(reference.taken_ms);
                    notes.add(
                        format!("the snapshot at {at} is damaged and was not read"),
                        None,
                    );
                }
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        readable += 1;
        if let Some(only) = &only {
            only.keep(&mut snapshot);
        }
        device_seen |= !snapshot.devices.is_empty();
        if let Some(text) = pattern {
            address_seen = address_seen
                || snapshot
                    .devices
                    .iter()
                    .any(|d| addresses(d).iter().any(|a| a.contains(text)));
        }
        let next = Previous {
            text,
            settled: same && in_range,
            repeated: false,
        };
        let old = previous.replace(next).filter(|old| old.repeated);
        if let (Some(before), Some(old)) = (&mut last, old) {
            let mut newer = old.text.parse()?;
            if let Some(only) = &only {
                only.keep(&mut newer);
            }
            *before = carry(before, &newer);
        }
        let Some(before) = last.take() else {
            let empty = Snapshot {
                devices: Vec::new(),
                ..snapshot.clone()
            };
            last = Some(carry(&empty, &snapshot));
            continue;
        };
        if in_range {
            let to = utc(snapshot.taken_ms);
            let result = diff(&before, &snapshot);
            // One window for each start time: a device after an outage has an older one.
            let mut by_start: BTreeMap<u64, Vec<Change>> = BTreeMap::new();
            for change in result.changes {
                if pattern.is_none_or(|text| change.matches(text)) {
                    let start = read_ms(&before, &snapshot, &change).unwrap_or(before.taken_ms);
                    by_start.entry(start).or_default().push(change);
                }
            }
            found.extend(by_start.into_iter().map(|(start, changes)| {
                Found {
                    start,
                    new: times(&snapshot),
                    changes: changes
                        .into_iter()
                        .map(|change| {
                            let id = id_of(&snapshot, &change.device)
                                .or_else(|| id_of(&before, &change.device));
                            (change, id)
                        })
                        .collect(),
                }
            }));
            for note in result.notes {
                let window = format!("between {} and {to}", utc(before.taken_ms));
                notes.add(note, Some(window));
            }
        }
        last = Some(carry(&before, &snapshot));
    }

    if readable < 2 {
        bail!("fewer than two snapshots can be read");
    }
    if let Some(name) = device
        && !device_seen
    {
        bail!("no device {name:?} is in any snapshot");
    }
    if let Some(text) = pattern
        && !address_seen
    {
        bail!("no option in any snapshot matches {text:?}, check the spelling");
    }

    let windows = label(&store, found)?;
    let changed = !windows.is_empty();
    let notes = notes.lines();
    if as_json {
        json(out, &Output { windows, notes })?;
    } else {
        for window in &windows {
            writeln!(out, "between {} and {}", window.from, window.to)?;
            write_changes(out, &window.changes)?;
        }
        if !changed {
            writeln!(out, "no changes")?;
        }
        for note in &notes {
            write_note(out, note)?;
        }
        write_limits(out, windows.iter().flat_map(|w| &w.changes))?;
    }
    Ok(if changed { CONTENT } else { CLEAN })
}
