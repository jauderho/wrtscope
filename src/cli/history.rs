//! `wrtscope history`: every change between consecutive snapshots, oldest first.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use anyhow::{Result, bail};
use serde::Serialize;
use wrtscope::diff::{Change, addresses, carry, diff, read_ms};
use wrtscope::record::Snapshot;
use wrtscope::store::StoreError;
use wrtscope::types::utc;

use super::diff::{Only, cutoff, write_changes, write_note};
use super::{CLEAN, CONTENT, Ctx, json, warn};

#[derive(Serialize)]
struct Window {
    from: String,
    to: String,
    changes: Vec<Change>,
}

#[derive(Serialize)]
struct Output {
    windows: Vec<Window>,
    notes: Vec<String>,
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
    let mut windows = Vec::new();
    let mut notes = Notes::default();
    let mut readable = 0usize;
    let mut device_seen = false;
    let mut address_seen = false;
    for reference in &list {
        let in_range = cutoff.is_none_or(|c| reference.taken_ms > c);
        ctx.step(&format!("loading {}", reference.path.display()));
        let mut snapshot = match store.load(reference) {
            Ok(snapshot) => snapshot,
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
            windows.extend(by_start.into_iter().map(|(start, changes)| Window {
                from: utc(start),
                to: to.clone(),
                changes,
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
    }
    Ok(if changed { CONTENT } else { CLEAN })
}
