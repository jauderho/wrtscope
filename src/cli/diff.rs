//! `wrtscope diff`, and what `history` shares with it.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use anyhow::{Result, bail};
use serde::Serialize;
use serde_json::Value;
use wrtscope::diff::{Change, WHOLE_PACKAGE, diff, sent_ms};
use wrtscope::events::{DeviceLog, NO_LOGIN_LIMITS, Origin, origin, writes};
use wrtscope::ledger::{Entry, attributed};
use wrtscope::record::Snapshot;
use wrtscope::store::SnapshotRef;
use wrtscope::terminal::sanitize;
use wrtscope::types::{Mac, utc, utc_midnight};

use super::{CLEAN, CONTENT, Ctx, json, ledger, logs};

pub(super) const DAY_MS: u64 = 86_400_000;

/// `YYYY-MM-DD` or `YYYY-MM-DDThh:mm:ssZ`, as the last ms that it names.
pub(super) fn absolute(text: &str) -> Option<u64> {
    let number = |from: usize, to: usize| -> Option<u64> { text.get(from..to)?.parse().ok() };
    let (year, month, day) = (number(0, 4)?, number(5, 7)?, number(8, 10)?);
    let midnight = utc_midnight(year, month, day)?;
    // The reverse conversion refuses wrong separators and dates such as 30 February.
    if text.len() == 10 {
        return (utc(midnight) == format!("{text}T00:00:00Z")).then_some(midnight);
    }
    let ms =
        midnight + number(11, 13)? * 3_600_000 + number(14, 16)? * 60_000 + number(17, 19)? * 1000;
    (utc(ms) == text).then_some(ms + 999)
}

/// `<n>m`, `<n>h` or `<n>d` in ms.
pub(super) fn span_ms(text: &str) -> Option<u64> {
    let unit = match text.chars().last()? {
        'm' => 60_000,
        'h' => 3_600_000,
        'd' => DAY_MS,
        _ => return None,
    };
    let digits = text.get(..text.len() - 1)?;
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(digits.parse::<u64>().ok()?.saturating_mul(unit))
}

/// The time that `--since WHEN` means. A relative time counts back from `newest`.
pub(super) fn cutoff(when: &str, newest: u64) -> Result<u64> {
    let relative = span_ms(when).map(|span| newest.saturating_sub(span));
    match relative.or_else(|| absolute(when)) {
        Some(ms) => Ok(ms),
        None => bail!(
            "cannot read the time {when:?}: use <n>m, <n>h, <n>d, YYYY-MM-DD or \
             YYYY-MM-DDThh:mm:ssZ"
        ),
    }
}

/// `--device`: the name, and the MACs that had it, so that a rename does not hide data.
pub(super) struct Only<'a> {
    name: &'a str,
    ids: BTreeSet<Mac>,
}

impl<'a> Only<'a> {
    pub(super) fn new(name: &'a str) -> Self {
        Self {
            name,
            ids: BTreeSet::new(),
        }
    }

    pub(super) fn learn(&mut self, snapshot: &Snapshot) {
        let named = snapshot.devices.iter().filter(|d| d.name == self.name);
        self.ids.extend(named.filter_map(|d| d.id.clone()));
    }

    pub(super) fn knows_an_id(&self) -> bool {
        !self.ids.is_empty()
    }

    pub(super) fn keep(&self, snapshot: &mut Snapshot) {
        snapshot
            .devices
            .retain(|d| d.name == self.name || d.id.as_ref().is_some_and(|i| self.ids.contains(i)));
    }
}

/// Keyed fingerprints of secrets are never shown.
pub(super) fn scrub(text: &str) -> String {
    let mut parts = text.split("hmac:");
    let mut out = parts.next().unwrap_or_default().to_string();
    for part in parts {
        out.push_str("(secret)");
        out.push_str(part.trim_start_matches(|c: char| c.is_ascii_hexdigit()));
    }
    out
}

fn is_secret(value: Option<&Value>) -> bool {
    match value {
        Some(Value::String(s)) => s.starts_with("hmac:"),
        Some(Value::Array(items)) => items.iter().any(|v| is_secret(Some(v))),
        _ => false,
    }
}

fn line(change: &Change) -> String {
    let address = change.address();
    let shown = |v: &Option<Value>| v.as_ref().map_or("-".to_string(), Value::to_string);
    let (from, to) = (change.from.as_ref(), change.to.as_ref());
    if change.section == WHOLE_PACKAGE {
        let word = |v: Option<&Value>| v.and_then(Value::as_str).unwrap_or("-").to_string();
        return format!("~ {address}: {} -> {}", word(from), word(to));
    }
    if change.option.is_none() {
        return match from {
            None => format!("+ {address} {}", shown(&change.to)),
            Some(_) => format!("- {address} {}", shown(&change.from)),
        };
    }
    if is_secret(from) || is_secret(to) {
        let what = match (from, to) {
            (None, _) => "set",
            (_, None) => "removed",
            _ => "changed",
        };
        return format!("~ {address}: (secret {what})");
    }
    let (before, after) = (scrub(&shown(&change.from)), scrub(&shown(&change.to)));
    // A fingerprint inside a string: only the secret part differs.
    if before == after {
        format!("~ {address}: (secret changed)")
    } else {
        format!("~ {address}: {before} -> {after}")
    }
}

/// A change with what the log says about who could have made it.
#[derive(Serialize)]
pub(super) struct Labeled {
    #[serde(flatten)]
    change: Change,
    origin: Origin,
    /// When the audit helper saw a write to the file of this change.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    written: Vec<String>,
}

impl Labeled {
    /// `from` is when the older value was read. `new` has the newer value. `id` is the MAC of
    /// the device. A prediction that claims the change goes before the log.
    pub(super) fn new(
        change: Change,
        log: Option<&DeviceLog>,
        predictions: &[Entry],
        id: Option<&Mac>,
        from: u64,
        new: &Snapshot,
    ) -> Self {
        let to = sent_ms(new, &change).unwrap_or(new.taken_ms);
        let origin = match attributed(predictions, &change, id, from, to) {
            Some(entry) => Origin::Attributed {
                id: entry.id.clone(),
            },
            None => origin(log, from, to),
        };
        let written = log.map_or(Vec::new(), |log| writes(log, &change.package, from, to));
        Self {
            origin,
            written: written.into_iter().map(utc).collect(),
            change,
        }
    }

    /// The label, and then the times of the writes.
    fn reasons(&self) -> Vec<String> {
        let mut lines = vec![self.origin.to_string()];
        let file = format!("/etc/config/{}", self.change.package);
        lines.extend(match self.written.as_slice() {
            [] => None,
            [at] => Some(format!("{file} written at {at}")),
            [first, .., last] => Some(format!(
                "{file} written {} times from {first} to {last}",
                self.written.len()
            )),
        });
        lines
    }
}

/// The changes under one heading for each device. Changes with the same label and the same
/// writes are together, with these after them.
pub(super) fn write_changes(out: &mut String, changes: &[Labeled]) -> Result<()> {
    for block in changes.chunk_by(|a, b| a.change.device == b.change.device) {
        if let Some(first) = block.first() {
            writeln!(out, "{}:", sanitize(&first.change.device))?;
        }
        let mut groups: Vec<(Vec<String>, Vec<&Change>)> = Vec::new();
        for labeled in block {
            let reasons = labeled.reasons();
            match groups.iter_mut().find(|(known, _)| *known == reasons) {
                Some((_, changes)) => changes.push(&labeled.change),
                None => groups.push((reasons, vec![&labeled.change])),
            }
        }
        for (reasons, changes) in groups {
            for change in changes {
                writeln!(out, "  {}", sanitize(&scrub(&line(change))))?;
            }
            for reason in reasons {
                writeln!(out, "    {}", sanitize(&scrub(&reason)))?;
            }
        }
    }
    Ok(())
}

/// The limits of `NO LOGIN SEEN`, if that label is in `changes`.
pub(super) fn write_limits<'a>(
    out: &mut String,
    mut changes: impl Iterator<Item = &'a Labeled>,
) -> Result<()> {
    if changes.any(|l| l.origin == Origin::NoLoginSeen) {
        write_note(out, NO_LOGIN_LIMITS)?;
    }
    Ok(())
}

pub(super) fn write_note(out: &mut String, note: &str) -> Result<()> {
    writeln!(out, "note: {}", sanitize(&scrub(note)))?;
    Ok(())
}

#[derive(Serialize)]
struct Output {
    from: String,
    to: String,
    changes: Vec<Labeled>,
    notes: Vec<String>,
}

pub(super) fn run(
    ctx: &Ctx,
    out: &mut String,
    since: Option<&str>,
    device: Option<&str>,
    as_json: bool,
) -> Result<u8> {
    let (store, list) = ctx.snapshots()?;
    let [earlier @ .., newest] = list.as_slice() else {
        bail!("no snapshot is recorded");
    };
    let (Some(first), Some(previous)) = (earlier.first(), earlier.last()) else {
        bail!("only one snapshot is recorded, two are needed");
    };
    let mut note = None;
    let base: &SnapshotRef = match since {
        None => previous,
        Some(when) => {
            let cutoff = cutoff(when, newest.taken_ms)?;
            if cutoff >= newest.taken_ms {
                note = Some(format!(
                    "{when} is not before the newest snapshot: the one before it is used"
                ));
            }
            match earlier.iter().rfind(|r| r.taken_ms <= cutoff) {
                Some(found) => found,
                None => {
                    note = Some(format!(
                        "no snapshot is at or before {when}: the oldest one is used"
                    ));
                    first
                }
            }
        }
    };
    let load = |reference: &SnapshotRef| {
        ctx.step(&format!("loading {}", reference.path.display()));
        store.load(reference)
    };
    let (mut old, mut new) = (load(base)?, load(newest)?);
    if let Some(name) = device {
        let mut only = Only::new(name);
        only.learn(&old);
        only.learn(&new);
        only.keep(&mut old);
        only.keep(&mut new);
        if old.devices.is_empty() && new.devices.is_empty() {
            bail!("no device {name:?} is in these snapshots");
        }
    }
    let mut result = diff(&old, &new);
    result.notes.extend(note);
    let changed = !result.changes.is_empty();
    let logs = if changed {
        logs(&store, &new, old.taken_ms.saturating_sub(DAY_MS))?
    } else {
        Vec::new()
    };
    let predictions = if changed {
        ledger(&store)?.0
    } else {
        Vec::new()
    };
    let changes: Vec<Labeled> = result
        .changes
        .into_iter()
        .map(|change| {
            let log = logs.iter().find(|l| l.name == change.device);
            let id = [&new, &old]
                .into_iter()
                .flat_map(|s| &s.devices)
                .filter(|d| d.name == change.device)
                .find_map(|d| d.id.clone());
            Labeled::new(change, log, &predictions, id.as_ref(), old.taken_ms, &new)
        })
        .collect();
    if as_json {
        json(
            out,
            &Output {
                from: utc(old.taken_ms),
                to: utc(new.taken_ms),
                changes,
                notes: result.notes,
            },
        )?;
    } else {
        writeln!(out, "older snapshot: {}", utc(old.taken_ms))?;
        writeln!(out, "newer snapshot: {}", utc(new.taken_ms))?;
        write_changes(out, &changes)?;
        if !changed {
            writeln!(out, "no changes")?;
        }
        for note in &result.notes {
            write_note(out, note)?;
        }
        write_limits(out, changes.iter())?;
    }
    Ok(if changed { CONTENT } else { CLEAN })
}
