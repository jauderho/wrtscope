//! `wrtscope check --new`: what is different from the state one day before the newest
//! snapshot.

use std::fmt::Write as _;

use anyhow::{Context, Result, bail};
use serde::Serialize;
use wrtscope::check::{self, Finding, Indeterminate, Severity};
use wrtscope::store::{SnapshotRef, Store, StoreError};
use wrtscope::types::utc;

use super::{CLEAN, CONTENT, Ctx, assess, finding_text, indeterminate_text, json, warn};

const HOUR_MS: u64 = 3_600_000;
/// How long before the newest snapshot the compared state is.
const AGE_MS: u64 = 24 * HOUR_MS;
/// An older compared state than this shows a gap in the record.
const GAP_MS: u64 = 48 * HOUR_MS;

#[derive(Serialize)]
struct Output<'a> {
    compared_with: String,
    new: Vec<&'a Finding>,
    worse: Vec<&'a Finding>,
    gone: Vec<&'a Finding>,
    not_known_now: Vec<&'a Finding>,
    indeterminate: Vec<&'a Indeterminate>,
    unchanged: usize,
}

fn length(ms: u64) -> String {
    format!("{} h {} min", ms / HOUR_MS, ms % HOUR_MS / 60_000)
}

/// The time of the newest snapshot that can be read.
fn newest(store: &Store, list: &[SnapshotRef]) -> Result<u64> {
    for reference in list.iter().rev() {
        match store.load(reference) {
            Ok(snapshot) => return Ok(snapshot.taken_ms),
            Err(StoreError::Damaged { .. }) => {}
            Err(error) => return Err(error.into()),
        }
    }
    bail!("no snapshot is recorded that can be read")
}

pub(super) fn run(ctx: &Ctx, out: &mut String, as_json: bool) -> Result<u8> {
    let (store, list) = ctx.snapshots()?;
    let oldest = list.first().context("no snapshot is recorded")?.taken_ms;
    let newest = newest(&store, &list)?;
    let cut = newest.checked_sub(AGE_MS);
    let old = cut.map_or(0, |cut| list.partition_point(|r| r.taken_ms <= cut));
    let (Some(cut), Some(old @ [_, ..])) = (cut, list.get(..old)) else {
        bail!(
            "no snapshot is 24 h older than the newest one, so there is nothing to compare with: \
             the oldest is {} older. Use `wrtscope check`",
            length(newest.saturating_sub(oldest))
        );
    };
    // First the earlier state: its snapshots are dropped before those of now are loaded.
    let before = assess(ctx, Some(&store), old, Some(cut))?;
    let Some(compared) = before.newest_ms else {
        bail!("each snapshot that is 24 h older than the newest one cannot be read");
    };
    let now = assess(ctx, Some(&store), &list, None)?;
    let delta = check::compare(
        &before.report,
        &now.report,
        before.reached.is_subset(&now.reached),
    );
    let age = newest.saturating_sub(compared);
    let gap = (age > GAP_MS).then(|| {
        format!(
            "note: that snapshot is {} older than the newest one: the record has a gap, so this \
             does not show a stable network",
            length(age)
        )
    });
    let warns = !delta.worse.is_empty() || delta.new.iter().any(|f| f.severity() == Severity::Warn);
    if as_json {
        if let Some(note) = &gap {
            warn(note);
        }
        json(
            out,
            &Output {
                compared_with: utc(compared),
                new: delta.new,
                worse: delta.worse,
                gone: delta.gone,
                not_known_now: delta.not_known_now,
                indeterminate: delta.indeterminate,
                unchanged: delta.unchanged,
            },
        )?;
    } else {
        writeln!(out, "compared with {}", utc(compared))?;
        if let Some(note) = &gap {
            writeln!(out, "{note}")?;
        }
        let nothing = delta.new.is_empty()
            && delta.worse.is_empty()
            && delta.gone.is_empty()
            && delta.not_known_now.is_empty()
            && delta.indeterminate.is_empty();
        for finding in &delta.new {
            finding_text(out, "NEW ", finding)?;
        }
        for finding in &delta.worse {
            finding_text(out, "WORSE ", finding)?;
        }
        for (label, findings) in [
            ("GONE", &delta.gone),
            ("NOT KNOWN NOW", &delta.not_known_now),
        ] {
            for finding in findings {
                let summary = wrtscope::terminal::sanitize(finding.summary());
                writeln!(out, "{label} {}: {summary}", finding.rule())?;
            }
        }
        indeterminate_text(out, delta.indeterminate.iter().copied())?;
        if nothing {
            writeln!(out, "nothing is new")?;
        }
        writeln!(out, "{} findings are unchanged", delta.unchanged)?;
    }
    Ok(if warns { CONTENT } else { CLEAN })
}
