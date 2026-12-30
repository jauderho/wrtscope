//! `wrtscope check --new`: what is different from the state one day before the newest
//! snapshot.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use anyhow::{Context, Result, bail};
use serde::Serialize;
use wrtscope::check::{self, Finding, Indeterminate, Severity};
use wrtscope::store::{SnapshotRef, Store, StoreError};
use wrtscope::thresholds::Changed;
use wrtscope::types::{Mac, utc};

use super::{CLEAN, CONTENT, Ctx, Hidden, Policy, assess, indeterminate_text, json, warn};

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
    /// All quiet findings of now, not only the new ones.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    quiet: Vec<Hidden<'a>>,
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    limits: &'a [Changed],
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    moving: &'a BTreeMap<Mac, String>,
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

pub(super) fn run(ctx: &Ctx, out: &mut String, all: bool, as_json: bool) -> Result<u8> {
    let inventory = ctx.inventory()?;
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
    let before = assess(ctx, Some(&store), old, Some(cut), &inventory)?;
    let Some(compared) = before.newest_ms else {
        bail!("each snapshot that is 24 h older than the newest one cannot be read");
    };
    let now = assess(ctx, Some(&store), &list, None, &inventory)?;
    let mut delta = check::compare(
        &before.report,
        &now.report,
        before.reached.is_subset(&now.reached),
    );
    let policy = Policy::new(&inventory, now.newest_ms);
    if as_json || !all {
        for list in [
            &mut delta.new,
            &mut delta.worse,
            &mut delta.gone,
            &mut delta.not_known_now,
        ] {
            list.retain(|f| !policy.is_quiet(f));
        }
    }
    let age = newest.saturating_sub(compared);
    let gap = (age > GAP_MS).then(|| {
        format!(
            "note: that snapshot is {} older than the newest one: the record has a gap, so this \
             does not show a stable network",
            length(age)
        )
    });
    let warns = delta
        .new
        .iter()
        .chain(&delta.worse)
        .any(|f| f.severity() == Severity::Warn && !policy.is_quiet(f));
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
                quiet: policy.hidden(&now.report.findings),
                limits: &policy.limits,
                moving: &now.report.moving,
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
            policy.finding_text(out, "NEW ", finding)?;
        }
        for finding in &delta.worse {
            policy.finding_text(out, "WORSE ", finding)?;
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
        policy.summary_text(out, &now.report, all)?;
    }
    Ok(if warns { CONTENT } else { CLEAN })
}
