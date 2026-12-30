//! `wrtscope prune`: deletes old snapshots and log files. Without `--apply` it only lists them.

use std::fmt::Write as _;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use serde::Serialize;
use wrtscope::terminal::sanitize;
use wrtscope::types::utc;

use super::diff::{DAY_MS, span_ms};
use super::{CLEAN, Ctx, json, ledger};

const MIN_KEEP_MS: u64 = 7 * DAY_MS;
const LIMIT: &str = "diff and history cannot show changes from the deleted time any more";

#[derive(Serialize)]
struct Files {
    files: usize,
    bytes: u64,
    /// `None` when there is no file.
    from: Option<String>,
    to: Option<String>,
}

impl Files {
    /// `found` has the path and the time of each file.
    fn of(found: &[(PathBuf, String)]) -> Result<Self> {
        let mut bytes = 0;
        for (path, _) in found {
            bytes += std::fs::metadata(path)
                .with_context(|| format!("cannot inspect {}", path.display()))?
                .len();
        }
        Ok(Self {
            files: found.len(),
            bytes,
            from: found.iter().map(|(_, time)| time).min().cloned(),
            to: found.iter().map(|(_, time)| time).max().cloned(),
        })
    }

    fn text(&self, what: &str) -> String {
        let text = format!("{what}: {} files, {} bytes", self.files, self.bytes);
        match (&self.from, &self.to) {
            (Some(from), Some(to)) => format!("{text}, from {from} to {to}"),
            _ => text,
        }
    }
}

#[derive(Serialize)]
struct Span {
    id: String,
    from: String,
    to: String,
}

#[derive(Serialize)]
struct Output {
    deleted: bool,
    before: String,
    snapshots: Files,
    log_files: Files,
    kept: Vec<Span>,
    note: &'static str,
}

/// `YYYYMMDD.jsonl`, or with `.zst`, as `YYYY-MM-DD`.
fn day(path: &std::path::Path) -> String {
    let name = path.file_stem().unwrap_or_default().to_string_lossy();
    let part = |from: usize, to: usize| name.get(from..to).unwrap_or_default();
    format!("{}-{}-{}", part(0, 4), part(4, 6), part(6, 8))
}

pub(super) fn run(
    ctx: &Ctx,
    out: &mut String,
    keep: &str,
    apply: bool,
    as_json: bool,
) -> Result<u8> {
    let span = span_ms(keep)
        .with_context(|| format!("cannot read --keep {keep:?}: use <n>m, <n>h or <n>d"))?;
    if span < MIN_KEEP_MS {
        bail!("--keep must be at least 7d");
    }
    let (store, list) = ctx.snapshots()?;
    let Some(newest) = list.last() else {
        bail!("no snapshot is recorded");
    };
    let before = newest.taken_ms.saturating_sub(span);
    let (entries, all_read) = ledger(&store)?;
    if !all_read {
        bail!("the ledger cannot be read in full, so the time that it needs is not known");
    }
    let spans: Vec<(u64, u64)> = entries
        .iter()
        .map(|e| (e.prediction.needs_from_ms(), e.prediction.deadline_ms))
        .collect();
    let paths = store.prunable(before, &spans)?;

    let mut snapshots = Vec::new();
    let mut logs = Vec::new();
    for path in &paths {
        match list.iter().find(|r| r.path == *path) {
            Some(reference) => snapshots.push((path.clone(), utc(reference.taken_ms))),
            None => logs.push((path.clone(), day(path))),
        }
    }
    let result = Output {
        deleted: apply,
        before: utc(before),
        snapshots: Files::of(&snapshots)?,
        log_files: Files::of(&logs)?,
        kept: entries
            .iter()
            .zip(&spans)
            .map(|(entry, (from, to))| Span {
                id: entry.id.clone(),
                from: utc(*from),
                to: utc(*to),
            })
            .collect(),
        note: LIMIT,
    };
    if apply {
        store.remove(&paths)?;
    }

    if as_json {
        json(out, &result)?;
    } else {
        let heading = if apply {
            "deleted"
        } else {
            "would delete (nothing is deleted without --apply)"
        };
        writeln!(out, "{heading}, data before {}", result.before)?;
        writeln!(out, "{}", result.snapshots.text("snapshots"))?;
        writeln!(out, "{}", result.log_files.text("log files"))?;
        for span in &result.kept {
            let line = format!("kept for {}: from {} to {}", span.id, span.from, span.to);
            writeln!(out, "{}", sanitize(&line))?;
        }
        writeln!(out, "{LIMIT}")?;
    }
    Ok(CLEAN)
}
