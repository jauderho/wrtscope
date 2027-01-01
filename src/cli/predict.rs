//! `wrtscope metrics`, `predict` and `grade`. The rules are in the library: this file parses,
//! loads, calls and prints.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::mem;

use anyhow::{Context, Result, bail};
use serde::Serialize;
use wrtscope::apply::current;
use wrtscope::check::EVENT_WINDOW_MS;
use wrtscope::diff::{WHOLE_PACKAGE, addresses, names_its_section, source_name};
use wrtscope::ledger::{
    self, Baseline, Claim, ClaimState, Entry, Graded, LEDGER_SCHEMA, Prediction, Verdict,
};
use wrtscope::metrics::{Metric, Point, Stat, Values, join, part_values, roaming, values};
use wrtscope::moving::Seen;
use wrtscope::parallel;
use wrtscope::record::Snapshot;
use wrtscope::series::{Part, tracks};
use wrtscope::store::SnapshotRef;
use wrtscope::terminal::sanitize;
use wrtscope::types::{Mac, now_unix_millis, utc};

use super::diff::{DAY_MS, cutoff, span_ms, write_note};
use super::inspect::write_table;
use super::series::{load_only, walk};
use super::{CLEAN, CONTENT, Ctx, json, ledger as read_ledger, parsed_logs, warn};

/// The time that the baseline and the default of `metrics` cover.
const BASELINE_MS: u64 = 7 * DAY_MS;
/// Subjects named when the asked one has no value.
const NAMED_SUBJECTS: usize = 10;
/// The longest prediction needs 60 days, at one snapshot each 15 minutes.
const MAX_SNAPSHOTS: usize = 6000;

fn metric_of(name: &str) -> Result<Metric> {
    Metric::parse(name).with_context(|| {
        let names = Metric::ALL.map(Metric::name).join(", ");
        format!("no metric {name:?}, the metrics are: {names}")
    })
}

fn stat_of(name: &str) -> Result<Stat, String> {
    [
        Stat::Min,
        Stat::P10,
        Stat::Median,
        Stat::P90,
        Stat::Max,
        Stat::Mean,
    ]
    .into_iter()
    .find(|s| s.name() == name)
    .ok_or_else(|| "use min, p10, median, p90, max or mean".to_string())
}

/// Adds the reads from `from_ms` on. An old habit of a client says little about now.
pub(super) fn add(seen: &mut Seen, parts: &[Part], from_ms: u64) {
    for part in parts {
        for shot in part.shots.iter().filter(|s| s.at_ms >= from_ms) {
            seen.add(part.name, shot);
        }
    }
}

#[derive(Serialize)]
struct Row {
    metric: Metric,
    subject: String,
    values: usize,
    p10: f64,
    median: f64,
    p90: f64,
    mean: Option<f64>,
    unit: &'static str,
    last: String,
}

pub(super) fn metrics(
    ctx: &Ctx,
    out: &mut String,
    device: Option<&str>,
    metric: Option<&str>,
    since: Option<&str>,
    as_json: bool,
) -> Result<u8> {
    let wanted = metric.map(metric_of).transpose()?;
    let (store, list) = ctx.snapshots()?;
    let Some(newest) = list.last() else {
        bail!("no snapshot is recorded");
    };
    let from = match since {
        Some(when) => cutoff(when, newest.taken_ms)?,
        None => newest.taken_ms.saturating_sub(BASELINE_MS),
    };
    let mut notes = Vec::new();
    let metrics: Vec<Metric> = Metric::ALL
        .into_iter()
        .filter(|m| wanted.is_none_or(|w| w == *m))
        .collect();
    let used = |source: &str| metrics.iter().any(|m| m.uses(source));
    let sources: BTreeSet<Metric> = metrics.iter().map(|m| m.in_snapshots()).collect();
    let sources: Vec<Metric> = sources.into_iter().collect();
    let by_device = metrics.contains(&Metric::DeviceShortVisits);
    // At least as far back as `check`, so that both name the same clients.
    let moves_from = from.min(newest.taken_ms.saturating_sub(EVENT_WINDOW_MS));
    let mut seen = Seen::default();
    let mut found: BTreeMap<Metric, Vec<Values>> = BTreeMap::new();
    walk(ctx, &store, &list, &mut notes, used, |parts| {
        let each = |metric: &Metric| parts.iter().map(|p| part_values(*metric, p)).collect();
        let values: Vec<Vec<Values>> = parallel::map(&sources, each);
        for (metric, values) in sources.iter().zip(values) {
            found.entry(*metric).or_default().extend(values);
        }
        if by_device {
            add(&mut seen, parts, moves_from);
        }
    })?;
    let mut found: BTreeMap<Metric, Values> = found
        .into_iter()
        .map(|(m, parts)| (m, join(parts)))
        .collect();
    if metrics.iter().any(|m| m.is_roaming()) {
        let logs = parsed_logs(ctx, &store, &list, from, &mut notes)?;
        let why = seen.moving(&ctx.inventory()?.clients);
        if by_device && !why.is_empty() {
            let list: Vec<String> = why
                .iter()
                .map(|(mac, why)| format!("{mac} ({why})"))
                .collect();
            notes.push(format!(
                "device.short_visits leaves out the clients that are expected to move: {}",
                list.join(", ")
            ));
        }
        let moving: BTreeSet<Mac> = why.into_keys().collect();
        let present = found.remove(&Metric::ClientSignal).unwrap_or_default();
        for metric in metrics.iter().filter(|m| m.is_roaming()) {
            found.insert(*metric, roaming(*metric, &present, &logs, &moving));
        }
        found.insert(Metric::ClientSignal, present);
    }
    let shown = |subject: &str| {
        device.is_none_or(|name| {
            subject
                .strip_prefix(name)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        })
    };
    let mut rows = Vec::new();
    for metric in metrics.iter().copied() {
        for (subject, mut points) in found.remove(&metric).unwrap_or_default() {
            points.retain(|p| p.at_ms > from);
            // `None` when no value is left.
            let (Some(found), Some(last)) = (Baseline::of(&points), points.last()) else {
                continue;
            };
            if shown(&subject) {
                rows.push(Row {
                    metric,
                    subject,
                    values: found.samples,
                    p10: found.p10,
                    median: found.median,
                    p90: found.p90,
                    mean: found.mean,
                    unit: metric.unit(),
                    last: utc(last.at_ms),
                });
            }
        }
    }
    if rows.is_empty() {
        notes.push("no value is recorded for this choice".to_string());
    }
    if as_json {
        json(out, &serde_json::json!({"rows": rows, "notes": notes}))?;
    } else {
        let header = [
            "METRIC", "SUBJECT", "VALUES", "P10", "MEDIAN", "P90", "MEAN", "UNIT", "LAST",
        ];
        let mut lines = vec![header.map(str::to_string).to_vec()];
        lines.extend(rows.iter().map(|r| {
            vec![
                r.metric.name().to_string(),
                sanitize(&r.subject),
                r.values.to_string(),
                format!("{:.1}", r.p10),
                format!("{:.1}", r.median),
                format!("{:.1}", r.p90),
                r.mean.map_or("-".to_string(), |mean| format!("{mean:.1}")),
                r.unit.to_string(),
                r.last.clone(),
            ]
        }));
        write_table(out, &lines)?;
        for note in &notes {
            write_note(out, note)?;
        }
    }
    Ok(CLEAN)
}

#[derive(clap::Args)]
pub(super) struct Predict {
    /// What you think, in one sentence
    #[arg(long, value_name = "TEXT")]
    hypothesis: String,
    /// A metric that `wrtscope metrics` shows
    #[arg(long)]
    metric: String,
    /// A subject that `wrtscope metrics` shows
    #[arg(long)]
    subject: String,
    /// min, p10, median, p90, max or mean
    #[arg(long, default_value = "median", value_parser = stat_of)]
    stat: Stat,
    /// The statistic must be above this
    #[arg(long, value_name = "X", allow_hyphen_values = true)]
    above: Option<f64>,
    /// The statistic must be below this
    #[arg(long, value_name = "X", allow_hyphen_values = true)]
    below: Option<f64>,
    /// Grade this long from now: <n>m, <n>h or <n>d
    #[arg(long, value_name = "SPAN")]
    by: String,
    /// Fewer values than this give INDET
    #[arg(long, value_name = "N", default_value_t = 8)]
    min_samples: usize,
    /// A setting that will change (repeatable)
    #[arg(long, value_name = "DEVICE:package.section.option")]
    change: Vec<String>,
    /// The prediction that this one is a control for
    #[arg(long, value_name = "ID")]
    control_of: Option<String>,
    /// Show the prediction, and record nothing
    #[arg(long)]
    dryrun: bool,
    /// Print the result as JSON
    #[arg(long)]
    json: bool,
}

/// A section key can contain dots. So an address is a section when the part before its last
/// dot is not one.
fn is_section(known: &[String], address: &str) -> bool {
    known.iter().any(|a| a == address)
        && address
            .rsplit_once('.')
            .is_some_and(|(parent, last)| last != WHOLE_PACKAGE && !is_section(known, parent))
}

/// `DEVICE:package.section.option`. The section must exist. The option can be new.
fn claim(newest: &Snapshot, text: &str) -> Result<Claim> {
    let (name, address) = text
        .split_once(':')
        .with_context(|| format!("{text:?} is not DEVICE:package.section.option"))?;
    let device = newest
        .devices
        .iter()
        .find(|d| d.name == name)
        .with_context(|| format!("no device {name:?} is in the newest snapshot"))?;
    let known = addresses(device);
    let fits = address
        .rsplit_once('.')
        .is_some_and(|(section, option)| !option.is_empty() && is_section(&known, section));
    if !fits {
        bail!("{address:?} is not an option of a section of {name} in the newest snapshot");
    }
    if names_its_section(device, address) {
        bail!(
            "{address:?} is a part of the name of its section, so its change shows as a removed \
             and an added section and `grade` cannot match it: predict without this --change"
        );
    }
    Ok(Claim {
        device: name.to_string(),
        id: device.id.clone(),
        address: address.to_string(),
    })
}

/// A second line with the same id would be settled twice.
fn refuse_duplicate(entries: &[Entry], id: &str) -> Result<()> {
    if entries.iter().any(|e| e.id == id) {
        bail!("{id} is already in the ledger");
    }
    Ok(())
}

fn print_prediction(out: &mut String, entry: &Entry) -> Result<()> {
    let p = &entry.prediction;
    writeln!(out, "id: {}", entry.id)?;
    writeln!(out, "hypothesis: {}", sanitize(&p.hypothesis))?;
    writeln!(out, "metric: {}", p.metric.name())?;
    writeln!(out, "subject: {}", sanitize(&p.subject))?;
    writeln!(out, "expected: {} {}", p.stat.name(), p.bound())?;
    writeln!(out, "values needed: {}", p.min_samples)?;
    writeln!(out, "due: {}", utc(p.deadline_ms))?;
    if p.claims.is_empty() {
        writeln!(out, "changes: none")?;
    }
    if !p.moving.is_empty() {
        let list: Vec<&str> = p.moving.iter().map(Mac::as_str).collect();
        writeln!(out, "moving clients that do not count: {}", list.join(", "))?;
    }
    for claim in &p.claims {
        let text = format!("{}:{}", claim.device, claim.address);
        writeln!(out, "changes: {}", sanitize(&text))?;
    }
    let control = p.control_of.as_deref().unwrap_or("none");
    writeln!(out, "control of: {}", sanitize(control))?;
    if let Some(b) = &p.baseline {
        writeln!(
            out,
            "baseline: p10 {:.1}, median {:.1}, p90 {:.1}{} {} of {} values",
            b.p10,
            b.median,
            b.p90,
            b.mean
                .map_or(String::new(), |mean| format!(", mean {mean:.1}")),
            p.metric.unit(),
            b.samples
        )?;
    }
    Ok(())
}

pub(super) fn predict(ctx: &Ctx, out: &mut String, args: &Predict) -> Result<u8> {
    let metric = metric_of(&args.metric)?;
    let span = span_ms(&args.by)
        .with_context(|| format!("cannot read --by {:?}: use <n>m, <n>h or <n>d", args.by))?;
    let (store, list) = ctx.snapshots()?;
    let Some(reference) = list.last() else {
        bail!("no snapshot is recorded");
    };
    // No older one in its place: the claims and the anchor are about this snapshot.
    let newest = store.load(reference)?;
    let recorded_ms = now_unix_millis().context("cannot read the clock")?;
    let mut prediction = Prediction {
        schema: LEDGER_SCHEMA,
        collector: wrtscope::collector_id(),
        recorded_ms,
        anchor_ms: newest.taken_ms,
        deadline_ms: recorded_ms.saturating_add(span),
        hypothesis: args.hypothesis.clone(),
        metric,
        subject: args.subject.clone(),
        stat: args.stat,
        above: args.above,
        below: args.below,
        min_samples: args.min_samples,
        moving: BTreeSet::new(),
        claims: args
            .change
            .iter()
            .map(|text| claim(&newest, text))
            .collect::<Result<_>>()?,
        control_of: args.control_of.clone(),
        baseline: None,
    };
    if let Some(problem) = prediction.problem() {
        bail!("{problem}");
    }
    let (entries, _) = read_ledger(&store)?;
    if let Some(id) = &args.control_of
        && !entries.iter().any(|e| e.id == *id && e.intact())
    {
        bail!("--control-of: no intact prediction {id:?} is in the ledger");
    }

    let mut notes = Vec::new();
    let by_device = metric == Metric::DeviceShortVisits;
    let from = newest.taken_ms.saturating_sub(BASELINE_MS);
    let mut seen = Seen::default();
    let mut found = Vec::new();
    walk(
        ctx,
        &store,
        &list,
        &mut notes,
        |s| metric.uses(s),
        |parts| {
            let metric = metric.in_snapshots();
            found.extend(parts.iter().map(|part| part_values(metric, part)));
            if by_device {
                add(&mut seen, parts, from);
            }
        },
    )?;
    let mut found = join(found);
    if by_device {
        prediction.moving = seen.moving(&ctx.inventory()?.clients).into_keys().collect();
    }
    if metric.is_roaming() {
        let logs = parsed_logs(ctx, &store, &list, from, &mut notes)?;
        found = roaming(metric, &found, &logs, &prediction.moving);
    }
    let points = found.remove(&args.subject).unwrap_or_default();
    let week: Vec<Point> = points.iter().copied().filter(|p| p.at_ms > from).collect();
    let Some(baseline) = Baseline::of(&week) else {
        let others: Vec<&str> = found
            .iter()
            .filter(|(_, points)| points.iter().any(|p| p.at_ms > from))
            .map(|(subject, _)| subject.as_str())
            .take(NAMED_SUBJECTS)
            .collect();
        let others = if others.is_empty() {
            "none".to_string()
        } else {
            others.join(", ")
        };
        bail!(
            "{:?} has no {} value in the last 7 days; subjects with values: {others}; \
             `wrtscope metrics` shows all",
            args.subject,
            metric.name()
        );
    };
    prediction.baseline = Some(baseline);
    let entry = prediction.entry().context("cannot encode the prediction")?;
    refuse_duplicate(&entries, &entry.id)?;

    let p = &entry.prediction;
    let holds_now = p
        .stat
        .of(week.iter().map(|v| v.value))
        .is_some_and(|v| p.holds(v));
    if holds_now {
        warn("warn: the bound already holds now, so an unchanged network confirms it");
    }
    // As `grade` counts: the whole interval must be inside.
    let start = newest.taken_ms.saturating_sub(span);
    let usual = points.iter().filter(|v| v.from_ms >= start).count();
    if usual < p.min_samples {
        warn(&format!(
            "warn: the last window of this length has {usual} values, {} are needed",
            p.min_samples
        ));
    }

    if !args.dryrun {
        store.append_prediction(&entry)?;
    }
    if args.json {
        json(
            out,
            &serde_json::json!({"prediction": entry, "recorded": !args.dryrun}),
        )?;
    } else {
        print_prediction(out, &entry)?;
        if args.dryrun {
            writeln!(out, "dry run: nothing was recorded")?;
        } else {
            writeln!(out, "recorded {}", entry.id)?;
        }
    }
    Ok(CLEAN)
}

/// The snapshots of one prediction. The next one reuses those that it also needs.
#[derive(Default)]
struct Held {
    indices: Vec<usize>,
    snapshots: Vec<Snapshot>,
    damaged: BTreeSet<usize>,
}

#[derive(Serialize)]
struct Settled {
    #[serde(flatten)]
    entry: Entry,
    grade: Graded,
    /// The change that `apply` made for this prediction, when it is not in effect any more.
    #[serde(skip_serializing_if = "Option::is_none")]
    change_is_over: Option<String>,
}

fn claim_line(claim: &Claim, state: &ClaimState, pending: bool) -> String {
    let what = format!("change {}:{}", claim.device, claim.address);
    match state {
        ClaimState::Observed { from, to, times } => {
            let times = if *times > 1 {
                format!(" ({times} times)")
            } else {
                String::new()
            };
            format!("{what} was seen between {from} and {to}{times}")
        }
        // Before the deadline the change can still be made.
        ClaimState::NotObserved if pending => format!("{what} was not seen yet"),
        ClaimState::NotObserved => format!(
            "{what} was NOT seen: the experiment did not run, so the result says nothing \
             about the idea"
        ),
        ClaimState::Unknown { why } => format!("{what} is not known: {why}"),
    }
}

fn print_settled(out: &mut String, settled: &Settled) -> Result<()> {
    let Settled {
        entry,
        grade,
        change_is_over,
    } = settled;
    let p = &entry.prediction;
    let pending = grade.verdict == Verdict::Pending;
    let head = format!("{} {} {}", grade.verdict.label(), entry.id, p.hypothesis);
    writeln!(out, "{}", sanitize(&head))?;
    let mut lines = vec![grade.detail.clone()];
    if !pending {
        lines.push(match grade.same_hours_before {
            Some(value) => format!(
                "same hours before: {} {value:.1} {}",
                p.stat.name(),
                p.metric.unit()
            ),
            None => "same hours before: not enough values".to_string(),
        });
    }
    lines.extend(
        p.claims
            .iter()
            .zip(&grade.claims)
            .map(|(claim, state)| claim_line(claim, state, pending)),
    );
    if let Some(change) = change_is_over {
        lines.push(format!(
            "the change is {change}, so the result says nothing about it"
        ));
    }
    if let Some(id) = &p.control_of {
        lines.push(format!("control of {id}"));
    }
    // The detail of a pending prediction is the due time.
    if !pending {
        lines.push(format!("due {}", utc(p.deadline_ms)));
    }
    for line in lines {
        writeln!(out, "  {}", sanitize(&line))?;
    }
    Ok(())
}

pub(super) fn grade(ctx: &Ctx, out: &mut String, id: Option<&str>, as_json: bool) -> Result<u8> {
    let store = ctx.store()?;
    let (mut entries, all_read) = match &store {
        Some(store) => read_ledger(store)?,
        None => (Vec::new(), true),
    };
    if let Some(id) = id {
        entries.retain(|e| e.id == id);
        if entries.is_empty() {
            bail!("no prediction {id:?} is in the ledger");
        }
    }
    entries.sort_by_key(|e| e.prediction.recorded_ms);

    let mut notes = Vec::new();
    let mut settled = Vec::new();
    if let Some(store) = store.filter(|_| !entries.is_empty()) {
        let list = store.list()?;
        let changes = current(store.changes()?.0);
        // The same data must give the same result on any day, so this is the clock.
        let mut now = None;
        for reference in list.iter().rev() {
            let one = std::slice::from_ref(reference);
            if let [Some(snapshot)] = &load_only(ctx, &store, one, &mut notes, |_| false)?[..] {
                now = Some(snapshot.taken_ms);
                break;
            }
        }
        let now = now.context("no snapshot can be read")?;
        let metrics: BTreeSet<Metric> = entries.iter().map(|e| e.prediction.metric).collect();
        let packages: BTreeSet<String> = entries
            .iter()
            .flat_map(|e| &e.prediction.claims)
            .filter_map(|c| c.address.split('.').next().map(source_name))
            .collect();
        let wanted = |source: &str| {
            packages.contains(source) || metrics.iter().any(|metric| metric.uses(source))
        };
        let mut held = Held::default();
        let mut computed: BTreeMap<(Metric, usize, usize), Values> = BTreeMap::new();
        for entry in entries {
            let p = &entry.prediction;
            let from = p.needs_from_ms();
            let to = p.deadline_ms.max(p.anchor_ms);
            let first = list.partition_point(|r| r.taken_ms < from);
            let end = list.partition_point(|r| r.taken_ms <= to).max(first);
            let start = first.max(end.saturating_sub(MAX_SNAPSHOTS));
            if start > first {
                notes.push(format!(
                    "{}: only the newest {MAX_SNAPSHOTS} snapshots of its time are read, {} \
                     older ones are not",
                    entry.id,
                    start - first
                ));
            }
            // Those that are not needed are dropped before more are loaded.
            let mut kept: BTreeMap<usize, Snapshot> = mem::take(&mut held.indices)
                .into_iter()
                .zip(mem::take(&mut held.snapshots))
                .filter(|(index, _)| (start..end).contains(index))
                .collect();
            let missing: Vec<usize> = (start..end)
                .filter(|index| !kept.contains_key(index) && !held.damaged.contains(index))
                .collect();
            let references: Vec<SnapshotRef> = missing
                .iter()
                .filter_map(|index| list.get(*index).cloned())
                .collect();
            let loaded = load_only(ctx, &store, &references, &mut notes, wanted)?;
            for (index, snapshot) in missing.into_iter().zip(loaded) {
                match snapshot {
                    Some(snapshot) => {
                        kept.insert(index, snapshot);
                    }
                    None => {
                        held.damaged.insert(index);
                    }
                }
            }
            (held.indices, held.snapshots) = kept.into_iter().unzip();
            let found = computed
                .entry((p.metric.in_snapshots(), start, end))
                .or_insert_with(|| values(p.metric.in_snapshots(), &tracks(&held.snapshots)));
            let roams;
            let found = if p.metric.is_roaming() {
                let list = list.get(..end).unwrap_or_default();
                let logs = parsed_logs(ctx, &store, list, from, &mut notes)?;
                roams = roaming(p.metric, found, &logs, &p.moving);
                &roams
            } else {
                found
            };
            let mut grade = ledger::grade(&entry, found, now);
            grade.claims = ledger::claims(p, &held.snapshots);
            // A result from a part of the time could be wrong.
            if start > first && list.get(start).is_none_or(|r| r.taken_ms > p.anchor_ms) {
                if matches!(grade.verdict, Verdict::Confirmed | Verdict::Refuted) {
                    grade.verdict = Verdict::Indeterminate;
                    grade.detail = "too many snapshots to read since the prediction".to_string();
                    grade.value = None;
                }
                for state in &mut grade.claims {
                    if *state == ClaimState::NotObserved {
                        *state = ClaimState::Unknown {
                            why: "some snapshots since the prediction were not read".to_string(),
                        };
                    }
                }
            }
            if grade.verdict == Verdict::Pending {
                grade.same_hours_before = None;
            }
            // A control belongs to the change of its main prediction.
            let main = p.control_of.as_ref().unwrap_or(&entry.id);
            let change_is_over = changes
                .iter()
                .find(|c| c.prediction.as_ref() == Some(main) && c.state.is_over())
                .map(|c| format!("{} ({})", c.state.label(), c.id));
            settled.push(Settled {
                entry,
                grade,
                change_is_over,
            });
        }
    }
    // The newest snapshot can be damaged and also be in a window.
    let mut seen = BTreeSet::new();
    notes.retain(|note| seen.insert(note.clone()));

    if as_json {
        json(
            out,
            &serde_json::json!({"predictions": settled, "notes": notes}),
        )?;
    } else if settled.is_empty() {
        writeln!(out, "no prediction is recorded")?;
    } else {
        for one in &settled {
            print_settled(out, one)?;
        }
        let count = |verdict| {
            settled
                .iter()
                .filter(|s| s.grade.verdict == verdict)
                .count()
        };
        writeln!(
            out,
            "{} confirmed, {} refuted, {} INDET, {} pending",
            count(Verdict::Confirmed),
            count(Verdict::Refuted),
            count(Verdict::Indeterminate),
            count(Verdict::Pending)
        )?;
        for note in &notes {
            write_note(out, note)?;
        }
    }
    let bad = settled.iter().any(|s| {
        let edited = s.entry.prediction.schema <= LEDGER_SCHEMA && !s.entry.intact();
        s.grade.verdict == Verdict::Refuted || edited
    });
    Ok(if bad || !all_read { CONTENT } else { CLEAN })
}

#[cfg(test)]
mod tests {
    use super::*;

    // The clock is part of the id, so the binary cannot be made to write one id twice.
    #[test]
    fn one_id_once() {
        let entry = Prediction {
            schema: LEDGER_SCHEMA,
            collector: String::new(),
            recorded_ms: 1,
            anchor_ms: 1,
            deadline_ms: 2,
            hypothesis: "h".to_string(),
            metric: Metric::Cpu,
            subject: "ap-one".to_string(),
            stat: Stat::Median,
            above: Some(1.0),
            below: None,
            min_samples: 1,
            claims: Vec::new(),
            control_of: None,
            baseline: None,
            moving: BTreeSet::new(),
        }
        .entry()
        .unwrap();
        assert!(refuse_duplicate(&[], &entry.id).is_ok());
        assert!(refuse_duplicate(std::slice::from_ref(&entry), &entry.id).is_err());
    }
}
