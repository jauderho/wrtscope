//! Command definitions and dispatch.

mod change;
mod check_new;
mod collect;
mod config;
mod diff;
mod doctor;
mod events;
mod explain;
mod history;
mod inspect;
mod policy;
mod predict;
mod prune;
mod series;
mod skills;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::OnceLock;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use serde::Serialize;
use serde_json::Value;
use wrtscope::check::{self, Finding, Indeterminate, Report, Severity};
use wrtscope::events::{self as log_events, DeviceLog, ParsedLog};
use wrtscope::inventory::{Inventory, xdg_dir};
use wrtscope::ledger::Entry;
use wrtscope::moving::{Part, Seen};
use wrtscope::parallel;
use wrtscope::record::Snapshot;
use wrtscope::series::Rules;
use wrtscope::store::{SnapshotRef, Store, StoreError};
use wrtscope::terminal::sanitize;
use wrtscope::thresholds::Changed;
use wrtscope::types::Mac;

use policy::{Hidden, Policy};

const CLEAN: u8 = 0;
const CONTENT: u8 = 1;
const COULD_NOT_RUN: u8 = 2;

/// Snapshots that are in memory at the same time when a command reads all of them.
fn batch(store: &Store, list: &[SnapshotRef]) -> usize {
    store.at_once(list).saturating_mul(8).min(64)
}

/// Records OpenWrt devices and diagnoses them.
#[derive(Parser)]
#[command(name = "wrtscope", version)]
struct Cli {
    /// Config file [default: $XDG_CONFIG_HOME/wrtscope/config.toml]
    #[arg(long, global = true, env = "WRTSCOPE_CONFIG", value_name = "PATH")]
    config: Option<PathBuf>,
    /// Print each step to stderr
    #[arg(short, long, global = true)]
    verbose: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Read the devices, append a snapshot and the new log entries
    Collect {
        /// Take only a snapshot
        #[arg(long, conflicts_with = "events")]
        snapshot: bool,
        /// Read only the logs. Run this every two minutes
        #[arg(long)]
        events: bool,
        /// Also scan for other networks. Each radio leaves its channel for some seconds, so clients can notice it
        #[arg(long, conflicts_with = "events")]
        neighbors: bool,
        /// Collect only this device (repeatable)
        #[arg(long, value_name = "NAME")]
        device: Vec<String>,
        /// Print each call that can be made, and make none. A run leaves out what the device does not have
        #[arg(long)]
        dryrun: bool,
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
    /// Run the rules over the recorded data
    Check {
        /// Show only what is different from the state 24 hours before the newest snapshot
        #[arg(long)]
        new: bool,
        /// Also print the findings that a quiet rule of the config hides, and name the clients that go
        /// back and forth and are expected to move
        #[arg(long)]
        all: bool,
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
    /// Show configuration changes in the newest snapshot
    Diff {
        /// Compare with the snapshot at this time: <n>m, <n>h, <n>d or a UTC date
        #[arg(long, value_name = "WHEN")]
        since: Option<String>,
        /// Show only this device
        #[arg(long, value_name = "NAME")]
        device: Option<String>,
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
    /// Show every recorded configuration change, oldest first
    History {
        /// Show only this device
        #[arg(long, value_name = "NAME")]
        device: Option<String>,
        /// Show only changes whose package.section.option contains this text
        #[arg(long = "match", value_name = "TEXT")]
        pattern: Option<String>,
        /// Start at this time: <n>m, <n>h, <n>d or a UTC date
        #[arg(long, value_name = "WHEN")]
        since: Option<String>,
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
    /// Show what the recorded logs show, oldest first
    Events {
        /// Show only this device
        #[arg(long, value_name = "NAME")]
        device: Option<String>,
        /// Start at this time: <n>m, <n>h, <n>d or a UTC date [default: 24h]
        #[arg(long, value_name = "WHEN")]
        since: Option<String>,
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
    /// Show tables from the newest snapshot
    Inspect {
        table: inspect::Table,
        /// Show only this device
        #[arg(long, value_name = "NAME")]
        device: Option<String>,
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
    /// Show measurements over the recorded snapshots
    Series {
        table: series::Table,
        /// Show only this device
        #[arg(long, value_name = "NAME")]
        device: Option<String>,
        /// Start at this time: <n>m, <n>h, <n>d or a UTC date
        #[arg(long, value_name = "WHEN")]
        since: Option<String>,
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
    /// Explain a rule of `check`. Without a rule, list the rule ids
    Explain {
        /// A rule id, or a part of it that only one id has
        rule: Option<String>,
    },
    /// Install the skill that tells an agent how to use wrtscope
    Skills {
        #[command(subcommand)]
        command: skills::SkillsCommand,
    },
    /// Show the values that a prediction can be about
    Metrics {
        /// Show only this device
        #[arg(long, value_name = "NAME")]
        device: Option<String>,
        /// Show only this metric
        #[arg(long, value_name = "NAME")]
        metric: Option<String>,
        /// Start at this time: <n>m, <n>h, <n>d or a UTC date [default: 7d]
        #[arg(long, value_name = "WHEN")]
        since: Option<String>,
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
    /// Record what a change will do, before the change
    Predict(Box<predict::Predict>),
    /// Settle the recorded predictions, oldest first
    Grade {
        /// Show only this prediction
        #[arg(long, value_name = "ID")]
        id: Option<String>,
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
    /// Show the changes that the evidence supports. Reads the record only
    Propose {
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
    /// Make one proposed change on one device, after a person approved it
    Apply {
        /// The id that `wrtscope propose` shows
        id: String,
        /// The approval of a person, without a terminal: the same id again
        #[arg(long, value_name = "ID")]
        approve: Option<String>,
        /// Approve now and wait until this time, 24 hours at most: <n>m, <n>h or
        /// YYYY-MM-DDThh:mm:ssZ
        #[arg(long, value_name = "WHEN")]
        at: Option<String>,
        /// Show the calls, and send none
        #[arg(long)]
        dryrun: bool,
    },
    /// Put back the value from before a change, after a person approved it
    Undo {
        /// The id that `wrtscope changes` shows
        id: String,
        /// The approval of a person, without a terminal: the same id again
        #[arg(long, value_name = "ID")]
        approve: Option<String>,
        /// Show the calls, and send none
        #[arg(long)]
        dryrun: bool,
    },
    /// Show the changes that wrtscope made, and settle an open one
    Changes {
        /// Read the device, and record what an open change turned into
        #[arg(long, value_name = "ID", conflicts_with = "clear")]
        resolve: Option<String>,
        /// Permit new changes after a rollback. For a person who looked at the device
        #[arg(long, value_name = "ID")]
        clear: Option<String>,
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
    /// Delete old snapshots and log files
    Prune {
        /// Keep this much time before the newest snapshot: <n>m, <n>h or <n>d, at least 7d
        #[arg(long, value_name = "SPAN")]
        keep: String,
        /// Delete. Without it, only list the files
        #[arg(long)]
        apply: bool,
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
    /// Check the config, the store and the device logins
    Doctor {
        /// Check only this device
        #[arg(long, value_name = "NAME")]
        device: Option<String>,
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
    /// Show and create configuration
    Config {
        #[command(subcommand)]
        command: config::ConfigCommand,
    },
}

struct Ctx {
    config: Option<PathBuf>,
    verbose: bool,
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

/// A closed stderr is not a reason to stop.
fn warn(message: &str) {
    let _ = writeln!(std::io::stderr().lock(), "{}", sanitize(message));
}

impl Ctx {
    fn step(&self, message: &str) {
        if self.verbose {
            warn(message);
        }
    }

    fn config_path(&self) -> Result<PathBuf> {
        match &self.config {
            Some(path) => Ok(path.clone()),
            None => Ok(xdg_dir("XDG_CONFIG_HOME", ".config", &env)
                .context("cannot find the config file: HOME is not set, use --config")?
                .join("config.toml")),
        }
    }

    fn inventory(&self) -> Result<Inventory> {
        let path = self.config_path()?;
        self.step(&format!("reading {}", path.display()));
        Ok(Inventory::load(&path)?)
    }

    /// `None` when the site was never recorded. Creates nothing.
    fn store(&self) -> Result<Option<Store>> {
        let inventory = self.inventory()?;
        Ok(Store::open(&inventory.data_dir, &inventory.site)?)
    }

    /// The store and its snapshots, oldest first. An error if nothing was ever recorded.
    fn snapshots(&self) -> Result<(Store, Vec<SnapshotRef>)> {
        let store = self.store()?.context("no snapshot is recorded")?;
        let list = store.list()?;
        Ok((store, list))
    }
}

/// Snapshots with only what the rules use of those before the newest one.
fn load_older(ctx: &Ctx, store: &Store, list: &[SnapshotRef]) -> Vec<Result<Snapshot, StoreError>> {
    for reference in list {
        ctx.step(&format!("loading {}", reference.path.display()));
    }
    store.read_all(list, |reference| store.load_part(reference, &Rules::Older))
}

/// As `load_older`, but the newest one that can be read has all that the rules use.
fn load_window(
    ctx: &Ctx,
    store: &Store,
    list: &[SnapshotRef],
) -> Vec<Result<Snapshot, StoreError>> {
    let mut all = load_older(ctx, store, list);
    let newest = list.iter().zip(&mut all).rev().find(|(_, s)| s.is_ok());
    if let Some((reference, snapshot)) = newest {
        *snapshot = store.load_part(reference, &Rules::Newest);
    }
    all
}

/// The predictions, and whether all lines could be read.
fn ledger(store: &Store) -> Result<(Vec<Entry>, bool)> {
    let (entries, unreadable) = store.ledger()?;
    if unreadable > 0 {
        warn(&format!("warn: {unreadable} ledger lines cannot be read"));
    }
    Ok((entries, unreadable == 0))
}

/// The log of one device, from the UTC day of `from_ms`. `None` when it was never read.
fn log_of(store: &Store, name: &str, id: &Mac, from_ms: u64) -> Result<Option<DeviceLog>> {
    // The other lines, most of them, say nothing to any command.
    let (batches, unreadable) = store.events_with(id, from_ms, log_events::may_say)?;
    if unreadable > 0 {
        warn(&format!(
            "warn: {name}: {unreadable} event lines cannot be read"
        ));
    }
    Ok((!batches.is_empty()).then(|| DeviceLog {
        name: name.to_string(),
        batches,
    }))
}

/// The logs of the devices in `snapshot`, from the UTC day of `from_ms`. A device whose log was
/// never read is left out.
fn logs(store: &Store, snapshot: &Snapshot, from_ms: u64) -> Result<Vec<DeviceLog>> {
    let logs = parallel::map(&snapshot.devices, |device| {
        let id = device.id.as_ref()?;
        log_of(store, &device.name, id, from_ms).transpose()
    });
    logs.into_iter().flatten().collect()
}

/// The parsed logs of all devices from the UTC day of `from_ms`. `notes` gets the devices without
/// a log: a roam to one of them is not seen.
fn parsed_logs(
    ctx: &Ctx,
    store: &Store,
    list: &[SnapshotRef],
    from_ms: u64,
    notes: &mut Vec<String>,
) -> Result<Vec<ParsedLog>> {
    let known: Vec<_> = identities(ctx, store, list, std::iter::empty())?
        .into_iter()
        .collect();
    let read = parallel::map(&known, |(name, id)| {
        let log = id.as_ref().map(|id| log_of(store, name, id, from_ms));
        Ok(log.transpose()?.flatten().map(|log| log.parsed(from_ms)))
    });
    let mut logs = Vec::new();
    for ((name, _), log) in known.iter().zip(read) {
        match log {
            Ok(Some(log)) => logs.push(log),
            Ok(None) => notes.push(format!(
                "{name}: no log is recorded, so a roam to it is not seen"
            )),
            Err(error) => return Err(error),
        }
    }
    Ok(logs)
}

/// The MAC of each of `names` and of each device in the newest snapshot. A log is stored under
/// the MAC. An unreachable device has none, so older snapshots are read too.
fn identities(
    ctx: &Ctx,
    store: &Store,
    list: &[SnapshotRef],
    names: impl Iterator<Item = String>,
) -> Result<BTreeMap<String, Option<Mac>>> {
    let mut found: BTreeMap<String, Option<Mac>> = names.map(|n| (n, None)).collect();
    let mut newest = true;
    for reference in list.iter().rev().take(check::WINDOW) {
        ctx.step(&format!("loading {}", reference.path.display()));
        let snapshot = match store.load(reference) {
            Ok(snapshot) => snapshot,
            Err(error @ StoreError::Damaged { .. }) => {
                warn(&format!("warn: {error}"));
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        for device in snapshot.devices {
            if newest {
                found.entry(device.name.clone()).or_default();
            }
            if let Some(id) = found.get_mut(&device.name) {
                *id = id.take().or(device.id);
            }
        }
        newest = false;
        if found.values().all(Option::is_some) {
            break;
        }
    }
    Ok(found)
}

fn sanitize_value(value: Value) -> Value {
    match value {
        Value::String(s) => Value::String(sanitize(&s)),
        Value::Array(a) => Value::Array(a.into_iter().map(sanitize_value).collect()),
        Value::Object(o) => Value::Object(
            o.into_iter()
                .map(|(k, v)| (sanitize(&k), sanitize_value(v)))
                .collect(),
        ),
        other => other,
    }
}

fn json(out: &mut String, value: &impl Serialize) -> Result<()> {
    let value = sanitize_value(serde_json::to_value(value)?);
    writeln!(out, "{}", serde_json::to_string_pretty(&value)?)?;
    Ok(())
}

fn finding_text(out: &mut String, prefix: &str, finding: &Finding) -> Result<()> {
    let severity = match finding.severity() {
        Severity::Info => "INFO",
        Severity::Warn => "WARN",
    };
    writeln!(
        out,
        "{prefix}{severity} {}: {}",
        finding.rule(),
        sanitize(finding.summary())
    )?;
    for line in finding.evidence() {
        writeln!(out, "  {}", sanitize(line))?;
    }
    writeln!(out, "  falsifier: {}", sanitize(finding.falsifier()))?;
    Ok(())
}

/// One unreachable device stops many rules for one reason: print the reason once.
fn indeterminate_text<'a>(
    out: &mut String,
    unknowns: impl IntoIterator<Item = &'a Indeterminate>,
) -> Result<()> {
    let mut reasons: Vec<(&str, Vec<&str>)> = Vec::new();
    for unknown in unknowns {
        match reasons.iter_mut().find(|(r, _)| *r == unknown.reason) {
            Some((_, rules)) => rules.push(unknown.rule),
            None => reasons.push((&unknown.reason, vec![unknown.rule])),
        }
    }
    for (reason, rules) in reasons {
        writeln!(out, "INDET {}: {}", rules.join(", "), sanitize(reason))?;
    }
    Ok(())
}

fn report_text(out: &mut String, report: &Report, policy: &Policy, all: bool) -> Result<()> {
    for finding in &report.findings {
        if all || !policy.is_quiet(finding) {
            policy.finding_text(out, "", finding)?;
        }
    }
    indeterminate_text(out, &report.indeterminate)?;
    if report.findings.is_empty() {
        writeln!(out, "no findings")?;
    }
    policy.summary_text(out, report, all)
}

/// `check --json`. The quiet findings are always in it, in their own list.
#[derive(Serialize)]
struct CheckOutput<'a> {
    findings: Vec<&'a Finding>,
    indeterminate: &'a [Indeterminate],
    #[serde(skip_serializing_if = "Vec::is_empty")]
    quiet: Vec<Hidden<'a>>,
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    limits: &'a [Changed],
    /// See `Report`.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    moving: &'a BTreeMap<Mac, String>,
}

/// The report of some snapshots, and what a comparison needs to know about them.
struct Assessment {
    report: Report,
    /// The newest snapshot that could be read.
    newest_ms: Option<u64>,
    /// The devices that this snapshot reached.
    reached: BTreeSet<String>,
}

/// What the snapshots of `list` before `judged` show about `clients`, as far back as the logs, and
/// what could not be read.
fn seen_before(
    ctx: &Ctx,
    store: Option<&Store>,
    list: &[SnapshotRef],
    judged: &[Snapshot],
    clients: &BTreeSet<Mac>,
) -> (Seen, Vec<String>) {
    let (mut seen, mut notes) = (Seen::only(clients), Vec::new());
    let (Some(store), Some(newest)) = (store, judged.last()) else {
        return (seen, notes);
    };
    let from = newest.taken_ms.saturating_sub(check::EVENT_WINDOW_MS);
    let list = &list[..list.len().saturating_sub(check::WINDOW)];
    let list = &list[list.partition_point(|r| r.taken_ms < from)..];
    for reference in list {
        ctx.step(&format!("loading {}", reference.path.display()));
    }
    let read = store.read_all(list, |reference| {
        let mut one = Seen::only(clients);
        one.add_snapshot(&store.load_part(reference, &Part(clients))?);
        Ok::<_, StoreError>(one)
    });
    for one in read {
        match one {
            Ok(one) => seen.join(one),
            Err(error) => notes.push(error.to_string()),
        }
    }
    (seen, notes)
}

/// Runs the rules over the newest `check::WINDOW` of `list`. With `until`, the runs and logs
/// are those of that time.
fn assess(
    ctx: &Ctx,
    store: Option<&Store>,
    list: &[SnapshotRef],
    until: Option<u64>,
    inventory: &Inventory,
) -> Result<Assessment> {
    let mut snapshots = Vec::new();
    let mut runs = Vec::new();
    let mut damaged = Vec::new();
    let mut device_logs = Vec::new();
    if let Some(store) = store {
        let window = &list[list.len().saturating_sub(check::WINDOW)..];
        for snapshot in load_window(ctx, store, window) {
            match snapshot {
                Ok(snapshot) => snapshots.push(snapshot),
                Err(error @ StoreError::Damaged { .. }) => damaged.push(error.to_string()),
                Err(error) => return Err(error.into()),
            }
        }
        let (read, unreadable) = store.runs()?;
        if unreadable > 0 {
            warn(&format!("warn: {unreadable} run lines cannot be read"));
        }
        runs = read;
        if let Some(to) = until {
            runs.retain(|r| r.started_ms.is_some_and(|started| started <= to));
        }
        if let Some(newest) = snapshots.last() {
            let from = newest.taken_ms.saturating_sub(check::EVENT_WINDOW_MS);
            device_logs = logs(store, newest, from)?;
            if let Some(to) = until {
                device_logs = log_events::until(device_logs, to);
            }
        }
    }
    let older = OnceLock::new();
    let read_older = |clients: &BTreeSet<Mac>| {
        let read: &(Seen, _) =
            older.get_or_init(|| seen_before(ctx, store, list, &snapshots, clients));
        read.0.clone()
    };
    let mut report = check::run_after(
        &read_older,
        &snapshots,
        &runs,
        &device_logs,
        &inventory.thresholds,
        &inventory.clients,
    );
    damaged.extend(older.into_inner().into_iter().flat_map(|(_, notes)| notes));
    // A snapshot that was left out must be visible in the result.
    report
        .indeterminate
        .extend(damaged.into_iter().map(|reason| Indeterminate {
            rule: check::STORE,
            reason,
        }));
    let newest = snapshots.last();
    let found = Assessment {
        report,
        newest_ms: newest.map(|s| s.taken_ms),
        reached: newest
            .iter()
            .flat_map(|s| &s.devices)
            .filter(|d| d.connect_error.is_none())
            .map(|d| d.name.clone())
            .collect(),
    };
    parallel::discard((snapshots, device_logs));
    Ok(found)
}

fn check_command(ctx: &Ctx, out: &mut String, all: bool, as_json: bool) -> Result<u8> {
    let inventory = ctx.inventory()?;
    let store = Store::open(&inventory.data_dir, &inventory.site)?;
    let list = store.as_ref().map(Store::list).transpose()?;
    let list = list.unwrap_or_default();
    let found = assess(ctx, store.as_ref(), &list, None, &inventory)?;
    let (report, policy) = (&found.report, Policy::new(&inventory, found.newest_ms));
    let shown = report.findings.iter().filter(|f| !policy.is_quiet(f));
    if as_json {
        let output = CheckOutput {
            findings: shown.clone().collect(),
            indeterminate: &report.indeterminate,
            quiet: policy.hidden(&report.findings),
            limits: &policy.limits,
            moving: &report.moving,
        };
        json(out, &output)?;
    } else {
        report_text(out, report, &policy, all)?;
    }
    let warns = shown.into_iter().any(|f| f.severity() == Severity::Warn);
    Ok(if warns { CONTENT } else { CLEAN })
}

fn dispatch(ctx: &Ctx, command: Command, out: &mut String) -> Result<u8> {
    match command {
        Command::Collect {
            snapshot,
            events,
            neighbors,
            device,
            dryrun,
            json,
        } => {
            // Without a flag, both.
            let what = collect::What {
                snapshot: !events,
                events: !snapshot,
                neighbors,
            };
            collect::run(ctx, out, &device, what, dryrun, json)
        }
        Command::Check {
            new: false,
            all,
            json,
        } => check_command(ctx, out, all, json),
        Command::Check {
            new: true,
            all,
            json,
        } => check_new::run(ctx, out, all, json),
        Command::Diff {
            since,
            device,
            json,
        } => diff::run(ctx, out, since.as_deref(), device.as_deref(), json),
        Command::History {
            device,
            pattern,
            since,
            json,
        } => history::run(
            ctx,
            out,
            device.as_deref(),
            pattern.as_deref(),
            since.as_deref(),
            json,
        ),
        Command::Events {
            device,
            since,
            json,
        } => events::run(ctx, out, device.as_deref(), since.as_deref(), json),
        Command::Inspect {
            table,
            device,
            json,
        } => inspect::run(ctx, out, table, device.as_deref(), json),
        Command::Series {
            table,
            device,
            since,
            json,
        } => series::run(ctx, out, table, device.as_deref(), since.as_deref(), json),
        Command::Explain { rule } => explain::run(out, rule.as_deref()),
        Command::Skills { command } => skills::run(out, &command),
        Command::Metrics {
            device,
            metric,
            since,
            json,
        } => predict::metrics(
            ctx,
            out,
            device.as_deref(),
            metric.as_deref(),
            since.as_deref(),
            json,
        ),
        Command::Predict(args) => predict::predict(ctx, out, &args),
        Command::Grade { id, json } => predict::grade(ctx, out, id.as_deref(), json),
        Command::Propose { json } => change::propose_command(ctx, out, json),
        Command::Apply {
            id,
            approve,
            at,
            dryrun,
        } => change::apply_command(ctx, out, &id, approve.as_deref(), at.as_deref(), dryrun),
        Command::Undo {
            id,
            approve,
            dryrun,
        } => change::undo_command(ctx, out, &id, approve.as_deref(), dryrun),
        Command::Changes {
            resolve,
            clear,
            json,
        } => change::changes_command(ctx, out, resolve.as_deref(), clear.as_deref(), json),
        Command::Prune { keep, apply, json } => prune::run(ctx, out, &keep, apply, json),
        Command::Doctor { device, json } => doctor::run(ctx, out, device.as_deref(), json),
        Command::Config { command } => config::run(ctx, out, &command),
    }
}

/// The error and its causes. A cause that the text already names is not repeated.
fn describe(error: &anyhow::Error) -> String {
    let mut text = error.to_string();
    for cause in error.chain().skip(1).map(ToString::to_string) {
        if !text.contains(&cause) {
            text = format!("{text}: {cause}");
        }
    }
    text
}

/// A reader that stops early (`| head`) is a normal end.
fn print(text: &str) -> std::io::Result<()> {
    let mut stdout = std::io::stdout().lock();
    match write!(stdout, "{text}").and_then(|()| stdout.flush()) {
        Err(error) if error.kind() != std::io::ErrorKind::BrokenPipe => Err(error),
        _ => Ok(()),
    }
}

pub(crate) fn run() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => {
            let _ = error.print();
            return ExitCode::from(if error.use_stderr() {
                COULD_NOT_RUN
            } else {
                CLEAN
            });
        }
    };
    let ctx = Ctx {
        config: cli.config,
        verbose: cli.verbose,
    };
    let mut out = String::new();
    let result = dispatch(&ctx, cli.command, &mut out);
    let printed = print(&out);
    let code = match (result, printed) {
        (Ok(code), Ok(())) => code,
        (Err(error), _) => {
            warn(&format!("error: {}", describe(&error)));
            COULD_NOT_RUN
        }
        (_, Err(error)) => {
            warn(&format!("error: cannot write the output: {error}"));
            COULD_NOT_RUN
        }
    };
    ExitCode::from(code)
}
