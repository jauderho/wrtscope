//! Command definitions and dispatch.

mod collect;
mod config;
mod diff;
mod doctor;
mod history;
mod inspect;
mod series;

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use serde::Serialize;
use serde_json::Value;
use wrtscope::check::{self, Report, Severity};
use wrtscope::inventory::{Inventory, xdg_dir};
use wrtscope::store::{SnapshotRef, Store, StoreError};
use wrtscope::terminal::sanitize;

const CLEAN: u8 = 0;
const CONTENT: u8 = 1;
const COULD_NOT_RUN: u8 = 2;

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
    /// Read the devices and append a snapshot
    Collect {
        /// Collect only this device (repeatable)
        #[arg(long, value_name = "NAME")]
        device: Vec<String>,
        /// Print each call that would be made, and make none
        #[arg(long)]
        dryrun: bool,
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
    /// Run the rules over the recorded data
    Check {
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
    /// Check the config, the store and the device logins
    Doctor {
        /// Check only this device
        #[arg(long, value_name = "NAME")]
        device: Option<String>,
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

fn report_text(out: &mut String, report: &Report) -> Result<()> {
    for finding in &report.findings {
        let severity = match finding.severity() {
            Severity::Info => "INFO",
            Severity::Warn => "WARN",
        };
        writeln!(
            out,
            "{severity} {}: {}",
            finding.rule(),
            sanitize(finding.summary())
        )?;
        for line in finding.evidence() {
            writeln!(out, "  {}", sanitize(line))?;
        }
        writeln!(out, "  falsifier: {}", sanitize(finding.falsifier()))?;
    }
    // One unreachable device stops many rules for one reason: print the reason once.
    let mut reasons: Vec<(&str, Vec<&str>)> = Vec::new();
    for unknown in &report.indeterminate {
        match reasons.iter_mut().find(|(r, _)| *r == unknown.reason) {
            Some((_, rules)) => rules.push(unknown.rule),
            None => reasons.push((&unknown.reason, vec![unknown.rule])),
        }
    }
    for (reason, rules) in reasons {
        writeln!(out, "INDET {}: {}", rules.join(", "), sanitize(reason))?;
    }
    if report.findings.is_empty() {
        writeln!(out, "no findings")?;
    }
    Ok(())
}

fn check_command(ctx: &Ctx, out: &mut String, as_json: bool) -> Result<u8> {
    let mut snapshots = Vec::new();
    let mut runs = Vec::new();
    let mut damaged = Vec::new();
    if let Some(store) = ctx.store()? {
        let list = store.list()?;
        for reference in &list[list.len().saturating_sub(check::WINDOW)..] {
            ctx.step(&format!("loading {}", reference.path.display()));
            match store.load(reference) {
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
    }
    let mut report = check::run(&snapshots, &runs);
    // A snapshot that was left out must be visible in the result.
    report
        .indeterminate
        .extend(damaged.into_iter().map(|reason| check::Indeterminate {
            rule: "store",
            reason,
        }));
    if as_json {
        json(out, &report)?;
    } else {
        report_text(out, &report)?;
    }
    let warns = report
        .findings
        .iter()
        .any(|f| f.severity() == Severity::Warn);
    Ok(if warns { CONTENT } else { CLEAN })
}

fn dispatch(ctx: &Ctx, command: Command, out: &mut String) -> Result<u8> {
    match command {
        Command::Collect {
            device,
            dryrun,
            json,
        } => collect::run(ctx, out, &device, dryrun, json),
        Command::Check { json } => check_command(ctx, out, json),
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
        Command::Doctor { device } => doctor::run(ctx, out, device.as_deref()),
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
