//! `wrtscope series`: measurements over the recorded snapshots, oldest first.

use std::iter::once;

use anyhow::{Result, bail};
use clap::ValueEnum;
use serde_json::{Map, Value};
use wrtscope::metrics::{Metric, ports_use};
use wrtscope::parallel;
use wrtscope::ports::switch_ports;
use wrtscope::record::Snapshot;
use wrtscope::series::{
    Interval, Part, Subject, Window, airtime, client_deltas, cpu_percent, percent, port_deltas,
    subjects, temperatures,
};
use wrtscope::store::{SnapshotRef, Store, StoreError};
use wrtscope::terminal::sanitize;
use wrtscope::types::utc;

use super::diff::{cutoff, write_note};
use super::inspect::write_table;
use super::{CLEAN, Ctx, batch, json, warn};

/// A year of snapshots takes long to read.
pub(super) const MAX_SNAPSHOTS: usize = 1000;

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(super) enum Table {
    Airtime,
    Clients,
    Cpu,
    Temperature,
    Ports,
}

impl Table {
    /// The columns after TIME and DEVICE.
    fn columns(self) -> &'static [&'static str] {
        match self {
            Self::Airtime => &["RADIO", "MHZ", "BUSY%", "TX%", "OWN-RX%", "NOT-SELF%"],
            Self::Clients => &["RADIO", "MAC", "PACKETS", "RETRIES", "FAILED"],
            Self::Cpu => &["CPU%"],
            Self::Temperature => &["SENSOR", "CELSIUS"],
            Self::Ports => &["PORT", "ERRORS", "LINK-CHANGES", "OVERFLOWS"],
        }
    }

    fn uses(self, source: &str) -> bool {
        match self {
            Self::Airtime => Metric::AirtimeBusy.uses(source),
            Self::Clients => Metric::ClientRetry.uses(source),
            Self::Cpu => Metric::Cpu.uses(source),
            Self::Temperature => Metric::Temperature.uses(source),
            Self::Ports => ports_use(source),
        }
    }
}

/// The cells after TIME and DEVICE. `None` is unknown.
type Cells = Vec<Option<String>>;

struct Row {
    at_ms: u64,
    device: String,
    cells: Cells,
}

/// What the parts of one device gave.
#[derive(Default)]
struct Found {
    device: String,
    /// There is a good read.
    read: bool,
    /// There are two good reads to compare.
    compared: bool,
    /// The device has a switch with its own ports.
    switch: bool,
    rows: Vec<(u64, Cells)>,
}

fn one_decimal(value: Option<f64>) -> Option<String> {
    value.map(|v| format!("{v:.1}"))
}

fn count(value: Option<u64>) -> Option<String> {
    value.map(|v| v.to_string())
}

/// A row that has only its first data column, or none.
fn blank(table: Table, first: Option<&str>) -> Cells {
    let mut cells = vec![None; table.columns().len()];
    if let Some(cell) = cells.first_mut() {
        *cell = first.map(str::to_string);
    }
    cells
}

fn interval_rows(table: Table, interval: &Interval) -> Vec<Cells> {
    if interval.rebooted {
        return vec![blank(table, Some("restart"))];
    }
    let rows: Vec<Cells> = match table {
        Table::Airtime => airtime(interval)
            .into_iter()
            .map(|a| {
                let bound = if a.own_rx.is_none() { "<=" } else { "" };
                let not_self = one_decimal(a.not_self_percent()).map(|p| format!("{bound}{p}"));
                let own_rx = one_decimal(a.own_rx.and_then(|rx| percent(rx, a.active)));
                let (busy, tx) = (a.busy_percent(), percent(a.tx, a.active));
                vec![
                    Some(a.radio),
                    Some(a.frequency.to_string()),
                    one_decimal(busy),
                    one_decimal(tx),
                    own_rx,
                    not_self,
                ]
            })
            .collect(),
        Table::Clients => client_deltas(interval)
            .into_iter()
            .map(|c| {
                vec![
                    Some(c.radio),
                    Some(c.mac.to_string()),
                    Some(c.tx_packets.to_string()),
                    Some(c.tx_retries.to_string()),
                    Some(c.tx_failed.to_string()),
                ]
            })
            .collect(),
        Table::Cpu => vec![vec![one_decimal(cpu_percent(interval))]],
        Table::Ports => {
            let deltas = port_deltas(interval);
            // No port at all is unknown, not clean.
            if deltas.is_empty() {
                return vec![blank(table, None)];
            }
            return deltas
                .into_iter()
                .filter(|p| [p.errors, p.carrier_changes, p.overflows] != [Some(0); 3])
                .map(|p| {
                    vec![
                        Some(p.port),
                        count(p.errors),
                        count(p.carrier_changes),
                        count(p.overflows),
                    ]
                })
                .collect();
        }
        // Temperatures are samples of one read, not differences.
        Table::Temperature => Vec::new(),
    };
    if rows.is_empty() {
        vec![blank(table, None)]
    } else {
        rows
    }
}

fn part_rows(table: Table, part: &Part) -> Vec<(u64, Cells)> {
    let mut rows = Vec::new();
    if matches!(table, Table::Temperature) {
        for interval in part.intervals.iter().filter(|i| i.rebooted) {
            rows.push((interval.to.at_ms, blank(table, Some("restart"))));
        }
        for shot in &part.shots {
            let sensors = temperatures(shot.device);
            if sensors.is_empty() {
                rows.push((shot.at_ms, blank(table, None)));
            }
            for t in sensors {
                let cells = vec![Some(t.sensor), one_decimal(Some(t.celsius))];
                rows.push((shot.at_ms, cells));
            }
        }
    } else {
        for interval in &part.intervals {
            let at = interval.to.at_ms;
            rows.extend(interval_rows(table, interval).into_iter().map(|c| (at, c)));
        }
    }
    rows
}

/// The readable snapshots of `list`, in its order, with the replies of the `wanted` sources
/// only. `None` for a damaged one, with a warning and a note.
pub(super) fn load_only(
    ctx: &Ctx,
    store: &Store,
    list: &[SnapshotRef],
    notes: &mut Vec<String>,
    wanted: impl Fn(&str) -> bool + Sync,
) -> Result<Vec<Option<Snapshot>>> {
    for reference in list {
        ctx.step(&format!("loading {}", reference.path.display()));
    }
    let loaded = store.read_all(list, |reference| store.load_only(reference, &wanted));
    let loaded = list.iter().zip(loaded);
    loaded
        .map(|(reference, snapshot)| readable(reference, snapshot, notes))
        .collect()
}

/// `None` for a damaged snapshot, with a warning and a note.
pub(super) fn readable(
    reference: &SnapshotRef,
    snapshot: Result<Snapshot, StoreError>,
    notes: &mut Vec<String>,
) -> Result<Option<Snapshot>> {
    match snapshot {
        Ok(snapshot) => Ok(Some(snapshot)),
        Err(error @ StoreError::Damaged { .. }) => {
            warn(&format!("warn: {error}"));
            notes.push(format!(
                "the snapshot at {} is damaged and was not read",
                utc(reference.taken_ms)
            ));
            Ok(None)
        }
        Err(error) => Err(error.into()),
    }
}

/// The devices of the newest snapshot that can be read, with their ids. `None` when none can be
/// read.
fn find_subjects(store: &Store, list: &[SnapshotRef]) -> Result<Option<Vec<Subject>>> {
    let mut found: Option<Vec<Subject>> = None;
    let (older, newest) = list.split_at(list.len().saturating_sub(1));
    // The newest one is enough, except when a device was not reachable.
    for part in once(newest).chain(older.rchunks(batch(store, list))) {
        let loaded = store.read_all(part, |reference| store.load_only(reference, |_| false));
        for snapshot in loaded.into_iter().rev() {
            let snapshot = match snapshot {
                Ok(snapshot) => snapshot,
                // The caller reads it again, and says so.
                Err(StoreError::Damaged { .. }) => continue,
                Err(error) => return Err(error.into()),
            };
            let subjects = found.get_or_insert_with(|| subjects(&snapshot));
            subjects.iter_mut().for_each(|s| s.learn(&snapshot));
        }
        if found.iter().flatten().all(|s| s.id.is_some()) && found.is_some() {
            break;
        }
    }
    Ok(found)
}

/// Gives the reads of each device in the newest snapshots of `list` to `each`, in parts, oldest
/// first. An error if no snapshot can be read. Only the replies of the `wanted` sources are there.
pub(super) fn walk(
    ctx: &Ctx,
    store: &Store,
    list: &[SnapshotRef],
    notes: &mut Vec<String>,
    wanted: impl Fn(&str) -> bool + Sync,
    mut each: impl FnMut(&[Part]),
) -> Result<()> {
    let older = list.len().saturating_sub(MAX_SNAPSHOTS);
    if older > 0 {
        notes.push(format!(
            "only the newest {MAX_SNAPSHOTS} snapshots are read, {older} older ones are not"
        ));
    }
    let list = list.get(older..).unwrap_or_default();
    let subjects = find_subjects(store, list)?;
    let none = subjects.is_none();
    let mut window = Window::new(subjects.unwrap_or_default());
    for part in list.chunks(batch(store, list)) {
        let loaded = load_only(ctx, store, part, notes, &wanted)?;
        parallel::discard(window.next(loaded.into_iter().flatten().collect()));
        each(&window.parts());
    }
    parallel::discard(window);
    if none {
        bail!("no snapshot can be read");
    }
    Ok(())
}

pub(super) fn run(
    ctx: &Ctx,
    out: &mut String,
    table: Table,
    device: Option<&str>,
    since: Option<&str>,
    as_json: bool,
) -> Result<u8> {
    let (store, list) = ctx.snapshots()?;
    let Some(newest) = list.last() else {
        bail!("no snapshot is recorded");
    };
    let cutoff = since
        .map(|when| cutoff(when, newest.taken_ms))
        .transpose()?;

    let mut notes = Vec::new();
    // Snapshots before `--since` are read too: the first difference needs one.
    let wanted = |source: &str| table.uses(source);
    // In the order of the devices.
    let mut all: Vec<Found> = Vec::new();
    walk(ctx, &store, &list, &mut notes, wanted, |parts| {
        all.resize_with(parts.len(), Found::default);
        let rows = parallel::map(parts, |part| part_rows(table, part));
        for ((found, part), rows) in all.iter_mut().zip(parts).zip(rows) {
            found.device = part.name.to_string();
            found.read |= !part.shots.is_empty();
            found.compared |= !part.intervals.is_empty();
            found.switch |= matches!(table, Table::Ports)
                && part.shots.iter().any(|s| switch_ports(s.device).is_ok());
            let rows = rows.into_iter();
            found
                .rows
                .extend(rows.filter(|(at_ms, _)| cutoff.is_none_or(|c| *at_ms > c)));
        }
    })?;
    if let Some(name) = device {
        all.retain(|found| found.device == name);
        if all.is_empty() {
            bail!("no device {name:?} is in the newest snapshot");
        }
    }

    let mut rows = Vec::new();
    for found in all {
        let name = &found.device;
        if !found.read {
            notes.push(format!("{name}: no good read is recorded"));
        } else if !matches!(table, Table::Temperature) && !found.compared {
            notes.push(format!("{name}: two good reads are needed"));
        }
        if found.switch {
            notes.push(format!(
                "{name}: error counters and link changes of the switch ports are not available"
            ));
        }
        rows.extend(found.rows.into_iter().map(|(at_ms, cells)| Row {
            at_ms,
            device: found.device.clone(),
            cells,
        }));
    }
    // Stable: the rows of one read stay in their order.
    rows.sort_by_key(|row| row.at_ms);
    if matches!(table, Table::Ports) {
        notes.push("OVERFLOWS: times that the receive buffer was full".into());
        notes.push("only rows with a number above 0, or unknown, are shown".into());
    }

    let columns: Vec<&str> = ["TIME", "DEVICE"]
        .into_iter()
        .chain(table.columns().iter().copied())
        .collect();
    let rows = rows.into_iter().map(|row| {
        [Some(utc(row.at_ms)), Some(row.device)]
            .into_iter()
            .chain(row.cells)
            .collect::<Cells>()
    });
    if as_json {
        let rows: Vec<Map<String, Value>> = rows
            .map(|row| {
                columns
                    .iter()
                    .zip(row)
                    .map(|(name, cell)| (name.to_ascii_lowercase(), Value::from(cell)))
                    .collect()
            })
            .collect();
        json(out, &serde_json::json!({"rows": rows, "notes": notes}))?;
    } else {
        let header = columns.iter().map(|c| (*c).to_string()).collect();
        let mut lines: Vec<Vec<String>> = vec![header];
        lines.extend(rows.map(|row| {
            row.into_iter()
                .map(|cell| cell.map_or("-".to_string(), |c| sanitize(&c)))
                .collect()
        }));
        write_table(out, &lines)?;
        for note in &notes {
            write_note(out, note)?;
        }
    }
    Ok(CLEAN)
}
