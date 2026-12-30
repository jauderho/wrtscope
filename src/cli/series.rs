//! `wrtscope series`: measurements over the recorded snapshots, oldest first.

use std::collections::BTreeSet;

use anyhow::{Result, bail};
use clap::ValueEnum;
use serde_json::{Map, Value};
use wrtscope::metrics::{keep_ports, keep_used};
use wrtscope::ports::switch_ports;
use wrtscope::record::Snapshot;
use wrtscope::registry::Source;
use wrtscope::series::{
    Interval, Track, airtime, client_deltas, cpu_percent, percent, port_deltas, temperatures,
    tracks, trim,
};
use wrtscope::store::{SnapshotRef, Store, StoreError};
use wrtscope::terminal::sanitize;
use wrtscope::types::utc;

use super::diff::{cutoff, write_note};
use super::inspect::write_table;
use super::{CLEAN, Ctx, json, warn};

/// Each snapshot stays in memory while the tables are made.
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
            Self::Ports => &["PORT", "ERRORS", "LINK-CHANGES"],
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
                .filter(|p| p.errors != Some(0) || p.carrier_changes != Some(0))
                .map(|p| vec![Some(p.port), count(p.errors), count(p.carrier_changes)])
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

fn track_rows(table: Table, track: &Track) -> Vec<(u64, Cells)> {
    let mut rows = Vec::new();
    if matches!(table, Table::Temperature) {
        for interval in track.intervals().filter(|i| i.rebooted) {
            rows.push((interval.to.at_ms, blank(table, Some("restart"))));
        }
        for shot in &track.shots {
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
        for interval in track.intervals() {
            let at = interval.to.at_ms;
            rows.extend(interval_rows(table, &interval).into_iter().map(|c| (at, c)));
        }
    }
    rows
}

/// As `load_trimmed`, without the replies of the steering daemons about clients.
pub(super) fn load_one(
    ctx: &Ctx,
    store: &Store,
    reference: &SnapshotRef,
    notes: &mut Vec<String>,
) -> Result<Option<Snapshot>> {
    let mut snapshot = load_trimmed(ctx, store, reference, notes)?;
    // Only `check` and `propose` use them.
    let steering = [
        Source::DawnHearingMap,
        Source::UsteerClients,
        Source::UsteerRemoteInfo,
    ]
    .map(|source| source.name());
    for device in snapshot.iter_mut().flat_map(|s| &mut s.devices) {
        for name in &steering {
            device.responses.remove(name);
        }
    }
    Ok(snapshot)
}

/// `None` for a damaged snapshot, with a warning and a note.
pub(super) fn load_trimmed(
    ctx: &Ctx,
    store: &Store,
    reference: &SnapshotRef,
    notes: &mut Vec<String>,
) -> Result<Option<Snapshot>> {
    ctx.step(&format!("loading {}", reference.path.display()));
    match store.load(reference) {
        Ok(mut snapshot) => {
            trim(&mut snapshot);
            Ok(Some(snapshot))
        }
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

/// Drops what no metric uses.
pub(super) fn keep_metrics(snapshot: &mut Snapshot) {
    keep_used(snapshot, &BTreeSet::new());
}

/// The readable snapshots among the newest of `list`, oldest first. An error if there is none.
/// `keep` drops what the caller does not use, because all of them stay in memory.
pub(super) fn load_newest(
    ctx: &Ctx,
    store: &Store,
    list: &[SnapshotRef],
    notes: &mut Vec<String>,
    keep: fn(&mut Snapshot),
) -> Result<Vec<Snapshot>> {
    let older = list.len().saturating_sub(MAX_SNAPSHOTS);
    if older > 0 {
        notes.push(format!(
            "only the newest {MAX_SNAPSHOTS} snapshots are read, {older} older ones are not"
        ));
    }
    let mut snapshots = Vec::new();
    for reference in list.iter().skip(older) {
        let mut snapshot = load_one(ctx, store, reference, notes)?;
        snapshot.iter_mut().for_each(keep);
        snapshots.extend(snapshot);
    }
    if snapshots.is_empty() {
        bail!("no snapshot can be read");
    }
    Ok(snapshots)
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
    let keep = match table {
        Table::Ports => keep_ports,
        _ => keep_metrics,
    };
    let snapshots = load_newest(ctx, &store, &list, &mut notes, keep)?;
    let mut tracks = tracks(&snapshots);
    if let Some(name) = device {
        tracks.retain(|t| t.name == name);
        if tracks.is_empty() {
            bail!("no device {name:?} is in the newest snapshot");
        }
    }

    let mut rows = Vec::new();
    for track in &tracks {
        if track.shots.is_empty() {
            notes.push(format!("{}: no good read is recorded", track.name));
        } else if !matches!(table, Table::Temperature) && track.intervals().next().is_none() {
            notes.push(format!("{}: two good reads are needed", track.name));
        }
        if matches!(table, Table::Ports)
            && track.shots.iter().any(|s| switch_ports(s.device).is_ok())
        {
            notes.push(format!(
                "{}: error counters and link changes of the switch ports are not available",
                track.name
            ));
        }
        rows.extend(
            track_rows(table, track)
                .into_iter()
                .filter(|(at_ms, _)| cutoff.is_none_or(|c| *at_ms > c))
                .map(|(at_ms, cells)| Row {
                    at_ms,
                    device: track.name.to_string(),
                    cells,
                }),
        );
    }
    // Stable: the rows of one read stay in their order.
    rows.sort_by_key(|row| row.at_ms);
    if matches!(table, Table::Ports) {
        notes.push("only rows with errors or link changes above 0, or unknown, are shown".into());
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
