//! `wrtscope collect`.

use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;
use std::sync::{Arc, Mutex, PoisonError};

use anyhow::{Context, Result, bail};
use serde::Serialize;
use wrtscope::collect::{EventRead, SCAN_CHECK, collect_site, read_events};
use wrtscope::events::{Batch, Gap, advance};
use wrtscope::fingerprint::Fingerprinter;
use wrtscope::inventory::{Device, Inventory};
use wrtscope::record::{DeviceSnapshot, FetchOutcome};
use wrtscope::registry;
use wrtscope::store::{RunRecord, Store};
use wrtscope::terminal::sanitize;
use wrtscope::transport::{ConnectError, DeviceAccess, Session};
use wrtscope::types::{IfName, now_unix_millis};

use super::{CLEAN, CONTENT, COULD_NOT_RUN, Ctx, env, json, warn};

/// Stands for an interface name in `--dryrun` output.
const PLACEHOLDER: &str = "IFNAME";

pub(super) fn key_path(inventory: &Inventory) -> std::path::PathBuf {
    inventory.data_dir.join("fingerprint.key")
}

/// The devices named, or all of them.
pub(super) fn select(inventory: &Inventory, names: &[String]) -> Result<Vec<Device>> {
    if let Some(unknown) = names
        .iter()
        .find(|n| !inventory.devices.iter().any(|d| &d.name == *n))
    {
        bail!("no device named {unknown} in the config");
    }
    Ok(inventory
        .devices
        .iter()
        .filter(|d| names.is_empty() || names.contains(&d.name))
        .cloned()
        .collect())
}

/// The parts of a run.
#[derive(Debug, Clone, Copy)]
pub(super) struct What {
    pub snapshot: bool,
    pub events: bool,
    /// Scan for other networks, in the snapshot.
    pub neighbors: bool,
}

impl What {
    /// A login is the most work for a device, so the log is read with the session of the
    /// snapshot. Not after scans: they can take longer than a session is valid.
    fn one_session(self) -> bool {
        self.snapshot && self.events && !self.neighbors
    }
}

fn dryrun_text(out: &mut String, devices: &[Device], what: What) -> Result<()> {
    let placeholder = IfName::parse(PLACEHOLDER)?;
    for device in devices {
        writeln!(
            out,
            "{} {}",
            sanitize(&device.name),
            sanitize(&device.url.to_string())
        )?;
        let mut plans = Vec::new();
        let mut last = Vec::new();
        if what.snapshot {
            let mut plan = registry::device_plan();
            plan.extend(registry::interface_plan(&placeholder));
            plan.extend(device.ping.map(registry::Source::Ping));
            let scan = what.neighbors.then(|| placeholder.clone());
            plan.extend(scan.map(registry::Source::IwinfoScan));
            last = plan;
        }
        if what.events {
            if !what.one_session() {
                plans.push(std::mem::take(&mut last));
            }
            last.extend(registry::event_plan());
        }
        plans.push(last);
        plans.retain(|plan| !plan.is_empty());
        for plan in plans {
            writeln!(out, "  session login")?;
            for source in plan {
                let call = source.call();
                let line = format!("{} {} {}", call.object, call.method, call.args);
                writeln!(out, "  {}", line.replace(PLACEHOLDER, "<ifname>"))?;
            }
            writeln!(out, "  session destroy")?;
        }
    }
    Ok(())
}

#[derive(Serialize)]
struct DeviceLine {
    name: String,
    connect_error: Option<String>,
    ok: usize,
    absent: usize,
    denied: usize,
    failed: usize,
}

impl DeviceLine {
    fn new(device: &DeviceSnapshot) -> Self {
        let mut line = Self {
            name: device.name.clone(),
            connect_error: device.connect_error.clone(),
            ok: 0,
            absent: 0,
            denied: 0,
            failed: 0,
        };
        for record in &device.records {
            match record.outcome {
                FetchOutcome::Ok => line.ok += 1,
                FetchOutcome::Absent => line.absent += 1,
                FetchOutcome::Denied => line.denied += 1,
                FetchOutcome::Failed { .. } => line.failed += 1,
            }
        }
        line
    }
}

fn refused(device: &DeviceSnapshot, prefix: &str) -> bool {
    device
        .records
        .iter()
        .any(|r| r.outcome == FetchOutcome::Denied && r.source.starts_with(prefix))
}

/// What a read of the log of one device gave.
#[derive(Serialize)]
struct EventLine {
    name: String,
    error: Option<String>,
    /// New entries, without the noise.
    kept: usize,
    noise: u64,
    gap: Option<Gap>,
    /// How far back the log of the device goes.
    buffer_minutes: Option<u64>,
}

impl EventLine {
    fn new(name: String, result: Result<Option<Batch>, String>) -> Self {
        let (batch, error) = match result {
            Ok(batch) => (batch, None),
            Err(error) => (None, Some(error)),
        };
        Self {
            name,
            error,
            kept: batch.as_ref().map_or(0, |b| b.entries.len()),
            noise: batch.as_ref().map_or(0, |b| b.skipped),
            buffer_minutes: batch.as_ref().and_then(|b| Some(b.buffer_ms? / 60_000)),
            gap: batch.and_then(|b| b.gap),
        }
    }

    fn text(&self) -> String {
        let name = &self.name;
        if let Some(error) = &self.error {
            return format!("{name}: log not read: {error}");
        }
        let gap = match &self.gap {
            None => String::new(),
            Some(Gap::Restarted) => ", gap: the log started again".to_string(),
            Some(Gap::Lost { entries }) => format!(", gap: {entries} entries were lost"),
        };
        let buffer = self
            .buffer_minutes
            .map_or("unknown".to_string(), |m| format!("{m} min"));
        format!(
            "{name}: log: new={} noise={} buffer={buffer}{gap}",
            self.kept, self.noise
        )
    }
}

#[derive(Serialize, Default)]
struct Summary {
    snapshot: Option<String>,
    devices: Vec<DeviceLine>,
    events: Vec<EventLine>,
}

#[derive(Default)]
struct Collected {
    summary: Summary,
    failed_devices: Vec<String>,
    error: Option<String>,
}

impl Collected {
    fn failed(&mut self, device: &str) {
        if !self.failed_devices.iter().any(|d| d == device) {
            self.failed_devices.push(device.to_string());
        }
    }
}

fn connect(
    ctx: &Ctx,
    accesses: &HashMap<String, DeviceAccess>,
    writers: &Mutex<BTreeSet<String>>,
    device: &Device,
) -> Result<Session, ConnectError> {
    let access = accesses
        .get(&device.name)
        .ok_or_else(|| ConnectError::Unreachable("no credentials".to_string()))?;
    ctx.step(&format!("{}: logging in", device.name));
    let session = Session::connect(access)?;
    let grants = session.write_grants();
    if !grants.is_empty() {
        writers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(format!(
                "warning: the login for {} can write: {}",
                device.name,
                grants.join(", ")
            ));
    }
    Ok(session)
}

/// Reads the log of all devices at the same time, and stores what is new.
fn record_events(
    ctx: &Ctx,
    store: &Store,
    devices: &[Device],
    connect: impl Fn(&Device) -> Result<Arc<Session>, ConnectError> + Sync,
    secrets: &Fingerprinter,
    out: &mut Collected,
) {
    let connect = &connect;
    let reads: Vec<EventRead> = std::thread::scope(|scope| {
        let threads: Vec<_> = devices
            .iter()
            .map(|d| {
                (
                    d,
                    scope.spawn(move || read_events(d, || connect(d), secrets)),
                )
            })
            .collect();
        threads
            .into_iter()
            .map(|(device, thread)| {
                thread.join().unwrap_or_else(|_| EventRead {
                    name: device.name.clone(),
                    connected: false,
                    result: Err("internal error".to_string()),
                })
            })
            .collect()
    });
    for EventRead {
        name,
        connected,
        result,
    } in reads
    {
        if !connected {
            out.failed(&name);
        }
        let result = result.and_then(|(id, read)| {
            let collector = wrtscope::collector_id();
            store
                .append_events(&id, |before| advance(before, &name, &collector, read))
                .map_err(|e| {
                    out.error = Some(e.to_string());
                    e.to_string()
                })
        });
        ctx.step(&format!("{name}: log read"));
        out.summary.events.push(EventLine::new(name, result));
    }
}

fn record(
    ctx: &Ctx,
    inventory: &Inventory,
    store: &Store,
    devices: &[Device],
    taken_ms: Option<u64>,
    what: What,
) -> Result<Collected> {
    let taken_ms = taken_ms.context("the system clock is before 1970")?;
    // All passwords first, so that a missing one stops the run before any connection.
    let mut accesses = HashMap::new();
    for device in devices {
        let access = device.access(inventory.timeout, &env)?;
        accesses.insert(device.name.clone(), access);
    }
    let secrets = Fingerprinter::load_or_create(&key_path(inventory))?;
    let writers = Mutex::new(BTreeSet::new());
    let login = |device: &Device| connect(ctx, &accesses, &writers, device).map(Arc::new);
    let sessions: Mutex<HashMap<String, Arc<Session>>> = Mutex::default();
    let first = |device: &Device| {
        let session = login(device)?;
        if what.one_session() {
            let mut all = sessions.lock().unwrap_or_else(PoisonError::into_inner);
            all.insert(device.name.clone(), session.clone());
        }
        Ok(session)
    };
    let again = |device: &Device| {
        let mut all = sessions.lock().unwrap_or_else(PoisonError::into_inner);
        let open = all.remove(&device.name);
        drop(all);
        open.map_or_else(|| login(device), Ok)
    };
    let mut out = Collected::default();
    if what.snapshot {
        let snapshot = collect_site(
            &inventory.site,
            taken_ms,
            devices,
            first,
            &secrets,
            what.neighbors,
        );
        if snapshot.devices.iter().any(|d| refused(d, "iwinfo.scan:")) {
            warn(
                "warning: a scan was refused: `wrtscope config acl --neighbors` prints the ACL \
                 that permits it",
            );
        }
        for device in &snapshot.devices {
            for record in &device.records {
                if let (Some(ifname), FetchOutcome::Failed { reason }) =
                    (record.source.strip_prefix(SCAN_CHECK), &record.outcome)
                {
                    warn(&format!("WARNING: {} {ifname}: {reason}", device.name));
                }
            }
        }
        if snapshot
            .devices
            .iter()
            .any(|d| refused(d, "file.exec:ping "))
        {
            warn(
                "warning: a ping was refused: `wrtscope config acl --ping <IPv4>` prints the ACL \
                 that permits it",
            );
        }
        for device in &snapshot.devices {
            if device.connect_error.is_some() {
                out.failed(&device.name);
            }
            out.summary.devices.push(DeviceLine::new(device));
        }
        if out.failed_devices.len() == snapshot.devices.len() {
            out.error = Some("no device could be collected".to_string());
        } else {
            match store.append(&snapshot) {
                Ok(reference) => {
                    ctx.step(&format!("wrote {}", reference.path.display()));
                    out.summary.snapshot = Some(reference.path.display().to_string());
                }
                Err(e) => out.error = Some(e.to_string()),
            }
        }
    }
    // After the snapshot, so that the log covers the time of the snapshot.
    if what.events {
        record_events(ctx, store, devices, again, &secrets, &mut out);
        if !what.snapshot && out.summary.events.iter().all(|e| e.error.is_some()) {
            // Keeps the reason of a store that cannot be written.
            out.error
                .get_or_insert_with(|| "no log could be read".to_string());
        }
    }
    for line in writers.into_inner().unwrap_or_else(PoisonError::into_inner) {
        warn(&line);
    }
    Ok(out)
}

pub(super) fn run(
    ctx: &Ctx,
    out: &mut String,
    names: &[String],
    what: What,
    dryrun: bool,
    as_json: bool,
) -> Result<u8> {
    let inventory = ctx.inventory()?;
    let devices = select(&inventory, names)?;
    if dryrun {
        dryrun_text(out, &devices, what)?;
        return Ok(CLEAN);
    }
    let store = Store::create(&inventory.data_dir, &inventory.site)?;
    let started_ms = now_unix_millis();
    let result = record(ctx, &inventory, &store, &devices, started_ms, what);

    // Every run leaves a line, also one that failed.
    let (failed_devices, error) = match &result {
        Ok(c) => (c.failed_devices.clone(), c.error.clone()),
        Err(e) => (Vec::new(), Some(e.to_string())),
    };
    let appended = store.append_run(&RunRecord {
        started_ms,
        collector: wrtscope::collector_id(),
        ok: error.is_none(),
        failed_devices,
        error,
    });
    if let Err(e) = &appended {
        warn(&format!("error: {e}"));
    }
    let collected = result?;

    if as_json {
        json(out, &collected.summary)?;
    } else {
        for line in &collected.summary.devices {
            let name = sanitize(&line.name);
            match &line.connect_error {
                Some(e) => writeln!(out, "{name}: not collected: {}", sanitize(e))?,
                None => writeln!(
                    out,
                    "{name}: ok={} absent={} denied={} failed={}",
                    line.ok, line.absent, line.denied, line.failed
                )?,
            }
        }
        for line in &collected.summary.events {
            writeln!(out, "{}", sanitize(&line.text()))?;
        }
    }
    if let Some(error) = &collected.error {
        warn(&format!("error: {error}"));
    }
    let partial = !collected.failed_devices.is_empty()
        || collected.summary.devices.iter().any(|d| d.failed > 0)
        || collected.summary.events.iter().any(|e| e.error.is_some());
    Ok(if collected.error.is_some() || appended.is_err() {
        COULD_NOT_RUN
    } else if partial {
        CONTENT
    } else {
        CLEAN
    })
}
