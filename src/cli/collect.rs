//! `wrtscope collect`.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::{Mutex, PoisonError};

use anyhow::{Context, Result, bail};
use serde::Serialize;
use wrtscope::collect::collect_site;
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

fn dryrun_text(out: &mut String, devices: &[Device]) -> Result<()> {
    let placeholder = IfName::parse(PLACEHOLDER)?;
    for device in devices {
        writeln!(
            out,
            "{} {}",
            sanitize(&device.name),
            sanitize(&device.url.to_string())
        )?;
        writeln!(out, "  session login")?;
        let per_interface = registry::interface_plan(&placeholder);
        for source in registry::device_plan().iter().chain(&per_interface) {
            let call = source.call();
            let line = format!("{} {} {}", call.object, call.method, call.args);
            writeln!(out, "  {}", line.replace(PLACEHOLDER, "<ifname>"))?;
        }
        writeln!(out, "  session destroy")?;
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

#[derive(Serialize)]
struct Summary {
    snapshot: Option<String>,
    devices: Vec<DeviceLine>,
}

struct Collected {
    summary: Summary,
    failed_devices: Vec<String>,
    error: Option<String>,
}

fn connect(
    ctx: &Ctx,
    accesses: &HashMap<String, DeviceAccess>,
    writers: &Mutex<Vec<String>>,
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
            .push(format!(
                "warning: the login for {} can write: {}",
                device.name,
                grants.join(", ")
            ));
    }
    Ok(session)
}

fn record_snapshot(
    ctx: &Ctx,
    inventory: &Inventory,
    store: &Store,
    devices: &[Device],
    taken_ms: Option<u64>,
) -> Result<Collected> {
    let taken_ms = taken_ms.context("the system clock is before 1970")?;
    // All passwords first, so that a missing one stops the run before any connection.
    let mut accesses = HashMap::new();
    for device in devices {
        let access = device.access(inventory.timeout, &env)?;
        accesses.insert(device.name.clone(), access);
    }
    let secrets = Fingerprinter::load_or_create(&key_path(inventory))?;
    let writers = Mutex::new(Vec::new());
    let snapshot = collect_site(
        &inventory.site,
        taken_ms,
        devices,
        |device| connect(ctx, &accesses, &writers, device),
        &secrets,
    );
    for line in writers.into_inner().unwrap_or_else(PoisonError::into_inner) {
        warn(&line);
    }

    let failed_devices: Vec<String> = snapshot
        .devices
        .iter()
        .filter(|d| d.connect_error.is_some())
        .map(|d| d.name.clone())
        .collect();
    let mut written = None;
    let mut error = None;
    if failed_devices.len() == snapshot.devices.len() {
        error = Some("no device could be collected".to_string());
    } else {
        match store.append(&snapshot) {
            Ok(reference) => {
                ctx.step(&format!("wrote {}", reference.path.display()));
                written = Some(reference.path.display().to_string());
            }
            Err(e) => error = Some(e.to_string()),
        }
    }
    Ok(Collected {
        summary: Summary {
            snapshot: written,
            devices: snapshot.devices.iter().map(DeviceLine::new).collect(),
        },
        failed_devices,
        error,
    })
}

pub(super) fn run(
    ctx: &Ctx,
    out: &mut String,
    names: &[String],
    dryrun: bool,
    as_json: bool,
) -> Result<u8> {
    let inventory = ctx.inventory()?;
    let devices = select(&inventory, names)?;
    if dryrun {
        dryrun_text(out, &devices)?;
        return Ok(CLEAN);
    }
    let store = Store::create(&inventory.data_dir, &inventory.site)?;
    let started_ms = now_unix_millis();
    let result = record_snapshot(ctx, &inventory, &store, &devices, started_ms);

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
    }
    if let Some(error) = &collected.error {
        warn(&format!("error: {error}"));
    }
    let partial = !collected.failed_devices.is_empty()
        || collected.summary.devices.iter().any(|d| d.failed > 0);
    Ok(if collected.error.is_some() || appended.is_err() {
        COULD_NOT_RUN
    } else if partial {
        CONTENT
    } else {
        CLEAN
    })
}
