//! `wrtscope doctor`.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use anyhow::Result;
use serde::Serialize;
use wrtscope::check::EVENT_WINDOW_MS;
use wrtscope::fingerprint::Fingerprinter;
use wrtscope::inventory::{Device, Inventory};
use wrtscope::store::Store;
use wrtscope::terminal::sanitize;
use wrtscope::transport::{Session, TlsPolicy};
use wrtscope::types::{Mac, now_unix_millis};

use super::collect::{key_path, select};
use super::{CLEAN, CONTENT, Ctx, env, identities, json};

/// Group and other write bits.
const OTHERS_WRITE: u32 = 0o022;
/// Three polls of two minutes.
const MIN_BUFFER_MS: u64 = 6 * 60_000;

/// Each snapshot needs this read: it has the clock and the uptime.
const NEEDED: &str = "ubus system info";
/// Missing permissions that are named.
const NAMED: usize = 5;

/// What doctor needs to find the logs.
struct Logs {
    store: Option<Store>,
    ids: BTreeMap<String, Option<Mac>>,
    /// Time of the newest snapshot.
    newest_ms: u64,
}

impl Logs {
    fn new(ctx: &Ctx, inventory: &Inventory) -> Result<Self> {
        let mut logs = Self {
            store: Store::open(&inventory.data_dir, &inventory.site)?,
            ids: BTreeMap::new(),
            newest_ms: 0,
        };
        if let Some(store) = &logs.store {
            let list = store.list()?;
            let names = inventory.devices.iter().map(|d| d.name.clone());
            logs.ids = identities(ctx, store, &list, names)?;
            logs.newest_ms = list.last().map_or(0, |r| r.taken_ms);
        }
        Ok(logs)
    }
}

#[derive(Serialize)]
struct Line {
    level: String,
    text: String,
}

struct Lines<'a> {
    out: &'a mut String,
    bad: bool,
    /// The lines for `--json`, which are written at the end.
    kept: Option<Vec<Line>>,
}

impl Lines<'_> {
    fn add(&mut self, level: &str, text: &str) -> Result<()> {
        self.bad |= level != "ok";
        match &mut self.kept {
            Some(kept) => kept.push(Line {
                level: level.to_string(),
                text: text.to_string(),
            }),
            None => writeln!(self.out, "{level} {}", sanitize(text))?,
        }
        Ok(())
    }

    fn config_mode(&mut self, path: &Path) -> Result<()> {
        match std::fs::metadata(path) {
            Ok(meta) if meta.permissions().mode() & OTHERS_WRITE != 0 => {
                self.add("FAIL", "config file: others can write it")
            }
            Ok(_) => self.add("ok", "config file: only the owner can write it"),
            Err(e) => self.add("FAIL", &format!("config file: {e}")),
        }
    }

    fn key(&mut self, path: &Path) -> Result<()> {
        // Doctor creates nothing.
        if path.symlink_metadata().is_err() {
            return self.add("ok", "fingerprint key: not created yet, collect creates it");
        }
        match Fingerprinter::load_or_create(path) {
            Ok(_) => self.add("ok", "fingerprint key"),
            Err(e) => self.add("FAIL", &e.to_string()),
        }
    }

    fn store(&mut self, inventory: &Inventory) -> Result<()> {
        let store = match Store::open(&inventory.data_dir, &inventory.site) {
            Ok(Some(store)) => store,
            Ok(None) => return self.add("ok", "store: nothing recorded yet"),
            Err(e) => return self.add("FAIL", &format!("store: {e}")),
        };
        match store.list() {
            Ok(list) => match list.last() {
                None => self.add("warn", "store: no snapshot")?,
                Some(newest) => match store.load(newest) {
                    Ok(_) => {
                        let age = now_unix_millis()
                            .and_then(|now| now.checked_sub(newest.taken_ms))
                            .map_or("unknown".to_string(), |ms| {
                                format!("{} minutes", ms / 60_000)
                            });
                        self.add("ok", &format!("store: newest snapshot age {age}"))?;
                    }
                    Err(e) => self.add("FAIL", &format!("store: {e}"))?,
                },
            },
            Err(e) => self.add("FAIL", &format!("store: {e}"))?,
        }
        match store.runs() {
            Ok((_, 0)) => self.add("ok", "run log"),
            Ok((_, n)) => self.add("warn", &format!("run log: {n} lines cannot be read")),
            Err(e) => self.add("FAIL", &format!("run log: {e}")),
        }
    }

    fn log(&mut self, logs: &Logs, name: &str) -> Result<()> {
        let batches = match (&logs.store, logs.ids.get(name)) {
            (Some(store), Some(Some(id))) => {
                let from = logs.newest_ms.saturating_sub(EVENT_WINDOW_MS);
                match store.events(id, from) {
                    Ok((batches, _)) => batches,
                    Err(e) => return self.add("FAIL", &format!("{name}: log: {e}")),
                }
            }
            _ => Vec::new(),
        };
        let Some(newest) = batches.last() else {
            return self.add("warn", &format!("{name}: no log is recorded"));
        };
        match newest.buffer_ms {
            None => self.add(
                "warn",
                &format!("{name}: the time that the log buffer holds is unknown"),
            ),
            Some(ms) => {
                let holds = format!("{name}: the log buffer holds {} minutes", ms / 60_000);
                if ms < MIN_BUFFER_MS {
                    let advice = "set a larger log_size or use remote syslog";
                    self.add("warn", &format!("{holds}: {advice}"))
                } else {
                    self.add("ok", &holds)
                }
            }
        }
    }

    fn device(&mut self, ctx: &Ctx, inventory: &Inventory, device: &Device) -> Result<()> {
        let name = &device.name;
        if device.url.scheme_str() == Some("http") {
            self.add("warn", &format!("{name}: http sends the password in clear"))?;
        } else if device.tls == TlsPolicy::Insecure {
            self.add("warn", &format!("{name}: the certificate is not checked"))?;
        }
        let access = match device.access(inventory.timeout, &env) {
            Ok(access) => access,
            Err(e) => return self.add("FAIL", &e.to_string()),
        };
        ctx.step(&format!("{name}: logging in"));
        match Session::connect(&access) {
            Err(e) => self.add("FAIL", &format!("{name}: {e}")),
            Ok(session) => {
                let grants = session.write_grants();
                if grants.is_empty() {
                    self.add("ok", &format!("{name}: login works and cannot write"))?;
                } else {
                    let list = grants.join(", ");
                    self.add("FAIL", &format!("{name}: the login can write: {list}"))?;
                }
                self.reads(name, &session.missing_reads(device.ping))
            }
        }?;
        self.write_login(inventory, device)
    }

    /// A login can work and still read nothing.
    fn reads(&mut self, name: &str, missing: &[String]) -> Result<()> {
        if missing.is_empty() {
            return self.add(
                "ok",
                &format!("{name}: the login can read all that is needed"),
            );
        }
        let advice = "install the ACL from `wrtscope config acl` again and restart rpcd";
        if missing.iter().any(|m| m == NEEDED) {
            let text = format!("{name}: the login cannot read the device: {advice}");
            return self.add("FAIL", &text);
        }
        let list = missing.iter().take(NAMED).cloned().collect::<Vec<_>>();
        let more = match missing.len() - list.len() {
            0 => String::new(),
            n => format!(" and {n} more"),
        };
        let list = list.join(", ");
        self.add(
            "warn",
            &format!("{name}: the login cannot read {list}{more}: {advice}"),
        )
    }

    fn write_login(&mut self, inventory: &Inventory, device: &Device) -> Result<()> {
        if device.apply_username.is_none() {
            return Ok(());
        }
        let name = &device.name;
        match device.apply_access(inventory.timeout, &env) {
            // Normal: the scheduled job must not have this password.
            Err(_) => self.add(
                "ok",
                &format!("{name}: write login: not checked, no password"),
            ),
            Ok(access) => match Session::connect(&access) {
                Err(e) => self.add("FAIL", &format!("{name}: write login: {e}")),
                Ok(session) => {
                    let list = session.write_grants().join(", ");
                    self.add("ok", &format!("{name}: the write login may use: {list}"))
                }
            },
        }
    }
}

pub(super) fn run(ctx: &Ctx, out: &mut String, name: Option<&str>, as_json: bool) -> Result<u8> {
    let path = ctx.config_path()?;
    let mut lines = Lines {
        out,
        bad: false,
        kept: as_json.then(Vec::new),
    };
    match ctx.inventory() {
        Err(e) => lines.add("FAIL", &format!("config: {e}"))?,
        Ok(inventory) => {
            let names: Vec<String> = name.map(str::to_string).into_iter().collect();
            let devices = select(&inventory, &names)?;
            lines.add("ok", "config is readable")?;
            lines.config_mode(&path)?;
            lines.key(&key_path(&inventory))?;
            lines.store(&inventory)?;
            // A store that cannot be read has its FAIL line already.
            let logs = Logs::new(ctx, &inventory).ok();
            for device in &devices {
                lines.device(ctx, &inventory, device)?;
                if let Some(logs) = &logs {
                    lines.log(logs, &device.name)?;
                }
            }
        }
    }
    if let Some(kept) = &lines.kept {
        json(
            lines.out,
            &serde_json::json!({"ok": !lines.bad, "checks": kept}),
        )?;
    }
    Ok(if lines.bad { CONTENT } else { CLEAN })
}
