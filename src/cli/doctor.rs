//! `wrtscope doctor`.

use std::fmt::Write as _;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use anyhow::Result;
use wrtscope::fingerprint::Fingerprinter;
use wrtscope::inventory::{Device, Inventory};
use wrtscope::store::Store;
use wrtscope::terminal::sanitize;
use wrtscope::transport::{Session, TlsPolicy};
use wrtscope::types::now_unix_millis;

use super::collect::{key_path, select};
use super::{CLEAN, CONTENT, Ctx, env};

/// Group and other write bits.
const OTHERS_WRITE: u32 = 0o022;

struct Lines<'a> {
    out: &'a mut String,
    bad: bool,
}

impl Lines<'_> {
    fn add(&mut self, level: &str, text: &str) -> Result<()> {
        self.bad |= level != "ok";
        writeln!(self.out, "{level} {}", sanitize(text))?;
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
                    self.add("ok", &format!("{name}: login works and cannot write"))
                } else {
                    let list = grants.join(", ");
                    self.add("FAIL", &format!("{name}: the login can write: {list}"))
                }
            }
        }
    }
}

pub(super) fn run(ctx: &Ctx, out: &mut String, name: Option<&str>) -> Result<u8> {
    let path = ctx.config_path()?;
    let mut lines = Lines { out, bad: false };
    match ctx.inventory() {
        Err(e) => lines.add("FAIL", &format!("config: {e}"))?,
        Ok(inventory) => {
            let names: Vec<String> = name.map(str::to_string).into_iter().collect();
            let devices = select(&inventory, &names)?;
            lines.add("ok", "config is readable")?;
            lines.config_mode(&path)?;
            lines.key(&key_path(&inventory))?;
            lines.store(&inventory)?;
            for device in &devices {
                lines.device(ctx, &inventory, device)?;
            }
        }
    }
    Ok(if lines.bad { CONTENT } else { CLEAN })
}
