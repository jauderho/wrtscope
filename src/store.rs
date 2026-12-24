//! The append-only log on disk:
//! `<root>/sites/<site>/snapshots/<UTC stamp>-<sha256 prefix>.json.zst` and
//! `<root>/sites/<site>/collector_runs.jsonl`, `<root>/sites/<site>/ledger.jsonl`,
//! `<root>/sites/<site>/changes.jsonl` and
//! `<root>/sites/<site>/events/<device MAC>/<UTC day>.jsonl`.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::apply::Change;
use crate::events::{Batch, EVENT_SCHEMA};
use crate::ledger::Entry;
use crate::record::{SCHEMA, Snapshot};
use crate::types::{Mac, Site, utc_date, utc_midnight};

/// Largest uncompressed snapshot that is written or read.
pub const MAX_SNAPSHOT_BYTES: u64 = 128 * 1024 * 1024;

const CHANGES: &str = "changes.jsonl";
const SUFFIX: &str = ".json.zst";
const STAMP_LEN: usize = "YYYYMMDDTHHMMSS.mmmZ".len();
const HASH_LEN: usize = 16;
/// 10000-01-01. Later times do not fit in the stamp.
const END_MS: u64 = 253_402_300_800_000;
const DAY_MS: u64 = 86_400_000;
const LOCK_WAIT: Duration = Duration::from_secs(5);
const LOCK_RETRY: Duration = Duration::from_millis(20);

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("{action} {path}: {source}")]
    Io {
        action: &'static str,
        path: PathBuf,
        source: std::io::Error,
    },
    /// Hash mismatch, bad zstd, bad JSON or too large.
    #[error("damaged snapshot {path}: {reason}")]
    Damaged { path: PathBuf, reason: String },
    #[error("{path} has schema {found}, but this version reads up to {supported}")]
    NewerSchema {
        path: PathBuf,
        found: u32,
        supported: u32,
    },
    #[error("another wrtscope is writing to {0}")]
    Locked(PathBuf),
}

/// One line per collection run, also for runs that failed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunRecord {
    pub started_ms: Option<u64>,
    pub collector: String,
    pub ok: bool,
    /// Devices that could not be reached.
    pub failed_devices: Vec<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotRef {
    pub path: PathBuf,
    pub taken_ms: u64,
}

pub struct Store {
    dir: PathBuf,
}

/// Adds the action and path to an I/O error.
fn at(action: &'static str, path: &Path) -> impl FnOnce(io::Error) -> StoreError {
    let path = path.to_owned();
    move |source| StoreError::Io {
        action,
        path,
        source,
    }
}

fn damaged(path: &Path, reason: impl Into<String>) -> StoreError {
    StoreError::Damaged {
        path: path.to_owned(),
        reason: reason.into(),
    }
}

/// `false` when nothing is there. A symlink or a file is an error.
fn is_real_dir(path: &Path) -> Result<bool, StoreError> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => Ok(true),
        Ok(_) => Err(at("open", path)(io::Error::other(
            "not a directory, or a symbolic link",
        ))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(at("inspect", path)(e)),
    }
}

fn private_file() -> OpenOptions {
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
}

fn sync_dir(path: &Path) -> Result<(), StoreError> {
    #[cfg(unix)]
    File::open(path)
        .and_then(|d| d.sync_all())
        .map_err(at("sync", path))?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Removes the temporary file on every exit path.
struct TempFile(PathBuf);

impl Drop for TempFile {
    fn drop(&mut self) {
        // A file that stays behind is ignored by `list`.
        let _ = fs::remove_file(&self.0);
    }
}

impl Store {
    /// Creates the directories (mode 0700).
    pub fn create(root: &Path, site: &Site) -> Result<Self, StoreError> {
        let dir = root.join("sites").join(site.as_str());
        let mut dirs = fs::DirBuilder::new();
        dirs.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut dirs, 0o700);
        for path in [dir.clone(), dir.join("snapshots")] {
            if !is_real_dir(&path)? {
                dirs.create(&path).map_err(at("create", &path))?;
            }
        }
        Ok(Store { dir })
    }

    /// `None` when the site was never recorded. Creates nothing.
    pub fn open(root: &Path, site: &Site) -> Result<Option<Self>, StoreError> {
        let dir = root.join("sites").join(site.as_str());
        if !is_real_dir(&dir)? {
            return Ok(None);
        }
        is_real_dir(&dir.join("snapshots"))?;
        Ok(Some(Store { dir }))
    }

    /// Writes to a temporary file, syncs, then renames. Never overwrites. Files are 0600.
    pub fn append(&self, snapshot: &Snapshot) -> Result<SnapshotRef, StoreError> {
        let snapshots = self.dir.join("snapshots");
        let json = serde_json::to_vec(snapshot)
            .map_err(|e| at("encode", &snapshots)(io::Error::from(e)))?;
        if json.len() as u64 > MAX_SNAPSHOT_BYTES {
            return Err(damaged(&snapshots, "snapshot is too large to store"));
        }
        if snapshot.taken_ms >= END_MS {
            return Err(damaged(&snapshots, "snapshot time is past the year 9999"));
        }
        let name = format!("{}-{}{SUFFIX}", stamp(snapshot.taken_ms), hash(&json));
        let reference = SnapshotRef {
            path: snapshots.join(name),
            taken_ms: snapshot.taken_ms,
        };

        let _lock = self.lock(true)?;
        let path = &reference.path;
        let mut random = [0u8; 8];
        getrandom::fill(&mut random)
            .map_err(|e| at("name", &snapshots)(io::Error::other(e.to_string())))?;
        let temp = TempFile(snapshots.join(format!(".{:016x}.tmp", u64::from_le_bytes(random))));
        let packed = zstd::encode_all(json.as_slice(), 0).map_err(at("compress", path))?;
        let mut file = private_file()
            .write(true)
            .create_new(true)
            .open(&temp.0)
            .map_err(at("create", &temp.0))?;
        file.write_all(&packed)
            .and_then(|()| file.sync_all())
            .map_err(at("write", &temp.0))?;
        // A hard link is a rename that never replaces the target.
        match fs::hard_link(&temp.0, path) {
            Ok(()) => sync_dir(&snapshots)?,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                if read_bounded(path, MAX_SNAPSHOT_BYTES)? != json {
                    return Err(damaged(path, "a different file already has this name"));
                }
            }
            Err(e) => return Err(at("link", path)(e)),
        }
        Ok(reference)
    }

    /// Oldest first. Files with other names are ignored.
    pub fn list(&self) -> Result<Vec<SnapshotRef>, StoreError> {
        let snapshots = self.dir.join("snapshots");
        let entries = match fs::read_dir(&snapshots) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(at("list", &snapshots)(e)),
        };
        let mut found = Vec::new();
        for entry in entries {
            let entry = entry.map_err(at("list", &snapshots))?;
            let Some((taken_ms, _)) = entry.file_name().to_str().and_then(parse_name) else {
                continue;
            };
            if entry.file_type().map_err(at("list", &snapshots))?.is_file() {
                found.push(SnapshotRef {
                    path: entry.path(),
                    taken_ms,
                });
            }
        }
        found.sort_by(|a, b| (a.taken_ms, &a.path).cmp(&(b.taken_ms, &b.path)));
        Ok(found)
    }

    /// Checks the hash, the size limit and the schema.
    pub fn load(&self, reference: &SnapshotRef) -> Result<Snapshot, StoreError> {
        load_limited(&reference.path, MAX_SNAPSHOT_BYTES)
    }

    pub fn append_run(&self, run: &RunRecord) -> Result<(), StoreError> {
        let _lock = self.lock(true)?;
        append_line(&self.dir, "collector_runs.jsonl", run)
    }

    /// Adds what `next` makes of the newest batch of the device. The lock is held in between,
    /// so two runs at the same time cannot both continue the same batch.
    pub fn append_events(
        &self,
        device: &Mac,
        next: impl FnOnce(Option<&Batch>) -> Option<Batch>,
    ) -> Result<Option<Batch>, StoreError> {
        let _lock = self.lock(true)?;
        let dir = self.event_dir(device);
        let mut newest = None;
        for path in event_files(&dir)?.iter().rev() {
            newest = read_events(path)?.0.pop();
            if newest.is_some() {
                break;
            }
        }
        let Some(batch) = next(newest.as_ref()) else {
            return Ok(None);
        };
        if batch.read_ms >= END_MS {
            return Err(damaged(&dir, "event time is past the year 9999"));
        }
        for path in [self.dir.join("events"), dir.clone()] {
            if !is_real_dir(&path)? {
                let mut dirs = fs::DirBuilder::new();
                #[cfg(unix)]
                std::os::unix::fs::DirBuilderExt::mode(&mut dirs, 0o700);
                dirs.create(&path).map_err(at("create", &path))?;
            }
        }
        let (year, month, day) = utc_date(batch.read_ms);
        append_line(&dir, &format!("{year:04}{month:02}{day:02}.jsonl"), &batch)?;
        Ok(Some(batch))
    }

    /// The batches of a device from the UTC day of `from_ms`, oldest first, plus the number of
    /// lines that could not be read.
    pub fn events(&self, device: &Mac, from_ms: u64) -> Result<(Vec<Batch>, usize), StoreError> {
        let _lock = self.lock(false)?;
        let (year, month, day) = utc_date(from_ms);
        let first = format!("{year:04}{month:02}{day:02}.jsonl");
        let mut batches = Vec::new();
        let mut unreadable = 0;
        for path in event_files(&self.event_dir(device))? {
            if path.file_name().is_some_and(|name| *name >= *first) {
                let (found, bad) = read_events(&path)?;
                batches.extend(found);
                unreadable += bad;
            }
        }
        Ok((batches, unreadable))
    }

    pub fn append_prediction(&self, entry: &Entry) -> Result<(), StoreError> {
        let _lock = self.lock(true)?;
        append_line(&self.dir, "ledger.jsonl", entry)
    }

    /// Oldest first, plus the number of lines that could not be read.
    pub fn ledger(&self) -> Result<(Vec<Entry>, usize), StoreError> {
        let _lock = self.lock(false)?;
        read_lines(&self.dir.join("ledger.jsonl"))
    }

    /// Adds a line about a change. `check` gets all lines and the number of unreadable ones under
    /// the same lock, and nothing is written when it finds a reason. So two runs cannot both start.
    pub fn append_change(
        &self,
        change: &Change,
        check: impl FnOnce(Vec<Change>, usize) -> Option<String>,
    ) -> Result<Result<(), String>, StoreError> {
        let _lock = self.lock(true)?;
        let (lines, unreadable) = read_lines(&self.dir.join(CHANGES))?;
        if let Some(why) = check(lines, unreadable) {
            return Ok(Err(why));
        }
        append_line(&self.dir, CHANGES, change)?;
        Ok(Ok(()))
    }

    /// All lines, oldest first, plus the number of lines that could not be read.
    pub fn changes(&self) -> Result<(Vec<Change>, usize), StoreError> {
        let _lock = self.lock(false)?;
        read_lines(&self.dir.join(CHANGES))
    }

    /// Files with data from before `before_ms` only. The two newest snapshots, the newest log
    /// file of each device, and all files with data in one of the `kept` spans stay. The run
    /// log and the ledger are never in the list.
    pub fn prunable(
        &self,
        before_ms: u64,
        kept: &[(u64, u64)],
    ) -> Result<Vec<PathBuf>, StoreError> {
        let old = |from: u64, to: u64| {
            to < before_ms && !kept.iter().any(|(start, end)| from <= *end && *start <= to)
        };
        let mut snapshots = self.list()?;
        snapshots.truncate(snapshots.len().saturating_sub(2));
        let mut out: Vec<PathBuf> = snapshots
            .into_iter()
            .filter(|s| old(s.taken_ms, s.taken_ms))
            .map(|s| s.path)
            .collect();
        for dir in event_dirs(&self.dir.join("events"))? {
            let mut files: Vec<(u64, PathBuf)> = event_files(&dir)?
                .into_iter()
                .filter_map(|path| Some((day_of(&path)?, path)))
                .collect();
            files.pop();
            out.extend(
                files
                    .into_iter()
                    .filter(|(start, _)| old(*start, start.saturating_add(DAY_MS - 1)))
                    .map(|(_, path)| path),
            );
        }
        Ok(out)
    }

    /// Deletes files that `prunable` gave.
    pub fn remove(&self, files: &[PathBuf]) -> Result<(), StoreError> {
        let _lock = self.lock(true)?;
        for path in files {
            fs::remove_file(path).map_err(at("delete", path))?;
        }
        Ok(())
    }

    fn event_dir(&self, device: &Mac) -> PathBuf {
        self.dir
            .join("events")
            .join(device.as_str().replace(':', ""))
    }

    /// Oldest first, plus the number of lines that could not be read (e.g. a torn last line).
    pub fn runs(&self) -> Result<(Vec<RunRecord>, usize), StoreError> {
        // Reading creates nothing, so a missing lock file means there is no writer.
        let _lock = self.lock(false)?;
        read_lines(&self.dir.join("collector_runs.jsonl"))
    }

    /// Exclusive lock on `<site>/.lock`, held until the file is dropped.
    fn lock(&self, create: bool) -> Result<Option<File>, StoreError> {
        let path = self.dir.join(".lock");
        let file = match private_file().write(true).create(create).open(&path) {
            Ok(file) => file,
            Err(e) if !create && e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(at("open", &path)(e)),
        };
        let deadline = Instant::now() + LOCK_WAIT;
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(Some(file)),
                Err(TryLockError::WouldBlock) if Instant::now() < deadline => {
                    std::thread::sleep(LOCK_RETRY);
                }
                Err(TryLockError::WouldBlock) => return Err(StoreError::Locked(self.dir.clone())),
                Err(TryLockError::Error(e)) => return Err(at("lock", &path)(e)),
            }
        }
    }
}

/// Adds one line to `<dir>/<name>` and syncs it. The caller holds the lock.
fn append_line(dir: &Path, name: &str, value: &impl Serialize) -> Result<(), StoreError> {
    let path = dir.join(name);
    let mut line =
        serde_json::to_vec(value).map_err(|e| at("encode", &path)(io::Error::from(e)))?;
    line.push(b'\n');
    let mut file = private_file()
        .read(true)
        .append(true)
        .create(true)
        .open(&path)
        .map_err(at("open", &path))?;
    let length = file.metadata().map_err(at("inspect", &path))?.len();
    if length > 0 {
        let mut last = [0u8];
        file.seek(SeekFrom::End(-1))
            .and_then(|_| file.read_exact(&mut last))
            .map_err(at("read", &path))?;
        // The last write was torn. Do not join this line to it.
        if last != *b"\n" {
            line.insert(0, b'\n');
        }
    }
    file.write_all(&line)
        .and_then(|()| file.sync_all())
        .map_err(at("write", &path))?;
    if length == 0 {
        sync_dir(dir)?;
    }
    Ok(())
}

/// The lines of a file, plus the number of those that could not be read. A missing file is
/// empty.
fn read_lines<T: DeserializeOwned>(path: &Path) -> Result<(Vec<T>, usize), StoreError> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(at("read", path)(e)),
    };
    let mut lines = Vec::new();
    let mut unreadable = 0;
    for line in bytes.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
        match serde_json::from_slice(line) {
            Ok(value) => lines.push(value),
            Err(_) => unreadable += 1,
        }
    }
    Ok((lines, unreadable))
}

/// The directory of each device in `events`.
fn event_dirs(events: &Path) -> Result<Vec<PathBuf>, StoreError> {
    let entries = match fs::read_dir(events) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(at("list", events)(e)),
    };
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry.map_err(at("list", events))?;
        let name = entry.file_name();
        if name.to_str().is_some_and(|n| Mac::parse(n).is_ok())
            && entry.file_type().map_err(at("list", events))?.is_dir()
        {
            found.push(entry.path());
        }
    }
    found.sort();
    Ok(found)
}

/// Start of the UTC day of an event file.
fn day_of(path: &Path) -> Option<u64> {
    let day = path.file_stem()?.to_str()?;
    let part = |from: usize, to: usize| -> Option<u64> { day.get(from..to)?.parse().ok() };
    utc_midnight(part(0, 4)?, part(4, 6)?, part(6, 8)?)
}

/// The event files in `dir`, oldest first. Files with other names are ignored.
fn event_files(dir: &Path) -> Result<Vec<PathBuf>, StoreError> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(at("list", dir)(e)),
    };
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry.map_err(at("list", dir))?;
        let name = entry.file_name();
        let is_day = name.to_str().and_then(|n| n.strip_suffix(".jsonl"));
        if is_day.is_some_and(|d| d.len() == 8 && d.bytes().all(|b| b.is_ascii_digit()))
            && entry.file_type().map_err(at("list", dir))?.is_file()
        {
            found.push(entry.path());
        }
    }
    found.sort();
    Ok(found)
}

/// Oldest first, plus the number of lines that could not be read.
fn read_events(path: &Path) -> Result<(Vec<Batch>, usize), StoreError> {
    let bytes = fs::read(path).map_err(at("read", path))?;
    let mut batches = Vec::new();
    let mut unreadable = 0;
    for line in bytes.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
        // Probe first, as for a snapshot.
        match serde_json::from_slice::<Probe>(line) {
            Ok(Probe { schema: found }) if found > EVENT_SCHEMA => {
                return Err(StoreError::NewerSchema {
                    path: path.to_owned(),
                    found,
                    supported: EVENT_SCHEMA,
                });
            }
            _ => {}
        }
        match serde_json::from_slice(line) {
            Ok(batch) => batches.push(batch),
            Err(_) => unreadable += 1,
        }
    }
    Ok((batches, unreadable))
}

#[derive(Deserialize)]
struct Probe {
    schema: u32,
}

/// Decompresses at most `limit` bytes.
fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, StoreError> {
    let file = File::open(path).map_err(at("open", path))?;
    let decoder = zstd::Decoder::new(file).map_err(at("read", path))?;
    let mut json = Vec::new();
    decoder
        .take(limit + 1)
        .read_to_end(&mut json)
        .map_err(|e| damaged(path, format!("cannot decompress: {e}")))?;
    if json.len() as u64 > limit {
        return Err(damaged(
            path,
            format!("larger than {limit} bytes when decompressed"),
        ));
    }
    Ok(json)
}

fn load_limited(path: &Path, limit: u64) -> Result<Snapshot, StoreError> {
    let (taken_ms, expected) = path
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(parse_name)
        .ok_or_else(|| damaged(path, "not a snapshot file name"))?;
    let json = read_bounded(path, limit)?;
    if hash(&json) != expected {
        return Err(damaged(path, "content does not match the hash in the name"));
    }
    let bad_json = |e: serde_json::Error| damaged(path, format!("bad JSON: {e}"));
    // Probe first: a newer schema can fail the full parse for a reason that does not help.
    let found = serde_json::from_slice::<Probe>(&json)
        .map_err(bad_json)?
        .schema;
    if found > SCHEMA {
        return Err(StoreError::NewerSchema {
            path: path.to_owned(),
            found,
            supported: SCHEMA,
        });
    }
    let snapshot: Snapshot = serde_json::from_slice(&json).map_err(bad_json)?;
    if snapshot.taken_ms != taken_ms {
        return Err(damaged(path, "time does not match the name"));
    }
    Ok(snapshot)
}

fn hash(json: &[u8]) -> String {
    Sha256::digest(json)[..HASH_LEN / 2]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// `YYYYMMDDTHHMMSS.mmmZ` in UTC.
fn stamp(ms: u64) -> String {
    let (year, month, day) = utc_date(ms);
    let t = ms % DAY_MS;
    format!(
        "{year:04}{month:02}{day:02}T{:02}{:02}{:02}.{:03}Z",
        t / 3_600_000,
        t / 60_000 % 60,
        t / 1000 % 60,
        t % 1000
    )
}

/// The reverse of `stamp`. `None` for anything that `stamp` does not produce.
fn parse_stamp(s: &str) -> Option<u64> {
    let num = |from: usize, to: usize| -> Option<u64> { s.get(from..to)?.parse().ok() };
    let ms = utc_midnight(num(0, 4)?, num(4, 6)?, num(6, 8)?)?
        + num(9, 11)? * 3_600_000
        + num(11, 13)? * 60_000
        + num(13, 15)? * 1000
        + num(16, 19)?;
    // Refuses wrong separators, signs and dates such as 30 February.
    (stamp(ms) == s).then_some(ms)
}

/// Time and hash from a snapshot file name.
fn parse_name(name: &str) -> Option<(u64, &str)> {
    let rest = name.strip_suffix(SUFFIX)?;
    let (time, hash) = (
        rest.get(..STAMP_LEN)?,
        rest.get(STAMP_LEN..)?.strip_prefix('-')?,
    );
    let is_hash =
        hash.len() == HASH_LEN && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    let taken_ms = parse_stamp(time)?;
    is_hash.then_some((taken_ms, hash))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stamps() {
        for (ms, text) in [
            (0, "19700101T000000.000Z"),
            (86_399_999, "19700101T235959.999Z"),
            (951_782_400_000, "20000229T000000.000Z"),
            (951_868_800_000, "20000301T000000.000Z"),
            (1_709_210_096_007, "20240229T123456.007Z"),
            (1_735_689_599_000, "20241231T235959.000Z"),
            (4_107_542_400_000, "21000301T000000.000Z"),
            (END_MS - 1, "99991231T235959.999Z"),
        ] {
            assert_eq!(stamp(ms), text);
            assert_eq!(parse_stamp(text), Some(ms));
        }
        for bad in [
            "21000229T000000.000Z",
            "20230229T000000.000Z",
            "20241301T000000.000Z",
            "20240101T240000.000Z",
            "19691231T000000.000Z",
            "20240101 000000.000Z",
            "+0240101T000000.000Z",
            "",
        ] {
            assert_eq!(parse_stamp(bad), None, "{bad}");
        }
    }

    #[test]
    fn every_day_round_trips() {
        for day in 0..200_000u64 {
            let ms = day * DAY_MS + 1;
            assert_eq!(parse_stamp(&stamp(ms)), Some(ms));
        }
    }

    #[test]
    fn zstd_bomb_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir
            .path()
            .join(format!("{}-{}{SUFFIX}", stamp(0), "0".repeat(HASH_LEN)));
        let packed = zstd::encode_all(io::repeat(b' ').take(4 << 20), 0).unwrap();
        assert!(packed.len() < 4096);
        fs::write(&path, packed).unwrap();
        let error = load_limited(&path, 1 << 20).unwrap_err();
        assert!(error.to_string().contains("larger than"), "{error}");
    }
}
