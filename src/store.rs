//! The append-only log on disk:
//! `<root>/sites/<site>/snapshots/<UTC stamp>-<sha256 prefix>.json.zst` and
//! `<root>/sites/<site>/collector_runs.jsonl`, `<root>/sites/<site>/ledger.jsonl`,
//! `<root>/sites/<site>/changes.jsonl` and
//! `<root>/sites/<site>/events/<device MAC>/<UTC day>.jsonl`, with `.zst` when the day is over.

use std::borrow::Cow;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use aws_lc_rs::digest::{SHA256, digest};
use serde::de::{DeserializeOwned, DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::value::RawValue;
use serde_json::{Map, Value};
use thiserror::Error;

use crate::apply::Change;
use crate::events::{Batch, Cursor, EVENT_SCHEMA, Entry, Gap};
use crate::ledger;
use crate::parallel;
use crate::record::{DeviceSnapshot, FetchOutcome, FetchRecord, SCHEMA, Snapshot};
use crate::series;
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
/// The first part of an event file that is read from its end. Most batches are shorter.
const TAIL_BYTES: u64 = 16 * 1024;
/// A log compresses to a tenth. Higher levels take much longer for little.
const DAY_LEVEL: i32 = 9;
/// 128 KB, as a power of two. A reader needs as much memory. The lines of a log are alike, so a
/// larger one gives nothing.
const DAY_WINDOW: u32 = 17;
/// The part of an event file that is in memory, if no line is longer.
const EVENT_BUFFER: usize = 64 * 1024;
/// The text of all snapshots that are read at the same time.
const TEXT_BUDGET: u64 = 512 * 1024 * 1024;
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
    /// `at_once`, when it is known.
    at_once: OnceLock<usize>,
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
    fn at(dir: PathBuf) -> Self {
        Store {
            dir,
            at_once: OnceLock::new(),
        }
    }

    /// How many snapshots can be read at the same time without much memory. In a dense site the
    /// text of one is 100 MB, and in a small one 200 KB.
    pub fn at_once(&self, list: &[SnapshotRef]) -> usize {
        *self.at_once.get_or_init(|| {
            // One that cannot be read is small: that ends its read.
            let newest = list.last().and_then(|reference| {
                let mut text = zstd::Decoder::new(File::open(&reference.path).ok()?).ok()?;
                io::copy(&mut text, &mut io::sink()).ok()
            });
            let most = TEXT_BUDGET / newest.unwrap_or(1).max(1);
            usize::try_from(most).unwrap_or(usize::MAX).clamp(1, 64)
        })
    }

    /// `read` for each snapshot of `list`, some at the same time. The result has the same order.
    pub fn read_all<R: Send>(
        &self,
        list: &[SnapshotRef],
        read: impl Fn(&SnapshotRef) -> R + Sync,
    ) -> Vec<R> {
        parallel::map_at_most(self.at_once(list), list, read)
    }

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
        Ok(Store::at(dir))
    }

    /// `None` when the site was never recorded. Creates nothing.
    pub fn open(root: &Path, site: &Site) -> Result<Option<Self>, StoreError> {
        let dir = root.join("sites").join(site.as_str());
        if !is_real_dir(&dir)? {
            return Ok(None);
        }
        is_real_dir(&dir.join("snapshots"))?;
        Ok(Some(Store::at(dir)))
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
        let packed = zstd::encode_all(json.as_slice(), 0).map_err(at("compress", path))?;
        let (temp, mut file) = temp_file(&snapshots)?;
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
        self.load_part(reference, &All)
    }

    /// As `load`, with what `wanted` names. The rest is not read, which is much faster.
    pub fn load_part(
        &self,
        reference: &SnapshotRef,
        wanted: &impl Wanted,
    ) -> Result<Snapshot, StoreError> {
        let path = &reference.path;
        let (taken_ms, text) = read_verified(path, MAX_SNAPSHOT_BYTES)?;
        let (mut snapshot, replies) = split(path, taken_ms, &text, wanted)?;
        for (device, mut replies) in snapshot.devices.iter_mut().zip(replies) {
            // Stable: the others keep their order.
            replies.sort_by_key(|(source, _)| wanted.is_last(source));
            let mut context = None;
            for (source, body) in replies {
                if wanted.is_last(&source) && context.is_none() {
                    context = Some(wanted.context(&device.responses));
                }
                let body = parse_reply(path, &source, body, wanted, context.as_ref())?;
                device.responses.insert(source.into_owned(), body);
            }
        }
        Ok(snapshot)
    }

    /// The records and the replies of the `sources` only.
    pub fn load_only(
        &self,
        reference: &SnapshotRef,
        sources: impl Fn(&str) -> bool,
    ) -> Result<Snapshot, StoreError> {
        self.load_part(reference, &Sources(sources))
    }

    /// As `load_only`, but the replies stay text until somebody needs them.
    pub fn load_text(
        &self,
        reference: &SnapshotRef,
        sources: impl Fn(&str) -> bool,
    ) -> Result<Unparsed, StoreError> {
        let path = &reference.path;
        let (taken_ms, text) = read_verified(path, MAX_SNAPSHOT_BYTES)?;
        let (snapshot, replies) = split(path, taken_ms, &text, &Sources(sources))?;
        let own = |(source, body): (Cow<str>, &RawValue)| (source.into_owned(), body.to_owned());
        Ok(Unparsed {
            path: path.clone(),
            snapshot,
            replies: replies
                .into_iter()
                .map(|all| all.into_iter().map(own).collect())
                .collect(),
        })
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
        let files = event_files(&dir)?;
        for path in files.iter().rev() {
            newest = newest_batch(path)?;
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
        let today = format!("{year:04}{month:02}{day:02}.jsonl");
        append_line(&dir, &today, &batch)?;
        for path in files {
            if !is_packed(&path) && path.file_name().is_some_and(|name| *name < *today) {
                // The batch is stored. A day that stays as text is complete, and the next run
                // tries again.
                let _ = pack(&dir, &path);
            }
        }
        Ok(Some(batch))
    }

    /// The batches of a device from the UTC day of `from_ms`, oldest first, plus the number of
    /// lines that could not be read.
    pub fn events(&self, device: &Mac, from_ms: u64) -> Result<(Vec<Batch>, usize), StoreError> {
        self.events_with(device, from_ms, |_| true)
    }

    /// As `events`, with only the entries whose text `keep` accepts.
    pub fn events_with(
        &self,
        device: &Mac,
        from_ms: u64,
        keep: impl Fn(&str) -> bool + Sync,
    ) -> Result<(Vec<Batch>, usize), StoreError> {
        let _lock = self.lock(false)?;
        let (year, month, day) = utc_date(from_ms);
        let first = format!("{year:04}{month:02}{day:02}.jsonl");
        let mut batches = Vec::new();
        let mut unreadable = 0;
        let mut files = event_files(&self.event_dir(device))?;
        files.retain(|path| path.file_name().is_some_and(|name| *name >= *first));
        for read in parallel::map(&files, |path| read_events(path, &keep)) {
            let (found, bad) = read?;
            batches.extend(found);
            unreadable += bad;
        }
        Ok((batches, unreadable))
    }

    pub fn append_prediction(&self, entry: &ledger::Entry) -> Result<(), StoreError> {
        let _lock = self.lock(true)?;
        append_line(&self.dir, "ledger.jsonl", entry)
    }

    /// Oldest first, plus the number of lines that could not be read.
    pub fn ledger(&self) -> Result<(Vec<ledger::Entry>, usize), StoreError> {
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

    /// Lock on `<site>/.lock`, held until the file is dropped. A writer is alone. Readers share it.
    fn lock(&self, write: bool) -> Result<Option<File>, StoreError> {
        let path = self.dir.join(".lock");
        let file = match private_file().write(true).create(write).open(&path) {
            Ok(file) => file,
            Err(e) if !write && e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(at("open", &path)(e)),
        };
        let deadline = Instant::now() + LOCK_WAIT;
        loop {
            let locked = if write {
                file.try_lock()
            } else {
                file.try_lock_shared()
            };
            match locked {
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

/// A new file in `dir` with a name that nothing else reads.
fn temp_file(dir: &Path) -> Result<(TempFile, File), StoreError> {
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).map_err(|e| at("name", dir)(io::Error::other(e.to_string())))?;
    let temp = TempFile(dir.join(format!(".{:016x}.tmp", u64::from_le_bytes(random))));
    let file = private_file()
        .write(true)
        .create_new(true)
        .open(&temp.0)
        .map_err(at("create", &temp.0))?;
    Ok((temp, file))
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

fn is_packed(path: &Path) -> bool {
    path.extension().is_some_and(|e| e == "zst")
}

/// Replaces the event file of a day that is over with a compressed one.
fn pack(dir: &Path, path: &Path) -> Result<(), StoreError> {
    let mut target = path.as_os_str().to_owned();
    target.push(".zst");
    let mut text = File::open(path).map_err(at("open", path))?;
    let (temp, file) = temp_file(dir)?;
    let copy = || {
        let mut out = zstd::Encoder::new(file, DAY_LEVEL)?;
        out.include_checksum(true)?;
        out.window_log(DAY_WINDOW)?;
        io::copy(&mut text, &mut out)?;
        out.finish()?.sync_all()
    };
    copy().map_err(at("compress", path))?;
    fs::rename(&temp.0, &target).map_err(at("rename", &temp.0))?;
    sync_dir(dir)?;
    fs::remove_file(path).map_err(at("delete", path))
}

/// The lines of an event file. Reads only parts of it into memory.
fn event_reader(path: &Path) -> Result<Box<dyn BufRead>, StoreError> {
    let file = File::open(path).map_err(at("open", path))?;
    Ok(if is_packed(path) {
        let text = zstd::Decoder::new(file).map_err(at("read", path))?;
        Box::new(BufReader::with_capacity(EVENT_BUFFER, text))
    } else {
        Box::new(BufReader::with_capacity(EVENT_BUFFER, file))
    })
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
        let is_day = name
            .to_str()
            .and_then(|n| n.strip_suffix(".zst").unwrap_or(n).strip_suffix(".jsonl"));
        if is_day.is_some_and(|d| d.len() == 8 && d.bytes().all(|b| b.is_ascii_digit()))
            && entry.file_type().map_err(at("list", dir))?.is_file()
        {
            found.push(entry.path());
        }
    }
    found.sort();
    // `pack` was stopped before its last step. The text file sorts first and stays.
    found.dedup_by(|packed, text| packed.file_stem() == text.file_name());
    Ok(found)
}

/// `Entry` as it is on disk. The text is copied only when it is kept.
#[derive(Deserialize)]
struct RawEntry<'a> {
    id: u64,
    time_ms: u64,
    at_ms: Option<u64>,
    priority: u64,
    #[serde(borrow)]
    msg: Cow<'a, str>,
}

/// `Batch` as it is on disk.
#[derive(Deserialize)]
struct RawBatch<'a> {
    schema: u32,
    collector: String,
    device: String,
    read_ms: u64,
    covers_from_ms: u64,
    gap: Option<Gap>,
    buffer_ms: Option<u64>,
    last: Option<Cursor>,
    skipped: u64,
    unreadable: u64,
    #[serde(borrow)]
    entries: Vec<RawEntry<'a>>,
}

impl RawBatch<'_> {
    /// With the entries whose text `keep` accepts.
    fn own(self, keep: impl Fn(&str) -> bool) -> Batch {
        let entries = self.entries.into_iter().filter(|entry| keep(&entry.msg));
        Batch {
            schema: self.schema,
            collector: self.collector,
            device: self.device,
            read_ms: self.read_ms,
            covers_from_ms: self.covers_from_ms,
            gap: self.gap,
            buffer_ms: self.buffer_ms,
            last: self.last,
            skipped: self.skipped,
            unreadable: self.unreadable,
            entries: entries
                .map(|entry| Entry {
                    id: entry.id,
                    time_ms: entry.time_ms,
                    at_ms: entry.at_ms,
                    priority: entry.priority,
                    msg: entry.msg.into_owned(),
                })
                .collect(),
        }
    }
}

/// One line of an event file. `None` when it cannot be read.
fn parse_batch(
    path: &Path,
    line: &[u8],
    keep: impl Fn(&str) -> bool,
) -> Result<Option<Batch>, StoreError> {
    let batch = serde_json::from_slice::<RawBatch>(line).ok();
    // As for a snapshot: a newer schema can be the reason that a line cannot be read.
    let schema = match &batch {
        Some(batch) => Some(batch.schema),
        None => serde_json::from_slice(line).ok().map(|p: Probe| p.schema),
    };
    match schema {
        Some(found) if found > EVENT_SCHEMA => Err(StoreError::NewerSchema {
            path: path.to_owned(),
            found,
            supported: EVENT_SCHEMA,
        }),
        _ => Ok(batch.map(|batch| batch.own(keep))),
    }
}

/// Oldest first, plus the number of lines that could not be read.
fn read_events(
    path: &Path,
    keep: impl Fn(&str) -> bool,
) -> Result<(Vec<Batch>, usize), StoreError> {
    let mut text = event_reader(path)?;
    let (mut batches, mut unreadable) = (Vec::new(), 0);
    let mut line = Vec::new();
    loop {
        line.clear();
        let end = match text.read_until(b'\n', &mut line) {
            Ok(length) => length == 0,
            // The lines before the damaged part are good.
            Err(_) if is_packed(path) => {
                unreadable += 1;
                true
            }
            Err(e) => return Err(at("read", path)(e)),
        };
        if end {
            break;
        }
        let line = line.strip_suffix(b"\n").unwrap_or(&line);
        if line.is_empty() {
            continue;
        }
        match parse_batch(path, line, &keep)? {
            Some(batch) => batches.push(batch),
            None => unreadable += 1,
        }
    }
    Ok((batches, unreadable))
}

/// The newest batch of a file. Reads from the end, because a day can be some megabytes long and
/// this runs every two minutes.
fn newest_batch(path: &Path) -> Result<Option<Batch>, StoreError> {
    if is_packed(path) {
        let mut text = Vec::new();
        event_reader(path)?
            .read_to_end(&mut text)
            .map_err(|e| damaged(path, format!("cannot decompress: {e}")))?;
        return newest_in(path, io::Cursor::new(text));
    }
    newest_in(path, File::open(path).map_err(at("open", path))?)
}

fn newest_in(path: &Path, mut file: impl Read + Seek) -> Result<Option<Batch>, StoreError> {
    let mut start = file.seek(SeekFrom::End(0)).map_err(at("inspect", path))?;
    let mut size = TAIL_BYTES;
    // The first part of a line whose start is not read yet.
    let mut open: Vec<u8> = Vec::new();
    while start > 0 {
        let part = size.min(start);
        start -= part;
        size = size.saturating_mul(2);
        let mut bytes = Vec::new();
        file.seek(SeekFrom::Start(start))
            .and_then(|_| (&mut file).take(part).read_to_end(&mut bytes))
            .map_err(at("read", path))?;
        bytes.append(&mut open);
        // Before the first line break, a line can have a start that is not read yet.
        let known = match bytes.iter().position(|&b| b == b'\n') {
            _ if start == 0 => 0,
            Some(at) => at,
            None => bytes.len(),
        };
        for line in bytes[known..].rsplit(|&b| b == b'\n') {
            if !line.is_empty()
                && let Some(batch) = parse_batch(path, line, |_| true)?
            {
                return Ok(Some(batch));
            }
        }
        bytes.truncate(known);
        open = bytes;
    }
    Ok(None)
}

#[derive(Deserialize)]
struct Probe {
    schema: u32,
}

/// Decompresses at most `limit` bytes.
fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, StoreError> {
    let file = File::open(path).map_err(at("open", path))?;
    let decoder = zstd::Decoder::new(file).map_err(at("read", path))?;
    // Room for all of it: each time a large buffer grows, macOS can keep the old memory. The
    // part that is not used takes no memory. Without that room the buffer grows as usual.
    let mut json = Vec::new();
    let _ = json.try_reserve_exact(usize::try_from(limit + 1).unwrap_or(0));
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

/// Time and JSON text of a snapshot, after a check of the size and the hash.
fn read_verified(path: &Path, limit: u64) -> Result<(u64, String), StoreError> {
    let (taken_ms, expected) = path
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(parse_name)
        .ok_or_else(|| damaged(path, "not a snapshot file name"))?;
    let json = read_bounded(path, limit)?;
    if hash(&json) != expected {
        return Err(damaged(path, "content does not match the hash in the name"));
    }
    let text = String::from_utf8(json).map_err(|e| damaged(path, format!("bad JSON: {e}")))?;
    Ok((taken_ms, text))
}

/// What to read of a snapshot. A reply that is left out reads as "not recorded", which is
/// unknown and never healthy.
pub trait Wanted {
    /// What the replies of a device say about the fields of its last ones.
    type Context;

    fn context(&self, replies: &Map<String, Value>) -> Self::Context;

    /// To read this reply, `context` is needed.
    fn is_last(&self, _source: &str) -> bool {
        false
    }

    fn reply(&self, source: &str) -> bool;

    fn record(&self, source: &str) -> bool {
        self.reply(source)
    }

    /// The list of the sources that were planned.
    fn planned(&self) -> bool {
        false
    }

    /// `field` leaves out something of this reply.
    fn has_fields(&self, _source: &str) -> bool {
        false
    }

    /// `path` is the names from the reply down to a field. A list adds no name. A field that is left
    /// out reads as if the device did not send it. There is a context for the last replies.
    fn field(&self, _source: &str, _path: &[String], _: Option<&Self::Context>) -> bool {
        true
    }
}

struct All;

impl Wanted for All {
    type Context = ();

    fn context(&self, _: &Map<String, Value>) {}

    fn reply(&self, _: &str) -> bool {
        true
    }

    fn planned(&self) -> bool {
        true
    }
}

/// The records and the replies of some sources.
pub struct Sources<F>(pub F);

impl<F: Fn(&str) -> bool> Wanted for Sources<F> {
    type Context = ();

    fn context(&self, _: &Map<String, Value>) {}

    fn reply(&self, source: &str) -> bool {
        (self.0)(source)
    }

    fn has_fields(&self, source: &str) -> bool {
        series::has_unused(source)
    }

    fn field(&self, source: &str, path: &[String], _: Option<&()>) -> bool {
        !series::is_unused(source, path)
    }
}

/// Text that is copied only when it has an escape.
#[derive(Deserialize)]
struct Text<'a>(#[serde(borrow)] Cow<'a, str>);

/// `FetchRecord` as it is on disk.
#[derive(Deserialize)]
struct RawRecord<'a> {
    #[serde(borrow)]
    source: Cow<'a, str>,
    #[serde(borrow)]
    outcome: Cow<'a, str>,
    reason: Option<String>,
    sent_ms: Option<u64>,
    elapsed_ms: u64,
}

impl RawRecord<'_> {
    fn own(self) -> Result<FetchRecord, String> {
        Ok(FetchRecord {
            outcome: match (&*self.outcome, self.reason) {
                ("ok", _) => FetchOutcome::Ok,
                ("absent", _) => FetchOutcome::Absent,
                ("denied", _) => FetchOutcome::Denied,
                ("failed", Some(reason)) => FetchOutcome::Failed { reason },
                (other, _) => return Err(format!("bad outcome {other:?} of {:?}", self.source)),
            },
            source: self.source.into_owned(),
            sent_ms: self.sent_ms,
            elapsed_ms: self.elapsed_ms,
        })
    }
}

/// The text of each reply by source name, in the order of the file.
type Replies<'a> = Vec<(Cow<'a, str>, &'a RawValue)>;

/// `Snapshot` with replies that are still text.
#[derive(Deserialize)]
struct RawSnapshot<'a> {
    schema: u32,
    collector: String,
    site: String,
    taken_ms: u64,
    #[serde(borrow)]
    devices: Vec<RawDevice<'a>>,
}

#[derive(Deserialize)]
struct RawDevice<'a> {
    name: String,
    id: Option<Mac>,
    role: String,
    connect_error: Option<String>,
    clock_skew_ms: Option<i64>,
    #[serde(borrow)]
    planned: Vec<Text<'a>>,
    #[serde(borrow)]
    records: Vec<RawRecord<'a>>,
    #[serde(borrow, deserialize_with = "raw_replies")]
    responses: Replies<'a>,
}

fn raw_replies<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Replies<'de>, D::Error> {
    struct Entries;
    impl<'de> Visitor<'de> for Entries {
        type Value = Replies<'de>;

        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("an object")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut all = Vec::with_capacity(map.size_hint().unwrap_or_default());
            while let Some((Text(source), body)) = map.next_entry()? {
                all.push((source, body));
            }
            Ok(all)
        }
    }
    deserializer.deserialize_map(Entries)
}

/// The snapshot without replies, and the wanted replies of each device.
fn split<'a>(
    path: &Path,
    taken_ms: u64,
    text: &'a str,
    wanted: &impl Wanted,
) -> Result<(Snapshot, Vec<Replies<'a>>), StoreError> {
    let newer = |found| StoreError::NewerSchema {
        path: path.to_owned(),
        found,
        supported: SCHEMA,
    };
    let raw: RawSnapshot = serde_json::from_str(text).map_err(|error| {
        // A newer schema can fail here for a reason that does not help.
        match serde_json::from_str::<Probe>(text) {
            Ok(Probe { schema }) if schema > SCHEMA => newer(schema),
            _ => damaged(path, format!("bad JSON: {error}")),
        }
    })?;
    if raw.schema > SCHEMA {
        return Err(newer(raw.schema));
    }
    if raw.taken_ms != taken_ms {
        return Err(damaged(path, "time does not match the name"));
    }
    let mut replies = Vec::with_capacity(raw.devices.len());
    let devices = raw.devices.into_iter().map(|device| {
        let mut own = device.responses;
        own.retain(|(source, _)| wanted.reply(source));
        replies.push(own);
        let records = device.records.into_iter();
        let records = records.filter(|record| wanted.record(&record.source));
        let mut planned = device.planned;
        planned.retain(|_| wanted.planned());
        Ok(DeviceSnapshot {
            name: device.name,
            id: device.id,
            role: device.role,
            connect_error: device.connect_error,
            clock_skew_ms: device.clock_skew_ms,
            planned: planned.into_iter().map(|Text(t)| t.into_owned()).collect(),
            records: records
                .map(|record| record.own().map_err(|e| damaged(path, e)))
                .collect::<Result<_, _>>()?,
            responses: Map::new(),
        })
    });
    let snapshot = Snapshot {
        schema: raw.schema,
        collector: raw.collector,
        site: raw.site,
        taken_ms: raw.taken_ms,
        devices: devices.collect::<Result<_, _>>()?,
    };
    Ok((snapshot, replies))
}

fn parse_reply<W: Wanted>(
    path: &Path,
    source: &str,
    body: &RawValue,
    wanted: &W,
    context: Option<&W::Context>,
) -> Result<Value, StoreError> {
    let text = body.get();
    if wanted.has_fields(source) {
        let mut json = serde_json::Deserializer::from_str(text);
        let sieve = Sieve {
            wanted,
            context,
            source,
            path: &mut Vec::new(),
        };
        sieve.deserialize(&mut json)
    } else {
        serde_json::from_str(text)
    }
    .map_err(|e| damaged(path, format!("bad JSON: {e}")))
}

/// Reads a reply without the fields that are not wanted.
struct Sieve<'a, W: Wanted> {
    wanted: &'a W,
    context: Option<&'a W::Context>,
    source: &'a str,
    path: &'a mut Vec<String>,
}

impl<W: Wanted> Sieve<'_, W> {
    fn inside(&mut self) -> Sieve<'_, W> {
        Sieve {
            wanted: self.wanted,
            context: self.context,
            source: self.source,
            path: self.path,
        }
    }
}

impl<'de, W: Wanted> DeserializeSeed<'de> for Sieve<'_, W> {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de, W: Wanted> Visitor<'de> for Sieve<'_, W> {
    type Value = Value;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("any JSON value")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_str<E>(self, value: &str) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(mut self, mut list: A) -> Result<Value, A::Error> {
        let mut all = Vec::new();
        while let Some(value) = list.next_element_seed(self.inside())? {
            all.push(value);
        }
        Ok(Value::Array(all))
    }

    fn visit_map<A: MapAccess<'de>>(mut self, mut map: A) -> Result<Value, A::Error> {
        let mut all = Map::new();
        while let Some(name) = map.next_key::<String>()? {
            self.path.push(name);
            let wanted = self.wanted.field(self.source, self.path, self.context);
            let value = if wanted {
                Some(map.next_value_seed(self.inside())?)
            } else {
                map.next_value::<IgnoredAny>()?;
                None
            };
            if let (Some(name), Some(value)) = (self.path.pop(), value) {
                all.insert(name, value);
            }
        }
        Ok(Value::Object(all))
    }
}

/// A verified snapshot with replies that are still text. Most replies are the same as in the
/// snapshot before, and to compare text is much faster than to parse it.
pub struct Unparsed {
    path: PathBuf,
    /// Without replies.
    snapshot: Snapshot,
    /// For each device.
    replies: Vec<Vec<(String, Box<RawValue>)>>,
}

impl Unparsed {
    /// The devices and what each source gave are the same. Only times can be different.
    #[must_use]
    pub fn same_content(&self, other: &Self) -> bool {
        let (a, b) = (&self.snapshot.devices, &other.snapshot.devices);
        let same_replies = || {
            let all = self.replies.iter().zip(&other.replies);
            all.into_iter().all(|(a, b)| {
                a.len() == b.len()
                    && a.iter()
                        .zip(b)
                        .all(|((x, v), (y, w))| x == y && v.get() == w.get())
            })
        };
        a.len() == b.len()
            && a.iter().zip(b).all(|(x, y)| {
                x.name == y.name
                    && x.id == y.id
                    && x.connect_error == y.connect_error
                    && x.records.len() == y.records.len()
                    && x.records
                        .iter()
                        .zip(&y.records)
                        .all(|(r, s)| r.source == s.source && r.outcome == s.outcome)
            })
            && same_replies()
    }

    pub fn parse(&self) -> Result<Snapshot, StoreError> {
        let mut snapshot = self.snapshot.clone();
        for (device, replies) in snapshot.devices.iter_mut().zip(&self.replies) {
            for (source, body) in replies {
                let body = parse_reply(&self.path, source, body, &All, None)?;
                device.responses.insert(source.clone(), body);
            }
        }
        Ok(snapshot)
    }
}

fn hash(json: &[u8]) -> String {
    digest(&SHA256, json).as_ref()[..HASH_LEN / 2]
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
    fn the_newest_batch_is_found_from_the_end() {
        let batch = |read_ms: u64, length: usize| Batch {
            schema: EVENT_SCHEMA,
            collector: String::new(),
            device: "ap".to_string(),
            read_ms,
            covers_from_ms: 0,
            gap: None,
            buffer_ms: None,
            last: None,
            skipped: 0,
            unreadable: 0,
            entries: vec![Entry {
                id: 1,
                time_ms: 1,
                at_ms: None,
                priority: 6,
                msg: "x".repeat(length),
            }],
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("20240101.jsonl");
        let tail = usize::try_from(TAIL_BYTES).unwrap();
        // Shorter than one part, at its border, and longer than some parts.
        let lengths = (0..5).chain(tail - 300..tail + 20).chain([5 * tail]);
        for (n, length) in lengths.enumerate() {
            for (end, extra) in [("", 0), ("\n", 0), ("\n{\"torn", 0), ("\n", 3 * tail)] {
                let old = serde_json::to_string(&batch(1, 40)).unwrap();
                let new = serde_json::to_string(&batch(2, length)).unwrap();
                let bad = "x".repeat(extra);
                fs::write(&path, format!("{old}\n{new}{end}{bad}")).unwrap();
                let found = newest_batch(&path).unwrap();
                assert_eq!(found.unwrap().read_ms, 2, "{n} {length} {end:?} {extra}");
            }
        }
        fs::write(&path, "\n{}\nno batch\n").unwrap();
        assert_eq!(newest_batch(&path).unwrap(), None);
        fs::write(&path, "").unwrap();
        assert_eq!(newest_batch(&path).unwrap(), None);
        fs::write(&path, format!("{{\"schema\":{}}}\n", EVENT_SCHEMA + 1)).unwrap();
        assert!(matches!(
            newest_batch(&path),
            Err(StoreError::NewerSchema { .. })
        ));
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
        let error = read_verified(&path, 1 << 20).unwrap_err();
        assert!(error.to_string().contains("larger than"), "{error}");
    }
}
