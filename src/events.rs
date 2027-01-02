//! The system log of each device: what was read, which time it proves, and what it says.
//! No I/O and no clock.
//!
//! Log ids increase by one for each entry, so a lost entry is always seen. Time that is not
//! proven is never taken as quiet time.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::types::{IfName, Mac};

pub const EVENT_SCHEMA: u32 = 1;

/// An entry can be this much outside of the time that is possible for it.
const CLOCK_SLACK_MS: u64 = 120_000;
/// The uptime is in whole seconds.
const BOOT_SLACK_MS: u64 = 1000;
/// The log service starts with the device. When its first entry is later than this, the service
/// itself can have started again (Assumed).
const FIRST_ENTRY_MS: u64 = 60_000;
/// The skew comes from a clock in whole seconds, so two devices can be compared only so well.
pub const ORDER_MS: u64 = 2000;
/// One write can give more than one line. Lines of the same file this close are one write.
pub const SAME_WRITE_MS: u64 = 1000;
/// A client that was gone for longer came back. It did not roam.
const AWAY_MS: u64 = 60_000;
/// A client that is back on the first device after this time or less gained nothing there.
/// Assumed: a person who walks stays longer.
pub const SHORT_VISIT_MS: u64 = 60_000;

/// One log line. `msg` is kept as the device sent it, with secrets fingerprinted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub id: u64,
    /// Device clock, unix ms.
    pub time_ms: u64,
    /// Collector clock. `None` when the device clock was not set or the skew is not known.
    pub at_ms: Option<u64>,
    pub priority: u64,
    pub msg: String,
}

/// The newest entry of a read. The next read continues here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cursor {
    pub id: u64,
    pub time_ms: u64,
}

/// Why entries between two reads are missing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "gap", rename_all = "snake_case")]
pub enum Gap {
    /// The buffer was full, and entries were dropped before they were read. With 0 entries, the
    /// last known entry is gone, and nothing shows that the next one follows it.
    Lost { entries: u64 },
    /// The device or its log service started again, so its buffer was cleared.
    Restarted,
}

impl std::fmt::Display for Gap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Lost { entries: 0 } => f.write_str("entries can be lost"),
            Self::Lost { entries } => write!(f, "{entries} entries were lost"),
            Self::Restarted => f.write_str("the log started again"),
        }
    }
}

/// What one read added. One line in the event file of the device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Batch {
    pub schema: u32,
    pub collector: String,
    /// Inventory name. For people only.
    pub device: String,
    /// Collector clock when the log was read.
    pub read_ms: u64,
    /// No entry is missing from here to `read_ms`.
    pub covers_from_ms: u64,
    /// Set when `covers_from_ms` is not the time of the read before.
    pub gap: Option<Gap>,
    /// The time that the buffer of the device held.
    pub buffer_ms: Option<u64>,
    pub last: Option<Cursor>,
    /// Entries that were left out because they are known noise.
    pub skipped: u64,
    /// Rows that have no id, time or text, and stale rows before the oldest entry.
    pub unreadable: u64,
    pub entries: Vec<Entry>,
}

/// One reply of `log.read`, with the clocks that belong to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogRead {
    pub read_ms: u64,
    /// Collector clock when the device started.
    pub boot_ms: Option<u64>,
    /// Device clock minus collector clock.
    pub skew_ms: Option<i64>,
    pub unreadable: u64,
    pub entries: Vec<Entry>,
}

impl LogRead {
    /// `None` when the reply does not have the shape of a log.
    #[must_use]
    pub fn new(
        body: &Value,
        read_ms: u64,
        boot_ms: Option<u64>,
        skew_ms: Option<i64>,
    ) -> Option<Self> {
        // Before its first entry, the log service answers with one row of zeros.
        let blank = |row: &&Value| {
            row.get("time").and_then(Value::as_u64) == Some(0)
                && row.get("msg").and_then(Value::as_str) == Some("")
        };
        let rows: Vec<&Value> = body
            .get("log")?
            .as_array()?
            .iter()
            .filter(|row| !blank(row))
            .collect();
        let mut entries: Vec<Entry> = rows
            .iter()
            .filter_map(|row| {
                let number = |name: &str| row.get(name)?.as_u64();
                let time_ms = number("time")?;
                Some(Entry {
                    id: number("id")?,
                    time_ms,
                    at_ms: at(time_ms, read_ms, boot_ms, skew_ms),
                    priority: number("priority")?,
                    msg: row.get("msg")?.as_str()?.to_string(),
                })
            })
            .collect();
        // The ids of the log service only go up. When its buffer is full, it can put stale rows
        // with any id before the oldest entry.
        let stale = entries.windows(2).rposition(|pair| match pair {
            [a, b] => a.id >= b.id,
            _ => false,
        });
        if let Some(index) = stale {
            entries.drain(..=index);
        }
        Some(Self {
            read_ms,
            boot_ms,
            skew_ms,
            unreadable: (rows.len() - entries.len()) as u64,
            entries,
        })
    }
}

/// Collector time of a device time. Before the first time sync, the clock of a device is
/// wrong, so a time before the start of the device or after the read is not used.
fn at(time_ms: u64, read_ms: u64, boot_ms: Option<u64>, skew_ms: Option<i64>) -> Option<u64> {
    let at = time_ms.checked_add_signed(skew_ms?.checked_neg()?)?;
    let early = boot_ms.is_some_and(|boot| at.saturating_add(CLOCK_SLACK_MS) < boot);
    let late = at > read_ms.saturating_add(CLOCK_SLACK_MS);
    (!early && !late).then_some(at.min(read_ms))
}

/// Answers of clients to beacon requests that carry no measurement, and the state of each
/// request. With a steering daemon these are nine of ten entries. A reply with a measurement
/// is kept, because it shows how the client hears each access point.
fn is_noise(msg: &str) -> bool {
    let Some(text) = msg.strip_prefix("hostapd: ") else {
        return false;
    };
    let mut words = text.split_ascii_whitespace().skip(1);
    match words.next() {
        Some("BEACON-REQ-TX-STATUS") => true,
        // MAC, token and mode, then the report.
        Some("BEACON-RESP-RX") => words.count() <= 3,
        _ => false,
    }
}

/// What `read` adds after `before`. `None` when `read` is not newer.
#[must_use]
pub fn advance(
    before: Option<&Batch>,
    device: &str,
    collector: &str,
    read: LogRead,
) -> Option<Batch> {
    if before.is_some_and(|b| read.read_ms <= b.read_ms) {
        return None;
    }
    let restarted = before.is_some_and(|b| restarted(b, &read));
    let known = before.filter(|_| !restarted).and_then(|b| b.last);

    let LogRead {
        read_ms,
        boot_ms,
        unreadable,
        mut entries,
        ..
    } = read;
    let oldest = entries.first().cloned();
    let last = entries.last().map_or(known, |e| {
        Some(Cursor {
            id: e.id,
            time_ms: e.time_ms,
        })
    });
    if let Some(cursor) = known {
        entries.retain(|e| e.id > cursor.id);
    }

    // The entry after the last hole starts the proven time. When the last known entry is not in
    // the buffer any more, the next id proves nothing: the ids can have started again.
    let mut previous = known.map(|c| c.id);
    let mut lost = 0u64;
    let unseen = known.is_some_and(|c| oldest.as_ref().is_some_and(|e| e.id > c.id));
    let mut hole: Option<usize> = unseen.then_some(0);
    for (index, entry) in entries.iter().enumerate() {
        if let Some(id) = previous
            && entry.id != id.saturating_add(1)
        {
            hole = Some(index);
            lost = lost.saturating_add(entry.id.saturating_sub(id).saturating_sub(1));
        }
        previous = Some(entry.id);
    }
    let start_of = |index: usize| entries.get(index).and_then(|e| e.at_ms).unwrap_or(read_ms);
    let rebooted = boot_ms.filter(|boot| before.is_some_and(|b| *boot > b.read_ms));
    let covers_from_ms = match (hole, before) {
        (Some(index), _) => start_of(index),
        (None, Some(b)) if !restarted => b.read_ms,
        // Nothing was dropped since the start of the device. An entry without a time is from
        // before the time sync.
        (None, _) => rebooted
            .filter(|boot| {
                oldest.as_ref().is_some_and(|e| {
                    let late = |at: u64| at > boot.saturating_add(FIRST_ENTRY_MS);
                    e.id == 0 && !e.at_ms.is_some_and(late)
                })
            })
            .unwrap_or_else(|| start_of(0)),
    };
    let gap = if restarted {
        Some(Gap::Restarted)
    } else {
        hole.map(|_| Gap::Lost { entries: lost })
    };
    let all = entries.len();
    entries.retain(|e| !is_noise(&e.msg));
    Some(Batch {
        schema: EVENT_SCHEMA,
        collector: collector.to_string(),
        device: device.to_string(),
        read_ms,
        covers_from_ms: covers_from_ms.min(read_ms),
        gap,
        buffer_ms: oldest.and_then(|e| Some(read_ms.saturating_sub(e.at_ms?))),
        last,
        skipped: (all - entries.len()) as u64,
        unreadable,
        entries,
    })
}

/// The buffer of `read` is not the buffer that `before` was read from.
fn restarted(before: &Batch, read: &LogRead) -> bool {
    if read
        .boot_ms
        .is_some_and(|boot| boot > before.read_ms.saturating_add(BOOT_SLACK_MS))
    {
        return true;
    }
    let Some(cursor) = before.last else {
        // An empty buffer has no id, so nothing shows that this one continues it.
        return true;
    };
    match read.entries.last() {
        None => true,
        Some(newest) if newest.id < cursor.id => true,
        // The ids started again and are already past the cursor.
        Some(_) => read
            .entries
            .iter()
            .any(|e| e.id == cursor.id && e.time_ms != cursor.time_ms),
    }
}

/// Who measured a signal level.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum View {
    /// The client heard the AP with this BSSID (an 802.11k beacon report).
    Client { bssid: Mac },
    /// The AP heard the client (usteer).
    Ap,
}

/// What a log line says. Only lines that a rule or label uses are read.
#[derive(Debug, Clone, PartialEq)]
pub enum Event {
    Connected {
        ifname: IfName,
        mac: Mac,
    },
    Disconnected {
        ifname: IfName,
        mac: Mac,
    },
    Radar {
        ifname: IfName,
        mhz: Option<u64>,
    },
    Login {
        user: String,
        from: String,
        how: &'static str,
    },
    /// The logical interface lost its link or its connection, or went down.
    InterfaceLost {
        interface: String,
    },
    /// The audit helper saw a write to, or the removal of, `/etc/config/<package>`.
    Written {
        package: String,
        removed: bool,
    },
    /// The signal level of a client. `ifname` is the interface that the line names.
    Heard {
        ifname: IfName,
        mac: Mac,
        dbm: f64,
        view: View,
    },
    /// A line of a known kind in a form that is not known.
    Unreadable,
}

/// The first text in single quotes.
fn quoted(text: &str) -> Option<&str> {
    text.split('\'').nth(1).filter(|t| !t.is_empty())
}

/// `split_once(": ")`, which is slow for the many thousands of lines of a week.
fn split_label(text: &str) -> Option<(&str, &str)> {
    let mut colons = text.match_indices(':');
    colons.find_map(|(at, _)| Some((text.get(..at)?, text.get(at..)?.strip_prefix(": ")?)))
}

/// Whether `parse` can give something. Much faster, and true for some lines that give nothing.
#[must_use]
pub fn may_say(msg: &str) -> bool {
    match msg.strip_prefix("hostapd: ") {
        Some(text) => split_label(text).is_some_and(|(_, rest)| {
            HOSTAPD_KINDS
                .iter()
                .any(|kind| rest.trim_ascii_start().starts_with(kind))
        }),
        None => parse(msg).is_some(),
    }
}

#[must_use]
pub fn parse(msg: &str) -> Option<Event> {
    // Only the program name at the start is trusted. A client can choose other parts.
    let (program, text) = split_label(msg)?;
    let program = program.split('[').next()?;
    match program {
        "hostapd" => hostapd(text),
        "dropbear" => dropbear(text),
        "netifd" => netifd(text),
        "usteer" => usteer(text),
        "inotifywait" => written(text),
        "login" => text.contains("root login on").then(|| Event::Login {
            user: "root".to_string(),
            from: "console".to_string(),
            how: "console",
        }),
        // LuCI up to 24.10 writes the level itself, and uhttpd passes the line on.
        _ => text
            .strip_prefix("[info] ")
            .unwrap_or(text)
            .strip_prefix("luci: accepted login on ")
            .map(|rest| login(rest, "LuCI").unwrap_or(Event::Unreadable)),
    }
}

/// `wrtscope-audit EVENTS FILE`, from the script of `config audit-helper`. A file that cannot
/// be a uci package, such as a backup, gives `None`.
fn written(text: &str) -> Option<Event> {
    let (events, file) = text.strip_prefix("wrtscope-audit ")?.split_once(' ')?;
    let valid = |b: u8| b.is_ascii_alphanumeric() || b"_-".contains(&b);
    if file.is_empty() || !file.bytes().all(valid) {
        return None;
    }
    Some(Event::Written {
        package: file.to_string(),
        removed: events.split(',').any(|e| e == "DELETE"),
    })
}

/// The lines of hostapd that `hostapd` reads.
const HOSTAPD_KINDS: [&str; 4] = [
    "AP-STA-CONNECTED",
    "AP-STA-DISCONNECTED",
    "BEACON-RESP-RX",
    "DFS-RADAR-DETECTED",
];

fn hostapd(text: &str) -> Option<Event> {
    let (ifname, rest) = split_label(text)?;
    let mut words = rest.split_ascii_whitespace();
    let kind = words.next()?;
    if rest.starts_with("DFS-RADAR-DETECTED Ignoring") {
        return None;
    }
    if kind == "BEACON-RESP-RX" {
        return beacon(ifname, words);
    }
    let mut known = || {
        let ifname = IfName::parse(ifname).ok()?;
        if kind == "DFS-RADAR-DETECTED" {
            let mhz = words.find_map(|w| w.strip_prefix("freq=")?.parse().ok());
            return Some(Event::Radar { ifname, mhz });
        }
        let mac = Mac::parse(words.next()?).ok()?;
        Some(if kind == "AP-STA-CONNECTED" {
            Event::Connected { ifname, mac }
        } else {
            Event::Disconnected { ifname, mac }
        })
    };
    HOSTAPD_KINDS
        .contains(&kind)
        .then(|| known().unwrap_or(Event::Unreadable))
}

/// The hex digits of a beacon report that reach the end of its TSF field.
const REPORT_DIGITS: usize = 52;
/// Higher RCPI values are reserved or say that no level is available.
const RCPI_MAX: u8 = 219;

/// `MAC token mode report`. A line that gives no level is not `Unreadable`, because that
/// means doubt about logins.
fn beacon<'a>(ifname: &str, mut words: impl Iterator<Item = &'a str>) -> Option<Event> {
    let mac = Mac::parse(words.next()?).ok()?;
    let (_token, mode, hex) = (words.next()?, words.next()?, words.next()?);
    if mode != "00" || hex.len() < REPORT_DIGITS || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    // Byte 13 is the RCPI, bytes 15 to 20 are the BSSID.
    let rcpi = u8::from_str_radix(hex.get(26..28)?, 16).ok()?;
    if rcpi > RCPI_MAX {
        return None;
    }
    Some(Event::Heard {
        ifname: IfName::parse(ifname).ok()?,
        mac,
        dbm: f64::from(rcpi) / 2.0 - 110.0,
        view: View::Client {
            bssid: Mac::parse(hex.get(30..42)?).ok()?,
        },
    })
}

/// `usteer event=TYPE node=hostapd.IFNAME sta=MAC signal=DBM` and more words. A node of
/// another device has its address before `#hostapd`.
fn usteer(text: &str) -> Option<Event> {
    let rest = text.strip_prefix("usteer event=")?;
    let value = |key: &str| {
        rest.split_ascii_whitespace()
            .find_map(|word| word.strip_prefix(key)?.strip_prefix('='))
    };
    // 255 means no signal.
    let dbm: i16 = value("signal")?.parse().ok()?;
    if !(-110..=-1).contains(&dbm) {
        return None;
    }
    Some(Event::Heard {
        ifname: IfName::parse(value("node")?.strip_prefix("hostapd.")?).ok()?,
        mac: Mac::parse(value("sta")?).ok()?,
        dbm: f64::from(dbm),
        view: View::Ap,
    })
}

/// `Pubkey auth succeeded for 'root' with ... from ADDRESS:PORT` and similar.
fn dropbear(text: &str) -> Option<Event> {
    let known = b"auth succeeded";
    let mut parts = text.as_bytes().windows(known.len());
    if !parts.any(|part| part.eq_ignore_ascii_case(known)) {
        return None;
    }
    let address = text.rsplit_once(" from ").map(|(_, from)| from);
    let event = quoted(text).zip(address).map(|(user, from)| Event::Login {
        user: user.to_string(),
        from: from.rsplit_once(':').map_or(from, |(a, _)| a).to_string(),
        how: "SSH",
    });
    Some(event.unwrap_or(Event::Unreadable))
}

/// `/admin for root from ADDRESS`.
fn login(text: &str, how: &'static str) -> Option<Event> {
    let (rest, from) = text.trim_end().rsplit_once(" from ")?;
    let (_, user) = rest.rsplit_once(" for ")?;
    Some(Event::Login {
        user: user.to_string(),
        from: from.to_string(),
        how,
    })
}

fn netifd(text: &str) -> Option<Event> {
    let rest = text.strip_prefix("Interface '")?;
    let (interface, what) = rest.split_once('\'')?;
    matches!(
        what.trim(),
        "has link connectivity loss" | "has lost the connection" | "is now down"
    )
    .then(|| Event::InterfaceLost {
        interface: interface.to_string(),
    })
}

/// An event with its place in time.
#[derive(Debug, Clone, PartialEq)]
pub struct Placed {
    /// Collector clock. When `None`, it was between `after_ms` and `before_ms`.
    pub at_ms: Option<u64>,
    pub after_ms: u64,
    pub before_ms: u64,
    pub event: Event,
}

/// All reads of the log of one device, oldest first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceLog {
    pub name: String,
    pub batches: Vec<Batch>,
}

impl DeviceLog {
    /// Time spans without a missing entry, oldest first.
    #[must_use]
    pub fn proven(&self) -> Vec<(u64, u64)> {
        self.proven_from(0)
    }

    /// Every entry from `from` to `to` was read.
    #[must_use]
    pub fn covers(&self, from: u64, to: u64) -> bool {
        let spans = self.proven();
        spans.iter().any(|(a, b)| *a <= from && to <= *b)
    }

    /// The events in the order in which the device logged them.
    #[must_use]
    pub fn events(&self) -> Vec<Placed> {
        self.parsed(0).events
    }

    fn reads_from(&self, from: u64) -> impl Iterator<Item = &Batch> {
        self.batches.iter().filter(move |b| b.read_ms >= from)
    }

    fn proven_from(&self, from: u64) -> Vec<(u64, u64)> {
        let mut spans: Vec<(u64, u64)> = Vec::new();
        for batch in self.reads_from(from) {
            let start = batch.covers_from_ms.max(from);
            match spans.last_mut() {
                Some(span) if batch.gap.is_none() && span.1 == start => span.1 = batch.read_ms,
                _ => spans.push((start, batch.read_ms)),
            }
        }
        spans
    }

    /// What the reads from `from` or later say about that time.
    #[must_use]
    pub fn parsed(&self, from: u64) -> ParsedLog {
        let mut events = Vec::new();
        let mut after_ms = 0;
        for batch in self.reads_from(from) {
            let entries = batch.entries.iter();
            let entries = entries.filter(|e| e.at_ms.is_none_or(|at| at >= from));
            events.extend(entries.filter_map(|entry| {
                Some(Placed {
                    at_ms: entry.at_ms,
                    after_ms,
                    before_ms: batch.read_ms,
                    event: parse(&entry.msg)?,
                })
            }));
            after_ms = batch.read_ms;
        }
        ParsedLog {
            name: self.name.clone(),
            proven: self.proven_from(from),
            events,
        }
    }
}

/// A `DeviceLog` whose lines are parsed. A week has many thousands of them, and each rule needs
/// them again.
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedLog {
    pub name: String,
    /// `DeviceLog::proven`.
    pub proven: Vec<(u64, u64)>,
    /// `DeviceLog::events`.
    pub events: Vec<Placed>,
}

impl ParsedLog {
    /// Every entry from `from` to `to` was read.
    #[must_use]
    pub fn covers(&self, from: u64, to: u64) -> bool {
        self.proven.iter().any(|(a, b)| *a <= from && to <= *b)
    }
}

/// When the audit helper saw a write to `package` between two reads at `from` and `to`,
/// oldest first. An empty list proves nothing: the helper can be absent or stopped.
#[must_use]
pub fn writes(log: &DeviceLog, package: &str, from: u64, to: u64) -> Vec<u64> {
    let (from, to) = (from.saturating_sub(ORDER_MS), to.saturating_add(ORDER_MS));
    let mut times: Vec<u64> = log
        .batches
        .iter()
        .flat_map(|b| &b.entries)
        .filter_map(|e| Some((e.at_ms.filter(|at| (from..=to).contains(at))?, &e.msg)))
        .filter(|(_, msg)| {
            matches!(parse(msg), Some(Event::Written { package: p, .. }) if p == package)
        })
        .map(|(at, _)| at)
        .collect();
    times.dedup_by(|next, first| next.saturating_sub(*first) < SAME_WRITE_MS);
    times
}

/// The logs as they were at `to`: without the batches that were read later and without later
/// entries. A log with no batch left is left out.
#[must_use]
pub fn until(mut logs: Vec<DeviceLog>, to: u64) -> Vec<DeviceLog> {
    for log in &mut logs {
        log.batches.retain(|b| b.read_ms <= to);
        for batch in &mut log.batches {
            batch.entries.retain(|e| e.at_ms.is_none_or(|at| at <= to));
        }
    }
    logs.retain(|l| !l.batches.is_empty());
    logs
}

/// A client that went from one device to another without a break.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Roam {
    /// Index of the device in the list of logs.
    pub from: usize,
    pub to: usize,
    /// The interface that the client left, and the one that it joined.
    pub from_ifname: IfName,
    pub to_ifname: IfName,
    pub at_ms: u64,
}

/// The roams of one client.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Roams {
    /// Each list is without a break: nothing is unknown between its first and last roam.
    pub chains: Vec<Vec<Roam>>,
    /// Connections on two devices that were too close together to know which was first.
    pub unordered: usize,
}

impl Roams {
    /// Each roam to another device with the roam back.
    pub fn returns(&self) -> impl Iterator<Item = (&Roam, &Roam)> {
        // A chain has no break, so the second one starts where the first one ends.
        let pairs = self
            .chains
            .iter()
            .flat_map(|c| c.iter().zip(c.iter().skip(1)));
        pairs.filter(|(there, back)| there.from == back.to)
    }

    /// The returns that were too fast for a client that moves.
    pub fn short_visits(&self) -> impl Iterator<Item = (&Roam, &Roam)> {
        self.returns()
            .filter(|(there, back)| back.at_ms.saturating_sub(there.at_ms) <= SHORT_VISIT_MS)
    }
}

/// Roams of each client. A roam is a connection on another device. It is left out when the
/// log does not prove what happened in between.
#[must_use]
pub fn roams(logs: &[ParsedLog]) -> BTreeMap<Mac, Roams> {
    #[derive(Default)]
    struct Client {
        connects: Vec<(u64, usize, IfName)>,
        /// Device and time.
        leaves: Vec<(usize, u64)>,
        unplaced: usize,
    }
    let mut clients: BTreeMap<Mac, Client> = BTreeMap::new();
    for (device, log) in logs.iter().enumerate() {
        for placed in &log.events {
            let (mac, joined) = match &placed.event {
                Event::Connected { mac, ifname } => (mac, Some(ifname)),
                Event::Disconnected { mac, .. } => (mac, None),
                _ => continue,
            };
            let client = clients.entry(mac.clone()).or_default();
            match (placed.at_ms, joined) {
                (Some(at), Some(ifname)) => client.connects.push((at, device, ifname.clone())),
                (Some(at), None) => client.leaves.push((device, at)),
                (None, Some(_)) => client.unplaced += 1,
                (None, None) => {}
            }
        }
    }
    let covered = |device: usize, from: u64, to: u64| {
        logs.get(device).is_some_and(|log| log.covers(from, to))
    };
    clients
        .into_iter()
        .map(|(mac, mut client)| {
            client
                .connects
                .sort_by_key(|(at, device, _)| (*at, *device));
            client.leaves.sort_unstable();
            let mut out = Roams {
                chains: vec![Vec::new()],
                unordered: client.unplaced,
            };
            for (n, pair) in client.connects.windows(2).enumerate() {
                let [(since, previous, left), (at, device, ifname)] = pair else {
                    continue;
                };
                let (since, previous, at, device) = (*since, *previous, *at, *device);
                if device == previous {
                    continue;
                }
                let close = at - since < ORDER_MS;
                out.unordered += usize::from(close);
                // One just before `since` can be the later one. Then the client was there.
                let before = client.connects.iter().take(n).rev();
                let doubt = before
                    .take_while(|(t, ..)| since - t < ORDER_MS)
                    .any(|(_, other, _)| *other != previous);
                // One just after `at` can be the earlier one. Then the client went there first.
                let after = client.connects.iter().skip(n + 2);
                let detour = after
                    .take_while(|(t, ..)| t - at < ORDER_MS)
                    .any(|(_, other, _)| *other != previous && *other != device);
                // The first time that it left the device before.
                let next = client.leaves.partition_point(|l| *l <= (previous, since));
                let away = client.leaves.get(next).is_some_and(|(from, left)| {
                    *from == previous && left.saturating_add(AWAY_MS) < at
                });
                let known = !close && !doubt && !detour && !away;
                if !known || !covered(previous, since, at) || !covered(device, since, at) {
                    out.chains.push(Vec::new());
                } else if let Some(chain) = out.chains.last_mut() {
                    chain.push(Roam {
                        from: previous,
                        to: device,
                        from_ifname: left.clone(),
                        to_ifname: ifname.clone(),
                        at_ms: at,
                    });
                }
            }
            out.chains.retain(|c| !c.is_empty());
            (mac, out)
        })
        .collect()
}

/// What the log says about who could have made a change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "label", rename_all = "snake_case")]
pub enum Origin {
    /// A prediction from before the change claims it.
    Attributed {
        id: String,
    },
    /// Not authorship: somebody was logged in at that time.
    LoginInWindow {
        logins: Vec<String>,
    },
    NoLoginSeen,
    CoverageUnproven,
}

/// `NoLoginSeen` depends on this, so it is always shown with that label.
pub const NO_LOGIN_LIMITS: &str = "a session that was open before, a script, an upgrade, and \
                                   a direct ubus login leave no login line";

impl std::fmt::Display for Origin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Attributed { id } => write!(f, "✓ ATTRIBUTED {id}"),
            Self::LoginInWindow { logins } => {
                write!(f, "· login in window: {}", logins.join(", "))
            }
            Self::NoLoginSeen => f.write_str("⚠ NO LOGIN SEEN"),
            Self::CoverageUnproven => f.write_str("? coverage unproven"),
        }
    }
}

/// The label for a change between two reads of a device, at `from` and `to`.
#[must_use]
pub fn origin(log: Option<&DeviceLog>, from: u64, to: u64) -> Origin {
    let Some(log) = log else {
        return Origin::CoverageUnproven;
    };
    let (from, to) = (from.saturating_sub(ORDER_MS), to.saturating_add(ORDER_MS));
    let mut logins: BTreeMap<String, usize> = BTreeMap::new();
    let mut unclear = false;
    for placed in log.events() {
        let possible = placed.after_ms <= to && from <= placed.before_ms;
        match (placed.event, placed.at_ms) {
            (
                Event::Login {
                    user,
                    from: address,
                    how,
                },
                Some(at),
            ) if from <= at && at <= to => {
                *logins
                    .entry(format!("{how} {user} from {address}"))
                    .or_default() += 1;
            }
            (Event::Login { .. }, None) => unclear |= possible,
            (Event::Unreadable, at) => {
                unclear |= at.map_or(possible, |at| from <= at && at <= to);
            }
            _ => {}
        }
    }
    if !logins.is_empty() {
        let logins = logins
            .into_iter()
            .map(|(who, n)| {
                if n == 1 {
                    who
                } else {
                    format!("{who} ({n} times)")
                }
            })
            .collect();
        return Origin::LoginInWindow { logins };
    }
    if !unclear && log.covers(from, to) {
        Origin::NoLoginSeen
    } else {
        Origin::CoverageUnproven
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_label_ends_at_the_first_colon_with_a_space() {
        for text in [
            "",
            ":",
            ": ",
            "a",
            "a:",
            "a: ",
            "a:b: c: d",
            "a::  b",
            "\u{e9}:\u{e9}: \u{e9}",
            "a :b",
        ] {
            assert_eq!(split_label(text), text.split_once(": "), "{text:?}");
        }
    }

    #[test]
    fn a_line_that_gives_an_event_may_say_something() {
        let mac = "02:00:00:00:00:01";
        let lines = [
            format!("hostapd: phy0-ap0: AP-STA-CONNECTED {mac} auth_alg=open"),
            format!("hostapd: phy0-ap0: AP-STA-DISCONNECTED {mac}"),
            format!("hostapd[12]: phy0-ap0: AP-STA-CONNECTED {mac}"),
            format!("hostapd: phy0-ap0:  AP-STA-CONNECTED {mac}"),
            "hostapd: phy0-ap0: AP-STA-CONNECTED".to_string(),
            "hostapd: phy0-ap0: DFS-RADAR-DETECTED freq=5500".to_string(),
            format!(
                "hostapd: phy0-ap0: BEACON-RESP-RX {mac} 7 00 {}5000{}",
                "0".repeat(26),
                "0".repeat(30)
            ),
            "dropbear[1]: Pubkey auth succeeded for 'root' with key x from 192.0.2.7:5".to_string(),
            "netifd: Interface 'wan' is now down".to_string(),
        ];
        for line in &lines {
            assert!(parse(line).is_some(), "{line}");
            assert!(may_say(line), "{line}");
        }
        for line in [
            "hostapd: phy0-ap0: STA 02:00:00:00:00:01 WPA: group key handshake completed",
            "hostapd: phy0-ap0",
            "hostapd: ",
            "dropbear[1]: Exit before auth",
            "",
        ] {
            assert!(!may_say(line) && parse(line).is_none(), "{line}");
        }
    }
}
