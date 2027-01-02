//! Measurements over time: counter differences between two snapshots, and point samples.
//!
//! A counter difference is used only when both ends are good and nothing reset between them.
//! Anything else is left out. It is never shown as zero.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use serde_json::{Map, Value};

use crate::radio::{Band, Radio, radios, reply};
use crate::record::{DeviceSnapshot, FetchOutcome, Snapshot};
use crate::registry::{NetPort, ProcFile, SensorIndex, Source};
use crate::store::Wanted;
use crate::types::{IfName, Mac};

/// Uptime and connection time are whole seconds, and the calls of a snapshot take some time.
const JITTER_S: u64 = 120;

/// One good read of a device.
#[derive(Debug, Clone, Copy)]
pub struct Shot<'a> {
    pub device: &'a DeviceSnapshot,
    /// Collector time of `system.info`, else of the snapshot.
    pub at_ms: u64,
    pub uptime_s: Option<u64>,
}

/// All good reads of one device, oldest first.
#[derive(Debug, Clone)]
pub struct Track<'a> {
    /// The newest name.
    pub name: &'a str,
    pub shots: Vec<Shot<'a>>,
    air: OnceLock<BTreeMap<String, Vec<Airtime>>>,
}

/// Two consecutive good reads.
#[derive(Debug, Clone, Copy)]
pub struct Interval<'a> {
    pub from: Shot<'a>,
    pub to: Shot<'a>,
    pub ms: u64,
    /// The uptime is shorter than it must be without a restart. Also finds a restart after
    /// which the uptime is already above the earlier value.
    pub rebooted: bool,
}

/// A device of the newest snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subject {
    pub name: String,
    /// `None` when no snapshot has it.
    pub id: Option<Mac>,
}

impl Subject {
    /// Learns the id from an older snapshot. An unreachable device has none in the newest one.
    pub fn learn(&mut self, older: &Snapshot) {
        if self.id.is_none() {
            let named = older.devices.iter().find(|d| d.name == self.name);
            self.id = named.and_then(|d| d.id.clone());
        }
    }

    /// The good reads of this device.
    fn shots<'a>(&self, snapshots: impl Iterator<Item = &'a Snapshot>) -> Vec<Shot<'a>> {
        snapshots
            .filter_map(|s| {
                let device = s.devices.iter().find(|d| match (&self.id, &d.id) {
                    (Some(a), Some(b)) => a == b,
                    _ => d.name == self.name,
                })?;
                shot(device, s.taken_ms)
            })
            .collect()
    }
}

#[must_use]
pub fn subjects(newest: &Snapshot) -> Vec<Subject> {
    let devices = newest.devices.iter();
    devices
        .map(|d| Subject {
            name: d.name.clone(),
            id: d.id.clone(),
        })
        .collect()
}

/// Reads of the devices that are in the newest snapshot. `snapshots` is oldest first.
#[must_use]
pub fn tracks(snapshots: &[Snapshot]) -> Vec<Track<'_>> {
    let Some(newest) = snapshots.last() else {
        return Vec::new();
    };
    let mut subjects = subjects(newest);
    for subject in &mut subjects {
        let older = snapshots.iter().rev();
        older.for_each(|s| subject.learn(s));
    }
    newest
        .devices
        .iter()
        .zip(&subjects)
        .map(|(device, subject)| Track::new(&device.name, subject.shots(snapshots.iter())))
        .collect()
}

/// Snapshots in parts, oldest first, so that a long time does not have to be in memory.
#[derive(Debug, Default)]
pub struct Window {
    subjects: Vec<Subject>,
    /// Those that have the last good read of a device, and then the newest part.
    snapshots: Vec<Snapshot>,
    /// How many of `snapshots` are from earlier parts.
    old: usize,
}

/// The new reads of one device, with the last one before them.
#[derive(Debug, Clone)]
pub struct Part<'a> {
    pub name: &'a str,
    /// Each pair of consecutive reads is in one part only.
    pub intervals: Vec<Interval<'a>>,
    pub shots: Vec<Shot<'a>>,
}

impl Window {
    #[must_use]
    pub fn new(subjects: Vec<Subject>) -> Self {
        Self {
            subjects,
            ..Self::default()
        }
    }

    /// Goes on to the next snapshots, and gives back those that are not needed any more.
    pub fn next(&mut self, snapshots: Vec<Snapshot>) -> Vec<Snapshot> {
        let mut needed = vec![false; self.snapshots.len()];
        for subject in &self.subjects {
            let last = subject
                .shots(self.snapshots.iter())
                .last()
                .map(|s| s.device);
            let has = |s: &Snapshot| {
                s.devices
                    .iter()
                    .any(|d| last.is_some_and(|l| std::ptr::eq(l, d)))
            };
            for (snapshot, needed) in self.snapshots.iter().zip(&mut needed) {
                *needed |= has(snapshot);
            }
        }
        let mut needed = needed.into_iter();
        let (kept, done) = std::mem::take(&mut self.snapshots)
            .into_iter()
            .partition(|_| needed.next() == Some(true));
        self.snapshots = kept;
        self.old = self.snapshots.len();
        self.snapshots.extend(snapshots);
        done
    }

    #[must_use]
    pub fn parts(&self) -> Vec<Part<'_>> {
        let (old, new) = self.snapshots.split_at(self.old);
        let parts = self.subjects.iter().map(|subject| {
            let shots = subject.shots(new.iter());
            let last = subject.shots(old.iter()).pop();
            let all = last.into_iter().chain(shots.iter().copied()).collect();
            let track = Track::new(&subject.name, all);
            Part {
                name: &subject.name,
                intervals: track.intervals().collect(),
                shots,
            }
        });
        parts.collect()
    }
}

pub(crate) fn shot(device: &DeviceSnapshot, taken_ms: u64) -> Option<Shot<'_>> {
    if device.connect_error.is_some() {
        return None;
    }
    Some(Shot {
        device,
        at_ms: sent_ms(device, &Source::SystemInfo).unwrap_or(taken_ms),
        uptime_s: reply(device, &Source::SystemInfo)
            .ok()
            .and_then(|v| v.get("uptime")?.as_u64()),
    })
}

fn sent_ms(device: &DeviceSnapshot, source: &Source) -> Option<u64> {
    let name = source.name();
    device
        .records
        .iter()
        .find(|r| r.source == name && r.outcome == FetchOutcome::Ok)?
        .sent_ms
}

impl<'a> Track<'a> {
    pub(crate) fn new(name: &'a str, shots: Vec<Shot<'a>>) -> Self {
        Self {
            name,
            shots,
            air: OnceLock::new(),
        }
    }

    /// Airtime samples of each radio on the frequency and width of its newest sample. Several
    /// rules need them, so they are measured one time only.
    pub(crate) fn air_groups(&self) -> &BTreeMap<String, Vec<Airtime>> {
        self.air.get_or_init(|| {
            let mut radios: BTreeMap<String, Vec<Airtime>> = BTreeMap::new();
            for sample in self.intervals().flat_map(|i| airtime(&i)) {
                radios.entry(sample.radio.clone()).or_default().push(sample);
            }
            for samples in radios.values_mut() {
                if let Some((frequency, width)) = samples.last().map(|s| (s.frequency, s.width)) {
                    samples.retain(|s| s.frequency == frequency && s.width == width);
                }
            }
            radios
        })
    }

    /// Pairs in which both uptimes are known and the collector clock went forward.
    pub fn intervals(&self) -> impl Iterator<Item = Interval<'a>> {
        self.shots.windows(2).filter_map(|pair| {
            let [from, to] = pair else {
                return None;
            };
            let ms = to.at_ms.checked_sub(from.at_ms).filter(|ms| *ms > 0)?;
            let expected = from.uptime_s?.saturating_add(ms / 1000);
            Some(Interval {
                from: *from,
                to: *to,
                ms,
                rebooted: to.uptime_s?.saturating_add(JITTER_S) < expected,
            })
        })
    }
}

/// Increase of the counter `name`. `None` when it is missing or went down.
fn increase(from: &Value, to: &Value, name: &str) -> Option<u64> {
    to.get(name)?
        .as_u64()?
        .checked_sub(from.get(name)?.as_u64()?)
}

/// `part` of `whole` in percent, to two decimals.
#[must_use]
pub fn percent(part: u64, whole: u64) -> Option<f64> {
    let hundredths = (u128::from(part) * 10_000).checked_div(u128::from(whole))?;
    Some(f64::from(u32::try_from(hundredths).ok()?) / 100.0)
}

/// Median of the finite values. The mean of the middle two for an even count.
#[must_use]
pub fn median(values: impl IntoIterator<Item = f64>) -> Option<f64> {
    let mut all: Vec<f64> = values.into_iter().filter(|v| v.is_finite()).collect();
    all.sort_by(f64::total_cmp);
    let middle = all.len() / 2;
    let high = *all.get(middle)?;
    if all.len() % 2 == 1 {
        return Some(high);
    }
    Some(f64::midpoint(*all.get(middle.checked_sub(1)?)?, high))
}

/// Values in buckets of one UTC hour, by hour number since 1970.
#[must_use]
pub fn hourly<T>(samples: impl IntoIterator<Item = (u64, T)>) -> BTreeMap<u64, Vec<T>> {
    let mut hours: BTreeMap<u64, Vec<T>> = BTreeMap::new();
    for (at_ms, value) in samples {
        hours.entry(at_ms / 3_600_000).or_default().push(value);
    }
    hours
}

/// What one client did in one interval, on one interface, without a new association.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientDelta {
    pub mac: Mac,
    pub radio: String,
    pub ifname: IfName,
    pub at_ms: u64,
    /// Packets to the client, in MSDUs.
    pub tx_packets: u64,
    /// In MPDUs on most drivers. The quotient with `tx_packets` is an index, not a share.
    pub tx_retries: u64,
    pub tx_failed: u64,
}

/// Packets, retries and failures.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Sum {
    pub packets: u64,
    pub retries: u64,
    pub failed: u64,
}

impl Sum {
    pub fn of<'a>(deltas: impl IntoIterator<Item = &'a ClientDelta>) -> Self {
        deltas.into_iter().fold(Self::default(), |sum, d| Self {
            packets: sum.packets.saturating_add(d.tx_packets),
            retries: sum.retries.saturating_add(d.tx_retries),
            failed: sum.failed.saturating_add(d.tx_failed),
        })
    }

    /// Retries in percent of packets and retries. Not a share of frames.
    #[must_use]
    pub fn index(self) -> Option<f64> {
        percent(self.retries, self.packets.saturating_add(self.retries))
    }
}

/// A client at the time of one snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientPoint {
    pub mac: Mac,
    pub radio: String,
    pub ifname: IfName,
    pub at_ms: u64,
    /// How the AP hears the client. `None` when the driver gives 0.
    pub signal_dbm: Option<i64>,
    /// Last rate from the client, in kbit/s.
    pub rx_rate_kbps: Option<u64>,
    /// MCS of that rate for one stream. `None` when it is a rate from before 802.11n.
    pub rx_mcs: Option<u64>,
    /// This read shows that the client uses 802.11n or later.
    pub modern: bool,
    pub inactive_ms: Option<u64>,
}

/// Rows of `iwinfo.assoclist` by MAC.
pub(crate) fn clients<'a>(device: &'a DeviceSnapshot, ifname: &IfName) -> BTreeMap<Mac, &'a Value> {
    reply(device, &Source::IwinfoAssoc(ifname.clone()))
        .ok()
        .and_then(|v| v.get("results")?.as_array())
        .into_iter()
        .flatten()
        .filter_map(|row| Some((Mac::parse(row.get("mac")?.as_str()?).ok()?, row)))
        .collect()
}

/// Enabled radios with the names of their AP interfaces.
fn ap_interfaces(device: &DeviceSnapshot) -> Vec<(Radio, Vec<IfName>)> {
    radios(device)
        .unwrap_or_default()
        .into_iter()
        .map(|radio| {
            let names = radio
                .ifaces
                .iter()
                .filter(|i| i.mode == "ap")
                .filter_map(|i| i.ifname.clone())
                .collect();
            (radio, names)
        })
        .collect()
}

fn own_clients(replies: &Map<String, Value>) -> BTreeSet<Mac> {
    replies
        .iter()
        .filter(|(name, _)| name.starts_with("iwinfo.assoclist:"))
        .filter_map(|(_, body)| body.get("results")?.as_array())
        .flatten()
        .filter_map(|row| Mac::parse(row.get("mac")?.as_str()?).ok())
        .collect()
}

/// Large parts of a reply that nothing in a time series uses: the start of the source, the number
/// of names in the path, and the last of them.
const UNUSED: [(&str, usize, &[&str]); 5] = [
    (
        "hostapd.get_clients:",
        3,
        &[
            "bytes",
            "capabilities",
            "extended_capabilities",
            "rate",
            "rrm",
        ],
    ),
    (
        "iwinfo.assoclist:",
        2,
        &[
            "authenticated",
            "authorized",
            "mesh llid",
            "mesh local PS",
            "mesh non-peer PS",
            "mesh peer PS",
            "mesh plid",
            "mfp",
            "preamble",
            "tdls",
            "thr",
            "wme",
        ],
    ),
    (
        "iwinfo.assoclist:",
        3,
        &[
            "40mhz",
            "bytes",
            "drop_misc",
            "he_dcm",
            "he_gi",
            "mhz",
            "nss",
            "short_gi",
        ],
    ),
    (
        "iwinfo.info:",
        1,
        &[
            "encryption",
            "hardware",
            "htmodes",
            "hwmodes",
            "hwmodes_text",
        ],
    ),
    ("iwinfo.survey:", 2, &["busy_time_ext", "noise", "rx_time"]),
];

pub(crate) fn has_unused(source: &str) -> bool {
    UNUSED.iter().any(|(start, ..)| source.starts_with(start))
}

pub(crate) fn is_unused(source: &str, path: &[String]) -> bool {
    let unused = UNUSED
        .iter()
        .filter(|(start, depth, _)| path.len() == *depth && source.starts_with(start));
    unused
        .flat_map(|(_, _, names)| *names)
        .any(|name| path.last().is_some_and(|last| last == name))
}

/// What the rules read. Up to 100 snapshots are in memory at the same time. A debug build proves
/// on each run of the rules that the rest changes nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rules {
    /// All but what a device says about the clients of other devices. DAWN and usteer give the
    /// table of the whole network on each AP, so that is most of a snapshot of a large site.
    Newest,
    /// What the rules follow over time.
    Older,
}

const DEVICE_STATUS: &str = "network.device.status";
const HEARING_MAP: &str = "dawn.get_hearing_map";
const NETWORK_MAP: &str = "dawn.get_network";
const USTEER_CLIENTS: &str = "usteer.get_clients";
const USTEER_NODES: &str = "usteer.remote_info";
/// The fields of one port in `network.device.status`.
const PORT_FIELDS: [&str; 6] = [
    "bridge-members",
    "carrier",
    "devtype",
    "link-supported",
    "speed",
    "statistics",
];

impl Wanted for Rules {
    /// The clients of the device.
    type Context = BTreeSet<Mac>;

    fn context(&self, replies: &Map<String, Value>) -> BTreeSet<Mac> {
        own_clients(replies)
    }

    fn is_last(&self, source: &str) -> bool {
        [HEARING_MAP, USTEER_CLIENTS].contains(&source)
    }

    fn planned(&self) -> bool {
        *self == Self::Newest
    }

    fn reply(&self, source: &str) -> bool {
        let newest_only = ["dawn.get_network", "poe.", "system.board", "uci."];
        let lists = ["iwinfo.freqlist:", "iwinfo.txpowerlist:"];
        let mut starts = newest_only.iter().chain(&lists);
        *self == Self::Newest || !starts.any(|start| source.starts_with(start))
    }

    /// The failed calls are counted.
    fn record(&self, _: &str) -> bool {
        true
    }

    fn has_fields(&self, source: &str) -> bool {
        let fields = [
            DEVICE_STATUS,
            HEARING_MAP,
            NETWORK_MAP,
            USTEER_CLIENTS,
            USTEER_NODES,
        ];
        fields.contains(&source) || has_unused(source)
    }

    fn field(&self, source: &str, path: &[String], own: Option<&BTreeSet<Mac>>) -> bool {
        let Some(name) = path.last() else {
            return true;
        };
        let is_own = || {
            let mac = Mac::parse(name);
            own.is_none_or(|own| mac.is_ok_and(|mac| own.contains(&mac)))
        };
        match (source, path.len()) {
            // The names are SSID, client and BSSID.
            (HEARING_MAP, 2) | (USTEER_CLIENTS, 1) => is_own(),
            (USTEER_NODES, 2) => name == "bssid" || name == "ssid",
            // Only the fact that it replied is used.
            (NETWORK_MAP, _) => false,
            _ if *self == Self::Newest => true,
            (HEARING_MAP, 4) => name == "signal",
            (DEVICE_STATUS, 2) => PORT_FIELDS.contains(&name.as_str()),
            (DEVICE_STATUS, 3) => name.ends_with("_errors") || name.ends_with("_packets"),
            _ => !is_unused(source, path),
        }
    }
}

/// `snapshots` with only what `Rules` names.
pub(crate) fn thinned(snapshots: &[Snapshot]) -> Vec<Snapshot> {
    fn sift(
        rules: Rules,
        source: &str,
        body: &mut Value,
        path: &mut Vec<String>,
        own: &BTreeSet<Mac>,
    ) {
        if let Value::Array(items) = body {
            items
                .iter_mut()
                .for_each(|item| sift(rules, source, item, path, own));
        } else if let Value::Object(fields) = body {
            fields.retain(|name, inner| {
                path.push(name.clone());
                let wanted = rules.field(source, path, Some(own));
                if wanted {
                    sift(rules, source, inner, path, own);
                }
                path.pop();
                wanted
            });
        }
    }
    let mut all = snapshots.to_vec();
    for (age, snapshot) in all.iter_mut().rev().enumerate() {
        let rules = if age == 0 {
            Rules::Newest
        } else {
            Rules::Older
        };
        for device in &mut snapshot.devices {
            if !rules.planned() {
                device.planned.clear();
            }
            device.responses.retain(|source, _| rules.reply(source));
            let own = own_clients(&device.responses);
            for (source, body) in &mut device.responses {
                sift(rules, source, body, &mut Vec::new(), &own);
            }
        }
    }
    all
}

#[must_use]
pub fn client_points(shot: &Shot) -> Vec<ClientPoint> {
    let mut out = Vec::new();
    for (radio, names) in ap_interfaces(shot.device) {
        for ifname in names {
            let at_ms = sent_ms(shot.device, &Source::IwinfoAssoc(ifname.clone()));
            let hostapd = hostapd_clients(shot.device, &ifname);
            for (mac, row) in clients(shot.device, &ifname) {
                let level = |name: &str| row.get(name)?.as_i64().filter(|n| *n < 0);
                let modern = [row.get("rx"), row.get("tx"), hostapd.get(&mac).copied()]
                    .into_iter()
                    .flatten()
                    .any(is_modern);
                out.push(ClientPoint {
                    mac,
                    radio: radio.name.clone(),
                    ifname: ifname.clone(),
                    at_ms: at_ms.unwrap_or(shot.at_ms),
                    signal_dbm: level("signal_avg").or_else(|| level("signal")),
                    rx_rate_kbps: row
                        .get("rx")
                        .and_then(|rx| rx.get("rate")?.as_u64())
                        .filter(|rate| *rate > 0),
                    rx_mcs: row.get("rx").and_then(stream_mcs),
                    modern,
                    inactive_ms: row.get("inactive").and_then(Value::as_u64),
                });
            }
        }
    }
    out
}

fn is_true(row: &Value, name: &str) -> bool {
    row.get(name).and_then(Value::as_bool) == Some(true)
}

/// The rate or the client is of 802.11n or later.
fn is_modern(row: &Value) -> bool {
    ["ht", "vht", "he", "eht"].iter().any(|n| is_true(row, n))
}

/// The MCS of a rate for one stream. 802.11n counts on through the streams: 8 is MCS 0 of two.
fn stream_mcs(rate: &Value) -> Option<u64> {
    let mcs = rate.get("mcs").filter(|_| is_modern(rate))?.as_u64()?;
    Some(if is_true(rate, "ht") { mcs % 8 } else { mcs })
}

/// Rows of `hostapd.get_clients` by MAC.
fn hostapd_clients<'a>(device: &'a DeviceSnapshot, ifname: &IfName) -> BTreeMap<Mac, &'a Value> {
    reply(device, &Source::HostapdClients(ifname.clone()))
        .ok()
        .and_then(|b| b.get("clients")?.as_object())
        .into_iter()
        .flatten()
        .filter_map(|(mac, row)| Some((Mac::parse(mac).ok()?, row)))
        .collect()
}

/// What each client sent when it connected, as hostapd writes it. Not every build of hostapd does.
pub(crate) fn signatures(device: &DeviceSnapshot) -> Vec<(Mac, &str)> {
    let mut out = Vec::new();
    for (_, names) in ap_interfaces(device) {
        for ifname in names {
            let clients = hostapd_clients(device, &ifname).into_iter();
            out.extend(
                clients.filter_map(|(mac, row)| Some((mac, row.get("signature")?.as_str()?))),
            );
        }
    }
    out
}

/// Rates of 802.11b end here, in kbit/s.
const OLD_RATE_KBPS: u64 = 11_000;

/// Each client by radio, and whether this read proves that it does not need 802.11b rates: it uses
/// 802.11n or later, or a rate that 802.11b does not have.
pub(crate) fn modern_clients(device: &DeviceSnapshot) -> Vec<(String, Mac, bool)> {
    let mut out = Vec::new();
    for (radio, names) in ap_interfaces(device) {
        for ifname in names {
            let hostapd = hostapd_clients(device, &ifname);
            for (mac, row) in clients(device, &ifname) {
                let fast = |side: &Value| {
                    let rate = side.get("rate").and_then(Value::as_u64);
                    rate.is_some_and(|r| r > OLD_RATE_KBPS)
                };
                let modern = hostapd.get(&mac).copied().is_some_and(is_modern)
                    || [row.get("rx"), row.get("tx")]
                        .into_iter()
                        .flatten()
                        .any(|side| is_modern(side) || fast(side));
                out.push((radio.name.clone(), mac, modern));
            }
        }
    }
    out
}

/// The number of clients of each radio. A radio with a list that was not read is left out.
#[must_use]
pub fn client_counts(device: &DeviceSnapshot) -> Vec<(String, u32)> {
    ap_interfaces(device)
        .into_iter()
        .filter(|(_, names)| !names.is_empty())
        .filter_map(|(radio, names)| {
            let mut count = 0u32;
            for ifname in names {
                let list = reply(device, &Source::IwinfoAssoc(ifname)).ok()?;
                let rows = list.get("results")?.as_array()?.len();
                count = count.checked_add(u32::try_from(rows).ok()?)?;
            }
            Some((radio.name, count))
        })
        .collect()
}

/// The link stayed up: its connection time grew as much as the clock did.
pub(crate) fn stayed(from: &Value, to: &Value, ms: u64) -> bool {
    let time = |v: &Value| v.get("connected_time").and_then(Value::as_u64);
    match (time(from), time(to)) {
        (Some(a), Some(b)) => b.saturating_add(JITTER_S) >= a.saturating_add(ms / 1000),
        _ => false,
    }
}

#[must_use]
pub fn client_deltas(interval: &Interval) -> Vec<ClientDelta> {
    if interval.rebooted {
        return Vec::new();
    }
    let mut out = Vec::new();
    for (radio, names) in ap_interfaces(interval.to.device) {
        for ifname in names {
            let before = clients(interval.from.device, &ifname);
            for (mac, to) in clients(interval.to.device, &ifname) {
                let delta = before
                    .get(&mac)
                    .filter(|from| stayed(from, to, interval.ms))
                    .and_then(|from| {
                        let (from, to) = (from.get("tx")?, to.get("tx")?);
                        Some((
                            increase(from, to, "packets")?,
                            increase(from, to, "retries")?,
                            increase(from, to, "failed")?,
                        ))
                    });
                if let Some((tx_packets, tx_retries, tx_failed)) = delta {
                    out.push(ClientDelta {
                        mac,
                        radio: radio.name.clone(),
                        ifname: ifname.clone(),
                        at_ms: interval.to.at_ms,
                        tx_packets,
                        tx_retries,
                        tx_failed,
                    });
                }
            }
        }
    }
    out
}

/// How a radio used its channel in one interval. All times in ms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Airtime {
    pub radio: String,
    pub band: Option<Band>,
    pub frequency: u64,
    pub width: Option<u64>,
    pub at_ms: u64,
    pub active: u64,
    pub busy: u64,
    pub tx: u64,
    /// The transmit counter at the end. Above zero, the driver counts transmit time.
    pub tx_total: u64,
    /// Airtime of frames from our own clients. `None` when the driver does not report it.
    /// Never the survey's `rx_time`: some drivers count other networks there.
    pub own_rx: Option<u64>,
}

impl Airtime {
    /// Busy time that is not ours, in percent. An upper bound when `own_rx` is `None`.
    #[must_use]
    pub fn not_self_percent(&self) -> Option<f64> {
        let own = self.tx.saturating_add(self.own_rx.unwrap_or(0));
        percent(self.busy.saturating_sub(own), self.active)
    }

    #[must_use]
    pub fn busy_percent(&self) -> Option<f64> {
        percent(self.busy, self.active)
    }
}

fn survey_row<'a>(
    device: &'a DeviceSnapshot,
    ifname: &IfName,
    frequency: u64,
) -> Option<&'a Value> {
    reply(device, &Source::IwinfoSurvey(ifname.clone()))
        .ok()?
        .get("results")?
        .as_array()?
        .iter()
        .find(|row| row.get("mhz").and_then(Value::as_u64) == Some(frequency))
}

fn frequency(device: &DeviceSnapshot, ifname: &IfName) -> Option<u64> {
    reply(device, &Source::HostapdStatus(ifname.clone()))
        .ok()?
        .get("freq")?
        .as_u64()
}

/// Airtime of each radio that stayed on one frequency.
#[must_use]
pub fn airtime(interval: &Interval) -> Vec<Airtime> {
    if interval.rebooted {
        return Vec::new();
    }
    let (a, b) = (interval.from.device, interval.to.device);
    ap_interfaces(b)
        .into_iter()
        .filter_map(|(radio, names)| {
            // The survey belongs to the radio, so any of its interfaces gives it.
            let ifname = names.iter().find(|n| frequency(b, n).is_some())?;
            let mhz = frequency(b, ifname)?;
            if frequency(a, ifname) != Some(mhz) {
                return None;
            }
            let (from, to) = (survey_row(a, ifname, mhz)?, survey_row(b, ifname, mhz)?);
            let active = increase(from, to, "active_time")?;
            let busy = increase(from, to, "busy_time")?;
            let tx = increase(from, to, "tx_time")?;
            let tx_total = to.get("tx_time")?.as_u64()?;
            // More than the clock allows, or parts above the whole: the counters are not usable.
            let limit = interval.ms.saturating_add(JITTER_S * 1000);
            if active == 0 || active > limit || busy > active || tx > active {
                return None;
            }
            Some(Airtime {
                band: radio.operating.band,
                width: radio.operating.width,
                frequency: mhz,
                at_ms: interval.to.at_ms,
                active,
                busy,
                tx,
                tx_total,
                own_rx: own_rx(interval, &names),
                radio: radio.name,
            })
        })
        .collect()
}

/// Airtime in ms of frames from the clients of these interfaces. A client that left before
/// the second snapshot is not in it, so this is a lower bound.
fn own_rx(interval: &Interval, names: &[IfName]) -> Option<u64> {
    let read = |device, ifname: &IfName| {
        reply(device, &Source::HostapdClients(ifname.clone()))
            .ok()
            .and_then(|v: &Value| v.get("clients")?.as_object())
    };
    let (mut total_us, mut packets) = (0u64, 0u64);
    for ifname in names {
        let after = read(interval.to.device, ifname)?;
        let before = read(interval.from.device, ifname)?;
        for (mac, to) in after {
            let counter = |v: &Value, group: &str| v.get(group)?.get("rx")?.as_u64();
            let (time, count) = (counter(to, "airtime")?, counter(to, "packets")?);
            // After a new association the counters start at zero.
            let old = before
                .get(mac)
                .and_then(|v| Some((counter(v, "airtime")?, counter(v, "packets")?)))
                .filter(|(t, c)| *t <= time && *c <= count)
                .unwrap_or((0, 0));
            total_us = total_us.saturating_add(time - old.0);
            packets = packets.saturating_add(count - old.1);
        }
    }
    // Packets without airtime: the driver does not count it.
    (total_us > 0 || packets == 0).then_some(total_us / 1000)
}

/// The text of a file that was read.
fn file(device: &DeviceSnapshot, file: ProcFile) -> Option<&str> {
    reply(device, &Source::File(file))
        .ok()?
        .get("data")?
        .as_str()
}

/// Total and idle CPU time from `/proc/stat`.
fn cpu_times(device: &DeviceSnapshot) -> Option<(u64, u64)> {
    let line = file(device, ProcFile::Stat)?
        .lines()
        .find_map(|l| l.strip_prefix("cpu "))?;
    let fields: Vec<u64> = line
        .split_whitespace()
        .map(str::parse)
        .collect::<Result<_, _>>()
        .ok()?;
    // user nice system idle iowait irq softirq steal. Guest time is already in user.
    let counted = fields.get(..8)?;
    let total = counted
        .iter()
        .try_fold(0u64, |sum, n| sum.checked_add(*n))?;
    Some((total, fields.get(3)?.checked_add(*fields.get(4)?)?))
}

/// Mean CPU load over the interval, in percent.
#[must_use]
pub fn cpu_percent(interval: &Interval) -> Option<f64> {
    if interval.rebooted {
        return None;
    }
    let (from, to) = (
        cpu_times(interval.from.device)?,
        cpu_times(interval.to.device)?,
    );
    let total = to.0.checked_sub(from.0)?;
    percent(total.checked_sub(to.1.checked_sub(from.1)?)?, total)
}

/// One temperature sensor.
#[derive(Debug, Clone, PartialEq)]
pub struct Temperature {
    /// Path of the sensor and the name that the driver gives, such as `cpu-thermal`.
    pub sensor: String,
    /// The sensor of a radio chip, which runs hotter than a processor.
    pub radio: bool,
    pub celsius: f64,
}

#[must_use]
pub fn temperatures(device: &DeviceSnapshot) -> Vec<Temperature> {
    let mut out = Vec::new();
    for i in SensorIndex::ALL {
        for (value, label) in [
            (ProcFile::ThermalTemp(i), ProcFile::ThermalType(i)),
            (ProcFile::HwmonTemp(i), ProcFile::HwmonName(i)),
        ] {
            let Some(milli) = file(device, value).and_then(|t| t.trim().parse::<i32>().ok()) else {
                continue;
            };
            let name = file(device, label).unwrap_or("unknown").trim().to_string();
            // A sensor that is off gives zero, or a value that no chip survives.
            if !(1_000..=150_000).contains(&milli) {
                continue;
            }
            out.push(Temperature {
                radio: ["ath", "mt7", "phy", "wifi", "wlan"]
                    .iter()
                    .any(|p| name.starts_with(p)),
                sensor: format!("{} ({name})", value.path()),
                celsius: f64::from(milli) / 1000.0,
            });
        }
    }
    out
}

/// What happened on one wired port in one interval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortDelta {
    pub port: String,
    pub at_ms: u64,
    /// CRC, receive and transmit errors. `None` when not reported, or when a counter went down.
    pub errors: Option<u64>,
    /// Received and sent. `None` as for `errors`.
    pub packets: Option<u64>,
    /// `None` as for `errors`.
    pub received: Option<u64>,
    /// Times that the receive buffer was full. `None` as for `errors`.
    pub overflows: Option<u64>,
    /// Link changes, down and up counted separately. `None` when not collected.
    pub carrier_changes: Option<u64>,
}

/// Wired ports: the entries of `network.device.status` that list link modes. A VLAN interface
/// such as `eth0.2` repeats the link of its port, so it is left out.
#[must_use]
pub fn wired_ports(device: &DeviceSnapshot) -> BTreeMap<&str, &Value> {
    reply(device, &Source::DeviceStatus)
        .ok()
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter(|(name, body)| {
            !name.contains('.')
                && body
                    .get("link-supported")
                    .and_then(Value::as_array)
                    .is_some_and(|modes| !modes.is_empty())
        })
        .map(|(name, body)| (name.as_str(), body))
        .collect()
}

/// Ports that connect the processor to the switch chip inside the device. netifd does not mark
/// them: the device has DSA switch ports, and no bridge and no interface uses this port.
pub(crate) fn internal_ports(device: &DeviceSnapshot) -> BTreeSet<&str> {
    let kind = |body: &Value| body.get("devtype").and_then(Value::as_str) == Some("dsa");
    let ports = wired_ports(device);
    let (Ok(all), Ok(dump)) = (
        reply(device, &Source::DeviceStatus),
        reply(device, &Source::InterfaceDump),
    ) else {
        return BTreeSet::new();
    };
    if !ports.values().any(|body| kind(body)) {
        return BTreeSet::new();
    }
    let members = all.as_object().into_iter().flatten().filter_map(|(_, b)| {
        let list = b.get("bridge-members")?.as_array()?;
        Some(list.iter().filter_map(Value::as_str))
    });
    let interfaces = dump.get("interface").and_then(Value::as_array);
    let devices = interfaces.into_iter().flatten().flat_map(|i| {
        ["device", "l3_device"]
            .into_iter()
            .filter_map(|key| i.get(key)?.as_str())
    });
    // `eth1.2` uses `eth1`.
    let used: BTreeSet<&str> = members
        .flatten()
        .chain(devices)
        .chain(
            all.as_object()
                .into_iter()
                .flatten()
                .map(|(name, _)| name.as_str())
                .filter(|n| n.contains('.')),
        )
        .map(|name| name.split('.').next().unwrap_or(name))
        .collect();
    ports
        .into_iter()
        .filter(|(name, body)| !kind(body) && !used.contains(name))
        .map(|(name, _)| name)
        .collect()
}

#[must_use]
pub fn port_deltas(interval: &Interval) -> Vec<PortDelta> {
    if interval.rebooted {
        return Vec::new();
    }
    let (before, after) = (
        wired_ports(interval.from.device),
        wired_ports(interval.to.device),
    );
    let changes = |device, port: &str| -> Option<u64> {
        let known = NetPort::ALL.into_iter().find(|p| p.as_str() == port)?;
        file(device, ProcFile::CarrierChanges(known))?
            .trim()
            .parse()
            .ok()
    };
    let names: BTreeSet<&str> = after.keys().copied().collect();
    names
        .into_iter()
        .map(|port| {
            let one = |name: &str| -> Option<u64> {
                let from = before.get(port)?.get("statistics")?;
                increase(from, after.get(port)?.get("statistics")?, name)
            };
            let both = |rx: &str, tx: &str| one(rx)?.checked_add(one(tx)?);
            PortDelta {
                port: port.to_string(),
                at_ms: interval.to.at_ms,
                // `rx_errors` already includes `rx_crc_errors`.
                errors: both("rx_errors", "tx_errors"),
                packets: both("rx_packets", "tx_packets"),
                received: one("rx_packets"),
                // Each driver uses another one of these, or two for the same event. They are not
                // in `rx_errors`.
                overflows: ["rx_fifo_errors", "rx_missed_errors", "rx_over_errors"]
                    .into_iter()
                    .filter_map(one)
                    .max(),
                carrier_changes: changes(interval.to.device, port)
                    .zip(changes(interval.from.device, port))
                    .and_then(|(to, from)| to.checked_sub(from)),
            }
        })
        .collect()
}
