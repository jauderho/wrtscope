//! Scan rows: the networks that a radio hears. Shared by `propose` and `check`. No I/O.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use serde_json::Value;

use crate::radio::{Air, Band, Radio, radios, reply};
use crate::record::{DeviceSnapshot, Snapshot};
use crate::registry::Source;
use crate::types::{IfName, Mac};

/// Neighbors move. An older scan is not used.
pub const MAX_SCAN_AGE_MS: u64 = 24 * 3_600_000;

/// From this level an 802.11 radio must wait for a 20 MHz frame (IEEE 802.11, preamble
/// detection). A weaker network does not take airtime from us in this way.
pub(crate) const HEARD_DBM: i64 = -82;

/// The signals of the networks of one transmitter differ by no more than this.
const TRANSMITTER_GAP_DB: i64 = 6;

/// Whether two frequency ranges overlap. Touching edges is not an overlap.
pub(crate) fn meets(a: (u64, u64), b: (u64, u64)) -> bool {
    a.0 < b.1 && b.0 < a.1
}

/// A network that a scan heard.
pub(crate) struct Neighbor {
    /// Primary frequency.
    pub mhz: u64,
    pub span: (u64, u64),
    pub signal: i64,
}

/// `None` when the row has no usable frequency or signal.
pub(crate) fn neighbor(row: &Value) -> Option<(Mac, Neighbor)> {
    let mac = Mac::parse(row.get("bssid")?.as_str()?).ok()?;
    let mhz = row
        .get("mhz")?
        .as_u64()
        .filter(|f| (2400..=7125).contains(f))?;
    let signal = row.get("signal")?.as_i64().filter(|s| *s < 0)?;
    let part = |name: &str| row.get(name);
    let number = |from: Option<&Value>, name: &str| from?.get(name)?.as_u64();
    // `center_freq_1` is a channel number. A wide network is never made narrower.
    let band = Band::of_frequency(mhz).filter(|b| *b != Band::G2);
    let wide = ["eht_operation", "he_operation", "vht_operation"]
        .iter()
        .filter_map(|name| {
            let width = match number(part(name), "channel_width")? {
                80 => 80,
                160 | 8080 => 160,
                320 => 320,
                _ => return None,
            };
            let center = band?.frequency(number(part(name), "center_freq_1")?)?;
            Some((center - width / 2, center + width / 2))
        })
        .max_by_key(|(low, high)| high - low);
    let offset = part("ht_operation")
        .and_then(|ht| ht.get("secondary_channel_offset")?.as_str())
        .unwrap_or_default();
    let narrow = match offset {
        "above" => (mhz - 10, mhz + 30),
        "below" => (mhz - 30, mhz + 10),
        _ => (mhz - 10, mhz + 10),
    };
    let span = wide.map_or(narrow, |w| (w.0.min(narrow.0), w.1.max(narrow.1)));
    Some((mac, Neighbor { mhz, span, signal }))
}

/// One radio of others that sends one or more networks. This is an estimate from the
/// addresses.
pub(crate) struct Transmitter {
    /// The BSSID of its strongest network.
    pub bssid: Mac,
    pub signal: i64,
    pub networks: usize,
    pub span: (u64, u64),
}

/// The networks with the same primary frequency and the same octets 2 to 5 are of one
/// transmitter, unless there is a gap in their signals.
pub(crate) fn transmitters(rows: impl IntoIterator<Item = (Mac, Neighbor)>) -> Vec<Transmitter> {
    let mut groups: BTreeMap<(u64, String), Vec<(Mac, Neighbor)>> = BTreeMap::new();
    for (mac, n) in rows {
        let middle = mac.as_str().chars().skip(3).take(11).collect();
        groups.entry((n.mhz, middle)).or_default().push((mac, n));
    }
    let mut out = Vec::new();
    for mut group in groups.into_values() {
        group.sort_by(|a, b| (b.1.signal, &a.0).cmp(&(a.1.signal, &b.0)));
        let near = |a: &(Mac, Neighbor), b: &(Mac, Neighbor)| {
            a.1.signal.saturating_sub(b.1.signal) <= TRANSMITTER_GAP_DB
        };
        for unit in group.chunk_by(near) {
            let Some((bssid, strongest)) = unit.first() else {
                continue;
            };
            let span = unit.iter().fold(strongest.span, |all, (_, n)| {
                (all.0.min(n.span.0), all.1.max(n.span.1))
            });
            out.push(Transmitter {
                bssid: bssid.clone(),
                signal: strongest.signal,
                networks: unit.iter().map(|(m, _)| m).collect::<BTreeSet<_>>().len(),
                span,
            });
        }
    }
    out
}

/// Whether two snapshots of a device are of the same one.
fn same_device(a: &DeviceSnapshot, b: &DeviceSnapshot) -> bool {
    // Without a MAC address, only the name tells the devices apart.
    a.id == b.id && (a.id.is_some() || a.name == b.name)
}

/// The BSSIDs of the networks of others that our client interfaces use.
fn uplinks(snapshot: &Snapshot, own: &HashSet<Mac>) -> HashSet<Mac> {
    let mut found = HashSet::new();
    for device in &snapshot.devices {
        let names = radios(device)
            .unwrap_or_default()
            .into_iter()
            .flat_map(|r| r.ifaces)
            .filter(|i| i.mode == "sta")
            .filter_map(|i| i.ifname);
        found.extend(names.filter_map(|name| bssid(device, &name)));
    }
    found.retain(|mac| !own.contains(mac) && mac.as_str() != "00:00:00:00:00:00");
    found
}

/// The site has moved since `then`: its uplink over Wi-Fi is another AP of others. With no such
/// uplink in one of the two snapshots, this cannot be seen.
fn moved(snapshots: &[Snapshot], then: &Snapshot) -> bool {
    let Some(newest) = snapshots.last().filter(|s| s.taken_ms != then.taken_ms) else {
        return false;
    };
    let own = own_bssids(snapshots);
    let (before, now) = (uplinks(then, &own), uplinks(newest, &own));
    !before.is_empty() && !now.is_empty() && before.is_disjoint(&now)
}

/// The newest scan by one of the interfaces of a radio, and its time. Not one from before the
/// site moved: the networks there are others.
pub(crate) fn scan<'a>(
    snapshots: &'a [Snapshot],
    device: &DeviceSnapshot,
    names: &[IfName],
) -> Option<(u64, &'a Vec<Value>)> {
    scan_in(snapshots, device, names).map(|(snapshot, rows)| (snapshot.taken_ms, rows))
}

/// As `scan`, with the whole snapshot of the scan.
fn scan_in<'a>(
    snapshots: &'a [Snapshot],
    device: &DeviceSnapshot,
    names: &[IfName],
) -> Option<(&'a Snapshot, &'a Vec<Value>)> {
    let found = snapshots.iter().rev().find_map(|snapshot| {
        let then = snapshot.devices.iter().find(|d| same_device(d, device))?;
        names.iter().find_map(|name| {
            let body = reply(then, &Source::IwinfoScan(name.clone())).ok()?;
            Some((snapshot, body.get("results")?.as_array()?))
        })
    });
    found.filter(|(snapshot, _)| !moved(snapshots, snapshot))
}

/// How well two of our own radios hear each other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Hearing {
    /// The strongest level in either direction.
    Heard(i64),
    /// Each has a scan, and neither hears the other at `HEARD_DBM` or more.
    Apart,
    Unknown,
}

/// The BSSIDs of the AP interfaces that can be on air, and whether all of them are known.
fn ap_bssids(device: &DeviceSnapshot, radio: &Radio) -> (HashSet<Mac>, bool) {
    let found: Vec<Option<Mac>> = radio
        .ifaces
        .iter()
        .filter(|i| i.mode == "ap" && matches!(i.air, Air::On | Air::Unknown(_)))
        .map(|i| i.ifname.as_ref().and_then(|name| bssid(device, name)))
        .collect();
    let complete = !found.is_empty() && found.iter().all(Option::is_some);
    (found.into_iter().flatten().collect(), complete)
}

/// What one radio heard of another.
struct Direction {
    level: Option<i64>,
    /// The scan can show that the other radio is not heard.
    proof: bool,
}

/// `None` when there is no scan that counts.
fn direction(
    snapshots: &[Snapshot],
    (device, radio): (&DeviceSnapshot, &Radio),
    (other_device, other): (&DeviceSnapshot, &Radio),
) -> Option<Direction> {
    let names: Vec<IfName> = radio
        .ifaces
        .iter()
        .filter_map(|i| i.ifname.clone())
        .collect();
    let (then, rows) = scan_in(snapshots, device, &names)?;
    let newest = snapshots.last()?.taken_ms;
    if rows.is_empty() || newest.saturating_sub(then.taken_ms) > MAX_SCAN_AGE_MS {
        return None;
    }
    // The channel of the other radio when the scan was made.
    let before = then
        .devices
        .iter()
        .find(|d| same_device(d, other_device))
        .and_then(|d| radios(d).ok()?.into_iter().find(|r| r.name == other.name))
        .filter(Radio::on_air)
        .and_then(|r| r.operating.channel);
    let now = other.operating.channel?;
    if before.is_some_and(|channel| channel != now) {
        return None;
    }
    let (bssids, complete) = ap_bssids(other_device, other);
    let heard: Vec<(Mac, Neighbor)> = rows.iter().filter_map(neighbor).collect();
    // Some devices have two 5 GHz radios, and each one reaches only a part of the band.
    let reaches = names.iter().any(|name| {
        let list = reply(device, &Source::IwinfoFreqlist(name.clone())).ok();
        list.and_then(|v| v.get("results")?.as_array())
            .into_iter()
            .flatten()
            .filter_map(|row| row.get("mhz")?.as_u64())
            .any(|mhz| {
                let spans = &other.operating.spans;
                spans.iter().any(|(low, high)| (*low..*high).contains(&mhz))
            })
    });
    // A row that cannot be read can be the other radio.
    let proof = complete && reaches && before.is_some() && heard.len() == rows.len();
    let level = heard
        .iter()
        .filter(|(mac, _)| bssids.contains(mac))
        .map(|(_, n)| n.signal)
        .max();
    Some(Direction { level, proof })
}

/// Two radios of one device are never `Apart`.
pub(crate) fn hearing(
    snapshots: &[Snapshot],
    a: (&DeviceSnapshot, &Radio),
    b: (&DeviceSnapshot, &Radio),
) -> Hearing {
    if same_device(a.0, b.0) {
        return Hearing::Unknown;
    }
    let both = [direction(snapshots, a, b), direction(snapshots, b, a)];
    let level = both.iter().flatten().filter_map(|d| d.level).max();
    let proven = both.iter().all(|d| d.as_ref().is_some_and(|d| d.proof));
    match level {
        _ if proven && level.is_none_or(|l| l < HEARD_DBM) => Hearing::Apart,
        Some(level) => Hearing::Heard(level),
        None => Hearing::Unknown,
    }
}

/// The BSSID of one interface, when `iwinfo.info` gives it.
pub(crate) fn bssid(device: &DeviceSnapshot, name: &IfName) -> Option<Mac> {
    let info = reply(device, &Source::IwinfoInfo(name.clone())).ok()?;
    Mac::parse(info.get("bssid")?.as_str()?).ok()
}

/// BSSIDs of our own interfaces. Older snapshots count, because the newest one can have only
/// some of the devices. The BSSID of a client interface is that of the AP it uses.
pub(crate) fn own_bssids(snapshots: &[Snapshot]) -> HashSet<Mac> {
    snapshots
        .iter()
        .flat_map(|s| &s.devices)
        .flat_map(|d| {
            radios(d)
                .unwrap_or_default()
                .into_iter()
                .flat_map(|r| r.ifaces)
                .filter(|i| i.mode != "sta")
                .filter_map(|i| i.ifname)
                .filter_map(|name| bssid(d, &name))
        })
        .collect()
}
