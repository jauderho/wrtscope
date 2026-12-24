//! Scan rows: the networks that a radio hears. Shared by `propose` and `check`. No I/O.

use std::collections::HashSet;

use serde_json::Value;

use crate::radio::{Band, radios, reply};
use crate::record::{DeviceSnapshot, Snapshot};
use crate::registry::Source;
use crate::types::{IfName, Mac};

/// Neighbors move. An older scan is not used.
pub const MAX_SCAN_AGE_MS: u64 = 24 * 3_600_000;

/// Whether two frequency ranges overlap. Touching edges is not an overlap.
pub(crate) fn meets(a: (u64, u64), b: (u64, u64)) -> bool {
    a.0 < b.1 && b.0 < a.1
}

/// A network that a scan heard.
pub(crate) struct Neighbor {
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
    Some((mac, Neighbor { span, signal }))
}

/// The newest scan by one of the interfaces of a radio, and its time.
pub(crate) fn scan<'a>(
    snapshots: &'a [Snapshot],
    device: &DeviceSnapshot,
    names: &[IfName],
) -> Option<(u64, &'a Vec<Value>)> {
    snapshots.iter().rev().find_map(|snapshot| {
        // Without a MAC address, only the name tells the devices apart.
        let then = snapshot
            .devices
            .iter()
            .find(|d| d.id == device.id && (device.id.is_some() || d.name == device.name))?;
        names.iter().find_map(|name| {
            let body = reply(then, &Source::IwinfoScan(name.clone())).ok()?;
            Some((snapshot.taken_ms, body.get("results")?.as_array()?))
        })
    })
}

/// The BSSID of one interface, when `iwinfo.info` gives it.
pub(crate) fn bssid(device: &DeviceSnapshot, name: &IfName) -> Option<Mac> {
    let info = reply(device, &Source::IwinfoInfo(name.clone())).ok()?;
    Mac::parse(info.get("bssid")?.as_str()?).ok()
}

/// BSSIDs of our own interfaces. Older snapshots count, because the newest one can have only
/// some of the devices.
pub(crate) fn own_bssids(snapshots: &[Snapshot]) -> HashSet<Mac> {
    snapshots
        .iter()
        .flat_map(|s| &s.devices)
        .flat_map(|d| {
            radios(d)
                .unwrap_or_default()
                .into_iter()
                .flat_map(|r| r.ifaces)
                .filter_map(|i| i.ifname)
                .filter_map(|name| bssid(d, &name))
        })
        .collect()
}
