//! Which clients are expected to move, so that their roams are no problem.
//!
//! A MAC address cannot say this. Its prefix names the vendor and not the kind of device, and
//! phones, tablets and watches use private addresses, which have no vendor. hostapd keeps a
//! signature of what a client sent when it connected. It shows an Apple device, and an Apple Watch.
//! A phone, a tablet and a laptop look alike there, so for them the signal must show the movement.
//! A television or a speaker in its place never does.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde_json::{Map, Value};

use crate::metrics::{Metric, Stat};
use crate::record::Snapshot;
use crate::series::{Shot, Track, client_points, shot, signatures};
use crate::store::Wanted;
use crate::types::Mac;

/// The signal of a client that stays in its place changes by less than this between p10 and p90.
/// Assumed: 1 to 4 dB for such clients, and 12 to 43 dB for those that moved.
const MOVES_DB: f64 = 15.0;
const SIGNAL_READS: usize = 12;
const HOSTAPD: &str = "hostapd.get_clients:";
const ASSOC: &str = "iwinfo.assoclist:";
/// The vendor element that Apple devices send.
const APPLE: &str = "221(0017f2,";

/// What the owner says in the config. It is stronger than what the data shows.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Owner {
    pub moving: BTreeSet<Mac>,
    pub settled: BTreeSet<Mac>,
}

/// Why a client is expected to move.
#[derive(Debug, Clone, PartialEq)]
pub enum Why {
    Listed,
    Watch,
    /// An Apple device whose signal changed by `db` at `radio`.
    Apple {
        radio: String,
        db: f64,
    },
}

impl fmt::Display for Why {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Listed => f.write_str("moving_clients in the config has it"),
            Self::Watch => f.write_str("its Wi-Fi signature is that of an Apple Watch"),
            Self::Apple { radio, db } => write!(
                f,
                "an Apple device, and its signal at {radio} changed by {db:.0} dB (p10 to p90)"
            ),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Apple,
    Watch,
}

/// `wifi4|probe:...|assoc:...`. Other Apple devices with one antenna and no 802.11ac, such as a
/// small speaker, look like a watch. They have no private address (Assumed).
fn kind(mac: &Mac, signature: &str) -> Option<Kind> {
    let (_, assoc) = signature.split_once("|assoc:")?;
    if !assoc.contains(APPLE) {
        return None;
    }
    let one_stream = assoc.contains(",htmcs:000000ff") && !assoc.contains(",vhtcap:");
    Some(if one_stream && mac.is_private() {
        Kind::Watch
    } else {
        Kind::Apple
    })
}

/// What the snapshots show about each client.
#[derive(Debug, Clone, Default)]
pub struct Seen {
    signals: BTreeMap<(Mac, String), Vec<f64>>,
    kinds: BTreeMap<Mac, Kind>,
    /// `None` is all clients.
    only: Option<BTreeSet<Mac>>,
}

/// What `Seen` needs of a snapshot for some clients. On a large site this is a small part of it.
pub struct Part<'a>(pub &'a BTreeSet<Mac>);

impl Wanted for Part<'_> {
    type Context = ();

    fn context(&self, _: &Map<String, Value>) {}

    fn reply(&self, source: &str) -> bool {
        Metric::DeviceShortVisits.uses(source)
    }

    fn has_fields(&self, source: &str) -> bool {
        source.starts_with(HOSTAPD) || source.starts_with(ASSOC)
    }

    fn field(&self, source: &str, path: &[String], _: Option<&()>) -> bool {
        let Some(name) = path.last() else {
            return true;
        };
        match path.len() {
            2 if source.starts_with(HOSTAPD) => Mac::parse(name).is_ok_and(|m| self.0.contains(&m)),
            3 if source.starts_with(HOSTAPD) => name == "signature",
            2 if source.starts_with(ASSOC) => ["mac", "signal", "signal_avg"].contains(&&**name),
            _ => true,
        }
    }
}

impl Seen {
    #[must_use]
    pub fn only(clients: &BTreeSet<Mac>) -> Self {
        Self {
            only: Some(clients.clone()),
            ..Self::default()
        }
    }

    fn wants(&self, mac: &Mac) -> bool {
        self.only.as_ref().is_none_or(|only| only.contains(mac))
    }

    pub fn add_snapshot(&mut self, snapshot: &Snapshot) {
        for device in &snapshot.devices {
            if let Some(shot) = shot(device, snapshot.taken_ms) {
                self.add(&device.name, &shot);
            }
        }
    }

    /// Adds what `other` has.
    pub fn join(&mut self, other: Self) {
        for (key, list) in other.signals {
            self.signals.entry(key).or_default().extend(list);
        }
        for (mac, kind) in other.kinds {
            self.learn(mac, kind);
        }
    }

    fn learn(&mut self, mac: Mac, kind: Kind) {
        let known = self.kinds.entry(mac).or_insert(kind);
        *known = kind.max(*known);
    }

    pub fn add(&mut self, device: &str, shot: &Shot) {
        for point in client_points(shot) {
            if !self.wants(&point.mac) {
                continue;
            }
            let signal = point.signal_dbm.and_then(|s| i32::try_from(s).ok());
            if let Some(signal) = signal {
                let radio = format!("{device} {}", point.radio);
                let list = self.signals.entry((point.mac, radio)).or_default();
                list.push(f64::from(signal));
            }
        }
        for (mac, signature) in signatures(shot.device) {
            if let Some(kind) = kind(&mac, signature).filter(|_| self.wants(&mac)) {
                self.learn(mac, kind);
            }
        }
    }

    pub(crate) fn add_tracks(&mut self, tracks: &[Track]) {
        for track in tracks {
            for shot in &track.shots {
                self.add(track.name, shot);
            }
        }
    }

    /// The clients whose signal on one radio changed much, with that radio and the change in dB.
    pub(crate) fn moved(&self) -> BTreeMap<Mac, (String, f64)> {
        let mut out: BTreeMap<Mac, (String, f64)> = BTreeMap::new();
        for ((mac, radio), list) in &self.signals {
            let stat = |stat: Stat| stat.of(list.iter().copied());
            let (Some(low), Some(high)) = (stat(Stat::P10), stat(Stat::P90)) else {
                continue;
            };
            let db = high - low;
            let more = out.get(mac).is_none_or(|(_, most)| db > *most);
            if list.len() >= SIGNAL_READS && db >= MOVES_DB && more {
                out.insert(mac.clone(), (radio.clone(), db));
            }
        }
        out
    }

    /// The clients that are expected to move.
    #[must_use]
    pub fn moving(&self, owner: &Owner) -> BTreeMap<Mac, Why> {
        let moved = self.moved();
        let mut out: BTreeMap<Mac, Why> = BTreeMap::new();
        for (mac, kind) in &self.kinds {
            let why = match (kind, moved.get(mac)) {
                (Kind::Watch, _) => Why::Watch,
                (Kind::Apple, Some((radio, db))) => Why::Apple {
                    radio: radio.clone(),
                    db: *db,
                },
                (Kind::Apple, None) => continue,
            };
            if !owner.settled.contains(mac) {
                out.insert(mac.clone(), why);
            }
        }
        let listed = owner.moving.iter().map(|mac| (mac.clone(), Why::Listed));
        out.extend(listed);
        out
    }
}
