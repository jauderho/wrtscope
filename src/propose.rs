//! Proposals: what one change would be, and why. No I/O and no clock.
//!
//! A proposal needs a measured problem, a limit that the owner set, and a scan that shows a
//! better place. Everything else is a reason for no proposal.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::action::{Channel, RadioName, channel_of};
use crate::ledger::Baseline;
use crate::metrics::Point;
use crate::neighbors::{
    HEARD_DBM, Hearing, hearing, meets, neighbor, own_bssids, scan, transmitters,
};
use crate::radio::{Band, Radio, radios, reply};
use crate::record::{DeviceSnapshot, Snapshot};
use crate::registry::{Source, UciPackage};
use crate::series::{Track, airtime, client_points, tracks};
use crate::types::{IfName, Mac, utc};
use crate::uci::{self, Section};

pub use crate::neighbors::MAX_SCAN_AGE_MS;

/// Fewer intervals on the present channel are not enough evidence. Three hours at one each 15
/// minutes.
pub const MIN_INTERVALS: usize = 12;
/// How long the effect is measured.
pub const GRADE_HOURS: u64 = 24;

/// First channel of each block outside the radar range, by width. With 160 MHz or more, every
/// block at 5 GHz needs radar checks.
fn candidates(band: Band, width: u64) -> &'static [u16] {
    match (band, width) {
        (Band::G2, 20) => &[1, 6, 11],
        (Band::G5, 20) => &[36, 40, 44, 48, 149, 153, 157, 161, 165],
        (Band::G5, 40) => &[36, 44, 149, 157],
        (Band::G5, 80) => &[36, 149],
        _ => &[],
    }
}

/// Channels that `channel` occupies with `width`, first and last. They are 4 apart.
fn block(channel: u16, width: u64) -> Option<(u16, u16)> {
    let count = u16::try_from(width / 20).ok().filter(|n| *n > 0)?;
    let base = if channel < 149 { 36 } else { 149 };
    let first = channel - channel.checked_sub(base)? % (4 * count);
    Some((first, first + 4 * (count - 1)))
}

pub(crate) fn span(band: Band, channel: u16, width: u64) -> Option<(u64, u64)> {
    if band == Band::G2 {
        let center = 2407 + 5 * u64::from(channel);
        return Some((center - 10, center + 10));
    }
    let (first, last) = block(channel, width)?;
    Some((
        5000 + 5 * u64::from(first) - 10,
        5000 + 5 * u64::from(last) + 10,
    ))
}

/// Low and high edge in MHz.
type Span = (u64, u64);

/// A hash of `uci.wireless` with the secrets already replaced. Any edit changes it.
#[must_use]
pub fn config_hash(sections: &[Section]) -> String {
    let all: Vec<Value> = sections
        .iter()
        .map(|s| json!([s.kind, s.key, s.options]))
        .collect();
    hex(json!(all).to_string().as_bytes())
}

/// The hash after the channel of `radio` is set to `channel`, and nothing else is changed.
#[must_use]
pub fn config_hash_with(sections: &[Section], radio: &RadioName, channel: Channel) -> String {
    let mut all = sections.to_vec();
    for section in &mut all {
        if section.kind == "wifi-device" && section.key == radio.as_str() {
            let value = json!(channel.to_string());
            section.options.insert("channel".to_string(), value);
        }
    }
    config_hash(&all)
}

fn hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest[..6].iter().map(|b| format!("{b:02x}")).collect()
}

/// One change of one option on one device.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Proposal {
    /// A hash of the device, the change and the config that it is based on. So an approval
    /// is void when someone edits the config.
    pub id: String,
    pub device: String,
    pub mac: Mac,
    pub radio: RadioName,
    pub from: Channel,
    pub to: Channel,
    /// `config_hash` before the change.
    pub config: String,
    pub evidence: Vec<String>,
    /// Clients that lose their connection for some seconds.
    pub clients: Vec<Mac>,
    /// The median of `airtime.not_self` must fall below this in `GRADE_HOURS`.
    pub below: f64,
    pub baseline: Baseline,
    /// Our other radios on the band, and the median that they must stay below.
    pub guards: Vec<(String, f64)>,
}

impl Proposal {
    /// `package.section.option`, as `diff` shows it.
    #[must_use]
    pub fn address(&self) -> String {
        address(&self.radio)
    }

    #[must_use]
    pub fn subject(&self) -> String {
        format!("{}/{}", self.device, self.radio.as_str())
    }
}

#[must_use]
pub fn address(radio: &RadioName) -> String {
    format!("wireless.{}.channel", radio.as_str())
}

fn id(mac: &Mac, radio: &RadioName, from: Channel, to: Channel, config: &str) -> String {
    let text = json!([mac.as_str(), radio.as_str(), from, to, config]).to_string();
    format!("c-{}", hex(text.as_bytes()))
}

/// Why a radio has no proposal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Skipped {
    pub subject: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Outcome {
    pub proposals: Vec<Proposal>,
    pub skipped: Vec<Skipped>,
}

/// Airtime of others on the channel that the radio uses now.
struct Measured {
    points: Vec<Point>,
    upper_bound: bool,
}

fn measured(track: &Track, radio: &Radio) -> Measured {
    let on_channel = |mhz: u64| {
        let spans = &radio.operating.spans;
        spans.iter().any(|(low, high)| (*low..*high).contains(&mhz))
    };
    let mut out = Measured {
        points: Vec::new(),
        upper_bound: false,
    };
    for interval in track.intervals() {
        for air in airtime(&interval) {
            if air.radio != radio.name
                || air.width != radio.operating.width
                || !on_channel(air.frequency)
            {
                continue;
            }
            if let Some(value) = air.not_self_percent() {
                out.upper_bound |= air.own_rx.is_none();
                out.points.push(Point {
                    from_ms: interval.from.at_ms,
                    at_ms: interval.to.at_ms,
                    value,
                });
            }
        }
    }
    out
}

/// Channels that the driver and the country permit without conditions.
fn permitted(device: &DeviceSnapshot, name: &IfName) -> Option<Vec<u64>> {
    let body = reply(device, &Source::IwinfoFreqlist(name.clone())).ok()?;
    let rows = body.get("results")?.as_array()?;
    Some(
        rows.iter()
            .filter(|row| row.get("restricted").and_then(Value::as_bool) == Some(false))
            .filter_map(|row| row.get("mhz")?.as_u64())
            .collect(),
    )
}

/// A frequency range of another radio of ours.
struct Own {
    subject: String,
    span: Span,
    /// It is on another device, and neither of the two radios hears the other.
    apart: bool,
}

/// Our other radios on air. `Err` when the frequencies of one are not known.
fn own_radios(input: &Input, device: &DeviceSnapshot, radio: &Radio) -> Result<Vec<Own>, String> {
    let mut out = Vec::new();
    for (name, radios) in &input.all {
        let radios = radios.as_ref().map_err(|why| format!("{name}: {why}"))?;
        for other in radios.iter().filter(|r| !r.disabled) {
            if *name == device.name && other.name == radio.name {
                continue;
            }
            let subject = format!("{name}/{}", other.name);
            if other.operating.band.is_none() || other.operating.spans.is_empty() {
                return Err(format!("the frequencies of {subject} are not known"));
            }
            if other.operating.band != radio.operating.band {
                continue;
            }
            let apart = input
                .newest
                .devices
                .iter()
                .find(|d| d.name == *name)
                .is_some_and(|d| {
                    hearing(input.snapshots, (device, radio), (d, other)) == Hearing::Apart
                });
            out.extend(other.operating.spans.iter().map(|span| Own {
                subject: subject.clone(),
                span: *span,
                apart,
            }));
        }
    }
    Ok(out)
}

/// What a range of frequencies has on it.
struct Load {
    /// Our radios that can be in range.
    ours: usize,
    /// Our radios that are out of range, by name.
    apart: BTreeSet<String>,
    /// Transmitters of others.
    others: usize,
    strongest: Option<i64>,
}

struct Input<'a> {
    snapshots: &'a [Snapshot],
    newest: &'a Snapshot,
    all: BTreeMap<String, Result<Vec<Radio>, String>>,
    tracks: Vec<Track<'a>>,
    /// BSSIDs of our own interfaces.
    own: HashSet<Mac>,
    limit: f64,
}

fn one(input: &Input, device: &DeviceSnapshot, radio: &Radio) -> Result<Proposal, String> {
    let say = |text: &str| Err(text.to_string());
    if radio.follows_another() {
        return say("a client or mesh interface sets the channel of this radio");
    }
    if !radio.on_air() {
        return say("the radio is not known to be on air");
    }
    let now = &radio.operating;
    let (Some(band), Some(width), [used]) = (now.band, now.width, now.spans.as_slice()) else {
        return say("the band, the width or the frequencies are not known");
    };
    let mac = device
        .id
        .clone()
        .ok_or("the MAC address of the device is not known")?;
    let name = RadioName::parse(&radio.name).ok_or("the name of the radio is not usual")?;
    let sections = reply(device, &Source::Uci(UciPackage::Wireless))
        .ok()
        .and_then(uci::sections)
        .ok_or("uci.wireless is not known")?;
    let from = channel_of(&sections, &name).ok_or("the channel option is not set")?;
    let configured = radio.option("htmode").and_then(|m| crate::radio::width(&m));
    if configured != Some(width) {
        return say("the width in the config is not the width on air");
    }

    let track = input
        .tracks
        .iter()
        .find(|t| t.name == device.name)
        .ok_or("no measurement is recorded")?;
    let air = measured(track, radio);
    let baseline = Baseline::of(&air.points)
        .filter(|b| b.samples >= MIN_INTERVALS)
        .ok_or_else(|| {
            format!(
                "{} intervals on this channel are recorded, {MIN_INTERVALS} are needed",
                air.points.len()
            )
        })?;
    if baseline.median < input.limit {
        return Err(format!(
            "no measured problem: others use {:.1}% of the airtime, the limit is {:.1}%",
            baseline.median, input.limit
        ));
    }
    if air.upper_bound {
        return say("the airtime of others is only an upper bound, so it can be our own traffic");
    }

    let names: Vec<IfName> = radio
        .ifaces
        .iter()
        .filter_map(|i| i.ifname.clone())
        .collect();
    let (scanned_ms, rows) = scan(input.snapshots, device, &names)
        .filter(|(at, _)| input.newest.taken_ms.saturating_sub(*at) <= MAX_SCAN_AGE_MS)
        .ok_or("no scan of the last 24 hours at this place is recorded: ask the owner, then run `wrtscope collect --neighbors`")?;
    let mut heard = transmitters(
        rows.iter()
            .filter_map(neighbor)
            .filter(|(mac, _)| !input.own.contains(mac)),
    );
    heard.retain(|t| t.signal >= HEARD_DBM);
    if rows.iter().filter_map(neighbor).count() != rows.len() {
        return say("a row of the scan cannot be read");
    }
    // Our own network is always in the air. An empty scan by a busy radio is a failed scan.
    if heard.is_empty() {
        return say(
            "the scan shows no other network, so another channel is not known to be better",
        );
    }
    let permitted = names
        .iter()
        .find_map(|n| permitted(device, n))
        .ok_or("the list of permitted channels is not known")?;
    let own = own_radios(input, device, radio)?;

    let load = |place: (u64, u64)| {
        let (apart, near): (Vec<&Own>, Vec<&Own>) = own
            .iter()
            .filter(|o| meets(o.span, place))
            .partition(|o| o.apart);
        let others: Vec<i64> = heard
            .iter()
            .filter(|t| meets(t.span, place))
            .map(|t| t.signal)
            .collect();
        Load {
            ours: near.len(),
            apart: apart.into_iter().map(|o| o.subject.clone()).collect(),
            others: others.len(),
            strongest: others.into_iter().max(),
        }
    };
    let present = load(*used);
    let best = candidates(band, width)
        .iter()
        .filter_map(|channel| Some((*channel, span(band, *channel, width)?)))
        .filter(|(_, place)| !meets(*place, *used))
        .filter(|(_, place)| {
            // Each 20 MHz part must be permitted.
            let mut parts = (place.0 + 10..place.1).step_by(20);
            parts.all(|mhz| permitted.contains(&mhz))
        })
        .map(|(channel, place)| (channel, load(place)))
        .filter(|(_, l)| l.ours == 0 && l.others < present.ours + present.others)
        // A channel with none of our radios comes first.
        .min_by_key(|(channel, l)| {
            let level = l.strongest.unwrap_or(i64::MIN);
            (!l.apart.is_empty(), l.others, level, *channel)
        });
    let Some((channel, found)) = best else {
        return say(
            "no permitted channel without radar checks has fewer transmitters and none of ours \
             that can be in range",
        );
    };

    let to = Channel::Fixed(channel);
    let loud = |level: Option<i64>| {
        level.map_or_else(String::new, |l| format!(", the strongest at {l} dBm"))
    };
    let evidence = vec![
        format!(
            "others use {:.1}% of the airtime (median of {} intervals, p10 {:.1}%, p90 {:.1}%), \
             your limit is {:.1}%",
            baseline.median, baseline.samples, baseline.p10, baseline.p90, input.limit
        ),
        format!(
            "on the present channel: {} transmitters of others{} and {} of our radios",
            present.others,
            loud(present.strongest),
            present.ours
        ),
        format!(
            "on channel {channel}: {} transmitters of others{} and {}",
            found.others,
            loud(found.strongest),
            if found.apart.is_empty() {
                "none of our radios".to_string()
            } else {
                format!(
                    "none of our radios that can be in range; the channel is also used by our AP \
                     {}, out of range: the two do not hear each other",
                    Vec::from_iter(found.apart).join(", ")
                )
            }
        ),
        format!(
            "scan of {}, networks at {HEARD_DBM} dBm or more, as this AP hears them",
            utc(scanned_ms)
        ),
    ];
    let clients = track
        .shots
        .last()
        .map(client_points)
        .unwrap_or_default()
        .into_iter()
        .filter(|c| c.radio == radio.name)
        .map(|c| c.mac)
        .collect();
    let mut guards = Vec::new();
    for other in &input.tracks {
        let Some(Ok(radios)) = input.all.get(other.name) else {
            continue;
        };
        for r in radios.iter().filter(|r| r.operating.band == Some(band)) {
            let same = other.name == device.name && r.name == radio.name;
            let found = measured(other, r);
            if let Some(b) = Baseline::of(&found.points).filter(|_| !same && !found.upper_bound) {
                guards.push((
                    format!("{}/{}", other.name, r.name),
                    // Worse than all but its worst hours now.
                    (b.p90 + GUARD_POINTS).max(input.limit),
                ));
            }
        }
    }
    let config = config_hash(&sections);
    Ok(Proposal {
        id: id(&mac, &name, from, to, &config),
        device: device.name.clone(),
        mac,
        radio: name,
        from,
        to,
        config,
        evidence,
        clients,
        // Better than nine of ten intervals before, and no longer a problem.
        below: baseline.p10.min(input.limit).max(MIN_BOUND),
        baseline,
        guards,
    })
}

/// Below this no share of airtime can be expected.
const MIN_BOUND: f64 = 1.0;
/// Points above the p90 of a neighbor radio that count as harm.
const GUARD_POINTS: f64 = 10.0;

/// Judges each radio of the newest snapshot. `snapshots` is oldest first. `limit` is the share
/// of airtime used by others, in percent, that the owner calls a problem.
#[must_use]
pub fn propose(snapshots: &[Snapshot], limit: Option<f64>) -> Outcome {
    let mut out = Outcome::default();
    let skip = |subject: String, reason: String| Skipped { subject, reason };
    let Some(newest) = snapshots.last() else {
        out.skipped
            .push(skip("site".into(), "no snapshot is recorded".into()));
        return out;
    };
    let Some(limit) = limit else {
        out.skipped.push(skip(
            "site".into(),
            "no limit is set. The limits of `check` are not calibrated, so they do not lead to a \
             change. Set airtime_not_self_pct under [improve] in the config"
                .into(),
        ));
        return out;
    };
    // The channel of a device that was not read is not known, and can be the one proposed.
    let missing: BTreeSet<&str> = snapshots
        .iter()
        .filter(|s| newest.taken_ms.saturating_sub(s.taken_ms) <= MAX_SCAN_AGE_MS)
        .flat_map(|s| &s.devices)
        .map(|d| d.name.as_str())
        .filter(|name| !newest.devices.iter().any(|d| d.name == *name))
        .collect();
    if !missing.is_empty() {
        let names = Vec::from_iter(missing).join(", ");
        out.skipped.push(skip(
            "site".into(),
            format!("the newest snapshot does not have {names}: run `wrtscope collect`"),
        ));
        return out;
    }
    let all: BTreeMap<String, _> = newest
        .devices
        .iter()
        .map(|d| (d.name.clone(), radios(d)))
        .collect();
    let own = own_bssids(snapshots);
    let input = Input {
        snapshots,
        newest,
        all,
        tracks: tracks(snapshots),
        own,
        limit,
    };
    for device in &newest.devices {
        match input.all.get(&device.name) {
            Some(Ok(radios)) => {
                for radio in radios.iter().filter(|r| !r.disabled) {
                    match one(&input, device, radio) {
                        Ok(proposal) => out.proposals.push(proposal),
                        Err(reason) => {
                            let subject = format!("{}/{}", device.name, radio.name);
                            out.skipped.push(skip(subject, reason));
                        }
                    }
                }
            }
            Some(Err(why)) => out.skipped.push(skip(device.name.clone(), why.clone())),
            None => {}
        }
    }
    out
}
