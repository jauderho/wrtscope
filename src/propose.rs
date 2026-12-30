//! Proposals: what one change would be, and why. No I/O and no clock.
//!
//! A proposal needs a measured problem, a limit that the owner set, and data that shows a
//! better place. Everything else is a reason for no proposal.
//!
//! The channel comes first, because it costs no speed. Then come the 802.11b rates, which no client
//! may need. Then comes less power, for a client that
//! stays on a weak AP, or a limit that refuses it there. Both are before the width, because a far
//! client can be the cause of retries.
//! A narrower width is judged by the retries of the radio: some drivers count the airtime of
//! others only on the primary 20 MHz, so that number cannot show what a narrower channel gains.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::action::{
    Channel, HtMode, OldRates, Power, RadioName, Refuse, Setting, channel_of, power_of, refuse_of,
    setting_like,
};
use crate::check::{BETTER_DB, BUSY_PERCENT, bssids, one_each, ssids};
use crate::hearing::HearingMap;
use crate::ledger::Baseline;
use crate::metrics::{Metric, Point, Stat, of_interval};
use crate::neighbors::{
    HEARD_DBM, Hearing, Transmitter, hearing, meets, neighbor, own_bssids, scan, transmitters,
};
use crate::radio::{Band, Radio, radios, reply};
use crate::record::{DeviceSnapshot, Snapshot};
use crate::registry::{Source, UciPackage};
use crate::series::{
    Airtime, Interval, Track, airtime, client_counts, client_points, modern_clients, percent,
    thinned, tracks,
};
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

/// The hash after one option of `radio` is set to `value`, and nothing else is changed.
#[must_use]
pub fn config_hash_with(sections: &[Section], radio: &RadioName, value: &Setting) -> String {
    let mut all = sections.to_vec();
    for section in &mut all {
        if section.kind == "wifi-device" && section.key == radio.as_str() {
            let text = value.uci_text();
            if text.is_empty() {
                section.options.remove(value.option());
            } else {
                let name = value.option().to_string();
                section.options.insert(name, json!(text));
            }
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
    pub from: Setting,
    pub to: Setting,
    /// `config_hash` before the change.
    pub config: String,
    pub evidence: Vec<String>,
    /// Clients that lose their connection for some seconds.
    pub clients: Vec<Mac>,
    /// What shows the effect.
    pub metric: Metric,
    /// What `metric` is about: `DEVICE/RADIO`, or the MAC of a client.
    pub graded: String,
    /// The median of `metric` must be within this in `GRADE_HOURS`.
    #[serde(flatten)]
    pub bound: Bound,
    pub baseline: Baseline,
    /// What must not get worse.
    pub guards: Vec<Guard>,
}

/// Where a median must be. In JSON it is `"below": 40.0` or `"above": -72.0`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Bound {
    Below(f64),
    Above(f64),
}

/// The median of `metric` of `subject` must stay within `bound`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Guard {
    pub metric: Metric,
    pub subject: String,
    #[serde(flatten)]
    pub bound: Bound,
}

impl Proposal {
    /// `package.section.option`, as `diff` shows it.
    #[must_use]
    pub fn address(&self) -> String {
        address(&self.radio, &self.to)
    }

    #[must_use]
    pub fn subject(&self) -> String {
        format!("{}/{}", self.device, self.radio.as_str())
    }
}

#[must_use]
pub fn address(radio: &RadioName, setting: &Setting) -> String {
    format!("wireless.{}.{}", radio.as_str(), setting.option())
}

fn id(mac: &Mac, radio: &RadioName, from: Setting, to: Setting, config: &str) -> String {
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

/// The airtime of `radio` in one interval, when it was on the present channel and width.
fn present_air(interval: &Interval, radio: &Radio) -> Option<Airtime> {
    let on_channel = |mhz: u64| {
        let spans = &radio.operating.spans;
        spans.iter().any(|(low, high)| (*low..*high).contains(&mhz))
    };
    airtime(interval).into_iter().find(|air| {
        air.radio == radio.name && air.width == radio.operating.width && on_channel(air.frequency)
    })
}

fn measured(track: &Track, radio: &Radio) -> Measured {
    let mut out = Measured {
        points: Vec::new(),
        upper_bound: false,
    };
    for interval in track.intervals() {
        let Some(air) = present_air(&interval, radio) else {
            continue;
        };
        if let Some(value) = air.not_self_percent() {
            out.upper_bound |= air.own_rx.is_none();
            out.points.push(Point {
                from_ms: interval.from.at_ms,
                at_ms: interval.to.at_ms,
                value,
            });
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
    week: &'a Week,
}

/// What each attempt needs to know about a radio.
struct Basis {
    band: Band,
    width: u64,
    /// The present frequency range.
    used: Span,
    mac: Mac,
    name: RadioName,
    sections: Vec<Section>,
}

fn basis(device: &DeviceSnapshot, radio: &Radio) -> Result<Basis, String> {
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
    Ok(Basis {
        band,
        width,
        used: *used,
        mac,
        name,
        sections,
    })
}

/// The reads of the device, when the radio does what the config says about its width.
fn track_of<'a>(
    input: &'a Input,
    device: &DeviceSnapshot,
    radio: &Radio,
    width: u64,
) -> Result<&'a Track<'a>, String> {
    let configured = radio.option("htmode").and_then(|m| crate::radio::width(&m));
    if configured != Some(width) {
        return Err("the width in the config is not the width on air".to_string());
    }
    input
        .tracks
        .iter()
        .find(|t| t.name == device.name)
        .ok_or_else(|| "no measurement is recorded".to_string())
}

/// The newest scan of the radio.
struct Scan {
    at_ms: u64,
    names: Vec<IfName>,
    /// Transmitters of others that are loud enough to count.
    heard: Vec<Transmitter>,
}

fn scanned(input: &Input, device: &DeviceSnapshot, radio: &Radio) -> Result<Scan, String> {
    let say = |text: &str| Err(text.to_string());
    let names: Vec<IfName> = radio
        .ifaces
        .iter()
        .filter_map(|i| i.ifname.clone())
        .collect();
    let (at_ms, rows) = scan(input.snapshots, device, &names)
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
    Ok(Scan {
        at_ms,
        names,
        heard,
    })
}

fn load(own: &[Own], heard: &[Transmitter], place: Span) -> Load {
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
}

fn loud(level: Option<i64>) -> String {
    level.map_or_else(String::new, |l| format!(", the strongest at {l} dBm"))
}

/// What is on a range of frequencies, for the evidence.
fn on_range(at: &str, found: &Load) -> String {
    format!(
        "{at}: {} transmitters of others{} and {} of our radios",
        found.others,
        loud(found.strongest),
        found.ours
    )
}

fn scan_line(at_ms: u64) -> String {
    format!(
        "scan of {}, networks at {HEARD_DBM} dBm or more, as this AP hears them",
        utc(at_ms)
    )
}

/// Clients of the radio at the newest read.
fn clients_of(track: &Track, radio: &Radio) -> Vec<Mac> {
    track
        .shots
        .last()
        .map(client_points)
        .unwrap_or_default()
        .into_iter()
        .filter(|c| c.radio == radio.name)
        .map(|c| c.mac)
        .collect()
}

fn channel_proposal(
    input: &Input,
    device: &DeviceSnapshot,
    radio: &Radio,
    limit: f64,
) -> Result<Proposal, String> {
    let say = |text: &str| Err(text.to_string());
    let Basis {
        band,
        width,
        used,
        mac,
        name,
        sections,
    } = basis(device, radio)?;
    let from = channel_of(&sections, &name).ok_or("the channel option is not set")?;
    let from = Setting::from(from);
    let track = track_of(input, device, radio, width)?;
    let air = measured(track, radio);
    let baseline = Baseline::of(&air.points)
        .filter(|b| b.samples >= MIN_INTERVALS)
        .ok_or_else(|| {
            format!(
                "{} intervals on this channel are recorded, {MIN_INTERVALS} are needed",
                air.points.len()
            )
        })?;
    if baseline.median < limit {
        return Err(format!(
            "no measured problem: others use {:.1}% of the airtime, the limit is {:.1}%",
            baseline.median, limit
        ));
    }
    if air.upper_bound {
        return say("the airtime of others is only an upper bound, so it can be our own traffic");
    }

    let Scan {
        at_ms,
        names,
        heard,
    } = scanned(input, device, radio)?;
    let permitted = names
        .iter()
        .find_map(|n| permitted(device, n))
        .ok_or("the list of permitted channels is not known")?;
    let own = own_radios(input, device, radio)?;

    let present = load(&own, &heard, used);
    let best = candidates(band, width)
        .iter()
        .filter_map(|channel| Some((*channel, span(band, *channel, width)?)))
        .filter(|(_, place)| !meets(*place, used))
        .filter(|(_, place)| {
            // Each 20 MHz part must be permitted.
            let mut parts = (place.0 + 10..place.1).step_by(20);
            parts.all(|mhz| permitted.contains(&mhz))
        })
        .map(|(channel, place)| (channel, load(&own, &heard, place)))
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

    let to = Setting::from(Channel::Fixed(channel));
    let evidence = vec![
        format!(
            "others use {:.1}% of the airtime (median of {} intervals, p10 {:.1}%, p90 {:.1}%), \
             your limit is {:.1}%",
            baseline.median, baseline.samples, baseline.p10, baseline.p90, limit
        ),
        on_range("on the present channel", &present),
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
        scan_line(at_ms),
    ];
    let mut guards = Vec::new();
    for other in &input.tracks {
        let Some(Ok(radios)) = input.all.get(other.name) else {
            continue;
        };
        for r in radios.iter().filter(|r| r.operating.band == Some(band)) {
            let same = other.name == device.name && r.name == radio.name;
            let found = measured(other, r);
            if let Some(b) = Baseline::of(&found.points).filter(|_| !same && !found.upper_bound) {
                guards.push(Guard {
                    metric: Metric::AirtimeNotSelf,
                    subject: format!("{}/{}", other.name, r.name),
                    // Worse than all but its worst hours now.
                    bound: Bound::Below((b.p90 + GUARD_POINTS).max(limit)),
                });
            }
        }
    }
    let config = config_hash(&sections);
    Ok(Proposal {
        id: id(&mac, &name, from, to, &config),
        device: device.name.clone(),
        graded: format!("{}/{}", device.name, name.as_str()),
        mac,
        radio: name,
        from,
        to,
        config,
        evidence,
        clients: clients_of(track, radio),
        metric: Metric::AirtimeNotSelf,
        // Better than nine of ten intervals before, and no longer a problem.
        bound: Bound::Below(baseline.p10.min(limit).max(MIN_BOUND)),
        baseline,
        guards,
    })
}

/// The retry index of the radio on the present channel, one value for each interval. The second
/// list says how busy the radio would be at half the width in each of them: our own traffic then
/// needs up to twice the time. `None` when the airtime of our clients is not known.
fn retries(track: &Track, radio: &Radio) -> (Vec<Point>, Vec<Option<f64>>) {
    let subject = format!("{}/{}", track.name, radio.name);
    let (mut points, mut need) = (Vec::new(), Vec::new());
    for interval in track.intervals() {
        let Some(air) = present_air(&interval, radio) else {
            continue;
        };
        // The same function as for the grade, so that both are the same number.
        let found = of_interval(Metric::RadioRetry, track.name, &interval);
        let Some(value) = found
            .into_iter()
            .find_map(|(s, v)| v.filter(|_| s == subject))
        else {
            continue;
        };
        points.push(Point {
            from_ms: interval.from.at_ms,
            at_ms: interval.to.at_ms,
            value,
        });
        need.push(air.own_rx.and_then(|rx| {
            let own = percent(air.tx.saturating_add(rx), air.active)?;
            Some(air.busy_percent()? + own)
        }));
    }
    (points, need)
}

fn retry_baseline(points: &[Point]) -> Result<Baseline, String> {
    Baseline::of(points)
        .filter(|b| b.samples >= MIN_INTERVALS)
        .ok_or_else(|| {
            format!(
                "{} intervals on this channel with a retry index are recorded, {MIN_INTERVALS} \
                 are needed",
                points.len()
            )
        })
}

/// The channel of a radio that cannot select another one when it starts again.
fn fixed_channel(radio: &Radio, sections: &[Section], name: &RadioName) -> Result<u16, String> {
    let Some(Channel::Fixed(channel)) = channel_of(sections, name) else {
        let why = "the channel is automatic, so the radio could move at the same time";
        return Err(why.to_string());
    };
    if radio.operating.channel != Some(u64::from(channel)) {
        return Err("the channel in the config is not the channel on air".to_string());
    }
    Ok(channel)
}

/// The signal of one client at this radio, and how other APs heard it in the same reads.
#[derive(Default)]
struct Seen {
    here: Vec<Point>,
    /// It is on this radio in the newest read.
    newest: bool,
    /// By the track of another AP: the signal here and there, in each read where that AP hears
    /// the client `BETTER_DB` or more better.
    better: BTreeMap<usize, Vec<(f64, f64)>>,
}

/// The other AP that hears a sticky client best.
struct Better<'a> {
    difference: f64,
    ap: usize,
    pairs: &'a [(f64, f64)],
}

impl Seen {
    fn median(&self) -> Option<f64> {
        Stat::Median.of(self.here.iter().map(|p| p.value))
    }

    /// `Some` when the client stays weak here while another AP hears it clearly better.
    fn sticky(&self, limit: f64) -> Option<Better<'_>> {
        if !self.newest || self.here.len() < MIN_INTERVALS || self.median()? > limit {
            return None;
        }
        self.better
            .iter()
            .filter(|(_, p)| p.len() >= MIN_INTERVALS && 2 * p.len() >= self.here.len())
            .filter_map(|(ap, pairs)| {
                let difference = Stat::Median.of(pairs.iter().map(|(here, there)| there - here))?;
                Some(Better {
                    difference,
                    ap: *ap,
                    pairs,
                })
            })
            // The first one of the largest.
            .min_by(|a, b| b.difference.total_cmp(&a.difference))
    }
}

fn dbm(signal: i64) -> Option<f64> {
    i32::try_from(signal).ok().map(f64::from)
}

/// The clients of this radio over all reads of the device. `others` are the APs that can take a
/// client: only those on the same band, because 2.4 GHz is always heard better than 5 GHz, so
/// another band proves nothing.
fn seen(
    input: &Input,
    track: &Track,
    radio: &Radio,
    others: &BTreeSet<String>,
) -> Result<BTreeMap<Mac, Seen>, String> {
    let band = radio.operating.band;
    let owners = bssids(&input.tracks, |r| r.operating.band == band);
    let own = input.tracks.iter().position(|t| t.name == track.name);
    let own = own.ok_or("no measurement is recorded")?;
    let mut out: BTreeMap<Mac, Seen> = BTreeMap::new();
    let mut mapped = false;
    for (read, shot) in track.shots.iter().enumerate() {
        let map = HearingMap::of(shot.device).ok();
        mapped |= map.is_some();
        let names = ssids(shot);
        for (mac, point) in one_each(shot) {
            let Some(signal) = point.signal_dbm.filter(|_| point.radio == radio.name) else {
                continue;
            };
            let Some(here) = dbm(signal) else {
                continue;
            };
            let client = out.entry(mac.clone()).or_default();
            client.newest |= read + 1 == track.shots.len();
            client.here.push(Point {
                from_ms: point.at_ms,
                at_ms: point.at_ms,
                value: here,
            });
            let (Some(map), Some(ssid)) = (&map, names.get(&point.ifname)) else {
                continue;
            };
            for (ap, there) in map.elsewhere(ssid, &mac, own, &owners) {
                let known = input
                    .tracks
                    .get(ap)
                    .is_some_and(|t| others.contains(t.name));
                if let Some(level) = dbm(there).filter(|_| known && there >= signal + BETTER_DB) {
                    client.better.entry(ap).or_default().push((here, level));
                }
            }
        }
    }
    if !mapped {
        return Err("needs DAWN or usteer, which show how other APs hear a client".to_string());
    }
    Ok(out)
}

/// The power now, and the one to set: one step less.
fn less_power(
    device: &DeviceSnapshot,
    radio: &Radio,
    sections: &[Section],
    name: &RadioName,
) -> Result<(Power, i64, Power), String> {
    let say = |text: &str| Err(text.to_string());
    let Some(from) = power_of(sections, name) else {
        return say("the txpower in the config is not a number from 0 to 40");
    };
    let Some(air) = radio.operating.txpower_dbm.filter(|dbm| *dbm > 0) else {
        return say("the power on air is not known");
    };
    if let Power::Dbm(set) = from
        && i64::from(set) != air
    {
        return say("the power in the config is not the power on air");
    }
    fixed_channel(radio, sections, name)?;
    let target = air - STEP_DB;
    if target < MIN_DBM {
        return say("the power is already low");
    }
    let Some(to) = Power::parse(&target.to_string()) else {
        return say("the power is above what wrtscope can set");
    };
    let levels = radio
        .ifaces
        .iter()
        .filter_map(|i| i.ifname.clone())
        .find_map(|n| {
            let list = reply(device, &Source::IwinfoTxPower(n)).ok()?;
            list.get("results")?.as_array()
        })
        .ok_or("the list of power levels is not known")?;
    if !levels
        .iter()
        .any(|row| row.get("dbm").and_then(Value::as_i64) == Some(target))
    {
        return Err(format!("the radio has no power level of {target} dBm"));
    }
    Ok((from, air, to))
}

/// Our other APs that are on air on `band`.
fn others_on(
    input: &Input,
    device: &DeviceSnapshot,
    band: Band,
) -> Result<BTreeSet<String>, String> {
    let others: BTreeSet<String> = input
        .all
        .iter()
        .filter(|(other, _)| **other != device.name)
        .filter(|(_, radios)| {
            radios.as_ref().is_ok_and(|all| {
                all.iter()
                    .any(|r| !r.disabled && r.on_air() && r.operating.band == Some(band))
            })
        })
        .map(|(other, _)| other.clone())
        .collect();
    if others.is_empty() {
        return Err("no other AP of ours is on this band".to_string());
    }
    Ok(others)
}

/// The client of a radio that stays weak while another AP hears it best of all such clients.
struct Stuck {
    client: Mac,
    baseline: Baseline,
    /// Its signal is above this when it moved.
    bound: f64,
    evidence: Vec<String>,
}

/// `limit` is what a client must be at or below. `yours` is what the owner wrote in the config.
fn stuck(
    input: &Input,
    device: &DeviceSnapshot,
    clients: &BTreeMap<Mac, Seen>,
    limit: f64,
    yours: f64,
) -> Result<Stuck, String> {
    let (client, seen_here, better) = clients
        .iter()
        .filter_map(|(mac, seen)| Some((mac, seen, seen.sticky(limit)?)))
        // The first MAC of the largest difference.
        .min_by(|a, b| b.2.difference.total_cmp(&a.2.difference))
        .ok_or_else(|| {
            format!(
                "no measured problem: no client is at or below {limit:.1} dBm here while another \
                 AP hears it {BETTER_DB} dB better in {MIN_INTERVALS} reads"
            )
        })?;
    let other = input.tracks.get(better.ap).map(|t| t.name);
    let other = other.ok_or("the other AP is not known")?;
    let baseline = Baseline::of(&seen_here.here).ok_or("the signal of the client is not known")?;
    let bound = yours.max(baseline.p90);
    let there = Stat::Median
        .of(better.pairs.iter().map(|p| p.1))
        .filter(|there| *there > bound)
        .ok_or("the other AP does not hear the client well enough")?;
    let evidence = vec![
        format!(
            "{client} has {:.1} dBm at {} (median of {} reads, p10 {:.1} dBm, p90 {:.1} dBm), your \
             limit is {yours:.1} dBm",
            baseline.median, device.name, baseline.samples, baseline.p10, baseline.p90
        ),
        format!(
            "{other} hears it at {there:.1} dBm on the same band, {:.1} dB better, in {} reads. The \
             map can hold old values",
            better.difference,
            better.pairs.len()
        ),
    ];
    Ok(Stuck {
        client: client.clone(),
        baseline,
        bound,
        evidence,
    })
}

fn own_track<'a>(input: &'a Input, device: &DeviceSnapshot) -> Result<&'a Track<'a>, String> {
    let track = input.tracks.iter().find(|t| t.name == device.name);
    track.ok_or_else(|| "no measurement is recorded".to_string())
}

/// The retries must not grow. They also show harm on a radio whose clients all moved.
fn retry_guard(track: &Track, radio: &Radio) -> Result<Guard, String> {
    let retry = retry_baseline(&retries(track, radio).0)?;
    Ok(Guard {
        metric: Metric::RadioRetry,
        subject: format!("{}/{}", track.name, radio.name),
        bound: Bound::Below(retry.p90 + GUARD_POINTS),
    })
}

fn power_proposal(
    input: &Input,
    device: &DeviceSnapshot,
    radio: &Radio,
    limit: f64,
) -> Result<Proposal, String> {
    let Basis {
        band,
        mac,
        name,
        sections,
        ..
    } = basis(device, radio)?;
    let others = others_on(input, device, band)?;
    let (from, air, to) = less_power(device, radio, &sections, &name)?;
    let track = own_track(input, device)?;
    let clients = seen(input, track, radio, &others)?;
    let Stuck {
        client,
        baseline,
        bound,
        mut evidence,
    } = stuck(input, device, &clients, limit, limit)?;

    let rest: Vec<(&Mac, &Seen, f64)> = clients
        .iter()
        .filter(|(mac, s)| **mac != client && (s.newest || s.here.len() >= SEEN_READS))
        .filter_map(|(mac, s)| Some((mac, s, s.median()?)))
        .collect();
    let step = f64::from(i32::try_from(STEP_DB).unwrap_or(i32::MAX));
    let cut_off = rest
        .iter()
        .filter(|(_, s, level)| s.sticky(limit).is_none() && level - step <= limit)
        .min_by(|a, b| a.2.total_cmp(&b.2));
    if let Some((mac, _, level)) = cut_off {
        return Err(format!(
            "the client {mac} is at {level:.1} dBm and no other AP is known to hear it better, so \
             less power can cut it off"
        ));
    }
    let guard = retry_guard(track, radio)?;

    let option = match from {
        Power::Unset => "not set".to_string(),
        Power::Dbm(_) => format!("set to {from}"),
    };
    let weakest = rest.iter().map(|r| r.2).min_by(f64::total_cmp);
    evidence.extend([
        format!("the radio sends with {air} dBm, and txpower is {option}"),
        weakest.map_or_else(
            || "no other client of this radio".to_string(),
            |level| {
                format!(
                    "{} other clients of this radio, the weakest at {level:.1} dBm",
                    rest.len()
                )
            },
        ),
        "the client selects its AP: less power makes a move more likely, but does not force it"
            .to_string(),
    ]);
    let (from, to) = (Setting::from(from), Setting::from(to));
    let config = config_hash(&sections);
    Ok(Proposal {
        id: id(&mac, &name, from, to, &config),
        device: device.name.clone(),
        graded: client.to_string(),
        mac,
        radio: name,
        from,
        to,
        config,
        evidence,
        clients: clients_of(track, radio),
        metric: Metric::ClientSignal,
        bound: Bound::Above(bound),
        baseline,
        guards: vec![guard],
    })
}

/// One proposal needs this many days, each with half of its reads.
const WEEK_DAYS: u64 = 7;
const DAY_MS: u64 = 86_400_000;
const DAY_READS: usize = 48;
/// A signal changes by this much from one frame to the next.
const SPREAD_DB: i64 = 3;

/// How the clients of a radio were heard at a weak signal.
#[derive(Debug, Default)]
struct Weak {
    /// Weak reads in which no other AP of ours heard the client well.
    alone: usize,
    lowest: i64,
}

/// What a week says about the clients that a radio would refuse. It keeps counts only, so that a
/// week of snapshots does not have to be in memory.
#[derive(Debug, Default)]
pub struct Week {
    limit: Option<i8>,
    /// Time of each read that has the clients of the radio and the hearing map, by device and radio.
    reads: BTreeMap<(Mac, String), BTreeSet<u64>>,
    weak: BTreeMap<(Mac, String), BTreeMap<Mac, Weak>>,
    /// Time of each read that has the clients of the radio.
    listed: BTreeMap<(Mac, String), BTreeSet<u64>>,
    /// Each client, and whether one read proved that it does not need 802.11b rates.
    modern: BTreeMap<(Mac, String), BTreeMap<Mac, bool>>,
}

/// How many of the 7 days before `now_ms` have enough reads.
fn full_days(reads: Option<&BTreeSet<u64>>, now_ms: u64) -> u64 {
    let mut days: BTreeMap<u64, usize> = BTreeMap::new();
    for at in reads.into_iter().flatten() {
        let age = now_ms.saturating_sub(*at) / DAY_MS;
        *days.entry(age).or_default() += 1;
    }
    let full = |day: &u64| days.get(day).is_some_and(|n| *n >= DAY_READS);
    (0..WEEK_DAYS).filter(full).map(|_| 1).sum()
}

impl Week {
    /// How long before the newest snapshot the data must start.
    pub const SPAN_MS: u64 = WEEK_DAYS * DAY_MS;

    #[must_use]
    pub fn new(limit: Option<i8>) -> Self {
        Self {
            limit,
            ..Self::default()
        }
    }

    /// Adds one snapshot. The order does not matter.
    pub fn add(&mut self, snapshot: &Snapshot) {
        for device in &snapshot.devices {
            let Some(id) = &device.id else { continue };
            for (radio, _) in client_counts(device) {
                let listed = self.listed.entry((id.clone(), radio)).or_default();
                listed.insert(snapshot.taken_ms);
            }
            for (radio, mac, modern) in modern_clients(device) {
                let all = self.modern.entry((id.clone(), radio)).or_default();
                *all.entry(mac).or_default() |= modern;
            }
        }
        let Some(limit) = self.limit.map(i64::from) else {
            return;
        };
        let tracks = tracks(std::slice::from_ref(snapshot));
        // A client that another AP hears on any band can connect there.
        let owners = bssids(&tracks, |r| r.on_air() && !r.disabled);
        for (own, track) in tracks.iter().enumerate() {
            for shot in &track.shots {
                let (Some(id), Ok(map)) = (&shot.device.id, HearingMap::of(shot.device)) else {
                    continue;
                };
                for (radio, _) in client_counts(shot.device) {
                    let reads = self.reads.entry((id.clone(), radio)).or_default();
                    reads.insert(snapshot.taken_ms);
                }
                let names = ssids(shot);
                for point in client_points(shot) {
                    let Some(signal) = point.signal_dbm.filter(|s| *s < limit + SPREAD_DB) else {
                        continue;
                    };
                    let elsewhere = names
                        .get(&point.ifname)
                        .map(|ssid| map.elsewhere(ssid, &point.mac, own, &owners))
                        .and_then(|all| all.into_values().max());
                    let key = (id.clone(), point.radio);
                    let weak = self.weak.entry(key).or_default();
                    let weak = weak.entry(point.mac).or_default();
                    weak.lowest = weak.lowest.min(signal);
                    if elsewhere.is_none_or(|there| there < limit + BETTER_DB) {
                        weak.alone += 1;
                    }
                }
            }
        }
    }

    /// `Ok` with a line of evidence when no client of the week before `now_ms` needs 802.11b rates.
    fn no_old_client(&self, mac: &Mac, radio: &str, now_ms: u64) -> Result<String, String> {
        let key = (mac.clone(), radio.to_string());
        let full = full_days(self.listed.get(&key), now_ms);
        if full != WEEK_DAYS {
            return Err(format!(
                "a week of clients is needed, and {full} of the last {WEEK_DAYS} days have \
                 {DAY_READS} reads or more"
            ));
        }
        let clients = self.modern.get(&key);
        if let Some((client, _)) = clients.into_iter().flatten().find(|(_, modern)| !**modern) {
            return Err(format!(
                "the client {client} was here in the last week and never showed a rate above 11 \
                 Mbit/s, so it can need the 802.11b rates"
            ));
        }
        Ok(format!(
            "in the last week, each of the {} clients of this radio used a newer standard than \
             802.11b",
            clients.map_or(0, BTreeMap::len)
        ))
    }

    /// `Ok` with a line of evidence when nobody would be locked out in the week before `now_ms`.
    fn safe(&self, mac: &Mac, radio: &str, now_ms: u64, limit: i8) -> Result<String, String> {
        let key = (mac.clone(), radio.to_string());
        let full = full_days(self.reads.get(&key), now_ms);
        if self.limit != Some(limit) || full != WEEK_DAYS {
            return Err(format!(
                "a week of client signals is needed, and {full} of the last {WEEK_DAYS} days have \
                 {DAY_READS} reads or more"
            ));
        }
        let weak = self.weak.get(&key);
        let locked_out = weak
            .into_iter()
            .flatten()
            .filter(|(_, w)| w.alone >= SEEN_READS)
            // The first MAC of the most reads.
            .min_by_key(|(_, w)| std::cmp::Reverse(w.alone));
        if let Some((client, w)) = locked_out {
            return Err(format!(
                "the client {client} was weak here in {} reads of the last week (lowest {} dBm) \
                 while no other AP was known to hear it well, so the limit can lock it out",
                w.alone, w.lowest
            ));
        }
        Ok(format!(
            "in the last week, {} clients were near or below the limit here, and another AP heard \
             each of them well in all but at most {} reads",
            weak.map_or(0, BTreeMap::len),
            SEEN_READS - 1
        ))
    }
}

/// The radio permits 802.11b rates only because of `legacy_rates`. With another option that selects
/// rates, the effect of a change is not clear.
fn old_rates(sections: &[Section], radio: &Radio, name: &RadioName) -> Result<(), String> {
    let now = Setting::from(OldRates::Off);
    if setting_like(sections, name, &now) != Some(OldRates::On.into()) {
        return Err("legacy_rates is not 1, so there is nothing to turn off".to_string());
    }
    let dense = radio.option("cell_density");
    if dense.is_some_and(|d| !["0", "1"].contains(&d.as_str())) {
        return Err("cell_density also selects the rates".to_string());
    }
    let mut others = [
        "require_mode",
        "supported_rates",
        "basic_rate",
        "hostapd_options",
    ]
    .iter();
    match others.find(|o| radio.uci.as_ref().is_some_and(|all| all.contains_key(**o))) {
        Some(option) => Err(format!("{option} also selects the rates")),
        None => Ok(()),
    }
}

fn rates_proposal(
    input: &Input,
    device: &DeviceSnapshot,
    radio: &Radio,
    limit: f64,
) -> Result<Proposal, String> {
    let Basis {
        band,
        mac,
        name,
        sections,
        ..
    } = basis(device, radio)?;
    if band != Band::G2 {
        return Err("only 2.4 GHz has 802.11b rates".to_string());
    }
    old_rates(&sections, radio, &name)?;
    fixed_channel(radio, &sections, &name)?;
    let track = own_track(input, device)?;
    let (mut busy, mut tx) = (Vec::new(), Vec::new());
    for interval in track.intervals() {
        let Some(air) = present_air(&interval, radio) else {
            continue;
        };
        for (points, value) in [
            (&mut busy, air.busy_percent()),
            (&mut tx, percent(air.tx, air.active)),
        ] {
            points.extend(value.map(|value| Point {
                from_ms: interval.from.at_ms,
                at_ms: interval.to.at_ms,
                value,
            }));
        }
    }
    let enough = |points: &[Point]| {
        Baseline::of(points)
            .filter(|b| b.samples >= MIN_INTERVALS)
            .ok_or_else(|| {
                format!(
                    "{} intervals on this channel are recorded, {MIN_INTERVALS} are needed",
                    points.len()
                )
            })
    };
    let busy = enough(&busy)?;
    if busy.median < limit {
        return Err(format!(
            "no measured problem: the radio is busy {:.1}% of the time, the limit is {limit:.1}%",
            busy.median
        ));
    }
    let baseline = enough(&tx)?;
    if baseline.p10 <= MIN_BOUND {
        return Err("the radio itself sends too little for a gain".to_string());
    }
    let week = input
        .week
        .no_old_client(&mac, &radio.name, input.newest.taken_ms)?;
    let evidence = vec![
        format!(
            "the radio is busy {:.1}% of the time (median of {} intervals, p10 {:.1}%, p90 {:.1}%), \
             your limit is {limit:.1}%",
            busy.median, busy.samples, busy.p10, busy.p90
        ),
        format!(
            "it sends {:.1}% of the time itself (p10 {:.1}%, p90 {:.1}%). Beacons and broadcasts use \
             a slow rate of 802.11b, and then use 6 Mbit/s or more",
            baseline.median, baseline.p10, baseline.p90
        ),
        week,
        "a device with only 802.11b that was away in this week cannot connect any more, and clients \
         at the edge can lose the slowest rates"
            .to_string(),
        "the traffic of the clients also changes this number, so the grade can be wrong in both \
         directions"
            .to_string(),
    ];
    let guard = retry_guard(track, radio)?;
    let (from, to) = (Setting::from(OldRates::On), Setting::from(OldRates::Off));
    let config = config_hash(&sections);
    Ok(Proposal {
        id: id(&mac, &name, from, to, &config),
        device: device.name.clone(),
        graded: format!("{}/{}", device.name, radio.name),
        mac,
        radio: name,
        from,
        to,
        config,
        evidence,
        clients: clients_of(track, radio),
        metric: Metric::AirtimeTx,
        // Better than nine of ten intervals before.
        bound: Bound::Below(baseline.p10),
        baseline,
        guards: vec![guard],
    })
}

fn refuse_proposal(
    input: &Input,
    device: &DeviceSnapshot,
    radio: &Radio,
    limit: i8,
) -> Result<Proposal, String> {
    let Basis {
        band,
        mac,
        name,
        sections,
        ..
    } = basis(device, radio)?;
    let others = others_on(input, device, band)?;
    if refuse_of(&sections, &name) != Some(Refuse::Never) {
        return Err("the radio already has a limit for weak clients".to_string());
    }
    fixed_channel(radio, &sections, &name)?;
    let track = own_track(input, device)?;
    let clients = seen(input, track, radio, &others)?;
    let level = f64::from(limit);
    // hostapd refuses only what is weaker than the limit.
    let Stuck {
        client,
        baseline,
        bound,
        mut evidence,
    } = stuck(input, device, &clients, level - 1.0, level)?;
    evidence.push(
        input
            .week
            .safe(&mac, &radio.name, input.newest.taken_ms, limit)?,
    );
    evidence.extend([
        "a client that is refused must use another AP. A new device, or one that was away in this \
         week, can be locked out at the edge of this AP, and no number shows a client that is not \
         there"
            .to_string(),
        "a hostapd without MBO ignores the limit, and only the grade shows it".to_string(),
    ]);
    let guard = retry_guard(track, radio)?;
    let (from, to) = (
        Setting::from(Refuse::Never),
        Setting::from(Refuse::Below(limit)),
    );
    let config = config_hash(&sections);
    Ok(Proposal {
        id: id(&mac, &name, from, to, &config),
        device: device.name.clone(),
        graded: client.to_string(),
        mac,
        radio: name,
        from,
        to,
        config,
        evidence,
        clients: clients_of(track, radio),
        metric: Metric::ClientSignal,
        bound: Bound::Above(bound),
        baseline,
        guards: vec![guard],
    })
}

fn width_proposal(
    input: &Input,
    device: &DeviceSnapshot,
    radio: &Radio,
    limit: f64,
) -> Result<Proposal, String> {
    let say = |text: &str| Err(text.to_string());
    let Basis {
        band,
        width,
        used,
        mac,
        name,
        sections,
    } = basis(device, radio)?;
    let track = track_of(input, device, radio, width)?;
    if band == Band::G6 {
        return say("6 GHz is not supported");
    }
    let channel = fixed_channel(radio, &sections, &name)?;
    let from = radio
        .option("htmode")
        .and_then(|m| HtMode::parse(&m))
        .ok_or("the htmode in the config is not one that wrtscope can change")?;
    let to = from.narrower().ok_or("the radio already uses 20 MHz")?;

    let (points, need) = retries(track, radio);
    let baseline = retry_baseline(&points)?;
    if baseline.median < limit {
        return Err(format!(
            "no measured problem: the retry index is {:.1}%, the limit is {:.1}%",
            baseline.median, limit
        ));
    }
    let need: Option<Vec<f64>> = need.into_iter().collect();
    let busy = need.and_then(|all| Stat::P90.of(all)).ok_or(
        "the airtime of our own clients is not known, so a narrower channel could be too small",
    )?;
    if busy >= BUSY_PERCENT {
        return Err(format!(
            "at half the width the radio could be busy {busy:.0}% of the time"
        ));
    }

    let Scan { at_ms, heard, .. } = scanned(input, device, radio)?;
    let place = span(band, channel, to.width())
        .filter(|place| used.0 <= place.0 && place.1 <= used.1)
        .ok_or("the narrower channel is not a part of the present one")?;
    let own = own_radios(input, device, radio)?;
    let present = load(&own, &heard, used);
    let kept = load(&own, &heard, place);
    if kept.ours + kept.others >= present.ours + present.others {
        return say("no transmitter is only in the part that would be dropped");
    }

    let evidence = vec![
        format!(
            "the retry index of the radio is {:.1}% (median of {} intervals, p10 {:.1}%, p90 \
             {:.1}%), your limit is {:.1}%",
            baseline.median, baseline.samples, baseline.p10, baseline.p90, limit
        ),
        on_range(&format!("in the present {width} MHz"), &present),
        on_range(&format!("in the {} MHz that stay", to.width()), &kept),
        scan_line(at_ms),
        "the highest speed falls to about half".to_string(),
        "the cause is not proven: clients that are far away also cause retries".to_string(),
    ];
    let (from, to) = (Setting::from(from), Setting::from(to));
    let config = config_hash(&sections);
    let guard = Guard {
        metric: Metric::AirtimeBusy,
        subject: format!("{}/{}", device.name, radio.name),
        bound: Bound::Below(BUSY_PERCENT),
    };
    Ok(Proposal {
        id: id(&mac, &name, from, to, &config),
        device: device.name.clone(),
        graded: format!("{}/{}", device.name, radio.name),
        mac,
        radio: name,
        from,
        to,
        config,
        evidence,
        clients: clients_of(track, radio),
        metric: Metric::RadioRetry,
        bound: Bound::Below(baseline.p10.min(limit).max(MIN_BOUND)),
        baseline,
        guards: vec![guard],
    })
}

/// One step of less power.
const STEP_DB: i64 = 3;
/// Below this, wrtscope does not lower the power.
const MIN_DBM: i64 = 10;
/// A client with fewer reads, and not in the newest one, was only passing.
const SEEN_READS: usize = 3;
/// Below this no share can be expected.
const MIN_BOUND: f64 = 1.0;
/// Points above the p90 of a neighbor radio that count as harm.
const GUARD_POINTS: f64 = 10.0;

/// What the owner calls a problem.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Limits {
    /// Share of airtime used by others, in percent.
    pub airtime: Option<f64>,
    /// Retry index of a radio, in percent.
    pub retry: Option<f64>,
    /// Signal of a client at its AP, in dBm.
    pub signal: Option<f64>,
    /// The owner permits a radio to refuse clients below this, in dBm.
    pub refuse: Option<i8>,
    /// Share of the time that a 2.4 GHz radio is busy, in percent.
    pub busy: Option<f64>,
}

/// At most one proposal for a radio. Each attempt that gives none says why.
fn judge(input: &Input, device: &DeviceSnapshot, radio: &Radio, limits: Limits, out: &mut Outcome) {
    let subject = format!("{}/{}", device.name, radio.name);
    let mut skip = |reason: String| {
        out.skipped.push(Skipped {
            subject: subject.clone(),
            reason,
        });
    };
    if let Some(limit) = limits.airtime {
        match channel_proposal(input, device, radio, limit) {
            Ok(proposal) => return out.proposals.push(proposal),
            Err(reason) => skip(reason),
        }
    }
    if let Some(limit) = limits.busy {
        match rates_proposal(input, device, radio, limit) {
            Ok(proposal) => return out.proposals.push(proposal),
            Err(reason) => skip(format!("old rates: {reason}")),
        }
    }
    if let Some(limit) = limits.signal {
        match power_proposal(input, device, radio, limit) {
            Ok(proposal) => return out.proposals.push(proposal),
            Err(reason) => skip(format!("power: {reason}")),
        }
    }
    if let Some(limit) = limits.refuse {
        match refuse_proposal(input, device, radio, limit) {
            Ok(proposal) => return out.proposals.push(proposal),
            Err(reason) => skip(format!("weak clients: {reason}")),
        }
    }
    if let Some(limit) = limits.retry {
        match width_proposal(input, device, radio, limit) {
            Ok(proposal) => out.proposals.push(proposal),
            Err(reason) => skip(format!("width: {reason}")),
        }
    }
}

/// Judges each radio of the newest snapshot. `snapshots` is oldest first. `week` is used only with
/// `limits.refuse` and `limits.busy`.
#[must_use]
pub fn propose(snapshots: &[Snapshot], limits: Limits, week: &Week) -> Outcome {
    let outcome = judge_all(snapshots, limits, week);
    debug_assert_eq!(
        outcome,
        judge_all(&thinned(snapshots), limits, week),
        "a rule reads something that `series::Rules` leaves out"
    );
    outcome
}

fn judge_all(snapshots: &[Snapshot], limits: Limits, week: &Week) -> Outcome {
    let mut out = Outcome::default();
    let skip = |subject: String, reason: String| Skipped { subject, reason };
    let Some(newest) = snapshots.last() else {
        out.skipped
            .push(skip("site".into(), "no snapshot is recorded".into()));
        return out;
    };
    if limits == Limits::default() {
        out.skipped.push(skip(
            "site".into(),
            "no limit is set. The limits of `check` are not calibrated, so they do not lead to a \
             change. Set airtime_not_self_pct, client_signal_dbm, refuse_weaker_than_dbm, \
             radio_busy_pct or radio_retry_pct under [improve] in the config"
                .into(),
        ));
        return out;
    }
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
        week,
    };
    for device in &newest.devices {
        match input.all.get(&device.name) {
            Some(Ok(radios)) => {
                for radio in radios.iter().filter(|r| !r.disabled) {
                    judge(&input, device, radio, limits, &mut out);
                }
            }
            Some(Err(why)) => out.skipped.push(skip(device.name.clone(), why.clone())),
            None => {}
        }
    }
    out
}
