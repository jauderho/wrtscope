//! Rule 16: strong networks of others on the frequencies of our radios.

use std::collections::HashSet;

use super::capacity::{air_line, measured};
use super::clients::level;
use super::governance::air_unknown;
use super::{Node, Report, Severity};
use crate::neighbors::{
    MAX_SCAN_AGE_MS, Neighbor, bssid, meets, neighbor, own_bssids, scan, transmitters,
};
use crate::radio::{Air, Radio};
use crate::record::Snapshot;
use crate::series::Track;
use crate::thresholds::Thresholds;
use crate::types::{IfName, Mac, utc};

pub(super) const STRONG: &str = "capacity.neighbor_cci_strong";

/// Transmitters that the evidence names.
const NAMED: usize = 3;

/// An own AP interface that can be on air has no known BSSID.
pub(super) fn own_bssid_unknown(nodes: &[Node]) -> bool {
    nodes.iter().any(|node| {
        let Ok(radios) = &node.radios else {
            return true;
        };
        radios
            .iter()
            .filter(|r| !r.disabled)
            .flat_map(|r| &r.ifaces)
            .filter(|i| i.mode == "ap" && matches!(i.air, Air::On | Air::Unknown(_)))
            .any(|i| {
                i.ifname
                    .as_ref()
                    .and_then(|name| bssid(node.device, name))
                    .is_none()
            })
    })
}

/// Why the radio cannot be judged at all.
fn unfit(radio: &Radio) -> Option<&'static str> {
    if radio.follows_another() {
        Some("not scanned, because a scan breaks its uplink")
    } else if air_unknown(radio) {
        Some("the on-air state is not known")
    } else if !radio.on_air() {
        Some("the radio is not on air")
    } else if radio.operating.spans.is_empty() || radio.operating.band.is_none() {
        Some("the occupied frequencies are not known")
    } else {
        None
    }
}

struct Site<'a> {
    own: HashSet<Mac>,
    own_unknown: bool,
    tracks: &'a [Track<'a>],
    scanned_ms: u64,
    limits: &'a Thresholds,
}

fn judge(
    report: &mut Report,
    site: &Site,
    device: &str,
    radio: &Radio,
    heard: Vec<(Mac, Neighbor)>,
) {
    let (strong_dbm, others) = (
        site.limits.neighbor_cci_dbm,
        site.limits.airtime_not_self_pct,
    );
    let mut strong = transmitters(heard.into_iter().filter(|(mac, _)| !site.own.contains(mac)));
    strong.retain(|t| {
        level(t.signal) >= strong_dbm && radio.operating.spans.iter().any(|s| meets(*s, t.span))
    });
    strong.sort_by(|a, b| (b.signal, &a.bssid).cmp(&(a.signal, &b.bssid)));
    let Some(loudest) = strong.first().map(|t| t.signal) else {
        return;
    };
    let networks: usize = strong.iter().map(|t| t.networks).sum();
    let mut evidence = vec![format!(
        "{} transmitters of others with {networks} networks on these frequencies, the strongest \
         at {loudest} dBm, threshold {strong_dbm} dBm or more",
        strong.len()
    )];
    evidence.extend(strong.iter().take(NAMED).map(|t| {
        let (low, high) = t.span;
        let more = match t.networks {
            1 => String::new(),
            n => format!(", {n} networks"),
        };
        format!(
            "{}: {} dBm, {low}-{high} MHz{more}",
            t.bssid.as_str(),
            t.signal
        )
    }));
    evidence.push(format!(
        "scan of {}: it shows levels and not load",
        utc(site.scanned_ms)
    ));
    let mut severity = Severity::Info;
    let track = site.tracks.iter().find(|t| t.name == device);
    match measured(track, radio) {
        Some(found) => {
            evidence.push(air_line(device, radio, &found));
            evidence.push(format!("threshold for a warning: {others:.1}%"));
            // An upper bound can be our own traffic.
            if !found.upper_bound && found.median >= others {
                severity = Severity::Warn;
            }
        }
        None => evidence.push("airtime is not measured on this channel".to_string()),
    }
    if site.own_unknown {
        severity = Severity::Info;
        evidence.push(
            "the BSSID of an own AP interface is not known, so one of these networks can be ours"
                .to_string(),
        );
    }
    report.find(
        STRONG,
        severity,
        format!(
            "{device} {}: strong networks of others use the same frequencies",
            radio.name
        ),
        evidence,
        &format!("A new scan with no network at {strong_dbm} dBm or more on these frequencies disproves this."),
    );
}

pub(super) fn run(
    report: &mut Report,
    nodes: &[Node],
    tracks: &[Track],
    recent: &[Snapshot],
    limits: &Thresholds,
) {
    let Some(newest) = recent.last() else {
        return;
    };
    let mut site = Site {
        own: own_bssids(recent),
        own_unknown: own_bssid_unknown(nodes),
        tracks,
        scanned_ms: 0,
        limits,
    };
    for node in nodes {
        let device = node.name();
        let mut unscanned = Vec::new();
        for radio in node.active() {
            let at = format!("{device} {}", radio.name);
            if let Some(why) = unfit(radio) {
                report.unknown(STRONG, format!("{at}: {why}"));
                continue;
            }
            let names: Vec<IfName> = radio
                .ifaces
                .iter()
                .filter_map(|i| i.ifname.clone())
                .collect();
            let Some((scanned_ms, rows)) = scan(recent, node.device, &names)
                .filter(|(at, _)| newest.taken_ms.saturating_sub(*at) <= MAX_SCAN_AGE_MS)
            else {
                unscanned.push(radio.name.as_str());
                continue;
            };
            let heard: Vec<(Mac, Neighbor)> = rows.iter().filter_map(neighbor).collect();
            if rows.is_empty() {
                report.unknown(STRONG, format!("{at}: the scan shows no network"));
            } else if heard.len() != rows.len() {
                report.unknown(STRONG, format!("{at}: a row of the scan cannot be read"));
            }
            site.scanned_ms = scanned_ms;
            judge(report, &site, device, radio, heard);
        }
        if !unscanned.is_empty() {
            report.unknown(
                STRONG,
                format!(
                    "{device} {}: no scan of the last 24 hours at this place: ask the owner, then run \
                     `wrtscope collect --neighbors`",
                    unscanned.join(", ")
                ),
            );
        }
    }
}
