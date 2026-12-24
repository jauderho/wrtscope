//! Rule 15: our own radios that use the same spectrum.

use super::clients::{NOT_SELF_PERCENT, NotSelf, radio_not_self};
use super::governance::{air_unknown, band};
use super::{Node, Report, Severity};
use crate::neighbors::{Hearing, hearing};
use crate::radio::{Band, Radio};
use crate::record::Snapshot;
use crate::series::Track;

pub(super) const OVERLAP: &str = "capacity.own_site_channel_overlap";

/// With more APs than this, 1, 6 and 11 must repeat.
const NO_REUSE_APS: usize = 3;

fn describe(device: &str, radio: &Radio) -> String {
    let number = |v: Option<u64>| v.map_or_else(|| "?".to_string(), |v| v.to_string());
    let spans: Vec<String> = radio
        .operating
        .spans
        .iter()
        .map(|(low, high)| format!("{low}-{high}"))
        .collect();
    format!(
        "{device} {}: channel {}, {} MHz wide, {} MHz",
        radio.name,
        number(radio.operating.channel),
        number(radio.operating.width),
        spans.join(" and ")
    )
}

/// Touching edges is not an overlap.
fn overlaps(a: &Radio, b: &Radio) -> bool {
    a.operating
        .spans
        .iter()
        .any(|x| b.operating.spans.iter().any(|y| x.0 < y.1 && y.0 < x.1))
}

/// The rule 19 median, only when it was measured on the spectrum that the radio uses now.
pub(super) fn measured(track: Option<&Track>, radio: &Radio) -> Option<NotSelf> {
    let now = &radio.operating;
    radio_not_self(track?, &radio.name).filter(|m| {
        m.width == now.width
            && now
                .spans
                .iter()
                .any(|(low, high)| (*low..*high).contains(&m.frequency))
    })
}

pub(super) fn air_line(device: &str, radio: &Radio, found: &NotSelf) -> String {
    format!(
        "{device} {}: median air time used by others {:.1}%{} in {} intervals",
        radio.name,
        found.median,
        if found.upper_bound {
            " (upper bound)"
        } else {
            ""
        },
        found.samples
    )
}

pub(super) fn run(report: &mut Report, nodes: &[Node], tracks: &[Track], recent: &[Snapshot]) {
    let mut on_air: Vec<(usize, &str, &Radio)> = Vec::new();
    for (index, node) in nodes.iter().enumerate() {
        for radio in node.active() {
            if air_unknown(radio) {
                let reason = format!(
                    "{} {}: the on-air state is not known",
                    node.name(),
                    radio.name
                );
                report.unknown(OVERLAP, reason);
            }
            if radio.on_air() {
                on_air.push((index, node.name(), radio));
            }
        }
    }
    if on_air.iter().all(|r| r.0 == on_air[0].0) {
        return;
    }
    on_air.sort_by(|a, b| (a.1, a.0, &a.2.name).cmp(&(b.1, b.0, &b.2.name)));
    let mut with_2g: Vec<usize> = on_air
        .iter()
        .filter(|r| band(r.2) == Some(Band::G2))
        .map(|r| r.0)
        .collect();
    with_2g.sort_unstable();
    with_2g.dedup();

    on_air.retain(|(_, device, radio)| {
        if radio.follows_another() {
            return false;
        }
        let known = !radio.operating.spans.is_empty() && radio.operating.band.is_some();
        if !known {
            let reason = format!(
                "{device} {}: the occupied frequencies are not known",
                radio.name
            );
            report.unknown(OVERLAP, reason);
        }
        known
    });
    for (position, (index, device, radio)) in on_air.iter().enumerate() {
        for (other_index, other_device, other) in on_air.iter().skip(position + 1) {
            if index == other_index
                || radio.operating.band != other.operating.band
                || !overlaps(radio, other)
            {
                continue;
            }
            let mut evidence = vec![describe(device, radio), describe(other_device, other)];
            let mut severity = Severity::Info;
            // The tracks have the order of the devices.
            match (
                measured(tracks.get(*index), radio),
                measured(tracks.get(*other_index), other),
            ) {
                (Some(a), Some(b)) => {
                    evidence.push(air_line(device, radio, &a));
                    evidence.push(air_line(other_device, other, &b));
                    evidence.push(format!("threshold for both: {NOT_SELF_PERCENT:.1}%"));
                    // An upper bound can be our own traffic, so it does not prove contention.
                    let proven = |m: &NotSelf| !m.upper_bound && m.median >= NOT_SELF_PERCENT;
                    if proven(&a) && proven(&b) {
                        severity = Severity::Warn;
                    }
                }
                _ => evidence.push(
                    "airtime is not measured yet, so this shows the plan and not contention"
                        .to_string(),
                ),
            }
            match hearing(
                recent,
                (nodes[*index].device, radio),
                (nodes[*other_index].device, other),
            ) {
                Hearing::Heard(level) => {
                    evidence.push(format!("one hears the other at {level} dBm"));
                }
                // Only measured contention is stronger evidence than the two scans.
                Hearing::Apart if severity == Severity::Warn => evidence
                    .push("neither hears the other, but the airtime shows contention".to_string()),
                Hearing::Apart => continue,
                Hearing::Unknown => evidence.push(
                    "how well they hear each other is not known: no scan of both".to_string(),
                ),
            }
            if radio.operating.band == Some(Band::G2) && with_2g.len() > NO_REUSE_APS {
                evidence.push(format!(
                    "{} APs are on 2.4 GHz: reuse of 1, 6 and 11 cannot be avoided",
                    with_2g.len()
                ));
            }
            report.find(
                OVERLAP,
                severity,
                format!(
                    "{device} {}: the channel overlaps {other_device} {}",
                    radio.name, other.name
                ),
                evidence,
                "Frequency ranges of these two radios that do not overlap disprove this.",
            );
        }
    }
}
