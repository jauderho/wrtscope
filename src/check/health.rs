//! Rule 27: wired links that are slower than they can be.

use std::collections::BTreeMap;

use serde_json::{Map, Value};

use super::{Node, Report, Severity};
use crate::ports::switch_ports;
use crate::radio::{Missing, reply};
use crate::registry::Source;

pub(super) const UPLINK: &str = "ap_health.uplink_speed_below_max";

/// The leading digits of `1000F` or `2500baseT-F`.
fn leading_number(text: &str) -> Option<u64> {
    let end = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    text.get(..end)?.parse().ok()
}

/// A link speed such as `1000F`. `-1` and other forms are unknown.
pub(super) fn link_speed(text: &str) -> Option<u64> {
    let digits = text.strip_suffix('F').or_else(|| text.strip_suffix('H'))?;
    let speed = leading_number(digits)?;
    digits.bytes().all(|b| b.is_ascii_digit()).then_some(speed)
}

/// Speeds of a list of mode names.
fn speeds(modes: &[Value]) -> impl Iterator<Item = u64> {
    modes
        .iter()
        .filter_map(Value::as_str)
        .filter_map(leading_number)
}

pub(super) fn run(report: &mut Report, nodes: &[Node]) {
    for node in nodes {
        let name = node.name();
        let switch = switch_ports(node.device);
        match reply(node.device, &Source::DeviceStatus) {
            Ok(body) => match body.as_object() {
                Some(ports) => wired(report, name, ports, switch.is_ok()),
                None => {
                    let why = "network.device.status: unexpected shape";
                    report.unknown(UPLINK, format!("{name}: {why}"));
                }
            },
            Err(missing) => {
                let why = match missing {
                    Missing::Absent => "network.device.status is absent".to_string(),
                    Missing::Unknown(why) => why,
                };
                report.unknown(UPLINK, format!("{name}: {why}"));
            }
        }
        match switch {
            Ok(ports) => behind_switch(report, name, ports),
            Err(Missing::Absent) => {}
            Err(Missing::Unknown(why)) => report.unknown(UPLINK, format!("{name}: {why}")),
        }
    }
}

fn wired(report: &mut Report, name: &str, ports: &Map<String, Value>, has_switch: bool) {
    for (port, body) in ports {
        let list = |key: &str| body.get(key).and_then(Value::as_array);
        let supported = list("link-supported").filter(|l| !l.is_empty());
        if body.get("carrier").and_then(Value::as_bool) != Some(true) || supported.is_none() {
            continue;
        }
        let at = format!("{name} {port}");
        let speed = body.get("speed").and_then(Value::as_str);
        let Some(speed) = speed.and_then(link_speed) else {
            report.unknown(UPLINK, format!("{at}: the link speed is not reported"));
            continue;
        };
        let peer = list("link-partner-advertising");
        let Some(peer) = peer.filter(|p| !p.is_empty()) else {
            // With a switch chip, an empty list marks the internal link to it.
            if peer.is_none() || !has_switch {
                report.unknown(UPLINK, format!("{at}: the peer's modes are not reported"));
            }
            continue;
        };
        let theirs: Vec<u64> = speeds(peer).collect();
        let best = list("link-advertising")
            .and_then(|ours| speeds(ours).filter(|s| theirs.contains(s)).max());
        let Some(best) = best else {
            report.unknown(UPLINK, format!("{at}: no common speed is reported"));
            continue;
        };
        if speed >= best {
            continue;
        }
        report.find(
            UPLINK,
            Severity::Warn,
            format!("{at}: the link is slower than both ends offer"),
            vec![
                format!("both ends offer {best} Mbit/s, the link runs at {speed} Mbit/s"),
                "suspect the cable or connector".to_string(),
            ],
            "A link at the highest common speed disproves this.",
        );
    }
}

fn behind_switch(report: &mut Report, name: &str, ports: BTreeMap<u64, &Value>) {
    for (port, row) in ports {
        let at = format!("{name} switch port {port}");
        let link = row.get("link").and_then(Value::as_bool);
        let speed = row.get("speed").and_then(Value::as_u64);
        match (link, speed) {
            (Some(false), _) => {}
            (Some(true), Some(speed @ (10 | 100))) => report.find(
                UPLINK,
                Severity::Info,
                format!("{at}: the link runs at {speed} Mbit/s"),
                vec![
                    format!("speed {speed} Mbit/s"),
                    "the peer's limit is not known: slow peer or bad cable".to_string(),
                ],
                "A peer that offers no more than this speed, or a faster link, disproves this.",
            ),
            (Some(true), Some(1..)) => {}
            _ => report.unknown(UPLINK, format!("{at}: link or speed is not reported")),
        }
    }
}
