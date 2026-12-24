//! The saved Wi-Fi config against the config that netifd runs.

use serde_json::{Map, Value};

use super::{Node, Report, Severity};
use crate::radio::{Radio, reply};
use crate::registry::{Source, UciPackage};
use crate::uci;

pub(super) const NOT_APPLIED: &str = "governance.wireless_config_not_applied";

/// Set by netifd itself, or not a setting of the radio.
const SKIPPED: [&str; 6] = ["device", "ifname", "macaddr", "radio", "radios", "type"];
/// netifd drops an option that the driver does not know, so an option on one side only is
/// usually no difference. The driver `mac80211` knows these.
const KNOWN: [&str; 7] = [
    "channel",
    "country",
    "encryption",
    "htmode",
    "key",
    "network",
    "ssid",
];
/// Only these values are printed. The others can be private.
const PRINTED: [&str; 4] = ["channel", "country", "htmode", "txpower"];

type Options = Map<String, Value>;

/// `None` when the two forms cannot be compared.
fn same(saved: &Value, running: &Value) -> Option<bool> {
    match running {
        Value::Bool(running) => Some(uci::boolean(saved)? == *running),
        Value::Number(running) => {
            let saved: i64 = uci::text(saved)?.trim().parse().ok()?;
            Some(saved == running.as_i64()?)
        }
        Value::String(running) => Some(uci::text(saved)? == *running),
        Value::Array(_) => {
            // One fingerprint of a whole text says nothing about its parts.
            let whole = saved.as_str().is_some_and(|t| t.contains("hmac:"));
            (!whole).then(|| uci::list(saved) == uci::list(running))
        }
        Value::Null | Value::Object(_) => None,
    }
}

/// The names of the options that differ, in order.
fn differences<'a>(saved: &'a Options, running: &'a Options, known: bool) -> Vec<&'a str> {
    let mut out: Vec<&str> = saved
        .iter()
        .filter(|(name, _)| !name.starts_with('.') && !SKIPPED.contains(&name.as_str()))
        .filter(|(name, value)| match running.get(*name) {
            Some(other) => same(value, other) == Some(false),
            None => known && KNOWN.contains(&name.as_str()),
        })
        .map(|(name, _)| name.as_str())
        .collect();
    out.extend(
        running
            .keys()
            .map(String::as_str)
            .filter(|name| known && KNOWN.contains(name) && !saved.contains_key(*name)),
    );
    out.sort_unstable();
    out
}

fn on(options: &Options) -> bool {
    options.get("disabled").and_then(uci::boolean) != Some(true)
}

fn label(options: &Options) -> String {
    match options.get("ssid").and_then(uci::text) {
        Some(ssid) => format!("SSID \"{ssid}\""),
        None => "a network without an SSID".to_string(),
    }
}

/// The section name and the options of one network.
type Named<'a> = (&'a str, &'a Options);
/// The saved and the running side of one network. `None` when it has one side only.
type Pair<'a> = (Option<Named<'a>>, Option<Named<'a>>);
type Equal<'a> = dyn Fn(Named, Named) -> bool + 'a;

/// By section name. The name of an anonymous section changes with its place and content, so the
/// rest is paired by equal content, and then by order.
fn pairs<'a>(mut saved: Vec<Named<'a>>, mut running: Vec<Named<'a>>, known: bool) -> Vec<Pair<'a>> {
    let mut out: Vec<Pair> = Vec::new();
    let steps: [&Equal; 3] = [
        &|one, other| one.0 == other.0,
        &|one, other| differences(one.1, other.1, known).is_empty(),
        &|_, _| true,
    ];
    for equal in steps {
        saved.retain(|one| {
            let found = running.iter().position(|other| equal(*one, *other));
            if let Some(index) = found {
                out.push((Some(*one), Some(running.remove(index))));
            }
            found.is_none()
        });
    }
    out.extend(saved.into_iter().map(|one| (Some(one), None)));
    out.extend(running.into_iter().map(|one| (None, Some(one))));
    out
}

pub(super) fn run(report: &mut Report, nodes: &[Node]) {
    for node in nodes {
        for radio in node.radios.iter().flatten() {
            if let Err(why) = judge(report, node, radio) {
                report.unknown(
                    NOT_APPLIED,
                    format!("{} {}: {why}", node.name(), radio.name),
                );
            }
        }
    }
}

fn judge(report: &mut Report, node: &Node, radio: &Radio) -> Result<(), &'static str> {
    let sections = reply(node.device, &Source::Uci(UciPackage::Wireless))
        .ok()
        .and_then(|v| v.get("values")?.as_object())
        .ok_or("uci.wireless has no data for this radio")?;
    let status = reply(node.device, &Source::WirelessStatus)
        .ok()
        .and_then(|v| v.get(&radio.name));
    if status
        .and_then(|v| v.get("pending")?.as_bool())
        .unwrap_or(false)
    {
        return Err("the radio starts or stops at this time");
    }
    let running = status
        .and_then(|v| v.get("config")?.as_object())
        .ok_or("the running config is not reported")?;

    let mut evidence = Vec::new();
    let mut severity = Severity::Info;
    let saved = sections.get(&radio.name).and_then(Value::as_object);
    match saved {
        None => evidence.push("the radio runs, but the saved config does not have it".to_string()),
        Some(saved) => {
            let known = saved.get("type").and_then(Value::as_str) == Some("mac80211");
            for name in differences(saved, running, known) {
                if name != "disabled" {
                    evidence.push(option(name, saved, running));
                }
            }
            if on(saved) != on(running) {
                let state = |options| if on(options) { "on" } else { "off" };
                evidence.push(format!(
                    "the radio: saved {}, running {}",
                    state(saved),
                    state(running)
                ));
            }
            if !evidence.is_empty() {
                severity = Severity::Warn;
            }
            // netifd does not list the networks of a radio that is off.
            if on(saved) && on(running) {
                let (lines, warn) = networks(sections, radio, known);
                evidence.extend(lines);
                if warn {
                    severity = Severity::Warn;
                }
            }
        }
    }
    if evidence.is_empty() {
        return Ok(());
    }
    evidence.push(
        "the next Wi-Fi reload or restart of the device makes the saved config active".to_string(),
    );
    evidence.push(
        "possible causes: a commit without a reload, an uncommitted change from a shell that \
         runs now and is lost at a restart, or a service that adds Wi-Fi settings"
            .to_string(),
    );
    report.find(
        NOT_APPLIED,
        severity,
        format!(
            "{} {}: the running Wi-Fi config is not the saved one",
            node.name(),
            radio.name
        ),
        evidence,
        "A later snapshot in which the saved and the running config are equal disproves this.",
    );
    Ok(())
}

fn option(name: &str, saved: &Options, running: &Options) -> String {
    if !PRINTED.contains(&name) {
        return format!("the option {name} differs");
    }
    let value = |options: &Options| {
        options
            .get(name)
            .and_then(uci::text)
            .unwrap_or_else(|| "not set".to_string())
    };
    format!("{name}: saved {}, running {}", value(saved), value(running))
}

/// The lines about the networks, and whether one is more than an added network.
fn networks(sections: &Options, radio: &Radio, known: bool) -> (Vec<String>, bool) {
    let saved: Vec<Named> = sections
        .iter()
        .filter_map(|(name, body)| Some((name.as_str(), body.as_object()?)))
        .filter(|(_, body)| {
            body.get(".type").and_then(Value::as_str) == Some("wifi-iface")
                && body
                    .get("device")
                    .is_some_and(|d| uci::list(d).contains(&radio.name))
                && on(body)
        })
        .collect();
    let running: Vec<Named> = radio
        .ifaces
        .iter()
        .map(|i| (i.section.as_str(), &i.config))
        .filter(|(_, config)| on(config))
        .collect();
    let mut warn = false;
    let mut lines = Vec::new();
    for pair in pairs(saved, running, known) {
        match pair {
            (Some((_, saved)), Some((_, running))) => {
                let names = differences(saved, running, known);
                if !names.is_empty() {
                    warn = true;
                    lines.push(format!(
                        "{}: these options differ: {}",
                        label(running),
                        names.join(", ")
                    ));
                }
            }
            (Some((_, saved)), None) => {
                warn = true;
                lines.push(format!("{} is saved, but does not run", label(saved)));
            }
            (None, Some((name, running))) => {
                let disabled = sections
                    .get(name)
                    .and_then(Value::as_object)
                    .is_some_and(|saved| !on(saved));
                warn |= disabled;
                lines.push(format!(
                    "{} runs, but is {}",
                    label(running),
                    if disabled {
                        "saved as disabled"
                    } else {
                        "not saved"
                    }
                ));
            }
            (None, None) => {}
        }
    }
    lines.sort_unstable();
    (lines, warn)
}
