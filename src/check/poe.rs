//! Rule 28: the PoE power budget and faulted PoE ports.

use serde_json::{Map, Value};

use super::{Node, Report, Severity};
use crate::radio::{Missing, reply};
use crate::registry::Source;

pub(super) const BUDGET: &str = "ap_health.poe_budget_high";

/// Shares of the power budget, in percent. At or above is a finding.
const INFO_PERCENT: u32 = 75;
const WARN_PERCENT: u32 = 85;

/// What one device reports about PoE.
#[derive(Default)]
struct Power {
    /// Consumption and budget in watts.
    watts: Option<(f64, f64)>,
    /// Evidence, one line for each faulted port.
    faults: Vec<String>,
    /// Why a part could not be judged.
    unknown: Vec<String>,
}

pub(super) fn run(report: &mut Report, nodes: &[Node]) {
    // A device reports PoE, or can and was not read.
    let mut possible = false;
    for node in nodes {
        let mut power = Power::default();
        let daemon = reply(node.device, &Source::PoeInfo);
        match &daemon {
            Ok(body) => {
                possible = true;
                poe_info(&mut power, body);
            }
            Err(Missing::Absent) => {}
            Err(Missing::Unknown(why)) => {
                possible = true;
                power.unknown.push(why.clone());
            }
        }
        let status = reply(node.device, &Source::DeviceStatus).and_then(|body| {
            body.as_object().ok_or_else(|| {
                Missing::Unknown("network.device.status: unexpected shape".to_string())
            })
        });
        match status {
            Ok(ports) => {
                if pse(&mut power, ports) {
                    possible = true;
                    if matches!(daemon, Err(Missing::Absent)) {
                        let why = "the power budget is not reported";
                        power.unknown.push(why.to_string());
                    }
                }
            }
            // A failed `poe.info` is reported already: one reason for a device is enough.
            Err(Missing::Unknown(why)) if matches!(daemon, Err(Missing::Absent)) => {
                possible = true;
                power.unknown.push(why);
            }
            Err(_) => {}
        }
        judge(report, node.name(), power);
    }
    if !possible {
        let why = "no device reports PoE; a switch with a supported Realtek PoE chip needs \
                   the package realtek-poe";
        report.unknown(BUDGET, why.to_string());
    }
}

/// The reply of `realtek-poe`.
fn poe_info(power: &mut Power, body: &Value) {
    let number = |key: &str| body.get(key).and_then(Value::as_f64);
    match (number("consumption"), number("budget")) {
        (Some(used), Some(budget)) if used >= 0.0 && budget > 0.0 => {
            power.watts = Some((used, budget));
        }
        _ => power
            .unknown
            .push("poe.info: the budget or the consumption is not usable".to_string()),
    }
    let Some(ports) = body.get("ports").and_then(Value::as_object) else {
        let why = "poe.info: the ports are not reported";
        power.unknown.push(why.to_string());
        return;
    };
    for (port, row) in ports {
        match row.get("status").and_then(Value::as_str) {
            Some(status @ ("Fault" | "Other fault")) => {
                power.faults.push(format!("{port}: status {status}"));
            }
            Some("Disabled" | "Searching" | "Delivering power" | "Requesting power") => {}
            _ => power
                .unknown
                .push(format!("{port}: the PoE status is not known")),
        }
    }
}

/// The `pse` tables of netifd. `true` when a port has C33 PoE.
fn pse(power: &mut Power, ports: &Map<String, Value>) -> bool {
    let mut found = false;
    for (port, body) in ports {
        let Some(table) = body.get("pse").and_then(Value::as_object) else {
            continue;
        };
        // PoDL (single pair) has its own keys and is not judged.
        if !table.keys().any(|k| k.starts_with("c33-")) {
            continue;
        }
        found = true;
        let text = |key: &str| table.get(key).and_then(Value::as_str);
        if text("c33-admin-state") == Some("disabled") {
            continue;
        }
        match text("c33-power-status") {
            Some(status @ ("fault" | "otherfault")) => {
                power.faults.push(format!("{port}: pse status {status}"));
            }
            Some("disabled" | "searching" | "delivering" | "test") => {}
            _ => power
                .unknown
                .push(format!("{port}: the PoE status is not known")),
        }
    }
    found
}

fn judge(report: &mut Report, name: &str, power: Power) {
    for why in power.unknown {
        report.unknown(BUDGET, format!("{name}: {why}"));
    }
    // Multiplication keeps a share that is exactly on a threshold exact.
    let at_least = |percent: u32| {
        power
            .watts
            .is_some_and(|(used, budget)| used * 100.0 >= budget * f64::from(percent))
    };
    let faulted = !power.faults.is_empty();
    let severity = if faulted || at_least(WARN_PERCENT) {
        Severity::Warn
    } else if at_least(INFO_PERCENT) {
        Severity::Info
    } else {
        return;
    };
    let summary = if faulted {
        format!("{name}: a PoE port has a fault")
    } else {
        format!("{name}: PoE use is near the power budget")
    };
    let mut evidence: Vec<String> = power
        .watts
        .map(|(used, budget)| {
            let share = used * 100.0 / budget;
            format!("{share:.1}% of the budget is in use: {used:.1} W of {budget:.1} W")
        })
        .into_iter()
        .collect();
    evidence.push(format!(
        "thresholds: info from {INFO_PERCENT}%, warn from {WARN_PERCENT}%"
    ));
    evidence.extend(power.faults);
    evidence.push("a device draws more power at start than in steady use".to_string());
    report.find(
        BUDGET,
        severity,
        summary,
        evidence,
        "A later read below 75% of the budget with no faulted port disproves this.",
    );
}
