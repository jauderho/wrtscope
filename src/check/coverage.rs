//! Rule 20: the config that is not watched.

use std::collections::BTreeSet;

use serde_json::Value;

use super::{Node, Report, Severity};
use crate::radio::{Missing, reply};
use crate::registry::{self, Source};

pub(super) const CLASSIFICATION: &str = "coverage.classification";

pub(super) fn run(report: &mut Report, nodes: &[Node]) {
    let collected: BTreeSet<String> = registry::device_plan()
        .iter()
        .filter(|s| matches!(s, Source::Uci(_)))
        .filter_map(|s| s.name().strip_prefix("uci.").map(str::to_string))
        .collect();
    for node in nodes {
        let name = node.name();
        let body = match reply(node.device, &Source::UciConfigs) {
            Ok(body) => body,
            Err(missing) => {
                let why = match missing {
                    Missing::Absent => "uci.configs is absent".to_string(),
                    Missing::Unknown(why) => why,
                };
                report.unknown(CLASSIFICATION, format!("{name}: {why}"));
                continue;
            }
        };
        let configs: Option<BTreeSet<&str>> = body
            .get("configs")
            .and_then(Value::as_array)
            .and_then(|list| list.iter().map(Value::as_str).collect());
        let Some(configs) = configs else {
            report.unknown(
                CLASSIFICATION,
                format!("{name}: uci.configs: unexpected shape"),
            );
            continue;
        };
        let unwatched: Vec<&str> = configs
            .into_iter()
            .filter(|c| !collected.contains(*c))
            .collect();
        if unwatched.is_empty() {
            continue;
        }
        report.find(
            CLASSIFICATION,
            Severity::Info,
            format!(
                "{name}: {} config packages are not watched",
                unwatched.len()
            ),
            vec![
                format!("not collected: {}", unwatched.join(", ")),
                "changes there are not seen".to_string(),
            ],
            "A device whose config packages are all collected disproves this.",
        );
    }
}
