//! Ports of a switch chip behind the older `swconfig` driver.

use std::collections::BTreeMap;

use serde_json::Value;

use crate::radio::{Missing, reply};
use crate::record::DeviceSnapshot;
use crate::registry::Source;

/// The current row of each switch port. `Absent` when the device has no such switch.
pub fn switch_ports(device: &DeviceSnapshot) -> Result<BTreeMap<u64, &Value>, Missing> {
    let source = Source::SwitchPorts;
    let body = reply(device, &source)?;
    // LuCI gives this with ubus status 0 on each device that has no `swconfig` switch.
    if body.get("error").and_then(Value::as_str) == Some("No such switch") {
        return Err(Missing::Absent);
    }
    // The reply can start with stale rows: the last row of a port is the current one.
    let ports: Option<BTreeMap<u64, &Value>> = body
        .get("result")
        .and_then(Value::as_array)
        .and_then(|rows| {
            rows.iter()
                .map(|row| Some((row.get("port")?.as_u64()?, row)))
                .collect()
        });
    match ports {
        Some(ports) if ports.is_empty() => Err(Missing::Absent),
        Some(ports) => Ok(ports),
        None => Err(Missing::Unknown(format!(
            "{}: unexpected shape",
            source.name()
        ))),
    }
}
