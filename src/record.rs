//! What one collection run recorded. These types are the on-disk schema.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::types::Mac;

pub const SCHEMA: u32 = 1;

/// Result of one ubus call. "Absent" and "failed" stay separate: a missing object is a
/// fact about the device, a failure says nothing about it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum FetchOutcome {
    Ok,
    /// The device has no such object, method, file or config.
    Absent,
    /// The device refused the call (ACL).
    Denied,
    /// Transport error, timeout, malformed or oversized reply, or another ubus status.
    /// `reason` never contains text from the reply body.
    Failed {
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchRecord {
    /// `registry::Source::name()`. Key into `DeviceSnapshot::responses` when `Ok`.
    pub source: String,
    #[serde(flatten)]
    pub outcome: FetchOutcome,
    /// Collector clock, unix ms, when the request was sent. `None` if the clock is invalid.
    pub sent_ms: Option<u64>,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceSnapshot {
    /// Inventory name. For people only; `id` is the identity.
    pub name: String,
    /// Stable device key: MAC of `br-lan`, else of the first physical port. `None` if unknown.
    pub id: Option<Mac>,
    pub role: String,
    /// Set when the login itself failed. `records` is then empty.
    pub connect_error: Option<String>,
    /// Device clock minus collector clock, in ms, measured at `system.info`.
    pub clock_skew_ms: Option<i64>,
    /// Sources this run intended to fetch, including those that could not be sent.
    pub planned: Vec<String>,
    pub records: Vec<FetchRecord>,
    /// Bodies by source name, with secrets already fingerprinted.
    pub responses: Map<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Snapshot {
    pub schema: u32,
    pub collector: String,
    pub site: String,
    pub taken_ms: u64,
    pub devices: Vec<DeviceSnapshot>,
}
