//! Configuration changes between two snapshots. No I/O and no clock.
//!
//! Only UCI and the firmware identity are compared. Telemetry never makes a change.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use serde_json::{Map, Value};

use crate::radio::{Missing, reply};
use crate::record::{DeviceSnapshot, Snapshot};
use crate::registry::{self, Source};
use crate::uci::{self, Section};

/// The package name that stands for `system.board`.
const FIRMWARE: &str = "firmware";
/// The section name of a change to a whole package.
pub const WHOLE_PACKAGE: &str = "(package)";

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Change {
    pub device: String,
    pub package: String,
    pub section: String,
    /// `None` when a whole section or package was added or removed.
    pub option: Option<String>,
    pub from: Option<Value>,
    pub to: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize)]
pub struct Diff {
    pub changes: Vec<Change>,
    /// What was not compared, and other limits of the result.
    pub notes: Vec<String>,
}

impl Change {
    /// `package.section.option`, or `package.section`.
    #[must_use]
    pub fn address(&self) -> String {
        let address = format!("{}.{}", self.package, self.section);
        match &self.option {
            Some(option) => format!("{address}.{option}"),
            None => address,
        }
    }

    /// `text` is part of an address that this change touches.
    #[must_use]
    pub fn matches(&self, text: &str) -> bool {
        let address = self.address();
        if address.contains(text) {
            return true;
        }
        if self.option.is_some() {
            return false;
        }
        if self.section == WHOLE_PACKAGE {
            return text.starts_with(&format!("{}.", self.package));
        }
        // An added or removed section touches each of its options.
        [&self.from, &self.to]
            .into_iter()
            .filter_map(|side| side.as_ref()?.as_object())
            .flat_map(Map::keys)
            .any(|option| format!("{address}.{option}").contains(text))
    }
}

enum Side {
    Sections(Vec<Section>),
    Absent,
    Unknown(String),
}

fn packages() -> impl Iterator<Item = (String, Source)> {
    registry::device_plan()
        .into_iter()
        .filter_map(|source| match &source {
            Source::Uci(_) => {
                let name = source.name();
                let package = name.strip_prefix("uci.")?.to_string();
                Some((package, source))
            }
            Source::SystemBoard => Some((FIRMWARE.to_string(), source)),
            _ => None,
        })
}

/// A comparison uses the reply of this source.
#[must_use]
pub fn is_compared(source: &str) -> bool {
    source.starts_with("uci.") || source == Source::SystemBoard.name()
}

/// The source that gives a package, by the name that a change has.
#[must_use]
pub fn source_name(package: &str) -> String {
    if package == FIRMWARE {
        Source::SystemBoard.name()
    } else {
        format!("uci.{package}")
    }
}

/// `system.board` as two sections. `None` if a field is missing, so that a bad reply is
/// never shown as a removed value.
fn firmware(board: &Value) -> Option<Vec<Section>> {
    let section = |key: &str, from: &Value, names: &[&str]| {
        let options: Option<BTreeMap<String, Value>> = names
            .iter()
            .map(|name| {
                let text = uci::text(from.get(name)?)?;
                Some(((*name).to_string(), Value::String(text)))
            })
            .collect();
        Some(Section {
            kind: FIRMWARE.to_string(),
            key: key.to_string(),
            positional: false,
            options: options?,
        })
    };
    Some(vec![
        section("board", board, &["board_name"])?,
        section("release", board.get("release")?, &["version", "revision"])?,
    ])
}

fn read(device: &DeviceSnapshot, source: &Source) -> Side {
    match reply(device, source) {
        Ok(body) => {
            let sections = if *source == Source::SystemBoard {
                firmware(body)
            } else {
                uci::sections(body)
            };
            sections.map_or_else(
                || Side::Unknown(format!("{}: unexpected shape", source.name())),
                Side::Sections,
            )
        }
        Err(Missing::Absent) => Side::Absent,
        Err(Missing::Unknown(why)) => Side::Unknown(why),
    }
}

/// `Ok` when the package was read, or is absent: both are facts. `package` is a name that a
/// change has.
pub fn state(device: &DeviceSnapshot, package: &str) -> Result<(), String> {
    let Some((_, source)) = packages().find(|(name, _)| name == package) else {
        return Err(format!("{package} is not collected"));
    };
    match read(device, &source) {
        Side::Unknown(why) => Err(why),
        _ => Ok(()),
    }
}

/// Every configuration address that the device has.
#[must_use]
pub fn addresses(device: &DeviceSnapshot) -> Vec<String> {
    let mut out = Vec::new();
    for (package, source) in packages() {
        let sections = match read(device, &source) {
            Side::Sections(sections) => sections,
            Side::Absent => Vec::new(),
            Side::Unknown(_) => continue,
        };
        out.push(format!("{package}.{WHOLE_PACKAGE}"));
        for section in sections {
            let address = format!("{package}.{}", section.key);
            out.extend(section.options.keys().map(|o| format!("{address}.{o}")));
            out.push(address);
        }
    }
    out
}

/// `address` is an option whose change can never be matched, because the option is a part of the
/// name of its section.
#[must_use]
pub fn names_its_section(device: &DeviceSnapshot, address: &str) -> bool {
    packages().any(|(package, source)| {
        let Some(rest) = address.strip_prefix(&format!("{package}.")) else {
            return false;
        };
        let Side::Sections(sections) = read(device, &source) else {
            return false;
        };
        sections.iter().any(|section| {
            rest.strip_prefix(section.key.as_str())
                .and_then(|r| r.strip_prefix('.'))
                .is_some_and(|option| section.is_named_by(option))
        })
    })
}

/// For each new device, the index of the same device in `old`.
fn pairs(old: &[DeviceSnapshot], new: &[DeviceSnapshot]) -> Vec<Option<usize>> {
    let mut used = BTreeSet::new();
    let mut found = vec![None; new.len()];
    // By MAC first. The name counts only if one side has no MAC.
    for by_id in [true, false] {
        for (device, slot) in new.iter().zip(&mut found) {
            if slot.is_some() {
                continue;
            }
            *slot = old.iter().enumerate().position(|(index, other)| {
                !used.contains(&index)
                    && match (&device.id, &other.id) {
                        (Some(a), Some(b)) => by_id && a == b,
                        _ => !by_id && device.name == other.name,
                    }
            });
            used.extend(*slot);
        }
    }
    found
}

#[must_use]
pub fn diff(old: &Snapshot, new: &Snapshot) -> Diff {
    let mut out = Diff::default();
    let found = pairs(&old.devices, &new.devices);
    for (device, index) in new.devices.iter().zip(&found) {
        match index.and_then(|i| old.devices.get(i)) {
            Some(before) => compare(before, device, &mut out),
            None => out.notes.push(format!(
                "{}: only in the newer snapshot, not compared",
                device.name
            )),
        }
    }
    for (index, device) in old.devices.iter().enumerate() {
        if !found.contains(&Some(index)) {
            out.notes.push(format!(
                "{}: only in the older snapshot, not compared",
                device.name
            ));
        }
    }
    out
}

fn compare(old: &DeviceSnapshot, new: &DeviceSnapshot, out: &mut Diff) {
    let name = &new.name;
    if old.name != *name {
        out.notes.push(format!("{name}: renamed from {}", old.name));
    }
    if let Some(error) = new.connect_error.as_ref().or(old.connect_error.as_ref()) {
        out.notes
            .push(format!("{name}: not compared: no connection: {error}"));
        return;
    }
    let first = out.changes.len();
    for (package, source) in packages() {
        let change = |from: &str, to: &str| Change {
            device: name.clone(),
            package: package.clone(),
            section: WHOLE_PACKAGE.to_string(),
            option: None,
            from: Some(Value::from(from)),
            to: Some(Value::from(to)),
        };
        match (read(old, &source), read(new, &source)) {
            (_, Side::Unknown(why)) | (Side::Unknown(why), _) => {
                out.notes
                    .push(format!("{name} {package}: not compared: {why}"));
            }
            (Side::Absent, Side::Absent) => {}
            (Side::Absent, Side::Sections(_)) => out.changes.push(change("absent", "present")),
            (Side::Sections(_), Side::Absent) => out.changes.push(change("present", "absent")),
            (Side::Sections(a), Side::Sections(b)) => sections(name, &package, &a, &b, out),
        }
    }
    if let Some(added) = out.changes.get_mut(first..) {
        added.sort_by(|a, b| {
            (&a.package, &a.section, &a.option).cmp(&(&b.package, &b.section, &b.option))
        });
    }
}

fn by_key(sections: &[Section]) -> BTreeMap<&str, &Section> {
    sections.iter().map(|s| (s.key.as_str(), s)).collect()
}

/// A whole section as one value.
fn object(section: &Section) -> Value {
    let mut map: Map<String, Value> = section.options.clone().into_iter().collect();
    // `wifi-device` has an option named `type`. Keep both.
    let kind = if map.contains_key("type") {
        ".type"
    } else {
        "type"
    };
    map.insert(kind.to_string(), Value::from(section.kind.clone()));
    Value::Object(map)
}

/// rpcd can give a one-element list where it gave a string before.
fn same(a: Option<&Value>, b: Option<&Value>) -> bool {
    let one = |list: &Value, text: &Value| {
        text.is_string() && list.as_array().map(Vec::as_slice) == Some(std::slice::from_ref(text))
    };
    match (a, b) {
        (Some(a), Some(b)) => a == b || one(a, b) || one(b, a),
        (a, b) => a == b,
    }
}

fn sections(device: &str, package: &str, old: &[Section], new: &[Section], out: &mut Diff) {
    let (a, b) = (by_key(old), by_key(new));
    if a.len() != old.len() || b.len() != new.len() {
        out.notes.push(format!(
            "{device} {package}: not compared: two sections have the same identity"
        ));
        return;
    }
    let mut moved = false;
    for key in a.keys().chain(b.keys()).copied().collect::<BTreeSet<_>>() {
        let (before, after) = (a.get(key).copied(), b.get(key).copied());
        let first = out.changes.len();
        let mut push = |option: Option<&str>, from: Option<Value>, to: Option<Value>| {
            out.changes.push(Change {
                device: device.to_string(),
                package: package.to_string(),
                section: key.to_string(),
                option: option.map(str::to_string),
                from,
                to,
            });
        };
        match (before, after) {
            (Some(x), Some(y)) => {
                if x.kind != y.kind {
                    let kind = |s: &Section| Some(Value::from(s.kind.clone()));
                    push(Some(".type"), kind(x), kind(y));
                }
                let names: BTreeSet<&String> = x.options.keys().chain(y.options.keys()).collect();
                for name in names {
                    let (from, to) = (x.options.get(name), y.options.get(name));
                    if !same(from, to) {
                        push(Some(name), from.cloned(), to.cloned());
                    }
                }
            }
            (x, y) => push(None, x.map(object), y.map(object)),
        }
        moved |=
            out.changes.len() > first && [before, after].iter().flatten().any(|s| s.positional);
    }
    if moved {
        out.notes.push(format!(
            "{device} {package}: some sections are matched by position, so a change can be a \
             moved section"
        ));
    }
    let common = |list: &[Section], other: &BTreeMap<&str, &Section>| -> Vec<String> {
        list.iter()
            .filter(|s| other.contains_key(s.key.as_str()))
            .map(|s| s.key.clone())
            .collect()
    };
    if package == "firewall" && common(old, &b) != common(new, &a) {
        out.notes.push(format!(
            "{device} {package}: the order of the sections changed"
        ));
    }
}

/// The newest good data of each device after `new`: a failed read or an unreachable device
/// keeps the earlier data, so that a change during an outage is not lost. In the result,
/// `sent_ms` of a record is the time of the snapshot that the record comes from.
#[must_use]
pub fn carry(last: &Snapshot, new: &Snapshot) -> Snapshot {
    let found = pairs(&last.devices, &new.devices);
    let mut devices: Vec<DeviceSnapshot> = new
        .devices
        .iter()
        .zip(&found)
        .map(|(device, index)| {
            merge(
                index.and_then(|i| last.devices.get(i)),
                device,
                new.taken_ms,
            )
        })
        .collect();
    devices.extend(
        last.devices
            .iter()
            .enumerate()
            .filter(|(index, _)| !found.contains(&Some(*index)))
            .map(|(_, device)| device.clone()),
    );
    Snapshot {
        schema: new.schema,
        collector: new.collector.clone(),
        site: new.site.clone(),
        taken_ms: new.taken_ms,
        devices,
    }
}

/// The source was read, or it is absent: both are facts.
fn known(device: &DeviceSnapshot, source: &Source) -> bool {
    !matches!(read(device, source), Side::Unknown(_))
}

/// The part of a device that a comparison uses.
fn compared(device: &DeviceSnapshot) -> DeviceSnapshot {
    let records = device.records.iter().filter(|r| is_compared(&r.source));
    let responses = device.responses.iter().filter(|(s, _)| is_compared(s));
    DeviceSnapshot {
        name: device.name.clone(),
        id: device.id.clone(),
        role: device.role.clone(),
        connect_error: device.connect_error.clone(),
        clock_skew_ms: device.clock_skew_ms,
        planned: Vec::new(),
        records: records.cloned().collect(),
        responses: responses.map(|(s, v)| (s.clone(), v.clone())).collect(),
    }
}

fn merge(old: Option<&DeviceSnapshot>, new: &DeviceSnapshot, taken_ms: u64) -> DeviceSnapshot {
    if new.connect_error.is_some() {
        return compared(old.unwrap_or(new));
    }
    let mut merged = compared(new);
    for record in &mut merged.records {
        record.sent_ms = Some(taken_ms);
    }
    let Some(old) = old.filter(|o| o.connect_error.is_none()) else {
        return merged;
    };
    merged.id = merged.id.or_else(|| old.id.clone());
    for (_, source) in packages() {
        if known(&merged, &source) || !known(old, &source) {
            continue;
        }
        let name = source.name();
        merged.records.retain(|r| r.source != name);
        merged
            .records
            .extend(old.records.iter().find(|r| r.source == name).cloned());
        match old.responses.get(&name) {
            Some(body) => merged.responses.insert(name, body.clone()),
            None => merged.responses.remove(&name),
        };
    }
    merged
}

/// `sent_ms` of the record that gave the newer value of `change`.
#[must_use]
pub fn sent_ms(new: &Snapshot, change: &Change) -> Option<u64> {
    let device = new.devices.iter().find(|d| d.name == change.device)?;
    let source = source_name(&change.package);
    device.records.iter().find(|r| r.source == source)?.sent_ms
}

/// When the older value of `change` was read, if `last` is a result of `carry`.
#[must_use]
pub fn read_ms(last: &Snapshot, new: &Snapshot, change: &Change) -> Option<u64> {
    let found = pairs(&last.devices, &new.devices);
    let position = new.devices.iter().position(|d| d.name == change.device)?;
    let device = last.devices.get((*found.get(position)?)?)?;
    let source = source_name(&change.package);
    device.records.iter().find(|r| r.source == source)?.sent_ms
}
