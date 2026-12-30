//! `wrtscope inspect`: tables from the newest snapshot.

use std::fmt::Write as _;

use anyhow::{Result, bail};
use clap::ValueEnum;
use serde_json::{Map, Value};
use wrtscope::ports::switch_ports;
use wrtscope::radio::{Air, Missing, Radio, radios, reply};
use wrtscope::record::DeviceSnapshot;
use wrtscope::registry::{Source, UciPackage};
use wrtscope::terminal::sanitize;
use wrtscope::types::utc;
use wrtscope::uci;

use super::diff::scrub;
use super::{CLEAN, Ctx, json};

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(super) enum Table {
    Radios,
    Ports,
    Clients,
    Wlans,
    Devices,
    /// Each of the other tables
    All,
}

impl Table {
    const EACH: [Self; 5] = [
        Self::Devices,
        Self::Radios,
        Self::Wlans,
        Self::Clients,
        Self::Ports,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::Radios => "radios",
            Self::Ports => "ports",
            Self::Clients => "clients",
            Self::Wlans => "wlans",
            Self::Devices => "devices",
            Self::All => "all",
        }
    }

    /// The columns after DEVICE.
    fn columns(self) -> &'static [&'static str] {
        match self {
            Self::Radios => &["RADIO", "BAND", "CONFIG", "NOW", "TXPOWER", "AIR", "SSIDS"],
            Self::Ports => &["PORT", "LINK", "SPEED", "PEER-MAX"],
            Self::Clients => &["IFNAME", "MAC", "SIGNAL", "NOISE", "RX", "TX", "CONNECTED"],
            Self::Wlans => &[
                "RADIO",
                "IFNAME",
                "SSID",
                "MODE",
                "ENCRYPTION",
                "AIR",
                "CLIENTS",
            ],
            Self::Devices => &["ROLE", "BOARD", "VERSION", "UPTIME", "SKEW-MS"],
            Self::All => &[],
        }
    }
}

type Row = Vec<Option<String>>;

/// The rows of one device, and why some of its data is missing.
#[derive(Default)]
struct Read {
    rows: Vec<Row>,
    problems: Vec<String>,
}

impl Read {
    fn problem(&mut self, why: String) {
        if !self.problems.contains(&why) {
            self.problems.push(why);
        }
    }

    /// `None` for an absent source, and for one that could not be read, which is noted.
    fn get<'a>(&mut self, device: &'a DeviceSnapshot, source: &Source) -> Option<&'a Value> {
        match reply(device, source) {
            Ok(body) => Some(body),
            Err(Missing::Absent) => None,
            Err(Missing::Unknown(why)) => {
                self.problem(why);
                None
            }
        }
    }

    /// The array `name` of a reply.
    fn array<'a>(
        &mut self,
        device: &'a DeviceSnapshot,
        source: &Source,
        name: &str,
    ) -> Option<&'a Vec<Value>> {
        let body = self.get(device, source)?;
        let array = body.get(name).and_then(Value::as_array);
        if array.is_none() {
            self.problem(format!("{}: unexpected shape", source.name()));
        }
        array
    }

    fn radios(&mut self, device: &DeviceSnapshot) -> Vec<Radio> {
        radios(device).unwrap_or_else(|why| {
            self.problem(why);
            Vec::new()
        })
    }
}

fn text(value: Option<&Value>) -> Option<String> {
    value.and_then(uci::text).filter(|t| !t.is_empty())
}

fn pair(a: Option<String>, b: Option<String>) -> Option<String> {
    if a.is_none() && b.is_none() {
        return None;
    }
    let or_dash = |v: Option<String>| v.unwrap_or_else(|| "-".to_string());
    Some(format!("{}/{}", or_dash(a), or_dash(b)))
}

/// `3d4h`, `4h5m` or `5m`.
fn duration(seconds: u64) -> String {
    let (days, hours, minutes) = (seconds / 86_400, seconds / 3600 % 24, seconds / 60 % 60);
    match (days, hours) {
        (0, 0) => format!("{minutes}m"),
        (0, _) => format!("{hours}h{minutes}m"),
        _ => format!("{days}d{hours}h"),
    }
}

/// The state of a set of interfaces: the most active one counts.
fn air<'a>(states: impl Iterator<Item = &'a Air>) -> &'static str {
    let rank = |air: &Air| match air {
        Air::On => 3,
        Air::Starting(_) => 2,
        Air::Unknown(_) => 1,
        Air::Off => 0,
    };
    match states.map(rank).max() {
        Some(3) => "on",
        Some(2) => "starting",
        Some(1) => "unknown",
        _ => "off",
    }
}

fn radio_rows(device: &DeviceSnapshot, read: &mut Read) {
    for radio in read.radios(device) {
        // A failed read gives its own reason.
        let wireless = Source::Uci(UciPackage::Wireless);
        if radio.uci.is_none() && read.get(device, &wireless).is_some() {
            read.problem(format!("{}: no uci.wireless section", radio.name));
        }
        for iface in &radio.ifaces {
            if let Air::Unknown(why) = &iface.air {
                read.problem(why.clone());
            }
            if let Some(ifname) = &iface.ifname {
                read.get(device, &Source::IwinfoInfo(ifname.clone()));
            }
        }
        let now = &radio.operating;
        let mut ssids: Vec<&str> = radio
            .ifaces
            .iter()
            .filter_map(|i| i.ssid.as_deref())
            .collect();
        ssids.dedup();
        let number = |n: Option<i64>| n.map(|n| n.to_string());
        let row = vec![
            Some(radio.name.clone()),
            now.band
                .map(|b| b.as_str().to_string())
                .or_else(|| radio.option("band")),
            pair(radio.option("channel"), radio.option("htmode")),
            pair(
                now.channel.map(|n| n.to_string()),
                now.width.map(|n| n.to_string()),
            ),
            pair(number(now.txpower_dbm), number(now.max_txpower_dbm)),
            Some(air(radio.ifaces.iter().map(|i| &i.air)).to_string()),
            Some(ssids.join(",")).filter(|s| !s.is_empty()),
        ];
        read.rows.push(row);
    }
}

fn wlan_rows(device: &DeviceSnapshot, read: &mut Read) {
    for radio in read.radios(device) {
        for iface in radio.ifaces {
            if let Air::Unknown(why) = &iface.air {
                read.problem(why.clone());
            }
            let clients = iface.ifname.as_ref().and_then(|ifname| {
                let source = Source::IwinfoAssoc(ifname.clone());
                read.array(device, &source, "results")
                    .map(|r| r.len().to_string())
            });
            // Only hostapd tells whether an interface transmits, and it serves only APs.
            let state = (iface.mode == "ap").then(|| air([&iface.air].into_iter()).to_string());
            let row = vec![
                Some(radio.name.clone()),
                iface.ifname.map(|i| i.to_string()),
                iface.ssid,
                Some(iface.mode),
                text(iface.config.get("encryption")),
                state,
                clients,
            ];
            read.rows.push(row);
        }
    }
}

fn client_rows(device: &DeviceSnapshot, read: &mut Read) {
    // iwinfo writes 0 for a value that the driver does not report.
    let level = |v: Option<&Value>| {
        v.and_then(Value::as_i64)
            .filter(|n| *n != 0)
            .map(|n| n.to_string())
    };
    // kbit/s.
    let rate = |v: Option<&Value>| {
        v.and_then(|v| v.get("rate")?.as_u64())
            .filter(|n| *n > 0)
            .map(|n| format!("{}.{}", n / 1000, n % 1000 / 100))
    };
    for radio in read.radios(device) {
        for ifname in radio.ifaces.into_iter().filter_map(|i| i.ifname) {
            let source = Source::IwinfoAssoc(ifname.clone());
            for client in read.array(device, &source, "results").into_iter().flatten() {
                let row = vec![
                    Some(ifname.to_string()),
                    text(client.get("mac")),
                    level(client.get("signal")),
                    level(client.get("noise")),
                    rate(client.get("rx")),
                    rate(client.get("tx")),
                    client
                        .get("connected_time")
                        .and_then(Value::as_u64)
                        .map(duration),
                ];
                read.rows.push(row);
            }
        }
    }
}

/// The highest speed in a list such as `["100baseT-F", "1000baseT-F"]`.
fn max_speed(modes: Option<&Value>) -> Option<String> {
    modes?
        .as_array()?
        .iter()
        .filter_map(|m| m.as_str()?.split_once("base")?.0.parse::<u64>().ok())
        .max()
        .map(|n| n.to_string())
}

fn up_down(value: Option<&Value>) -> Option<String> {
    value
        .and_then(Value::as_bool)
        .map(|up| if up { "up" } else { "down" }.to_string())
}

fn port_rows(device: &DeviceSnapshot, read: &mut Read) {
    if let Some(status) = read.get(device, &Source::DeviceStatus) {
        match status.as_object() {
            Some(entries) => {
                for (name, port) in entries {
                    if !port.get("link-supported").is_some_and(Value::is_array) {
                        continue;
                    }
                    let row = vec![
                        Some(name.clone()),
                        up_down(port.get("carrier")),
                        text(port.get("speed")),
                        max_speed(port.get("link-partner-advertising")),
                    ];
                    read.rows.push(row);
                }
            }
            None => read.problem("network.device.status: unexpected shape".to_string()),
        }
    }
    let ports = match switch_ports(device) {
        Ok(ports) => ports,
        Err(Missing::Absent) => return,
        Err(Missing::Unknown(why)) => return read.problem(why),
    };
    for (number, port) in ports {
        let link = port.get("link").and_then(Value::as_bool);
        let duplex = port.get("duplex").and_then(Value::as_bool);
        let speed = port
            .get("speed")
            .and_then(Value::as_u64)
            .filter(|n| *n > 0 && link == Some(true))
            .map(|n| match duplex {
                Some(true) => format!("{n}F"),
                Some(false) => format!("{n}H"),
                None => n.to_string(),
            });
        let row = vec![
            Some(format!("switch:{number}")),
            up_down(port.get("link")),
            speed,
            None,
        ];
        read.rows.push(row);
    }
}

fn device_row(device: &DeviceSnapshot, read: &mut Read) {
    let board = read.get(device, &Source::SystemBoard);
    let info = read.get(device, &Source::SystemInfo);
    let row = vec![
        Some(device.role.clone()),
        text(board.and_then(|b| b.get("board_name"))),
        text(board.and_then(|b| b.get("release")?.get("version"))),
        info.and_then(|i| i.get("uptime")?.as_u64()).map(duration),
        device.clock_skew_ms.map(|n| n.to_string()),
    ];
    read.rows.push(row);
}

fn read_device(table: Table, device: &DeviceSnapshot) -> Read {
    let mut read = Read::default();
    if let Some(error) = &device.connect_error {
        read.problem(format!("no connection: {error}"));
        if !matches!(table, Table::Devices) {
            return read;
        }
    }
    match table {
        Table::Radios => radio_rows(device, &mut read),
        Table::Ports => port_rows(device, &mut read),
        Table::Clients => client_rows(device, &mut read),
        Table::Wlans => wlan_rows(device, &mut read),
        Table::Devices => device_row(device, &mut read),
        Table::All => {}
    }
    if let Some(error) = &device.connect_error {
        // Every source repeats this reason.
        read.problems = vec![format!("no connection: {error}")];
    }
    for row in &mut read.rows {
        row.insert(0, Some(device.name.clone()));
    }
    read
}

/// Aligned columns without trailing spaces.
pub(super) fn write_table(out: &mut String, rows: &[Vec<String>]) -> Result<()> {
    let mut widths: Vec<usize> = Vec::new();
    for row in rows {
        widths.resize(widths.len().max(row.len()), 0);
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.chars().count());
        }
    }
    for row in rows {
        let mut line = String::new();
        for (cell, width) in row.iter().zip(&widths) {
            write!(line, "{cell:width$}  ")?;
        }
        writeln!(out, "{}", line.trim_end())?;
    }
    Ok(())
}

/// One table of all devices.
struct Filled {
    columns: Vec<&'static str>,
    rows: Vec<Row>,
    /// Device, and why some of its data is missing.
    unread: Vec<(String, String)>,
}

impl Filled {
    fn new(table: Table, devices: &[&DeviceSnapshot]) -> Self {
        let mut out = Self {
            columns: std::iter::once("DEVICE")
                .chain(table.columns().iter().copied())
                .collect(),
            rows: Vec::new(),
            unread: Vec::new(),
        };
        for device in devices {
            let read = read_device(table, device);
            out.rows.extend(read.rows);
            if !read.problems.is_empty() {
                out.unread
                    .push((device.name.clone(), read.problems.join("; ")));
            }
        }
        out
    }

    fn json(self) -> Map<String, Value> {
        let rows: Vec<Map<String, Value>> = self
            .rows
            .into_iter()
            .map(|row| {
                self.columns
                    .iter()
                    .zip(row)
                    .map(|(name, cell)| (name.to_ascii_lowercase(), Value::from(cell)))
                    .collect()
            })
            .collect();
        let unread: Vec<Value> = self
            .unread
            .into_iter()
            .map(|(device, reason)| serde_json::json!({"device": device, "reason": reason}))
            .collect();
        Map::from_iter([
            ("rows".to_string(), Value::from(rows)),
            ("unread".to_string(), Value::from(unread)),
        ])
    }

    fn write(self, out: &mut String) -> Result<()> {
        let header = self.columns.iter().map(|c| (*c).to_string()).collect();
        let mut lines: Vec<Vec<String>> = vec![header];
        lines.extend(self.rows.into_iter().map(|row| {
            row.into_iter()
                .map(|cell| cell.map_or("-".to_string(), |c| sanitize(&scrub(&c))))
                .collect()
        }));
        write_table(out, &lines)?;
        for (device, reason) in self.unread {
            writeln!(out, "{}", sanitize(&scrub(&format!("{device}: {reason}"))))?;
        }
        Ok(())
    }
}

pub(super) fn run(
    ctx: &Ctx,
    out: &mut String,
    table: Table,
    device: Option<&str>,
    as_json: bool,
) -> Result<u8> {
    let (store, list) = ctx.snapshots()?;
    let Some(newest) = list.last() else {
        bail!("no snapshot is recorded");
    };
    ctx.step(&format!("loading {}", newest.path.display()));
    let snapshot = store.load(newest)?;
    let devices: Vec<&DeviceSnapshot> = snapshot
        .devices
        .iter()
        .filter(|d| device.is_none_or(|name| d.name == name))
        .collect();
    if let Some(name) = device
        && devices.is_empty()
    {
        bail!("no device {name:?} is in the newest snapshot");
    }

    let time = utc(snapshot.taken_ms);
    let all = matches!(table, Table::All);
    let tables = if all {
        &Table::EACH[..]
    } else {
        std::slice::from_ref(&table)
    };
    if as_json {
        let mut value = Map::from_iter([("snapshot".to_string(), Value::from(time))]);
        for table in tables {
            let body = Filled::new(*table, &devices).json();
            if all {
                value.insert(table.name().to_string(), Value::Object(body));
            } else {
                value.extend(body);
            }
        }
        json(out, &value)?;
    } else {
        writeln!(out, "snapshot: {time}")?;
        for table in tables {
            if all {
                writeln!(out, "\n{}:", table.name())?;
            }
            Filled::new(*table, &devices).write(out)?;
        }
    }
    Ok(CLEAN)
}
