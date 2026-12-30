//! The closed list of read calls that wrtscope can send. Nothing else can be expressed.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

use serde_json::{Map, Value, json};

use crate::types::IfName;

/// UCI packages that are collected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UciPackage {
    Wireless,
    Network,
    System,
    Dhcp,
    Firewall,
    Usteer,
    Dawn,
    Mwan3,
    Sqm,
    WifiSchedule,
}

impl UciPackage {
    const ALL: [Self; 10] = [
        Self::Wireless,
        Self::Network,
        Self::System,
        Self::Dhcp,
        Self::Firewall,
        Self::Usteer,
        Self::Dawn,
        Self::Mwan3,
        Self::Sqm,
        Self::WifiSchedule,
    ];

    pub(crate) fn config(self) -> &'static str {
        match self {
            Self::Wireless => "wireless",
            Self::Network => "network",
            Self::System => "system",
            Self::Dhcp => "dhcp",
            Self::Firewall => "firewall",
            Self::Usteer => "usteer",
            Self::Dawn => "dawn",
            Self::Mwan3 => "mwan3",
            Self::Sqm => "sqm",
            Self::WifiSchedule => "wifi_schedule",
        }
    }
}

/// Number of a thermal zone or hwmon device. No other number can be expressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SensorIndex {
    S0,
    S1,
    S2,
    S3,
}

impl SensorIndex {
    pub const ALL: [Self; 4] = [Self::S0, Self::S1, Self::S2, Self::S3];
}

/// Wired ports whose link changes are counted. No other name can be expressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NetPort {
    Eth0,
    Eth1,
    Wan,
    Lan1,
    Lan2,
    Lan3,
    Lan4,
}

impl NetPort {
    pub const ALL: [Self; 7] = [
        Self::Eth0,
        Self::Eth1,
        Self::Wan,
        Self::Lan1,
        Self::Lan2,
        Self::Lan3,
        Self::Lan4,
    ];

    /// The port name, as in `network.device.status`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Eth0 => "eth0",
            Self::Eth1 => "eth1",
            Self::Wan => "wan",
            Self::Lan1 => "lan1",
            Self::Lan2 => "lan2",
            Self::Lan3 => "lan3",
            Self::Lan4 => "lan4",
        }
    }
}

/// The address that a router pings. `new` is the only way to make one, so no other text can
/// reach the command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Target(Ipv4Addr);

const PING: &str = "/bin/ping";
/// Five packets, two seconds for each reply, only the statistics.
const PING_OPTIONS: [&str; 5] = ["-c", "5", "-W", "2", "-q"];
const PING_SOURCE: &str = "file.exec:ping ";

impl Target {
    /// `None` for an address that is unspecified, broadcast, multicast or loopback.
    #[must_use]
    pub fn new(address: Ipv4Addr) -> Option<Self> {
        let refused = address.is_unspecified()
            || address.is_broadcast()
            || address.is_multicast()
            || address.is_loopback();
        (!refused).then_some(Self(address))
    }

    /// The whole command line, which rpcd compares with the ACL.
    fn command(self) -> String {
        format!("{PING} {} {self}", PING_OPTIONS.join(" "))
    }

    /// The target in the name of a ping source.
    #[must_use]
    pub fn of_source(name: &str) -> Option<Self> {
        name.strip_prefix(PING_SOURCE)?.parse().ok()
    }
}

impl FromStr for Target {
    type Err = &'static str;

    /// The text of the error never quotes the value.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let address = text.parse().map_err(|_| "must be an IPv4 address")?;
        Self::new(address)
            .ok_or("must not be an unspecified, broadcast, multicast or loopback address")
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// `text` is exactly the command line of the ping of one target.
pub(crate) fn is_ping_command(text: &str) -> bool {
    text.rsplit_once(' ')
        .and_then(|(_, address)| address.parse::<Target>().ok())
        .is_some_and(|target| target.command() == text)
}

/// Exact file paths that are read. No path is ever built from input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProcFile {
    /// `/proc/stat`
    Stat,
    /// `/sys/class/thermal/thermal_zone<n>/temp`
    ThermalTemp(SensorIndex),
    /// `/sys/class/thermal/thermal_zone<n>/type`
    ThermalType(SensorIndex),
    /// `/sys/class/hwmon/hwmon<n>/temp1_input`
    HwmonTemp(SensorIndex),
    /// `/sys/class/hwmon/hwmon<n>/name`
    HwmonName(SensorIndex),
    /// `/sys/class/net/<port>/carrier_changes`
    CarrierChanges(NetPort),
    /// `/sys/class/net/<port>/brport/state`: the spanning tree state of a bridge port
    BridgeState(NetPort),
}

macro_rules! sensor_paths {
    ($i:expr, $before:literal, $after:literal) => {
        [
            concat!($before, "0", $after),
            concat!($before, "1", $after),
            concat!($before, "2", $after),
            concat!($before, "3", $after),
        ][$i as usize]
    };
}

impl ProcFile {
    #[must_use]
    pub fn path(self) -> &'static str {
        match self {
            Self::Stat => "/proc/stat",
            Self::ThermalTemp(i) => sensor_paths!(i, "/sys/class/thermal/thermal_zone", "/temp"),
            Self::ThermalType(i) => sensor_paths!(i, "/sys/class/thermal/thermal_zone", "/type"),
            Self::HwmonTemp(i) => sensor_paths!(i, "/sys/class/hwmon/hwmon", "/temp1_input"),
            Self::HwmonName(i) => sensor_paths!(i, "/sys/class/hwmon/hwmon", "/name"),
            Self::CarrierChanges(port) => match port {
                NetPort::Eth0 => "/sys/class/net/eth0/carrier_changes",
                NetPort::Eth1 => "/sys/class/net/eth1/carrier_changes",
                NetPort::Wan => "/sys/class/net/wan/carrier_changes",
                NetPort::Lan1 => "/sys/class/net/lan1/carrier_changes",
                NetPort::Lan2 => "/sys/class/net/lan2/carrier_changes",
                NetPort::Lan3 => "/sys/class/net/lan3/carrier_changes",
                NetPort::Lan4 => "/sys/class/net/lan4/carrier_changes",
            },
            Self::BridgeState(port) => match port {
                NetPort::Eth0 => "/sys/class/net/eth0/brport/state",
                NetPort::Eth1 => "/sys/class/net/eth1/brport/state",
                NetPort::Wan => "/sys/class/net/wan/brport/state",
                NetPort::Lan1 => "/sys/class/net/lan1/brport/state",
                NetPort::Lan2 => "/sys/class/net/lan2/brport/state",
                NetPort::Lan3 => "/sys/class/net/lan3/brport/state",
                NetPort::Lan4 => "/sys/class/net/lan4/brport/state",
            },
        }
    }
}

/// More than a buffer of 16 MB can hold.
const MAX_LOG_LINES: u32 = 1_000_000;

impl ProcFile {
    /// What the path points to, as an ACL pattern. `/sys/class` has symbolic links only, and
    /// rpcd wants a permission for the link and for its target.
    fn target(self) -> Option<String> {
        let link = self.path().strip_prefix("/sys/class/")?;
        let rest = match link.strip_prefix("net/") {
            Some(_) => link,
            None => link.split_once('/')?.1,
        };
        Some(format!("/sys/devices/*/{rest}"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Source {
    SystemBoard,
    SystemInfo,
    UciConfigs,
    Uci(UciPackage),
    WirelessStatus,
    DeviceStatus,
    InterfaceDump,
    SwitchPorts,
    File(ProcFile),
    DawnHearingMap,
    DawnNetwork,
    UsteerClients,
    /// The BSSID and SSID of each node of other devices. `UsteerClients` has only their names.
    UsteerRemoteInfo,
    Mwan3Status,
    /// The PoE state of `realtek-poe`.
    PoeInfo,
    /// Five pings from the device. It sends traffic, so this is in no plan.
    Ping(Target),
    /// The whole log buffer. Not part of a snapshot.
    Log,
    IwinfoInfo(IfName),
    IwinfoAssoc(IfName),
    IwinfoSurvey(IfName),
    IwinfoTxPower(IfName),
    IwinfoFreqlist(IfName),
    /// The radio leaves its channel for some seconds, so this is in no plan.
    IwinfoScan(IfName),
    HostapdStatus(IfName),
    HostapdClients(IfName),
}

#[derive(Debug, Clone, PartialEq)]
pub struct UbusCall {
    pub object: String,
    pub method: &'static str,
    /// Always a JSON object.
    pub args: Value,
}

impl Source {
    /// The ubus call for this source.
    #[must_use]
    pub fn call(&self) -> UbusCall {
        let (object, method, args) = match self {
            Self::SystemBoard => ("system".into(), "board", json!({})),
            Self::SystemInfo => ("system".into(), "info", json!({})),
            Self::UciConfigs => ("uci".into(), "configs", json!({})),
            Self::Uci(p) => ("uci".into(), "get", json!({ "config": p.config() })),
            Self::WirelessStatus => ("network.wireless".into(), "status", json!({})),
            Self::DeviceStatus => ("network.device".into(), "status", json!({})),
            Self::InterfaceDump => ("network.interface".into(), "dump", json!({})),
            Self::SwitchPorts => (
                "luci".into(),
                "getSwconfigPortState",
                json!({ "switch": "switch0" }),
            ),
            Self::File(f) => ("file".into(), "read", json!({ "path": f.path() })),
            Self::DawnHearingMap => ("dawn".into(), "get_hearing_map", json!({})),
            Self::DawnNetwork => ("dawn".into(), "get_network", json!({})),
            Self::UsteerClients => ("usteer".into(), "get_clients", json!({})),
            Self::UsteerRemoteInfo => ("usteer".into(), "remote_info", json!({})),
            Self::Mwan3Status => ("mwan3".into(), "status", json!({ "section": "interfaces" })),
            Self::PoeInfo => ("poe".into(), "info", json!({})),
            Self::Ping(target) => {
                let mut params: Vec<String> = PING_OPTIONS.map(String::from).into();
                params.push(target.to_string());
                (
                    "file".into(),
                    "exec",
                    json!({ "command": PING, "params": params }),
                )
            }
            // Without `stream: false` the reply is a file descriptor, not data.
            Self::Log => (
                "log".into(),
                "read",
                json!({ "lines": MAX_LOG_LINES, "stream": false }),
            ),
            Self::IwinfoInfo(i) => iwinfo("info", i),
            Self::IwinfoAssoc(i) => iwinfo("assoclist", i),
            Self::IwinfoSurvey(i) => iwinfo("survey", i),
            Self::IwinfoTxPower(i) => iwinfo("txpowerlist", i),
            Self::IwinfoFreqlist(i) => iwinfo("freqlist", i),
            Self::IwinfoScan(i) => iwinfo("scan", i),
            Self::HostapdStatus(i) => (format!("hostapd.{i}"), "get_status", json!({})),
            Self::HostapdClients(i) => (format!("hostapd.{i}"), "get_clients", json!({})),
        };
        UbusCall {
            object,
            method,
            args,
        }
    }

    /// Another call with the same reply, for a device that answers the first one with "invalid
    /// argument". uhttpd adds `ubus_rpc_session` to the arguments of each call, and the
    /// `network.wireless` object of OpenWrt 25.12 refuses an argument that it does not know.
    #[must_use]
    pub fn fallback(&self) -> Option<UbusCall> {
        matches!(self, Self::WirelessStatus).then(|| UbusCall {
            object: "luci-rpc".into(),
            method: "getWirelessDevices",
            args: json!({}),
        })
    }

    /// Stable name used in snapshots, e.g. `system.board`, `uci.wireless`,
    /// `file:/proc/stat`, `iwinfo.survey:phy0-ap0`, `hostapd.get_status:phy0-ap0`.
    #[must_use]
    pub fn name(&self) -> String {
        let of_interface = |method: &str, i: &IfName| format!("{method}:{i}");
        // Used for each look at a reply, so this does not build the call.
        match self {
            Self::Uci(p) => format!("uci.{}", p.config()),
            Self::File(f) => format!("file:{}", f.path()),
            Self::Ping(target) => format!("{PING_SOURCE}{target}"),
            Self::IwinfoInfo(i) => of_interface("iwinfo.info", i),
            Self::IwinfoAssoc(i) => of_interface("iwinfo.assoclist", i),
            Self::IwinfoSurvey(i) => of_interface("iwinfo.survey", i),
            Self::IwinfoTxPower(i) => of_interface("iwinfo.txpowerlist", i),
            Self::IwinfoFreqlist(i) => of_interface("iwinfo.freqlist", i),
            Self::IwinfoScan(i) => of_interface("iwinfo.scan", i),
            Self::HostapdStatus(i) => of_interface("hostapd.get_status", i),
            Self::HostapdClients(i) => of_interface("hostapd.get_clients", i),
            Self::SystemBoard => "system.board".into(),
            Self::SystemInfo => "system.info".into(),
            Self::UciConfigs => "uci.configs".into(),
            Self::WirelessStatus => "network.wireless.status".into(),
            Self::DeviceStatus => "network.device.status".into(),
            Self::InterfaceDump => "network.interface.dump".into(),
            Self::SwitchPorts => "luci.getSwconfigPortState".into(),
            Self::DawnHearingMap => "dawn.get_hearing_map".into(),
            Self::DawnNetwork => "dawn.get_network".into(),
            Self::UsteerClients => "usteer.get_clients".into(),
            Self::UsteerRemoteInfo => "usteer.remote_info".into(),
            Self::Mwan3Status => "mwan3.status".into(),
            Self::PoeInfo => "poe.info".into(),
            Self::Log => "log.read".into(),
        }
    }
}

fn iwinfo(method: &'static str, ifname: &IfName) -> (String, &'static str, Value) {
    (
        "iwinfo".into(),
        method,
        json!({ "device": ifname.as_str() }),
    )
}

/// Sources fetched from every device. `SystemInfo` comes first, because the clock skew is
/// measured there.
#[must_use]
pub fn device_plan() -> Vec<Source> {
    let mut plan = vec![Source::SystemInfo, Source::SystemBoard, Source::UciConfigs];
    plan.extend(UciPackage::ALL.map(Source::Uci));
    plan.extend([
        Source::WirelessStatus,
        Source::DeviceStatus,
        Source::InterfaceDump,
        Source::SwitchPorts,
        Source::File(ProcFile::Stat),
    ]);
    for i in SensorIndex::ALL {
        plan.extend(
            [
                ProcFile::ThermalTemp(i),
                ProcFile::ThermalType(i),
                ProcFile::HwmonTemp(i),
                ProcFile::HwmonName(i),
            ]
            .map(Source::File),
        );
    }
    plan.extend(NetPort::ALL.map(|p| Source::File(ProcFile::CarrierChanges(p))));
    plan.extend(NetPort::ALL.map(|p| Source::File(ProcFile::BridgeState(p))));
    plan.extend([
        Source::DawnHearingMap,
        Source::DawnNetwork,
        Source::UsteerClients,
        Source::UsteerRemoteInfo,
        Source::Mwan3Status,
        Source::PoeInfo,
    ]);
    plan
}

/// Sources of one read of the log: the clocks, the identity of the device, then the log.
#[must_use]
pub fn event_plan() -> Vec<Source> {
    vec![Source::SystemInfo, Source::DeviceStatus, Source::Log]
}

/// Sources fetched for each wireless interface found in `WirelessStatus`.
#[must_use]
pub fn interface_plan(ifname: &IfName) -> Vec<Source> {
    let i = || ifname.clone();
    vec![
        Source::IwinfoInfo(i()),
        Source::IwinfoAssoc(i()),
        Source::IwinfoSurvey(i()),
        Source::IwinfoTxPower(i()),
        Source::IwinfoFreqlist(i()),
        Source::HostapdStatus(i()),
        Source::HostapdClients(i()),
    ]
}

/// Contents of `/usr/share/rpcd/acl.d/wrtscope.json`, built from the sources above. It has
/// one `wrtscope` group with a `read` part and no `write` part. `neighbors` also permits
/// the scan of `collect --neighbors`. `ping` also permits the one ping command of that target.
#[must_use]
pub fn acl(neighbors: bool, ping: Option<Target>) -> Value {
    let mut plan = device_plan();
    plan.extend(event_plan());
    // Stands for every interface: its hostapd object becomes `hostapd.*` below.
    if let Ok(any) = IfName::parse("any") {
        plan.extend(interface_plan(&any));
        plan.extend(neighbors.then_some(Source::IwinfoScan(any)));
    }

    let mut ubus: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
    let mut uci = Vec::new();
    let mut file = Map::new();
    ubus.entry("session".into())
        .or_default()
        .extend(["access", "destroy"]);
    for source in &plan {
        let mut call = source.call();
        match source {
            Source::Uci(p) => uci.push(p.config()),
            Source::File(f) => {
                file.insert(f.path().into(), json!(["read"]));
                file.extend(f.target().map(|t| (t, json!(["read"]))));
            }
            Source::HostapdStatus(_) | Source::HostapdClients(_) => {
                call.object = "hostapd.*".into();
            }
            _ => {}
        }
        for call in [Some(call), source.fallback()].into_iter().flatten() {
            ubus.entry(call.object).or_default().insert(call.method);
        }
    }
    if let Some(target) = ping {
        file.insert(target.command(), json!(["exec"]));
        ubus.entry("file".into()).or_default().insert("exec");
    }

    json!({
        "wrtscope": {
            "description": "Read-only access for wrtscope",
            "read": { "ubus": ubus, "uci": uci, "file": file },
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all_sources() -> Vec<Source> {
        let mut plan = device_plan();
        if let Ok(i) = IfName::parse("phy0-ap0") {
            plan.extend(interface_plan(&i));
        }
        plan
    }

    fn acl_object(object: &str) -> String {
        if object.starts_with("hostapd.") {
            "hostapd.*".into()
        } else {
            object.into()
        }
    }

    #[test]
    fn plans_start_with_system_info_and_names_are_unique() {
        let plan = all_sources();
        assert_eq!(plan.len(), device_plan().len() + 7);
        assert_eq!(plan[0], Source::SystemInfo);
        let names: BTreeSet<String> = plan.iter().map(Source::name).collect();
        assert_eq!(names.len(), plan.len());
        for n in [
            "system.board",
            "uci.wireless",
            "uci.wifi_schedule",
            "file:/proc/stat",
            "file:/sys/class/hwmon/hwmon3/temp1_input",
            "iwinfo.survey:phy0-ap0",
            "hostapd.get_status:phy0-ap0",
            "network.wireless.status",
        ] {
            assert!(names.contains(n), "{n}");
        }
        assert!(plan.iter().all(|s| s.call().args.is_object()));
    }

    #[test]
    fn acl_matches_the_plans_exactly() {
        for neighbors in [false, true] {
            check_acl(neighbors);
        }
    }

    fn check_acl(neighbors: bool) {
        let acl = acl(neighbors, None);
        assert_eq!(acl.as_object().map(Map::len), Some(1));
        let group = &acl["wrtscope"];
        assert!(group.get("write").is_none());
        let read = &group["read"];
        let keys: Vec<&String> = read.as_object().into_iter().flat_map(Map::keys).collect();
        assert_eq!(keys, ["ubus", "uci", "file"]);

        let mut granted = BTreeSet::new();
        for (object, methods) in read["ubus"].as_object().into_iter().flatten() {
            for m in methods.as_array().into_iter().flatten() {
                granted.insert(format!("ubus {object} {}", m.as_str().unwrap_or("")));
            }
        }
        for p in read["uci"].as_array().into_iter().flatten() {
            granted.insert(format!("uci {}", p.as_str().unwrap_or("")));
        }
        for (path, perms) in read["file"].as_object().into_iter().flatten() {
            assert_eq!(perms, &json!(["read"]));
            granted.insert(format!("file {path}"));
        }

        let mut needed: BTreeSet<String> = ["access", "destroy"]
            .map(|m| format!("ubus session {m}"))
            .into();
        let scan = IfName::parse("phy0-ap0")
            .ok()
            .filter(|_| neighbors)
            .map(Source::IwinfoScan);
        assert_eq!(
            granted.contains("ubus iwinfo scan"),
            neighbors,
            "{granted:?}"
        );
        for s in all_sources().into_iter().chain(event_plan()).chain(scan) {
            let c = s.call();
            needed.insert(format!("ubus {} {}", acl_object(&c.object), c.method));
            if let Some(c) = s.fallback() {
                needed.insert(format!("ubus {} {}", c.object, c.method));
            }
            if let Some(p) = c.args.get("config").and_then(Value::as_str) {
                needed.insert(format!("uci {p}"));
            }
            if let Some(p) = c.args.get("path").and_then(Value::as_str) {
                needed.insert(format!("file {p}"));
            }
            if let Source::File(f) = s {
                needed.extend(f.target().map(|t| format!("file {t}")));
            }
        }
        assert_eq!(granted, needed);
    }

    #[test]
    fn a_ping_adds_exactly_one_exec_entry() {
        let target: Target = "192.0.2.1".parse().expect("target");
        for neighbors in [false, true] {
            let (mut with, without) = (acl(neighbors, Some(target)), acl(neighbors, None));
            let read = &mut with["wrtscope"]["read"];
            let entry = read["file"]
                .as_object_mut()
                .and_then(|f| f.remove("/bin/ping -c 5 -W 2 -q 192.0.2.1"));
            assert_eq!(entry, Some(json!(["exec"])));
            assert_eq!(read["ubus"]["file"], json!(["exec", "read"]));
            read["ubus"]["file"] = json!(["read"]);
            // Nothing else differs, so no other entry can execute.
            assert_eq!(with.to_string(), without.to_string());
        }
    }

    #[test]
    fn link_targets() {
        for (file, target) in [
            (ProcFile::Stat, None),
            (
                ProcFile::CarrierChanges(NetPort::Lan1),
                Some("/sys/devices/*/net/lan1/carrier_changes"),
            ),
            (
                ProcFile::BridgeState(NetPort::Wan),
                Some("/sys/devices/*/net/wan/brport/state"),
            ),
            (
                ProcFile::ThermalTemp(SensorIndex::S0),
                Some("/sys/devices/*/thermal_zone0/temp"),
            ),
            (
                ProcFile::HwmonName(SensorIndex::S3),
                Some("/sys/devices/*/hwmon3/name"),
            ),
        ] {
            assert_eq!(file.target().as_deref(), target);
        }
    }

    #[test]
    fn acl_has_no_write_method() {
        let forbidden = [
            "set",
            "commit",
            "apply",
            "delete",
            "add",
            "write",
            "exec",
            "reboot",
            "del_client",
            "switch_chan",
            "add_mac",
            "reload_config",
            "up",
            "down",
            "kick",
            "sendframe",
            "manage",
        ];
        let both = [acl(false, None), acl(true, None)];
        for (_, methods) in both
            .iter()
            .filter_map(|a| a["wrtscope"]["read"]["ubus"].as_object())
            .flatten()
        {
            for m in methods.as_array().into_iter().flatten() {
                assert!(!forbidden.contains(&m.as_str().unwrap_or("")), "{m}");
            }
        }
    }
}
