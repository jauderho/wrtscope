//! One approved change on one device, with the rollback of the device armed. No I/O of its own:
//! the device, the clock and the record are parameters, so that tests can break each step.
//!
//! `confirm` is sent only after every check passed. Any doubt ends in the old config, or in an
//! open change that blocks the next one.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::action::{
    Channel, OldRates, Power, RadioName, Refuse, Setting, WriteCall, channel_of, setting_like,
};
use crate::fingerprint::Fingerprinter;
use crate::propose::{address, config_hash, config_hash_with};
use crate::radio::{op_class_width, width};
use crate::record::FetchOutcome;
use crate::registry::{Source, UciPackage};
use crate::transport::Fetcher;
use crate::types::{IfName, Mac};
use crate::uci::{self, Section};

/// Time between two looks at the radio.
const POLL: Duration = Duration::from_secs(3);
/// The radio must pass this many looks in a row.
const PASSES: u32 = 3;
/// Time that is kept free before the end of the timer, to confirm or to roll back.
const MARGIN_S: u32 = 20;
/// The device may need this long after the timer to restore the files.
const GRACE_S: u32 = 10;
/// How long the old radio setup gets to come back after a rollback.
const RETURN_S: u32 = 60;
/// A driver can round the power down by this much.
const POWER_SLACK_DB: i64 = 3;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum WriteError {
    #[error("refused by the device")]
    Refused,
    /// rpcd has nothing staged, or no rollback is pending.
    #[error("the device has nothing to do")]
    NoData,
    /// It is not known whether the device did it.
    #[error("{0}")]
    Failed(String),
}

/// A session that can write. Only `transport` and tests implement it.
pub trait Writer: Fetcher {
    fn write(&self, call: &WriteCall) -> Result<(), WriteError>;
}

pub trait Clock {
    /// Seconds since some start. Never goes back.
    fn seconds(&self) -> u32;
    fn sleep(&self, time: Duration);
}

/// Exactly what the person approved.
#[derive(Debug, Clone, PartialEq)]
pub struct Order {
    pub radio: RadioName,
    pub from: Setting,
    pub to: Setting,
    /// The config that the approval is about. `None` for an undo: only the changed option must
    /// have the value that wrtscope set.
    pub config: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum End {
    /// Nothing was put in effect.
    NotStarted(String),
    Kept,
    /// The old config is back. The text says why.
    RolledBack(String),
    /// The state of the device is not known, or not what anybody asked for.
    Open(String),
}

/// Timer of the rollback, from the channel and the width in MHz after the change. A radar channel
/// is silent for 60 seconds first, and for 10 minutes at 5600 to 5650 MHz. One radar channel in
/// the block is enough. At 160 MHz the blocks are 36-64, 100-128 and 149-177.
#[must_use]
pub fn timeout_s(channel: Channel, width: u64) -> u32 {
    let Channel::Fixed(n) = channel else {
        return 780;
    };
    match n {
        // 2.4 GHz, and the channels from 149.
        ..=14 | 149.. => 90,
        36..=64 if width >= 160 => 180,
        _ if width >= 160 => 780,
        15..=48 => 90,
        116..=128 => 780,
        _ => 180,
    }
}

/// The timer for a change of `radio` to `to`. The config gives what `to` does not say.
/// When it is not known, the slowest answer counts.
#[must_use]
pub fn timer_s(sections: &[Section], radio: &RadioName, to: &Setting) -> u32 {
    let channel = || channel_of(sections, radio).unwrap_or(Channel::Auto);
    let wide = || {
        let mode = sections
            .iter()
            .find(|s| s.kind == "wifi-device" && s.key == radio.as_str())
            .and_then(|s| uci::text(s.options.get("htmode")?));
        mode.and_then(|m| width(&m)).unwrap_or(160)
    };
    match to {
        Setting::Channel(to) => timeout_s(*to, wide()),
        Setting::Width(mode) => timeout_s(channel(), mode.width()),
        Setting::Power(_) | Setting::Refuse(_) | Setting::OldRates(_) => {
            timeout_s(channel(), wide())
        }
    }
}

const REFUSED: &str = "refused by the ACL";

fn read(device: &impl Fetcher, source: &Source) -> Result<Value, String> {
    let fetched = device.fetch(source);
    match (fetched.record.outcome, fetched.body) {
        (FetchOutcome::Ok, Some(body)) => Ok(body),
        (FetchOutcome::Absent, _) => Err(format!("{} is absent", source.name())),
        (FetchOutcome::Denied, _) => Err(format!("{}: {REFUSED}", source.name())),
        (FetchOutcome::Failed { reason }, _) => Err(format!("{}: {reason}", source.name())),
        (FetchOutcome::Ok, None) => Err(format!("{}: no reply", source.name())),
    }
}

fn wireless(device: &impl Fetcher, secrets: &Fingerprinter) -> Result<Vec<Section>, String> {
    let mut body = read(device, &Source::Uci(UciPackage::Wireless))?;
    secrets.protect(&mut body);
    uci::sections(&body).ok_or_else(|| "uci.wireless: unexpected shape".to_string())
}

/// What hostapd says about one interface.
struct OnAir {
    channel: u64,
    /// In MHz. `None` when hostapd does not tell it.
    width: Option<u64>,
    /// In dBm. `None` when it was not asked for, or iwinfo does not tell it.
    txpower: Option<i64>,
    /// `rssi_reject_assoc_rssi` that netifd gave to hostapd. hostapd itself does not tell it.
    refuse: Option<i64>,
    /// `legacy_rates`, from the same place.
    old_rates: Option<bool>,
}

/// Each interface of `radio`. `Err` when one of them does not transmit. `power` also asks
/// iwinfo for the power, which only a change of the power needs.
fn on_air(device: &impl Fetcher, radio: &RadioName, power: bool) -> Result<Vec<OnAir>, String> {
    let status = read(device, &Source::WirelessStatus)?;
    let body = status.get(radio.as_str());
    let ifaces = body
        .and_then(|r| r.get("interfaces")?.as_array())
        .ok_or("the radio is not in network.wireless.status")?;
    let refuse = body
        .and_then(|r| r.get("config")?.get("rssi_reject_assoc_rssi"))
        .and_then(|v| v.as_i64().or_else(|| v.as_str()?.parse().ok()));
    let old_rates = body
        .and_then(|r| r.get("config")?.get("legacy_rates"))
        .and_then(uci::boolean);
    let mut out = Vec::new();
    for iface in ifaces {
        let name = iface
            .get("ifname")
            .and_then(Value::as_str)
            .and_then(|n| IfName::parse(n).ok())
            .ok_or("an interface has no name yet")?;
        let hostapd = read(device, &Source::HostapdStatus(name.clone()))?;
        let cac = hostapd.get("dfs").and_then(|d| d.get("cac_active"));
        let state = hostapd.get("status").and_then(Value::as_str);
        if state != Some("ENABLED") || cac.and_then(Value::as_bool) == Some(true) {
            return Err(format!("{name} is not on air"));
        }
        let channel = hostapd.get("channel").and_then(Value::as_u64);
        let class = hostapd.get("op_class").and_then(Value::as_u64);
        out.push(OnAir {
            channel: channel.ok_or_else(|| format!("{name}: the channel is not known"))?,
            width: class.and_then(op_class_width),
            txpower: power.then(|| txpower(device, name)).flatten(),
            refuse,
            old_rates,
        });
    }
    if out.is_empty() {
        return Err("the radio has no interface".to_string());
    }
    Ok(out)
}

/// iwinfo writes 0 for a value that the driver does not report.
fn txpower(device: &impl Fetcher, name: IfName) -> Option<i64> {
    let info = read(device, &Source::IwinfoInfo(name)).ok()?;
    info.get("txpower")?.as_i64().filter(|dbm| *dbm > 0)
}

/// Every radio that is not disabled is on air. A device without Wi-Fi passes.
pub fn all_on_air(device: &impl Fetcher) -> Result<(), String> {
    let status = match read(device, &Source::WirelessStatus) {
        Ok(status) => status,
        Err(why) if why.ends_with(" is absent") => return Ok(()),
        Err(why) => return Err(why),
    };
    let radios = status
        .as_object()
        .ok_or("network.wireless.status: unexpected shape")?;
    for (name, body) in radios {
        if body.get("disabled").and_then(uci::boolean) == Some(true) {
            continue;
        }
        let radio = RadioName::parse(name).ok_or("the name of a radio is not usual")?;
        on_air(device, &radio, false).map_err(|why| format!("{name}: {why}"))?;
    }
    Ok(())
}

/// The radio does what `to` asks for. `channel` is the `channel` option in the config.
fn as_wanted(
    air: &[OnAir],
    to: &Setting,
    channel: Option<Channel>,
    undo: bool,
) -> Result<(), String> {
    let on = |want: u16| match air.iter().find(|a| a.channel != u64::from(want)) {
        Some(a) => Err(format!(
            "the radio is on channel {} and not on {want}",
            a.channel
        )),
        None => Ok(()),
    };
    match to {
        Setting::Channel(Channel::Fixed(want)) => on(*want),
        Setting::Channel(Channel::Auto) => Ok(()),
        Setting::Width(mode) => {
            let want = mode.width();
            for a in air {
                let got = a.width.ok_or("the width is not known")?;
                // An undo restores the old text. With neighbors near, hostapd uses 20 MHz at
                // 2.4 GHz although the config asks for 40. So a smaller width is also right.
                if got > want || (got < want && !undo) {
                    return Err(format!("the radio is {got} MHz wide and not {want}"));
                }
            }
            match channel {
                // That fallback can also select another channel, so an undo does not look at it.
                Some(Channel::Fixed(n)) if !undo => on(n),
                _ => Ok(()),
            }
        }
        // An undo can restore an option that is not set, and then there is no number to compare.
        Setting::Power(_) if undo => Ok(()),
        Setting::Refuse(refuse) => {
            let want = match refuse {
                Refuse::Never => None,
                Refuse::Below(n) => Some(i64::from(*n)),
            };
            if air.iter().any(|a| a.refuse != want) {
                return Err("the limit for weak clients is not in effect".to_string());
            }
            match channel {
                Some(Channel::Fixed(n)) if !undo => on(n),
                _ => Ok(()),
            }
        }
        Setting::OldRates(rates) => {
            let want = *rates == OldRates::On;
            if air.iter().any(|a| a.old_rates != Some(want)) {
                return Err("the new legacy_rates is not in effect".to_string());
            }
            match channel {
                Some(Channel::Fixed(n)) if !undo => on(n),
                _ => Ok(()),
            }
        }
        Setting::Power(power) => {
            if let Power::Dbm(want) = power {
                let want = i64::from(*want);
                for a in air {
                    let got = a.txpower.ok_or("the power on air is not known")?;
                    if got > want || got < want - POWER_SLACK_DB {
                        return Err(format!("the radio sends with {got} dBm and not {want}"));
                    }
                }
            }
            match channel {
                Some(Channel::Fixed(n)) => on(n),
                _ => Ok(()),
            }
        }
    }
}

/// Less power can only be set on a radio that is known to send with more.
fn above(air: &[OnAir], want: u8) -> Result<(), String> {
    for a in air {
        let got = a.txpower.ok_or("the power on air is not known")?;
        if got <= i64::from(want) {
            return Err(format!(
                "the radio sends with {got} dBm, which is not above {want}"
            ));
        }
    }
    Ok(())
}

struct Run<'a, W, C> {
    device: &'a W,
    clock: &'a C,
    secrets: &'a Fingerprinter,
    order: &'a Order,
    /// Number of interfaces that were on air before.
    before: usize,
    old: String,
    new: String,
    /// The `channel` option before. A change of the width does not touch it.
    channel: Option<Channel>,
    timeout_s: u32,
}

impl<W: Writer, C: Clock> Run<'_, W, C> {
    /// The radio does what was approved, and the config has this change and no other.
    fn check(&self) -> Result<(), String> {
        let found = config_hash(&wireless(self.device, self.secrets)?);
        if found != self.new {
            return Err(EDITED.to_string());
        }
        let power = matches!(self.order.to, Setting::Power(_));
        let now = on_air(self.device, &self.order.radio, power)?;
        if now.len() != self.before {
            return Err("not every interface is back".to_string());
        }
        let undo = self.order.config.is_none();
        as_wanted(&now, &self.order.to, self.channel, undo)
    }

    /// Looks until the radio passed several times in a row, or the time is over.
    fn healthy(&self, end: u32) -> Result<(), String> {
        let mut passes = 0;
        let mut last = "no check could run".to_string();
        while self.clock.seconds() < end {
            self.clock.sleep(POLL);
            match self.check() {
                Ok(()) => passes += 1,
                Err(why) if why == EDITED => return Err(why),
                Err(why) => {
                    passes = 0;
                    last = why;
                }
            }
            if passes == PASSES {
                return Ok(());
            }
        }
        Err(last)
    }

    /// Asks for the old config, and does not believe it before it is read.
    fn back_out(&self, why: String, timer_end: u32) -> End {
        if self.device.write(&WriteCall::Rollback).is_err() {
            // The timer of the device does it.
            self.wait_until(timer_end + GRACE_S);
        }
        self.settle(why)
    }

    fn wait_until(&self, end: u32) {
        while self.clock.seconds() < end {
            self.clock.sleep(POLL);
        }
    }

    /// Reads which config is in effect.
    fn settle(&self, why: String) -> End {
        let end = self.clock.seconds().saturating_add(RETURN_S);
        loop {
            // Refused while the timer runs. Then the staged value is in effect anyway.
            let _ = self.device.write(&WriteCall::Revert);
            let now = wireless(self.device, self.secrets).map(|s| config_hash(&s));
            let last = match now {
                Ok(found) if found == self.old => {
                    match on_air(self.device, &self.order.radio, false) {
                        Ok(_) => return End::RolledBack(why),
                        Err(e) => format!("the old config is back, but {e}"),
                    }
                }
                Ok(found) if found == self.new => "the device kept the new config".to_string(),
                Ok(_) => "the config is neither the old nor the new one".to_string(),
                // The same call was permitted before.
                Err(e) if e.ends_with(REFUSED) => {
                    "the login ended, as after a restart of the device or of rpcd. After a restart \
                     there is no rollback, and the new config can stay"
                        .to_string()
                }
                Err(e) => format!("the config cannot be read: {e}"),
            };
            if self.clock.seconds() >= end {
                return End::Open(format!("{why}; {last}"));
            }
            self.clock.sleep(POLL);
        }
    }
}

const EDITED: &str = "someone else changed the Wi-Fi config at the same time";

/// Runs `order`. `others` says whether the other devices are healthy; it is asked before and
/// after. `begin` gets the timer of the rollback. It must write the change to disk, and nothing is
/// applied when it fails.
pub fn run(
    device: &impl Writer,
    clock: &impl Clock,
    secrets: &Fingerprinter,
    order: &Order,
    others: &mut dyn FnMut() -> Result<(), String>,
    begin: &mut dyn FnMut(u32) -> Result<(), String>,
) -> End {
    let prepared = (|| {
        let sections = wireless(device, secrets)?;
        let old = config_hash(&sections);
        if setting_like(&sections, &order.radio, &order.to) != Some(order.from) {
            let address = address(&order.radio, &order.to);
            return Err(match order.from {
                Setting::Power(Power::Unset) | Setting::Refuse(Refuse::Never) => {
                    format!("{address} is set now")
                }
                from => format!("{address} is not {from} any more"),
            });
        }
        if order.config.as_ref().is_some_and(|c| *c != old) {
            return Err("the Wi-Fi config was edited after the proposal".to_string());
        }
        let channel = channel_of(&sections, &order.radio);
        // An undo must also work on a radio that is not on air.
        let power = matches!(order.to, Setting::Power(_));
        let before = match on_air(device, &order.radio, power) {
            Ok(before) => {
                if order.config.is_some() {
                    match order.to {
                        // Without the width before, the width after cannot be checked.
                        Setting::Width(_) => as_wanted(&before, &order.from, channel, false)?,
                        Setting::Power(Power::Dbm(want)) => above(&before, want)?,
                        _ => {}
                    }
                }
                before.len()
            }
            Err(why) if order.config.is_some() => return Err(why),
            Err(_) => enabled(&sections, &order.radio),
        };
        others()?;
        Ok(Run {
            device,
            clock,
            secrets,
            order,
            before,
            old,
            new: config_hash_with(&sections, &order.radio, &order.to),
            channel,
            timeout_s: timer_s(&sections, &order.radio, &order.to),
        })
    })();
    let run = match prepared {
        Ok(run) => run,
        Err(why) => return End::NotStarted(why),
    };
    let stage = WriteCall::Set {
        radio: order.radio.clone(),
        value: order.to,
    };
    // Staged values belong to this session, and go away with it.
    if let Err(e) = device.write(&stage) {
        return End::NotStarted(format!("the value cannot be staged: {e}"));
    }
    if let Err(why) = begin(run.timeout_s) {
        return End::NotStarted(why);
    }

    let timeout_s = run.timeout_s;
    let timer_end = clock.seconds().saturating_add(timeout_s);
    match device.write(&WriteCall::Apply { timeout_s }) {
        Ok(()) => {}
        Err(WriteError::Failed(why)) => {
            // It can be in effect. The order of the two calls is safe: a rollback without an
            // apply does nothing.
            return run.back_out(format!("apply: {why}"), timer_end);
        }
        Err(e) => {
            return End::NotStarted(format!(
                "apply: {e}. Another change can be waiting for its confirmation"
            ));
        }
    }
    let healthy = run
        .healthy(timer_end.saturating_sub(MARGIN_S))
        .and_then(|()| others())
        // The other devices took time, and the config can have changed.
        .and_then(|()| run.check())
        .and_then(|()| {
            if clock.seconds() < timer_end.saturating_sub(MARGIN_S / 2) {
                Ok(())
            } else {
                Err("the checks took too long".to_string())
            }
        });
    if let Err(why) = healthy {
        return run.back_out(why, timer_end);
    }
    let confirmed = device.write(&WriteCall::Confirm);
    if let Err(e) = confirmed {
        // Restored already, or the answer was lost. Only the config can tell, after the timer.
        run.wait_until(timer_end + GRACE_S);
        return run.settle(format!("confirm: {e}"));
    }
    match run.check() {
        Ok(()) => End::Kept,
        Err(why) => End::Open(format!("confirmed, but {why}")),
    }
}

/// How many interfaces of `radio` are enabled in the config.
fn enabled(sections: &[Section], radio: &RadioName) -> usize {
    sections
        .iter()
        .filter(|s| s.kind == "wifi-iface")
        .filter(|s| {
            let of = s.options.get("device").and_then(uci::text);
            let off = s.options.get("disabled").and_then(uci::boolean);
            of.as_deref() == Some(radio.as_str()) && off != Some(true)
        })
        .count()
}

// --- What is written down ---

pub const CHANGE_SCHEMA: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// Written before the change is applied. It stays when wrtscope is stopped in between.
    Started,
    /// Nothing was put in effect.
    NotApplied,
    Kept,
    RolledBack,
    Open,
    /// A later change put the old value back.
    Undone,
    /// A person looked at it.
    Cleared,
}

/// One line of `changes.jsonl`. The newest line of an id says how it is now.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Change {
    pub schema: u32,
    /// `<proposal>@<start in ms>`, or `undo-<proposal>@<start in ms>`.
    pub id: String,
    pub at_ms: u64,
    pub state: State,
    /// Why it is in this state.
    pub why: String,
    pub device: String,
    pub mac: Mac,
    pub radio: RadioName,
    pub from: Setting,
    pub to: Setting,
    /// How the person approved it.
    pub approved: String,
    pub evidence: Vec<String>,
    /// The main prediction in the ledger.
    pub prediction: Option<String>,
    /// The change that this one undoes.
    pub undoes: Option<String>,
    /// The timer of the rollback that the device got. `None` in lines of an older version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timer_s: Option<u32>,
}

/// The newest line of each change, in order of their start.
#[must_use]
pub fn current(lines: Vec<Change>) -> Vec<Change> {
    let mut out: Vec<Change> = Vec::new();
    for line in lines {
        match out.iter_mut().find(|c| c.id == line.id) {
            Some(old) => *old = line,
            None => out.push(line),
        }
    }
    out
}

impl State {
    /// The change is not in effect any more, or never was.
    #[must_use]
    pub fn is_over(self) -> bool {
        matches!(
            self,
            Self::NotApplied | Self::RolledBack | Self::Undone | Self::Cleared
        )
    }

    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Started => "STARTED",
            Self::NotApplied => "NOT APPLIED",
            Self::Kept => "KEPT",
            Self::RolledBack => "ROLLED BACK",
            Self::Open => "OPEN",
            Self::Undone => "UNDONE",
            Self::Cleared => "CLEARED",
        }
    }
}

/// Why no change may start now. `pending` has the ids of the predictions that wait for their
/// deadline and claim a change.
pub fn blocked(
    changes: &[Change],
    pending: &[String],
    mac: &Mac,
    radio: &RadioName,
    undoes: Option<&str>,
) -> Option<String> {
    let unsettled = |c: &&Change| matches!(c.state, State::Started | State::Open);
    if let Some(open) = changes
        .iter()
        .filter(unsettled)
        .find(|c| undoes != Some(c.id.as_str()))
    {
        return Some(format!(
            "the change {} is not settled: run `wrtscope changes --resolve {}`",
            open.id, open.id
        ));
    }
    if undoes.is_some() {
        return None;
    }
    if let Some(failed) = changes
        .iter()
        .find(|c| c.state == State::RolledBack && c.mac == *mac && c.radio == *radio)
    {
        return Some(format!(
            "the change {} on this radio was rolled back ({}). A person must look at it, and then \
             run `wrtscope changes --clear {}`",
            failed.id, failed.why, failed.id
        ));
    }
    // The change of such a prediction is not in effect, so there is nothing to grade.
    let over = |id: &String| {
        changes
            .iter()
            .any(|c| c.prediction.as_ref() == Some(id) && c.state.is_over())
    };
    pending.iter().find(|id| !over(id)).map(|id| {
        format!("the prediction {id} is not graded yet. Two changes at once cannot be graded")
    })
}

/// What a stopped or open change turned into, from the config of the device and its radio.
#[must_use]
pub fn resolved(
    change: &Change,
    now_ms: u64,
    device: &impl Fetcher,
    secrets: &Fingerprinter,
) -> (State, String) {
    let open = |why: String| (State::Open, why);
    // Nothing that the config says now can make this time shorter. When it is not recorded,
    // the slowest timer counts.
    let timer_s = change
        .timer_s
        .unwrap_or_else(|| timeout_s(Channel::Auto, 160));
    let timer_ms = u64::from(timer_s + GRACE_S) * 1000;
    if now_ms < change.at_ms.saturating_add(timer_ms) {
        return open(
            "the device can still restore the old value by itself: try again later".into(),
        );
    }
    let sections = match wireless(device, secrets) {
        Ok(sections) => sections,
        Err(why) => return open(format!("the config cannot be read: {why}")),
    };
    let now = setting_like(&sections, &change.radio, &change.to);
    if now == Some(change.from) {
        return (State::RolledBack, "the old value is in effect".to_string());
    }
    if now != Some(change.to) {
        let option = change.to.option();
        return open(format!("the {option} is neither the old nor the new one"));
    }
    let channel = channel_of(&sections, &change.radio);
    let undo = change.undoes.is_some();
    let power = matches!(change.to, Setting::Power(_));
    let air = on_air(device, &change.radio, power);
    match air.and_then(|air| as_wanted(&air, &change.to, channel, undo)) {
        Ok(()) => (
            State::Kept,
            "the new value is in effect and the radio is on air".to_string(),
        ),
        Err(why) => open(format!("the new value is set, but {why}: undo the change")),
    }
}
