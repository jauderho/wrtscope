//! The limits of the rules that the owner can change in `[thresholds]` of the config.
//!
//! `check` prints each changed limit, so that a quiet report is never quiet without a reason.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::check::BUSY_PERCENT;

/// The defaults are those of uniscope, or Assumed. See `docs/OPENWRT.md`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Thresholds {
    /// Normal radios of one site had medians up to 16% in 100 reads.
    pub ap_retry_pct: f64,
    pub radio_retry_pct: f64,
    /// Clients of that home had medians up to 18%, except very weak ones and two with a problem.
    pub client_tx_retry_pct: f64,
    /// Other users hold this much of the air: our own clients notice it.
    pub airtime_not_self_pct: f64,
    pub radio_busy_pct: f64,
    /// Below this level high rates are not reliable. Also the weak end of rule 24.
    pub client_signal_dbm: f64,
    pub neighbor_cci_dbm: f64,
    /// The 5 GHz power must be this much above the 2.4 GHz power.
    pub band_power_delta_db: f64,
    /// Reversals of one client in one hour.
    pub roam_ping_pong_count: f64,
    /// A rise of the CPU load by this many points is more than the normal change of an AP.
    pub cpu_baseline_delta_pct: f64,
    /// Common processors of APs are specified up to about this temperature.
    pub device_temp_warn_c: f64,
    /// Below this SNR a link cannot use the faster rates.
    pub mesh_min_snr_db: f64,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self {
            ap_retry_pct: 20.0,
            radio_retry_pct: 20.0,
            client_tx_retry_pct: 20.0,
            airtime_not_self_pct: 40.0,
            radio_busy_pct: BUSY_PERCENT,
            client_signal_dbm: -72.0,
            neighbor_cci_dbm: -72.0,
            band_power_delta_db: 6.0,
            roam_ping_pong_count: 4.0,
            cpu_baseline_delta_pct: 25.0,
            device_temp_warn_c: 85.0,
            mesh_min_snr_db: 20.0,
        }
    }
}

struct Key {
    name: &'static str,
    min: f64,
    max: f64,
    field: fn(&mut Thresholds) -> &mut f64,
}

const fn key(
    name: &'static str,
    min: f64,
    max: f64,
    field: fn(&mut Thresholds) -> &mut f64,
) -> Key {
    Key {
        name,
        min,
        max,
        field,
    }
}

const COUNT: &str = "roam_ping_pong_count";

/// The least `radio_busy_pct` is above the 40% at which another radio still has room. The least
/// `device_temp_warn_c` is the level of an Info.
const KEYS: [Key; 12] = [
    key("ap_retry_pct", 1.0, 100.0, |t| &mut t.ap_retry_pct),
    key("radio_retry_pct", 1.0, 100.0, |t| &mut t.radio_retry_pct),
    key("client_tx_retry_pct", 1.0, 100.0, |t| {
        &mut t.client_tx_retry_pct
    }),
    key("airtime_not_self_pct", 1.0, 100.0, |t| {
        &mut t.airtime_not_self_pct
    }),
    key("radio_busy_pct", 50.0, 100.0, |t| &mut t.radio_busy_pct),
    key("client_signal_dbm", -95.0, -40.0, |t| {
        &mut t.client_signal_dbm
    }),
    key("neighbor_cci_dbm", -95.0, -30.0, |t| {
        &mut t.neighbor_cci_dbm
    }),
    key("band_power_delta_db", 0.0, 20.0, |t| {
        &mut t.band_power_delta_db
    }),
    key(COUNT, 2.0, 100.0, |t| &mut t.roam_ping_pong_count),
    key("cpu_baseline_delta_pct", 1.0, 100.0, |t| {
        &mut t.cpu_baseline_delta_pct
    }),
    key("device_temp_warn_c", 75.0, 125.0, |t| {
        &mut t.device_temp_warn_c
    }),
    key("mesh_min_snr_db", 1.0, 60.0, |t| &mut t.mesh_min_snr_db),
];

/// A limit that is not the default.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct Changed {
    pub key: &'static str,
    pub value: f64,
    pub default: f64,
}

impl Thresholds {
    /// The defaults with the values of the config.
    pub fn new(values: &BTreeMap<String, f64>) -> Result<Self, String> {
        let mut out = Self::default();
        for (name, value) in values {
            let Some(key) = KEYS.iter().find(|k| k.name == name) else {
                let known: Vec<&str> = KEYS.iter().map(|k| k.name).collect();
                return Err(format!(
                    "thresholds: no limit is named {name:?}, use one of {}",
                    known.join(", ")
                ));
            };
            let whole = if key.name == COUNT {
                " and a whole number"
            } else {
                ""
            };
            let fits = (key.min..=key.max).contains(value);
            if !fits || (!whole.is_empty() && value.fract() != 0.0) {
                return Err(format!(
                    "thresholds: {name} must be {} to {}{whole}",
                    key.min, key.max
                ));
            }
            *(key.field)(&mut out) = *value;
        }
        Ok(out)
    }

    #[must_use]
    pub fn changed(mut self) -> Vec<Changed> {
        let mut defaults = Self::default();
        KEYS.iter()
            .map(|k| Changed {
                key: k.name,
                value: *(k.field)(&mut self),
                default: *(k.field)(&mut defaults),
            })
            .filter(|c| c.value.total_cmp(&c.default).is_ne())
            .collect()
    }
}
