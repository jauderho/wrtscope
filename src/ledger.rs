//! Predictions, and how they came out. No I/O and no clock.
//!
//! A prediction is written before a change and is never edited. Its id is a hash of its
//! content, so an edited line is found. Only values from after the prediction can settle it.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::diff::{Change, carry, diff, read_ms, sent_ms, state};
use crate::metrics::{Metric, Point, Stat, Values};
use crate::record::Snapshot;
use crate::types::{Mac, utc};

pub const LEDGER_SCHEMA: u32 = 1;
const DAY_MS: u64 = 86_400_000;
/// A claim that lives longer hides changes that nobody remembers.
pub const MAX_WINDOW_MS: u64 = 30 * DAY_MS;
/// With an older snapshot, a change could be made first and predicted after.
pub const MAX_ANCHOR_AGE_MS: u64 = 30 * 60_000;

/// A setting that the prediction says will change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claim {
    /// Inventory name. For people, and for a device without a MAC.
    pub device: String,
    pub id: Option<Mac>,
    /// `package.section.option`, as `diff` shows it.
    pub address: String,
}

/// How the subject was before, for the reader. It does not decide the result.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Baseline {
    pub samples: usize,
    pub p10: f64,
    pub median: f64,
    pub p90: f64,
    /// `None` in a line of an older version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mean: Option<f64>,
}

impl Baseline {
    #[must_use]
    pub fn of(points: &[Point]) -> Option<Self> {
        let stat = |s: Stat| s.of(points.iter().map(|p| p.value));
        Some(Self {
            samples: points.len(),
            p10: stat(Stat::P10)?,
            median: stat(Stat::Median)?,
            p90: stat(Stat::P90)?,
            mean: stat(Stat::Mean),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Prediction {
    pub schema: u32,
    pub collector: String,
    /// Collector clock when it was written.
    pub recorded_ms: u64,
    /// Time of the newest snapshot at that moment.
    pub anchor_ms: u64,
    pub deadline_ms: u64,
    pub hypothesis: String,
    pub metric: Metric,
    pub subject: String,
    pub stat: Stat,
    /// The statistic must be above this.
    pub above: Option<f64>,
    /// The statistic must be below this.
    pub below: Option<f64>,
    pub min_samples: usize,
    /// The clients that did not count, for `device.short_visits`. A later change of the config
    /// does not change the result.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub moving: BTreeSet<Mac>,
    pub claims: Vec<Claim>,
    /// The prediction that this one is a control for.
    pub control_of: Option<String>,
    pub baseline: Option<Baseline>,
}

/// One line of the ledger.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    pub id: String,
    #[serde(flatten)]
    pub prediction: Prediction,
}

impl Prediction {
    /// Why this can never be settled. `None` when it can.
    #[must_use]
    pub fn problem(&self) -> Option<&'static str> {
        let finite = |v: Option<f64>| v.is_none_or(f64::is_finite);
        if self.hypothesis.trim().is_empty() {
            Some("the hypothesis is empty")
        } else if self.above.is_none() && self.below.is_none() {
            Some("it has no bound, so nothing can disprove it")
        } else if !finite(self.above) || !finite(self.below) {
            Some("a bound is not a finite number")
        } else if self.above.zip(self.below).is_some_and(|(a, b)| a >= b) {
            Some("no value is between the two bounds")
        } else if self.deadline_ms <= self.recorded_ms {
            Some("the deadline is not after the prediction")
        } else if self.deadline_ms - self.recorded_ms > MAX_WINDOW_MS {
            Some("the deadline is more than 30 days away")
        } else if self.min_samples == 0 {
            Some("it needs no value, so nothing can disprove it")
        } else if self.anchor_ms > self.recorded_ms {
            Some("the newest snapshot is in the future: check the clock")
        } else if self.recorded_ms - self.anchor_ms > MAX_ANCHOR_AGE_MS {
            Some("the newest snapshot is older than 30 minutes: run collect first")
        } else {
            None
        }
    }

    /// `None` only when the content cannot be encoded.
    #[must_use]
    pub fn id(&self) -> Option<String> {
        // A map with sorted names, so that the order of the fields does not matter.
        let value = serde_json::to_value(self).ok()?;
        let sorted: BTreeMap<&String, &Value> = value.as_object()?.iter().collect();
        let digest = Sha256::digest(serde_json::to_vec(&sorted).ok()?);
        let hex: String = digest[..6].iter().map(|b| format!("{b:02x}")).collect();
        Some(format!("p-{hex}"))
    }

    #[must_use]
    pub fn entry(self) -> Option<Entry> {
        Some(Entry {
            id: self.id()?,
            prediction: self,
        })
    }

    /// Whether `value` is within the bound.
    #[must_use]
    pub fn holds(&self, value: f64) -> bool {
        self.above.is_none_or(|a| value > a) && self.below.is_none_or(|b| value < b)
    }

    #[must_use]
    pub fn bound(&self) -> String {
        let unit = self.metric.unit();
        match (self.above, self.below) {
            (Some(a), Some(b)) => format!("between {a} and {b} {unit}"),
            (Some(a), None) => format!("above {a} {unit}"),
            (None, Some(b)) => format!("below {b} {unit}"),
            (None, None) => "no bound".to_string(),
        }
    }

    /// How far before the prediction the same hours of the day were, in whole days.
    fn days_back(&self) -> u64 {
        self.deadline_ms
            .saturating_sub(self.recorded_ms)
            .div_ceil(DAY_MS)
            .max(1)
            .saturating_mul(DAY_MS)
    }

    /// The oldest time that `grade` uses. It is before the newest snapshot of that moment too.
    #[must_use]
    pub fn needs_from_ms(&self) -> u64 {
        self.recorded_ms.saturating_sub(self.days_back())
    }
}

impl Entry {
    /// The content is still the content that the id was made from.
    #[must_use]
    pub fn intact(&self) -> bool {
        self.prediction.id().is_some_and(|id| id == self.id)
    }
}

/// `Confirmed` means that the statistic was within the bound. It is not a proof that a change
/// was the cause, and not a statement that the network is better.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// The deadline is after the newest snapshot. Wait.
    Pending,
    Confirmed,
    Refuted,
    /// The deadline passed, and the values cannot settle it.
    Indeterminate,
}

impl Verdict {
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Pending => "PENDING",
            Self::Confirmed => "CONFIRMED",
            Self::Refuted => "REFUTED",
            Self::Indeterminate => "INDET",
        }
    }
}

/// Whether the claimed setting changed. It never changes the verdict, but without it a
/// refuted prediction says nothing about the idea.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ClaimState {
    Observed {
        from: String,
        to: String,
        times: usize,
    },
    NotObserved,
    /// Some snapshots do not show the setting.
    Unknown {
        why: String,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Graded {
    pub verdict: Verdict,
    pub detail: String,
    pub samples: usize,
    pub value: Option<f64>,
    /// The same statistic at the same hours, some whole days before.
    pub same_hours_before: Option<f64>,
    pub claims: Vec<ClaimState>,
}

/// Settles one prediction. `now_ms` is the time of the newest snapshot, so the same data
/// gives the same result on any day.
#[must_use]
pub fn grade(entry: &Entry, values: &Values, now_ms: u64) -> Graded {
    let p = &entry.prediction;
    let points = values.get(&p.subject).map_or(&[][..], Vec::as_slice);
    // The whole interval must be inside, so that time before the prediction does not count.
    let within = |from: u64, to: u64| -> Vec<f64> {
        points
            .iter()
            .filter(|v| v.from_ms >= from && v.at_ms <= to)
            .map(|v| v.value)
            .collect()
    };
    let used = within(p.recorded_ms, p.deadline_ms);
    let back = p.days_back();
    let earlier = within(
        p.recorded_ms.saturating_sub(back),
        p.deadline_ms.saturating_sub(back),
    );
    let mut out = Graded {
        verdict: Verdict::Indeterminate,
        detail: String::new(),
        samples: used.len(),
        value: None,
        same_hours_before: (earlier.len() >= p.min_samples)
            .then(|| p.stat.of(earlier))
            .flatten(),
        claims: Vec::new(),
    };
    if p.schema > LEDGER_SCHEMA {
        out.detail = "a newer wrtscope wrote this prediction".to_string();
    } else if !entry.intact() {
        out.detail = "the line was edited after it was written".to_string();
    } else if let Some(problem) = p.problem() {
        out.detail = problem.to_string();
    } else if now_ms < p.deadline_ms {
        out.verdict = Verdict::Pending;
        out.detail = format!("due {}", utc(p.deadline_ms));
    } else if used.len() < p.min_samples {
        out.detail = format!(
            "{} values between the prediction and its deadline, {} are needed",
            used.len(),
            p.min_samples
        );
    } else if let Some(value) = p.stat.of(used) {
        out.verdict = if p.holds(value) {
            Verdict::Confirmed
        } else {
            Verdict::Refuted
        };
        out.detail = format!(
            "{} {value:.1} {} of {} values, predicted {}",
            p.stat.name(),
            p.metric.unit(),
            out.samples,
            p.bound()
        );
        out.value = Some(value);
    }
    out
}

fn touches(claim: &Claim, change: &Change, id: Option<&Mac>) -> bool {
    let same = match (&claim.id, id) {
        (Some(a), Some(b)) => a == b,
        _ => claim.device == change.device,
    };
    same && claim.address == change.address()
}

/// The prediction that claims `change`, which happened between the reads at `from` and `to`.
/// `id` is the MAC of the device. The newest one wins: an older one can
/// belong to an attempt that was rolled back.
#[must_use]
pub fn attributed<'a>(
    ledger: &'a [Entry],
    change: &Change,
    id: Option<&Mac>,
    from: u64,
    to: u64,
) -> Option<&'a Entry> {
    ledger.iter().rev().find(|entry| {
        let p = &entry.prediction;
        // The older value was read after the snapshot that the prediction was based on, and
        // the newer one after the prediction. So the change is not older than the prediction,
        // except in the minutes between that snapshot and the prediction.
        p.anchor_ms <= from
            && p.recorded_ms <= to
            && from < p.deadline_ms
            && entry.intact()
            && p.claims.iter().any(|c| touches(c, change, id))
    })
}

/// Whether each claimed setting changed, from the snapshot before the prediction to the
/// deadline. `snapshots` is oldest first.
#[must_use]
pub fn claims(prediction: &Prediction, snapshots: &[Snapshot]) -> Vec<ClaimState> {
    if prediction.claims.is_empty() {
        return Vec::new();
    }
    let mut seen: Vec<Vec<(u64, u64)>> = vec![Vec::new(); prediction.claims.len()];
    let mut unread: Vec<Option<String>> = vec![None; prediction.claims.len()];
    let mut last: Option<Snapshot> = None;
    let mut reads = 0;
    for snapshot in snapshots {
        if snapshot.taken_ms < prediction.anchor_ms || snapshot.taken_ms > prediction.deadline_ms {
            continue;
        }
        reads += 1;
        let of = |claim: &Claim| {
            snapshot.devices.iter().find(|d| match (&claim.id, &d.id) {
                (Some(a), Some(b)) => a == b,
                _ => claim.device == d.name,
            })
        };
        for (claim, unread) in prediction.claims.iter().zip(&mut unread) {
            let package = claim.address.split('.').next().unwrap_or_default();
            *unread = match of(claim) {
                None => Some("the device is not in a snapshot".to_string()),
                Some(device) => state(device, package).err(),
            };
        }
        let Some(before) = last.take() else {
            let empty = Snapshot {
                devices: Vec::new(),
                ..snapshot.clone()
            };
            last = Some(carry(&empty, snapshot));
            continue;
        };
        for change in diff(&before, snapshot).changes {
            let id = snapshot.devices.iter().find(|d| d.name == change.device);
            let id = id.and_then(|d| d.id.as_ref());
            for (claim, seen) in prediction.claims.iter().zip(&mut seen) {
                if touches(claim, &change, id) {
                    let from = read_ms(&before, snapshot, &change).unwrap_or(before.taken_ms);
                    let to = sent_ms(snapshot, &change).unwrap_or(snapshot.taken_ms);
                    seen.push((from, to));
                }
            }
        }
        last = Some(carry(&before, snapshot));
    }
    seen.into_iter()
        .zip(unread)
        .map(|(seen, unread)| match seen.first() {
            Some((from, to)) => ClaimState::Observed {
                from: utc(*from),
                to: utc(*to),
                times: seen.len(),
            },
            None if reads < 2 => ClaimState::Unknown {
                why: "fewer than two snapshots since the prediction".to_string(),
            },
            // A failed read in the middle is made good by a later one. The last one counts.
            None => match unread {
                Some(why) => ClaimState::Unknown { why },
                None => ClaimState::NotObserved,
            },
        })
        .collect()
}
