//! Quiet rules: findings that the owner knows and does not want to read each day.
//!
//! A quiet finding is counted in each report, so that it is never lost without a trace. INDET
//! lines and configuration changes are never quiet. There is no clock here: the end of a rule
//! is compared with the time of the newest snapshot.

use crate::check::{Finding, RULES};
use crate::types::{utc, utc_midnight};

const DAY_MS: u64 = 86_400_000;

/// One `[[quiet]]` block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Quiet {
    pub rule: String,
    /// A part of the summary of the finding, such as a MAC or the name of a device.
    pub text: Option<String>,
    pub why: String,
    /// The last day, `YYYY-MM-DD` in UTC.
    pub until: Option<String>,
    end_ms: Option<u64>,
}

/// What the quiet rules say about one finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict<'a> {
    Shown,
    Quiet(&'a Quiet),
    /// It is shown again, because this rule ended.
    Ended(&'a Quiet),
}

/// The first ms after the day that `text` names.
fn end_of(text: &str) -> Option<u64> {
    let number = |from: usize, to: usize| -> Option<u64> { text.get(from..to)?.parse().ok() };
    let start = utc_midnight(number(0, 4)?, number(5, 7)?, number(8, 10)?)?;
    // The reverse conversion refuses wrong separators and dates such as 30 February.
    (utc(start).strip_suffix("T00:00:00Z") == Some(text)).then_some(start + DAY_MS)
}

impl Quiet {
    pub fn new(
        rule: String,
        text: Option<String>,
        why: String,
        until: Option<String>,
    ) -> Result<Self, String> {
        if !RULES.contains(&rule.as_str()) {
            return Err(format!(
                "no rule is named {rule:?}, `wrtscope check` prints the names"
            ));
        }
        if text.as_ref().is_some_and(|t| t.trim().is_empty()) {
            return Err("match is empty: leave it out to select each finding of the rule".into());
        }
        if why.trim().is_empty() {
            return Err("why is empty".to_string());
        }
        let end_ms = until
            .as_deref()
            .map(|day| end_of(day).ok_or("until must be a date in quotes, as \"YYYY-MM-DD\""))
            .transpose()?;
        Ok(Self {
            rule,
            text,
            why,
            until,
            end_ms,
        })
    }

    #[must_use]
    pub fn matches(&self, finding: &Finding) -> bool {
        self.rule == finding.rule()
            && self
                .text
                .as_ref()
                .is_none_or(|t| finding.summary().contains(t))
    }
}

/// `now_ms` is the time of the newest snapshot. One rule that has not ended is enough.
#[must_use]
pub fn verdict<'a>(rules: &'a [Quiet], finding: &Finding, now_ms: u64) -> Verdict<'a> {
    let mut ended = None;
    for rule in rules.iter().filter(|r| r.matches(finding)) {
        if rule.end_ms.is_none_or(|end| now_ms < end) {
            return Verdict::Quiet(rule);
        }
        ended = Some(rule);
    }
    ended.map_or(Verdict::Shown, Verdict::Ended)
}
