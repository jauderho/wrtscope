//! What the owner set for `check` in the config: quiet rules and other limits.

use std::fmt::Write as _;

use anyhow::Result;
use serde::Serialize;
use wrtscope::check::{Finding, Report};
use wrtscope::inventory::Inventory;
use wrtscope::quiet::{Quiet, Verdict, verdict};
use wrtscope::terminal::sanitize;
use wrtscope::thresholds::Changed;

use super::finding_text;

/// The quiet rules at the time of the newest snapshot, and the limits that are not the default.
pub(super) struct Policy<'a> {
    quiet: &'a [Quiet],
    now_ms: u64,
    pub(super) limits: Vec<Changed>,
}

/// A quiet finding with its rule.
#[derive(Serialize)]
pub(super) struct Hidden<'a> {
    #[serde(flatten)]
    finding: &'a Finding,
    why: &'a str,
    until: Option<&'a str>,
}

impl<'a> Policy<'a> {
    pub(super) fn new(inventory: &'a Inventory, now_ms: Option<u64>) -> Self {
        Self {
            quiet: &inventory.quiet,
            now_ms: now_ms.unwrap_or(0),
            limits: inventory.thresholds.changed(),
        }
    }

    fn of(&self, finding: &Finding) -> Verdict<'a> {
        verdict(self.quiet, finding, self.now_ms)
    }

    pub(super) fn is_quiet(&self, finding: &Finding) -> bool {
        matches!(self.of(finding), Verdict::Quiet(_))
    }

    pub(super) fn hidden<'f>(&self, findings: &'f [Finding]) -> Vec<Hidden<'f>>
    where
        'a: 'f,
    {
        let hidden = |finding: &'f Finding| match self.of(finding) {
            Verdict::Quiet(rule) => Some(Hidden {
                finding,
                why: &rule.why,
                until: rule.until.as_deref(),
            }),
            _ => None,
        };
        findings.iter().filter_map(hidden).collect()
    }

    /// The finding, and what a quiet rule says about it.
    pub(super) fn finding_text(
        &self,
        out: &mut String,
        prefix: &str,
        finding: &Finding,
    ) -> Result<()> {
        let (mark, note) = match self.of(finding) {
            Verdict::Shown => ("", None),
            Verdict::Quiet(rule) => {
                let until = rule.until.as_ref();
                let until = until.map_or(String::new(), |day| format!(" (until {day})"));
                ("QUIET ", Some(format!("quiet{until}: {}", rule.why)))
            }
            Verdict::Ended(rule) => {
                let day = rule.until.as_deref().unwrap_or("an unknown day");
                let note = format!("a quiet rule for this ended after {day}: {}", rule.why);
                ("", Some(note))
            }
        };
        finding_text(out, &format!("{mark}{prefix}"), finding)?;
        if let Some(note) = note {
            writeln!(out, "  {}", sanitize(&note))?;
        }
        Ok(())
    }

    /// What the config changed in this report of now.
    pub(super) fn summary_text(&self, out: &mut String, report: &Report, all: bool) -> Result<()> {
        let findings = &report.findings;
        let count = self.hidden(findings).len();
        if count > 0 {
            let (what, more) = match (count, all) {
                (1, false) => ("finding is", ", --all shows it"),
                (_, false) => ("findings are", ", --all shows them"),
                (1, true) => ("finding is", ""),
                (_, true) => ("findings are", ""),
            };
            writeln!(out, "{count} {what} quiet{more}")?;
        }
        if all {
            for (index, rule) in self.quiet.iter().enumerate() {
                if !findings.iter().any(|f| rule.matches(f)) {
                    let text = rule.text.as_deref();
                    let text = text.map_or(String::new(), |t| format!(" with {t:?}"));
                    let line = format!("{}{text} matches no finding now", rule.rule);
                    writeln!(out, "quiet rule {}: {}", index + 1, sanitize(&line))?;
                }
            }
        }
        for Changed {
            key,
            value,
            default,
        } in &self.limits
        {
            writeln!(
                out,
                "limit from the config: {key} {value} (default {default})"
            )?;
        }
        if !report.moving.is_empty() {
            let (count, more) = (
                report.moving.len(),
                if all { "" } else { ", --all names them" },
            );
            writeln!(
                out,
                "clients that go back and forth and are expected to move: {count}{more}"
            )?;
        }
        for (mac, why) in report.moving.iter().filter(|_| all) {
            writeln!(out, "  {mac}: {}", sanitize(why))?;
        }
        Ok(())
    }
}
