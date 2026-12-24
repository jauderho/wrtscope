//! What is different between the report of an earlier day and the report of now.

use std::collections::{BTreeMap, BTreeSet};

use super::{Finding, Indeterminate, Report, Severity};

/// What changed from one report to a later one.
#[derive(Debug, Default)]
pub struct Delta<'a> {
    pub new: Vec<&'a Finding>,
    /// Was Info, is now Warn.
    pub worse: Vec<&'a Finding>,
    pub gone: Vec<&'a Finding>,
    /// Was found, is not found now, and that does not show that it is gone.
    pub not_known_now: Vec<&'a Finding>,
    /// Unknowns that the earlier report did not have.
    pub indeterminate: Vec<&'a Indeterminate>,
    pub unchanged: usize,
}

fn key(finding: &Finding) -> (&str, &str) {
    (finding.rule, &finding.key)
}

/// A reason without its measured numbers: "the log is complete for 75%" is the same reason as
/// with 76%. A number in a name, such as `ap-2`, `radio0` or a MAC, stays.
fn without_numbers(reason: &str) -> String {
    let word = |word: &str| {
        let number = word.trim_end_matches(['%', ',', ':']);
        if !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()) {
            "#".to_string()
        } else {
            word.to_string()
        }
    };
    reason.split(' ').map(word).collect::<Vec<_>>().join(" ")
}

/// `complete` is false when the newer data lacks a device that the earlier data has. Then
/// nothing is shown as gone, because some rules are quiet about a device that did not answer.
#[must_use]
pub fn compare<'a>(before: &'a Report, now: &'a Report, complete: bool) -> Delta<'a> {
    let mut earlier: BTreeMap<(&str, &str), Severity> = BTreeMap::new();
    for finding in &before.findings {
        let severity = earlier.entry(key(finding)).or_insert(finding.severity);
        *severity = finding.severity.max(*severity);
    }
    let mut delta = Delta::default();
    for finding in &now.findings {
        match earlier.get(&key(finding)) {
            None => delta.new.push(finding),
            Some(Severity::Info) if finding.severity == Severity::Warn => delta.worse.push(finding),
            Some(_) => delta.unchanged += 1,
        }
    }
    let found: BTreeSet<(&str, &str)> = now.findings.iter().map(key).collect();
    for finding in before.findings.iter().filter(|f| !found.contains(&key(f))) {
        let undecided = now.indeterminate.iter().any(|i| i.rule == finding.rule);
        if complete && !undecided {
            delta.gone.push(finding);
        } else {
            delta.not_known_now.push(finding);
        }
    }
    let same = |i: &Indeterminate| (i.rule, without_numbers(&i.reason));
    let known: BTreeSet<(&str, String)> = before.indeterminate.iter().map(same).collect();
    delta.indeterminate = now
        .indeterminate
        .iter()
        .filter(|i| !known.contains(&same(i)))
        .collect();
    delta
}
