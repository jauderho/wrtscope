//! `wrtscope explain`: the section of one rule from the embedded rules.md.

use std::fmt::Write as _;

use anyhow::{Context, Result};
use wrtscope::check::RULES;

use super::skills::RULES_MD;
use super::{CLEAN, COULD_NOT_RUN, warn};

/// The heading of `id` and its text, up to the next heading.
fn section(id: &str) -> Option<&'static str> {
    let start = RULES_MD.find(&format!("\n## {id}\n"))? + 1;
    let text = RULES_MD.get(start..)?;
    let end = text.find("\n## ").unwrap_or(text.len());
    text.get(..end).map(str::trim_end)
}

pub(super) fn run(out: &mut String, rule: Option<&str>) -> Result<u8> {
    let Some(wanted) = rule else {
        for id in RULES {
            writeln!(out, "{id}")?;
        }
        return Ok(CLEAN);
    };
    let found: Vec<&str> = match RULES.iter().find(|id| **id == wanted) {
        Some(id) => vec![id],
        None => RULES.into_iter().filter(|id| id.contains(wanted)).collect(),
    };
    match found.as_slice() {
        [id] => {
            let text = section(id).context("the rule has no section")?;
            writeln!(out, "{text}")?;
            Ok(CLEAN)
        }
        [] => {
            warn(&format!(
                "error: no rule matches {wanted:?}, run `wrtscope explain` for the list"
            ));
            Ok(COULD_NOT_RUN)
        }
        many => {
            warn(&format!("error: {wanted:?} matches more than one rule:"));
            many.iter().for_each(|id| warn(id));
            Ok(COULD_NOT_RUN)
        }
    }
}
