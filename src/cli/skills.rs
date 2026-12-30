//! `wrtscope skills`: write the agent skill that is built into the binary.

use std::fmt::Write as _;
use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::Subcommand;
use wrtscope::terminal::sanitize;

use super::{CLEAN, CONTENT};

pub(super) const RULES_MD: &str = include_str!("../../skills/wrtscope/references/rules.md");

/// Paths below the target directory, and their text.
const FILES: [(&str, &str); 4] = [
    (
        "wrtscope/SKILL.md",
        include_str!("../../skills/wrtscope/SKILL.md"),
    ),
    ("wrtscope/references/rules.md", RULES_MD),
    (
        "wrtscope/references/experiments.md",
        include_str!("../../skills/wrtscope/references/experiments.md"),
    ),
    (
        "wrtscope/references/commands.md",
        include_str!("../../skills/wrtscope/references/commands.md"),
    ),
];

/// The directories that the files need, parent first.
const DIRS: [&str; 2] = ["wrtscope", "wrtscope/references"];

#[derive(Subcommand)]
pub(super) enum SkillsCommand {
    /// Add the skill to DIR/wrtscope/. Existing files are kept
    Install {
        /// The skills directory of the agent, such as ~/.claude/skills
        dir: PathBuf,
        /// Show what would be written, and write nothing
        #[arg(long)]
        dryrun: bool,
        /// Replace the files of this skill that differ
        #[arg(long)]
        force: bool,
    },
}

/// `false` when nothing is there. An error for a symbolic link and for another type.
fn exists(path: &Path, dir: bool) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(found) if dir && found.is_dir() => Ok(true),
        Ok(found) if !dir && found.is_file() => Ok(true),
        Ok(_) => bail!(
            "{} is a symbolic link or not a {}",
            path.display(),
            if dir { "directory" } else { "file" }
        ),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).with_context(|| format!("cannot read {}", path.display())),
    }
}

fn install(out: &mut String, root: &Path, dryrun: bool, force: bool) -> Result<u8> {
    // All paths are checked first, so that a refusal leaves nothing half written.
    for dir in DIRS {
        exists(&root.join(dir), true)?;
    }
    let mut plan = Vec::new();
    for (name, text) in FILES {
        let path = root.join(name);
        let old = if exists(&path, false)? {
            let old = fs::read(&path);
            Some(old.with_context(|| format!("cannot read {}", path.display()))?)
        } else {
            None
        };
        plan.push((path, text, old));
    }
    if !dryrun {
        let dir = root.join("wrtscope/references");
        fs::create_dir_all(&dir).with_context(|| format!("cannot create {}", dir.display()))?;
    }
    let mut code = CLEAN;
    for (path, text, old) in plan {
        let state = match &old {
            Some(old) if old == text.as_bytes() => "unchanged",
            Some(_) if !force => {
                code = CONTENT;
                "kept, differs"
            }
            _ => {
                if !dryrun {
                    write_new(&path, text, old.is_some())
                        .with_context(|| format!("cannot write {}", path.display()))?;
                }
                if dryrun { "would write" } else { "written" }
            }
        };
        writeln!(out, "{state} {}", sanitize(&path.display().to_string()))?;
    }
    Ok(code)
}

/// Never follows a link: an old file is removed, and the new one must not exist.
fn write_new(path: &Path, text: &str, replace: bool) -> io::Result<()> {
    if replace {
        fs::remove_file(path)?;
    }
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?
        .write_all(text.as_bytes())
}

pub(super) fn run(out: &mut String, command: &SkillsCommand) -> Result<u8> {
    let SkillsCommand::Install { dir, dryrun, force } = command;
    install(out, dir, *dryrun, *force)
}
