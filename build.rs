//! Stamps the build's git revision into the binary as `WRTSCOPE_GIT_REV`, so
//! every snapshot can say which collector wrote it.
//!
//! The value is the short commit hash, with a `-dirty` suffix when the work
//! tree has changes. It is `unknown` when git fails, or when the repository
//! that git finds is not this crate's own directory (a copy of the crate
//! inside someone else's checkout must not borrow that repository's commit).
//! `unknown` is a fact; a wrong revision is one that forensics would act on.

use std::path::Path;
use std::process::Command;

fn main() {
    // Cargo re-runs this script only when a listed path changes. Missing paths
    // are skipped: cargo treats a missing path as always changed. A commit on
    // a branch changes the branch ref, not .git/HEAD, so the refs are listed too.
    for path in [
        "src",
        "Cargo.toml",
        "Cargo.lock",
        "build.rs",
        ".git/HEAD",
        ".git/refs",
        ".git/packed-refs",
    ] {
        if Path::new(path).exists() {
            println!("cargo:rerun-if-changed={path}");
        }
    }
    println!("cargo:rustc-env=WRTSCOPE_GIT_REV={}", git_revision());
}

fn git_revision() -> String {
    if !is_own_repository() {
        return "unknown".to_owned();
    }
    let Some(sha) = git(&["rev-parse", "--short=12", "HEAD"]).filter(|sha| !sha.is_empty()) else {
        return "unknown".to_owned();
    };
    match git(&["status", "--porcelain"]) {
        Some(changes) if changes.is_empty() => sha,
        Some(_) => format!("{sha}-dirty"),
        None => "unknown".to_owned(),
    }
}

/// True when git's top-level directory is the directory of this crate.
fn is_own_repository() -> bool {
    let Some(top) = git(&["rev-parse", "--show-toplevel"]) else {
        return false;
    };
    let Some(manifest_dir) = std::env::var_os("CARGO_MANIFEST_DIR") else {
        return false;
    };
    match (
        Path::new(&top).canonicalize(),
        Path::new(&manifest_dir).canonicalize(),
    ) {
        (Ok(repository), Ok(crate_dir)) => repository == crate_dir,
        _ => false,
    }
}

/// Trimmed stdout of a successful git call, or `None` when git cannot answer.
fn git(args: &[&str]) -> Option<String> {
    let output = Command::new("git").args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    Some(text.trim().to_owned())
}
