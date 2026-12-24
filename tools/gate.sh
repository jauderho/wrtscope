#!/usr/bin/env bash
# gate.sh - run the wrtscope quality gate: the same checks locally and in CI.
#
# Usage:
#   tools/gate.sh [--verbose] [--help]
#
# Switches:
#   -v, --verbose   Print each command before it runs.
#   -h, --help      Print this help and exit.
#
# Steps, run in order. The first failing step stops the gate:
#   1. cargo fmt --check
#   2. cargo clippy --locked --all-targets -- -D warnings
#   3. cargo test --locked
#   4. uv run tools/redact.py --check tests/fixtures
#      (skipped when tests/fixtures does not exist)
#   5. uv run --with pytest pytest -q tools
#
# Exit status: 0 when every step passes, 1 when a step fails, 2 on usage error.
# Requires: cargo (with rustfmt and clippy) and uv on PATH.
# Works on Linux and macOS.
set -euo pipefail

VERBOSE=0

usage() {
  sed -n '2,/^set -euo/{/^set -euo/d;s/^# \{0,1\}//;p;}' "${BASH_SOURCE[0]}"
}

log() {
  printf '%s\n' "$*" >&2
}

step() {
  local name="$1"
  shift
  log "==> ${name}"
  if ((VERBOSE)); then
    log "    \$ $*"
  fi
  "$@"
}

require() {
  if ! command -v "$1" >/dev/null 2>&1; then
    log "gate.sh: required command not found: $1"
    exit 2
  fi
}

while (($# > 0)); do
  case "$1" in
    -v | --verbose)
      VERBOSE=1
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      log "gate.sh: unknown switch: $1"
      usage >&2
      exit 2
      ;;
  esac
  shift
done

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd -- "$repo_root"

require cargo
require uv

step "cargo fmt --check" cargo fmt --check
step "cargo clippy" cargo clippy --locked --all-targets -- -D warnings
step "cargo test" cargo test --locked

if [[ -d tests/fixtures ]]; then
  step "redaction check of tests/fixtures" uv run tools/redact.py --check tests/fixtures
else
  log "==> redaction check skipped: tests/fixtures does not exist"
fi

step "tests of the Python tools" uv run --with pytest pytest -q tools

log "gate passed"
