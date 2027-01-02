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
#   3. the tests of cargo test --locked, with the test programs at the same time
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

# cargo runs the test programs one after another. Most of them wait for the disk or for a child
# process, so all of them at the same time need less than half of the time.
run_tests() {
  local built programs
  built="$(cargo test --locked --no-run --color never 2>&1)" || {
    log "$built"
    return 1
  }
  programs="$(sed -n 's/^ *Executable .*(\(.*\))$/\1/p' <<<"$built")"
  if [[ -z "$programs" ]]; then
    log "gate.sh: cargo named no test program"
    return 1
  fi
  # shellcheck disable=SC2016  # The inner shell expands it.
  tr '\n' '\0' <<<"$programs" | xargs -0 -n 1 -P "$(getconf _NPROCESSORS_ONLN)" sh -c '
    out="$("$1" --quiet 2>&1)" || { printf "%s\n" "$1" "$out"; exit 1; }
    printf "%s\n" "$out" | grep "^test result"
  ' sh | awk '
    /^test result: ok/ { passed += $4; next }
    { print }
    END { print passed " tests passed" }
  '
  cargo test --locked --doc --quiet
}

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd -- "$repo_root"

require cargo
require uv

step "cargo fmt --check" cargo fmt --check
step "cargo clippy" cargo clippy --locked --all-targets -- -D warnings
step "tests" run_tests

if [[ -d tests/fixtures ]]; then
  step "redaction check of tests/fixtures" uv run tools/redact.py --check tests/fixtures
else
  log "==> redaction check skipped: tests/fixtures does not exist"
fi

step "tests of the Python tools" uv run --with pytest pytest -q tools

log "gate passed"
