#!/usr/bin/env bash
# package.sh - build the release archive of wrtscope for one target, and test the binary.
#
# Usage:
#   tools/package.sh --target TRIPLE [--output DIR] [--dryrun] [--verbose] [--help]
#
# Switches:
#   --target TRIPLE  The Rust target, for example aarch64-apple-darwin. This computer must
#                    be able to run the result, because the script starts the binary.
#   --output DIR     Where to put the archive. Default: target/package
#   --dryrun         Print the commands, and run none of them.
#   -v, --verbose    Print each command before it runs.
#   -h, --help       Print this help and exit.
#
# Result: DIR/wrtscope-vVERSION-TRIPLE.tar.gz with the binary, the licences, the notices of
# the crates, and the README and SECURITY files.
#
# On macOS the binary gets an ad hoc signature with a fixed identifier. This is not an Apple
# Developer ID signature. A Linux target must be a musl target, and the binary must be static.
#
# Exit status: 0 success, 1 a step or a check failed, 2 usage error.
# Requires: cargo and uv. Linux also needs musl-gcc and readelf; macOS needs codesign.
set -euo pipefail

TARGET=""
OUTPUT="target/package"
DRYRUN=0
VERBOSE=0
IDENTIFIER="io.github.jauderho.wrtscope"

usage() {
  sed -n '2,/^set -euo/{/^set -euo/d;s/^# \{0,1\}//;p;}' "${BASH_SOURCE[0]}"
}

log() {
  printf '%s\n' "$*" >&2
}

fail() {
  log "package.sh: $*"
  exit 1
}

usage_error() {
  log "package.sh: $*"
  usage >&2
  exit 2
}

run() {
  if ((DRYRUN || VERBOSE)); then
    log "\$ $*"
  fi
  if ((! DRYRUN)); then
    "$@"
  fi
}

while (($# > 0)); do
  case "$1" in
    --target | --output)
      (($# > 1)) || usage_error "$1 needs a value"
      if [[ "$1" == --target ]]; then TARGET="$2"; else OUTPUT="$2"; fi
      shift
      ;;
    --dryrun) DRYRUN=1 ;;
    -v | --verbose) VERBOSE=1 ;;
    -h | --help)
      usage
      exit 0
      ;;
    *) usage_error "unknown switch: $1" ;;
  esac
  shift
done

case "$TARGET" in
  *-linux-musl | *-apple-darwin) ;;
  "") usage_error "--target is missing" ;;
  *) usage_error "no release for this target: ${TARGET}" ;;
esac

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

version="$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n 1)"
[[ -n "$version" ]] || fail "no version in Cargo.toml"
name="wrtscope-v${version}-${TARGET}"
binary="target/${TARGET}/release/wrtscope"

if [[ "$TARGET" == *-linux-musl ]]; then
  export "CC_${TARGET//-/_}=musl-gcc"
fi
# The cargo config of a person can have flags such as target-cpu=native. Then the binary would not
# run on an older computer. A RUSTFLAGS variable that is set, also when empty, replaces them.
unset CARGO_ENCODED_RUSTFLAGS
export RUSTFLAGS=""
run cargo build --release --locked --target "$TARGET"

if [[ "$TARGET" == *-apple-darwin ]]; then
  # macOS connects the permission for the local network to the identifier. Without a fixed
  # one, each release would be a new program.
  run codesign --force --sign - --identifier "$IDENTIFIER" "$binary"
  run codesign --verify --strict "$binary"
fi

check_binary() {
  local got headers dynamic
  got="$("$binary" --version)"
  [[ "$got" == "wrtscope ${version}" ]] || fail "${binary} says '${got}', not version ${version}"
  if [[ "$TARGET" == *-linux-musl ]]; then
    # First make sure that readelf can show a dynamic program at all.
    headers="$(readelf -l "$(command -v env)")"
    [[ "$headers" == *INTERP* ]] || fail "readelf shows no INTERP for a dynamic program"
    headers="$(readelf -l "$binary")"
    dynamic="$(readelf -d "$binary")"
    [[ "$headers" != *INTERP* && "$dynamic" != *NEEDED* ]] || fail "${binary} is not static"
  fi
}
run check_binary

stage="${OUTPUT}/${name}"
run rm -rf -- "$stage"
run mkdir -p -- "$stage"
run cp -R "$binary" README.md SECURITY.md LICENSE LICENSES "$stage/"
run uv run tools/third_party_notices.py --target "$TARGET" --output "${stage}/THIRD-PARTY-NOTICES.txt"
run tar -czf "${stage}.tar.gz" -C "$OUTPUT" "$name"
run rm -rf -- "$stage"
log "${stage}.tar.gz"
