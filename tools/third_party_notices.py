#!/usr/bin/env -S uv run --script
#
# third_party_notices.py - write the licence texts of the crates in a release binary.
#
# Usage:
#   third_party_notices.py --target TRIPLE --output FILE [--dryrun] [--verbose]
#
# Switches:
#   --target TRIPLE  The Rust target of the binary, for example
#                    aarch64-apple-darwin. It selects the crates.
#   --output FILE    The file to write.
#   --dryrun         Do all the checks, print the summary, and write nothing.
#   -v, --verbose    Print each crate and the number of its licence files.
#   -h, --help       Print this help and exit.
#
# The crates are those that `cargo metadata --locked` reaches from this package
# through normal and build dependencies. Each file with a licence name is used, at any
# depth, because C code in a crate (zstd, aws-lc) keeps its notice below the root. The same
# text is written one time.
#
# Exit status: 0 success, 1 a crate has no licence file (nothing is written),
# 2 usage error.
# Requires: Python 3.14 and cargo. Standard library only.
#
# Based on tools/third-party-notices.py of uniscope, under the MIT License:
# see LICENSES/uniscope-MIT.txt.
#
# /// script
# requires-python = ">=3.14"
# dependencies = []
# ///
"""Write the licence texts of the crates in a release binary."""

import argparse
import hashlib
import json
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import TypedDict

LICENCE_NAME = re.compile(
    r"^(LICEN[SC]E|COPYING|COPYRIGHT|NOTICE|UNLICENSE|PATENTS)", re.IGNORECASE
)
# A larger file with such a name is not a licence text.
MAX_BYTES = 256 * 1024
RULE = "=" * 78


class DepKind(TypedDict):
    kind: str | None


class Dep(TypedDict):
    pkg: str
    dep_kinds: list[DepKind]


class Node(TypedDict):
    id: str
    deps: list[Dep]


class Resolve(TypedDict):
    nodes: list[Node]
    root: str


class Package(TypedDict):
    id: str
    name: str
    version: str
    license: str | None
    manifest_path: str


class Metadata(TypedDict):
    packages: list[Package]
    resolve: Resolve
    workspace_members: list[str]


class MissingLicence(Exception):
    """Some crates have no licence file."""


@dataclass(slots=True)
class Text:
    body: str
    origins: list[str] = field(default_factory=list)


def closure(metadata: Metadata) -> set[str]:
    """Ids of the packages that the root reaches through normal and build dependencies."""
    nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}
    seen: set[str] = set()
    stack = [metadata["resolve"]["root"]]
    while stack:
        package = stack.pop()
        if package in seen:
            continue
        seen.add(package)
        stack += [
            dep["pkg"]
            for dep in nodes[package]["deps"]
            if any(kind["kind"] in (None, "build") for kind in dep["dep_kinds"])
        ]
    return seen - set(metadata["workspace_members"])


def licence_files(crate: Path) -> list[Path]:
    return sorted(
        path
        for path in crate.rglob("*")
        if LICENCE_NAME.match(path.name)
        and path.is_file()
        and path.stat().st_size <= MAX_BYTES
    )


def notices(metadata: Metadata, target: str, verbose: bool = False) -> tuple[str, str]:
    """The text of the notice file, and a summary line."""
    wanted = closure(metadata)
    crates = sorted(
        (package for package in metadata["packages"] if package["id"] in wanted),
        key=lambda package: (package["name"], package["version"]),
    )
    if not crates:
        raise MissingLicence(f"no crates found for {target}")
    texts: dict[str, Text] = {}
    missing: list[str] = []
    for crate in crates:
        root = Path(crate["manifest_path"]).parent
        label = f"{crate['name']} {crate['version']}"
        files = licence_files(root)
        if verbose:
            print(f"{label}: {len(files)} licence files", file=sys.stderr)
        if not files:
            missing.append(label)
        for path in files:
            body = path.read_text(encoding="utf-8", errors="replace").strip()
            digest = hashlib.sha256(body.encode()).hexdigest()
            origin = f"{label}: {path.relative_to(root).as_posix()}"
            texts.setdefault(digest, Text(body)).origins.append(origin)
    if missing:
        raise MissingLicence("no licence file in: " + ", ".join(missing))
    lines = [
        "Licence texts of the crates that wrtscope uses.",
        f"Target: {target}. Crates: {len(crates)}. Some are used only during the build.",
        "",
        *(
            f"  {c['name']} {c['version']}  ({c['license'] or 'see its files'})"
            for c in crates
        ),
    ]
    for text in sorted(texts.values(), key=lambda t: t.origins[0]):
        lines += ["", RULE, *text.origins, RULE, "", text.body]
    return "\n".join(lines) + "\n", f"{len(crates)} crates, {len(texts)} licence texts"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True, help="the Rust target of the binary")
    parser.add_argument("--output", required=True, type=Path, help="the file to write")
    parser.add_argument(
        "--dryrun", action="store_true", help="check only, and write nothing"
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="print each crate")
    args = parser.parse_args()
    target: str = args.target
    output: Path = args.output
    command = [
        "cargo",
        "metadata",
        "--format-version",
        "1",
        "--locked",
        "--filter-platform",
        target,
    ]
    found = subprocess.run(command, check=True, stdout=subprocess.PIPE, text=True)
    metadata: Metadata = json.loads(found.stdout)
    try:
        text, summary = notices(metadata, target, args.verbose)
    except MissingLicence as error:
        print(f"third_party_notices.py: {error}", file=sys.stderr)
        return 1
    if args.dryrun:
        print(f"dry run, {output} not written: {summary}")
        return 0
    output.write_text(text, encoding="utf-8")
    print(f"{output}: {summary}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
