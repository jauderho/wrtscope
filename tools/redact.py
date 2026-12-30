#!/usr/bin/env -S uv run --script
#
# redact.py - turn raw OpenWrt ubus JSON into a publishable test fixture.
#
# Usage:
#   redact.py --source NAME [--verbose] < raw.json > out.json
#   redact.py --check DIR [--verbose]
#
# Switches:
#   --source NAME   Read raw JSON on stdin, write the redacted JSON to stdout.
#                   NAME is the source name, for example uci.wireless,
#                   system.board or iwinfo.assoclist. The family before the
#                   first dot selects container rules: uci.* (section names
#                   under "values"), dawn.* and usteer.* (root keys are data).
#   --check DIR     Scan every *.json file under DIR, recursively. Report each
#                   place where a value would leak or change under redaction,
#                   as "file: JSON path: reason" on stderr, and exit 1 if there
#                   is any. Values are never printed. The source of a file is
#                   its name before "@" or ".json": uci.wireless@radio0.json
#                   is checked as uci.wireless.
#   -v, --verbose   Print step-level progress and counts to stderr.
#   -h, --help      Print this help and exit.
#
# Rules (fail-closed: anything not known to be safe is replaced):
#   - Numbers, booleans and null are kept, except that numbers under secret
#     names and under latitude, longitude, serial and localtime become 0.
#   - A string value is kept only if it is in the protocol vocabulary, matches
#     a safe pattern (plain number, link speed, interface name, OpenWrt or
#     kernel version, revision), or is already a pseudonym. Anything else is
#     replaced by a pseudonym: x1, x2, ... in order of first appearance.
#   - Under ssid, mesh_id, mobility_domain, hostname, description, notes, label and
#     username, every non-empty string is replaced, also a number or a known word.
#   - MAC addresses become 02:00:00:00:00:NN, IPv4 addresses 192.0.2.N and
#     IPv6 addresses 2001:db8::N, keeping any /prefix. The same input value
#     always gets the same pseudonym within one run.
#   - A key is kept only if it matches ^\.?[a-z][a-z0-9_-]{0,40}$ and is not a
#     data key (see is_safe_key). Other keys are pseudonymised the same way.
#   - Under a secret name (password, key, psk, secret, token, pin, iv, ...,
#     or ending in _key, _pwd, _secret, _psk, _pin) the value becomes SECRET,
#     whatever its type.
#   - Pseudonyms already present in the input are kept, so redacting a
#     redacted file changes nothing. Numbering skips any such value.
#
# Exit status: 0 success, 1 --check found problems, 2 usage or input error.
# Requires: Python 3.14 (uv run fetches it). Standard library only.

# /// script
# requires-python = ">=3.14"
# dependencies = []
# ///

import argparse
import ipaddress
import json
import re
import sys
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import NoReturn

type Json = dict[str, Json] | list[Json] | str | int | float | bool | None
type IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

SECRET = "SECRET"

VOCABULARY: frozenset[str] = frozenset(
    {
        "",
        "OpenWrt",
        "ap",
        "sta",
        "mesh",
        "AP",
        "Station",
        "Mesh Point",
        "Monitor",
        "Master",
        "Client",
        "psk",
        "psk2",
        "psk-mixed",
        "psk-sae",
        "psk2+ccmp",
        "psk2+tkip",
        "psk2+tkip+ccmp",
        "sae",
        "sae-mixed",
        "owe",
        "wpa",
        "wpa2",
        "wpa3",
        "none",
        "HT20",
        "HT40",
        "VHT20",
        "VHT40",
        "VHT80",
        "VHT160",
        "HE20",
        "HE40",
        "HE80",
        "HE160",
        "EHT20",
        "EHT40",
        "EHT80",
        "EHT160",
        "EHT320",
        "ht",
        "vht",
        "he",
        "eht",
        "NOHT",
        "auto",
        "2g",
        "5g",
        "6g",
        "mac80211",
        "static",
        "dhcp",
        "dhcpv6",
        "bridge",
        "ethernet",
        "Network device",
        "Bridge",
        "ENABLED",
        "DISABLED",
        "wifi-iface",
        "wifi-device",
        "interface",
        "device",
        "bridge-vlan",
        "zone",
        "rule",
        "forwarding",
        "redirect",
        "defaults",
        "dnsmasq",
        "odhcpd",
        "hostapd",
        "timeserver",
        "system",
        "globals",
        "switch",
        "switch_vlan",
        "ACCEPT",
        "REJECT",
        "DROP",
        "tcp",
        "udp",
        "icmp",
        "ipv4",
        "ipv6",
        "lan",
        "wan",
        "wan6",
        "loopback",
        "radio0",
        "radio1",
        "radio2",
        "ccmp",
        "tkip",
        "b",
        "g",
        "n",
        "a",
        "ac",
        "ax",
        "be",
        "US",
        "00",
        "local",
        "network",
        "times",
        "metric",
        "metrics",
        "global",
        "entry",
        "usteer",
        "up",
        "down",
        "unknown",
    }
)

SAFE_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(pattern)
    for pattern in (
        r"-?\d+(?:\.\d+)?",  # plain number
        r"\d{2,5}(?:baseT(?:-[FH])?|[FH])",  # link speed: 1000F, 2500baseT-F
        r"(?:phy\d-(?:ap|sta|mesh)\d|wl\d-ap\d|wlan\d(?:-\d)?|eth\d|lan\d|wan\d?|br-lan|lo)",
        r"\d\d\.\d\d\.\d+",  # OpenWrt version: 23.05.2
        r"\d+\.\d+\.\d+(?:-[0-9A-Za-z._+-]+)?",  # kernel version: 6.6.73
        r"r\d+-[0-9a-f]+",  # revision: r23497-98e3d2e6d1
    )
)

SECRET_NAMES: frozenset[str] = frozenset(
    {
        "password",
        "key",
        "psk",
        "secret",
        "private_key",
        "preshared_key",
        "shared_key",
        "iv",
        "token",
        "pin",
        "sae_password",
        "r0kh",
        "r1kh",
    }
)
SECRET_SUFFIXES: tuple[str, ...] = ("_key", "_pwd", "_secret", "_psk", "_pin")
ZEROED_NAMES: frozenset[str] = frozenset(
    {"latitude", "longitude", "serial", "localtime"}
)
# People choose these values, so not even a plain number or a known word is kept.
IDENTITY_NAMES: frozenset[str] = frozenset(
    {
        "ssid",
        "mesh_id",
        "mobility_domain",
        "hostname",
        "description",
        "notes",
        "label",
        "username",
    }
)
DATA_KEYED_FAMILIES: frozenset[str] = frozenset({"dawn", "usteer"})

KEY_RE = re.compile(r"\.?[a-z][a-z0-9_-]{0,40}")
UCI_SECTION_RE = re.compile(
    r"(?:cfg[0-9a-f]{6}|radio\d+|default_radio\d+|lan|wan|wan6|loopback|globals?)"
)
PSEUDONYM_TEXT_RE = re.compile(r"x\d+")
PSEUDONYM_MAC_RE = re.compile(r"02:00:00:00:00:[0-9a-f]{2}")
MAC_RE = re.compile(r"(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}")
MAC_SEARCH_RE = re.compile(
    r"(?<![0-9A-Za-z:-])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![0-9A-Za-z:-])"
)
IPV4_SEARCH_RE = re.compile(r"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9.])")
IPV6_SEARCH_RE = re.compile(
    r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])"
)
ADDRESS_WITH_PREFIX_RE = re.compile(r"([^/]+)(/\d{1,3})?")
SOURCE_RE = re.compile(r"[a-z0-9][A-Za-z0-9_.-]*")

PSEUDO_IPV4_NET = ipaddress.IPv4Network("192.0.2.0/24")
PSEUDO_IPV6_NET = ipaddress.IPv6Network("2001:db8::/32")
SAFE_IPV4_LITERALS: frozenset[str] = frozenset({"0.0.0.0", "127.0.0.1"})
SAFE_IPV6_LITERALS: frozenset[ipaddress.IPv6Address] = frozenset(
    {ipaddress.IPv6Address("::"), ipaddress.IPv6Address("::1")}
)


class RedactError(Exception):
    """Input cannot be redacted safely, for example because pseudonyms ran out."""


@dataclass(slots=True)
class Pool:
    """Hands out pseudonyms in order of first appearance, skipping reserved ones."""

    label: str
    make: Callable[[int], str]
    last: int
    reserved: frozenset[str]
    issued: dict[str, str] = field(default_factory=dict)
    next_n: int = 1

    def pseudonym(self, raw: str) -> str:
        known = self.issued.get(raw)
        if known is not None:
            return known
        while True:
            if self.next_n > self.last:
                raise RedactError(f"more than {self.last} distinct {self.label} values")
            candidate = self.make(self.next_n)
            self.next_n += 1
            if candidate not in self.reserved:
                break
        self.issued[raw] = candidate
        return candidate


def is_secret_name(name: str) -> bool:
    lowered = name.lower()
    return lowered in SECRET_NAMES or lowered.endswith(SECRET_SUFFIXES)


def _parse_ip(text: str) -> tuple[IPAddress, str] | None:
    """Parse an address with an optional /prefix; return it with the prefix text."""
    match = ADDRESS_WITH_PREFIX_RE.fullmatch(text)
    if match is None:
        return None
    try:
        address = ipaddress.ip_address(match.group(1))
    except ValueError:
        return None
    return address, match.group(2) or ""


def _is_pseudo_address(address: IPAddress) -> bool:
    if isinstance(address, ipaddress.IPv4Address):
        return address in PSEUDO_IPV4_NET
    return address in PSEUDO_IPV6_NET


def is_pseudonym(text: str) -> bool:
    """True for values this module itself issues, which must pass through unchanged."""
    if (
        text == SECRET
        or PSEUDONYM_TEXT_RE.fullmatch(text)
        or PSEUDONYM_MAC_RE.fullmatch(text)
    ):
        return True
    parsed = _parse_ip(text)
    return parsed is not None and _is_pseudo_address(parsed[0])


def _is_safe_literal(text: str) -> bool:
    parsed = _parse_ip(text)
    if parsed is None or parsed[1]:
        return False
    address = parsed[0]
    if isinstance(address, ipaddress.IPv4Address):
        return str(address) in SAFE_IPV4_LITERALS or str(address).startswith("255.")
    return address in SAFE_IPV6_LITERALS


def is_safe_value(text: str) -> bool:
    """True when a string value may be published as it is."""
    if text in VOCABULARY or any(pattern.fullmatch(text) for pattern in SAFE_PATTERNS):
        return True
    return is_pseudonym(text) or _is_safe_literal(text)


def is_kept_value(text: str, name: str | None) -> bool:
    """True when the value may stay, given the name it is stored under."""
    if name in IDENTITY_NAMES and text:
        return is_pseudonym(text)
    return is_safe_value(text)


def is_safe_key(key: str, source: str, parent: str | None, root: bool) -> bool:
    """True when an object key may be published as it is.

    parent is the key under which the object sits (None at the top of a list).
    root is True for the top-level object of the document.
    """
    if is_pseudonym(key):
        return True
    family = source.split(".", 1)[0]
    if root and family in DATA_KEYED_FAMILIES:
        return False
    if parent == "clients":
        return False
    if parent == "values" and family == "uci":
        return UCI_SECTION_RE.fullmatch(key) is not None
    return KEY_RE.fullmatch(key) is not None


def _address_problems(text: str) -> list[str]:
    """Describe the addresses in text that fall outside the pseudonym ranges."""
    problems: list[str] = []
    if any(
        not PSEUDONYM_MAC_RE.fullmatch(match.group(0))
        for match in MAC_SEARCH_RE.finditer(text)
    ):
        problems.append("MAC outside 02:00:00:00:00:xx")
    for match in IPV4_SEARCH_RE.finditer(text):
        try:
            address: IPAddress = ipaddress.IPv4Address(match.group(0))
        except ValueError:
            continue
        if not _is_pseudo_address(address) and not _is_safe_literal(str(address)):
            problems.append("IPv4 outside 192.0.2.0/24")
    for match in IPV6_SEARCH_RE.finditer(text):
        try:
            address = ipaddress.IPv6Address(match.group(0))
        except ValueError:
            continue
        if not _is_pseudo_address(address) and address not in SAFE_IPV6_LITERALS:
            problems.append("IPv6 outside 2001:db8::/32")
    return problems


def _strings(node: Json) -> Iterator[str]:
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for key, child in node.items():
            yield key
            yield from _strings(child)
    elif isinstance(node, list):
        for item in node:
            yield from _strings(item)


def _load(text: str) -> Json:
    return json.loads(text, parse_constant=_reject_constant)


def _reject_constant(name: str) -> NoReturn:
    raise ValueError(f"{name} is not valid JSON")


class Redactor:
    """Redacts one document. Pseudonym numbering is per instance."""

    def __init__(self, source: str, document: Json) -> None:
        self._source = source
        reserved = frozenset(
            part
            for text in _strings(document)
            for part in (text, text.split("/", 1)[0])
        )
        self._text = Pool("text", lambda n: f"x{n}", 10**9, reserved)
        self._mac = Pool("MAC", lambda n: f"02:00:00:00:00:{n:02x}", 0xFF, reserved)
        self._ipv4 = Pool("IPv4", lambda n: f"192.0.2.{n}", 254, reserved)
        self._ipv6 = Pool("IPv6", lambda n: f"2001:db8::{n:x}", 0xFFFF, reserved)

    def document(self, document: Json) -> Json:
        return self._node(document, name=None, root=True)

    def counts(self) -> str:
        return (
            f"pseudonyms issued: text={len(self._text.issued)} MAC={len(self._mac.issued)} "
            f"IPv4={len(self._ipv4.issued)} IPv6={len(self._ipv6.issued)}"
        )

    def _node(self, node: Json, name: str | None, root: bool) -> Json:
        if name is not None and is_secret_name(name):
            return SECRET
        if isinstance(node, dict):
            out: dict[str, Json] = {}
            for key, child in node.items():
                new_key = (
                    key
                    if is_safe_key(key, self._source, name, root)
                    else self._pseudonymise(key)
                )
                out[new_key] = self._node(child, name=key, root=False)
            return out
        if isinstance(node, list):
            return [self._node(item, name=name, root=False) for item in node]
        if isinstance(node, str):
            keep = is_kept_value(node, name)
            return node if keep else self._pseudonymise(node)
        if isinstance(node, bool) or node is None:
            return node
        return 0 if name in ZEROED_NAMES else node

    def _pseudonymise(self, text: str) -> str:
        if MAC_RE.fullmatch(text):
            return self._mac.pseudonym(text.lower().replace("-", ":"))
        parsed = _parse_ip(text)
        if parsed is not None:
            address, suffix = parsed
            if isinstance(address, ipaddress.IPv4Address):
                return self._ipv4.pseudonym(str(int(address))) + suffix
            return self._ipv6.pseudonym(str(int(address))) + suffix
        return self._text.pseudonym(text)


def redact_document(source: str, document: Json) -> tuple[Json, str]:
    redactor = Redactor(source, document)
    return redactor.document(document), redactor.counts()


def _check_node(
    node: Json,
    source: str,
    name: str | None,
    root: bool,
    path: str,
    findings: list[str],
) -> None:
    if name is not None and is_secret_name(name):
        if node != SECRET:
            findings.append(f"{path}: secret not replaced by {SECRET}")
        return
    if isinstance(node, dict):
        for index, (key, child) in enumerate(node.items()):
            safe = is_safe_key(key, source, name, root)
            child_path = f"{path}.{key}" if safe else f"{path}.<key #{index}>"
            if not safe:
                findings.append(f"{child_path}: key would change under redaction")
            _check_node(child, source, key, False, child_path, findings)
    elif isinstance(node, list):
        for index, item in enumerate(node):
            _check_node(item, source, name, False, f"{path}[{index}]", findings)
    elif isinstance(node, str):
        problems = _address_problems(node)
        if problems:
            findings.extend(f"{path}: {problem}" for problem in problems)
        elif not is_kept_value(node, name):
            findings.append(f"{path}: string would change under redaction")
    elif (
        name in ZEROED_NAMES
        and isinstance(node, (int, float))
        and not isinstance(node, bool)
        and node != 0
    ):
        findings.append(f"{path}: number not replaced by 0")


def check_document(source: str, document: Json) -> list[str]:
    findings: list[str] = []
    _check_node(document, source, None, True, "$", findings)
    return findings


def _source_name(value: str) -> str:
    if SOURCE_RE.fullmatch(value) is None:
        raise argparse.ArgumentTypeError("invalid source name")
    return value


def _redact_stdin(source: str, verbose: bool) -> int:
    try:
        document = _load(sys.stdin.read())
    except ValueError:
        print("redact.py: stdin is not valid JSON", file=sys.stderr)
        return 2
    redacted, counts = redact_document(source, document)
    json.dump(redacted, sys.stdout, indent=2)
    sys.stdout.write("\n")
    if verbose:
        print(f"redact.py: source={source} {counts}", file=sys.stderr)
    return 0


def _check_dir(root: Path, verbose: bool) -> int:
    if not root.is_dir():
        print(f"redact.py: not a directory: {root}", file=sys.stderr)
        return 2
    files = sorted(root.rglob("*.json"))
    findings: list[str] = []
    for file in files:
        relative = file.relative_to(root)
        source = file.name.removesuffix(".json").split("@", 1)[0]
        try:
            document = _load(file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            findings.append(f"{relative}: not valid JSON")
            continue
        findings.extend(
            f"{relative}: {item}" for item in check_document(source, document)
        )
    for finding in findings:
        print(finding, file=sys.stderr)
    if verbose:
        print(
            f"redact.py: checked {len(files)} files, {len(findings)} findings",
            file=sys.stderr,
        )
    return 1 if findings else 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="redact.py",
        description="Redact raw OpenWrt ubus JSON into publishable test fixtures.",
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--source",
        type=_source_name,
        metavar="NAME",
        help="redact stdin to stdout as NAME",
    )
    mode.add_argument("--check", metavar="DIR", help="scan DIR for unredacted values")
    parser.add_argument(
        "-v", "--verbose", action="store_true", help="print progress to stderr"
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        if args.source is not None:
            return _redact_stdin(args.source, args.verbose)
        return _check_dir(Path(args.check), args.verbose)
    except RedactError as error:
        print(f"redact.py: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
