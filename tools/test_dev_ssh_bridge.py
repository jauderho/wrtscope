"""Tests of the development bridge: nothing outside the read-only ACL may run."""

import json
import subprocess
from pathlib import Path

import pytest
from dev_ssh_bridge import Acl, Bridge, Json

READ: Json = {
    "ubus": {
        "system": ["board"],
        "uci": ["get", "configs"],
        "file": ["read"],
        "hostapd.*": ["get_status"],
        "session": ["access", "destroy"],
    },
    "uci": ["wireless"],
    "file": {"/proc/stat": ["read"]},
}


@pytest.fixture
def bridge(tmp_path: Path) -> Bridge:
    # Stands for ssh: it prints the remote command as JSON.
    fake = tmp_path / "ssh"
    fake.write_text("#!/bin/sh\nprintf '{\"ran\": 1}'\n")
    fake.chmod(0o700)
    acl = Acl.parse(json.dumps({"wrtscope": {"read": READ}}))
    return Bridge(acl, [str(fake)], "pw", "a" * 32, dryrun=False, verbose=False)


@pytest.mark.parametrize(
    ("obj", "method", "args"),
    [
        ("system", "board", {}),
        ("uci", "configs", {}),
        ("uci", "get", {"config": "wireless"}),
        ("file", "read", {"path": "/proc/stat"}),
        ("hostapd.phy0-ap0", "get_status", {}),
    ],
)
def test_allowed(bridge: Bridge, obj: str, method: str, args: dict[str, Json]) -> None:
    assert bridge.call("a" * 32, obj, method, args) == [0, {"ran": 1}]


@pytest.mark.parametrize(
    ("obj", "method", "args"),
    [
        ("system", "reboot", {}),
        ("uci", "set", {"config": "wireless"}),
        ("uci", "get", {"config": "rpcd"}),
        ("uci", "get", {}),
        ("file", "read", {"path": "/etc/shadow"}),
        ("file", "exec", {"command": "/bin/id"}),
        ("hostapd.phy0-ap0", "del_client", {}),
        ("hostapd.*; reboot", "get_clients", {}),
        ("session", "grant", {}),
        ("x", "board", {}),
    ],
)
def test_refused(bridge: Bridge, obj: str, method: str, args: dict[str, Json]) -> None:
    assert bridge.call("a" * 32, obj, method, args) == [6]


def test_session_and_password(bridge: Bridge) -> None:
    assert bridge.call("b" * 32, "system", "board", {}) == [6]
    assert bridge.call("", "session", "login", {"password": "no"}) == [6]
    assert bridge.call("", "session", "login", {"password": "pw"})[0] == 0
    assert bridge.call("a" * 32, "session", "destroy", {}) == [0]
    assert bridge.answer({"id": 7, "params": [1]}) == {
        "jsonrpc": "2.0",
        "id": 7,
        "result": [2],
    }


def test_the_remote_command_is_quoted(
    bridge: Bridge, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[str] = []

    def record(command: list[str], **_: object) -> subprocess.CompletedProcess[bytes]:
        seen.append(command[-1])
        return subprocess.CompletedProcess(command, 4, b"", b"")

    monkeypatch.setattr(subprocess, "run", record)
    assert bridge.call("a" * 32, "hostapd.a;reboot", "get_status", {"x": "'$(id)"}) == [
        4
    ]
    expected = "ubus -S -t 8 call 'hostapd.a;reboot' get_status "
    assert seen[0].startswith(expected)
    assert seen[0].removeprefix(expected) == '\'{"x": "\'"\'"\'$(id)"}\''
