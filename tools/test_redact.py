"""Tests for tools/redact.py. All data here is synthetic.

Run with: uv run --with pytest pytest -q tools/test_redact.py
"""

import io
import json
import sys
from pathlib import Path

import pytest
import redact

SSID = "TestNet-Alpha"
HOST = "router-kitchen"
WIFI_KEY = "not-a-real-key-0123"
LEAKS = [
    SSID,
    HOST,
    WIFI_KEY,
    "00:11:22:33:44:55",
    "10.9.8.7",
    "fd12:3456::9",
    "Bob's Phone",
]
# Lowercase names are valid keys by design, so only these are tested as keys.
KEY_LEAKS = ["Bob's Phone", "00:11:22:33:44:55", "10.9.8.7", "fd12:3456::9"]


def get(node: redact.Json, *path: str) -> redact.Json:
    """Walk dict keys from node, failing the test if a step is not an object."""
    for key in path:
        assert isinstance(node, dict)
        node = node[key]
    return node


def keys(node: redact.Json) -> list[str]:
    assert isinstance(node, dict)
    return list(node)


def redact_doc(source: str, doc: redact.Json) -> redact.Json:
    result, _ = redact.redact_document(source, doc)
    return result


def run_cli(argv: list[str], monkeypatch: pytest.MonkeyPatch, stdin: str = "") -> int:
    monkeypatch.setattr(sys, "stdin", io.StringIO(stdin))
    return redact.main(argv)


def write_json(directory: Path, name: str, doc: object) -> None:
    (directory / name).write_text(json.dumps(doc), encoding="utf-8")


# Vocabulary, patterns and plain values


@pytest.mark.parametrize(
    "value",
    [
        "OpenWrt",
        "sae-mixed",
        "psk2+ccmp",
        "HE80",
        "Network device",
        "wifi-iface",
        "radio0",
        "ENABLED",
        "1000F",
        "2500baseT-F",
        "phy0-ap0",
        "wlan0-1",
        "br-lan",
        "eth0",
        "23.05.2",
        "6.6.73",
        "r23497-98e3d2e6d1",
        "42",
    ],
)
def test_vocabulary_and_patterns_are_kept(value: str) -> None:
    assert redact_doc("system.board", {"v": value}) == {"v": value}


def test_numbers_booleans_and_null_are_kept() -> None:
    doc: redact.Json = {"channel": 36, "ratio": 0.5, "disabled": False, "gone": None}
    assert redact_doc("system.board", doc) == doc


# Strings and pseudonyms


@pytest.mark.parametrize("leak", [SSID, HOST, "Bob's Phone", "tp-link-secret-model"])
def test_unknown_strings_become_pseudonyms(leak: str) -> None:
    out = redact_doc("system.board", {"name": leak})
    assert out == {"name": "x1"}


def test_string_with_several_addresses_is_replaced_as_a_whole() -> None:
    out = redact_doc("system.board", {"v": "10.9.8.7 00:11:22:33:44:55"})
    assert out == {"v": "x1"}


def test_numbering_follows_first_appearance_and_is_stable() -> None:
    doc: redact.Json = {"a": "alpha", "b": "beta", "c": "alpha"}
    assert redact_doc("system.board", doc) == {"a": "x1", "b": "x2", "c": "x1"}
    assert redact_doc("system.board", doc) == redact_doc("system.board", doc)


def test_idempotent_on_mixed_document() -> None:
    doc: redact.Json = {
        "values": {
            "cfg1d2e3f": {
                "ssid": SSID,
                "key": WIFI_KEY,
                "bssid": "00:11:22:33:44:55",
                "ip": "10.9.8.7",
                "ip6": "fd12:3456::9/64",
            }
        },
        "clients": {"00:11:22:33:44:66": {"name": HOST}},
        "latitude": 52.37,
    }
    once = redact_doc("uci.wireless", doc)
    assert redact_doc("uci.wireless", once) == once


# Wireless config and keys


def test_wireless_keys_are_redacted_and_section_names_kept() -> None:
    doc: redact.Json = {
        "values": {
            "cfg0a1b2c": {
                ".type": "wifi-iface",
                "ssid": SSID,
                "key": WIFI_KEY,
                "encryption": "sae-mixed",
                "network": "lan",
            }
        }
    }
    out = redact_doc("uci.wireless", doc)
    section = get(out, "values", "cfg0a1b2c")
    assert "cfg0a1b2c" in keys(get(out, "values"))
    assert get(section, "ssid") == "x1"
    assert get(section, "key") == "SECRET"
    assert get(section, "encryption") == "sae-mixed"
    assert get(section, "network") == "lan"
    assert get(section, ".type") == "wifi-iface"


def test_unknown_uci_section_name_is_pseudonymised() -> None:
    out = redact_doc(
        "uci.wireless", {"values": {"Kitchen Office": {"disabled": False}}}
    )
    assert keys(get(out, "values")) == ["x1"]


def test_uci_option_keys_are_not_section_names() -> None:
    out = redact_doc("uci.system", {"values": {"cfg123456": {"Home Zone": 1}}})
    assert keys(get(out, "values", "cfg123456")) == ["x1"]


# Secrets and numbers


def test_secret_names_become_secret_for_strings_lists_and_numbers() -> None:
    doc: redact.Json = {
        "psk": "hunter2-not-real",
        "wpa_psk": ["a", "b"],
        "pin": 1234,
        "sae_password": {"nested": "value"},
        "private_key": True,
        "r0kh": "02:00:00:00:00:99",
        "iv": None,
        "auth_pwd": "x",
        "tls_secret": "z",
        "shared_key": "w",
        "some_pin": 1,
    }
    out = redact_doc("system.board", doc)
    assert all(get(out, key) == "SECRET" for key in keys(out))
    assert redact_doc("system.board", {"api_token": "y"}) == {"api_token": "x1"}


def test_secret_name_match_is_case_insensitive() -> None:
    assert redact_doc("system.board", {"psk": "p"}) == {"psk": "SECRET"}
    assert redact_doc("system.board", {"PSK": "p"}) == {"x1": "SECRET"}


def test_location_and_serial_numbers_become_zero() -> None:
    doc: redact.Json = {"latitude": 52.37, "longitude": 4.9, "serial": 1234, "count": 5}
    assert redact_doc("system.board", doc) == {
        "latitude": 0,
        "longitude": 0,
        "serial": 0,
        "count": 5,
    }


# Addresses


def test_mac_values_and_keys_are_pseudonymised_in_order() -> None:
    doc: redact.Json = {
        "bssid": "00:11:22:33:44:55",
        "clients": {"aa-bb-cc-dd-ee-ff": {"rssi": -40}},
    }
    out = redact_doc("iwinfo.assoclist", doc)
    assert get(out, "bssid") == "02:00:00:00:00:01"
    assert get(out, "clients") == {"02:00:00:00:00:02": {"rssi": -40}}


def test_mac_keys_outside_clients_are_pseudonymised() -> None:
    out = redact_doc("system.board", {"00:11:22:33:44:55": 1})
    assert out == {"02:00:00:00:00:01": 1}


def test_ipv4_with_and_without_prefix() -> None:
    doc: redact.Json = {
        "ip": "10.9.8.7",
        "net": "10.9.8.0/24",
        "mask": "255.255.255.0",
        "gw": "0.0.0.0",
    }
    out = redact_doc("system.board", doc)
    assert out == {
        "ip": "192.0.2.1",
        "net": "192.0.2.2/24",
        "mask": "255.255.255.0",
        "gw": "0.0.0.0",
    }


def test_loopback_is_kept() -> None:
    assert redact_doc("system.board", {"v": "127.0.0.1"}) == {"v": "127.0.0.1"}


def test_ipv6_with_prefix_and_unspecified() -> None:
    doc: redact.Json = {
        "a": "fd12:3456::9/64",
        "b": "::1",
        "c": "::",
        "d": "fe80::1%eth0",
    }
    out = redact_doc("system.board", doc)
    assert out == {
        "a": "2001:db8::1/64",
        "b": "::1",
        "c": "::",
        "d": "2001:db8::2",
    }


def test_address_inside_longer_text_is_replaced_whole() -> None:
    out = redact_doc("system.board", {"v": "addr 10.9.8.7/24 here"})
    assert out == {"v": "x1"}


def test_address_pseudonym_pools_are_bounded() -> None:
    addresses: redact.Json = [f"10.0.{n // 256}.{n % 256}" for n in range(300)]
    with pytest.raises(redact.RedactError):
        redact.redact_document("system.board", addresses)


# Key rules


def test_keys_must_match_the_lowercase_vocabulary() -> None:
    out = redact_doc("system.board", {"Bad Key": 1, "good_key-2": 2, "2g": 3})
    assert out == {"x1": 1, "good_key-2": 2, "x2": 3}


def test_uci_values_that_rules_need_are_kept() -> None:
    section = {
        ".type": "metric",
        "kicking": "0",
        "rssi_center": "-70",
        "rrm_mode": "abc",
    }
    doc = {"values": {"global": section}}
    out = redact_doc("uci.dawn", doc)
    assert out == {"values": {"global": section | {"rrm_mode": "x1"}}}
    # A chosen name that looks like a number is still replaced.
    assert redact_doc("iwinfo.info", {"ssid": "-70"}) == {"ssid": "x1"}


def test_dawn_and_usteer_root_keys_are_data() -> None:
    doc: redact.Json = {"ap-hall": {"load": 3}}
    assert redact_doc("dawn.stats", doc) == {"x1": {"load": 3}}
    assert redact_doc("usteer.status", doc) == {"x1": {"load": 3}}


def test_clients_children_are_pseudonymised() -> None:
    out = redact_doc("system.board", {"clients": {"hostname": {"rssi": -60}}})
    assert out == {"clients": {"x1": {"rssi": -60}}}


def test_redacted_output_is_reproduced_when_it_is_redacted_again() -> None:
    doc: redact.Json = {
        "values": {"cfg0a1b2c": {"ssid": SSID}},
        "clients": {"Phone A": {"x": 1}},
    }
    once = redact_doc("uci.wireless", doc)
    assert redact_doc("uci.wireless", once) == once


# Leaks do not survive redaction


@pytest.mark.parametrize("leak", LEAKS)
def test_planted_leaks_are_absent_from_output(leak: str) -> None:
    doc: redact.Json = {"values": {"cfg0a1b2c": {"v": leak}}, "k": [leak]}
    text = json.dumps(redact_doc("uci.wireless", doc))
    assert leak not in text


@pytest.mark.parametrize("leak", KEY_LEAKS)
def test_planted_key_leaks_are_absent_from_output(leak: str) -> None:
    text = json.dumps(redact_doc("system.board", {leak: 1}))
    assert leak not in text


# Check mode


def test_check_accepts_redacted_output(tmp_path: Path) -> None:
    raw: redact.Json = {
        "values": {
            "cfg0a1b2c": {"ssid": SSID, "key": WIFI_KEY, "bssid": "00:11:22:33:44:55"}
        }
    }
    write_json(tmp_path, "uci.wireless@radio0.json", redact_doc("uci.wireless", raw))
    assert redact.main(["--check", str(tmp_path)]) == 0


@pytest.mark.parametrize(
    ("doc", "source", "expected"),
    [
        ({"v": "00:11:22:33:44:55"}, "system.board", "MAC outside 02:00:00:00:00:xx"),
        ({"v": "10.9.8.7"}, "system.board", "IPv4 outside 192.0.2.0/24"),
        ({"v": "fd12:3456::9"}, "system.board", "IPv6 outside 2001:db8::/32"),
        ({"v": SSID}, "system.board", "string would change under redaction"),
        ({"key": WIFI_KEY}, "system.board", "secret not replaced by SECRET"),
        ({"pin": 1234}, "system.board", "secret not replaced by SECRET"),
        ({"psk": ["a"]}, "system.board", "secret not replaced by SECRET"),
        ({"latitude": 52.37}, "system.board", "number not replaced by 0"),
        (
            {"clients": {"Bob's Phone": 1}},
            "system.board",
            "key would change under redaction",
        ),
        ({"00:11:22:33:44:55": 1}, "system.board", "key would change under redaction"),
    ],
)
def test_check_reports_each_planted_leak(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    doc: redact.Json,
    source: str,
    expected: str,
) -> None:
    write_json(tmp_path, f"{source}.json", doc)
    assert redact.main(["--check", str(tmp_path)]) == 1
    err = capsys.readouterr().err
    assert expected in err


@pytest.mark.parametrize("leak", LEAKS)
def test_check_never_prints_the_offending_value(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], leak: str
) -> None:
    write_json(
        tmp_path,
        "uci.wireless.json",
        {"values": {"cfg0a1b2c": {"v": leak}}, "ip": leak},
    )
    assert redact.main(["--check", str(tmp_path)]) == 1
    captured = capsys.readouterr()
    assert leak not in captured.err
    assert leak not in captured.out
    assert "$.values.cfg0a1b2c.v" in captured.err


@pytest.mark.parametrize("leak", KEY_LEAKS)
def test_check_never_prints_an_offending_key(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], leak: str
) -> None:
    write_json(tmp_path, "system.board.json", {leak: 1})
    assert redact.main(["--check", str(tmp_path)]) == 1
    err = capsys.readouterr().err
    assert leak not in err
    assert "$.<key #0>" in err


def test_check_reports_invalid_json_without_content(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "system.board.json").write_text(
        "{not json 00:11:22:33:44:55", encoding="utf-8"
    )
    assert redact.main(["--check", str(tmp_path)]) == 1
    err = capsys.readouterr().err
    assert "not valid JSON" in err
    assert "00:11:22:33:44:55" not in err


def test_check_accepts_suffix_in_file_name(tmp_path: Path) -> None:
    write_json(
        tmp_path, "uci.wireless@radio1.json", {"values": {"radio1": {"channel": 6}}}
    )
    assert redact.main(["--check", str(tmp_path)]) == 0


def test_check_rejects_missing_directory(tmp_path: Path) -> None:
    assert redact.main(["--check", str(tmp_path / "absent")]) == 2


# Command line


def test_cli_redacts_stdin_to_stdout(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    raw = json.dumps({"hostname": HOST, "release": {"version": "23.05.2"}})
    assert run_cli(["--source", "system.board"], monkeypatch, raw) == 0
    stdout = capsys.readouterr().out
    assert json.loads(stdout) == {"hostname": "x1", "release": {"version": "23.05.2"}}
    assert HOST not in stdout


def test_cli_rejects_invalid_source_name(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(SystemExit) as exc:
        run_cli(["--source", "Bad Source"], monkeypatch)
    assert exc.value.code == 2


def test_cli_rejects_non_finite_numbers(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run_cli(["--source", "system.board"], monkeypatch, '{"v": NaN}') == 2
    assert capsys.readouterr().out == ""


def test_cli_rejects_invalid_json_on_stdin(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run_cli(["--source", "system.board"], monkeypatch, "{00:11:22:33:44:55") == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "00:11:22:33:44:55" not in captured.err


def test_cli_requires_one_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(SystemExit) as exc:
        run_cli([], monkeypatch)
    assert exc.value.code == 2


def test_identity_names_never_keep_a_value() -> None:
    raw: redact.Json = {"ssid": "12345678", "hostname": "lan", "description": ""}
    out, _ = redact.redact_document("network.wireless.status", raw)
    assert out == {"ssid": "x1", "hostname": "x2", "description": ""}
    assert len(redact.check_document("network.wireless.status", raw)) == 2


def test_mobility_domain_and_time_of_the_read_are_replaced() -> None:
    raw: redact.Json = {
        "mobility_domain": "4f57",
        "localtime": 1700000000,
        "uptime": 60,
    }
    assert redact_doc("x.y", raw) == {
        "mobility_domain": "x1",
        "localtime": 0,
        "uptime": 60,
    }
    assert len(redact.check_document("x.y", raw)) == 2
