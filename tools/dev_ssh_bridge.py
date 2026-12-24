# /// script
# requires-python = ">=3.14"
# dependencies = []
# ///
"""TEMPORARY, development only: run wrtscope against devices through SSH. Remove before release.

Listens on 127.0.0.1, answers wrtscope's ubus requests, and runs each call on the device
with `ssh HOST ubus call`. Only calls in the read-only ACL of `wrtscope config acl` are run.
A device needs no password and is not changed. The command gets a random WRTSCOPE_PASSWORD.

Usage:
  uv run tools/dev_ssh_bridge.py [--port N] [--dryrun] [-v] HOST[,HOST...] -- COMMAND [ARG...]

Switches:
  --port N       port on 127.0.0.1 for the first host (default 18072), the next host gets the
                 next port. The config needs url = "http://127.0.0.1:18072" and
                 allow_http = true for the first host, and so on
  --dryrun       run nothing on the device: answer each allowed call as absent
  -v, --verbose  print each call to stderr
"""

import argparse
import hmac
import json
import os
import secrets
import shlex
import subprocess
import sys
import tempfile
import threading
from contextlib import ExitStack
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Self

type Json = None | bool | int | float | str | list[Json] | dict[str, Json]

REPO = Path(__file__).resolve().parent.parent
MAX_REQUEST = 65536
CALL_TIMEOUT_S = 8
UBUS_NOT_FOUND = 4
UBUS_DENIED = 6
UBUS_TIMEOUT = 7


def as_dict(value: Json) -> dict[str, Json]:
    return value if isinstance(value, dict) else {}


def as_list(value: Json) -> list[Json]:
    return value if isinstance(value, list) else []


@dataclass(slots=True, frozen=True)
class Acl:
    """The `read` part of the ACL that wrtscope generates."""

    ubus: dict[str, Json]
    uci: list[Json]
    file: dict[str, Json]

    @classmethod
    def parse(cls, text: str) -> Self:
        read = as_dict(as_dict(as_dict(json.loads(text)).get("wrtscope")).get("read"))
        return cls(
            as_dict(read.get("ubus")),
            as_list(read.get("uci")),
            as_dict(read.get("file")),
        )

    def allows(self, obj: str, method: str, args: dict[str, Json]) -> bool:
        key = "hostapd.*" if obj.startswith("hostapd.") else obj
        if method not in as_list(self.ubus.get(key)):
            return False
        if obj == "uci" and method == "get":
            return args.get("config") in self.uci
        if obj == "file":
            return method == "read" and args.get("path") in self.file
        return True

    def granted(self) -> Json:
        """The `acls` of a login reply."""
        return {
            "access-group": {"wrtscope": ["read"]},
            "ubus": self.ubus,
            "uci": {str(name): ["read"] for name in self.uci},
            "file": self.file,
        }


@dataclass(slots=True)
class Bridge:
    acl: Acl
    ssh: list[str]
    password: str
    session: str
    dryrun: bool
    verbose: bool

    def answer(self, request: Json) -> Json:
        """The JSON-RPC reply to one request."""
        body = as_dict(request)
        match body.get("params"):
            case [str(session), str(obj), str(method), dict(args)]:
                result = self.call(session, obj, method, args)
            case _:
                result = [2]
        return {"jsonrpc": "2.0", "id": body.get("id"), "result": result}

    def call(
        self, session: str, obj: str, method: str, args: dict[str, Json]
    ) -> list[Json]:
        if (obj, method) == ("session", "login"):
            if not hmac.compare_digest(
                str(args.get("password")).encode(), self.password.encode()
            ):
                return [UBUS_DENIED]
            return [0, {"ubus_rpc_session": self.session, "acls": self.acl.granted()}]
        if not hmac.compare_digest(session.encode(), self.session.encode()):
            return [UBUS_DENIED]
        if obj == "session":
            return [0] if method == "destroy" else [UBUS_DENIED]
        if not self.acl.allows(obj, method, args):
            return [UBUS_DENIED]
        return self.run(obj, method, args)

    def run(self, obj: str, method: str, args: dict[str, Json]) -> list[Json]:
        words = [
            "ubus",
            "-S",
            "-t",
            str(CALL_TIMEOUT_S),
            "call",
            obj,
            method,
            json.dumps(args),
        ]
        remote = shlex.join(words)
        if self.verbose:
            print(remote, file=sys.stderr)
        if self.dryrun:
            return [UBUS_NOT_FOUND]
        try:
            done = subprocess.run(
                [*self.ssh, remote],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=CALL_TIMEOUT_S + 1,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return [UBUS_TIMEOUT]
        if done.returncode != 0:
            # `ubus` exits with the ubus status. ssh itself exits with 255.
            return [done.returncode]
        return [0, json.loads(done.stdout)] if done.stdout.strip() else [0]


def handler(bridge: Bridge) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            try:
                size = int(self.headers.get("content-length", ""))
                if self.path != "/ubus" or not 0 < size <= MAX_REQUEST:
                    raise ValueError
                reply = json.dumps(
                    bridge.answer(json.loads(self.rfile.read(size)))
                ).encode()
            except ValueError:
                self.send_error(400)
                return
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

        def log_message(self, format: str, *args: object) -> None:
            """Quiet: --verbose prints the calls."""

    return Handler


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Development only: wrtscope through SSH."
    )
    parser.add_argument("--port", type=int, default=18072)
    parser.add_argument("--dryrun", action="store_true")
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("hosts", metavar="HOST[,HOST...]")
    parser.add_argument("command", nargs="+")
    options = parser.parse_args()
    hosts: list[str] = options.hosts.split(",")
    if any(not host or host.startswith("-") for host in hosts):
        parser.error("a HOST must not be empty or start with -")

    generated = subprocess.run(
        ["cargo", "run", "--quiet", "--locked", "--", "config", "acl", "--json"],
        cwd=REPO,
        capture_output=True,
        text=True,
        check=True,
    )
    acl = Acl.parse(generated.stdout)
    password = secrets.token_hex(16)
    with (
        tempfile.TemporaryDirectory(prefix="wrtscope-") as directory,
        ExitStack() as stack,
    ):
        for index, host in enumerate(hosts):
            # One SSH connection for all calls. It closes some seconds after the last one.
            ssh = ["ssh", "-T", "-o", "BatchMode=yes", "-o", "LogLevel=ERROR"]
            ssh += ["-o", "RemoteCommand=none", "-o", "ConnectTimeout=8"]
            ssh += [
                "-o",
                "ControlMaster=auto",
                "-o",
                f"ControlPath={directory}/{index}",
            ]
            ssh += ["-o", "ControlPersist=15"]
            bridge = Bridge(
                acl=acl,
                ssh=[*ssh, host],
                password=password,
                session=secrets.token_hex(16),
                dryrun=options.dryrun,
                verbose=options.verbose,
            )
            address = ("127.0.0.1", options.port + index)
            server = stack.enter_context(HTTPServer(address, handler(bridge)))
            threading.Thread(target=server.serve_forever, daemon=True).start()
            if not options.dryrun:
                close = [*ssh, "-O", "exit", host]
                stack.callback(subprocess.run, close, capture_output=True, check=False)
            stack.callback(server.shutdown)
        environment = {**os.environ, "WRTSCOPE_PASSWORD": password}
        code = subprocess.run(options.command, env=environment, check=False).returncode
    return code


if __name__ == "__main__":
    sys.exit(main())
