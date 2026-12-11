#!/usr/bin/env python3
"""End-to-end harness: real relay binary, real CLI clients, real HTTP."""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORE = ROOT / "core"
PASSPHRASE = "e2e-passphrase"
FAILURES: list[str] = []


def check(name: str, condition: bool, detail: str = "") -> None:
    if condition:
        print(f"  ok   {name}")
    else:
        print(f"  FAIL {name} {detail}")
        FAILURES.append(name)


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def cli(store: Path, relay: str, *args: str, check_rc: bool = True) -> str:
    command = [
        str(CORE / "target" / "debug" / "telekilo"),
        "--store",
        str(store),
        "--relay",
        relay,
        *args,
    ]
    env = dict(os.environ, TELEKILO_PASSPHRASE=PASSPHRASE)
    result = subprocess.run(command, capture_output=True, text=True, env=env, timeout=120)
    if check_rc and result.returncode != 0:
        raise RuntimeError(f"{' '.join(command)} failed: {result.stderr.strip()}")
    return result.stdout


def handle_from_init(output: str) -> str:
    match = re.search(r"handle:\s+([0-9a-f]{20})", output)
    if not match:
        raise RuntimeError(f"no handle in init output: {output}")
    return match.group(1)


def http_get_json(url: str) -> dict:
    with urllib.request.urlopen(url, timeout=10) as response:
        return json.loads(response.read().decode())


def http_status(url: str, data: bytes | None = None) -> int:
    request = urllib.request.Request(
        url,
        data=data,
        method="POST" if data is not None else "GET",
        headers={"content-type": "application/octet-stream"},
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status
    except urllib.error.HTTPError as error:
        return error.code


def main() -> int:
    print("== telekilo end-to-end ==")
    print("building binaries")
    build = subprocess.run(
        ["cargo", "build", "--quiet", "-p", "telekilo-relay", "-p", "telekilo-cli"],
        cwd=CORE,
        capture_output=True,
        text=True,
    )
    if build.returncode != 0:
        print(build.stderr[-4000:])
        return 1

    workdir = Path(tempfile.mkdtemp(prefix="telekilo-e2e-"))
    port = free_port()
    relay = f"http://127.0.0.1:{port}"
    relay_proc = subprocess.Popen(
        [
            str(CORE / "target" / "debug" / "telekilo-relay"),
            "--port",
            str(port),
            "--pow-difficulty",
            "8",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        start_new_session=True,
    )
    try:
        for _ in range(60):
            try:
                health = http_get_json(f"{relay}/healthz")
                if health.get("ok"):
                    break
            except Exception:
                time.sleep(0.1)
        else:
            raise RuntimeError("relay never became healthy")

        print("relay params")
        params = http_get_json(f"{relay}/v1/params")
        check("protocol advertised", params["protocol"] == "telekilo/1")
        check("no ip logging advertised", "no source addresses" in params["logging"])
        check("memory-only retention", "memory only" in params["retention"])

        alice_store = workdir / "alice.tkv"
        bob_store = workdir / "bob.tkv"
        alice = handle_from_init(cli(alice_store, relay, "init", "--ttl", "3600"))
        bob = handle_from_init(cli(bob_store, relay, "init"))
        check("distinct identities", alice != bob)

        cli(alice_store, relay, "bundle", "--publish")
        cli(bob_store, relay, "bundle", "--publish")

        add_output = cli(alice_store, relay, "add", "--handle", bob, "--alias", "bob")
        check("contact added with safety number", "safety number" in add_output)
        cli(bob_store, relay, "add", "--handle", alice, "--alias", "alice")

        alice_number = cli(alice_store, relay, "verify", "--with", bob)
        bob_number = cli(bob_store, relay, "verify", "--with", alice)
        alice_digits = re.findall(r"^\s+((?:\d{5} ){11}\d{5})$", alice_number, re.MULTILINE)
        bob_digits = re.findall(r"^\s+((?:\d{5} ){11}\d{5})$", bob_number, re.MULTILINE)
        check("safety numbers match", alice_digits == bob_digits, f"{alice_digits} != {bob_digits}")

        print("message exchange")
        cli(alice_store, relay, "send", "--to", bob, "--text", "hello bob")
        poll = cli(bob_store, relay, "poll")
        check("text delivered", "hello bob" in poll, poll)

        cli(bob_store, relay, "send", "--to", alice, "--text", "hi alice, bob here")
        poll = cli(alice_store, relay, "poll")
        check("reply delivered", "hi alice, bob here" in poll, poll)

        cli(alice_store, relay, "send", "--to", bob, "--sticker", "cute-critters/blob-wave")
        poll = cli(bob_store, relay, "poll")
        check("sticker delivered", "sticker" in poll, poll)

        print("relay isolation")
        third_store = workdir / "carol.tkv"
        carol = handle_from_init(cli(third_store, relay, "init"))
        cli(third_store, relay, "bundle", "--publish")
        empty = cli(third_store, relay, "poll")
        check("no cross-delivery", "00 new" in empty or "received 0" in empty, empty)
        check("three handles differ", len({alice, bob, carol}) == 3)

        print("vault confidentiality")
        raw = alice_store.read_bytes()
        check("vault has telekilo magic", raw.startswith(b"TKLV1"))
        check("vault does not contain plaintext", b"hello bob" not in raw)
        check("vault is not json", b"{\"version\"" not in raw)

        print("relay abuse controls")
        check("unknown bundle is 404", http_status(f"{relay}/v1/bundle/{'0' * 20}") == 404)
        check("malformed envelope is 400", http_status(f"{relay}/v1/envelope", b"garbage") == 400)
        check("oversized envelope is 413", http_status(f"{relay}/v1/envelope", b"x" * 300000) == 413)
        check(
            "unauthenticated bundle is rejected",
            http_status(f"{relay}/v1/bundle", b"\x00" * 200) == 400,
        )

        print("stats stay metadata-only")
        stats = http_get_json(f"{relay}/v1/stats")
        stats_text = json.dumps(stats)
        check("no addresses in stats", "127.0.0.1" not in stats_text)
        check("no handle in stats", alice not in stats_text)
        check("envelopes counted", stats["envelopes_in"] >= 3)

        print("panic wipe")
        cli(alice_store, relay, "panic")
        check("vault removed", not alice_store.exists())
    finally:
        relay_proc.terminate()
        try:
            relay_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            relay_proc.kill()
        shutil.rmtree(workdir, ignore_errors=True)

    print()
    if FAILURES:
        print(f"{len(FAILURES)} failure(s): {', '.join(FAILURES)}")
        return 1
    print("all end-to-end checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
