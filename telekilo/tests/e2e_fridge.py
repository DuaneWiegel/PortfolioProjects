#!/usr/bin/env python3
"""End-to-end for constrained hardware: panel -> bridge -> relay -> rust client."""

from __future__ import annotations

import json
import os
import re
import queue
import threading
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORE = ROOT / "core"
PANEL = ROOT / "clients" / "embedded-c" / "kilo-panel"
FAILURES: list[str] = []


def check(name: str, condition: bool, detail: str = "") -> None:
    print(f"  {'ok  ' if condition else 'FAIL'} {name} {'' if condition else detail}")
    if not condition:
        FAILURES.append(name)


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def build() -> None:
    build_core = subprocess.run(
        ["cargo", "build", "--quiet", "-p", "telekilo-relay", "-p", "telekilo-cli", "-p", "telekilo-bridge"],
        cwd=CORE, capture_output=True, text=True,
    )
    if build_core.returncode != 0:
        print(build_core.stderr[-3000:])
        raise SystemExit("core build failed")
    build_panel = subprocess.run(["make", "-s"], cwd=ROOT / "clients" / "embedded-c",
                                 capture_output=True, text=True)
    if build_panel.returncode != 0:
        print(build_panel.stderr[-3000:])
        raise SystemExit("panel build failed")


def rust_cli(store: Path, relay: str, *args: str) -> str:
    env = dict(os.environ, TELEKILO_PASSPHRASE="fridge-e2e")
    result = subprocess.run(
        [str(CORE / "target" / "debug" / "telekilo"), "--store", str(store), "--relay", relay, *args],
        capture_output=True, text=True, env=env, timeout=120,
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip())
    return result.stdout


class Panel:
    def __init__(self, port: int, device: str) -> None:
        self.proc = subprocess.Popen(
            [str(PANEL), "--port", str(port), "--device", device],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, bufsize=1,
        )
        self.lines: queue.Queue[str] = queue.Queue()
        self.errors: queue.Queue[str] = queue.Queue()
        threading.Thread(target=self._pump, args=(self.proc.stdout, self.lines), daemon=True).start()
        threading.Thread(target=self._pump, args=(self.proc.stderr, self.errors), daemon=True).start()

    def _pump(self, stream, sink: queue.Queue[str]) -> None:
        for line in stream:
            sink.put(line.rstrip("\n"))

    def next_line(self, timeout: float = 20.0) -> str:
        try:
            return self.lines.get(timeout=timeout)
        except queue.Empty:
            return ""

    def wait_for(self, needle: str, timeout: float = 25.0) -> str:
        deadline = time.time() + timeout
        collected = []
        while time.time() < deadline:
            line = self.next_line(timeout=1.0)
            if not line:
                continue
            collected.append(line)
            if needle in line:
                return line
        return " | ".join(collected)

    def send(self, line: str) -> None:
        self.proc.stdin.write(line + "\n")
        self.proc.stdin.flush()

    def close(self) -> None:
        try:
            self.send("QUIT")
            self.proc.wait(timeout=5)
        except Exception:
            self.proc.kill()


def main() -> int:
    print("== telekilo smart-fridge / embedded panel ==")
    build()

    status = subprocess.run([str(PANEL), "--selftest", str(ROOT / "vectors" / "interop.flat")],
                            capture_output=True, text=True)
    check("panel crypto selftest", status.returncode == 0 and "passed" in status.stdout, status.stdout)

    workdir = Path(tempfile.mkdtemp(prefix="telekilo-fridge-"))
    relay_port = free_port()
    bridge_port = free_port()
    relay = f"http://127.0.0.1:{relay_port}"
    relay_proc = subprocess.Popen(
        [str(CORE / "target" / "debug" / "telekilo-relay"), "--port", str(relay_port), "--pow-difficulty", "4"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
    )
    bridge_proc = None
    panel = None
    try:
        for _ in range(80):
            try:
                with urllib.request.urlopen(f"{relay}/healthz", timeout=2) as response:
                    if json.loads(response.read())["ok"]:
                        break
            except Exception:
                time.sleep(0.1)
        bridge_proc = subprocess.Popen(
            [
                str(CORE / "target" / "debug" / "telekilo-bridge"),
                "--listen", f"127.0.0.1:{bridge_port}",
                "--relay", relay,
                "--state", str(workdir / "bridge"),
                "--passphrase", "bridge-pass",
            ],
            stdout=subprocess.DEVNULL, stderr=open(workdir / "bridge.err", "w"), start_new_session=True,
            env=dict(os.environ, TELEKILO_BRIDGE_PASSPHRASE="bridge-pass"),
        )
        time.sleep(0.6)

        rust_store = workdir / "rust.tkv"
        rust_handle = re.search(r"handle:\s+([0-9a-f]{20})", rust_cli(rust_store, relay, "init")).group(1)
        rust_cli(rust_store, relay, "bundle", "--publish")

        panel = Panel(bridge_port, "kitchen-panel")
        ready = panel.wait_for("handle:", timeout=20)
        panel_handle = re.search(r"handle: ([0-9a-f]{20})", ready)
        check("panel received handle from bridge", panel_handle is not None, ready)
        if not panel_handle:
            return 1
        panel_handle = panel_handle.group(1)

        rust_cli(rust_store, relay, "add", "--handle", panel_handle, "--alias", "fridge")
        panel.send("PING")
        check("panel ping/pong", "PONG" in panel.wait_for("PONG", timeout=10))

        rust_cli(rust_store, relay, "send", "--to", panel_handle, "--text", "dinner at eight")
        delivered = panel.wait_for("dinner at eight", timeout=30)
        check("rust -> panel message shown", "dinner at eight" in delivered, delivered)

        panel.send(f"SEND {rust_handle} the milk is expired")
        check("panel send acknowledged", "OK" in panel.wait_for("OK", timeout=30))
        polled = rust_cli(rust_store, relay, "poll")
        check("panel -> rust message delivered", "the milk is expired" in polled, polled)

        panel.send("SEND deadbeef nope")
        check("panel handles bad handle gracefully", "ERR" in panel.wait_for("ERR", timeout=10))

        stats = json.loads(urllib.request.urlopen(f"{relay}/v1/stats", timeout=5).read())
        check("relay moved envelopes both ways", stats["envelopes_in"] >= 2 and stats["envelopes_out"] >= 2, str(stats))
    finally:
        if panel:
            panel.close()
        for proc in (bridge_proc, relay_proc):
            if proc:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
        if FAILURES:
            print("     bridge stderr:", (workdir / "bridge.err").read_text()[-800:] if (workdir / "bridge.err").exists() else "none")
            print("     workdir:", workdir)
        else:
            shutil.rmtree(workdir, ignore_errors=True)

    print()
    if FAILURES:
        print(f"{len(FAILURES)} failure(s): {', '.join(FAILURES)}")
        return 1
    print("embedded panel interop passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
