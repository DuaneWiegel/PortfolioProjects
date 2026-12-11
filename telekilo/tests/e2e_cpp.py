#!/usr/bin/env python3
"""Cross-language end-to-end: the C++ client talks to the Rust CLI over a real relay."""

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
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORE = ROOT / "core"
CPP = ROOT / "clients" / "cpp"
KILO = Path(tempfile.gettempdir()) / "telekilo-cpp-client"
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


def build_cpp() -> None:
    command = [
        "g++", "-O2", "-std=c++17", "-DED25519_SHA512",
        "-I", str(CPP / "include"), "-I", str(CPP / "third_party"),
        str(CPP / "src/core.cpp"), str(CPP / "src/primitives.cpp"),
        str(CPP / "src/http.cpp"), str(CPP / "src/main.cpp"),
        str(CPP / "third_party/monocypher.c"), str(CPP / "third_party/monocypher-ed25519.c"),
        "-o", str(KILO),
    ]
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode != 0:
        print(result.stderr[-4000:])
        raise SystemExit("cpp build failed")


def kilo(*args: str, expect_ok: bool = True) -> tuple[int, str, str]:
    result = subprocess.run([str(KILO), *args], capture_output=True, text=True, timeout=180)
    if expect_ok and result.returncode != 0:
        raise RuntimeError(f"kilo {' '.join(args)} failed: {result.stderr.strip()}")
    return result.returncode, result.stdout, result.stderr


def rust_cli(store: Path, relay: str, *args: str) -> str:
    command = [
        str(CORE / "target" / "debug" / "telekilo"),
        "--store", str(store), "--relay", relay, *args,
    ]
    env = dict(os.environ, TELEKILO_PASSPHRASE="cpp-e2e")
    result = subprocess.run(command, capture_output=True, text=True, env=env, timeout=180)
    if result.returncode != 0:
        raise RuntimeError(f"rust cli {' '.join(args)} failed: {result.stderr.strip()}")
    return result.stdout


def main() -> int:
    print("== telekilo C++ <-> Rust interop ==")
    print("building")
    build_cpp()
    status, out, _ = kilo("selftest", str(ROOT / "vectors" / "interop.flat"))
    check("cpp vector selftest", status == 0 and "selftest passed" in out, out[-300:])

    build = subprocess.run(
        ["cargo", "build", "--quiet", "-p", "telekilo-relay", "-p", "telekilo-cli"],
        cwd=CORE, capture_output=True, text=True,
    )
    if build.returncode != 0:
        print(build.stderr[-4000:])
        return 1

    workdir = Path(tempfile.mkdtemp(prefix="telekilo-cpp-"))
    port = free_port()
    relay = f"http://127.0.0.1:{port}"
    relay_proc = subprocess.Popen(
        [str(CORE / "target" / "debug" / "telekilo-relay"), "--port", str(port), "--pow-difficulty", "4"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
    )
    try:
        for _ in range(80):
            try:
                with urllib.request.urlopen(f"{relay}/healthz", timeout=2) as response:
                    if json.loads(response.read())["ok"]:
                        break
            except Exception:
                time.sleep(0.1)
        else:
            raise RuntimeError("relay never came up")

        rust_store = workdir / "rust.tkv"
        rust_init = rust_cli(rust_store, relay, "init")
        rust_handle = re.search(r"handle:\s+([0-9a-f]{20})", rust_init).group(1)
        rust_cli(rust_store, relay, "bundle", "--publish")

        cpp_dir = workdir / "cpp-device"
        _, cpp_init, _ = kilo("init", str(cpp_dir))
        cpp_handle = re.search(r"handle:\s+([0-9a-f]{20})", cpp_init).group(1)
        check("distinct handles", cpp_handle != rust_handle, f"{cpp_handle} vs {rust_handle}")
        kilo("bundle", str(cpp_dir), "--publish", "--relay", relay)

        rust_cli(rust_store, relay, "add", "--handle", cpp_handle, "--alias", "cpp")
        kilo("add", str(cpp_dir), "--handle", rust_handle, "--alias", "rust", "--relay", relay)

        rust_cli(rust_store, relay, "send", "--to", cpp_handle, "--text", "hello from rust to cpp")
        _, poll_out, _ = kilo("poll", str(cpp_dir), "--relay", relay)
        check("rust -> cpp decrypted", "hello from rust to cpp" in poll_out, poll_out)

        kilo("send", str(cpp_dir), "--to", rust_handle, "--text", "cpp says hi", "--relay", relay)
        rust_poll = rust_cli(rust_store, relay, "poll")
        check("cpp -> rust decrypted", "cpp says hi" in rust_poll, rust_poll)

        for index in range(3):
            rust_cli(rust_store, relay, "send", "--to", cpp_handle, "--text", f"ratchet {index}")
        _, burst, _ = kilo("poll", str(cpp_dir), "--relay", relay)
        check(
            "multiple ratchet steps",
            all(f"ratchet {index}" in burst for index in range(3)),
            burst,
        )

        kilo("send", str(cpp_dir), "--to", rust_handle, "--text", "post-ratchet reply", "--relay", relay)
        rust_poll = rust_cli(rust_store, relay, "poll")
        check("cpp reply after ratchet", "post-ratchet reply" in rust_poll, rust_poll)

        _, whoami, _ = kilo("whoami", str(cpp_dir))
        check("whoami shows handle", cpp_handle in whoami, whoami)

        tampered = subprocess.run(
            [str(KILO), "send", str(cpp_dir), "--to", rust_handle, "--text", "x",
             "--relay", "http://127.0.0.1:1"],
            capture_output=True, text=True, timeout=60,
        )
        check("cpp refuses unreachable relay", tampered.returncode != 0, tampered.stdout + tampered.stderr)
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
    print("C++ interop passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
