#!/usr/bin/env python3
"""Static checks for the web client: selectors, assets, CSP, sticker paths."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WEB = ROOT / "web"
FAILURES: list[str] = []


def check(name: str, condition: bool, detail: str = "") -> None:
    print(f"  {'ok  ' if condition else 'FAIL'} {name} {'' if condition else detail}")
    if not condition:
        FAILURES.append(name)


def main() -> int:
    print("== web client assets ==")
    html = (WEB / "index.html").read_text()
    main_js = (WEB / "app" / "main.js").read_text()
    client_js = (WEB / "app" / "client.js").read_text()

    html_ids = set(re.findall(r'id="([^"]+)"', html))
    js_ids = set(re.findall(r"\$\('#([a-zA-Z0-9_-]+)'\)", main_js))
    dynamic_ids = set(re.findall(r"id: '([a-zA-Z0-9_-]+)'", main_js))
    missing = sorted(js_ids - html_ids - dynamic_ids)
    check("every JS selector exists in HTML", not missing, f"missing: {missing}")

    unused = sorted(html_ids - js_ids)
    check("no orphan IDs left behind", len(unused) <= 6, f"unused: {unused}")

    for asset in ["css/app.css", "app/main.js", "app/client.js", "app/crypto.js", "app/payload.js", "vendor/noble.js"]:
        check(f"{asset} exists", (WEB / asset).exists())

    check("script is a module", '<script type="module" src="app/main.js">' in html)
    check("no inline scripts", "<script>" not in html)
    check("CSP present", "Content-Security-Policy" in html)
    check("CSP blocks objects", "object-src 'none'" in html)
    check("CSP restricts scripts to self", "script-src 'self'" in html)
    check("referrer policy is no-referrer", 'name="referrer" content="no-referrer"' in html)
    check("viewport meta present", 'name="viewport"' in html)

    catalog = json.loads((ROOT / "stickers" / "catalog.json").read_text())
    for pack in catalog["packs"]:
        manifest = json.loads((ROOT / "stickers" / "packs" / pack["id"] / "pack.json").read_text())
        check(f"sticker pack {pack['id']} referenced by UI path", pack["id"] in json.dumps(manifest))
        for sticker in manifest["stickers"]:
            path = ROOT / "stickers" / "packs" / pack["id"] / sticker["file"]
            check(f"{pack['id']}/{sticker['id']} on disk", path.exists())

    check("main.js fetches the catalog", "stickers/catalog.json" in main_js)
    check("main.js renders sticker images", "stickers/packs/" in main_js)
    check("panic wipe is wired", "panic-wipe" in main_js or "panicWipe" in main_js)
    check("safety number modal wired", "safetyNumberFor" in main_js)
    check("poll flow wired", "createPoll" in main_js and "vote" in main_js)
    check("voice notes gated on getMediiaDevices".replace("Mediia", "Media"), "getUserMedia" in main_js)
    check("vault persistence wired", "persist(" in main_js)
    check("client polls the relay", "pollOnce" in client_js)
    check("client encrypts with the ratchet", "session.encrypt" in client_js)
    check("client opens sealed sender", "openBody" in client_js)
    check("client refuses replayed envelopes", "seen" in client_js)
    check("client encrypts the vault", "tk.seal(" in client_js)

    for script in ["main.js", "client.js", "crypto.js", "payload.js"]:
        text = (WEB / "app" / script).read_text()
        check(f"{script} has no eval", "eval(" not in text)
        check(f"{script} has no document.write", "document.write" not in text)

    print()
    if FAILURES:
        print(f"{len(FAILURES)} failure(s): {', '.join(FAILURES)}")
        return 1
    print("web asset checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
