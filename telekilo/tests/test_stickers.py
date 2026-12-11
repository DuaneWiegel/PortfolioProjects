#!/usr/bin/env python3
"""Validate sticker packs: manifests, SVG integrity, licensing, no external refs."""

from __future__ import annotations

import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKS = ROOT / "stickers" / "packs"
CATALOG = ROOT / "stickers" / "catalog.json"
FAILURES: list[str] = []
STICKER_ID = re.compile(r"^[a-z0-9][a-z0-9_-]{1,39}$")


def check(name: str, condition: bool, detail: str = "") -> None:
    print(f"  {'ok  ' if condition else 'FAIL'} {name} {'' if condition else detail}")
    if not condition:
        FAILURES.append(name)


def main() -> int:
    print("== sticker packs ==")
    catalog = json.loads(CATALOG.read_text())
    check("catalog schema", catalog.get("schema") == 1)
    check("catalog license is CC0", catalog.get("license") == "CC0-1.0")
    listed = {pack["id"] for pack in catalog["packs"]}
    on_disk = {path.name for path in PACKS.iterdir() if path.is_dir()}
    check("catalog matches disk", listed == on_disk, f"{listed} vs {on_disk}")

    total = 0
    animated = 0
    for pack_id in sorted(on_disk):
        manifest = json.loads((PACKS / pack_id / "pack.json").read_text())
        check(f"{pack_id}: schema", manifest["schema"] == 1)
        check(f"{pack_id}: id matches directory", manifest["id"] == pack_id)
        check(f"{pack_id}: license declared", manifest["license"] == "CC0-1.0")
        check(f"{pack_id}: author declared", bool(manifest["author"].strip()))
        check(f"{pack_id}: has stickers", 1 <= len(manifest["stickers"]) <= 64)
        check(f"{pack_id}: cover exists", (PACKS / pack_id / manifest["cover"]).exists())

        seen = set()
        for sticker in manifest["stickers"]:
            total += 1
            sticker_id = sticker["id"]
            check(f"{pack_id}/{sticker_id}: id shape", bool(STICKER_ID.match(sticker_id)), sticker_id)
            check(f"{pack_id}/{sticker_id}: unique", sticker_id not in seen)
            seen.add(sticker_id)
            check(f"{pack_id}/{sticker_id}: has alt text", len(sticker.get("alt", "")) > 8)
            path = PACKS / pack_id / sticker["file"]
            check(f"{pack_id}/{sticker_id}: file exists", path.exists(), str(path))
            if not path.exists():
                continue
            raw = path.read_text(encoding="utf-8")
            check(f"{pack_id}/{sticker_id}: reasonable size", len(raw) < 512 * 1024)
            without_namespace = re.sub(r'xmlns="[^"]+"', "", raw)
            check(
                f"{pack_id}/{sticker_id}: no external references",
                "http://" not in without_namespace
                and "https://" not in without_namespace
                and "xlink:href" not in raw
                and "url(http" not in without_namespace,
            )
            check(f"{pack_id}/{sticker_id}: no scripts", "<script" not in raw.lower())
            try:
                root = ET.fromstring(raw)
            except ET.ParseError as error:
                check(f"{pack_id}/{sticker_id}: xml parses", False, str(error))
                continue
            check(f"{pack_id}/{sticker_id}: svg root", root.tag.endswith("svg"))
            check(f"{pack_id}/{sticker_id}: has viewBox", "viewBox" in root.attrib)
            has_animation = "<animate" in raw
            if sticker.get("animated"):
                animated += 1
                check(f"{pack_id}/{sticker_id}: animation present", has_animation)
            else:
                check(f"{pack_id}/{sticker_id}: static", not has_animation)

    check("sticker count", 18 <= total <= 200, str(total))
    check("animated stickers exist", animated >= 6, str(animated))
    check("every pack has a title", all(json.loads((PACKS / p / "pack.json").read_text())["name"] for p in on_disk))

    print()
    if FAILURES:
        print(f"{len(FAILURES)} failure(s): {', '.join(FAILURES)}")
        return 1
    print(f"sticker validation passed ({total} stickers, {animated} animated)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
