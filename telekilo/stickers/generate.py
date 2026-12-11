#!/usr/bin/env python3
"""Generate the Telekilo sticker packs as self-contained SVGs."""

from __future__ import annotations

import json
import math
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SIZE = 256

PALETTE = {
    "ink": "#1b1230",
    "cream": "#fff5e6",
    "blush": "#ff8fa3",
    "rose": "#ff4d6d",
    "pink": "#ffb3c6",
    "mint": "#7bf1c8",
    "teal": "#2ec4b6",
    "sky": "#8ecae6",
    "grape": "#b892ff",
    "sun": "#ffd166",
    "mango": "#ff9f1c",
    "coal": "#2b2d42",
    "white": "#ffffff",
    "lilac": "#e0c3fc",
}


def svg_open() -> list[str]:
    return [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {SIZE} {SIZE}" width="{SIZE}" height="{SIZE}" role="img">',
        "<defs>",
        '<radialGradient id="glow" cx="50%" cy="35%" r="65%">'
        '<stop offset="0%" stop-color="#ffffff" stop-opacity="0.55"/>'
        '<stop offset="100%" stop-color="#ffffff" stop-opacity="0"/>'
        "</radialGradient>",
        "</defs>",
    ]


def svg_close(parts: list[str]) -> str:
    parts.append("</svg>")
    return "\n".join(parts) + "\n"


def body(parts, fill="mint", cx=128, cy=140, rx=86, ry=80):
    parts.append(f'<ellipse cx="{cx}" cy="{cy + 8}" rx="{rx + 4}" ry="{ry + 4}" fill="{PALETTE["ink"]}" opacity="0.18"/>')
    parts.append(f'<ellipse cx="{cx}" cy="{cy}" rx="{rx}" ry="{ry}" fill="{PALETTE[fill]}"/>')
    parts.append(f'<ellipse cx="{cx}" cy="{cy - 18}" rx="{rx - 18}" ry="{ry - 26}" fill="url(#glow)"/>')


def eyes(parts, mood="happy", color="ink", dx=0):
    ink = PALETTE[color]
    if mood == "happy":
        parts.append(f'<circle cx="{96 + dx}" cy="126" r="11" fill="{ink}"/>')
        parts.append(f'<circle cx="{160 + dx}" cy="126" r="11" fill="{ink}"/>')
        parts.append(f'<circle cx="{100 + dx}" cy="121" r="4" fill="{PALETTE["white"]}"/>')
        parts.append(f'<circle cx="{164 + dx}" cy="121" r="4" fill="{PALETTE["white"]}"/>')
    elif mood == "wink":
        parts.append(f'<path d="M86 {126} q10 -12 20 0" stroke="{ink}" stroke-width="8" fill="none" stroke-linecap="round"/>')
        parts.append(f'<circle cx="{160 + dx}" cy="126" r="11" fill="{ink}"/>')
        parts.append(f'<circle cx="{164 + dx}" cy="121" r="4" fill="{PALETTE["white"]}"/>')
    elif mood == "hearts":
        for cx in (96, 160):
            parts.append(heart(cx, 126, 13, "rose"))
    elif mood == "closed":
        parts.append(f'<path d="M84 126 q12 12 24 0" stroke="{ink}" stroke-width="7" fill="none" stroke-linecap="round"/>')
        parts.append(f'<path d="M148 126 q12 12 24 0" stroke="{ink}" stroke-width="7" fill="none" stroke-linecap="round"/>')
    elif mood == "smug":
        parts.append(f'<path d="M84 128 q12 -10 24 0" stroke="{ink}" stroke-width="7" fill="none" stroke-linecap="round"/>')
        parts.append(f'<circle cx="{160 + dx}" cy="126" r="10" fill="{ink}"/>')
        parts.append(f'<circle cx="{163 + dx}" cy="122" r="3.5" fill="{PALETTE["white"]}"/>')


def heart(cx, cy, scale, fill="rose"):
    return (
        f'<path transform="translate({cx - scale} {cy - scale}) scale({scale / 12})" '
        f'd="M12 21s-9-5.6-9-11a5 5 0 0 1 9-2.7A5 5 0 0 1 21 10c0 5.4-9 11-9 11z" '
        f'fill="{PALETTE[fill]}"/>'
    )


def blush(parts, fill="pink", dx=0):
    parts.append(f'<ellipse cx="{78 + dx}" cy="150" rx="14" ry="8" fill="{PALETTE[fill]}" opacity="0.75"/>')
    parts.append(f'<ellipse cx="{178 + dx}" cy="150" rx="14" ry="8" fill="{PALETTE[fill]}" opacity="0.75"/>')


def mouth(parts, style="smile", color="ink"):
    ink = PALETTE[color]
    if style == "smile":
        parts.append(f'<path d="M104 158 q24 22 48 0" stroke="{ink}" stroke-width="8" fill="none" stroke-linecap="round"/>')
    elif style == "open":
        parts.append(f'<path d="M104 154 q24 34 48 0 q-24 12 -48 0z" fill="{ink}"/>')
    elif style == "smirk":
        parts.append(f'<path d="M108 162 q26 6 40 -10" stroke="{ink}" stroke-width="8" fill="none" stroke-linecap="round"/>')
    elif style == "kiss":
        parts.append(f'<path d="M118 158 q10 -8 20 0 q-10 12 -20 0z" fill="{PALETTE["rose"]}"/>')


def sparkles(parts, points, color="sun"):
    for index, (x, y, size) in enumerate(points):
        delay = index * 0.25
        parts.append(
            f'<path d="M{x} {y - size} L{x + size * 0.3} {y - size * 0.3} L{x + size} {y} '
            f'L{x + size * 0.3} {y + size * 0.3} L{x} {y + size} L{x - size * 0.3} {y + size * 0.3} '
            f'L{x - size} {y} L{x - size * 0.3} {y - size * 0.3} Z" fill="{PALETTE[color]}">'
            f'<animate attributeName="opacity" values="0.25;1;0.25" dur="1.6s" '
            f'begin="{delay}s" repeatCount="indefinite"/></path>'
        )


def bob(parts, amount=6, dur="1.4s"):
    parts.insert(
        0,
        f'<g><animateTransform attributeName="transform" type="translate" '
        f'values="0 0; 0 -{amount}; 0 0" dur="{dur}" repeatCount="indefinite"/></g>',
    )


def sticker_blob_wave(fill, mood):
    parts = svg_open()
    parts.append('<g>')
    body(parts, fill)
    eyes(parts, mood)
    blush(parts)
    mouth(parts, "smile")
    parts.append(
        f'<g transform="translate(196 150)">'
        f'<path d="M0 0 q26 -18 44 -4" stroke="{PALETTE[fill]}" stroke-width="18" fill="none" stroke-linecap="round">'
        f'<animateTransform attributeName="transform" type="rotate" values="-12 0 0; 14 0 0; -12 0 0" dur="0.9s" repeatCount="indefinite"/>'
        f"</path></g>"
    )
    parts.append("</g>")
    return svg_close(parts)


def sticker_cat_nod(fill, mood):
    parts = svg_open()
    parts.append(f'<path d="M64 92 L78 40 L114 74 Z" fill="{PALETTE[fill]}"/>')
    parts.append(f'<path d="M192 92 L178 40 L142 74 Z" fill="{PALETTE[fill]}"/>')
    parts.append(f'<path d="M76 84 L84 56 L102 76 Z" fill="{PALETTE["pink"]}" opacity="0.8"/>')
    parts.append(f'<path d="M180 84 L172 56 L154 76 Z" fill="{PALETTE["pink"]}" opacity="0.8"/>')
    body(parts, fill)
    eyes(parts, mood)
    blush(parts)
    mouth(parts, "smirk")
    for dx in (-1, 0, 1):
        parts.append(
            f'<path d="M118 {150 + dx * 12} L{138} {150 + dx * 12}" stroke="{PALETTE["ink"]}" '
            f'stroke-width="4" stroke-linecap="round" opacity="0.5"/>'
        )
    parts.append(
        '<g><animateTransform attributeName="transform" type="translate" values="0 0; 0 8; 0 0" '
        'dur="1.8s" repeatCount="indefinite"/></g>'
    )
    return svg_close(parts)


def sticker_bunny_bounce(fill, mood):
    parts = svg_open()
    for x in (96, 160):
        parts.append(f'<ellipse cx="{x}" cy="70" rx="20" ry="46" fill="{PALETTE[fill]}"/>')
        parts.append(f'<ellipse cx="{x}" cy="70" rx="10" ry="32" fill="{PALETTE["pink"]}"/>')
    body(parts, fill, ry=74)
    eyes(parts, mood)
    blush(parts)
    mouth(parts, "open")
    sparkles(parts, [(206, 70, 10), (44, 92, 8)])
    parts.append(
        '<g><animateTransform attributeName="transform" type="translate" values="0 0; 0 -14; 0 0" '
        'dur="0.8s" repeatCount="indefinite"/></g>'
    )
    return svg_close(parts)


def sticker_bear_hug(fill, mood):
    parts = svg_open()
    for x in (62, 194):
        parts.append(f'<circle cx="{x}" cy="86" r="26" fill="{PALETTE[fill]}"/>')
    body(parts, fill)
    eyes(parts, mood)
    blush(parts, "pink")
    mouth(parts, "smile")
    parts.append(f'<ellipse cx="128" cy="156" rx="18" ry="13" fill="{PALETTE["cream"]}"/>')
    heart(128, 200, 16, "rose")
    parts.append(
        '<g><animateTransform attributeName="transform" type="scale" values="1;1.06;1" dur="1.2s" '
        'repeatCount="indefinite" additive="sum"/></g>'
    )
    return svg_close(parts)


def sticker_frog_sip(fill, mood):
    parts = svg_open()
    body(parts, fill, cy=148, ry=74)
    parts.append(f'<circle cx="86" cy="84" r="24" fill="{PALETTE[fill]}"/>')
    parts.append(f'<circle cx="170" cy="84" r="24" fill="{PALETTE[fill]}"/>')
    parts.append(f'<circle cx="86" cy="84" r="12" fill="{PALETTE["cream"]}"/>')
    parts.append(f'<circle cx="170" cy="84" r="12" fill="{PALETTE["cream"]}"/>')
    parts.append(f'<circle cx="86" cy="86" r="6" fill="{PALETTE["ink"]}"/>')
    parts.append(f'<circle cx="170" cy="86" r="6" fill="{PALETTE["ink"]}"/>')
    mouth(parts, "smile")
    parts.append(
        f'<g transform="translate(150 150) rotate(-16)">'
        f'<rect x="0" y="0" width="52" height="66" rx="10" fill="{PALETTE["cream"]}"/>'
        f'<rect x="0" y="0" width="52" height="20" rx="8" fill="{PALETTE["teal"]}"/>'
        f'<rect x="8" y="30" width="36" height="28" rx="6" fill="{PALETTE["blush"]}" opacity="0.5"/>'
        f"</g>"
    )
    sparkles(parts, [(58, 126, 9)])
    return svg_close(parts)


def sticker_ghost_boop(fill, mood):
    parts = svg_open()
    parts.append(
        f'<path d="M64 210 L64 120 a64 64 0 0 1 128 0 L192 210 L168 190 L144 210 L120 190 L96 210 L72 190 Z" '
        f'fill="{PALETTE[fill]}"/>'
    )
    eyes(parts, mood)
    blush(parts, "grape")
    mouth(parts, "open")
    parts.append(
        f'<g transform="translate(196 110)"><circle r="26" fill="{PALETTE["cream"]}" opacity="0.9"/>'
        f'<text x="0" y="8" text-anchor="middle" font-family="system-ui" font-size="24" '
        f'fill="{PALETTE["grape"]}">boo</text>'
        f'<animateTransform attributeName="transform" type="translate" values="196 110; 208 100; 196 110" '
        f'dur="1.5s" repeatCount="indefinite"/></g>'
    )
    return svg_close(parts)


def sticker_kiss(fill, mood):
    parts = svg_open()
    body(parts, fill)
    eyes(parts, mood)
    blush(parts)
    mouth(parts, "kiss")
    for index, (x, y, size) in enumerate([(206, 92, 10), (222, 130, 7), (196, 66, 6)]):
        parts.append(
            f'<g>{heart(x, y, size, "rose")}'
            f'<animateTransform attributeName="transform" type="translate" '
            f'values="0 0; 10 -18; 0 0" dur="{2 + index * 0.4}s" repeatCount="indefinite"/></g>'
        )
    return svg_close(parts)


def sticker_heart_eyes(fill, mood):
    parts = svg_open()
    body(parts, fill)
    eyes(parts, "hearts")
    blush(parts)
    mouth(parts, "open")
    sparkles(parts, [(50, 70, 9), (208, 84, 11), (128, 40, 7)])
    parts.append(
        f'<g>{heart(128, 214, 12, "rose")}'
        f'<animateTransform attributeName="transform" type="scale" values="1;1.25;1" dur="1s" '
        f'repeatCount="indefinite" additive="sum"/></g>'
    )
    return svg_close(parts)


def sticker_smug(fill, mood):
    parts = svg_open()
    body(parts, fill)
    eyes(parts, "smug")
    blush(parts)
    mouth(parts, "smirk")
    parts.append(
        f'<g transform="translate(196 96) rotate(14)">'
        f'<rect x="0" y="0" width="40" height="26" rx="8" fill="{PALETTE["sun"]}"/>'
        f'<text x="20" y="19" text-anchor="middle" font-size="16" font-family="system-ui" fill="{PALETTE["ink"]}">;)</text>'
        f"</g>"
    )
    return svg_close(parts)


def sticker_peach(fill, mood):
    parts = svg_open()
    parts.append(f'<circle cx="128" cy="146" r="76" fill="{PALETTE["blush"]}"/>')
    parts.append(f'<circle cx="128" cy="146" r="76" fill="url(#glow)"/>')
    parts.append(f'<path d="M128 70 q18 -22 34 -8" stroke="{PALETTE["teal"]}" stroke-width="8" fill="none" stroke-linecap="round"/>')
    parts.append(f'<ellipse cx="92" cy="120" rx="22" ry="30" fill="{PALETTE["pink"]}" opacity="0.55"/>')
    eyes(parts, mood)
    mouth(parts, "kiss")
    blush(parts, "rose")
    parts.append(
        f'<text x="128" y="232" text-anchor="middle" font-family="system-ui" font-size="20" '
        f'font-weight="700" fill="{PALETTE["rose"]}">fresh</text>'
    )
    return svg_close(parts)


def sticker_devil_grin(fill, mood):
    parts = svg_open()
    parts.append(f'<path d="M92 78 q-8 -34 14 -46 q6 22 12 30z" fill="{PALETTE["rose"]}"/>')
    parts.append(f'<path d="M164 78 q8 -34 -14 -46 q-6 22 -12 30z" fill="{PALETTE["rose"]}"/>')
    body(parts, fill)
    eyes(parts, "smug")
    mouth(parts, "open")
    parts.append(f'<path d="M106 158 q22 10 44 0" stroke="{PALETTE["white"]}" stroke-width="6" fill="none"/>')
    parts.append(
        f'<g>{heart(208, 168, 10, "rose")}'
        f'<animate attributeName="opacity" values="0;1;0" dur="1.4s" repeatCount="indefinite"/></g>'
    )
    return svg_close(parts)


def sticker_lets_go(fill, mood):
    parts = svg_open()
    body(parts, fill)
    eyes(parts, "happy")
    mouth(parts, "open")
    for x, rot in ((46, -24), (210, 24)):
        parts.append(
            f'<g transform="translate({x} 150) rotate({rot})">'
            f'<rect x="-16" y="-8" width="32" height="56" rx="14" fill="{PALETTE[fill]}"/>'
            f"</g>"
        )
    sparkles(parts, [(70, 60, 10), (190, 56, 12), (128, 30, 9)])
    parts.append(
        '<g><animateTransform attributeName="transform" type="rotate" values="-4 128 140; 4 128 140; -4 128 140" '
        'dur="0.6s" repeatCount="indefinite"/></g>'
    )
    return svg_close(parts)


def sticker_fire_spin(fill, mood):
    parts = svg_open()
    parts.append(
        f'<path d="M128 34 q42 44 26 76 q28 -10 30 24 q2 62 -56 78 q-58 -16 -56 -78 q2 -34 30 -24 '
        f'q-16 -32 26 -76z" fill="{PALETTE["mango"]}"/>'
    )
    parts.append(
        f'<path d="M128 92 q22 26 12 46 q16 -4 15 16 q0 34 -27 44 q-27 -10 -27 -44 q-1 -20 15 -16 '
        f'q-10 -20 12 -46z" fill="{PALETTE["sun"]}"/>'
    )
    eyes(parts, mood)
    mouth(parts, "open")
    parts.append(
        '<g><animateTransform attributeName="transform" type="rotate" values="0 128 140; 8 128 140; -8 128 140; 0 128 140" '
        'dur="1s" repeatCount="indefinite"/></g>'
    )
    return svg_close(parts)


def sticker_party_pop(fill, mood):
    parts = svg_open()
    body(parts, fill)
    eyes(parts, "happy")
    mouth(parts, "open")
    for index, (x, y, color) in enumerate(
        [(46, 54, "rose"), (86, 32, "sun"), (128, 50, "teal"), (176, 30, "grape"), (212, 58, "mango")]
    ):
        parts.append(
            f'<circle cx="{x}" cy="{y}" r="9" fill="{PALETTE[color]}">'
            f'<animate attributeName="cy" values="{y};{y - 22};{y}" dur="{1 + index * 0.2}s" '
            f'repeatCount="indefinite"/></circle>'
        )
    parts.append(f'<path d="M92 96 l-14 -28 M128 90 l0 -32 M164 96 l14 -28" stroke="{PALETTE["sun"]}" stroke-width="6" stroke-linecap="round"/>')
    return svg_close(parts)


def sticker_mind_blown(fill, mood):
    parts = svg_open()
    body(parts, fill)
    eyes(parts, "happy")
    mouth(parts, "open")
    parts.append(
        f'<g transform="translate(128 60)">'
        f'<circle r="12" fill="{PALETTE["sun"]}" opacity="0.9">'
        f'<animate attributeName="r" values="8;16;8" dur="0.7s" repeatCount="indefinite"/></circle>'
        f'<circle r="22" fill="{PALETTE["sun"]}" opacity="0.35">'
        f'<animate attributeName="r" values="16;30;16" dur="0.7s" repeatCount="indefinite"/></circle>'
        f"</g>"
    )
    for index, angle in enumerate(range(0, 360, 45)):
        rad = math.radians(angle)
        x1, y1 = 128 + math.cos(rad) * 36, 60 + math.sin(rad) * 36
        x2, y2 = 128 + math.cos(rad) * 56, 60 + math.sin(rad) * 56
        parts.append(
            f'<line x1="{x1:.0f}" y1="{y1:.0f}" x2="{x2:.0f}" y2="{y2:.0f}" stroke="{PALETTE["sun"]}" '
            f'stroke-width="5" stroke-linecap="round" opacity="0.85"/>'
        )
    return svg_close(parts)


def sticker_coffee_chug(fill, mood):
    parts = svg_open()
    body(parts, fill)
    eyes(parts, "closed")
    mouth(parts, "open")
    parts.append(
        f'<g transform="translate(150 168) rotate(-10)">'
        f'<rect x="0" y="0" width="66" height="72" rx="12" fill="{PALETTE["cream"]}"/>'
        f'<rect x="0" y="0" width="66" height="16" rx="8" fill="{PALETTE["coal"]}"/>'
        f'<path d="M12 22 q10 10 20 0 q10 -10 20 0" stroke="{PALETTE["coal"]}" stroke-width="4" fill="none"/>'
        f"</g>"
    )
    for index, x in enumerate((96, 116, 136)):
        parts.append(
            f'<path d="M{x} 74 q8 -14 0 -26" stroke="{PALETTE["cream"]}" stroke-width="5" fill="none" '
            f'stroke-linecap="round" opacity="0.8">'
            f'<animate attributeName="opacity" values="0.1;0.9;0.1" dur="{1.2 + index * 0.3}s" '
            f'repeatCount="indefinite"/></path>'
        )
    return svg_close(parts)


def sticker_rave_frog(fill, mood):
    parts = svg_open()
    body(parts, fill, cy=150, ry=72)
    parts.append(f'<circle cx="88" cy="88" r="22" fill="{PALETTE[fill]}"/>')
    parts.append(f'<circle cx="168" cy="88" r="22" fill="{PALETTE[fill]}"/>')
    parts.append(f'<circle cx="88" cy="90" r="7" fill="{PALETTE["ink"]}"/>')
    parts.append(f'<circle cx="168" cy="90" r="7" fill="{PALETTE["ink"]}"/>')
    mouth(parts, "open")
    for index, color in enumerate(("rose", "sun", "teal", "grape")):
        parts.append(
            f'<rect x="{40 + index * 46}" y="216" width="38" height="10" rx="5" fill="{PALETTE[color]}">'
            f'<animate attributeName="opacity" values="0.2;1;0.2" dur="0.8s" begin="{index * 0.2}s" '
            f'repeatCount="indefinite"/></rect>'
        )
    sparkles(parts, [(56, 56, 8), (200, 50, 9)])
    return svg_close(parts)


PACKS = {
    "cute-critters": {
        "name": "Cute Critters",
        "tags": ["cute", "animals", "cozy"],
        "cover": "blob-wave.svg",
        "stickers": [
            ("blob-wave", "Blob Wave", False, sticker_blob_wave, "mint", "happy"),
            ("cat-nod", "Nodding Cat", True, sticker_cat_nod, "sun", "happy"),
            ("bunny-bounce", "Bouncing Bunny", True, sticker_bunny_bounce, "pink", "happy"),
            ("bear-hug", "Bear Hug", False, sticker_bear_hug, "mango", "happy"),
            ("frog-sip", "Sipping Frog", False, sticker_frog_sip, "teal", "happy"),
            ("ghost-boop", "Boo Ghost", True, sticker_ghost_boop, "lilac", "closed"),
        ],
    },
    "flirty-hearts": {
        "name": "Flirty Hearts",
        "tags": ["flirty", "cheeky", "hearts"],
        "cover": "wink-kiss.svg",
        "stickers": [
            ("wink-kiss", "Wink & Kiss", False, sticker_kiss, "pink", "wink"),
            ("heart-eyes", "Heart Eyes", True, sticker_heart_eyes, "rose", "hearts"),
            ("smug-smirk", "Smug Smirk", False, sticker_smug, "lilac", "smug"),
            ("peach-tease", "Peach Tease", False, sticker_peach, "pink", "wink"),
            ("devil-grin", "Devilish Grin", True, sticker_devil_grin, "grape", "smug"),
            ("blush-boop", "Blush Boop", True, sticker_blob_wave, "blush", "wink"),
        ],
    },
    "hype-animated": {
        "name": "Hype Animated",
        "tags": ["hype", "animated", "chaos"],
        "cover": "lets-go.svg",
        "stickers": [
            ("lets-go", "Let's Go", True, sticker_lets_go, "teal", "happy"),
            ("fire-spin", "Fire Spin", True, sticker_fire_spin, "mango", "happy"),
            ("party-pop", "Party Pop", True, sticker_party_pop, "grape", "happy"),
            ("mind-blown", "Mind Blown", True, sticker_mind_blown, "sky", "happy"),
            ("coffee-chug", "Coffee Chug", True, sticker_coffee_chug, "cream", "closed"),
            ("rave-frog", "Rave Frog", True, sticker_rave_frog, "mint", "happy"),
        ],
    },
}


def build_pack(pack_id: str, spec: dict) -> dict:
    directory = ROOT / "packs" / pack_id
    directory.mkdir(parents=True, exist_ok=True)
    entries = []
    for sticker_id, name, _declared, render, fill, mood in spec["stickers"]:
        filename = f"{sticker_id}.svg"
        svg = render(fill, mood)
        (directory / filename).write_text(svg, encoding="utf-8")
        animated = "<animate" in svg
        entries.append(
            {
                "id": sticker_id,
                "name": name,
                "file": filename,
                "animated": animated,
                "tags": spec["tags"] + (["animated"] if animated else []),
                "alt": f"{name} sticker from the {spec['name']} pack",
            }
        )
    manifest = {
        "schema": 1,
        "id": pack_id,
        "name": spec["name"],
        "author": "Telekilo Sticker Foundry",
        "license": "CC0-1.0",
        "version": 1,
        "cover": spec["cover"],
        "stickers": entries,
    }
    (directory / "pack.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def main() -> None:
    catalog = [build_pack(pack_id, spec) for pack_id, spec in PACKS.items()]
    (ROOT / "catalog.json").write_text(
        json.dumps(
            {
                "schema": 1,
                "license": "CC0-1.0",
                "packs": [
                    {"id": pack["id"], "name": pack["name"], "cover": pack["cover"]} for pack in catalog
                ],
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    stickers = sum(len(pack["stickers"]) for pack in catalog)
    print(f"generated {len(catalog)} packs, {stickers} stickers")


if __name__ == "__main__":
    main()
