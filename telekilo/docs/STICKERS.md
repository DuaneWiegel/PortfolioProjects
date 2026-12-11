# Stickers

Three packs, 18 stickers, 16 of them animated. Everything is generated SVG: no
PNG sprites, no tracking pixels, no remote fonts, no external references.

| Pack | Vibe | Stickers |
| --- | --- | --- |
| `cute-critters` | cozy blobs, cats, bunnies, bears, frogs, ghosts | 6 |
| `flirty-hearts` | winking, heart-eyed, smug, cheeky-but-SFW | 6 |
| `hype-animated` | party, fire, coffee, rave frog | 6 |

## Regenerate

```sh
python3 stickers/generate.py
python3 tests/test_stickers.py
```

`generate.py` writes `stickers/packs/<id>/<sticker>.svg`, `pack.json`, and the
top-level `catalog.json`. The validator checks ids, unique names, alt text, file
existence, size, XML well-formedness, `viewBox`, absence of scripts and external
references, and that `animated` matches the presence of SVG animation elements.

## Pack manifest

```json
{
  "schema": 1,
  "id": "cute-critters",
  "name": "Cute Critters",
  "author": "Telekilo Sticker Foundry",
  "license": "CC0-1.0",
  "version": 1,
  "cover": "blob-wave.svg",
  "stickers": [
    {
      "id": "blob-wave",
      "name": "Blob Wave",
      "file": "blob-wave.svg",
      "animated": true,
      "tags": ["cute", "animals", "cozy", "animated"],
      "alt": "Blob Wave sticker from the Cute Critters pack"
    }
  ]
}
```

Rules enforced by `telekilo_protocol::StickerPack::validate` and by the CLI
(`telekilo stickers --dir stickers/packs`):

- schema must be 1
- pack id and sticker ids are lowercase `[a-z0-9_-]`, 2–32 / 2–40 chars
- license and author are mandatory (CC0-1.0 here)
- cover and sticker files must be `.svg`, `.png` or `.webp` and must exist
- 1–64 stickers per pack, no duplicates, at most 16 tags each

## On the wire

A sticker message is payload kind 1 with field 2 set to `pack-id/sticker-id`,
for example `cute-critters/blob-wave`. Clients resolve it against the local
packs; nothing is fetched from the network at display time.

## Adding your own

1. Drop `pack.json` and SVGs into `stickers/packs/<your-pack>/`.
2. Add a catalog entry (or extend `PACKS` in `generate.py`).
3. Run `telekilo stickers --dir stickers/packs` to validate.
4. Rebuild the site: `make web`.

Keep each SVG under 512 KB and avoid `<script>`, `<image href="http…">` or
`xlink:href` to remote URLs — the validator rejects them so a sticker can never
become a beacon.
