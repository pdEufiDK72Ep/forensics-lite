#!/usr/bin/env python3
"""Generate synthetic teaching evidence for fslite.

Everything produced here is artificial and clearly labelled as such.  The
generator builds a raw image that contains:

* several intact files (JPEG, PDF, ZIP, GIF, BMP) recoverable by signature
  carving, and
* one PNG deliberately fragmented into two pieces with a 512-byte foreign gap
  in between, so that contiguous carving fails and gap carving is required.

The original copies of every embedded file are written to data/originals/ so a
recovered object can be verified by content hash.

Pillow is used only to synthesise image samples; fslite itself does not need it.
"""
from __future__ import annotations

import io
import os
import random
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(ROOT, "data")
ORIG = os.path.join(DATA, "originals")


def _write(path: str, data: bytes) -> str:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(data)
    return path


def build_samples() -> dict[str, bytes]:
    from PIL import Image, ImageDraw
    random.seed(20261208)

    img = Image.new("RGB", (320, 240), (30, 90, 160))
    draw = ImageDraw.Draw(img)
    draw.rectangle((10, 10, 300, 220), outline=(240, 200, 40), width=3)
    for x in range(0, 320, 8):
        draw.line((x, 0, x, 240), fill=(random.randrange(256), random.randrange(256),
                                       random.randrange(256)))

    samples: dict[str, bytes] = {}

    buf = io.BytesIO()
    img.save(buf, format="PNG", compress_level=0)
    samples["png"] = buf.getvalue()

    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=90)
    samples["jpeg"] = buf.getvalue()

    buf = io.BytesIO()
    img.convert("P").save(buf, format="GIF")
    samples["gif"] = buf.getvalue()

    buf = io.BytesIO()
    img.save(buf, format="BMP")
    samples["bmp"] = buf.getvalue()

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("note.txt", "SYNTHETIC ZIP CONTENT for carving demo\n")
    samples["zip"] = buf.getvalue()

    samples["pdf"] = (b"%PDF-1.4\n1 0 obj<</Type/Catalog>>endobj\n"
                      b"trailer<</Root 1 0 R>>\nstartxref\n0\n%%EOF\n")
    return samples


def main() -> None:
    samples = build_samples()
    for name, blob in samples.items():
        _write(os.path.join(ORIG, f"original.{name}"), blob)

    png = samples["png"]
    # Split on a block boundary and insert one foreign 512-byte block.
    split = max(512, (len(png) // 2) // 512 * 512)
    gap = b"\x00" * 512
    fragmented = png[:split] + gap + png[split:]
    _write(os.path.join(DATA, "fragmented.png"), fragmented)

    image = bytearray()
    layout = []
    ordered = ["jpeg", "zip", "pdf", "gif", "bmp"]
    for name in ordered:
        while len(image) % 512:
            image.append(random.randrange(256))
        offset = len(image)
        image.extend(samples[name])
        layout.append({"type": name, "offset": offset, "size": len(samples[name])})

    while len(image) % 512:
        image.append(random.randrange(256))
    offset = len(image)
    image.extend(fragmented)
    layout.append({"type": "fragmented_png", "offset": offset, "size": len(fragmented)})

    while len(image) % 512:
        image.append(random.randrange(256))
    _write(os.path.join(DATA, "exam_image.img"), bytes(image))

    # A small source document used to demonstrate acquisition and verification.
    _write(os.path.join(DATA, "source_document.txt"),
           b"SYNTHETIC SOURCE DOCUMENT\n" + b"A" * 512 + b"\n")

    import json
    with open(os.path.join(DATA, "layout.json"), "w", encoding="utf-8", newline="\n") as fh:
        json.dump({"note": "synthetic teaching layout; not real evidence",
                   "block_size": 512, "entries": layout}, fh, indent=2)
        fh.write("\n")

    print("Generated synthetic evidence in", DATA)
    for name in ("exam_image.img", "fragmented.png", "source_document.txt"):
        p = os.path.join(DATA, name)
        print(" -", p, os.path.getsize(p), "bytes")


if __name__ == "__main__":
    main()
