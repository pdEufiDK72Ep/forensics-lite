#!/usr/bin/env python3
"""Build the synthetic image in data/ and keep copies of the embedded files."""
from __future__ import annotations

import io
import os
import random
import struct
import zipfile
from datetime import datetime, timezone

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
        info = zipfile.ZipInfo("note.txt", date_time=(2026, 12, 8, 0, 0, 0))
        info.compress_type = zipfile.ZIP_DEFLATED
        zf.writestr(info, "SYNTHETIC ZIP CONTENT for carving demo\n")
    samples["zip"] = buf.getvalue()

    samples["pdf"] = (b"%PDF-1.4\n1 0 obj<</Type/Catalog>>endobj\n"
                      b"trailer<</Root 1 0 R>>\nstartxref\n0\n%%EOF\n")
    return samples


def fat_date_time(dt: datetime) -> tuple[int, int]:
    date = ((dt.year - 1980) << 9) | (dt.month << 5) | dt.day
    time_ = (dt.hour << 11) | (dt.minute << 5) | (dt.second // 2)
    return date, time_


def fat_dir_entry(name: str, attr: int, cluster: int, size: int,
                  created: datetime, modified: datetime, deleted: bool = False) -> bytes:
    raw = bytearray(32)
    stem, _, ext = name.upper().partition(".")
    raw[:11] = (stem.ljust(8)[:8] + ext.ljust(3)[:3]).encode("ascii")
    if deleted:
        raw[0] = 0xE5
    raw[11] = attr
    cdate, ctime = fat_date_time(created)
    mdate, mtime = fat_date_time(modified)
    struct.pack_into("<H", raw, 14, ctime)
    struct.pack_into("<H", raw, 16, cdate)
    struct.pack_into("<H", raw, 18, cdate)
    struct.pack_into("<H", raw, 20, (cluster >> 16) & 0xFFFF)
    struct.pack_into("<H", raw, 22, mtime)
    struct.pack_into("<H", raw, 24, mdate)
    struct.pack_into("<H", raw, 26, cluster & 0xFFFF)
    struct.pack_into("<I", raw, 28, size)
    return bytes(raw)


def make_fat32_image() -> bytes:
    bps, spc, reserved, nfats, fatsize = 512, 1, 4, 2, 8
    data_offset = (reserved + nfats * fatsize) * bps
    image = bytearray(data_offset + 8 * bps)
    boot = bytearray(512)
    boot[0:3] = b"\xeb\x3c\x90"
    boot[3:11] = b"MSDOS5.0"
    struct.pack_into("<H", boot, 11, bps)
    boot[13] = spc
    struct.pack_into("<H", boot, 14, reserved)
    boot[16] = nfats
    struct.pack_into("<I", boot, 32, len(image) // bps)
    struct.pack_into("<I", boot, 36, fatsize)
    struct.pack_into("<I", boot, 44, 2)
    boot[82:90] = b"FAT32   "
    boot[510:512] = b"\x55\xaa"
    image[:512] = boot
    fat_off = reserved * bps
    entries = {0: 0x0FFFFFF8, 1: 0x0FFFFFFF, 2: 0x0FFFFFF8, 3: 0x0FFFFFF8,
               4: 5, 5: 0x0FFFFFF8}
    for i in range(6):
        struct.pack_into("<I", image, fat_off + i * 4, entries.get(i, 0))
        struct.pack_into("<I", image, fat_off + fatsize * bps + i * 4, entries.get(i, 0))
    now = datetime(2026, 11, 30, 10, 15, 0, tzinfo=timezone.utc)
    root = bytearray(bps)
    root[0:32] = fat_dir_entry("README.TXT", 0x20, 3, 37, now, now)
    root[32:64] = fat_dir_entry("SECRET.TXT", 0x20, 4, 128, now, now, deleted=True)
    image[data_offset:data_offset + bps] = root
    image[data_offset + bps:data_offset + 2 * bps] = b"SYNTHETIC FAT32 IMAGE - README CONTENT\n".ljust(bps, b"\x00")[:bps]
    return bytes(image)


def filetime(dt: datetime) -> int:
    return int((dt - datetime(1601, 1, 1, tzinfo=timezone.utc)).total_seconds() * 10_000_000)


def mft_record(record_no: int, flags: int, name: str, si_created: datetime,
               fn_created: datetime, nonresident: bool = True) -> bytes:
    bps = 512
    rec = bytearray(bps)
    rec[0:4] = b"FILE"
    struct.pack_into("<H", rec, 4, 0x30)
    struct.pack_into("<H", rec, 6, 2)
    struct.pack_into("<H", rec, 8, 1)
    struct.pack_into("<H", rec, 16, 1)
    struct.pack_into("<H", rec, 18, 1)
    struct.pack_into("<H", rec, 20, 0x38)
    struct.pack_into("<H", rec, 22, flags)
    pos = 0x38
    si_body = bytearray(72)
    for off in (0, 8, 16, 24):
        struct.pack_into("<Q", si_body, off, filetime(si_created))
    si_len = 24 + len(si_body)
    struct.pack_into("<II", rec, pos, 0x10, si_len)
    struct.pack_into("<H", rec, pos + 14, 1)
    struct.pack_into("<II", rec, pos + 16, len(si_body), 24)
    rec[pos + 24:pos + 24 + len(si_body)] = si_body
    pos += si_len
    name_bytes = name.encode("utf-16-le")
    fn_body = bytearray(66 + len(name_bytes))
    struct.pack_into("<Q", fn_body, 0, 5)
    for off in (8, 16, 24, 32):
        struct.pack_into("<Q", fn_body, off, filetime(fn_created))
    struct.pack_into("<Q", fn_body, 40, 4096)
    struct.pack_into("<Q", fn_body, 48, 900)
    fn_body[64] = len(name)
    fn_body[65] = 1
    fn_body[66:] = name_bytes
    fn_len = 24 + len(fn_body)
    struct.pack_into("<II", rec, pos, 0x30, fn_len)
    struct.pack_into("<H", rec, pos + 14, 2)
    struct.pack_into("<II", rec, pos + 16, len(fn_body), 24)
    rec[pos + 24:pos + 24 + len(fn_body)] = fn_body
    pos += fn_len
    if nonresident:
        run = b"\x11\x02\x10\x11\x01\x05"
        attr_len = 64 + len(run)
        struct.pack_into("<II", rec, pos, 0x80, attr_len)
        rec[pos + 8] = 1
        struct.pack_into("<H", rec, pos + 14, 3)
        struct.pack_into("<QQ", rec, pos + 16, 0, 2)
        struct.pack_into("<H", rec, pos + 32, 64)
        struct.pack_into("<QQQ", rec, pos + 40, 1536, 900, 900)
        rec[pos + 64:pos + 64 + len(run)] = run
    else:
        content = b"SYNTHETIC RESIDENT DATA"
        attr_len = 24 + len(content)
        struct.pack_into("<II", rec, pos, 0x80, attr_len)
        struct.pack_into("<II", rec, pos + 16, len(content), 24)
        rec[pos + 24:pos + 24 + len(content)] = content
    pos += attr_len
    struct.pack_into("<II", rec, 24, pos, bps)
    struct.pack_into("<I", rec, 0x2C, record_no)
    usa = 0x30
    struct.pack_into("<H", rec, usa, 0xAAAA)
    struct.pack_into("<H", rec, usa + 2, rec[510] | (rec[511] << 8))
    rec[510:512] = b"\xaa\xaa"
    return bytes(rec)


def make_ntfs_image() -> bytes:
    bps, spc, cpr, mft_lcn = 512, 1, 1, 16
    image = bytearray((mft_lcn + 8) * bps)
    boot = bytearray(512)
    boot[0:3] = b"\xeb\x52\x90"
    boot[3:11] = b"NTFS    "
    struct.pack_into("<H", boot, 11, bps)
    boot[13] = spc
    struct.pack_into("<Q", boot, 48, mft_lcn)
    struct.pack_into("<Q", boot, 56, mft_lcn + 1)
    boot[64] = cpr
    boot[510:512] = b"\x55\xaa"
    image[:512] = boot
    si_t = datetime(2026, 11, 30, 11, 0, 0, tzinfo=timezone.utc)
    fn_t = datetime(2026, 11, 1, 9, 0, 0, tzinfo=timezone.utc)
    image[mft_lcn * bps:(mft_lcn + 1) * bps] = mft_record(0, 0x01, "Report.pdf", si_t, fn_t, True)
    image[(mft_lcn + 1) * bps:(mft_lcn + 2) * bps] = mft_record(1, 0x00, "DeletedNote.txt", si_t, si_t, False)
    return bytes(image)


def make_gpt_image() -> bytes:
    import zlib
    data = bytearray(8 * 1024 * 1024)
    mbr = bytearray(512)
    mbr[446] = 0x80
    mbr[447:450] = b"\xfe\xff\xff"
    mbr[450] = 0xEE
    struct.pack_into("<I", mbr, 454, 1)
    struct.pack_into("<I", mbr, 458, (len(data) // 512) - 1)
    mbr[510:512] = b"\x55\xaa"
    data[:512] = mbr
    header = bytearray(92)
    header[:8] = b"EFI PART"
    struct.pack_into("<I", header, 8, 0x00010000)
    struct.pack_into("<I", header, 12, 92)
    struct.pack_into("<Q", header, 24, 1)
    struct.pack_into("<Q", header, 32, 15)
    struct.pack_into("<Q", header, 40, 34)
    struct.pack_into("<Q", header, 48, len(data) // 512 - 2)
    struct.pack_into("<Q", header, 72, 2)
    struct.pack_into("<I", header, 80, 1)
    struct.pack_into("<I", header, 84, 128)
    entries = bytearray(128)
    entries[:16] = bytes.fromhex("c12a7328f81f11d2ba4b00a0c93ec93b")
    entries[16:32] = bytes(range(16))
    struct.pack_into("<QQ", entries, 32, 34, 2048)
    efi_name = "EFI System".encode("utf-16-le")
    entries[56:56 + len(efi_name)] = efi_name
    struct.pack_into("<I", header, 88, zlib.crc32(bytes(entries)) & 0xFFFFFFFF)
    struct.pack_into("<I", header, 16, zlib.crc32(bytes(header)) & 0xFFFFFFFF)
    data[512:512 + 92] = header
    data[1024:1024 + 128] = entries
    return bytes(data)


def main() -> None:
    samples = build_samples()
    for name, blob in samples.items():
        _write(os.path.join(ORIG, f"original.{name}"), blob)

    png = samples["png"]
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

    _write(os.path.join(DATA, "source_document.txt"),
           b"SYNTHETIC SOURCE DOCUMENT\n" + b"A" * 512 + b"\n")

    import json
    with open(os.path.join(DATA, "layout.json"), "w", encoding="utf-8", newline="\n") as fh:
        json.dump({"note": "synthetic teaching layout; not real evidence",
                   "block_size": 512, "entries": layout}, fh, indent=2)
        fh.write("\n")

    _write(os.path.join(DATA, "fat32.img"), make_fat32_image())
    _write(os.path.join(DATA, "ntfs.img"), make_ntfs_image())
    _write(os.path.join(DATA, "gpt.img"), make_gpt_image())

    print("Generated synthetic evidence in", DATA)
    for name in ("exam_image.img", "fragmented.png", "source_document.txt",
                 "fat32.img", "ntfs.img", "gpt.img"):
        p = os.path.join(DATA, name)
        print(" -", p, os.path.getsize(p), "bytes")


if __name__ == "__main__":
    main()
