#!/usr/bin/env python3
"""Measure runtime and throughput for the four functions; write out/bench_results.json."""
from __future__ import annotations

import json
import os
import shutil
import struct
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from core import carving, fat, integrity, ntfs, timeline  # noqa: E402
from tests import make_data  # noqa: E402

DATA = os.path.join(ROOT, "data")
OUT = os.path.join(ROOT, "out")


def timed(fn):
    t0 = time.perf_counter()
    result = fn()
    return result, time.perf_counter() - t0


def mb(size: int) -> float:
    return size / (1024 * 1024)


def main() -> None:
    tmp = tempfile.mkdtemp(prefix="fslite-bench-")
    os.makedirs(OUT, exist_ok=True)
    results = {"machine_python": sys.version.split()[0], "sections": {}}

    # 1. SHA-256 and acquisition throughput
    hash_rows = []
    for size_mb in (1, 8, 32):
        src = os.path.join(tmp, f"blob_{size_mb}.bin")
        with open(src, "wb") as fh:
            fh.write(b"\x5a" * (size_mb * 1024 * 1024))
        _, dt_h = timed(lambda: integrity.sha256_file(src))
        dst = os.path.join(tmp, f"img_{size_mb}.img")
        _, dt_a = timed(lambda: integrity.acquire(src, dst))
        hash_rows.append({
            "size_mb": size_mb,
            "hash_seconds": round(dt_h, 4),
            "hash_MBps": round(mb(size_mb * 1024 * 1024) / dt_h, 1),
            "acquire_seconds": round(dt_a, 4),
            "acquire_MBps": round(mb(size_mb * 1024 * 1024) / dt_a, 1),
        })
    results["sections"]["hashing_acquisition"] = hash_rows

    # 2. Signature carving scan time vs image size
    base = open(os.path.join(DATA, "exam_image.img"), "rb").read()
    carve_rows = []
    for factor in (1, 2, 4, 8):
        img = os.path.join(tmp, f"carve_{factor}x.img")
        with open(img, "wb") as fh:
            for _ in range(factor):
                fh.write(base)
        out_dir = os.path.join(tmp, f"carved_{factor}x")
        rep, dt = timed(lambda: carving.carve_signatures(img, out_dir))
        carve_rows.append({
            "image_mb": round(mb(len(base) * factor), 2),
            "seconds": round(dt, 4),
            "MBps": round(mb(len(base) * factor) / dt, 1),
            "carved_count": rep["carved_count"],
        })
    results["sections"]["carving_scale"] = carve_rows

    # 3. BGC cost vs max_gap_blocks
    bgc_rows = []
    for gap in (1, 2, 4, 6):
        out_dir = os.path.join(tmp, f"bgc_{gap}")
        rep, dt = timed(lambda: carving.bgc_carve(
            os.path.join(DATA, "exam_image.img"), out_dir, "png", 512, gap))
        bgc_rows.append({
            "max_gap_blocks": gap,
            "candidates_tested": rep["candidates_tested"],
            "seconds": round(dt, 4),
            "recovered": rep["recovered_count"],
        })
    results["sections"]["bgc_gap"] = bgc_rows

    # 4. NTFS record parsing throughput on a generated $MFT
    records_rows = []
    si_t = make_data.datetime(2026, 11, 30, 11, 0, 0, tzinfo=make_data.timezone.utc)
    for count in (64, 256, 1024):
        path = os.path.join(tmp, f"ntfs_{count}.img")
        raw = bytearray((1 + count) * 512)
        boot = bytearray(512)
        boot[3:11] = b"NTFS    "
        struct.pack_into("<H", boot, 11, 512)
        boot[13] = 1
        struct.pack_into("<Q", boot, 48, 1)
        boot[64] = 1
        boot[510:512] = b"\x55\xaa"
        raw[:512] = boot
        for i in range(count):
            rec = make_data.mft_record(i, 0x01, f"File{i}.txt", si_t, si_t, False)
            pos = (1 + i) * 512
            raw[pos:pos + 512] = rec
        with open(path, "wb") as fh:
            fh.write(raw)
        rep, dt = timed(lambda: ntfs.analyze(path, max_records=count))
        assert rep["boot"]["mft_offset"] == 512
        records_rows.append({
            "records": count,
            "seconds": round(dt, 4),
            "records_per_second": round(count / dt, 1),
            "parsed": len(rep["records"]),
        })
    results["sections"]["ntfs_scale"] = records_rows

    # 5. Timeline build time vs event count
    tl_rows = []
    for count in (100, 1000, 5000):
        src = os.path.join(tmp, f"events_{count}.json")
        with open(src, "w", encoding="utf-8") as fh:
            json.dump({"entries": [
                {"path": f"/file{i}.txt", "modified": "2026-11-30T10:15:00"}
                for i in range(count)]}, fh)
        rep, dt = timed(lambda: timeline.build([src]))
        tl_rows.append({
            "events": count, "seconds": round(dt, 4),
            "events_per_second": round(count / dt, 1), "built": rep["event_count"],
        })
    results["sections"]["timeline_scale"] = tl_rows

    shutil.rmtree(tmp, ignore_errors=True)
    out_path = os.path.join(OUT, "bench_results.json")
    with open(out_path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(results, fh, indent=2)
        fh.write("\n")
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
