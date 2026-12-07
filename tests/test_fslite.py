"""Regression tests for fslite.  Run: python -m unittest discover -s tests"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from core import carving, integrity  # noqa: E402

DATA = os.path.join(ROOT, "data")
ORIG = os.path.join(DATA, "originals")
IMAGE = os.path.join(DATA, "exam_image.img")


def _sha(path: str) -> str:
    return integrity.sha256_file(path)


class IntegrityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="fslite-test-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_acquire_reproduces_source_and_writes_provenance(self):
        src = os.path.join(DATA, "source_document.txt")
        dst = os.path.join(self.tmp, "copy.img")
        prov = integrity.acquire(src, dst, block_size=64, label="source")
        self.assertEqual(prov["sha256"], _sha(src))
        with open(src, "rb") as a, open(dst, "rb") as b:
            self.assertEqual(a.read(), b.read())
        self.assertTrue(os.path.exists(dst + ".provenance.json"))
        self.assertEqual(prov["method"], "sequential raw read/write (dd-equivalent)")

    def test_verify_image_detects_change(self):
        src = os.path.join(DATA, "source_document.txt")
        dst = os.path.join(self.tmp, "copy.img")
        prov = integrity.acquire(src, dst)
        self.assertTrue(integrity.verify_image(dst, prov["sha256"])["match"])
        with open(dst, "ab") as fh:
            fh.write(b"x")
        self.assertFalse(integrity.verify_image(dst, prov["sha256"])["match"])

    def test_acquire_refuses_same_path(self):
        src = os.path.join(DATA, "source_document.txt")
        with self.assertRaises(ValueError):
            integrity.acquire(src, src)

    def test_compare_reports_match_and_limit(self):
        ref = os.path.join(ORIG, "original.png")
        other = os.path.join(ORIG, "original.jpeg")
        same = integrity.compare_hashes(ref, ref)
        self.assertTrue(same["match"])
        self.assertIn("limit", same)
        self.assertFalse(integrity.compare_hashes(ref, other)["match"])


class CarvingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="fslite-carve-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_signatures_recover_exact_originals(self):
        out = os.path.join(self.tmp, "carved")
        report = carving.carve_signatures(IMAGE, out)
        types = {c["type"] for c in report["carved"]}
        self.assertTrue({"jpeg", "pdf", "zip", "gif", "bmp"}.issubset(types))
        for item in report["carved"]:
            ref = os.path.join(ORIG, f"original.{item['type']}")
            self.assertEqual(item["sha256"], _sha(ref),
                             f"{item['type']} was not recovered byte-exactly")

    def test_fragmented_png_is_not_recovered_by_contiguous_carving(self):
        out = os.path.join(self.tmp, "carved-png")
        report = carving.carve_signatures(IMAGE, out, ["png"])
        for item in report["carved"]:
            self.assertNotEqual(item["sha256"], _sha(os.path.join(ORIG, "original.png")))

    def test_bgc_recovers_fragmented_png_byte_exactly(self):
        out = os.path.join(self.tmp, "bgc")
        report = carving.bgc_carve(IMAGE, out, "png", block_size=512, max_gap_blocks=6)
        self.assertEqual(report["recovered_count"], 1)
        rec = report["recovered"][0]
        self.assertEqual(rec["gap_blocks"], 1)
        self.assertEqual(rec["gap_size_bytes"], 512)
        self.assertEqual(rec["sha256"], _sha(os.path.join(ORIG, "original.png")))

    def test_bgc_rejects_type_without_footer(self):
        with self.assertRaises(ValueError):
            carving.bgc_carve(IMAGE, os.path.join(self.tmp, "x"), "bmp")

    def test_validators_reject_truncated_input(self):
        def read(name: str) -> bytes:
            with open(os.path.join(ORIG, name), "rb") as fh:
                return fh.read()

        good = read("original.png")
        self.assertTrue(carving.validate_png(good))
        self.assertFalse(carving.validate_png(good[:-1]))
        self.assertFalse(carving.validate_png(good[:len(good) // 2]))
        jpeg = read("original.jpeg")
        self.assertTrue(carving.validate_jpeg(jpeg))
        self.assertFalse(carving.validate_jpeg(jpeg[:-2]))
        gif = read("original.gif")
        self.assertTrue(carving.validate_gif(gif))
        self.assertFalse(carving.validate_gif(gif[:-1]))

    def test_cli_entry_point_runs(self):
        proc = subprocess.run([sys.executable, os.path.join(ROOT, "fslite.py"), "--version"],
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("fslite", proc.stdout)


if __name__ == "__main__":
    unittest.main()
