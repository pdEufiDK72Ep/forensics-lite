"""Tests for integrity and carving. Run: python -m unittest discover -s tests"""
from __future__ import annotations

import io
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from core import carving, fat, integrity, ntfs, timeline, volume  # noqa: E402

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

    def test_acquire_rejects_zero_block_size(self):
        src = os.path.join(DATA, "source_document.txt")
        dst = os.path.join(self.tmp, "zero.img")
        with self.assertRaises(ValueError):
            integrity.acquire(src, dst, block_size=0)
        self.assertFalse(os.path.exists(dst))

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
        self.assertFalse(carving.validate_gif(b"GIF89a" + bytes(7) + b"\x2c" + bytes(8)))

    def test_cli_entry_point_runs(self):
        proc = subprocess.run([sys.executable, os.path.join(ROOT, "fslite.py"), "--version"],
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("fslite", proc.stdout)


class FileSystemTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="fslite-fs-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_gpt_crc_and_partition(self):
        r = volume.analyze(os.path.join(DATA, "gpt.img"))
        self.assertEqual(r["detected_layout"], "GPT")
        self.assertTrue(r["gpt"]["header_crc_valid"])
        self.assertTrue(r["gpt"]["partition_table_crc_valid"])
        self.assertEqual(len(r["gpt"]["partitions"]), 1)

    def test_fat_deleted_entry_and_chain(self):
        r = fat.analyze(os.path.join(DATA, "fat32.img"))
        self.assertEqual(r["deleted_count"], 1)
        names = {e["short_name"]: e for e in r["entries"]}
        self.assertFalse(names["README.TXT"]["deleted"])
        deleted = [e for e in r["entries"] if e["deleted"]][0]
        self.assertEqual(deleted["short_name"], "åECRET.TXT")
        self.assertEqual(deleted["first_cluster"], 4)
        self.assertEqual(deleted["size_bytes"], 128)
        with open(os.path.join(DATA, "fat32.img"), "rb") as fh:
            data = fh.read()
        self.assertEqual(fat.cluster_chain(data, r["bpb"], 4), [4, 5])

    def test_ntfs_fixup_timestomp_and_runs(self):
        r = ntfs.analyze(os.path.join(DATA, "ntfs.img"))
        self.assertEqual(r["allocated_records"], 1)
        self.assertEqual(r["deleted_records"], 1)
        self.assertTrue(r["records"][0]["timestomp_indicators"])
        data_attr = [a for a in r["records"][0]["attributes"] if a["type"] == "0x00000080"][0]
        self.assertEqual(data_attr["data_runs"],
                         [{"lcn": 16, "length_clusters": 2}, {"lcn": 21, "length_clusters": 1}])

    def test_timeline_merges_metadata(self):
        fat_out = os.path.join(self.tmp, "fat.json")
        ntfs_out = os.path.join(self.tmp, "ntfs.json")
        fat.analyze(os.path.join(DATA, "fat32.img"), out_json=fat_out)
        ntfs.analyze(os.path.join(DATA, "ntfs.img"), out_json=ntfs_out)
        r = timeline.build([fat_out, ntfs_out],
                           out_json=os.path.join(self.tmp, "timeline.json"),
                           out_csv=os.path.join(self.tmp, "timeline.csv"))
        self.assertEqual(r["event_count"], 14)
        self.assertEqual(r["unparsed_count"], 0)
        self.assertTrue(all(e["timestamp_utc"].startswith("2026-11-30") for e in r["events"]))
        self.assertTrue(all(e["timestamp_utc"].endswith("+00:00") for e in r["events"]))
        self.assertIn("mft_changed", {e["timestamp_kind"] for e in r["events"]})

    def test_malformed_fat_bpb_does_not_crash(self):
        img = bytearray(4096)
        b = bytearray(512)
        b[3:11] = b"MSDOS5.0"
        struct.pack_into("<H", b, 11, 512)
        b[13] = 1
        struct.pack_into("<H", b, 14, 60000)
        b[16] = 2
        struct.pack_into("<I", b, 36, 8)
        struct.pack_into("<I", b, 44, 2)
        b[82:90] = b"FAT32   "
        b[510:512] = b"\x55\xaa"
        img[:512] = b
        path = os.path.join(self.tmp, "bad_fat.img")
        with open(path, "wb") as fh:
            fh.write(img)
        r = fat.analyze(path)
        self.assertEqual(r["entries"], [])

    def test_malformed_ntfs_headers_are_rejected(self):
        img = bytearray(1024)
        b = bytearray(512)
        b[3:11] = b"NTFS    "
        struct.pack_into("<H", b, 11, 8)
        b[13] = 2
        struct.pack_into("<Q", b, 48, 32)
        b[64] = 1
        img[:512] = b
        img[512:516] = b"FILE"
        path = os.path.join(self.tmp, "bad_ntfs.img")
        with open(path, "wb") as fh:
            fh.write(img)
        with self.assertRaises(ValueError):
            ntfs.analyze(path)
        self.assertFalse(ntfs.parse_record(b"FILE" + bytes(4), 0, 512)["valid"])

    def test_malformed_gpt_entry_array_is_rejected(self):
        header = bytearray(92)
        header[:8] = b"EFI PART"
        struct.pack_into("<I", header, 12, 92)
        struct.pack_into("<Q", header, 72, 2)
        struct.pack_into("<I", header, 80, 0xFFFFFFFF)
        struct.pack_into("<I", header, 84, 128)
        data = bytearray(2048)
        data[512:604] = header
        r = volume.parse_gpt(bytes(data))
        self.assertFalse(r["valid"])

    def test_timeline_normalises_offsets_to_utc(self):
        src = os.path.join(self.tmp, "tz.json")
        with open(src, "w", encoding="utf-8") as fh:
            json.dump({"events": [
                {"id": "a", "time": "2026-07-15T10:10:47+08:00", "detail": "iso offset"},
                {"id": "b", "time": "15/Jul/2026:10:10:47 +0800", "detail": "nginx"},
                {"id": "c", "time": "2026-07-15 03:00:00", "detail": "naive treated as UTC"},
            ]}, fh)
        r = timeline.build([src])
        stamps = [e["timestamp_utc"] for e in r["events"]]
        self.assertEqual(stamps, ["2026-07-15T02:10:47+00:00",
                                  "2026-07-15T02:10:47+00:00",
                                  "2026-07-15T03:00:00+00:00"])

    def test_timeline_tolerates_malformed_attributes(self):
        src = os.path.join(self.tmp, "attr.json")
        with open(src, "w", encoding="utf-8") as fh:
            json.dump({"records": [{"record_number": 1,
                                    "timestamps": {"created": "2026-11-30T11:00:00+00:00"},
                                    "attributes": {"x": 1}}]}, fh)
        r = timeline.build([src])
        self.assertEqual(r["event_count"], 1)

    def test_cli_error_is_json_without_traceback(self):
        bad = os.path.join(self.tmp, "not_an_image.bin")
        with open(bad, "wb") as fh:
            fh.write(b"NOT AN IMAGE")
        proc = subprocess.run([sys.executable, os.path.join(ROOT, "fslite.py"),
                               "fs", "ntfs", "--image", bad],
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 1)
        self.assertNotIn("Traceback", proc.stderr)
        self.assertEqual(json.loads(proc.stderr)["error"], "ValueError")


class HardeningTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="fslite-hard-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_bmp_rejects_trailing_bytes(self):
        with open(os.path.join(ORIG, "original.bmp"), "rb") as fh:
            raw = fh.read()
        self.assertTrue(carving.validate_bmp(raw))
        self.assertFalse(carving.validate_bmp(raw + b"\x00"))

    def test_gif89a_is_carved(self):
        from PIL import Image
        buf = io.BytesIO()
        Image.new("RGB", (16, 16), (10, 20, 30)).save(buf, format="GIF",
                                                      save_all=True,
                                                      append_images=[Image.new("RGB", (16, 16), (30, 20, 10))],
                                                      duration=100)
        gif = buf.getvalue()
        self.assertEqual(gif[:6], b"GIF89a")
        path = os.path.join(self.tmp, "gif.img")
        with open(path, "wb") as fh:
            fh.write(b"\x00" * 512 + gif + b"\x00" * 512)
        rep = carving.carve_signatures(path, os.path.join(self.tmp, "out"), ["gif"])
        self.assertEqual(rep["carved_count"], 1)
        self.assertEqual(rep["carved"][0]["sha256"], _sha_from_bytes(gif))

    def test_zip_comment_with_eocd_marker(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("a.txt", "hello")
            zf.comment = b"PK\x05\x06" + b"X" * 20
        z = buf.getvalue()
        path = os.path.join(self.tmp, "zip.img")
        with open(path, "wb") as fh:
            fh.write(b"\x00" * 512 + z + b"\x00" * 512)
        rep = carving.carve_signatures(path, os.path.join(self.tmp, "out"), ["zip"])
        self.assertEqual(rep["carved_count"], 1)
        self.assertEqual(rep["carved"][0]["size_bytes"], len(z))

    def test_ntfs_fixup_uses_512_byte_sectors(self):
        rec = bytearray(1024)
        rec[0:4] = b"FILE"
        struct.pack_into("<H", rec, 4, 0x30)
        struct.pack_into("<H", rec, 6, 2)
        struct.pack_into("<H", rec, 0x30, 0x1234)
        struct.pack_into("<H", rec, 0x32, 0x5678)
        rec[510:512] = b"\xaa\xaa"
        fixed = ntfs.apply_fixups(bytearray(rec), 4096)
        self.assertEqual(fixed[510:512], b"\x78\x56")

    def test_truncated_data_runs_are_stopped(self):
        self.assertEqual(ntfs.parse_data_runs(b"\x33\x02\x00\x10", 0), [])

    def test_ntfs_short_attribute_does_not_crash(self):
        rec = bytearray(64)
        rec[:4] = b"FILE"
        struct.pack_into("<H", rec, 20, 0x30)
        struct.pack_into("<H", rec, 22, 1)
        struct.pack_into("<II", rec, 24, 64, 64)
        struct.pack_into("<II", rec, 0x30, 0x80, 16)
        rec[0x30 + 8] = 1
        parsed = ntfs.parse_record(bytes(rec), 0, 512)
        self.assertTrue(parsed["valid"])
        self.assertEqual(parsed["attributes"], [])

    def test_fat_orphan_lfn_not_applied_to_short_name(self):
        bpb = {"is_fat32": True, "cluster_size": 512, "data_offset": 0,
               "fat_offset": 4096, "root_cluster": 2}
        data = bytearray(4096)
        lfn = bytearray(32)
        lfn[0] = 0x41
        lfn[11] = 0x0F
        lfn[13] = 0x7A
        for idx, pos in enumerate((1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28)):
            if idx < len("GhostName.txt"):
                struct.pack_into("<H", lfn, pos, ord("GhostName.txt"[idx]))
        data[0:32] = lfn
        deleted = bytearray(32)
        deleted[0] = 0xE5
        deleted[1:11] = b"OLD     TXT"
        deleted[11] = 0x20
        data[32:64] = deleted
        real = bytearray(32)
        real[0:11] = b"REAL    TXT"
        real[11] = 0x20
        data[64:96] = real
        names = [e["path"] for e in fat.list_entries(bytes(data), bpb)]
        self.assertIn("/REAL.TXT", names)
        self.assertNotIn("/GhostName.t", names)

    def test_gpt_requires_valid_partition_table_and_supports_4kn(self):
        with open(os.path.join(DATA, "gpt.img"), "rb") as fh:
            d = bytearray(fh.read(4096))
        d[1024:1152] = b"\x00" * 128
        p = os.path.join(self.tmp, "badtable.img")
        with open(p, "wb") as fh:
            fh.write(d)
        self.assertEqual(volume.analyze(p)["detected_layout"], "protective MBR (GPT invalid)")
        d2 = bytearray(16384)
        d2[:512] = d[:512]
        import zlib
        h = bytearray(92)
        h[:8] = b"EFI PART"
        struct.pack_into("<I", h, 12, 92)
        struct.pack_into("<Q", h, 24, 1)
        struct.pack_into("<Q", h, 40, 34)
        struct.pack_into("<Q", h, 72, 2)
        struct.pack_into("<I", h, 80, 1)
        struct.pack_into("<I", h, 84, 128)
        e = bytearray(128)
        e[:16] = bytes.fromhex("c12a7328f81f11d2ba4b00a0c93ec93b")
        struct.pack_into("<QQ", e, 32, 34, 100)
        struct.pack_into("<I", h, 88, zlib.crc32(bytes(e)) & 0xFFFFFFFF)
        struct.pack_into("<I", h, 16, zlib.crc32(bytes(h)) & 0xFFFFFFFF)
        d2[4096:4188] = h
        d2[2 * 4096:2 * 4096 + 128] = e
        p2 = os.path.join(self.tmp, "4kn.img")
        with open(p2, "wb") as fh:
            fh.write(d2)
        r = volume.analyze(p2)
        self.assertEqual(r["sector_size"], 4096)
        self.assertEqual(r["detected_layout"], "GPT")
        self.assertEqual(r["gpt"]["partitions"][0]["start_byte"], 34 * 4096)

    def test_acquire_protects_existing_image(self):
        src = os.path.join(DATA, "source_document.txt")
        dst = os.path.join(self.tmp, "existing.img")
        with open(dst, "wb") as fh:
            fh.write(b"KEEP ME")
        with self.assertRaises(FileExistsError):
            integrity.acquire(src, dst)
        with open(dst, "rb") as fh:
            self.assertEqual(fh.read(), b"KEEP ME")
        integrity.acquire(src, dst, overwrite=True)
        with open(dst, "rb") as a, open(src, "rb") as b:
            self.assertEqual(a.read(), b.read())

    def test_timeline_offsets_skew_and_unparsed(self):
        src = os.path.join(self.tmp, "in.json")
        with open(src, "w", encoding="utf-8") as fh:
            json.dump({"records": [
                {"id": "a", "time": "2026-11-30 10:00:00", "detail": "naive"},
                {"id": "b", "time": 1764444000, "detail": "epoch"},
            ]}, fh)
        r = timeline.build([src], naive_offset=3600, source_skew={"in.json": 2})
        self.assertEqual(r["unparsed_count"], 1)
        self.assertEqual(r["events"][0]["timestamp_utc"], "2026-11-30T11:00:02+00:00")

    def test_cli_rejects_unknown_carve_type(self):
        proc = subprocess.run([sys.executable, os.path.join(ROOT, "fslite.py"),
                               "carve", "signatures", "--image", IMAGE,
                               "--out", os.path.join(self.tmp, "o"), "--types", "bogus"],
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(json.loads(proc.stderr)["error"], "ValueError")


def _sha_from_bytes(data: bytes) -> str:
    import hashlib
    return hashlib.sha256(data).hexdigest()


if __name__ == "__main__":
    unittest.main()
