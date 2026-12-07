"""Integrity verification: hashing, forensic acquisition, and hash comparison.

This module covers the preservation and verification steps of the forensic
lifecycle: keep the original untouched, work on a copy, and prove that the
bytes examined are the bytes collected.
"""
from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone

CHUNK = 1024 * 1024
TOOL = "fslite.integrity"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sha256_file(path: str, chunk: int = CHUNK) -> str:
    """Stream a file through SHA-256 without loading it fully into memory."""
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(chunk), b""):
            digest.update(block)
    return digest.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def acquire(source: str, destination: str, block_size: int = CHUNK,
            label: str = "") -> dict:
    """Create a byte-for-byte image of source and record its provenance.

    The source is opened read-only and never modified.  The destination is
    re-hashed independently after the copy; a mismatch aborts the acquisition.
    """
    src = os.path.abspath(source)
    dst = os.path.abspath(destination)
    if src == dst:
        raise ValueError("source and destination must be different files")
    os.makedirs(os.path.dirname(dst), exist_ok=True)

    digest = hashlib.sha256()
    copied = 0
    with open(src, "rb") as fin, open(dst, "wb") as fout:
        while True:
            block = fin.read(block_size)
            if not block:
                break
            fout.write(block)
            digest.update(block)
            copied += len(block)

    read_hash = digest.hexdigest()
    verify_hash = sha256_file(dst, block_size)
    if read_hash != verify_hash:
        raise RuntimeError("image verification failed: read hash differs from written hash")

    provenance = {
        "tool": TOOL,
        "action": "acquire",
        "label": label or os.path.basename(src),
        "source": src,
        "source_size_bytes": os.path.getsize(src),
        "image": dst,
        "image_size_bytes": copied,
        "block_size": block_size,
        "sha256": read_hash,
        "acquired_utc": _utc_now(),
        "method": "sequential raw read/write (dd-equivalent)",
    }
    with open(dst + ".provenance.json", "w", encoding="utf-8", newline="\n") as fh:
        json.dump(provenance, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    return provenance


def verify_image(image: str, expected_sha256: str) -> dict:
    """Re-hash an image and compare against a recorded digest."""
    actual = sha256_file(image)
    return {
        "tool": TOOL,
        "action": "verify",
        "image": os.path.abspath(image),
        "expected_sha256": expected_sha256.lower(),
        "actual_sha256": actual,
        "match": actual == expected_sha256.lower(),
        "verified_utc": _utc_now(),
    }


def compare_hashes(reference: str, candidate: str) -> dict:
    """Compare a recovered object against a reference file by content hash.

    A match supports content identity between the two files.  It does not
    establish who created the content, when it was created, or how it came to
    be on the examined medium.
    """
    ref_hash = sha256_file(reference)
    cand_hash = sha256_file(candidate)
    return {
        "tool": TOOL,
        "action": "compare",
        "reference": os.path.abspath(reference),
        "reference_sha256": ref_hash,
        "candidate": os.path.abspath(candidate),
        "candidate_sha256": cand_hash,
        "match": ref_hash == cand_hash,
        "supports": "identical content of the two compared files" if ref_hash == cand_hash
                    else "the two files differ in content",
        "limit": "content identity only; not authorship, timing, or admissibility",
    }
