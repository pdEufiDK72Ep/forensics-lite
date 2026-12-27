"""Hashing, raw acquisition, and integrity checks."""
from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone

CHUNK = 1024 * 1024


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sha256_file(path: str, chunk: int = CHUNK) -> str:
    if chunk <= 0:
        raise ValueError("chunk size must be positive")
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(chunk), b""):
            digest.update(block)
    return digest.hexdigest()


def acquire(source: str, destination: str, block_size: int = CHUNK,
            label: str = "", overwrite: bool = False) -> dict:
    if block_size <= 0:
        raise ValueError("block size must be positive")
    src = os.path.abspath(source)
    dst = os.path.abspath(destination)
    if src == dst or (os.path.exists(dst) and os.path.samefile(src, dst)):
        raise ValueError("source and destination must be different files")
    if os.path.exists(dst) and not overwrite:
        raise FileExistsError(f"image already exists (use --force to overwrite): {dst}")
    os.makedirs(os.path.dirname(dst), exist_ok=True)

    digest = hashlib.sha256()
    copied = 0
    try:
        with open(src, "rb") as fin, open(dst, "wb") as fout:
            while True:
                block = fin.read(block_size)
                if not block:
                    break
                fout.write(block)
                digest.update(block)
                copied += len(block)

        source_size = os.path.getsize(src)
        read_hash = digest.hexdigest()
        verify_hash = sha256_file(dst, block_size)
        if copied != source_size or read_hash != verify_hash:
            raise RuntimeError("image verification failed: size or hash mismatch")
    except Exception:
        if os.path.exists(dst):
            os.remove(dst)
        raise

    provenance = {
        "label": label or os.path.basename(src),
        "source": src,
        "source_size_bytes": source_size,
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
    actual = sha256_file(image)
    return {
        "image": os.path.abspath(image),
        "expected_sha256": expected_sha256.lower(),
        "actual_sha256": actual,
        "match": actual == expected_sha256.lower(),
        "verified_utc": _utc_now(),
    }


def compare_hashes(reference: str, candidate: str) -> dict:
    ref_hash = sha256_file(reference)
    cand_hash = sha256_file(candidate)
    matched = ref_hash == cand_hash
    return {
        "reference": os.path.abspath(reference),
        "reference_sha256": ref_hash,
        "candidate": os.path.abspath(candidate),
        "candidate_sha256": cand_hash,
        "match": matched,
        "supports": "identical content of the two compared files" if matched
                    else "the two files differ in content",
        "limit": "content identity only; not authorship, timing, or admissibility",
    }
