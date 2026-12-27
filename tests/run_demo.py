#!/usr/bin/env python3
"""Run the commands used in the report and save their output."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = sys.executable
OUT = os.path.join(ROOT, "out")
TRANSCRIPT = os.path.join(OUT, "run_transcript.txt")


def run(cmd: list[str]) -> str:
    shown = ["python"] + cmd[1:] if cmd and cmd[0] == PY else cmd
    line = "$ " + " ".join(shown)
    proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    body = (proc.stdout or "") + (proc.stderr or "")
    if proc.returncode != 0:
        raise RuntimeError(f"command failed: {line}\n{body}")
    return line + "\n" + body


def main() -> None:
    subprocess.run([PY, os.path.join(ROOT, "tests", "make_data.py")], cwd=ROOT,
                   check=True, capture_output=True)
    bench_path = os.path.join(OUT, "bench_results.json")
    if os.path.exists(bench_path):
        with open(bench_path, "rb") as fh:
            saved_bench = fh.read()
    else:
        saved_bench = None
    if os.path.exists(OUT):
        shutil.rmtree(OUT)
    os.makedirs(OUT, exist_ok=True)
    if saved_bench is not None:
        with open(bench_path, "wb") as fh:
            fh.write(saved_bench)

    blocks = [
        run([PY, "fslite.py", "verify", "hash", "--file", "data/source_document.txt"]),
        run([PY, "fslite.py", "verify", "acquire", "--input", "data/source_document.txt",
             "--output", "out/source.img", "--label", "Source document"]),
    ]
    with open(os.path.join(OUT, "source.img.provenance.json"), encoding="utf-8") as fh:
        prov = json.load(fh)
    blocks.append(run([PY, "fslite.py", "verify", "image", "--image", "out/source.img",
                       "--sha256", prov["sha256"]]))
    blocks.append(run([PY, "fslite.py", "fs", "volume", "--image", "data/gpt.img",
                       "--out", "out/volume.json"]))
    blocks.append(run([PY, "fslite.py", "fs", "fat", "--image", "data/fat32.img",
                       "--out", "out/fat.json"]))
    blocks.append(run([PY, "fslite.py", "fs", "ntfs", "--image", "data/ntfs.img",
                       "--out", "out/ntfs.json"]))
    blocks.append(run([PY, "fslite.py", "timeline", "build",
                       "--inputs", "out/fat.json", "out/ntfs.json",
                       "--out", "out/timeline.json", "--csv", "out/timeline.csv"]))
    blocks.append(run([PY, "fslite.py", "carve", "signatures", "--image", "data/exam_image.img",
                       "--out", "out/carved"]))
    blocks.append(run([PY, "fslite.py", "carve", "bgc", "--image", "data/exam_image.img",
                       "--out", "out/bgc", "--type", "png", "--block-size", "512",
                       "--max-gap-blocks", "6"]))

    with open(os.path.join(OUT, "bgc", "bgc_report.json"), encoding="utf-8") as fh:
        recovered = json.load(fh)["recovered"][0]
    blocks.append(run([PY, "fslite.py", "verify", "compare",
                       "--reference", "data/originals/original.png",
                       "--candidate", recovered["path"]]))

    from PIL import Image
    with Image.open(recovered["path"]) as img:
        img.verify()
        size = img.size
        fmt = img.format
    blocks.append("$ Pillow independent decode of recovered PNG\n"
                  f"format: {fmt}, size: {size[0]} x {size[1]}")

    blocks.append(run([PY, "-m", "unittest", "discover", "-s", "tests"]))

    with open(TRANSCRIPT, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("fslite run output (synthetic data)\n\n")
        fh.write("\n\n".join(blocks))
    print("Transcript written to", TRANSCRIPT)


if __name__ == "__main__":
    main()
