#!/usr/bin/env python3
"""Run the complete fslite demonstration and save a transcript for the report."""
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
    line = "$ " + " ".join(cmd)
    proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    body = (proc.stdout or "") + (proc.stderr or "")
    if proc.returncode != 0:
        raise RuntimeError(f"command failed: {line}\n{body}")
    return line + "\n" + body


def main() -> None:
    subprocess.run([PY, os.path.join(ROOT, "tests", "make_data.py")], cwd=ROOT,
                   check=True, capture_output=True)
    if os.path.exists(OUT):
        shutil.rmtree(OUT)
    os.makedirs(OUT, exist_ok=True)

    blocks = [
        run([PY, "fslite.py", "verify", "hash", "--file", "data/source_document.txt"]),
        run([PY, "fslite.py", "verify", "acquire", "--input", "data/source_document.txt",
             "--output", "out/source.img", "--label", "Source document"]),
    ]
    prov = json.load(open(os.path.join(OUT, "source.img.provenance.json"), encoding="utf-8"))
    blocks.append(run([PY, "fslite.py", "verify", "image", "--image", "out/source.img",
                       "--sha256", prov["sha256"]]))
    blocks.append(run([PY, "fslite.py", "carve", "signatures", "--image", "data/exam_image.img",
                       "--out", "out/carved"]))
    blocks.append(run([PY, "fslite.py", "carve", "bgc", "--image", "data/exam_image.img",
                       "--out", "out/bgc", "--type", "png", "--block-size", "512",
                       "--max-gap-blocks", "6"]))

    recovered = json.load(open(os.path.join(OUT, "bgc", "bgc_report.json"),
                               encoding="utf-8"))["recovered"][0]
    blocks.append(run([PY, "fslite.py", "verify", "compare",
                       "--reference", "data/originals/original.png",
                       "--candidate", recovered["path"]]))
    blocks.append(run([PY, "-m", "unittest", "discover", "-s", "tests"]))

    with open(TRANSCRIPT, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("FSLITE DEMONSTRATION TRANSCRIPT\n")
        fh.write("Produced by tests/run_demo.py. All evidence is synthetic teaching data.\n\n")
        fh.write("\n\n".join(blocks))
    print("Transcript written to", TRANSCRIPT)


if __name__ == "__main__":
    main()
