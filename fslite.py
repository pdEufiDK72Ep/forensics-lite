#!/usr/bin/env python3
"""fslite - a small digital forensics tool.

Two functions, both taken from the course:

  verify  integrity verification (hashing, acquisition, hash comparison)
  carve   file carving (signature carving and bi-fragmentation gap carving)

Standard library only.  Every command prints JSON and writes a JSON report.
"""
from __future__ import annotations

import argparse
import json
import sys

from core import __version__, carving, integrity


def _emit(obj) -> None:
    print(json.dumps(obj, indent=2, ensure_ascii=False))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fslite",
        description="Integrity verification and file carving for forensic examination")
    parser.add_argument("--version", action="version", version=f"fslite {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    v = sub.add_parser("verify", help="integrity verification")
    vs = v.add_subparsers(dest="action", required=True)

    p = vs.add_parser("hash", help="print the SHA-256 of a file")
    p.add_argument("--file", required=True)

    p = vs.add_parser("acquire", help="create a verified image with provenance")
    p.add_argument("--input", required=True)
    p.add_argument("--output", required=True)
    p.add_argument("--block-size", type=int, default=1024 * 1024)
    p.add_argument("--label", default="")

    p = vs.add_parser("image", help="re-hash an image against a recorded digest")
    p.add_argument("--image", required=True)
    p.add_argument("--sha256", required=True)

    p = vs.add_parser("compare", help="compare a recovered file with a reference")
    p.add_argument("--reference", required=True)
    p.add_argument("--candidate", required=True)

    c = sub.add_parser("carve", help="file carving")
    cs = c.add_subparsers(dest="action", required=True)

    p = cs.add_parser("signatures", help="contiguous header/footer carving")
    p.add_argument("--image", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--types", default="", help="comma separated, e.g. jpeg,png,pdf")
    p.add_argument("--max-size", type=int, default=64 * 1024 * 1024)

    p = cs.add_parser("bgc", help="bi-fragmentation gap carving")
    p.add_argument("--image", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--type", default="png")
    p.add_argument("--block-size", type=int, default=512)
    p.add_argument("--max-gap-blocks", type=int, default=6)
    p.add_argument("--max-span", type=int, default=64 * 1024 * 1024)

    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "verify":
        if args.action == "hash":
            _emit({"tool": "fslite.integrity", "action": "hash",
                   "file": args.file, "sha256": integrity.sha256_file(args.file)})
        elif args.action == "acquire":
            _emit(integrity.acquire(args.input, args.output, args.block_size, args.label))
        elif args.action == "image":
            _emit(integrity.verify_image(args.image, args.sha256))
        else:
            _emit(integrity.compare_hashes(args.reference, args.candidate))

    elif args.command == "carve":
        if args.action == "signatures":
            types = [t.strip() for t in args.types.split(",") if t.strip()] or None
            _emit(carving.carve_signatures(args.image, args.out, types, args.max_size))
        else:
            _emit(carving.bgc_carve(args.image, args.out, args.type, args.block_size,
                                    args.max_gap_blocks, args.max_span))
    return 0


if __name__ == "__main__":
    sys.exit(main())
