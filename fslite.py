#!/usr/bin/env python3
"""Command-line entry point for fslite."""
from __future__ import annotations

import argparse
import json
import sys

from core import __version__, carving, fat, integrity, ntfs, timeline, volume


def _emit(obj, stream=sys.stdout) -> None:
    print(json.dumps(obj, indent=2, ensure_ascii=False), file=stream)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fslite",
        description="Integrity verification, file-system analysis, carving, and timeline")
    parser.add_argument("--version", action="version", version=f"fslite {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    v = sub.add_parser("verify", help="integrity verification")
    vs = v.add_subparsers(dest="action", required=True)
    p = vs.add_parser("hash", help="print the SHA-256 of a file")
    p.add_argument("--file", required=True)
    p = vs.add_parser("acquire", help="create a verified image with provenance")
    p.add_argument("--input", required=True); p.add_argument("--output", required=True)
    p.add_argument("--block-size", type=int, default=1024 * 1024); p.add_argument("--label", default="")
    p.add_argument("--force", action="store_true", help="overwrite an existing image")
    p = vs.add_parser("image", help="re-hash an image against a recorded digest")
    p.add_argument("--image", required=True); p.add_argument("--sha256", required=True)
    p = vs.add_parser("compare", help="compare a recovered file with a reference")
    p.add_argument("--reference", required=True); p.add_argument("--candidate", required=True)

    f = sub.add_parser("fs", help="volume and file-system analysis")
    fs = f.add_subparsers(dest="action", required=True)
    p = fs.add_parser("volume"); p.add_argument("--image", required=True); p.add_argument("--out")
    p = fs.add_parser("fat"); p.add_argument("--image", required=True)
    p.add_argument("--offset", type=int, default=0); p.add_argument("--out")
    p = fs.add_parser("ntfs"); p.add_argument("--image", required=True)
    p.add_argument("--offset", type=int, default=0)
    p.add_argument("--max-records", type=int, default=256); p.add_argument("--out")

    c = sub.add_parser("carve", help="file carving")
    cs = c.add_subparsers(dest="action", required=True)
    p = cs.add_parser("signatures"); p.add_argument("--image", required=True)
    p.add_argument("--out", required=True); p.add_argument("--types", default="")
    p.add_argument("--max-size", type=int, default=64 * 1024 * 1024)
    p = cs.add_parser("bgc"); p.add_argument("--image", required=True); p.add_argument("--out", required=True)
    p.add_argument("--type", default="png"); p.add_argument("--block-size", type=int, default=512)
    p.add_argument("--max-gap-blocks", type=int, default=6)
    p.add_argument("--max-span", type=int, default=64 * 1024 * 1024)

    t = sub.add_parser("timeline", help="merged timeline")
    ts = t.add_subparsers(dest="action", required=True)
    p = ts.add_parser("build"); p.add_argument("--inputs", nargs="+", required=True)
    p.add_argument("--out"); p.add_argument("--csv")
    p.add_argument("--skew", type=float, default=0.0)
    p.add_argument("--source-skew", nargs="*", default=[],
                   help="per-source skew as basename=seconds")
    p.add_argument("--naive-offset", type=float, default=0.0,
                   help="offset in seconds for timestamps without a zone")
    p.add_argument("--reference-date", default=None)

    return parser


def _dispatch(args) -> None:
    if args.command == "verify":
        if args.action == "hash":
            _emit({"file": args.file, "sha256": integrity.sha256_file(args.file)})
        elif args.action == "acquire":
            _emit(integrity.acquire(args.input, args.output, args.block_size,
                                    args.label, args.force))
        elif args.action == "image":
            _emit(integrity.verify_image(args.image, args.sha256))
        else:
            _emit(integrity.compare_hashes(args.reference, args.candidate))

    elif args.command == "fs":
        if args.action == "volume":
            _emit(volume.analyze(args.image, args.out))
        elif args.action == "fat":
            _emit(fat.analyze(args.image, args.offset, args.out))
        else:
            _emit(ntfs.analyze(args.image, args.offset, args.max_records, args.out))

    elif args.command == "carve":
        if args.action == "signatures":
            types = [t.strip() for t in args.types.split(",") if t.strip()] or None
            if types:
                unknown = [t for t in types if t not in carving.SIGNATURES]
                if unknown:
                    raise ValueError("unknown file type(s): " + ", ".join(unknown))
            _emit(carving.carve_signatures(args.image, args.out, types, args.max_size))
        else:
            _emit(carving.bgc_carve(args.image, args.out, args.type, args.block_size,
                                    args.max_gap_blocks, args.max_span))

    elif args.command == "timeline":
        source_skew = {}
        for entry in args.source_skew:
            if "=" not in entry:
                raise ValueError("source skew must be basename=seconds")
            name, value = entry.rsplit("=", 1)
            source_skew[name] = float(value)
        _emit(timeline.build(args.inputs, args.out, args.csv, args.skew,
                             args.reference_date, source_skew, args.naive_offset))


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        _dispatch(args)
    except Exception as exc:
        _emit({"error": type(exc).__name__, "message": str(exc)}, stream=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
