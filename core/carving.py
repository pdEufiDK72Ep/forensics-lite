"""File carving: signature search, structural validation, and gap carving.

Two carving modes are implemented:

* ``carve_signatures`` - header/footer carving for contiguous files.
* ``bgc_carve`` - bi-fragmentation gap carving (BGC), which removes a run of
  whole blocks from between a header and a footer and re-validates the result.

Both modes refuse to emit a candidate unless a structural validator accepts it,
so a signature match alone is never treated as a recovered file.
"""
from __future__ import annotations

import json
import os
import struct
import zlib

TOOL = "fslite.carving"


# --------------------------------------------------------------------------
# structural validators
# --------------------------------------------------------------------------

def validate_jpeg(data: bytes) -> bool:
    """Walk JPEG markers from SOI; require a frame header, a scan, and EOI."""
    if len(data) < 20 or data[:2] != b"\xff\xd8" or data[-2:] != b"\xff\xd9":
        return False
    pos, has_sof, has_sos = 2, False, False
    while pos + 4 <= len(data):
        if data[pos] != 0xFF:
            return False
        while pos < len(data) and data[pos] == 0xFF:
            pos += 1
        if pos >= len(data):
            return False
        marker = data[pos]
        pos += 1
        if marker in (0xD8, 0xD9, 0x01) or 0xD0 <= marker <= 0xD7:
            continue
        if pos + 2 > len(data):
            return False
        length = struct.unpack_from(">H", data, pos)[0]
        if length < 2 or pos + length > len(data):
            return False
        if marker in (0xC0, 0xC1, 0xC2, 0xC3):
            has_sof = True
        if marker == 0xDA:
            has_sos = True
            break
        pos += length
    return has_sof and has_sos and data.rfind(b"\xff\xd9") == len(data) - 2


def validate_png(data: bytes) -> bool:
    """Verify every PNG chunk CRC and require IHDR first and IEND last."""
    sig = b"\x89PNG\r\n\x1a\n"
    if not data.startswith(sig) or len(data) < 33:
        return False
    pos, first = len(sig), None
    while pos + 12 <= len(data):
        length = struct.unpack_from(">I", data, pos)[0]
        ctype = data[pos + 4:pos + 8]
        end = pos + 12 + length
        if end > len(data):
            return False
        payload = data[pos + 8:pos + 8 + length]
        crc = struct.unpack_from(">I", data, pos + 8 + length)[0]
        if (zlib.crc32(ctype + payload) & 0xFFFFFFFF) != crc:
            return False
        if first is None:
            first = ctype
        pos = end
        if ctype == b"IEND":
            return pos == len(data) and first == b"IHDR"
    return False


def validate_gif(data: bytes) -> bool:
    """Walk the GIF block structure from the header to the trailer byte.

    A bare ``0x3B`` footer match is not enough: the byte also occurs inside
    compressed image data, so an early cut would look valid.  Walking the
    block chain ensures the candidate ends exactly at the real trailer.
    """
    if len(data) < 14 or data[:6] not in (b"GIF87a", b"GIF89a"):
        return False
    pos = 6
    packed = data[pos + 4]
    pos += 7  # logical screen descriptor
    if packed & 0x80:
        pos += 3 * (2 ** ((packed & 0x07) + 1))
    while pos < len(data):
        introducer = data[pos]
        pos += 1
        if introducer == 0x3B:
            return pos == len(data)
        if introducer == 0x21:  # extension
            pos += 1  # label
        elif introducer == 0x2C:  # image descriptor
            local = data[pos + 8]
            pos += 9
            if local & 0x80:
                pos += 3 * (2 ** ((local & 0x07) + 1))
            pos += 1  # LZW minimum code size
        else:
            return False
        while pos < len(data):  # sub-block chain
            size = data[pos]
            pos += 1
            if size == 0:
                break
            pos += size
        else:
            return False
    return False


def _gif_end(data: bytes, footer_pos: int) -> int:
    return footer_pos + 1


def validate_pdf(data: bytes) -> bool:
    """Require a PDF header and a trailer marker at the very end."""
    return (len(data) > 20 and data[:5] == b"%PDF-"
            and data.rstrip(b"\r\n \t").endswith(b"%%EOF"))


def _pdf_end(data: bytes, footer_pos: int) -> int:
    """Extend past the trailer so trailing line endings are preserved."""
    end = footer_pos + len(b"%%EOF")
    while end < len(data) and data[end:end + 1] in (b"\r", b"\n", b" ", b"\t"):
        end += 1
    return end


def validate_zip(data: bytes) -> bool:
    if len(data) < 22 or data[:4] != b"PK\x03\x04":
        return False
    eocd = data.rfind(b"PK\x05\x06")
    if eocd < 0 or eocd + 22 > len(data):
        return False
    comment_len = struct.unpack_from("<H", data, eocd + 20)[0]
    return eocd + 22 + comment_len == len(data)


def _zip_end(data: bytes, footer_pos: int) -> int:
    """Resolve the true end of the archive via the end-of-central-directory record."""
    if footer_pos + 22 > len(data):
        return footer_pos + 4
    comment_len = struct.unpack_from("<H", data, footer_pos + 20)[0]
    return footer_pos + 22 + comment_len



def validate_bmp(data: bytes) -> bool:
    if len(data) < 54 or data[:2] != b"BM":
        return False
    declared = struct.unpack_from("<I", data, 2)[0]
    pixel_offset = struct.unpack_from("<I", data, 10)[0]
    return 54 <= declared <= len(data) and pixel_offset >= 54


SIGNATURES = {
    "jpeg": {"header": b"\xff\xd8\xff", "footer": b"\xff\xd9", "ext": "jpg",
             "validator": validate_jpeg},
    "png": {"header": b"\x89PNG\r\n\x1a\n", "footer": b"\x00\x00\x00\x00IEND\xaeB`\x82",
            "ext": "png", "validator": validate_png},
    "pdf": {"header": b"%PDF-", "footer": b"%%EOF", "ext": "pdf",
            "validator": validate_pdf, "end": _pdf_end},
    "zip": {"header": b"PK\x03\x04", "footer": b"PK\x05\x06", "ext": "zip",
            "validator": validate_zip, "end": _zip_end},
    "gif": {"header": b"GIF87a", "footer": b"\x3b", "ext": "gif",
            "validator": validate_gif, "end": _gif_end},
    "bmp": {"header": b"BM", "footer": None, "ext": "bmp", "validator": validate_bmp},
}


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------

def _find_all(data: bytes, needle: bytes, start: int = 0, limit: int = 5000) -> list[int]:
    hits, pos = [], start
    while len(hits) < limit:
        idx = data.find(needle, pos)
        if idx < 0:
            break
        hits.append(idx)
        pos = idx + 1
    return hits


def _sha256(data: bytes) -> str:
    import hashlib
    return hashlib.sha256(data).hexdigest()


def _write_result(out_dir: str, name: str, payload: bytes, meta: dict) -> dict:
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, name)
    with open(path, "wb") as fh:
        fh.write(payload)
    record = dict(meta)
    record.update({"path": os.path.abspath(path), "size_bytes": len(payload),
                   "sha256": _sha256(payload)})
    return record


def _dump(out_dir: str, filename: str, report: dict) -> None:
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, filename), "w", encoding="utf-8", newline="\n") as fh:
        json.dump(report, fh, indent=2, ensure_ascii=False)
        fh.write("\n")


# --------------------------------------------------------------------------
# contiguous carving
# --------------------------------------------------------------------------

def carve_signatures(image: str, out_dir: str, types: list[str] | None = None,
                     max_size: int = 64 * 1024 * 1024) -> dict:
    """Recover contiguous files by pairing a header with a valid footer."""
    with open(image, "rb") as fh:
        data = fh.read()
    types = types or list(SIGNATURES)
    carved = []
    for ftype in types:
        spec = SIGNATURES.get(ftype)
        if not spec:
            continue
        for h in _find_all(data, spec["header"]):
            if spec["footer"] is None:  # BMP declares its own length
                if len(data) - h < 54:
                    continue
                declared = struct.unpack_from("<I", data, h + 2)[0]
                if not (54 <= declared <= min(max_size, len(data) - h)):
                    continue
                candidate = data[h:h + declared]
                if spec["validator"](candidate):
                    carved.append(_write_result(
                        out_dir, f"{ftype}_{h:08x}.{spec['ext']}", candidate,
                        {"type": ftype, "method": "header-size", "header_offset": h}))
                continue
            for f in _find_all(data, spec["footer"], start=h + len(spec["header"])):
                end = spec["end"](data, f) if "end" in spec else f + len(spec["footer"])
                if end - h > max_size:
                    break
                candidate = data[h:end]
                if spec["validator"](candidate):
                    carved.append(_write_result(
                        out_dir, f"{ftype}_{h:08x}.{spec['ext']}", candidate,
                        {"type": ftype, "method": "header-footer",
                         "header_offset": h, "footer_offset": f}))
                    break
    report = {"tool": TOOL, "action": "carve_signatures", "image": os.path.abspath(image),
              "types": types, "carved_count": len(carved), "carved": carved}
    _dump(out_dir, "carve_report.json", report)
    return report


# --------------------------------------------------------------------------
# bi-fragmentation gap carving
# --------------------------------------------------------------------------

def bgc_carve(image: str, out_dir: str, ftype: str = "png", block_size: int = 512,
              max_gap_blocks: int = 6, max_span: int = 64 * 1024 * 1024) -> dict:
    """Recover a file fragmented into exactly two pieces.

    For every header/footer pair the algorithm removes G whole blocks at each
    block-aligned position between them and re-validates the reassembled
    candidate.  G = 0 (contiguous) is tried first; then G grows from 1 up to
    ``max_gap_blocks``.  The first candidate that passes validation is kept.
    """
    spec = SIGNATURES.get(ftype)
    if not spec or not spec["footer"]:
        raise ValueError(f"gap carving needs a footer-bearing type, got {ftype!r}")
    with open(image, "rb") as fh:
        data = fh.read()

    recovered = []
    attempts = 0
    for h in _find_all(data, spec["header"]):
        for f in _find_all(data, spec["footer"], start=h + len(spec["header"])):
            end = spec["end"](data, f) if "end" in spec else f + len(spec["footer"])
            if end - h > max_span:
                break
            contiguous = data[h:end]
            if spec["validator"](contiguous):
                recovered.append(_write_result(
                    out_dir, f"bgc_{ftype}_{h:08x}.{spec['ext']}", contiguous,
                    {"type": ftype, "method": "BGC", "gap_blocks": 0,
                     "header_offset": h, "footer_offset": f}))
                break
            found = False
            start_pos = ((h + len(spec["header"]) + block_size - 1) // block_size) * block_size
            for gap_blocks in range(1, max_gap_blocks + 1):
                gap = gap_blocks * block_size
                pos = start_pos
                while pos + gap < f:
                    attempts += 1
                    candidate = data[h:pos] + data[pos + gap:end]
                    if spec["validator"](candidate):
                        recovered.append(_write_result(
                            out_dir, f"bgc_{ftype}_{h:08x}.{spec['ext']}", candidate,
                            {"type": ftype, "method": "BGC", "gap_blocks": gap_blocks,
                             "gap_start_byte": pos, "gap_size_bytes": gap,
                             "header_offset": h, "footer_offset": f}))
                        found = True
                        break
                    pos += block_size
                if found:
                    break
            if found:
                break

    report = {"tool": TOOL, "action": "bgc", "image": os.path.abspath(image),
              "type": ftype, "block_size": block_size,
              "max_gap_blocks": max_gap_blocks, "candidates_tested": attempts,
              "recovered_count": len(recovered), "recovered": recovered}
    _dump(out_dir, "bgc_report.json", report)
    return report
