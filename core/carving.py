"""Signature carving and bi-fragmentation gap carving."""
from __future__ import annotations

import hashlib
import json
import os
import struct
import zlib


def validate_jpeg(data: bytes) -> bool:
    """Check the marker chain from SOI to SOS and the EOI at the end."""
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
        if marker in (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7,
                      0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF):
            has_sof = True
        if marker == 0xDA:
            has_sos = True
            break
        pos += length
    return has_sof and has_sos and data.rfind(b"\xff\xd9") == len(data) - 2


def validate_png(data: bytes) -> bool:
    """Check PNG chunk CRCs, IHDR first, IEND last."""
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
    """Walk GIF sub-blocks; 0x3B also occurs inside compressed image data."""
    if len(data) < 14 or data[:6] not in (b"GIF87a", b"GIF89a"):
        return False
    packed = data[10]
    pos = 13
    if packed & 0x80:
        pos += 3 * (2 ** ((packed & 0x07) + 1))
    while pos < len(data):
        introducer = data[pos]
        pos += 1
        if introducer == 0x3B:
            return pos == len(data)
        if introducer == 0x21:
            pos += 1
        elif introducer == 0x2C:
            if pos + 9 > len(data):
                return False
            local = data[pos + 8]
            pos += 10
            if local & 0x80:
                pos += 3 * (2 ** ((local & 0x07) + 1))
        else:
            return False
        while pos < len(data):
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
    return (len(data) > 20 and data[:5] == b"%PDF-"
            and data.rstrip(b"\r\n \t").endswith(b"%%EOF"))


def _pdf_end(data: bytes, footer_pos: int) -> int:
    end = footer_pos + len(b"%%EOF")
    while end < len(data) and data[end:end + 1] in (b"\r", b"\n", b" ", b"\t"):
        end += 1
    return end


def _zip_eocd(data: bytes) -> int:
    """Find the end-of-central-directory record that actually ends the archive."""
    pos = len(data) - 22
    while pos >= 0:
        idx = data.rfind(b"PK\x05\x06", 0, pos + 4)
        if idx < 0:
            return -1
        if idx + 22 <= len(data):
            comment_len = struct.unpack_from("<H", data, idx + 20)[0]
            if idx + 22 + comment_len == len(data):
                return idx
        pos = idx - 1
    return -1


def validate_zip(data: bytes) -> bool:
    if len(data) < 22 or data[:4] != b"PK\x03\x04":
        return False
    return _zip_eocd(data) >= 0


def _zip_end(data: bytes, footer_pos: int) -> int:
    if footer_pos + 22 > len(data):
        return footer_pos + 4
    return footer_pos + 22 + struct.unpack_from("<H", data, footer_pos + 20)[0]


def validate_bmp(data: bytes) -> bool:
    if len(data) < 54 or data[:2] != b"BM":
        return False
    declared = struct.unpack_from("<I", data, 2)[0]
    pixel_offset = struct.unpack_from("<I", data, 10)[0]
    return declared == len(data) and 54 <= declared and pixel_offset >= 54


SIGNATURES = {
    "jpeg": {"header": b"\xff\xd8\xff", "footer": b"\xff\xd9", "ext": "jpg",
             "validator": validate_jpeg},
    "png": {"header": b"\x89PNG\r\n\x1a\n", "footer": b"\x00\x00\x00\x00IEND\xaeB`\x82",
            "ext": "png", "validator": validate_png},
    "pdf": {"header": b"%PDF-", "footer": b"%%EOF", "ext": "pdf",
            "validator": validate_pdf, "end": _pdf_end},
    "zip": {"header": b"PK\x03\x04", "footer": b"PK\x05\x06", "ext": "zip",
            "validator": validate_zip, "end": _zip_end},
    "gif": {"header": b"GIF87a", "headers": [b"GIF87a", b"GIF89a"],
            "footer": b"\x3b", "ext": "gif",
            "validator": validate_gif, "end": _gif_end},
    "bmp": {"header": b"BM", "footer": None, "ext": "bmp", "validator": validate_bmp},
}


def _headers(spec: dict) -> list[bytes]:
    return spec.get("headers", [spec["header"]])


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


def carve_signatures(image: str, out_dir: str, types: list[str] | None = None,
                     max_size: int = 64 * 1024 * 1024) -> dict:
    with open(image, "rb") as fh:
        data = fh.read()
    types = types or list(SIGNATURES)
    carved = []
    for ftype in types:
        spec = SIGNATURES.get(ftype)
        if not spec:
            continue
        for hdr in _headers(spec):
            for h in _find_all(data, hdr):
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
                for f in _find_all(data, spec["footer"], start=h + len(hdr)):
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
    report = {"image": os.path.abspath(image), "types": types,
              "carved_count": len(carved), "carved": carved}
    _dump(out_dir, "carve_report.json", report)
    return report


def bgc_carve(image: str, out_dir: str, ftype: str = "png", block_size: int = 512,
              max_gap_blocks: int = 6, max_span: int = 64 * 1024 * 1024) -> dict:
    if block_size <= 0:
        raise ValueError("block size must be positive")
    spec = SIGNATURES.get(ftype)
    if not spec or not spec["footer"]:
        raise ValueError(f"gap carving needs a footer-bearing type, got {ftype!r}")
    with open(image, "rb") as fh:
        data = fh.read()

    recovered = []
    attempts = 0
    for hdr in _headers(spec):
        for h in _find_all(data, hdr):
            for f in _find_all(data, spec["footer"], start=h + len(hdr)):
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
                start_pos = ((h + len(hdr) + block_size - 1) // block_size) * block_size
                for gap_blocks in range(1, max_gap_blocks + 1):
                    gap = gap_blocks * block_size
                    pos = start_pos
                    while pos + gap <= f:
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

    report = {"image": os.path.abspath(image), "type": ftype,
              "block_size": block_size, "max_gap_blocks": max_gap_blocks,
              "candidates_tested": attempts,
              "recovered_count": len(recovered), "recovered": recovered}
    _dump(out_dir, "bgc_report.json", report)
    return report
