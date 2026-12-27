"""MBR and GPT partition table parsing."""
from __future__ import annotations

import struct
import zlib

from .util import write_json


def _guid(raw: bytes) -> str:
    if len(raw) != 16 or not any(raw):
        return "00000000-0000-0000-0000-000000000000"
    a, b, c, rest = struct.unpack("<IHH8s", raw)
    return f"{a:08x}-{b:04x}-{c:04x}-{rest[:2].hex()}-{rest[2:].hex()}"


def parse_mbr(data: bytes, offset: int = 0) -> dict:
    sector = data[offset:offset + 512]
    if len(sector) < 512 or sector[510:512] != b"\x55\xaa":
        return {"valid": False, "reason": "MBR signature 55AA not found"}
    parts = []
    for i in range(4):
        e = sector[446 + i * 16:446 + (i + 1) * 16]
        ptype = e[4]
        start_lba, count = struct.unpack_from("<II", e, 8)
        parts.append({
            "index": i + 1, "bootable": e[0] == 0x80,
            "type": f"0x{ptype:02x}",
            "start_lba": start_lba, "sector_count": count,
            "start_byte": offset + start_lba * 512,
            "size_bytes": count * 512,
            "is_protective_gpt": ptype == 0xEE,
        })
    return {"valid": True, "signature": "55AA", "partitions": parts}


def parse_gpt(data: bytes, offset: int = 0, sector_size: int = 512) -> dict:
    if sector_size not in (512, 4096):
        raise ValueError("unsupported logical sector size")
    header = data[offset + sector_size:offset + 2 * sector_size]
    if len(header) < 92 or header[:8] != b"EFI PART":
        return {"valid": False, "reason": "GPT header signature not found"}
    header_size = struct.unpack_from("<I", header, 12)[0]
    if not (92 <= header_size <= sector_size):
        return {"valid": False, "reason": "implausible GPT header size"}
    header_crc = struct.unpack_from("<I", header, 16)[0]
    fixed = bytearray(header[:header_size])
    struct.pack_into("<I", fixed, 16, 0)
    crc_ok = (zlib.crc32(bytes(fixed)) & 0xFFFFFFFF) == header_crc
    entries_lba, num_entries, entry_size = struct.unpack_from("<QII", header, 72)
    if entries_lba < 2 or num_entries > 1024 or not (128 <= entry_size <= 1024):
        return {"valid": False, "reason": "implausible GPT partition entry array"}
    table_off = offset + entries_lba * sector_size
    table_len = num_entries * entry_size
    table = data[table_off:table_off + table_len]
    table_crc = struct.unpack_from("<I", header, 88)[0]
    table_ok = len(table) == table_len and (zlib.crc32(table) & 0xFFFFFFFF) == table_crc
    parts = []
    if table_ok:
        for i in range(num_entries):
            e = table[i * entry_size:(i + 1) * entry_size]
            if not e or not any(e[:16]):
                continue
            start, end = struct.unpack_from("<QQ", e, 32)
            name = e[56:128].decode("utf-16-le", errors="replace").split("\x00")[0]
            parts.append({
                "index": i + 1, "type_guid": _guid(e[:16]), "unique_guid": _guid(e[16:32]),
                "start_lba": start, "end_lba": end,
                "start_byte": offset + start * sector_size,
                "size_bytes": (end - start + 1) * sector_size,
                "name": name,
            })
    return {
        "valid": True, "sector_size": sector_size,
        "header_crc_valid": crc_ok,
        "partition_table_crc_valid": table_ok,
        "disk_guid": _guid(header[56:72]), "partitions": parts,
    }


def analyze(image: str, out_json: str | None = None) -> dict:
    with open(image, "rb") as fh:
        data = fh.read(8 * 1024 * 1024)
    mbr = parse_mbr(data)
    sector_size = 512
    if data[512:520] != b"EFI PART" and data[4096:4104] == b"EFI PART":
        sector_size = 4096
    result = {"image": image, "mbr": mbr, "gpt": None,
              "sector_size": sector_size, "detected_layout": "unknown"}
    if mbr.get("valid") and any(p.get("is_protective_gpt") for p in mbr["partitions"]):
        gpt = parse_gpt(data, sector_size=sector_size)
        result["gpt"] = gpt
        if gpt.get("valid") and gpt.get("partition_table_crc_valid"):
            result["detected_layout"] = "GPT"
        else:
            result["detected_layout"] = "protective MBR (GPT invalid)"
    elif mbr.get("valid") and any(p["size_bytes"] for p in mbr["partitions"]):
        result["detected_layout"] = "MBR"
    if out_json:
        write_json(out_json, result)
    return result
