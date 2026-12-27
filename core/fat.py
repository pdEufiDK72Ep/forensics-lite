"""FAT32 boot parameter block, FAT chains, and directory entry parsing."""
from __future__ import annotations

import struct

from .util import fat_datetime_to_iso, write_json


def parse_bpb(data: bytes, offset: int = 0) -> dict:
    b = data[offset:offset + 512]
    if len(b) < 512:
        raise ValueError("short boot sector")
    bps = struct.unpack_from("<H", b, 11)[0]
    spc = b[13]
    reserved = struct.unpack_from("<H", b, 14)[0]
    nfats = b[16]
    fat_size = struct.unpack_from("<I", b, 36)[0] or struct.unpack_from("<H", b, 22)[0]
    total_sectors = struct.unpack_from("<I", b, 32)[0] or struct.unpack_from("<H", b, 19)[0]
    root_cluster = struct.unpack_from("<I", b, 44)[0]
    fat32 = b[82:90].decode("ascii", errors="replace").strip()
    return {
        "bytes_per_sector": bps, "sectors_per_cluster": spc,
        "reserved_sectors": reserved, "fat_count": nfats,
        "fat_size_sectors": fat_size, "total_sectors": total_sectors,
        "root_cluster": root_cluster,
        "oem": b[3:11].decode("ascii", errors="replace"),
        "fat_type_label": fat32,
        "is_fat32": fat32.startswith("FAT32") and root_cluster >= 2,
        "data_offset": offset + (reserved + nfats * fat_size) * bps,
        "fat_offset": offset + reserved * bps,
        "cluster_size": spc * bps,
    }


def _cluster_offset(bpb: dict, cluster: int) -> int:
    return bpb["data_offset"] + (cluster - 2) * bpb["cluster_size"]


def _fat_entry(data: bytes, bpb: dict, cluster: int) -> int:
    off = bpb["fat_offset"] + cluster * 4
    if off < 0 or off + 4 > len(data):
        return 0x0FFFFFF8
    return struct.unpack_from("<I", data, off)[0] & 0x0FFFFFFF


def cluster_chain(data: bytes, bpb: dict, start: int, limit: int = 65536) -> list[int]:
    chain, seen, c = [], set(), start
    while 2 <= c < 0x0FFFFFF8 and len(chain) < limit and c not in seen:
        chain.append(c)
        seen.add(c)
        c = _fat_entry(data, bpb, c)
    return chain


def _short_name(raw: bytes) -> str:
    name = raw[:8].decode("ascii", errors="replace").rstrip().replace("\x05", "\xe5")
    ext = raw[8:11].decode("ascii", errors="replace").rstrip()
    return (name + ("." + ext if ext else "")).strip()


def _short_checksum(raw11: bytes) -> int:
    value = 0
    for byte in raw11:
        value = (((value & 1) << 7) + (value >> 1) + byte) & 0xFF
    return value


def _lfn_part(raw: bytes) -> str:
    chars = []
    for p in (1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28):
        code = struct.unpack_from("<H", raw, p)[0]
        if code in (0x0000, 0xFFFF):
            break
        chars.append(chr(code))
    return "".join(chars)


def _entry_to_dict(entry: bytes, path: str, deleted: bool, lfn: str = "") -> dict:
    attr = entry[11]
    name = _short_name(b"\x05" + entry[1:11]) if deleted else _short_name(entry[:11])
    start = (struct.unpack_from("<H", entry, 20)[0] << 16) | struct.unpack_from("<H", entry, 26)[0]
    return {
        "path": path + "/" + (lfn or name),
        "short_name": name, "long_name": lfn, "deleted": deleted,
        "directory": bool(attr & 0x10), "attributes": f"0x{attr:02x}",
        "size_bytes": struct.unpack_from("<I", entry, 28)[0],
        "first_cluster": start,
        "created": fat_datetime_to_iso(struct.unpack_from("<H", entry, 16)[0],
                                       struct.unpack_from("<H", entry, 14)[0]),
        "modified": fat_datetime_to_iso(struct.unpack_from("<H", entry, 24)[0],
                                        struct.unpack_from("<H", entry, 22)[0]),
        "accessed": fat_datetime_to_iso(struct.unpack_from("<H", entry, 18)[0], 0),
    }


def list_entries(data: bytes, bpb: dict, max_depth: int = 3) -> list[dict]:
    if not bpb["is_fat32"]:
        raise ValueError("only FAT32 BPB is supported")
    results, visited = [], set()

    def walk(cluster: int, path: str, depth: int) -> None:
        if depth > max_depth or cluster in visited or cluster < 2:
            return
        visited.add(cluster)
        for off in cluster_chain(data, bpb, cluster):
            base = _cluster_offset(bpb, off)
            lfn, lfn_checksum = "", None
            for i in range(bpb["cluster_size"] // 32):
                entry = data[base + i * 32:base + (i + 1) * 32]
                if len(entry) < 32:
                    break
                first = entry[0]
                if first == 0x00:
                    break
                attr = entry[11]
                if first == 0xE5:
                    lfn, lfn_checksum = "", None
                    if attr & 0x0F != 0x0F:
                        results.append(_entry_to_dict(entry, path, True))
                    continue
                if attr & 0x0F == 0x0F:
                    lfn = _lfn_part(entry) + lfn
                    lfn_checksum = entry[13]
                    continue
                valid_lfn = lfn if (lfn and lfn_checksum == _short_checksum(entry[:11])) else ""
                item = _entry_to_dict(entry, path, False, valid_lfn)
                results.append(item)
                if attr & 0x10 and item["first_cluster"] >= 2:
                    walk(item["first_cluster"], item["path"], depth + 1)
                lfn, lfn_checksum = "", None

    walk(bpb["root_cluster"], "", 0)
    return results


def analyze(image: str, offset: int = 0, out_json: str | None = None) -> dict:
    with open(image, "rb") as fh:
        data = fh.read()
    bpb = parse_bpb(data, offset)
    entries = list_entries(data, bpb) if bpb["is_fat32"] else []
    result = {"image": image, "offset": offset, "bpb": bpb, "entries": entries,
              "deleted_count": sum(1 for e in entries if e["deleted"])}
    if out_json:
        write_json(out_json, result)
    return result
