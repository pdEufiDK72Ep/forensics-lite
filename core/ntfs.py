"""NTFS $MFT FILE records, attributes, MACE timestamps, and data runs."""
from __future__ import annotations

import struct

from .util import filetime_to_iso, write_json


def parse_boot(data: bytes, offset: int = 0) -> dict:
    b = data[offset:offset + 512]
    if len(b) < 512 or b[3:11] != b"NTFS    ":
        raise ValueError("NTFS boot sector signature not found")
    bps = struct.unpack_from("<H", b, 11)[0]
    spc = b[13]
    mft_lcn = struct.unpack_from("<Q", b, 48)[0]
    cpr = struct.unpack_from("<b", b, 64)[0]
    cluster = bps * spc
    record_size = cluster * (cpr if cpr > 0 else 2 ** (-cpr))
    if not (512 <= record_size <= 1024 * 1024):
        raise ValueError("unsupported MFT record size")
    return {
        "bytes_per_sector": bps, "sectors_per_cluster": spc,
        "mft_lcn": mft_lcn, "mft_offset": offset + mft_lcn * cluster,
        "clusters_per_mft_record": cpr, "mft_record_size": record_size,
        "cluster_size": cluster,
    }


def apply_fixups(record: bytearray, bps: int = 512) -> bytearray:
    """Restore USA-protected bytes; positions are always 512-byte sector trailers."""
    usa_off, usa_count = struct.unpack_from("<HH", record, 4)
    if not usa_count or usa_off + usa_count * 2 > len(record):
        return record
    usn = struct.unpack_from("<H", record, usa_off)[0]
    for i in range(usa_count - 1):
        pos = (i + 1) * 512 - 2
        if pos + 2 <= len(record):
            struct.pack_into("<H", record, pos,
                             struct.unpack_from("<H", record, usa_off + (i + 1) * 2)[0])
            struct.pack_into("<H", record, usa_off + (i + 1) * 2, usn)
    return record


def parse_data_runs(buf: bytes, offset: int) -> list[dict]:
    runs, lcn, pos = [], 0, offset
    while pos < len(buf):
        head = buf[pos]
        pos += 1
        if head == 0:
            break
        len_size, off_size = head & 0x0F, (head >> 4) & 0x0F
        if not len_size or not off_size or pos + len_size + off_size > len(buf):
            break
        length = int.from_bytes(buf[pos:pos + len_size], "little", signed=False)
        pos += len_size
        delta = int.from_bytes(buf[pos:pos + off_size], "little", signed=True)
        pos += off_size
        lcn += delta
        runs.append({"lcn": lcn, "length_clusters": length})
    return runs


def parse_record(raw: bytes, record_no: int, bps: int) -> dict:
    if len(raw) < 48:
        return {"record_number": record_no, "valid": False}
    rec = apply_fixups(bytearray(raw[:len(raw)]), bps)
    if rec[:4] != b"FILE":
        return {"record_number": record_no, "valid": False}
    usa_off = struct.unpack_from("<H", rec, 4)[0]
    flags = struct.unpack_from("<H", rec, 22)[0]
    used_size, alloc_size = struct.unpack_from("<II", rec, 24)
    result = {
        "record_number": record_no, "valid": True,
        "in_use": bool(flags & 0x01), "is_directory": bool(flags & 0x02),
        "sequence": struct.unpack_from("<H", rec, 16)[0],
        "update_sequence_number": struct.unpack_from("<H", rec, usa_off)[0]
        if usa_off + 2 <= len(rec) else 0,
        "used_size": used_size, "allocated_size": alloc_size,
        "attributes": [], "timestamps": {}, "timestomp_indicators": [],
    }
    pos = struct.unpack_from("<H", rec, 20)[0]
    limit = min(len(rec), used_size)
    si_times = fn_times = None
    while pos + 16 <= limit:
        atype, alen = struct.unpack_from("<II", rec, pos)
        if alen < 16 or atype == 0xFFFFFFFF or pos + alen > limit:
            break
        nonres = rec[pos + 8]
        name_len, name_off = rec[pos + 9], struct.unpack_from("<H", rec, pos + 10)[0]
        attr = {"type": f"0x{atype:08x}", "non_resident": bool(nonres), "length": alen}
        if name_len and name_off + name_len * 2 <= alen:
            attr["name"] = rec[pos + name_off:pos + name_off + name_len * 2].decode(
                "utf-16-le", errors="replace")
        if not nonres:
            if pos + 24 > limit:
                break
            clen, coff = struct.unpack_from("<II", rec, pos + 16)
            content = bytes(rec[pos + coff:pos + min(coff + clen, alen)])
            attr["resident_size"] = clen
            if atype == 0x10 and len(content) >= 32:
                times = {
                    "created": filetime_to_iso(struct.unpack_from("<Q", content, 0)[0]),
                    "modified": filetime_to_iso(struct.unpack_from("<Q", content, 8)[0]),
                    "mft_changed": filetime_to_iso(struct.unpack_from("<Q", content, 16)[0]),
                    "accessed": filetime_to_iso(struct.unpack_from("<Q", content, 24)[0]),
                }
                attr["standard_information"] = times
                si_times = times
            elif atype == 0x30 and len(content) >= 66:
                times = {
                    "created": filetime_to_iso(struct.unpack_from("<Q", content, 8)[0]),
                    "modified": filetime_to_iso(struct.unpack_from("<Q", content, 16)[0]),
                    "mft_changed": filetime_to_iso(struct.unpack_from("<Q", content, 24)[0]),
                    "accessed": filetime_to_iso(struct.unpack_from("<Q", content, 32)[0]),
                }
                nlen, ns = content[64], content[65]
                attr["file_name"] = {
                    "name": content[66:66 + nlen * 2].decode("utf-16-le", errors="replace"),
                    "namespace": ns, "times": times,
                    "parent_reference": struct.unpack_from("<Q", content, 0)[0],
                    "allocated_size": struct.unpack_from("<Q", content, 40)[0],
                    "real_size": struct.unpack_from("<Q", content, 48)[0],
                }
                fn_times = times
            elif atype == 0x80:
                attr["data_resident"] = True
                attr["data_size"] = clen
                if clen <= 64:
                    attr["data_preview_hex"] = content[:64].hex()
        else:
            if pos + 56 > limit:
                break
            run_off = struct.unpack_from("<H", rec, pos + 32)[0]
            attr.update({
                "allocated_size": struct.unpack_from("<Q", rec, pos + 40)[0],
                "real_size": struct.unpack_from("<Q", rec, pos + 48)[0],
                "data_resident": False,
                "data_runs": parse_data_runs(bytes(rec), pos + run_off),
            })
        result["attributes"].append(attr)
        pos += alen
    result["timestamps"] = si_times or fn_times or {}
    if si_times and fn_times:
        for k in ("created", "modified"):
            if si_times.get(k) and fn_times.get(k) and si_times[k] != fn_times[k]:
                result["timestomp_indicators"].append(
                    f"$SI and $FN {k} differ: SI={si_times[k]} FN={fn_times[k]}")
    return result


def analyze(image: str, offset: int = 0, max_records: int = 256,
            out_json: str | None = None) -> dict:
    with open(image, "rb") as fh:
        boot = parse_boot(fh.read(offset + 512), offset)
    records = []
    with open(image, "rb") as fh:
        for i in range(max_records):
            pos = boot["mft_offset"] + i * boot["mft_record_size"]
            fh.seek(pos)
            raw = fh.read(boot["mft_record_size"])
            if len(raw) < 4:
                break
            rec = parse_record(raw, i, boot["bytes_per_sector"])
            if rec.get("valid"):
                records.append(rec)
    result = {"image": image, "boot": boot, "records": records,
              "allocated_records": sum(1 for r in records if r.get("in_use")),
              "deleted_records": sum(1 for r in records if not r.get("in_use"))}
    if out_json:
        write_json(out_json, result)
    return result
