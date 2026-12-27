"""Small helpers shared by the analysis modules."""
from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone


def write_json(path: str, obj) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(obj, fh, indent=2, ensure_ascii=False)
        fh.write("\n")


def filetime_to_iso(value: int) -> str | None:
    if not value:
        return None
    try:
        dt = datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=value // 10)
        return dt.isoformat(timespec="seconds")
    except (OverflowError, ValueError):
        return None


def fat_datetime_to_iso(date: int, time_: int) -> str | None:
    if not date:
        return None
    try:
        year = 1980 + ((date >> 9) & 0x7F)
        month = (date >> 5) & 0x0F
        day = date & 0x1F
        hour = (time_ >> 11) & 0x1F
        minute = (time_ >> 5) & 0x3F
        second = (time_ & 0x1F) * 2
        if not (1 <= month <= 12 and 1 <= day <= 31):
            return None
        return datetime(year, month, day, hour, minute, second).isoformat(timespec="seconds")
    except ValueError:
        return None
