"""Merge timestamped records from different analysis outputs into one timeline."""
from __future__ import annotations

import csv
import json
import os
import re
from collections import Counter
from datetime import datetime, timedelta, timezone

from .util import write_json

TIME_ONLY = re.compile(r"^\d{2}:\d{2}:\d{2}$")
TIME_FIELDS = ("created", "modified", "mft_changed", "accessed", "time", "time_utc")


def _parse_ts(raw: str) -> tuple[datetime | None, bool]:
    """Return (datetime, time_only). Aware offsets are preserved until build()."""
    if not raw:
        return None, False
    text = str(raw).strip()
    if TIME_ONLY.match(text):
        return datetime.combine(datetime(1900, 1, 1).date(),
                                datetime.strptime(text, "%H:%M:%S").time()), True
    try:
        return datetime.strptime(text, "%d/%b/%Y:%H:%M:%S %z"), False
    except ValueError:
        pass
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")), False
    except ValueError:
        return None, False


def _to_utc(dt: datetime, time_only: bool, reference, naive_offset: float) -> datetime:
    if time_only:
        dt = datetime.combine(reference, dt.time())
    if dt.tzinfo is None:
        dt = dt + timedelta(seconds=naive_offset)
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def collect_events(result_files: list[str]) -> list[dict]:
    events = []
    for path in result_files:
        with open(path, encoding="utf-8") as fh:
            obj = json.load(fh)
        if isinstance(obj, dict):
            containers = [obj.get("records"), obj.get("events"), obj.get("entries"),
                          obj.get("carved"), obj.get("recovered")]
            items = next((x for x in containers if isinstance(x, list)), [])
        else:
            items = obj
        for item in items:
            if not isinstance(item, dict):
                continue
            stamps = {}
            nested = item.get("timestamps")
            if isinstance(nested, dict):
                for kind in TIME_FIELDS:
                    if nested.get(kind):
                        stamps[kind] = nested[kind]
            else:
                for kind in TIME_FIELDS:
                    if item.get(kind):
                        stamps[kind] = item[kind]
            if not stamps:
                continue
            summary = (item.get("detail") or item.get("raw") or item.get("path")
                       or item.get("label") or item.get("name") or item.get("type") or "event")
            if isinstance(nested, dict):
                attrs = item.get("attributes")
                if isinstance(attrs, list):
                    for attr in attrs:
                        fn = attr.get("file_name") if isinstance(attr, dict) else None
                        if fn and fn.get("name"):
                            summary = fn["name"]
                            break
            ref = (item.get("record_id") or item.get("id")
                   or (f"MFT-{item['record_number']}" if "record_number" in item else ""))
            for kind, ts in stamps.items():
                events.append({
                    "timestamp_raw": ts, "timestamp_kind": kind,
                    "source": os.path.basename(path), "summary": summary,
                    "reference_id": ref,
                })
    return events


def build(result_files: list[str], out_json: str | None = None, out_csv: str | None = None,
          skew_seconds: float = 0.0, reference_date: str | None = None,
          source_skew: dict | None = None, naive_offset: float = 0.0) -> dict:
    events = collect_events(result_files)
    parsed = [(e, *_parse_ts(e["timestamp_raw"])) for e in events]
    unparsed = sum(1 for _, dt, _ in parsed if dt is None)
    dated = [dt for _, dt, time_only in parsed if dt and not time_only]
    if reference_date:
        ref = datetime.strptime(reference_date, "%Y-%m-%d").date()
    elif dated:
        ref = Counter(_to_utc(dt, False, None, naive_offset).date() for dt in dated).most_common(1)[0][0]
    else:
        ref = datetime(1970, 1, 1).date()
    source_skew = source_skew or {}
    for e, dt, time_only in parsed:
        if dt is None:
            e["timestamp_utc"] = None
            continue
        skew = skew_seconds + source_skew.get(e["source"], 0.0)
        normalized = _to_utc(dt, time_only, ref, naive_offset) + timedelta(seconds=skew)
        e["timestamp_utc"] = normalized.isoformat(timespec="seconds")
    events.sort(key=lambda e: (e["timestamp_utc"] is None, e["timestamp_utc"] or ""))
    result = {"event_count": len(events), "unparsed_count": unparsed,
              "skew_applied_seconds": skew_seconds, "source_skew": source_skew,
              "naive_offset_seconds": naive_offset, "reference_date": ref.isoformat(),
              "events": events}
    if out_json:
        write_json(out_json, result)
    if out_csv:
        os.makedirs(os.path.dirname(os.path.abspath(out_csv)), exist_ok=True)
        with open(out_csv, "w", encoding="utf-8", newline="") as fh:
            writer = csv.writer(fh)
            writer.writerow(["timestamp_utc", "timestamp_kind", "source", "reference_id", "summary"])
            for e in events:
                writer.writerow([e["timestamp_utc"], e["timestamp_kind"],
                                 e["source"], e["reference_id"], e["summary"]])
    return result
