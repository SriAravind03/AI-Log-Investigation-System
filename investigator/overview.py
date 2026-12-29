"""Build chart data for the whole investigation independent of table filters."""

import json
from collections import Counter
from datetime import datetime, timedelta

from .analysis import SEVERITIES
from .storage import db


def timeline(times):
    if not times:
        return [], [], 0
    start = min(t for t, _ in times)
    end = max(t for t, _ in times)
    duration = (end - start).total_seconds()
    count = 1 if duration == 0 else 36
    step = duration / count if duration else 1
    bins = [Counter() for _ in range(count)]
    for t, severity in times:
        bins[min(count - 1, int((t - start).total_seconds() / step))][severity] += 1
    peak = max(sum(group.values()) for group in bins)
    peak += peak % 2
    bars = []
    for i, group in enumerate(bins):
        y = 100
        blocks = []
        for name in reversed(SEVERITIES):
            height = 100 * group[name] / peak
            y -= height
            if height:
                blocks.append((name, y, height))
        label = (start + timedelta(seconds=i * step)).isoformat(sep=" ", timespec="seconds")
        bars.append((i * 10 if count > 1 else 176, blocks, label, sum(group.values())))
    fmt = "%d %b %H:%M" if start.date() != end.date() else "%H:%M:%S"
    labels = (
        [start.strftime(fmt), (start + (end - start) / 2).strftime(fmt), end.strftime(fmt)]
        if duration
        else [start.strftime(fmt)]
    )
    return bars, labels, peak


def overview(case_id):
    rows = db().execute(
        """SELECT severity, timestamp, filename, attack_type, reasons, ml_flag
                          FROM logs WHERE case_id=?""",
        (case_id,),
    )
    times = []
    counts = Counter()
    files = set()
    detections = set()
    outliers = 0
    for row in rows:
        if row["filename"]:
            files.add(row["filename"])
        if row["attack_type"]:
            detections.add(row["attack_type"])
        for reason in json.loads(row["reasons"]):
            detections.add(reason["name"])
        counts[row["severity"]] += 1
        outliers += row["ml_flag"] or 0
        try:
            dt = datetime.fromisoformat(row["timestamp"] or "")
        except ValueError:
            continue
        times.append((dt, row["severity"]))
    bars, labels, peak = timeline(times)
    total = sum(counts.values())
    segments = []
    offset = 0
    for name in SEVERITIES:
        percent = counts[name] * 100 / max(1, total)
        segments.append((name, counts[name], percent, offset))
        offset += percent
    return dict(
        total=total,
        alerts=counts["High"] + counts["Critical"],
        outliers=outliers,
        files=sorted(files),
        detections=sorted(detections),
        bars=bars,
        labels=labels,
        segments=segments,
        dated=len(times),
        peak=peak,
    )
