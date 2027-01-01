"""Build reproducible UTC time buckets and case-level charts."""

import json
from collections import Counter
from datetime import datetime, timedelta

from .analysis import SEVERITIES
from .storage import db


def timeline(times):
    if not times:
        return []
    start = min(t for t, _ in times)
    end = max(t for t, _ in times)
    span = (end - start).total_seconds()
    step = next(
        x
        for x in (
            1,
            5,
            10,
            30,
            60,
            120,
            300,
            600,
            900,
            1800,
            3600,
            10800,
            21600,
            43200,
            86400,
            604800,
            2592000,
            31536000,
            315360000,
            3153600000,
            31536000000,
        )
        if span / x < 41
    )
    start = start.replace(microsecond=0)
    if step >= 60:
        start = start.replace(second=0)
    if step >= 3600:
        start = start.replace(minute=0)
    if step >= 86400:
        start = start.replace(hour=0)
    buckets = []
    fmt = (
        "%H:%M:%S"
        if step < 60
        else "%H:%M"
        if start.date() == end.date()
        else "%d %b %H:%M"
        if step < 86400
        else "%d %b %Y"
    )
    dt = start
    while dt <= end:
        try:
            nxt = dt + timedelta(seconds=step)
        except OverflowError:
            nxt = None
        buckets.append(
            dict(
                start=str(dt),
                end=str(nxt) if nxt else "",
                label=dt.strftime(fmt),
                events=0,
                alerts=0,
                critical=0,
                outliers=0,
            )
        )
        if not nxt:
            break
        dt = nxt
    for at, ev in times:
        b = buckets[int((at - start).total_seconds() // step)]
        b["events"] += 1
        b["alerts"] += ev["severity"] in ("High", "Critical")
        b["critical"] += ev["severity"] == "Critical"
        b["outliers"] += ev["ml_flag"] or 0
    return buckets


def overview(case_id):
    rows = db().execute(
        """SELECT severity,timestamp,filename,attack_type,reasons,ml_flag,review,ip,source
                         FROM logs WHERE case_id=?""",
        (case_id,),
    )
    times = []
    counts = Counter()
    reviews = Counter()
    files = set()
    detections = Counter()
    ips = Counter()
    hosts = set()
    outliers = 0
    for row in rows:
        if row["filename"]:
            files.add(row["filename"])
        if row["source"]:
            hosts.add(row["source"])
        if row["ip"]:
            ips[row["ip"]] += 1
        reasons = json.loads(row["reasons"] or "[]")
        for reason in reasons:
            detections[reason["name"]] += 1
        if not reasons and row["attack_type"]:
            detections[row["attack_type"]] += 1
        counts[row["severity"]] += 1
        if row["severity"] in ("High", "Critical"):
            reviews[row["review"]] += 1
        outliers += row["ml_flag"] or 0
        try:
            dt = datetime.fromisoformat(row["timestamp"] or "")
        except ValueError:
            continue
        times.append((dt, row))
    total = sum(counts.values())
    segments = [
        (level, counts[level], round(100 * counts[level] / max(1, total), 1))
        for level in SEVERITIES
    ]
    return dict(
        total=total,
        alerts=sum(reviews.values()),
        critical=counts["Critical"],
        outliers=outliers,
        files=sorted(files),
        hosts=sorted(hosts),
        ips=ips,
        reviews=reviews,
        detections=dict(detections.most_common()),
        buckets=timeline(times),
        segments=segments,
        dated=len(times),
    )
