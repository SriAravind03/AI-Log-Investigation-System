"""Scoring for one investigation. Future events never contribute to login rules."""

import math
import re
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta

FAILURE = re.compile(
    r"\b(failed (?:password|publickey|login|logon)|(?:login|logon|authentication) (?:failed|failure)|invalid password|failed to log on)\b",
    re.I,
)
SUCCESS = re.compile(
    r"\b(accepted (?:password|publickey)|(?:login|logon|authentication) (?:successful|succeeded|success)|successful (?:login|logon)|successfully logged on)\b",
    re.I,
)
DEFAULTS = {"minutes": 10, "failures": 5, "high": 60, "outlier_weight": 20}
# Review context only. A rule match does not confirm a technique.
TECHNIQUES = {
    "Repeated failures": ("T1110", "Brute Force"),
    "Login after failures": ("T1078", "Valid Accounts"),
    "Privilege failure": ("T1548.003", "Sudo and Sudo Caching"),
}
MIN_MODEL_EVENTS = 10
SEVERITIES = ("Critical", "High", "Medium", "Low")


def severity(score, high=60):
    if score >= 80:
        return "Critical"
    if score >= high:
        return "High"
    return "Medium" if score >= 40 else "Low"


def authentication(row):
    if row["event_id"] in {"4624", "4625"}:
        return "fail" if row["event_id"] == "4625" else "success"
    text = row["event"]
    if FAILURE.search(text):
        return "fail"
    if SUCCESS.search(text):
        return "success"
    if re.search(r"\b(?:auth|authentication|log[io]n|sign[- ]?in)\b", text, re.I):
        if row["outcome"] in {"failure", "failed", "denied", "fail"}:
            return "fail"
        if row["outcome"] in {"success", "ok", "succeeded"}:
            return "success"
    return ""


def model_flags(rows):
    if len(rows) < MIN_MODEL_EVENTS:
        return [False] * len(rows), "Too few events"
    from sklearn.ensemble import IsolationForest

    ips = Counter(r["ip"] for r in rows if r["ip"])
    users = Counter(r["user"] for r in rows if r["user"])
    features = []
    for row in rows:
        hour = int(row["timestamp"][11:13]) if row["timestamp"] else None
        angle = (hour or 0) * math.tau / 24
        features.append(
            (
                math.sin(angle) if hour is not None else 0,
                math.cos(angle) if hour is not None else 0,
                math.log1p(ips[row["ip"]]),
                math.log1p(users[row["user"]]),
                int(row["auth"] == "fail"),
            )
        )
    if len(set(features)) < 2:
        return [False] * len(rows), "No feature variation"
    model = IsolationForest(random_state=42, n_jobs=1).fit(features)
    scores = model.score_samples(features)
    # Require a low score in absolute terms and a place in the bottom decile.
    # Strict inequality keeps tied groups from flooding the alert list.
    cutoff = min(-0.60, sorted(scores)[len(scores) // 10])
    for row, value in zip(rows, scores, strict=True):
        row["model_info"] = {
            "score": round(float(value), 6),
            "cutoff": round(float(cutoff), 6),
            "ip_count": ips[row["ip"]],
            "user_count": users[row["user"]],
            "hour_utc": row["timestamp"][11:13] if row["timestamp"] else None,
            "failed": row["auth"] == "fail",
        }
    return [bool(v < cutoff) for v in scores], "Scored"


def analyze(rows, policy=None):
    rules = {**DEFAULTS, **(policy or {})}
    minimum = rules["failures"]
    minutes = rules["minutes"]
    window = timedelta(minutes=minutes)
    for row in rows:
        row["auth"] = authentication(row)
        row["model_info"] = {}
    flags, status = model_flags(rows)
    by_ip = defaultdict(deque)
    by_account = defaultdict(deque)
    # Stable order breaks ties. Undated records have a separate, file-local history.
    for index in sorted(range(len(rows)), key=lambda i: rows[i]["timestamp"]):
        row = rows[index]
        ip = row["ip"]
        user = row["user"].casefold()
        reasons = []

        def add(name, points, detail, related=(), items=reasons):
            reason = dict(name=name, points=points, detail=detail)
            if name in TECHNIQUES:
                reason["technique"] = TECHNIQUES[name][0]
            if related:
                # Use a bounded list of import positions, never quadratic copies of history.
                from itertools import islice

                reason["records"] = list(reversed([r[1] for r in islice(reversed(related), 10)]))
            items.append(reason)

        if row["timestamp"]:
            now = datetime.fromisoformat(row["timestamp"])
            cutoff = now - window if now >= datetime.min + window else datetime.min
            key = ("", ip)
            scope = f"within {minutes} min"
        else:
            now = row["record_no"]
            cutoff = now - 20
            key = (row["filename"], ip)
            scope = "within 20 record positions in this file (no timestamp)"
        if row["auth"] and ip:
            host = row["source"].casefold().rstrip(".")
            # Unknown hosts never join a known destination. Retain the v1
            # behavior when neither event carries a host and state the limitation.
            key = (*key, host)
            scope += f" on {row['source'][:128]}" if host else " (destination unknown)"
            sources = by_ip[key]
            accounts = by_account[(key, user)]
            for queue in (sources, accounts):
                while queue and queue[0][0] < cutoff:
                    queue.popleft()
            if row["auth"] == "fail":
                sources.append((now, index + 1))
                if user:
                    accounts.append((now, index + 1))
                if len(sources) >= minimum:
                    add(
                        "Repeated failures",
                        60 if len(sources) >= minimum * 2 else 40,
                        f"{len(sources)} failed logins from this IP {scope}.",
                        sources,
                    )
            elif user and len(accounts) >= minimum:
                add(
                    "Login after failures",
                    70,
                    f"Successful login after {len(accounts)} failures for this account and IP {scope}. Verify the sign-in.",
                    accounts,
                )
                accounts.clear()

        if row["auth"] == "fail":
            add("Failed login", 10, "An authentication failure was recorded.")
        if row["file"].lower().endswith((".exe", ".apk", ".ps1", ".dll")):
            add(
                "Executable file",
                30,
                "An executable or script was referenced. Check its origin and expected use.",
            )
        if "sudo" in row["event"].lower() and re.search(
            r"\b(failed|failure|denied|not in the sudoers)\b", row["event"], re.I
        ):
            add("Privilege failure", 30, "A sudo operation failed or was denied.")
        if flags[index]:
            add(
                "Model outlier",
                rules["outlier_weight"],
                "Isolation Forest flagged this combination of hour, IP and account frequency, and login outcome.",
            )
        score = min(100, 10 + sum(item["points"] for item in reasons))
        main = max(reasons, key=lambda item: item["points"])["name"] if reasons else "Routine"
        row.update(
            position=index + 1,
            risk_score=score,
            severity=severity(score, rules["high"]),
            anomaly=int(score >= rules["high"]),
            attack_type=main,
            reasons=reasons,
            ml_flag=int(flags[index]),
        )
    return status
