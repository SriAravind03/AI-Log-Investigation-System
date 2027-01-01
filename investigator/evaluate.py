"""Repeatable, entirely synthetic event-level comparison. Run with python -m investigator.evaluate."""

import json
from datetime import UTC, datetime, timedelta

from .analysis import DEFAULTS, analyze
from .parsing import parse_files


def fixture():
    """Each label describes scenario intent and is kept separate from the log."""
    events, labels = [], []
    start = datetime(2026, 10, 1, 7, tzinfo=UTC)

    def add(minute, user, ip, host, message, *, concerning=False, file=""):
        events.append(
            dict(
                timestamp=(start + timedelta(minutes=minute)).isoformat(),
                user=user,
                ip=ip,
                host=host,
                message=message,
                file=file,
            )
        )
        labels.append(concerning)

    for i in range(240):
        add(
            i * 2,
            f"staff{i % 18}",
            f"192.0.2.{1 + i % 24}",
            f"web-{i % 3}",
            "Login failed" if i % 43 == 0 else "Session opened",
        )

    # All records in each simulated incident are labelled, including early failures.
    for i in range(4):
        for j in range(8):
            add(
                32 + 90 * i + j,
                f"test{i}",
                f"198.51.100.{i + 1}",
                "gateway",
                "Login failed" if j < 7 else "Login successful",
                concerning=True,
            )
    # Routine retries behind a shared gateway, followed by an unrelated success.
    for i in range(6):
        add(75 + i, "pat", "192.0.2.93", f"mail-{i % 2}", "Login failed")
    add(82, "sam", "192.0.2.93", "mail-0", "Login successful")
    # A legitimate user needed a password reset.
    for i in range(6):
        add(
            109 + i,
            "mira",
            "192.0.2.81",
            "staging",
            "Login failed" if i < 5 else "Login successful",
        )
    # Independently labelled, low-volume activity and routine maintenance.
    for i in range(3):
        add(411 + i, "temp", "203.0.113.26", "gateway", "Login failed", concerning=True)
    add(590, "guest", "203.0.113.66", "gateway", "sudo denied", concerning=True)
    add(580, "support", "192.0.2.155", "mail-1", "Maintenance", file="update.exe")
    add(
        630,
        "external",
        "203.0.113.19",
        "web-1",
        "File observed",
        file="unknown.ps1",
        concerning=True,
    )
    content = "\n".join(json.dumps(e) for e in events).encode()
    return parse_files([("evaluation.jsonl", content)]), labels


def metrics(labels, predictions):
    tp = fp = tn = fn = 0
    for truth, prediction in zip(labels, predictions, strict=True):
        if truth:
            tp += bool(prediction)
            fn += not prediction
        else:
            fp += bool(prediction)
            tn += not prediction

    def ratio(a, b):
        return round(a / b, 4) if b else None

    return dict(
        tp=tp,
        fp=fp,
        tn=tn,
        fn=fn,
        precision=ratio(tp, tp + fp),
        recall=ratio(tp, tp + fn),
        f1=ratio(2 * tp, 2 * tp + fp + fn),
        false_positive_rate=ratio(fp, fp + tn),
    )


def evaluate():
    rows, labels = fixture()
    analyze(rows)
    rules = []
    for row in rows:
        points = sum(r["points"] for r in row["reasons"] if r["name"] != "Model outlier")
        rules.append(10 + points >= DEFAULTS["high"])
    return dict(
        events=len(rows),
        positives=sum(labels),
        rules=metrics(labels, rules),
        model=metrics(labels, (r["ml_flag"] for r in rows)),
        combined=metrics(labels, (r["anomaly"] for r in rows)),
    )


if __name__ == "__main__":
    print(json.dumps(evaluate(), indent=2))
