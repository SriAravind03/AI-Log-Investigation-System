"""All local analysis. Only fixed fields and numeric aggregates can enter Ollama."""

import http.client
import ipaddress
import json

import maxminddb

from .storage import db, unpack

DEMO_POINTS = [
    ("Toronto", 43.65, -79.38),
    ("London", 51.5, -0.12),
    ("Chennai", 13.08, 80.27),
    ("Singapore", 1.35, 103.82),
    ("Sydney", -33.86, 151.2),
    ("São Paulo", -23.55, -46.63),
    ("Tokyo", 35.68, 139.69),
    ("Nairobi", -1.29, 36.82),
    ("Seattle", 47.6, -122.33),
    ("Paris", 48.86, 2.35),
    ("Lagos", 6.45, 3.39),
    ("Jakarta", -6.2, 106.85),
]


def locations(ips, sample, path):
    rows = []
    reader = None
    warning = ""
    if path and not sample:
        try:
            reader = maxminddb.open_database(path)
        except (ValueError, OSError, maxminddb.InvalidDatabaseError):
            warning = "The configured offline IP database could not be opened."
    try:
        for i, (ip, total) in enumerate(ips.most_common()):
            label, lat, lon = "Unknown", None, None
            try:
                if sample:
                    label, lat, lon = DEMO_POINTS[i % len(DEMO_POINTS)]
                elif not ipaddress.ip_address(ip).is_global:
                    label = "Private or reserved"
                elif reader:
                    result = reader.get(ip) or {}
                    pos = result.get("location", {})
                    lat, lon = pos.get("latitude"), pos.get("longitude")
                    label = next(
                        (
                            result.get(key, {}).get("names", {}).get("en")
                            for key in ("city", "country")
                            if result.get(key, {}).get("names", {}).get("en")
                        ),
                        label,
                    )
            except (OSError, ValueError, maxminddb.InvalidDatabaseError):
                label = "Unknown"
            rows.append(dict(ip=ip, count=total, label=label, lat=lat, lon=lon))
    finally:
        if reader:
            reader.close()
    return rows, warning


QUESTIONS = {
    "priority": "What should I review first?",
    "signins": "Which sign-ins followed failures?",
    "model": "Why did the model flag these events?",
    "evidence": "What evidence is missing?",
}


def brief(case, stats, topic):
    cid = case["id"]
    clause = {
        "priority": "severity IN ('High','Critical') AND review IN ('Open','Investigating')",
        "signins": """reasons LIKE '%"Login after failures"%'""",
        "model": "ml_flag=1",
        "evidence": "(source='' OR timestamp='' OR ip='')",
    }[topic]
    results = [
        unpack(r)
        for r in db().execute(
            f"SELECT * FROM logs WHERE case_id=? AND ({clause}) ORDER BY risk_score DESC,timestamp DESC,id DESC LIMIT 5",
            (cid,),
        )
    ]
    sentences = {
        "priority": f"{stats['reviews']['Open']} open and {stats['reviews']['Investigating']} in progress. Start with the highest-scoring pending alert. Check the original evidence before assigning a verdict.",
        "signins": f"{stats['detections'].get('Login after failures', 0)} sign-ins matched the rule. Compare the preceding records with the account owner’s expected activity. A match alone cannot establish misuse.",
        "model": f"{stats['outliers']} of {stats['total']} events were unusual within this import. Compare the model score with the cutoff and inspect the account frequency, IP frequency, hour and login result. These are model inputs, not a causal explanation.",
        "evidence": f"{stats['total'] - stats['dated']} records lack a timestamp. Below are records missing a timestamp, host or IP. Check the source files and corroborate with endpoint records before drawing conclusions.",
    }
    return sentences[topic], results


def draft(model, stats):
    # No raw log text, identifiers, comments, paths, or user-provided prompt.
    facts = {k: stats[k] for k in ("total", "alerts", "critical", "outliers", "dated")}
    facts["pending"] = stats["reviews"]["Open"] + stats["reviews"]["Investigating"]
    payload = {
        "model": model,
        "stream": False,
        "options": {"temperature": 0, "num_predict": 150},
        "prompt": "Write two concise sentences for an analyst summarizing these event counts. Mention only supplied facts. Alerts are unverified. Do not infer an attack or actor. "
        + json.dumps(facts),
    }
    conn = http.client.HTTPConnection("127.0.0.1", 11434, timeout=18)
    try:
        conn.request(
            "POST",
            "/api/generate",
            body=json.dumps(payload),
            headers={"Content-Type": "application/json"},
        )
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError("Model unavailable")
        answer = json.loads(response.read(65536))
        if (
            not isinstance(answer, dict)
            or not isinstance(answer.get("response"), str)
            or not answer["response"].strip()
        ):
            raise ValueError("Empty draft")
        return answer["response"][:1600]
    finally:
        conn.close()
