"""Generate a bounded executive brief from the selected investigation."""

import io
import json
import re
from pathlib import Path

from reportlab.lib.colors import HexColor
from reportlab.lib.pagesizes import A4
from reportlab.lib.utils import simpleSplit
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas

from .storage import db, evidence, now, unpack

_regular = "Helvetica"
for _path in (
    Path("C:/Windows/Fonts/arial.ttf"),
    Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"),
    Path("/System/Library/Fonts/Supplemental/Arial.ttf"),
):
    if _path.exists():
        pdfmetrics.registerFont(TTFont("Body", str(_path)))
        _regular = "Body"
        break

INK = "#18213C"
MUTED = "#505B70"
ACCENT = "#5044C8"


def generate(case, stats):
    buffer = io.BytesIO()
    pdf = canvas.Canvas(buffer, pagesize=A4)
    pdf.setTitle(f"LogLens / Investigation {case['id']}")
    pdf.setAuthor("LogLens")
    width, height = A4
    stamp = now()
    y = 0

    def line(x, at, text, font="Helvetica-Bold", size=10, color=INK):
        pdf.setFillColor(HexColor(color))
        pdf.setFont(font, size)
        pdf.drawString(x, at, text)

    def page():
        nonlocal y
        if y:
            pdf.showPage()
        line(42, height - 46, "LOGLENS    /    INVESTIGATION REPORT", color=ACCENT)
        line(401, height - 46, f"CASE  {case['id']:04}     /     {case['status'].upper()}", size=9)
        pdf.setStrokeColor(HexColor("#D9DDEF"))
        pdf.line(42, height - 58, width - 42, height - 58)
        line(
            42,
            32,
            stamp + " UTC     /     " + ("SYNTHETIC SAMPLE" if case["sample"] else "CASE DATA"),
            size=8,
            color=MUTED,
        )
        line(width - 89, 32, f"Page {pdf.getPageNumber()}", size=8, color=MUTED)
        y = height - 83

    def room(need):
        if y < need + 48:
            page()

    def block(text, size=10, font=_regular, color=INK, gap=6):
        nonlocal y
        text = re.sub(r"[\x00-\x08\x0b-\x1f]", " ", str(text))
        # Bound unbroken strings (e.g. file names and indicators) before wrapping.
        text = re.sub(r"(\S{42})(?=\S)", r"\1 ", text)
        lines = simpleSplit(text, font, size, width - 84)
        for part in lines:
            room(size + 5)
            line(42, y, part, font, size, color)
            y -= size + 4
        y -= gap

    def title(text):
        nonlocal y
        room(63)
        y -= 6
        block(text, 14, "Helvetica-Bold", ACCENT)

    page()
    block("Investigation summary", 23, "Helvetica-Bold")
    block(case["title"], 11)
    block(
        f"{stats['total']:,} events    /    {stats['alerts']:,} alerts    /    {stats['critical']:,} critical    /    {stats['outliers']:,} model outliers",
        11,
        "Helvetica-Bold",
    )
    block(
        f"{stats['dated']:,} dated events. {len(stats['ips'])} distinct source IPs. Alert decisions include "
        + ", ".join(f"{n} {label.lower()}" for label, n in stats["reviews"].items())
        + "."
        if stats["alerts"]
        else "No high or critical events."
    )
    block(
        "Automated findings require analyst verification. Times use UTC. This brief summarizes the whole case. Use the full JSON export for all event records.",
        9,
        color=MUTED,
    )
    matches = stats["detections"].get("Login after failures", 0)
    if matches:
        title("Sign-ins after failures")
        block(
            f"{matches} matched. Verify the account activity against the linked records. Up to four highest-scoring matches appear below.",
            9,
            color=MUTED,
        )
        for match in db().execute(
            """SELECT id,timestamp,"user",source,ip,review FROM logs
            WHERE case_id=? AND attack_type='Login after failures'
            ORDER BY risk_score DESC,timestamp DESC,id DESC LIMIT 4""",
            (case["id"],),
        ):
            block(
                f"#{match['id']}   /   {match['timestamp'] or 'Undated'}   /   {(match['user'] or 'Unknown')[:48]} on {(match['source'] or 'unknown host')[:48]}   /   {match['ip']}   /   {match['review']}",
                9,
                gap=3,
            )
    title("Analyst conclusion")
    block(case["notes"] or "No conclusion recorded.")
    title("Alert timeline")
    rows = (
        db()
        .execute(
            """SELECT * FROM logs WHERE case_id=? AND severity IN ('Critical','High')
        ORDER BY timestamp='',timestamp,id LIMIT 12""",
            (case["id"],),
        )
        .fetchall()
    )
    block(
        f"First {len(rows)} of {stats['alerts']} alerts in chronological order. Records without time appear last.",
        9,
        color=MUTED,
    )
    for row in rows:
        ev = unpack(row)
        room(80)
        block(
            f"#{ev['id']}   /   {ev['timestamp'] or 'Undated'}   /   {ev['severity']} {ev['risk_score']}/100   /   {ev['review']}",
            10,
            "Helvetica-Bold",
            gap=3,
        )
        block(
            f"{ev['filename'] or 'Legacy import'} · Record {ev['record_no'] or '-'} · {(ev['source'] or 'Unknown host')[:90]} · {(ev['user'] or 'Unknown account')[:90]} · {ev['ip'] or 'Unknown IP'}",
            9,
            gap=2,
        )
        for reason in ev["reasons"]:
            block(
                (reason.get("technique", "") + " " + reason["detail"]).strip(),
                9,
                color=MUTED,
                gap=2,
            )
        if ev["comment"]:
            block("Analyst review · " + ev["comment"], 9)
    title("Evidence and analysis settings")
    for file in evidence(case["id"]):
        room(64)
        block(f"{file['filename']} ({file['size']:,} bytes)", 10, gap=2)
        block("SHA-256   " + file["sha256"][:32] + " " + file["sha256"][32:], 9, "Courier", MUTED)
    policy = json.loads(case["policy"])
    if policy:
        block(
            f"LogLens 2.0. Threshold of {policy['failures']} failures in {policy['minutes']} minutes. High starts at {policy['high']}. Outlier weight {policy['outlier_weight']}. Model status is {case['model']}.",
            9,
        )
    else:
        block("Legacy import. File hashes and original settings unavailable.")
    pdf.save()
    return buffer.getvalue()
