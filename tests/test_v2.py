"""Run these scenarios on SQLite or, optionally, an isolated PostgreSQL test database."""

import csv
import io
import os
import tempfile
import unittest
import uuid
from collections import Counter
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

from app import create_app
from investigator.analysis import DEFAULTS, analyze
from investigator.evaluate import evaluate, metrics
from investigator.insights import locations
from investigator.overview import timeline
from investigator.parsing import parse_files
from investigator.storage import db, file_hash


def line(n, host="ledger-lab", account="sam", success=False):
    verb = "Accepted" if success else "Failed"
    return f"2026-11-07T11:{n:02d}:00Z {host} sshd[101]: {verb} password for {account} from 192.0.2.7\n"


FAILURES = "".join(line(i) for i in range(5))
DATA = (FAILURES + line(5, success=True)).encode()


class AnalysisTests(unittest.TestCase):
    def test_same_account_ip_host(self):
        content = (
            FAILURES
            + line(5, "archive", success=True)
            + line(6, account="kim", success=True)
            + line(7, "LEDGER-LAB", success=True)
            + line(8, success=True)
        )
        rows = parse_files([("ssh.log", content.encode())])
        analyze(rows)
        self.assertEqual([r["risk_score"] for r in rows[5:]], [10, 10, 80, 10])
        self.assertEqual(rows[0]["source"], "ledger-lab")
        self.assertEqual(rows[7]["reasons"][0]["records"], [1, 2, 3, 4, 5])
        self.assertEqual(rows[7]["reasons"][0]["technique"], "T1078")

    def test_different_files_and_time_window(self):
        for minute, expected in [(13, True), (14, False)]:
            rows = parse_files(
                [("a.log", FAILURES.encode()), ("b.log", line(minute, success=True).encode())]
            )
            analyze(rows, {**DEFAULTS, "failures": 2})
            self.assertEqual(bool(rows[-1]["anomaly"]), expected)

    def test_buckets(self):
        times = [
            (datetime(2026, 10, 1, 10, 0, i), dict(severity="Critical", ml_flag=1)) for i in (0, 2)
        ]
        self.assertEqual([b["events"] for b in timeline(times)], [1, 0, 1])
        self.assertEqual(sum(b["critical"] for b in timeline(times)), 2)
        self.assertEqual(timeline([]), [])

    def test_metrics(self):
        self.assertEqual(
            metrics([1, 1, 0, 0], [1, 0, 0, 1]),
            dict(
                tp=1, fp=1, tn=1, fn=1, precision=0.5, recall=0.5, f1=0.5, false_positive_rate=0.5
            ),
        )
        self.assertIsNone(metrics([0], [0])["recall"])
        result = evaluate()
        self.assertEqual(result["events"], 291)
        for method in ("rules", "model", "combined"):
            score = result[method]
            self.assertEqual(score["tp"] + score["fn"], 37)
            self.assertEqual(score["fp"] + score["tn"], 254)
        self.assertEqual(result["rules"]["tp"], 16)

    @patch("investigator.insights.maxminddb.open_database")
    def test_local_map(self, open_db):
        reader = open_db.return_value
        reader.get.return_value = {
            "location": {"latitude": 1.25, "longitude": 3.5},
            "city": {"names": {"en": "Sample city"}},
        }
        ips = Counter(["192.0.2.1", "8.8.8.8"])
        rows, warning = locations(ips, False, "test.mmdb")
        self.assertEqual(warning, "")
        self.assertEqual(rows[0]["label"], "Private or reserved")
        self.assertEqual(rows[1]["label"], "Sample city")
        reader.get.assert_called_once_with("8.8.8.8")
        reader.close.assert_called_once()
        self.assertEqual(locations(ips, False, None)[0][1]["label"], "Unknown")


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        url = os.environ.get("LOGLENS_TEST_POSTGRES")
        if url:
            import psycopg

            # Each test receives its own empty schema in a disposable test database.
            schema = "test_" + uuid.uuid4().hex
            with psycopg.connect(url) as pg:
                pg.execute(
                    psycopg.sql.SQL("CREATE SCHEMA {}").format(psycopg.sql.Identifier(schema))
                )
            url += ("&" if "?" in url else "?") + "options=-csearch_path%3D" + schema
        self.app = create_app(
            dict(
                TESTING=True,
                DATABASE=url or str(Path(folder.name) / "case.db"),
                OLLAMA_MODEL=None,
                GEO_DB=None,
            )
        )
        self.client = self.app.test_client()
        self.client.get("/")
        with self.client.session_transaction() as session:
            self.token = session["csrf"]

    def send(self, route, **fields):
        return self.client.post(route, data=dict(csrf=self.token, **fields))

    def load(self, data=DATA):
        response = self.send("/", logfile=(io.BytesIO(data), "auth.log"))
        self.assertEqual(response.status_code, 303)
        return int(response.location.split("case=")[1])

    def events(self, cid, **filters):
        return self.client.get(
            "/export", query_string=dict(case=cid, format="json", **filters)
        ).get_json()

    def test_sample_and_views(self):
        self.assertEqual(self.send("/sample").status_code, 303)
        for view in [
            "overview",
            "explorer",
            "timeline",
            "alerts",
            "assistant",
            "locations",
            "reports",
        ]:
            with self.subTest(view=view):
                self.assertEqual(self.client.get("/dashboard?case=1&view=" + view).status_code, 200)
        self.assertEqual(len(self.events(1)), 230)
        rows = self.events(1, detection="Login after failures")
        event = rows[0]
        self.assertIn("score", event["model_info"])
        panel = self.client.get(f"/dashboard?case=1&event={event['id']}").data
        self.assertIn(b"Linked failures", panel)
        self.assertIn(b"T1078", panel)
        self.assertEqual(
            self.client.get("/dashboard?view=assistant&topic=signins").status_code, 200
        )

    def test_report_and_review_history(self):
        cid = self.load()
        action = f"/investigations/{cid}/review"
        case = dict(state="Investigating", notes="Check shift schedule", revision=0)
        self.assertEqual(self.send(action, **case).status_code, 303)
        self.assertEqual(self.send(action, **case).status_code, 409)
        eid = self.events(cid)[0]["id"]
        event = dict(event_id=eid, revision=0, state="False positive", notes="Confirmed by team")
        self.assertEqual(self.send(action, **event).status_code, 303)
        self.assertEqual(self.send(action, **event).status_code, 409)
        self.assertEqual(len(self.events(cid, review="False positive")), 1)
        self.assertIn(b"Confirmed by team", self.client.get("/dashboard?view=reports").data)
        pdf = self.client.get(f"/export?format=pdf&case={cid}&severity=Low")
        self.assertTrue(pdf.data.startswith(b"%PDF-"))
        self.assertEqual(pdf.mimetype, "application/pdf")
        try:
            from pypdf import PdfReader
        except ImportError:
            self.skipTest("PDF text checks require requirements-dev.txt")
        text = " ".join(p.extract_text() for p in PdfReader(io.BytesIO(pdf.data)).pages)
        for expected in (
            "Check shift schedule",
            "Confirmed by team",
            "T1078",
            file_hash(DATA)[:32],
        ):
            self.assertIn(expected, text)

    def test_review_keeps_filtered_view(self):
        from urllib.parse import parse_qs, urlsplit

        cid = self.load()
        url = f"/investigations/{cid}/review?severity=Critical&q=sam&page=1"
        saved = self.send(
            url,
            event_id=self.events(cid)[0]["id"],
            state="Investigating",
            revision=0,
            view="explorer",
        )
        self.assertEqual(saved.status_code, 303)
        params = parse_qs(urlsplit(saved.location).query)
        self.assertEqual(params["severity"], ["Critical"])
        self.assertEqual(params["q"], ["sam"])
        self.assertEqual(self.client.get(saved.location).status_code, 200)

    def test_filters_and_csv(self):
        cid = self.load()
        self.assertEqual(len(self.events(cid, q="LEDGER", user="sam", source="ledger-lab")), 6)
        self.assertEqual(
            len(self.events(cid, start="2026-11-07 11:01:00", end="2026-11-07 11:02:00")), 1
        )
        self.assertEqual(len(self.events(cid, detection="Failed login")), 5)
        rows = list(
            csv.DictReader(
                io.StringIO(
                    self.client.get(f"/export?case={cid}&alerts=1").data.decode("utf-8-sig")
                )
            )
        )
        self.assertEqual([r["user"] for r in rows], ["sam", "sam"])
        self.assertEqual(rows[0]["source"], "ledger-lab")

    def test_evidence_and_isolation(self):
        cid = self.load()
        self.assertEqual(self.load(), cid)
        second = self.load(b"unrelated")
        eid = self.events(cid)[0]["id"]
        self.assertEqual(self.client.get(f"/dashboard?case={second}&event={eid}").status_code, 404)
        self.assertEqual(
            self.send(
                f"/investigations/{second}/review", state="Resolved", revision=0, event_id=eid
            ).status_code,
            409,
        )
        for content in (DATA, DATA + b"\n"):
            self.assertEqual(
                self.send(
                    f"/investigations/{cid}/verify", evidence=(io.BytesIO(content), "renamed.txt")
                ).status_code,
                303,
            )
        with self.app.app_context():
            logs = (
                db()
                .execute(
                    "SELECT detail FROM audit WHERE case_id=? AND action='File verification' ORDER BY id",
                    (cid,),
                )
                .fetchall()
            )
            self.assertEqual(
                [r[0] for r in logs],
                ["Exact match for auth.log", "No matching file in this investigation."],
            )
        self.assertEqual(
            self.send(f"/investigations/{cid}/delete", confirm=str(cid)).status_code, 303
        )
        with self.app.app_context():
            for table in ("logs", "evidence", "audit"):
                self.assertFalse(
                    db().execute(f"SELECT 1 FROM {table} WHERE case_id=?", (cid,)).fetchone()
                )
        self.assertEqual(len(self.events(second)), 1)

    def test_policy_snapshot(self):
        cid = self.load()
        self.assertEqual(self.send("/rules", **{**DEFAULTS, "minutes": 0}).status_code, 400)
        self.assertEqual(self.send("/rules", **{**DEFAULTS, "failures": 6}).status_code, 303)
        new = self.load()
        self.assertNotEqual(new, cid)
        self.assertEqual(len(self.events(cid, alerts=1)), 2)
        self.assertEqual(self.events(new, alerts=1), [])
        self.assertIn(b"Recent settings changes", self.client.get("/rules").data)
        with self.app.app_context():
            self.assertEqual(
                db().execute("SELECT action FROM audit WHERE case_id IS NULL").fetchone()[0],
                "Settings changed",
            )

    @patch("investigator.insights.http.client.HTTPConnection")
    def test_opt_in_local_summary(self, http):
        self.load()
        self.assertEqual(self.send("/draft?case=1").status_code, 400)
        http.assert_not_called()
        self.app.config["OLLAMA_MODEL"] = "demo"
        conn = http.return_value
        response = conn.getresponse.return_value
        response.status = 200
        response.read.return_value = b'{"response":"Two alerts."}'
        self.assertEqual(self.send("/draft?case=1").get_json()["text"], "Two alerts.")
        http.assert_called_once_with("127.0.0.1", 11434, timeout=18)
        body = conn.request.call_args.kwargs["body"]
        for private in ("sam", "ledger-lab", "192.0.2.7", "auth.log", "sshd"):
            self.assertNotIn(private, body)
        response.status = 503
        self.assertEqual(self.send("/draft?case=1").status_code, 503)
        conn.close.assert_called()
