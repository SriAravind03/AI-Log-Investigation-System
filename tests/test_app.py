import csv
import io
import sqlite3
import tempfile
import unittest
from pathlib import Path

from app import create_app
from investigator.storage import db


class ApplicationTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.config = {"TESTING": True, "DATABASE": str(Path(directory.name) / "data.db")}
        self.app = create_app(self.config)
        self.client = self.app.test_client()
        self.client.get("/")
        with self.client.session_transaction() as session:
            self.token = session["csrf"]

    def upload(self, *files):
        response = self.client.post(
            "/",
            data={
                "csrf": self.token,
                "logfile": [(io.BytesIO(blob), name) for name, blob in files],
            },
        )

        self.addCleanup(response.close)
        response.request.environ["wsgi.input"].close()
        return response

    def test_no_data(self):
        self.assertEqual(self.client.get("/dashboard").status_code, 302)
        self.assertEqual(self.client.get("/rules").status_code, 200)
        self.assertEqual(self.client.get("/export").status_code, 404)
        self.assertEqual(self.client.get("/dashboard?case=400").status_code, 404)

    def test_upload_is_atomic(self):
        response = self.upload(("valid.log", b"ok"), ("bad.json", b'{"event":'))
        self.assertEqual(response.status_code, 400)
        self.assertIn(b"Invalid JSON", response.data)
        with self.app.app_context():
            self.assertEqual(db().execute("SELECT COUNT(*) FROM investigations").fetchone()[0], 0)

    def test_limits(self):
        self.assertEqual(self.upload(("a.log", b"record\n" * 25001)).status_code, 400)
        self.assertEqual(self.upload(("a.log", b"x" * (10 * 1024 * 1024 + 1))).status_code, 413)
        self.assertEqual(self.upload(("a.log", b"a"), ("A.log", b"b")).status_code, 400)
        self.assertEqual(
            self.upload(*[(str(i) + ".log", b"data") for i in range(11)]).status_code, 400
        )

    def test_separation_and_deduplication(self):
        one = ("one.log", b"Login failed user=pat from 192.0.2.4\n" * 5)
        first = self.upload(one)
        self.assertEqual(first.status_code, 303)
        self.assertEqual(first.location, self.upload(one).location)
        second = self.upload(("second.log", b"Login successful user=pat from 192.0.2.4"))
        self.assertNotEqual(first.location, second.location)
        self.assertEqual(len(self.client.get("/export?case=1&format=json").json), 5)
        self.assertEqual(self.client.get("/export?case=2&format=json").json[0]["risk_score"], 10)
        self.assertEqual(self.client.get("/dashboard?case=1").status_code, 200)

    def test_escaping_and_exports(self):
        self.upload(
            ("subfolder/events.csv", b"User,Message\n=1+2,<b>test</b>\npat,open SETUP.EXE\n")
        )
        body = self.client.get("/dashboard").data
        self.assertIn(b"&lt;b&gt;test&lt;/b&gt;", body)
        self.assertNotIn(b"<b>test</b>", body)
        response = self.client.get("/export?q=test")
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        records = list(csv.DictReader(io.StringIO(response.data.decode("utf-8-sig"))))
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["user"], "'=1+2")
        self.assertEqual(records[0]["filename"], "events.csv")
        event = self.client.get("/export?q=test&format=json").json[0]
        self.assertEqual(event["user"], "=1+2")
        filtered = self.client.get("/export?format=json&severity=Medium&user=pat").json
        self.assertEqual(filtered[0]["reasons"][0]["name"], "Executable file")

    def test_filters_pagination_and_secondary_reasons(self):
        text = b"login failed user=pat from 192.0.2.4\n" * 40
        self.upload(("gateway.txt", text))
        self.assertIn(b"26", self.client.get("/dashboard?page=2").data)
        self.assertEqual(
            len(self.client.get("/export?format=json&detection=Failed+login").json), 40
        )
        self.assertEqual(len(self.client.get("/export?format=json&alerts=1").json), 36)
        self.assertEqual(self.client.get("/export?format=json&q=%25").json, [])

    def test_forms_and_deletion(self):
        self.assertEqual(self.client.post("/sample").status_code, 400)
        self.upload(("a.log", b"a"))
        self.upload(("b.log", b"b"))
        route = "/investigations/1/delete"
        self.assertEqual(self.client.get(route).status_code, 405)
        self.assertEqual(self.client.post(route, data={"csrf": self.token}).status_code, 400)
        self.assertEqual(
            self.client.post(route, data={"csrf": self.token, "confirm": "1"}).status_code, 303
        )
        with self.app.app_context():
            self.assertEqual([row[0] for row in db().execute("SELECT case_id FROM logs")], [2])

    def test_sample(self):
        response = self.client.post("/sample", data={"csrf": self.token}, follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"gateway.jsonl", response.data)
        records = self.client.get("/export?format=json").json
        self.assertEqual(len(records), 230)
        self.assertTrue(any(e["attack_type"] == "Login after failures" for e in records))

    def test_legacy_upgrade(self):
        self.config["DATABASE"] += ".legacy"
        conn = sqlite3.connect(self.config["DATABASE"])
        conn.execute("""CREATE TABLE logs(id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT,
            log_type TEXT,source TEXT,user TEXT,ip TEXT,process TEXT,file TEXT,event TEXT,raw TEXT,
            anomaly INTEGER,risk_score INTEGER,severity TEXT,attack_type TEXT)""")
        conn.execute("""INSERT INTO logs (event,raw,risk_score,severity,attack_type,anomaly)
            VALUES('Legacy event','Legacy event',70,'High','Brute Force',1)""")
        conn.commit()
        conn.close()
        create_app(self.config)
        migrated = create_app(self.config).test_client()
        self.assertIn(b"Previous imports", migrated.get("/").data)
        self.assertIn(b"Legacy event", migrated.get("/dashboard").data)
        rows = migrated.get("/export?format=json").json
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["id"], rows[0]["risk_score"], rows[0]["ml_flag"]), (1, 70, None))
