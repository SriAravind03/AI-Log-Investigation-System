import unittest
from unittest.mock import patch

from investigator.analysis import analyze, severity
from investigator.parsing import InvalidLog, parse_files, windows_event


def parsed(text, name="input.log"):
    return parse_files([(name, text.encode())])


def score(text):
    rows = parsed(text)
    analyze(rows)
    return rows


def login(minute, success=False, user="sam", ip="192.0.2.4"):
    verb = "Accepted" if success else "Failed"
    return f"2026-07-01 07:{minute:02}:00 sshd {verb} password for {user} from {ip}\n"


class ParsingTests(unittest.TestCase):
    def test_syslog(self):
        row = parsed(
            "Jan  4 03:02:01 mail01 sshd[41]: Failed password for invalid user sam from 192.0.2.1"
        )[0]
        self.assertEqual((row["source"], row["user"], row["process"]), ("mail01", "sam", "sshd"))
        self.assertTrue(row["timestamp"].endswith("-01-04 03:02:01"))

    def test_json_aliases_and_utc(self):
        row = parsed(
            '[{"@timestamp":"2026-03-04T23:45:01-02:00","src_ip":"::ffff:192.0.2.1","username":"kai","message":"hello"}]',
            "a.json",
        )[0]
        self.assertEqual(row["timestamp"], "2026-03-05 01:45:01")
        self.assertEqual((row["ip"], row["user"], row["event"]), ("192.0.2.1", "kai", "hello"))

    def test_csv(self):
        row = parsed('User,Address,IP,Message\nsam,local,2001:db8::10,"hello, world"', "a.CSV")[0]
        self.assertEqual(
            (row["user"], row["ip"], row["event"]), ("sam", "2001:db8::10", "hello, world")
        )

    def test_json_lines(self):
        self.assertEqual(len(parsed('{"event":"one"}\n{"event":"two"}', "a.ndjson")), 2)

    def test_mobile_and_utf16(self):
        row = parse_files([("a.txt", "Android event user=kai 2001:db8::1".encode("utf-16"))])[0]
        self.assertEqual((row["log_type"], row["ip"]), ("mobile", "2001:db8::1"))

    def test_invalid(self):
        for name, data in [
            ("a.log", b""),
            ("a.exe", b"text"),
            ("a.csv", b"a,b\n1"),
            ("a.json", b"[1]"),
            ("a.jsonl", b"{}\nincomplete"),
            ("a.txt", b"\x00\x02"),
            ("a.evtx", b"not a log"),
            ("a.txt", b"x" * 65537),
            ("a.json", b'{"x":"\\udfff"}'),
        ]:
            with self.subTest(name=name), self.assertRaises(InvalidLog):
                parse_files([(name, data)])

    def test_windows(self):
        xml = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
        <System><EventID>4625</EventID><TimeCreated SystemTime="2026-03-04T12:13:00.1234567Z"/>
        <Computer>desktop</Computer></System><EventData>
        <Data Name="TargetUserName">pat</Data><Data Name="IpAddress">192.0.2.7</Data>
        </EventData></Event>"""
        rows = [windows_event(xml)] * 5 + [windows_event(xml.replace("4625", "4624"))]
        rows = [dict(r) for r in rows]
        analyze(rows)
        self.assertEqual(
            (rows[0]["source"], rows[0]["user"], rows[0]["ip"]), ("desktop", "pat", "192.0.2.7")
        )
        self.assertEqual(rows[5]["severity"], "Critical")


class ScoringTests(unittest.TestCase):
    def test_small_import_and_boundaries(self):
        rows = score(login(0) * 5 + login(10, True))
        self.assertEqual([r["risk_score"] for r in rows], [20, 20, 20, 20, 60, 80])
        self.assertEqual(rows[-1]["ml_flag"], 0)
        self.assertEqual(
            [severity(n) for n in [39, 40, 60, 80]], ["Low", "Medium", "High", "Critical"]
        )

    def test_chronological_and_user_scope(self):
        for success in [
            login(0, True),
            login(12, True),
            login(2, True, "other"),
            login(2, True, ip="192.0.2.5"),
        ]:
            self.assertEqual(score(login(1) * 5 + success)[-1]["risk_score"], 10)
        self.assertEqual(score(login(2, True) + login(1) * 5)[0]["risk_score"], 80)

    def test_login_clears_matched_failures(self):
        self.assertEqual(score(login(0) * 5 + login(1, True) * 2)[-1]["risk_score"], 10)

    def test_do_not_group_missing_ips(self):
        self.assertEqual(score("login failed user=sam 999.1.2.3\n" * 5)[-1]["risk_score"], 20)

    def test_undated_files_are_separate(self):
        rows = parse_files(
            [
                ("a.log", b"login failed user=sam 192.0.2.7\n" * 5),
                ("b.log", b"login successful user=sam 192.0.2.7"),
            ]
        )
        analyze(rows)
        self.assertEqual([r["risk_score"] for r in rows[-2:]], [60, 10])

    def test_related_files_with_timestamps(self):
        rows = parse_files([("a.txt", login(2, True).encode()), ("b.log", (login(1) * 5).encode())])
        analyze(rows)
        self.assertEqual(rows[0]["risk_score"], 80)

    def test_multiple_indicators_and_score_cap(self):
        rows = score(login(0) * 5 + login(1, True).strip() + " file=TEST.PS1")
        self.assertEqual(rows[-1]["risk_score"], 100)
        self.assertEqual(len(rows[-1]["reasons"]), 2)
        self.assertEqual(score("sudo request denied")[0]["risk_score"], 40)

    def test_identical_rows_skip_model(self):
        self.assertEqual(analyze(parsed("housekeeping\n" * 10)), "No feature variation")

    def test_model_is_deterministic_and_bounded(self):
        text = "".join(login(i, user=f"user{i % 4}") for i in range(20)) + login(
            25, True, "kai", "192.0.2.212"
        )
        flags = [r["ml_flag"] for r in score(text)]
        self.assertEqual(flags, [r["ml_flag"] for r in score(text)])
        self.assertLessEqual(sum(flags), 2)

    def test_model_is_distinct_from_alerts(self):
        with patch("investigator.analysis.model_flags", return_value=([True], "Scored")):
            event = score("heartbeat")[0]
        self.assertEqual((event["risk_score"], event["ml_flag"], event["anomaly"]), (30, 1, 0))
