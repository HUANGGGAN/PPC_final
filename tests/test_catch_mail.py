"""Capture regression tests; all HTTP responses are local fixtures."""

from contextlib import closing
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import requests

from CatchMail import CaptureError, capture_mail, main, split_headers, utc_timestamp
from db import all_messages, connect_database, ground_truth_headers, latest_messages


def response(payload):
    result = Mock()
    result.raise_for_status.return_value = None
    result.json.return_value = payload
    return result


def summary(message_id, created="2026-11-16T17:00:00.123456789+08:00"):
    return {"ID": message_id, "Created": created}


def headers(message_id):
    """Full headers as Mailpit returns them, with canonicalised names."""
    return {
        "Date": ["Sun, 22 Nov 2026 20:04:31 +0800"],
        "Message-Id": [f"<{message_id}@mx1.quickmail-a.test>"],
        "X-Mailer": ["PHPMailer 6.8.0"],
        "X-Ppc-Attacker": ["attacker-a"],
        "X-PPC-Leak": ["leak-1"],
    }


def detail(message_id):
    return {
        "ID": message_id,
        "MessageID": f"{message_id}@example.test",
        "Date": "1999-01-01T00:00:00Z",
        "From": {"Name": "模擬客服", "Address": "sender@example.test"},
        "To": [{"Name": "測試顧客", "Address": "demo@gmail.com"}],
        "Cc": [{"Name": "Copy", "Address": "copy@example.test"}],
        "Subject": "測試通知",
        "Text": "訂單測試內容",
        "HTML": "<p>訂單測試內容</p>",
    }


class CaptureMailTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.db_path = Path(self.directory.name) / "emails.db"

    def rows(self):
        with closing(connect_database(self.db_path)) as conn:
            return conn.execute("SELECT * FROM captured_emails ORDER BY mailpit_id").fetchall()

    def test_mailpit_variable_fractional_precision_is_normalized(self):
        cases = {
            "2026-11-16T07:17:12.8Z": "2026-11-16T07:17:12.800000+00:00",
            "2026-11-16T07:17:12.85Z": "2026-11-16T07:17:12.850000+00:00",
            "2026-11-16T17:00:00.123456789+08:00": "2026-11-16T09:00:00.123456+00:00",
            "2026-11-16T07:17:12Z": "2026-11-16T07:17:12.000000+00:00",
        }
        for timestamp, expected in cases.items():
            with self.subTest(timestamp=timestamp):
                self.assertEqual(utc_timestamp(timestamp), expected)

    def test_paginates_persists_bodies_and_skips_existing_details(self):
        first_page = {"messages": [summary("a"), summary("b")], "total": 3}
        last_page = {"messages": [summary("c")], "total": 3}
        session = Mock()
        session.get.side_effect = [
            response(first_page), response(detail("a")), response(headers("a")),
            response(detail("b")), response(headers("b")),
            response(last_page), response(detail("c")), response(headers("c")),
        ]
        self.assertEqual(capture_mail(self.db_path, page_size=2, session=session), 3)
        self.assertEqual(session.get.call_args_list[5].kwargs["params"], {"start": 2, "limit": 2})
        rows = self.rows()
        self.assertEqual(rows[0]["received_at"], "2026-11-16T09:00:00.123456+00:00")
        self.assertEqual(rows[0]["text_body"], "訂單測試內容")
        self.assertEqual(rows[0]["html_body"], "<p>訂單測試內容</p>")
        self.assertEqual(len(json.loads(rows[0]["recipients"])), 2)
        self.assertEqual(json.loads(rows[0]["raw_json"])["ID"], "a")

        # An entirely known first page must not stop the scan of older messages.
        session.reset_mock()
        session.get.side_effect = [response(first_page), response(last_page)]
        self.assertEqual(capture_mail(self.db_path, page_size=2, session=session), 0)
        self.assertEqual(session.get.call_count, 2)
        self.assertEqual(len(self.rows()), 3)

    def test_keeps_progress_on_failure_then_imports_unseen_older_mail(self):
        page = {"messages": [summary("a"), summary("b")], "total": 2}
        session = Mock()
        session.get.side_effect = [
            response(page), response(detail("a")), response(headers("a")),
            requests.ConnectionError("offline"),
        ]
        with self.assertRaises(requests.ConnectionError):
            capture_mail(self.db_path, session=session)
        self.assertEqual(len(self.rows()), 1)
        session.get.side_effect = [response(page), response(detail("b")), response(headers("b"))]
        self.assertEqual(capture_mail(self.db_path, session=session), 1)
        self.assertEqual(len(self.rows()), 2)

    def test_missing_received_time_uses_capture_time_not_sender_date(self):
        session = Mock()
        session.get.side_effect = [
            response({"messages": [{"ID": "a"}], "total": 1}),
            response(detail("a")), response(headers("a")),
        ]
        self.assertEqual(capture_mail(self.db_path, session=session), 1)
        row = self.rows()[0]
        self.assertEqual(row["received_at"], row["fetched_at"])
        self.assertNotEqual(row["received_at"][:4], "1999")

    def test_empty_inbox_and_malformed_payloads(self):
        session = Mock()
        session.get.return_value = response({"messages": [], "total": 0})
        self.assertEqual(capture_mail(self.db_path, session=session), 0)
        session.get.return_value = response({"messages": "not a list"})
        with self.assertRaises(CaptureError):
            capture_mail(self.db_path, session=session)
        session.get.return_value = response({"messages": [{}]})
        with self.assertRaises(CaptureError):
            capture_mail(self.db_path, session=session)

    def test_deleted_message_does_not_block_remaining_capture(self):
        session = Mock()
        missing = requests.Response()
        missing.status_code = 404
        session.get.side_effect = [
            response({"messages": [summary("a"), summary("b")], "total": 2}),
            requests.HTTPError(response=missing), response(detail("b")), response(headers("b")),
        ]
        self.assertEqual(capture_mail(self.db_path, session=session), 1)
        self.assertEqual(self.rows()[0]["mailpit_id"], "b")

    def test_headers_are_saved_with_ground_truth_kept_apart(self):
        session = Mock()
        session.get.side_effect = [
            response({"messages": [summary("a")], "total": 1}),
            response(detail("a")), response(headers("a")),
        ]
        self.assertEqual(capture_mail(self.db_path, session=session), 1)
        self.assertEqual(session.get.call_args_list[2].args[0],
                         "http://localhost:8025/api/v1/message/a/headers")
        row = self.rows()[0]
        self.assertNotIn("Ppc", row["headers_json"])
        self.assertNotIn("PPC", row["headers_json"])
        self.assertEqual(json.loads(row["headers_json"])["Date"], ["Sun, 22 Nov 2026 20:04:31 +0800"])
        self.assertEqual(json.loads(row["truth_json"]),
                         {"X-Ppc-Attacker": ["attacker-a"], "X-PPC-Leak": ["leak-1"]})

        # What analysis code reads has headers but no ground truth anywhere.
        for message in all_messages(self.db_path) + latest_messages(self.db_path):
            self.assertEqual(message["headers"]["X-Mailer"], ["PHPMailer 6.8.0"])
            self.assertNotIn("truth_json", message)
            self.assertNotIn("headers_json", message)
            self.assertNotIn("ppc", json.dumps(message, ensure_ascii=False).lower().replace("ppc.", ""))
        self.assertEqual(ground_truth_headers(self.db_path)["a"]["X-Ppc-Attacker"], ["attacker-a"])

    def test_rows_saved_without_headers_are_backfilled(self):
        with closing(connect_database(self.db_path)) as conn:
            conn.execute(
                """CREATE TABLE captured_emails (id INTEGER PRIMARY KEY, mailpit_id TEXT NOT NULL UNIQUE,
                message_id TEXT NOT NULL DEFAULT '', sender_name TEXT NOT NULL DEFAULT '',
                sender_email TEXT NOT NULL DEFAULT '', recipients TEXT NOT NULL DEFAULT '[]',
                subject TEXT NOT NULL DEFAULT '', text_body TEXT NOT NULL DEFAULT '',
                html_body TEXT NOT NULL DEFAULT '', received_at TEXT NOT NULL,
                fetched_at TEXT NOT NULL, raw_json TEXT NOT NULL)"""
            )
            conn.execute(
                "INSERT INTO captured_emails (mailpit_id, received_at, fetched_at, raw_json) "
                "VALUES ('a', '2026-11-22T00:00:00+00:00', '2026-11-22T00:00:00+00:00', '{}')"
            )
            conn.commit()
        session = Mock()
        session.get.side_effect = [response({"messages": [summary("a")], "total": 1}), response(headers("a"))]
        self.assertEqual(capture_mail(self.db_path, session=session), 0)
        row = self.rows()[0]
        self.assertIn("X-Mailer", json.loads(row["headers_json"]))
        self.assertIn("X-Ppc-Attacker", json.loads(row["truth_json"]))
        # Already backfilled: the next scan makes no header request.
        session.get.side_effect = [response({"messages": [summary("a")], "total": 1})]
        self.assertEqual(capture_mail(self.db_path, session=session), 0)

    def test_message_deleted_before_headers_is_skipped(self):
        missing = requests.Response()
        missing.status_code = 404
        session = Mock()
        session.get.side_effect = [
            response({"messages": [summary("a")], "total": 1}),
            response(detail("a")), requests.HTTPError(response=missing),
        ]
        self.assertEqual(capture_mail(self.db_path, session=session), 0)
        self.assertEqual(self.rows(), [])

    def test_malformed_headers_are_rejected(self):
        for bad in ({"Date": "not a list"}, {"Date": [1]}):
            with self.subTest(bad=bad):
                with self.assertRaises(CaptureError):
                    split_headers(bad)

    def test_watch_recovers_from_transient_error(self):
        with patch("CatchMail.capture_mail", side_effect=[requests.ConnectionError("offline"), 1]) as capture:
            with patch("CatchMail.time.sleep", side_effect=[None, KeyboardInterrupt]):
                with patch("sys.stdout", new_callable=io.StringIO), patch("sys.stderr", new_callable=io.StringIO):
                    self.assertEqual(main(["--watch", "--db", str(self.db_path)]), 0)
        self.assertEqual(capture.call_count, 2)

    def test_one_shot_failure_returns_error_exit_code(self):
        with patch("CatchMail.capture_mail", side_effect=requests.ConnectionError("offline")):
            with patch("sys.stderr", new_callable=io.StringIO):
                self.assertEqual(main(["--db", str(self.db_path)]), 1)


if __name__ == "__main__":
    unittest.main()
