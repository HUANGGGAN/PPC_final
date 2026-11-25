"""Sender grouping tests on simulated mail; no Mailpit or SMTP needed."""

from contextlib import closing, redirect_stdout
from datetime import datetime, timezone
import io
import json
from pathlib import Path
import random
import tempfile
import unittest

import DetectSender
import SendMail
from db import connect_database, init_mail_db
from test_detect_leak import sample_customers


def captured(message, number=0):
    """Shape an EmailMessage like a row CatchMail.py stores, headers included.

    Returns (row, true attacker); X-PPC-* headers are left out of the row just
    as CatchMail.py moves them to truth_json.
    """
    headers = {}
    for name, value in message.items():
        if not name.lower().startswith("x-ppc-"):
            headers.setdefault(name, []).append(str(value))
    sender = message["From"].addresses[0]
    recipient = message["To"].addresses[0]
    row = {
        "mailpit_id": str(number),
        "message_id": str(message["Message-ID"]).strip("<>"),
        "sender_name": sender.display_name,
        "sender_email": sender.addr_spec,
        "recipients": [{"Name": recipient.display_name, "Address": recipient.addr_spec}],
        "subject": str(message["Subject"]),
        "text_body": message.get_content(),
        "html_body": "",
        "received_at": "2026-11-22T00:00:00+00:00",
        "headers": headers,
    }
    return row, str(message["X-PPC-Attacker"])


def simulate(seed, leaks=3):
    _, planned = SendMail.simulate_leaks(sample_customers(), random.Random(seed), leaks, "t")
    rows, labels = [], []
    for number, (record, attacker_id, leak_id, template_id) in enumerate(planned):
        row, label = captured(SendMail.build_message(record, template_id, attacker_id, leak_id), number)
        rows.append(row)
        labels.append(label)
    return rows, labels


class SenderFeatureTests(unittest.TestCase):
    def test_features_come_from_headers_and_links(self):
        record = sample_customers()[0]
        sent_at = datetime(2026, 11, 22, tzinfo=timezone.utc)
        row, _ = captured(SendMail.build_message(record, "refund-verification", "attacker-a", sent_at=sent_at))
        features = DetectSender.sender_features(row)
        self.assertEqual(features["reply_to"], {"refund-desk@quickmail-a.test"})
        self.assertEqual(features["message_id_domain"], {"mx1.quickmail-a.test"})
        self.assertEqual(features["link_domains"], {"bluewhale-secure-pay.test"})
        self.assertEqual(features["from_address"], {"service@bluewhale-help.test"})
        self.assertTrue(features["x_mailer"].startswith("PHPMailer"))
        self.assertEqual(features["utc_offset"], "+08:00")

    def test_missing_headers_give_empty_features(self):
        features = DetectSender.sender_features({"sender_email": "", "headers": {}})
        for name in DetectSender.STRONG_FEATURES:
            self.assertEqual(features[name], set())
        self.assertIsNone(features["x_mailer"])
        self.assertIsNone(features["utc_offset"])

    def test_shared_identifier_with_conflicting_weak_features_does_not_link(self):
        first = {name: set() for name in DetectSender.STRONG_FEATURES}
        first.update(link_domains={"shared.test"}, x_mailer="PHPMailer", utc_offset="+08:00")
        second = dict(first, x_mailer="Outlook", utc_offset="+00:00")
        shared, conflicts = DetectSender.link_evidence(first, second)
        self.assertEqual(shared, {"link_domains": ["shared.test"]})
        self.assertEqual(conflicts, ["x_mailer", "utc_offset"])


class SenderGroupingTests(unittest.TestCase):
    def test_groups_match_true_attackers(self):
        for seed in range(30):
            rows, labels = simulate(seed)
            groups = DetectSender.group_senders(rows)
            scores = DetectSender.score(groups, labels)
            self.assertEqual(scores, {"precision": 1.0, "recall": 1.0}, f"seed {seed}")
            self.assertEqual(len(groups), len(set(labels)))

    def test_impersonator_of_two_vendors_is_one_sender(self):
        customers = sample_customers()
        bluewhale = next(c for c in customers if c["vendor"] == "bluewhale")
        galaxymall = next(c for c in customers if c["vendor"] == "galaxymall")
        rows = [
            captured(SendMail.build_message(bluewhale, "refund-verification", "attacker-a"), 0)[0],
            captured(SendMail.build_message(galaxymall, "installment-cancellation", "attacker-a"), 1)[0],
            captured(SendMail.build_message(galaxymall, "account-security", "attacker-b"), 2)[0],
        ]
        # Different From address and link domain per vendor...
        a0, a1 = DetectSender.sender_features(rows[0]), DetectSender.sender_features(rows[1])
        self.assertFalse(a0["from_address"] & a1["from_address"])
        self.assertFalse(a0["link_domains"] & a1["link_domains"])
        # ...but the reused Reply-To and Message-ID domain tie them together.
        self.assertEqual(DetectSender.group_senders(rows), [[0, 1], [2]])
        reports = DetectSender.describe_groups(rows, [[0, 1], [2]], customers)
        self.assertEqual(reports[0]["vendors"], ["bluewhale", "galaxymall"])
        self.assertEqual(reports[0]["shared_by_all"]["reply_to"], ["refund-desk@quickmail-a.test"])
        self.assertEqual(reports[0]["shared_by_all"]["from_address"], [])

    def test_score_counts_wrong_merges_and_splits(self):
        labels = ["a", "a", "b", "b"]
        self.assertEqual(DetectSender.score([[0, 1, 2, 3]], labels), {"precision": 2 / 6, "recall": 1.0})
        self.assertEqual(DetectSender.score([[0], [1], [2], [3]], labels), {"precision": 1.0, "recall": 0.0})

    def test_command_line_scores_against_saved_truth(self):
        rows, labels = simulate(4)
        with tempfile.TemporaryDirectory() as directory:
            emails_db = Path(directory) / "emails.db"
            with closing(connect_database(emails_db)) as connection:
                init_mail_db(connection)
                for row, label in zip(rows, labels):
                    connection.execute(
                        "INSERT INTO captured_emails (mailpit_id, message_id, sender_email, recipients, "
                        "subject, text_body, received_at, fetched_at, raw_json, headers_json, truth_json) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, '{}', ?, ?)",
                        (row["mailpit_id"], row["message_id"], row["sender_email"],
                         json.dumps(row["recipients"]), row["subject"], row["text_body"],
                         row["received_at"], row["received_at"],
                         json.dumps(row["headers"], ensure_ascii=False),
                         json.dumps({"X-Ppc-Attacker": [label]})),
                    )
                connection.commit()
            output = io.StringIO()
            with redirect_stdout(output):
                code = DetectSender.main(["--emails-db", str(emails_db),
                                          "--customers-db", str(Path(directory) / "none.db"), "--truth"])
            self.assertEqual(code, 0)
            text = output.getvalue()
            self.assertIn(f"from {len(set(labels))} sender group(s)", text)
            self.assertIn("pairwise precision 100%, recall 100%", text)


if __name__ == "__main__":
    unittest.main()
