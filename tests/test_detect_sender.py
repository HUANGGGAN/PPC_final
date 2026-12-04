"""Sender grouping tests on simulated mail; no Mailpit or SMTP needed."""

from contextlib import closing, redirect_stdout
from datetime import datetime, timezone
import io
import json
from pathlib import Path
import tempfile
import unittest

import DetectSender
import SendMail
from db import connect_database, init_mail_db
from fixtures import captured, full_record, pick, sample_customers, simulate, truth


class SenderFeatureTests(unittest.TestCase):
    def test_features_come_from_headers_and_links(self):
        record = full_record(pick(sample_customers(), "bluewhale", "buyer"))
        sent_at = datetime(2026, 11, 22, tzinfo=timezone.utc)
        message = SendMail.build_message(record, "refund-verification", "attacker-a", cta="link", sent_at=sent_at)
        features = DetectSender.sender_features(captured(message))
        self.assertEqual(features["reply_to"], {"refund-desk@quickmail-a.test"})
        self.assertEqual(features["message_id_domain"], {"mx1.quickmail-a.test"})
        self.assertEqual(features["link_domains"], {"bluewhale-secure-pay.test"})
        self.assertEqual(features["from_address"], {"service@bluewhale-help.test"})
        self.assertTrue(features["x_mailer"].startswith("PHPMailer"))
        self.assertEqual(features["utc_offset"], "+08:00")

    def test_call_back_numbers_and_line_ids_are_features_but_canary_phones_are_not(self):
        customers = sample_customers()
        record = full_record(pick(customers, "bluewhale", "buyer"))
        by_phone = captured(SendMail.build_message(record, "installment-cancellation", "attacker-a", cta="callback"))
        by_line = captured(SendMail.build_message(record, "installment-cancellation", "attacker-a", cta="line"))
        self.assertEqual(DetectSender.sender_features(by_phone)["callback_numbers"], {"02-0000-0101"})
        self.assertEqual(DetectSender.sender_features(by_line)["line_ids"], {"@shop-care-01"})
        quoted = dict(by_phone, text_body=by_phone["text_body"] + f" 您的電話 {record['phone']}")
        exclude = DetectSender.canary_phones(customers)
        self.assertIn(record["phone"], DetectSender.sender_features(quoted)["callback_numbers"])
        self.assertEqual(DetectSender.sender_features(quoted, exclude)["callback_numbers"], {"02-0000-0101"})
        self.assertEqual(DetectSender.sender_features({"text_body": "寄給 a@b.test", "headers": {}})["line_ids"], set())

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
        customers = sample_customers()
        for seed in range(30):
            _, _, planned, rows, _ = simulate(seed, customers, leaks=3)
            labels = [item["attacker"] for item in planned]
            groups = DetectSender.group_senders(rows)
            self.assertEqual(DetectSender.score(groups, labels), {"precision": 1.0, "recall": 1.0}, f"seed {seed}")
            self.assertEqual(len(groups), len(set(labels)))

    def test_impersonator_of_two_brands_is_one_sender(self):
        customers = sample_customers()
        blue = full_record(pick(customers, "bluewhale", "buyer"))
        galaxy = full_record(pick(customers, "galaxymall", "buyer"))
        rows = [
            captured(SendMail.build_message(blue, "refund-verification", "attacker-a", cta="link"), 0),
            captured(SendMail.build_message(galaxy, "installment-cancellation", "attacker-a", cta="callback"), 1),
            captured(SendMail.build_message(galaxy, "account-security", "attacker-b"), 2),
        ]
        # Different From address per brand, and one message has no link at all...
        a0, a1 = DetectSender.sender_features(rows[0]), DetectSender.sender_features(rows[1])
        self.assertFalse(a0["from_address"] & a1["from_address"])
        self.assertEqual(a1["link_domains"], set())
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
        _, _, planned, rows, messages = simulate(4, leaks=3)
        labels = [item["attacker"] for item in planned]
        with tempfile.TemporaryDirectory() as directory:
            emails_db = Path(directory) / "emails.db"
            with closing(connect_database(emails_db)) as connection:
                init_mail_db(connection)
                for row, message in zip(rows, messages):
                    connection.execute(
                        "INSERT INTO captured_emails (mailpit_id, message_id, sender_email, recipients, "
                        "subject, text_body, received_at, fetched_at, raw_json, headers_json, truth_json) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, '{}', ?, ?)",
                        (row["mailpit_id"], row["message_id"], row["sender_email"],
                         json.dumps(row["recipients"], ensure_ascii=False), row["subject"], row["text_body"],
                         row["received_at"], row["received_at"],
                         json.dumps(row["headers"], ensure_ascii=False), json.dumps(truth(message))),
                    )
                connection.commit()
            output = io.StringIO()
            with redirect_stdout(output):
                code = DetectSender.main(["--emails-db", str(emails_db),
                                          "--customers-db", str(Path(directory) / "none.db"), "--truth"])
            self.assertEqual(code, 0)
            text = output.getvalue()
            self.assertIn(f"from {len(set(labels))} related sending-source group(s)", text)
            self.assertIn("not proof of one person", text)
            self.assertIn("pairwise precision 100%, recall 100%", text)


if __name__ == "__main__":
    unittest.main()
