"""Content similarity tests on simulated mail; no Mailpit or SMTP needed."""

from contextlib import closing, redirect_stdout
import io
import json
from pathlib import Path
import random
import tempfile
import unittest

import DetectSimilar
import SendMail
from db import connect_database, init_mail_db
from test_detect_leak import sample_customers
from test_detect_sender import captured


def simulate(seed, leaks=3):
    _, planned = SendMail.simulate_leaks(sample_customers(), random.Random(seed), leaks, "t")
    rows, templates, attackers = [], [], []
    for number, (record, attacker_id, leak_id, template_id) in enumerate(planned):
        row, _ = captured(SendMail.build_message(record, template_id, attacker_id, leak_id), number)
        rows.append(row)
        templates.append(template_id)
        attackers.append(attacker_id)
    return rows, templates, attackers


def message(record, template_id, attacker_id, number=0):
    return captured(SendMail.build_message(record, template_id, attacker_id), number)[0]


class NormalizeTests(unittest.TestCase):
    def test_per_recipient_details_become_placeholders(self):
        record = sample_customers()[0]
        text = DetectSimilar.normalize(message(record, "refund-verification", "attacker-a"))
        for placeholder in ("<NAME>", "<VENDOR>", "<URL>", "<TIME>", "<ID>"):
            self.assertIn(placeholder, text)
        for detail in (record["name"], "藍鯨購物", "SKU-1000", ".test", "演練", "PPC"):
            self.assertNotIn(detail, text)

    def test_ids_next_to_chinese_and_html_only_bodies(self):
        row = {"subject": "通知", "text_body": "", "recipients": [],
               "html_body": "<p>商品SKU-1234於2026/1/2出貨</p>"}
        self.assertEqual(DetectSimilar.normalize(row), "通知 商品<ID>於<DATE>出貨")

    def test_two_customers_same_script_are_identical(self):
        first, second = sample_customers()[:2]
        a = DetectSimilar.normalize(message(first, "delivery-fee", "attacker-b"))
        b = DetectSimilar.normalize(message(second, "delivery-fee", "attacker-b"))
        self.assertEqual(a, b)

    def test_jaccard_and_shingles(self):
        self.assertEqual(DetectSimilar.shingles("您好嗎"), {"您好嗎"})
        self.assertEqual(DetectSimilar.shingles("abcd"), {"abc", "bcd"})
        self.assertEqual(DetectSimilar.jaccard({"a", "b"}, {"b", "c"}), 1 / 3)
        self.assertEqual(DetectSimilar.jaccard(set(), set()), 1.0)


class ClusterTests(unittest.TestCase):
    def test_clusters_match_templates_not_senders(self):
        for seed in range(20):
            rows, templates, attackers = simulate(seed)
            reports, sender_groups, _ = DetectSimilar.analyse(rows)
            clusters = [r["message_indexes"] for r in reports]
            self.assertEqual(DetectSimilar.score(clusters, templates),
                             {"precision": 1.0, "recall": 1.0}, f"seed {seed}")
            # A template used by two attackers is one cluster with two senders.
            for report in reports:
                true_attackers = {attackers[i] for i in report["message_indexes"]}
                self.assertEqual(len(report["senders"]), len(true_attackers))

    def test_same_script_other_sender_is_close_but_not_identical(self):
        record = sample_customers()[0]
        rows = [message(record, "refund-verification", "attacker-a", 0),
                message(record, "refund-verification", "attacker-c", 1),
                message(record, "account-security", "attacker-c", 2)]
        matrix = DetectSimilar.similarity_matrix(rows)
        self.assertGreater(matrix[0][1], DetectSimilar.DEFAULT_THRESHOLD)
        self.assertLess(matrix[0][1], 1.0)
        self.assertLess(matrix[1][2], DetectSimilar.DEFAULT_THRESHOLD)
        self.assertEqual(DetectSimilar.cluster(matrix), [[0, 1], [2]])
        target, similar = DetectSimilar.most_similar(matrix, rows, "0", limit=2)
        self.assertEqual(target, 0)
        self.assertEqual([index for index, _ in similar], [1, 2])

    def test_threshold_must_be_in_range(self):
        for bad in (0, -0.1, 1.5):
            with self.assertRaises(ValueError):
                DetectSimilar.cluster([[1.0]], bad)
        with self.assertRaises(ValueError):
            DetectSimilar.most_similar([[1.0]], [{"mailpit_id": "a"}], "missing")

    def test_command_line_report_and_scores(self):
        rows, templates, attackers = simulate(1)
        with tempfile.TemporaryDirectory() as directory:
            emails_db = Path(directory) / "emails.db"
            with closing(connect_database(emails_db)) as connection:
                init_mail_db(connection)
                for row, template, attacker in zip(rows, templates, attackers):
                    connection.execute(
                        "INSERT INTO captured_emails (mailpit_id, message_id, sender_email, recipients, "
                        "subject, text_body, received_at, fetched_at, raw_json, headers_json, truth_json) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, '{}', ?, ?)",
                        (row["mailpit_id"], row["message_id"], row["sender_email"],
                         json.dumps(row["recipients"], ensure_ascii=False), row["subject"],
                         row["text_body"], row["received_at"], row["received_at"],
                         json.dumps(row["headers"], ensure_ascii=False),
                         json.dumps({"X-Ppc-Template": [template], "X-Ppc-Attacker": [attacker]})),
                    )
                connection.commit()
            output = io.StringIO()
            with redirect_stdout(output):
                code = DetectSimilar.main(["--emails-db", str(emails_db), "--truth", "--like", "0"])
            self.assertEqual(code, 0)
            text = output.getvalue()
            self.assertIn(f"in {len(set(templates))} content cluster(s)", text)
            self.assertIn("pairwise precision 100%, recall 100%", text)
            self.assertIn("Most similar to 0", text)
            self.assertIn("rows) and content cluster (columns)", text)


if __name__ == "__main__":
    unittest.main()
