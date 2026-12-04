"""Content similarity tests on simulated mail; no Mailpit or SMTP needed."""

from contextlib import closing, redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest

import DetectSimilar
import SendMail
from db import connect_database, init_mail_db
from fixtures import captured, full_record, pick, sample_customers, simulate, truth


def message(record, script_id, attacker_id, number=0, variant=0, cta=None):
    return captured(SendMail.build_message(record, script_id, attacker_id, variant=variant, cta=cta), number)


class NormalizeTests(unittest.TestCase):
    def setUp(self):
        self.customers = sample_customers()
        self.known = DetectSimilar.known_values(self.customers)

    def test_per_recipient_details_become_placeholders(self):
        record = full_record(pick(self.customers, "bluewhale", "buyer"))
        order = record["purchases"][0]
        text = DetectSimilar.normalize(
            message(record, "duplicate-order", "attacker-a", cta="link"), self.known)
        for placeholder in ("<NAME>", "<VENDOR>", "<CTA>", "<DATE>", "<ID>", "<AMOUNT>"):
            self.assertIn(placeholder, text)
        for detail in (record["name"], "藍鯨購物", order["ID"], ".test", "演練", "PPC", "NT$"):
            self.assertNotIn(detail, text)

    def test_gift_recipient_and_address_need_the_canary_table(self):
        gift = SendMail.leaked_record(pick(self.customers, "galaxymall", "gift"), "logistics",
                                      SendMail.date(2099, 1, 1))
        row = message(gift, "address-error", "attacker-b")
        address = gift["purchases"][0]["address"]
        self.assertIn(address, DetectSimilar.normalize(row))
        text = DetectSimilar.normalize(row, self.known)
        self.assertIn("<ADDRESS>", text)
        self.assertNotIn(address, text)

    def test_ids_contacts_and_html_only_bodies(self):
        row = {"subject": "通知", "text_body": "", "recipients": [],
               "html_body": "<p>商品SKU-1234於2026/1/2出貨，單號YF2604242865，請撥打 02-0000-0101，"
                            "或加入 LINE @help-1 查詢</p>"}
        self.assertEqual(DetectSimilar.normalize(row), "通知 商品<ID>於<DATE>出貨，單號<ID>，<CTA>，<CTA>")

    def test_url_does_not_swallow_following_chinese_text(self):
        row = {"subject": "", "recipients": [], "text_body": "請前往 https://a.test/x，完成驗證。"}
        self.assertEqual(DetectSimilar.normalize(row), "<CTA>，完成驗證。")

    def test_same_script_other_contact_method_is_identical(self):
        record = full_record(pick(self.customers, "bluewhale", "buyer"))
        by_link = DetectSimilar.normalize(message(record, "account-security", "attacker-b", cta="link"))
        by_line = DetectSimilar.normalize(message(record, "account-security", "attacker-b", cta="line"))
        self.assertEqual(by_link, by_line)

    def test_two_customers_same_script_are_identical(self):
        first = full_record(pick(self.customers, "bluewhale", "buyer"))
        second = full_record(pick(self.customers, "galaxymall", "buyer", skip=1))
        self.assertEqual(
            DetectSimilar.normalize(message(first, "refund-verification", "attacker-c", cta="link"), self.known),
            DetectSimilar.normalize(message(second, "refund-verification", "attacker-c", cta="link"), self.known),
        )

    def test_jaccard_and_shingles(self):
        self.assertEqual(DetectSimilar.shingles("您好嗎"), {"您好嗎"})
        self.assertEqual(DetectSimilar.shingles("abcd"), {"abc", "bcd"})
        self.assertEqual(DetectSimilar.jaccard({"a", "b"}, {"b", "c"}), 1 / 3)
        self.assertEqual(DetectSimilar.jaccard(set(), set()), 1.0)


class ClusterTests(unittest.TestCase):
    def test_copies_cluster_together_and_scripts_never_mix(self):
        customers = sample_customers()
        known = DetectSimilar.known_values(customers)
        for seed in range(20):
            _, _, planned, rows, _ = simulate(seed, customers, leaks=3)
            reports, _, _ = DetectSimilar.analyse(rows, known=known)
            clusters = [r["message_indexes"] for r in reports]
            scripts = [item["script"] for item in planned]
            copies = [(item["script"], item["variant"]) for item in planned]
            # No cluster mixes two scripts...
            self.assertEqual(DetectSimilar.score(clusters, scripts)["precision"], 1.0, f"seed {seed}")
            # ...and copies of one reworded variant are always together.
            self.assertEqual(DetectSimilar.score(clusters, copies)["recall"], 1.0, f"seed {seed}")

    def test_rewordings_of_one_script_are_not_recognised(self):
        """A known limit: character overlap catches copies, not paraphrases."""
        record = full_record(pick(sample_customers(), "bluewhale", "buyer"))
        rows = [message(record, "refund-verification", "attacker-c", n, variant=n, cta="link") for n in range(3)]
        matrix = DetectSimilar.similarity_matrix(rows)
        self.assertLess(max(matrix[0][1], matrix[0][2], matrix[1][2]), DetectSimilar.DEFAULT_THRESHOLD)

    def test_same_script_other_sender_is_close_but_not_identical(self):
        record = full_record(pick(sample_customers(), "bluewhale", "buyer"))
        rows = [message(record, "refund-verification", "attacker-a", 0, cta="link"),
                message(record, "refund-verification", "attacker-c", 1, cta="link"),
                message(record, "account-security", "attacker-c", 2, cta="link")]
        matrix = DetectSimilar.similarity_matrix(rows)
        self.assertGreater(matrix[0][1], DetectSimilar.DEFAULT_THRESHOLD)
        self.assertLess(matrix[0][1], 1.0)
        self.assertLess(matrix[1][2], DetectSimilar.DEFAULT_THRESHOLD)
        self.assertEqual(DetectSimilar.cluster(matrix), [[0, 1], [2]])
        target, similar = DetectSimilar.most_similar(matrix, rows, "0", limit=2)
        self.assertEqual(target, 0)
        self.assertEqual([index for index, _ in similar], [1, 2])

    def test_chaining_is_reported(self):
        # A~B and B~C pass the threshold, A~C does not: single linkage still joins all three.
        matrix = [[1.0, 0.7, 0.2], [0.7, 1.0, 0.7], [0.2, 0.7, 1.0]]
        self.assertEqual(DetectSimilar.cluster(matrix), [[0, 1, 2]])
        self.assertEqual(DetectSimilar.lowest_pair(matrix, [0, 1, 2]), 0.2)
        self.assertEqual(DetectSimilar.lowest_pair(matrix, [1]), 1.0)
        report = {"cluster": "C1", "messages": 3, "message_indexes": [0, 1, 2], "within": 0.53,
                  "lowest": 0.2, "senders": {"S1": 3}, "subjects": {"x": 3}, "sample": "x"}
        output = io.StringIO()
        with redirect_stdout(output):
            DetectSimilar.print_report([report], [[0, 1, 2]], matrix, 0.6)
        self.assertIn("CHAINED", output.getvalue())

    def test_real_clusters_are_not_chained(self):
        customers = sample_customers()
        _, _, _, rows, _ = simulate(3, customers, leaks=3)
        reports, _, _ = DetectSimilar.analyse(rows, known=DetectSimilar.known_values(customers))
        self.assertTrue(all(r["lowest"] >= DetectSimilar.DEFAULT_THRESHOLD for r in reports))

    def test_threshold_must_be_in_range(self):
        for bad in (0, -0.1, 1.5):
            with self.assertRaises(ValueError):
                DetectSimilar.cluster([[1.0]], bad)
        with self.assertRaises(ValueError):
            DetectSimilar.most_similar([[1.0]], [{"mailpit_id": "a"}], "missing")

    def test_command_line_report_and_scores(self):
        _, _, planned, rows, messages = simulate(1, leaks=3)
        with tempfile.TemporaryDirectory() as directory:
            emails_db = Path(directory) / "emails.db"
            with closing(connect_database(emails_db)) as connection:
                init_mail_db(connection)
                for row, built in zip(rows, messages):
                    connection.execute(
                        "INSERT INTO captured_emails (mailpit_id, message_id, sender_email, recipients, "
                        "subject, text_body, received_at, fetched_at, raw_json, headers_json, truth_json) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, '{}', ?, ?)",
                        (row["mailpit_id"], row["message_id"], row["sender_email"],
                         json.dumps(row["recipients"], ensure_ascii=False), row["subject"],
                         row["text_body"], row["received_at"], row["received_at"],
                         json.dumps(row["headers"], ensure_ascii=False), json.dumps(truth(built))),
                    )
                connection.commit()
            output = io.StringIO()
            with redirect_stdout(output):
                code = DetectSimilar.main(["--emails-db", str(emails_db), "--customers-db",
                                           str(Path(directory) / "none.db"), "--truth", "--like", "0"])
            self.assertEqual(code, 0)
            text = output.getvalue()
            self.assertIn("similar-script group(s)", text)
            self.assertIn("pairwise precision 100%", text)
            self.assertIn("Most similar to 0", text)
            self.assertIn("rows) and similar-script group (columns)", text)


if __name__ == "__main__":
    unittest.main()
