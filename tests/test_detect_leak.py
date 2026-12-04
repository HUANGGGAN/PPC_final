"""Leak attribution tests on simulated mail; no Mailpit or SMTP needed."""

from contextlib import closing, redirect_stdout
from datetime import date, timedelta
import io
import json
from pathlib import Path
import tempfile
import unittest

import DetectLeak
import SendMail
from db import connect_database, init_customer_db, init_mail_db
from fixtures import captured, full_record, pick, sample_customers, simulate, truth


def delivered(planned):
    return {(item["leak_id"], item["record"]["vendor"]) for item in planned}


class LeakAttributionTests(unittest.TestCase):
    def test_finds_every_reached_brand_with_a_correct_window(self):
        customers = sample_customers()
        for seed in range(40):
            _, scenario, planned, rows, _ = simulate(seed, customers, leaks=3)
            reports, summary = DetectLeak.attribute_leaks(rows, customers)
            results, false_alarms = DetectLeak.evaluate(reports, [scenario], delivered(planned))
            self.assertEqual(false_alarms, [], f"seed {seed}")
            self.assertEqual(summary["unknown_messages"], 0)
            exposed = {}
            for leak in scenario["leaks"]:
                for brand in leak["brands"]:
                    exposed.setdefault(brand, set()).update(leak["customer_ids"])
            for row in results:
                if row["reached"]:
                    self.assertTrue(row["detected"], f"seed {seed}: {row}")
                    if not row["merged"]:
                        self.assertTrue(row["certain_window_ok"], f"seed {seed}: {row}")
            leaks_by_brand = {}
            for leak in scenario["leaks"]:
                for brand in leak["brands"]:
                    leaks_by_brand.setdefault(brand, []).append(leak)
            for report in reports:
                self.assertTrue(set(report["hit_customer_ids"]) <= exposed[report["vendor"]])
                if "orders" in report["fields"]:
                    self.assertTrue(any(leak["has_items"] for leak in leaks_by_brand[report["vendor"]]))

    def test_likely_window_is_usually_right(self):
        customers = sample_customers()
        results = []
        for seed in range(40):
            _, scenario, planned, rows, _ = simulate(seed, customers, leaks=3)
            rows_eval, _ = DetectLeak.evaluate(DetectLeak.attribute_leaks(rows, customers)[0],
                                               [scenario], delivered(planned))
            results.extend(r["likely_window_ok"] for r in rows_eval if r["reached"] and not r["merged"])
        self.assertGreater(sum(results) / len(results), 0.5)

    def test_bounds_follow_registrations_and_quoted_purchases(self):
        customers = sample_customers()
        hit = pick(customers, "bluewhale", "buyer")
        message = SendMail.build_message(full_record(hit), "installment-cancellation", "attacker-c")
        reports, _ = DetectLeak.attribute_leaks([captured(message)], customers)
        report = reports[0]
        self.assertEqual((report["vendor"], report["canaries_hit"]), ("bluewhale", 1))
        self.assertEqual(report["fields"], ["email", "name", "orders"])
        bought = hit["purchases"][0]["bought_time"][:10]
        self.assertEqual((report["leak_after"], report["leak_after_source"]), (bought, "quoted purchase"))
        later = sorted(c["registration_date"] for c in customers
                       if c["vendor"] == "bluewhale" and c["registration_date"] > bought)
        self.assertEqual(report["likely_before"], later[0])
        self.assertEqual(report["leak_before"], "2026-11-25")

    def test_gift_recipient_in_mail_is_reported(self):
        customers = sample_customers()
        gift = pick(customers, "galaxymall", "gift")
        record = SendMail.leaked_record(gift, "logistics", date(2099, 1, 1))
        message = SendMail.build_message(record, "parcel-unclaimed", "attacker-b")
        report = DetectLeak.attribute_leaks([captured(message)], customers)[0][0]
        self.assertIn("recipient", report["fields"])
        self.assertNotIn("name", report["fields"])

    def test_purchase_after_first_phishing_is_flagged_inconsistent(self):
        customers = sample_customers()
        customer = pick(customers, "bluewhale", "buyer")
        message = SendMail.build_message(full_record(customer), "duplicate-order", "attacker-a")
        bought = customer["purchases"][0]["bought_time"][:10]
        received = (date.fromisoformat(bought) - timedelta(days=5)).isoformat() + "T00:00:00+00:00"
        reports, _ = DetectLeak.attribute_leaks([captured(message, received_at=received)], customers)
        report = reports[0]
        self.assertFalse(report["consistent"])
        self.assertEqual(report["leak_after_source"], "quoted purchase")
        self.assertIn("conflicts", report["issues"][0])
        self.assertIsNone(report["likely_before"])
        leak = {"leak_id": "x", "brands": ["bluewhale"], "leak_date": bought, "has_items": True}
        rows, _ = DetectLeak.evaluate(reports, [{"leaks": [leak]}])
        self.assertIs(rows[0]["certain_window_ok"], False)
        output = io.StringIO()
        with redirect_stdout(output):
            DetectLeak.print_report(reports, {"messages": 1, "canary_messages": 1,
                                              "unknown_messages": 0, "no_vendor_hits": 0})
        self.assertIn("INCONSISTENT", output.getvalue())

    def test_consistent_report_marks_evidence_strength(self):
        customers, _, _, rows, _ = simulate(7)
        reports, summary = DetectLeak.attribute_leaks(rows, customers)
        self.assertTrue(all(report["consistent"] for report in reports))
        output = io.StringIO()
        with redirect_stdout(output):
            DetectLeak.print_report(reports, summary)
        self.assertIn("[strong*", output.getvalue())
        self.assertIn("trustworthy", output.getvalue())

    def test_two_leaks_reaching_one_brand_are_not_scored(self):
        customers = sample_customers()
        _, first, planned1, rows1, _ = simulate(5, customers, sources=["bluewhale"], run_id="r1")
        _, second, planned2, rows2, _ = simulate(6, customers, sources=["platform-x"], run_id="r2")
        reports, _ = DetectLeak.attribute_leaks(rows1 + rows2, customers)
        rows, false_alarms = DetectLeak.evaluate(reports, [first, second], delivered(planned1 + planned2))
        self.assertEqual(false_alarms, [])
        blue = [row for row in rows if row["vendor"] == "bluewhale"]
        self.assertEqual(len(blue), 2)
        for row in blue:
            self.assertTrue(row["merged"])
            self.assertIsNone(row["certain_window_ok"])
        self.assertTrue(any(not row["merged"] for row in rows))

    def test_brand_not_reached_yet_is_not_counted_missed(self):
        customers = sample_customers()
        _, scenario, planned, rows, _ = simulate(2, customers, sources=["platform-x"])
        wave_one = [row for row, item in zip(rows, planned) if item["wave"] == 1]
        reached = delivered([item for item in planned if item["wave"] == 1])
        reports, _ = DetectLeak.attribute_leaks(wave_one, customers)
        results, _ = DetectLeak.evaluate(reports, [scenario], reached)
        waiting = [row for row in results if row["reached"] is False]
        self.assertTrue(waiting)
        self.assertTrue(all(not row["detected"] for row in waiting))
        output = io.StringIO()
        with redirect_stdout(output):
            DetectLeak.print_evaluation(results, [])
        self.assertIn("not scorable", output.getvalue())
        self.assertNotIn("MISSED", output.getvalue())

    def test_unknown_and_vendorless_recipients_are_not_attributed(self):
        customers = sample_customers()
        customers[0]["vendor"] = ""
        stranger = {"recipients": [{"Name": "", "Address": "someone@example.test"}],
                    "subject": "hi", "text_body": "", "html_body": "",
                    "received_at": "2026-11-22T00:00:00+00:00"}
        old = dict(stranger, recipients=[{"Name": "", "Address": customers[0]["email"].upper()}])
        reports, summary = DetectLeak.attribute_leaks([stranger, old], customers)
        self.assertEqual(reports, [])
        self.assertEqual(summary, {"messages": 2, "canary_messages": 1,
                                   "unknown_messages": 1, "no_vendor_hits": 1})

    def test_quoted_purchase_needs_both_id_and_date(self):
        customer = pick(sample_customers(), "bluewhale", "buyer")
        purchase = customer["purchases"][0]
        self.assertEqual(DetectLeak.quoted_purchases(purchase["ID"], customer), [])
        for day in (purchase["bought_time"][:10], purchase["bought_time"][:10].replace("-", "/")):
            self.assertEqual(DetectLeak.quoted_purchases(f"{day} {purchase['ID']}", customer), [purchase])

    def test_command_line_reads_databases_and_truth(self):
        customers, scenario, planned, rows, messages = simulate(3, leaks=3)
        with tempfile.TemporaryDirectory() as directory:
            customers_db = Path(directory) / "customers.db"
            emails_db = Path(directory) / "emails.db"
            truth_log = Path(directory) / "scenarios.jsonl"
            truth_log.write_text(json.dumps(scenario, ensure_ascii=False) + "\n", encoding="utf-8")
            with closing(connect_database(customers_db)) as connection:
                init_customer_db(connection)
                for c in customers:
                    connection.execute(
                        "INSERT INTO customers (id, name, registration_date, email, purchases, vendor, kind, phone) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        (c["id"], c["name"], c["registration_date"], c["email"],
                         json.dumps(c["purchases"], ensure_ascii=False), c["vendor"], c["kind"], c["phone"]),
                    )
                connection.commit()
            with closing(connect_database(emails_db)) as connection:
                init_mail_db(connection)
                for row, message in zip(rows, messages):
                    connection.execute(
                        "INSERT INTO captured_emails (mailpit_id, recipients, subject, text_body, received_at, "
                        "fetched_at, raw_json, headers_json, truth_json) VALUES (?, ?, ?, ?, ?, ?, '{}', ?, ?)",
                        (row["mailpit_id"], json.dumps(row["recipients"], ensure_ascii=False), row["subject"],
                         row["text_body"], row["received_at"], row["received_at"],
                         json.dumps(row["headers"], ensure_ascii=False), json.dumps(truth(message))),
                    )
                connection.commit()
            output = io.StringIO()
            with redirect_stdout(output):
                code = DetectLeak.main(["--customers-db", str(customers_db), "--emails-db",
                                        str(emails_db), "--truth", str(truth_log)])
            self.assertEqual(code, 0)
            text = output.getvalue()
            for leak in scenario["leaks"]:
                self.assertIn(f"via {leak['source']}", text)
            self.assertNotIn("MISSED", text)
            self.assertNotIn("false alarms", text)


if __name__ == "__main__":
    unittest.main()
