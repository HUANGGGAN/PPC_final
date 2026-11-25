"""Leak attribution tests on simulated mail; no Mailpit or SMTP needed."""

from contextlib import closing, redirect_stdout
from datetime import date, datetime, timedelta, timezone
import io
import json
from pathlib import Path
import random
import tempfile
import unittest

import DetectLeak
import SendMail
from db import connect_database, init_mail_db


def sample_customers():
    """Thirty customers at three vendors with spread-out registrations."""
    customers = []
    for index in range(30):
        registered = date(2025, 1, 1) + timedelta(days=20 * index)
        customers.append({
            "id": index + 1,
            "name": f"顧客{index}",
            "email": f"ppc.{index}@gmail.com",
            "registration_date": registered.isoformat(),
            "vendor": ("bluewhale", "galaxymall", "dawnlife")[index % 3],
            "purchases": [{
                "ID": f"SKU-{1000 + index}",
                "bought_time": f"{registered + timedelta(days=5)}T00:00:00+00:00",
            }],
        })
    return customers


def captured(message, received_at):
    """Shape an EmailMessage like a row that CatchMail.py stores."""
    address = message["To"].addresses[0]
    return {
        "recipients": [{"Name": address.display_name, "Address": address.addr_spec}],
        "subject": str(message["Subject"]),
        "text_body": message.get_content(),
        "html_body": "",
        "received_at": received_at,
    }


def simulate(seed, customers=None):
    customers = customers or sample_customers()
    scenario, planned = SendMail.simulate_leaks(customers, random.Random(seed), 2, "t")
    now = datetime(2026, 11, 22, tzinfo=timezone.utc)
    messages = [
        captured(SendMail.build_message(record, template_id, attacker_id, leak_id),
                 (now + timedelta(seconds=number)).isoformat())
        for number, (record, attacker_id, leak_id, template_id) in enumerate(planned)
    ]
    return customers, scenario, messages


class LeakAttributionTests(unittest.TestCase):
    def test_finds_every_leaking_vendor_with_a_correct_window(self):
        for seed in range(40):
            customers, scenario, messages = simulate(seed)
            reports, summary = DetectLeak.attribute_leaks(messages, customers)
            rows, false_alarms = DetectLeak.evaluate(reports, [scenario])
            self.assertEqual(false_alarms, [], f"seed {seed}")
            self.assertEqual(summary["unknown_messages"], 0)
            for row in rows:
                self.assertTrue(row["detected"], f"seed {seed}: {row}")
                self.assertTrue(row["certain_window_ok"], f"seed {seed}: {row}")
            leaks = {leak["vendor"]: leak for leak in scenario["leaks"]}
            for report in reports:
                self.assertIn("name", report["fields"])
                if "orders" in report["fields"]:
                    self.assertEqual(leaks[report["vendor"]]["fields"], "orders")
                self.assertTrue(set(report["hit_customer_ids"]) <= set(leaks[report["vendor"]]["customer_ids"]))

    def test_likely_window_is_usually_right(self):
        results = []
        for seed in range(40):
            customers, scenario, messages = simulate(seed)
            rows, _ = DetectLeak.evaluate(DetectLeak.attribute_leaks(messages, customers)[0], [scenario])
            results.extend(row["likely_window_ok"] for row in rows)
        self.assertGreater(sum(results) / len(results), 0.5)

    def test_bounds_follow_registrations_and_quoted_purchases(self):
        customers = sample_customers()
        bluewhale = [c for c in customers if c["vendor"] == "bluewhale"]
        hit, later = bluewhale[2], bluewhale[4]
        record = dict(hit, purchases=hit["purchases"])
        message = SendMail.build_message(record, "refund-verification", "attacker-c")
        reports, _ = DetectLeak.attribute_leaks(
            [captured(message, "2026-11-22T00:00:00+00:00")], customers
        )
        report = reports[0]
        self.assertEqual(report["vendor"], "bluewhale")
        self.assertEqual(report["canaries_hit"], 1)
        self.assertEqual(report["fields"], ["email", "name", "orders"])
        # The quoted purchase (5 days after registering) is the latest evidence.
        self.assertEqual(report["leak_after"], hit["purchases"][0]["bought_time"][:10])
        self.assertEqual(report["likely_before"], bluewhale[3]["registration_date"])
        self.assertEqual(report["leak_before"], "2026-11-22")
        self.assertLess(report["likely_before"], later["registration_date"])

    def test_purchase_after_first_phishing_is_flagged_inconsistent(self):
        customers = sample_customers()
        customer = customers[0]
        message = SendMail.build_message(customer, "refund-verification", "attacker-c")
        # Received before the quoted purchase happened: the evidence contradicts itself.
        bought = customer["purchases"][0]["bought_time"][:10]
        received = (date.fromisoformat(bought) - timedelta(days=5)).isoformat()
        reports, _ = DetectLeak.attribute_leaks([captured(message, received + "T00:00:00+00:00")], customers)
        report = reports[0]
        self.assertFalse(report["consistent"])
        self.assertEqual(report["leak_after_source"], "quoted purchase")
        self.assertIn("conflicts", report["issues"][0])
        self.assertIsNone(report["likely_before"])
        leak = {"leak_id": "x", "vendor": customer["vendor"], "leak_date": bought, "fields": "orders"}
        rows, _ = DetectLeak.evaluate(reports, [{"leaks": [leak]}])
        self.assertIs(rows[0]["certain_window_ok"], False)
        output = io.StringIO()
        with redirect_stdout(output):
            DetectLeak.print_report(reports, {"messages": 1, "canary_messages": 1,
                                              "unknown_messages": 0, "no_vendor_hits": 0})
        self.assertIn("INCONSISTENT", output.getvalue())

    def test_consistent_report_marks_evidence_strength(self):
        customers, _, messages = simulate(7)
        reports, summary = DetectLeak.attribute_leaks(messages, customers)
        self.assertTrue(all(report["consistent"] for report in reports))
        output = io.StringIO()
        with redirect_stdout(output):
            DetectLeak.print_report(reports, summary)
        self.assertIn("[strong*", output.getvalue())
        self.assertIn("trustworthy", output.getvalue())

    def test_two_leaks_at_one_vendor_are_not_scored(self):
        customers, first, messages = simulate(5)
        _, second, more = simulate(6, customers)
        reports, _ = DetectLeak.attribute_leaks(messages + more, customers)
        rows, false_alarms = DetectLeak.evaluate(reports, [first, second])
        self.assertEqual(false_alarms, [])
        vendors = [leak["vendor"] for run in (first, second) for leak in run["leaks"]]
        for row in rows:
            self.assertTrue(row["detected"])
            self.assertEqual(row["merged"], vendors.count(row["vendor"]) > 1)
            if row["merged"]:
                self.assertIsNone(row["certain_window_ok"])
                self.assertIsNone(row["fields_ok"])
            else:
                self.assertTrue(row["certain_window_ok"])
        self.assertTrue(any(row["merged"] for row in rows), "seeds 5 and 6 should share a vendor")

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

    def test_quoted_purchase_needs_both_id_and_time(self):
        customer = sample_customers()[0]
        purchase = customer["purchases"][0]
        self.assertEqual(DetectLeak.quoted_purchases(purchase["ID"], customer), [])
        text = f"{purchase['bought_time']} {purchase['ID']}"
        self.assertEqual(DetectLeak.quoted_purchases(text, customer), [purchase])

    def test_command_line_reads_databases_and_truth(self):
        customers, scenario, messages = simulate(3)
        with tempfile.TemporaryDirectory() as directory:
            customers_db = Path(directory) / "customers.db"
            emails_db = Path(directory) / "emails.db"
            truth = Path(directory) / "scenarios.jsonl"
            truth.write_text(json.dumps(scenario, ensure_ascii=False) + "\n", encoding="utf-8")
            with closing(connect_database(customers_db)) as connection:
                connection.execute(
                    "CREATE TABLE customers (id INTEGER PRIMARY KEY, name TEXT, registration_date TEXT, "
                    "email TEXT, purchases TEXT, vendor TEXT)"
                )
                for c in customers:
                    connection.execute(
                        "INSERT INTO customers VALUES (?, ?, ?, ?, ?, ?)",
                        (c["id"], c["name"], c["registration_date"], c["email"],
                         json.dumps(c["purchases"]), c["vendor"]),
                    )
                connection.commit()
            with closing(connect_database(emails_db)) as connection:
                init_mail_db(connection)
                for number, m in enumerate(messages):
                    connection.execute(
                        "INSERT INTO captured_emails (mailpit_id, recipients, subject, text_body, "
                        "received_at, fetched_at, raw_json) VALUES (?, ?, ?, ?, ?, ?, '{}')",
                        (str(number), json.dumps(m["recipients"], ensure_ascii=False), m["subject"],
                         m["text_body"], m["received_at"], m["received_at"]),
                    )
                connection.commit()
            output = io.StringIO()
            with redirect_stdout(output):
                code = DetectLeak.main(["--customers-db", str(customers_db), "--emails-db",
                                        str(emails_db), "--truth", str(truth)])
            self.assertEqual(code, 0)
            text = output.getvalue()
            for leak in scenario["leaks"]:
                self.assertIn(leak["vendor"], text)
            self.assertNotIn("MISSED", text)
            self.assertNotIn("false alarms", text)


if __name__ == "__main__":
    unittest.main()
