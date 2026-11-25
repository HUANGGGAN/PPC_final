from datetime import date, datetime, timedelta, timezone
from pathlib import Path
import random
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import Faker as generator
import SendMail
from db import load_customers
from vendors import VENDOR_IDS


class CustomerGenerationTests(unittest.TestCase):
    def test_generation_append_export_and_purchase_chronology(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "customers.db"
            email_list = Path(directory) / "emails.txt"
            generator.generate_customers(8, database, email_list, seed=42)
            generator.generate_customers(3, database, email_list, seed=42)
            customers = load_customers(database)
            self.assertEqual(len(customers), 11)
            emails = [customer["email"] for customer in customers]
            self.assertEqual(len(set(emails)), 11)
            self.assertEqual(email_list.read_text().splitlines(), emails)
            for customer in customers:
                self.assertTrue(customer["name"])
                self.assertIn(customer["vendor"], VENDOR_IDS)
                registered = date.fromisoformat(customer["registration_date"])
                self.assertIn(customer["email"].split("@")[1], generator.EMAIL_DOMAINS)
                self.assertGreaterEqual(len(customer["purchases"]), 1)
                for purchase in customer["purchases"]:
                    self.assertEqual(set(purchase), {"ID", "bought_time"})
                    bought = datetime.fromisoformat(purchase["bought_time"])
                    self.assertGreaterEqual(bought.date(), registered)
                    self.assertLessEqual(bought, datetime.now(timezone.utc))

    def test_old_database_gains_vendor_column(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "customers.db"
            old = sqlite3.connect(database)
            old.execute(
                "CREATE TABLE customers (id INTEGER PRIMARY KEY, name TEXT NOT NULL, "
                "registration_date TEXT NOT NULL, email TEXT NOT NULL UNIQUE, purchases TEXT NOT NULL)"
            )
            old.execute("INSERT INTO customers VALUES (1, '舊顧客', '2025-01-01', 'old@gmail.com', '[]')")
            old.commit()
            old.close()
            generator.generate_customers(2, database, Path(directory) / "emails.txt", seed=1)
            vendors = [customer["vendor"] for customer in load_customers(database)]
            self.assertEqual(vendors[0], "")
            self.assertTrue(all(vendor in VENDOR_IDS for vendor in vendors[1:]))

    def test_export_cannot_overwrite_database(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "customers.db"
            with self.assertRaisesRegex(ValueError, "different files"):
                generator.generate_customers(1, path, path)
            self.assertFalse(path.exists())


def sample_customers():
    """Twenty customers at two vendors with spread-out registrations."""
    customers = []
    for index in range(20):
        registered = date(2025, 1, 1) + timedelta(days=30 * index)
        customers.append({
            "id": index + 1,
            "name": f"顧客{index}",
            "email": f"ppc.{index}@gmail.com",
            "registration_date": registered.isoformat(),
            "vendor": ("bluewhale", "galaxymall")[index % 2],
            "purchases": [{
                "ID": f"SKU-{1000 + index}",
                "bought_time": f"{registered + timedelta(days=10)}T00:00:00+00:00",
            }],
        })
    return customers


class SenderTests(unittest.TestCase):
    def setUp(self):
        self.record = {
            "id": 1,
            "name": "王小明",
            "email": "ppc.synthetic@gmail.com",
            "vendor": "bluewhale",
            "purchases": [{"ID": "SKU-1001", "bought_time": "2026-01-02T03:04:05+00:00"}],
        }

    def test_every_template_and_attacker_builds_a_safe_message(self):
        subjects = set()
        for template_id in SendMail.TEMPLATES:
            for attacker_id in SendMail.ATTACKERS:
                message = SendMail.build_message(self.record, template_id, attacker_id, "leak-1")
                subjects.add(str(message["Subject"]))
                self.assertEqual(message["To"].addresses[0].addr_spec, self.record["email"])
                self.assertEqual(message["X-PPC-Simulation"], "true")
                self.assertEqual(message["X-PPC-Template"], template_id)
                self.assertEqual(message["X-PPC-Attacker"], attacker_id)
                self.assertEqual(message["X-PPC-Leak"], "leak-1")
                self.assertTrue(message["From"].addresses[0].domain.endswith(".test"))
                body = message.get_content()
                self.assertIn(self.record["name"], body)
                self.assertIn("藍鯨購物", body)
                self.assertIn(".test/", body)
                self.assertIn("PPC 本機釣魚郵件演練", body)
                if SendMail.TEMPLATES[template_id]["needs_order"]:
                    self.assertIn("SKU-1001", body)
                    self.assertIn("2026-01-02T03:04:05+00:00", body)
        self.assertEqual(len(subjects), len(SendMail.TEMPLATES))

    def test_attackers_differ_in_sender_and_time_zone(self):
        sent_at = datetime(2026, 1, 1, tzinfo=timezone.utc)
        senders, zones = set(), set()
        for attacker_id in SendMail.ATTACKERS:
            message = SendMail.build_message(
                self.record, "account-security", attacker_id, sent_at=sent_at
            )
            senders.add(str(message["From"]))
            zones.add(message["Date"].datetime.utcoffset())
        self.assertEqual(len(senders), len(SendMail.ATTACKERS))
        self.assertEqual(len(zones), len(SendMail.ATTACKERS))

    def test_leaks_respect_vendor_and_leak_date(self):
        customers = sample_customers()
        by_id = {customer["id"]: customer for customer in customers}
        for seed in range(30):
            scenario, planned = SendMail.simulate_leaks(
                customers, random.Random(seed), leak_count=2, run_id="t"
            )
            leaks = {leak["leak_id"]: leak for leak in scenario["leaks"]}
            self.assertEqual(len({leak["vendor"] for leak in leaks.values()}), 2)
            for leak in leaks.values():
                leak_date = date.fromisoformat(leak["leak_date"])
                self.assertGreaterEqual(len(leak["customer_ids"]), leak["vendor_customers"] / 2)
                for customer_id in leak["customer_ids"]:
                    customer = by_id[customer_id]
                    self.assertEqual(customer["vendor"], leak["vendor"])
                    self.assertLessEqual(date.fromisoformat(customer["registration_date"]), leak_date)
            self.assertTrue(planned)
            for record, attacker_id, leak_id, template_id in planned:
                leak = leaks[leak_id]
                self.assertIn(record["id"], leak["customer_ids"])
                self.assertIn(template_id, SendMail.ATTACKERS[attacker_id]["templates"])
                if leak["fields"] == "basic":
                    self.assertEqual(record["purchases"], [])
                for purchase in record["purchases"]:
                    bought = datetime.fromisoformat(purchase["bought_time"]).date()
                    self.assertLessEqual(bought, date.fromisoformat(leak["leak_date"]))
                if SendMail.TEMPLATES[template_id]["needs_order"]:
                    self.assertTrue(record["purchases"])

    def test_customers_without_vendor_cannot_leak(self):
        customers = [dict(customer, vendor="") for customer in sample_customers()]
        with self.assertRaisesRegex(ValueError, "vendor"):
            SendMail.simulate_leaks(customers, random.Random(1))

    @patch("SendMail.smtplib.SMTP")
    def test_one_message_per_planned_record_via_loopback(self, smtp_class):
        _, planned = SendMail.simulate_leaks(sample_customers(), random.Random(42), run_id="t")
        self.assertEqual(SendMail.send_messages(planned), len(planned))
        smtp_class.assert_called_once_with("127.0.0.1", 1025, timeout=10)
        smtp = smtp_class.return_value.__enter__.return_value
        self.assertEqual(smtp.send_message.call_count, len(planned))
        for call, (record, attacker_id, _, _) in zip(smtp.send_message.call_args_list, planned):
            self.assertEqual(call.kwargs["to_addrs"], [record["email"]])
            self.assertEqual(call.args[0]["X-PPC-Attacker"], attacker_id)

    @patch("SendMail.smtplib.SMTP")
    def test_empty_input_does_not_connect(self, smtp_class):
        self.assertEqual(SendMail.send_messages([]), 0)
        smtp_class.assert_not_called()


if __name__ == "__main__":
    unittest.main()
