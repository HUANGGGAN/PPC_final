from datetime import date, datetime, timezone
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import Faker as generator
import SendMail
from db import load_customers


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
                registered = date.fromisoformat(customer["registration_date"])
                self.assertIn(customer["email"].split("@")[1], generator.EMAIL_DOMAINS)
                self.assertGreaterEqual(len(customer["purchases"]), 1)
                for purchase in customer["purchases"]:
                    self.assertEqual(set(purchase), {"ID", "bought_time"})
                    bought = datetime.fromisoformat(purchase["bought_time"])
                    self.assertGreaterEqual(bought.date(), registered)
                    self.assertLessEqual(bought, datetime.now(timezone.utc))

    def test_export_cannot_overwrite_database(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "customers.db"
            with self.assertRaisesRegex(ValueError, "different files"):
                generator.generate_customers(1, path, path)
            self.assertFalse(path.exists())


class SenderTests(unittest.TestCase):
    def setUp(self):
        self.customer = {
            "name": "王小明",
            "email": "ppc.synthetic@gmail.com",
            "purchases": [{"ID": "SKU-1001", "bought_time": "2026-01-02T03:04:05+00:00"}],
        }

    def test_three_distinct_templates_preserve_customer_information(self):
        subjects = set()
        for index in range(3):
            message = SendMail.build_message(self.customer, index)
            subjects.add(str(message["Subject"]))
            self.assertEqual(message["To"].addresses[0].addr_spec, self.customer["email"])
            self.assertEqual(message["X-PPC-Simulation"], "true")
            body = message.get_content()
            self.assertIn(self.customer["name"], body)
            self.assertIn("SKU-1001", body)
            self.assertIn("2026-01-02T03:04:05+00:00", body)
            self.assertIn(".test/", body)
        self.assertEqual(len(subjects), 3)

    @patch("SendMail.smtplib.SMTP")
    def test_one_message_per_customer_via_loopback(self, smtp_class):
        customers = [dict(self.customer, email=f"ppc.{index}@gmail.com") for index in range(12)]
        self.assertEqual(SendMail.send_messages(customers, seed=42), 12)
        smtp_class.assert_called_once_with("127.0.0.1", 1025, timeout=10)
        smtp = smtp_class.return_value.__enter__.return_value
        self.assertEqual(smtp.send_message.call_count, len(customers))
        chosen_templates = set()
        for call, customer in zip(smtp.send_message.call_args_list, customers):
            message = call.args[0]
            self.assertEqual(call.kwargs["to_addrs"], [customer["email"]])
            chosen_templates.add(message["X-PPC-Template"])
        self.assertEqual(len(chosen_templates), 3)

    @patch("SendMail.smtplib.SMTP")
    def test_empty_input_does_not_connect(self, smtp_class):
        self.assertEqual(SendMail.send_messages([]), 0)
        smtp_class.assert_not_called()


if __name__ == "__main__":
    unittest.main()
