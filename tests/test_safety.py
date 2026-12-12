"""Simulated mail can only ever reach reserved test domains."""

from pathlib import Path
import random
import tempfile
import unittest
from unittest import mock

import Faker as generator
import SendMail
import vendors
from db import load_customers
from fixtures import sample_customers as customers


class ReservedDomainTests(unittest.TestCase):
    def tearDown(self):
        vendors.reset_registry()

    def test_generated_canaries_use_reserved_domains_and_no_marker(self):
        with tempfile.TemporaryDirectory() as directory:
            db = Path(directory) / "customers.db"
            generator.generate_customers(100, db, Path(directory) / "emails.txt", seed=1)
            emails = [c["email"] for c in load_customers(db)]
        self.assertEqual(len(set(emails)), 100)
        for email in emails:
            self.assertTrue(email.endswith(vendors.CANARY_MAIL_DOMAINS), email)
            self.assertFalse(email.startswith("ppc."), email)
            vendors.check_simulation_address(email)

    def test_check_accepts_only_reserved_top_level_domains(self):
        for good in ("a@yunmail.test", "a@mail.example", "a@x.invalid", "a@SUB.Lanpost.TEST."):
            vendors.check_simulation_address(good)
        for bad in ("a@gmail.com", "a@test.com", "a@example.com", "no-at-sign", "a@test"):
            with self.assertRaises(ValueError, msg=bad):
                vendors.check_simulation_address(bad)

    def test_sending_refuses_a_real_domain_before_connecting(self):
        records = customers()
        records[3] = dict(records[3], email="someone@gmail.com")
        _, planned = SendMail.simulate_leaks(records, random.Random(1), sources=["platform-x"])
        planned = [dict(item, record=dict(item["record"], email="someone@gmail.com")) for item in planned]
        with mock.patch.object(SendMail.smtplib, "SMTP") as smtp, self.assertRaises(ValueError):
            SendMail.send_messages(planned)
        smtp.assert_not_called()

    def test_notices_refuse_a_real_domain_before_connecting(self):
        records = [dict(c, email="someone@yahoo.com") for c in customers()]
        notices = SendMail.plan_notices(records, random.Random(1), 3)
        with mock.patch.object(SendMail.smtplib, "SMTP") as smtp, self.assertRaises(ValueError):
            SendMail.send_notices(notices)
        smtp.assert_not_called()


if __name__ == "__main__":
    unittest.main()
