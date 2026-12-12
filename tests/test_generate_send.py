from datetime import date, datetime, timezone
import io
import json
from pathlib import Path
import random
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import Faker as generator
import SendMail
from db import load_customers
from fixtures import full_record, pick, sample_customers, simulate
from vendors import (CANARY_KINDS, HOLDINGS, SUPPLIERS, VENDORS, brand_ids,
                     brands_using, source_info)


class SupplierTableTests(unittest.TestCase):
    def test_every_supplier_is_shared_and_brands_overlap_little(self):
        for supplier in SUPPLIERS:
            self.assertGreaterEqual(len(brands_using(supplier)), 2, supplier)
        for n, first in enumerate(brand_ids()):
            for second in brand_ids()[n + 1:]:
                shared = set(VENDORS[first]["suppliers"].values()) & set(VENDORS[second]["suppliers"].values())
                self.assertLessEqual(len(shared), 2, (first, second))

    def test_source_info(self):
        self.assertEqual(source_info("bluewhale"), ("brand", "藍鯨購物", ["bluewhale"]))
        role, _, brands = source_info("platform-x")
        self.assertEqual((role, brands), ("platform", ["bluewhale", "galaxymall", "maplestore"]))
        with self.assertRaises(ValueError):
            source_info("nobody")


class CustomerGenerationTests(unittest.TestCase):
    def test_kinds_orders_ids_and_times(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "customers.db"
            email_list = Path(directory) / "emails.txt"
            generator.generate_customers(40, database, email_list, seed=42)
            generator.generate_customers(10, database, email_list, seed=7)
            customers = load_customers(database)
            self.assertEqual(len(customers), 50)
            emails = [customer["email"] for customer in customers]
            self.assertEqual(len(set(emails)), 50)
            self.assertEqual(email_list.read_text().splitlines(), emails)
            self.assertEqual({c["kind"] for c in customers}, set(CANARY_KINDS))
            now = datetime.now(timezone.utc)
            for customer in customers:
                self.assertIn(customer["vendor"], brand_ids())
                self.assertTrue(customer["phone"].startswith("0900-"))
                if customer["kind"] == "member_only":
                    self.assertEqual(customer["purchases"], [])
                    continue
                self.assertGreaterEqual(len(customer["purchases"]), 1)
                suppliers = {role: SUPPLIERS[s] for role, s in VENDORS[customer["vendor"]]["suppliers"].items()}
                registered = date.fromisoformat(customer["registration_date"])
                for order in customer["purchases"]:
                    ordered = datetime.fromisoformat(order["bought_time"])
                    paid = datetime.fromisoformat(order["paid_at"])
                    self.assertGreaterEqual(ordered.date(), registered)
                    self.assertGreater(paid, ordered)
                    self.assertTrue(order["order_id"].startswith(suppliers["platform"]["id_prefix"]))
                    self.assertTrue(order["payment_txn"].startswith(suppliers["payment"]["id_prefix"]))
                    if customer["kind"] == "paid_cancelled":
                        self.assertEqual(order["status"], "cancelled")
                        self.assertIsNone(order["shipped_at"])
                        self.assertIsNone(order["tracking_no"])
                    else:
                        shipped = datetime.fromisoformat(order["shipped_at"])
                        self.assertGreater(shipped, paid)
                        self.assertLessEqual(shipped, now)
                        self.assertTrue(order["tracking_no"].startswith(suppliers["logistics"]["id_prefix"]))
                    if customer["kind"] == "gift":
                        self.assertNotEqual(order["recipient_name"], customer["name"])
                    else:
                        self.assertEqual(order["recipient_name"], customer["name"])

    def test_old_database_gains_new_columns(self):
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
            customers = load_customers(database)
            self.assertEqual((customers[0]["vendor"], customers[0]["kind"]), ("", ""))
            self.assertTrue(all(c["kind"] in CANARY_KINDS for c in customers[1:]))

    def test_export_cannot_overwrite_database(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "customers.db"
            with self.assertRaisesRegex(ValueError, "different files"):
                generator.generate_customers(1, path, path)
            self.assertFalse(path.exists())


class LeakTests(unittest.TestCase):
    def setUp(self):
        self.customers = sample_customers()

    def test_known_since_follows_kind_and_role(self):
        member = pick(self.customers, "bluewhale", "member_only")
        cancelled = pick(self.customers, "bluewhale", "paid_cancelled")
        buyer = pick(self.customers, "bluewhale", "buyer")
        registered = date.fromisoformat(member["registration_date"])
        self.assertEqual(SendMail.known_since(member, "platform"), registered)
        self.assertIsNone(SendMail.known_since(member, "payment"))
        self.assertIsNone(SendMail.known_since(cancelled, "logistics"))
        self.assertEqual(SendMail.known_since(buyer, "payment"),
                         date.fromisoformat(buyer["purchases"][0]["paid_at"][:10]))
        self.assertEqual(SendMail.known_since(buyer, "logistics"),
                         date.fromisoformat(buyer["purchases"][0]["shipped_at"][:10]))

    def test_each_party_leaks_only_what_it_holds(self):
        gift = pick(self.customers, "galaxymall", "gift")
        later = date(2099, 1, 1)
        logistics = SendMail.leaked_record(gift, "logistics", later)
        self.assertIsNone(logistics["name"])
        self.assertEqual(set(logistics["purchases"][0]),
                         {"recipient_name", "recipient_phone", "address", "tracking_no"})
        self.assertNotEqual(logistics["purchases"][0]["recipient_name"], gift["name"])
        payment = SendMail.leaked_record(gift, "payment", later)
        self.assertEqual(payment["name"], gift["name"])
        self.assertNotIn("address", payment["purchases"][0])
        self.assertNotIn("ID", payment["purchases"][0])
        for role in ("payment", "logistics"):
            record = SendMail.leaked_record(gift, role, later)
            for order in record["purchases"]:
                self.assertTrue(set(order) - {"ID", "bought_time", "paid_at"} <= HOLDINGS[role] | {"ID"})
        members = SendMail.leaked_record(gift, "platform", later, "members")
        self.assertEqual(members["purchases"], [])
        # Orders the party had not seen by the leak date are not in the leak.
        early = SendMail.leaked_record(gift, "platform", date.fromisoformat(gift["registration_date"]))
        self.assertEqual(early["purchases"], [])

    def test_supplier_leak_exposes_every_brand_using_it(self):
        scenario, planned = SendMail.simulate_leaks(self.customers, random.Random(1), sources=["platform-x"])
        leak = scenario["leaks"][0]
        self.assertEqual((leak["role"], leak["source"]), ("platform", "platform-x"))
        self.assertGreater(len(leak["brands"]), 1)
        self.assertTrue(set(leak["brands"]) <= set(brands_using("platform-x")))
        by_id = {c["id"]: c for c in self.customers}
        self.assertTrue(all(by_id[i]["vendor"] in brands_using("platform-x") for i in leak["customer_ids"]))
        self.assertEqual(set(leak["brand_waves"].values()), {1, 2})

    def test_planned_messages_respect_holdings_dates_needs_and_waves(self):
        by_id = {c["id"]: c for c in self.customers}
        stories_by_role = {}
        for seed in range(40):
            scenario, planned = SendMail.simulate_leaks(self.customers, random.Random(seed), 3, "t")
            leaks = {leak["leak_id"]: leak for leak in scenario["leaks"]}
            self.assertTrue(planned)
            for item in planned:
                leak, record = leaks[item["leak_id"]], item["record"]
                customer = by_id[record["id"]]
                self.assertIn(record["id"], leak["customer_ids"])
                self.assertEqual(customer["kind"] in CANARY_KINDS and leak["role"] in CANARY_KINDS[customer["kind"]], True)
                self.assertLessEqual(SendMail.known_since(customer, leak["role"]),
                                     date.fromisoformat(leak["leak_date"]))
                self.assertIn(item["script"], SendMail.ATTACKERS[item["attacker"]]["scripts"])
                self.assertTrue(SendMail.script_fits(record, item["script"]))
                self.assertIn(item["cta"], SendMail.SCRIPTS[item["script"]]["ctas"])
                self.assertEqual(item["wave"], leak["brand_waves"][record["vendor"]])
                stories_by_role.setdefault(leak["role"], set()).add(SendMail.SCRIPTS[item["script"]]["story"])
        # The story does not follow the source: payment data is also used for
        # brand customer-service and compensation stories, and so on.
        for role, stories in stories_by_role.items():
            self.assertTrue(stories - {role, "brand_cs" if role in ("brand", "platform") else role}, role)

    def test_customers_without_brand_or_kind_cannot_leak(self):
        customers = [dict(c, kind="") for c in self.customers]
        with self.assertRaisesRegex(ValueError, "canary kind"):
            SendMail.simulate_leaks(customers, random.Random(1))


class MessageTests(unittest.TestCase):
    def setUp(self):
        customers = sample_customers()
        self.record = full_record(pick(customers, "bluewhale", "gift"))

    def test_every_script_and_attacker_builds_a_safe_filled_message(self):
        subjects = set()
        for script_id, script in SendMail.SCRIPTS.items():
            for attacker_id in SendMail.ATTACKERS:
                for cta in SendMail._ctas(attacker_id, script_id):
                    for variant in range(len(script["variants"])):
                        message = SendMail.build_message(self.record, script_id, attacker_id, "leak-1", variant, cta)
                        subjects.add(str(message["Subject"]))
                        body = message.get_content()
                        self.assertNotIn("{", body + str(message["Subject"]))
                        self.assertTrue(message["From"].addresses[0].domain.endswith(".test"))
                        self.assertEqual(message["X-PPC-Template"], script_id)
                        self.assertEqual(message["X-PPC-Story"], script["story"])
                        self.assertIn("PPC 本機釣魚郵件演練", body)
                        self.assertIn(message["To"].addresses[0].display_name, body)
                        expected = {"callback": SendMail.ATTACKERS[attacker_id]["callback"],
                                    "line": SendMail.ATTACKERS[attacker_id]["line_id"], "link": ".test/"}[cta]
                        self.assertIn(expected, body)
        self.assertGreater(len(subjects), len(SendMail.SCRIPTS))

    def test_logistics_scripts_greet_the_gift_recipient(self):
        message = SendMail.build_message(self.record, "parcel-unclaimed", "attacker-b")
        recipient = self.record["purchases"][0]["recipient_name"]
        self.assertEqual(message["To"].addresses[0].display_name, recipient)
        self.assertIn(recipient, message.get_content())

    def test_missing_fields_are_refused(self):
        logistics = SendMail.leaked_record(pick(sample_customers(), "bluewhale", "gift"), "logistics",
                                           date(2099, 1, 1))
        self.assertFalse(SendMail.script_fits(logistics, "installment-cancellation"))
        with self.assertRaises(ValueError):
            SendMail.build_message(logistics, "installment-cancellation", "attacker-a")

    def test_attackers_differ_in_sender_and_time_zone(self):
        sent_at = datetime(2026, 1, 1, tzinfo=timezone.utc)
        senders, zones = set(), set()
        for attacker_id in SendMail.ATTACKERS:
            message = SendMail.build_message(self.record, "refund-verification" if attacker_id != "attacker-b"
                                             else "account-security", attacker_id, sent_at=sent_at)
            senders.add(str(message["From"]))
            zones.add(message["Date"].datetime.utcoffset())
        self.assertEqual(len(senders), len(SendMail.ATTACKERS))
        self.assertEqual(len(zones), len(SendMail.ATTACKERS))

    @patch("SendMail.smtplib.SMTP")
    def test_one_message_per_planned_item_via_loopback(self, smtp_class):
        _, _, planned, _, _ = simulate(42)
        self.assertEqual(SendMail.send_messages(planned), len(planned))
        smtp_class.assert_called_once_with("127.0.0.1", 1025, timeout=10)
        smtp = smtp_class.return_value.__enter__.return_value
        for call, item in zip(smtp.send_message.call_args_list, planned):
            self.assertEqual(call.kwargs["to_addrs"], [item["record"]["email"]])
            self.assertEqual(call.args[0]["X-PPC-Wave"], str(item["wave"]))

    @patch("SendMail.smtplib.SMTP")
    def test_empty_input_does_not_connect(self, smtp_class):
        self.assertEqual(SendMail.send_messages([]), 0)
        smtp_class.assert_not_called()


class PlanCommandLineTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        root = Path(self.directory.name)
        self.db, self.plan, self.log = root / "customers.db", root / "plan.json", root / "truth.jsonl"
        generator.generate_customers(80, self.db, root / "emails.txt", seed=3)

    def run_main(self, *args):
        with patch("sys.stdout", new_callable=io.StringIO), patch("sys.stderr", new_callable=io.StringIO):
            return SendMail.main(["--db", str(self.db), "--scenario-log", str(self.log), *args])

    @patch("SendMail.smtplib.SMTP")
    def test_waves_are_sent_once_each_from_one_saved_plan(self, smtp_class):
        smtp = smtp_class.return_value.__enter__.return_value
        common = ["--seed", "1", "--source", "platform-x", "--plan", str(self.plan)]
        self.assertEqual(self.run_main(*common, "--wave", "1"), 0)
        plan = json.loads(self.plan.read_text(encoding="utf-8"))
        first = sum(1 for item in plan["planned"] if item["wave"] == 1)
        self.assertEqual(smtp.send_message.call_count, first)
        self.assertEqual(plan["sent_waves"], [1])
        self.assertEqual(len(self.log.read_text(encoding="utf-8").splitlines()), 1)
        self.assertEqual(self.run_main(*common, "--wave", "1"), 1)  # already sent
        self.assertEqual(self.run_main("--plan", str(self.plan), "--wave", "2"), 0)
        self.assertEqual(smtp.send_message.call_count, len(plan["planned"]))
        self.assertEqual(json.loads(self.plan.read_text(encoding="utf-8"))["sent_waves"], [1, 2])
        self.assertEqual(len(self.log.read_text(encoding="utf-8").splitlines()), 1)

    @patch("SendMail.smtplib.SMTP")
    def test_dry_run_writes_and_sends_nothing(self, smtp_class):
        self.assertEqual(self.run_main("--seed", "1", "--plan", str(self.plan), "--dry-run"), 0)
        self.assertFalse(self.plan.exists())
        self.assertFalse(self.log.exists())
        smtp_class.assert_not_called()

    def test_wave_needs_a_plan(self):
        with self.assertRaises(SystemExit):
            self.run_main("--wave", "1")


if __name__ == "__main__":
    unittest.main()
