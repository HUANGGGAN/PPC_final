"""The brand table in the canary database, ManageBrands.py and Faker.py --brand."""

from contextlib import closing, redirect_stderr, redirect_stdout
from datetime import date, datetime, timedelta, timezone
import io
from pathlib import Path
import random
import sqlite3
import tempfile
import unittest

import Faker as generator
import ManageBrands
import SendMail
import vendors
from db import connect_database, init_customer_db, load_customers, load_registry, read_registry
from DetectSource import infer_sources
from fixtures import build, captured

NEW_BRAND = ["add-brand", "sunrise", "--name", "日出市集", "--domain", "Sunrise-Market.test",
             "--platform", "platform-y", "--payment", "payment-q", "--logistics", "logistics-m"]


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = ManageBrands.main(argv)
    return code, out.getvalue(), err.getvalue()


class RegistryTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.db = Path(self.directory.name) / "customers.db"
        self.emails = Path(self.directory.name) / "emails.txt"

    def tearDown(self):
        vendors.reset_registry()
        self.directory.cleanup()

    def test_new_database_gets_the_default_table(self):
        with closing(connect_database(self.db)) as connection:
            init_customer_db(connection)
            init_customer_db(connection)  # a second run must not duplicate anything
            loaded = read_registry(connection)
        self.assertEqual(list(loaded[0]), list(vendors.DEFAULT_VENDORS))
        self.assertEqual(list(loaded[1]), list(vendors.DEFAULT_SUPPLIERS))
        self.assertEqual(loaded[2]["platform-x"], {"yunfan-shop.test"})
        self.assertTrue(load_registry(self.db))
        self.assertEqual(vendors.brand_ids(), tuple(vendors.DEFAULT_VENDORS))

    def test_old_database_without_the_tables_keeps_the_defaults(self):
        with closing(sqlite3.connect(self.db)) as connection:
            connection.execute("CREATE TABLE customers (id INTEGER PRIMARY KEY)")
            connection.commit()
        vendors.VENDORS.pop("bluewhale")
        self.assertFalse(load_registry(self.db))
        self.assertIn("bluewhale", vendors.VENDORS)

    def test_add_brand_without_changing_code(self):
        code, out, _ = run(["--db", str(self.db), *NEW_BRAND, "--joined", "2026-06-01"])
        self.assertEqual(code, 0)
        self.assertIn("shared with dawnlife, dolphin3c", out)
        vendors.reset_registry()
        load_registry(self.db)
        self.assertEqual(vendors.brand_ids()[-1], "sunrise")
        self.assertEqual(vendors.VENDORS["sunrise"]["domain"], "sunrise-market.test")  # stored lower case
        self.assertEqual(vendors.VENDORS["sunrise"]["joined"], "2026-06-01")
        self.assertIn("sunrise", vendors.brands_using("platform-y"))
        self.assertEqual(vendors.sender_domains("sunrise"), {"sunrise-market.test"})
        self.assertEqual(vendors.source_ids()[:6], tuple(vendors.DEFAULT_VENDORS) + ("sunrise",))

    def test_rejected_brands(self):
        same_suppliers = ["add-brand", "copycat", "--name", "複製", "--domain", "copy.test",
                          "--platform", "platform-y", "--payment", "payment-q", "--logistics", "logistics-l"]
        code, _, err = run(["--db", str(self.db), *same_suppliers])
        self.assertEqual(code, 1)
        self.assertIn("dawnlife already uses the same three suppliers", err)
        problems = vendors.check_brand("Bad ID", "", "no-dot", {"platform": "payment-p", "payment": "payment-q",
                                                                "logistics": "nobody"})
        text = " ".join(problems)
        for part in ("lower-case", "display name", "valid domain", "payment supplier, not platform",
                     "unknown logistics"):
            self.assertIn(part, text)
        self.assertIn("already used", " ".join(vendors.check_brand("platform-x", "x", "x.test", {})))
        future = (datetime.now(timezone.utc).date() + timedelta(days=2)).isoformat()
        self.assertEqual(run(["--db", str(self.db), *NEW_BRAND, "--joined", future])[0], 1)

    def test_add_supplier_and_sender_domains(self):
        supplier = ["add-supplier", "platform-z", "--role", "platform", "--name", "極光開店",
                    "--id-prefix", "JG", "--domain", "aurora-shop.test"]
        self.assertEqual(run(["--db", str(self.db), *supplier])[0], 0)
        self.assertEqual(run(["--db", str(self.db), "add-supplier", "pay-z", "--role", "payment", "--name",
                              "重複", "--id-prefix", "JG", "--domain", "z.test"])[0], 1)
        self.assertEqual(run(["--db", str(self.db), "allow-sender", "bluewhale", "--domain",
                              "news.bluewhale-mail.test"])[0], 0)
        self.assertEqual(run(["--db", str(self.db), "allow-sender", "nobody", "--domain", "x.test"])[0], 1)
        self.assertEqual(run(["--db", str(self.db), "allow-sender", "bluewhale", "--domain", "bad domain"])[0], 1)
        load_registry(self.db)
        self.assertEqual(vendors.SUPPLIERS["platform-z"]["role"], "platform")
        self.assertEqual(vendors.sender_domains("bluewhale"), {"bluewhale-shop.test", "news.bluewhale-mail.test"})
        self.assertEqual(run(["--db", str(self.db), "remove-sender", "bluewhale", "--domain",
                              "news.bluewhale-mail.test"])[0], 0)
        load_registry(self.db)
        self.assertEqual(vendors.sender_domains("bluewhale"), {"bluewhale-shop.test"})
        code, out, _ = run(["--db", str(self.db), "list"])
        self.assertEqual(code, 0)
        self.assertIn("platform-z", out)

    def test_canaries_for_one_brand_start_when_it_joined(self):
        joined = datetime.now(timezone.utc).date() - timedelta(days=60)
        run(["--db", str(self.db), *NEW_BRAND, "--joined", joined.isoformat()])
        generator.generate_customers(30, self.db, self.emails, seed=1)
        made = generator.generate_customers(25, self.db, self.emails, seed=2, brand="sunrise")
        self.assertEqual({c["vendor"] for c in made}, {"sunrise"})
        customers = load_customers(self.db)
        self.assertEqual(len(customers), 55)
        for customer in customers:
            if customer["vendor"] == "sunrise":  # also those made for every brand at once
                self.assertGreaterEqual(date.fromisoformat(customer["registration_date"]), joined)
                for order in customer["purchases"]:
                    self.assertTrue(order["order_id"].startswith("XD"))     # platform-y
                    self.assertTrue(order["payment_txn"].startswith("AX"))  # payment-q
        since = datetime.now(timezone.utc).date() - timedelta(days=10)
        later = generator.generate_customers(5, self.db, self.emails, seed=3, brand="dawnlife", since=since)
        self.assertTrue(all(date.fromisoformat(c["registration_date"]) >= since for c in later))
        with self.assertRaises(ValueError):
            generator.generate_customers(1, self.db, self.emails, brand="nobody")

    def test_analysis_covers_a_new_brand(self):
        run(["--db", str(self.db), *NEW_BRAND, "--joined", "2024-01-01"])
        generator.generate_customers(120, self.db, self.emails, seed=5)
        load_registry(self.db)
        customers = load_customers(self.db)
        scenario, planned = SendMail.simulate_leaks(customers, random.Random(1), sources=["platform-y"])
        self.assertIn("sunrise", vendors.source_info("platform-y")[2])
        rows = [captured(build(item), n) for n, item in enumerate(planned)]
        sources, _ = infer_sources(rows, customers)
        self.assertIn("sunrise", scenario["leaks"][0]["brands"])
        self.assertIn("sunrise", {b for s in sources for b in s["hit_brands"]})
        self.assertEqual(sources[0]["source"], "platform-y")


if __name__ == "__main__":
    unittest.main()
