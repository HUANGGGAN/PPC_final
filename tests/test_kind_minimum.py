"""Faker.py gives every brand a minimum number of canaries of each kind."""

from collections import Counter
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
import io
from pathlib import Path
import random
import tempfile
import unittest

import Faker as generator
import ManageBrands
import vendors
from db import load_customers

KINDS = tuple(generator.KIND_WEIGHTS)


def kinds_by_brand(db):
    return Counter((c["vendor"], c["kind"]) for c in load_customers(db))


class KindMinimumTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.db = Path(self.directory.name) / "customers.db"
        self.emails = Path(self.directory.name) / "emails.txt"

    def tearDown(self):
        vendors.reset_registry()
        self.directory.cleanup()

    def test_every_brand_gets_the_minimum_of_every_kind(self):
        report = {}
        generator.generate_customers(150, self.db, self.emails, seed=42, report=report)
        counts = kinds_by_brand(self.db)
        for brand in vendors.brand_ids():
            for kind in KINDS:
                self.assertGreaterEqual(counts[(brand, kind)], generator.MIN_PER_KIND, (brand, kind))
        self.assertEqual(report["short"], {})
        self.assertEqual(sum(counts.values()), 150)

    def test_the_minimum_holds_for_many_seeds(self):
        for seed in range(20):
            with self.subTest(seed=seed):
                db = Path(self.directory.name) / f"c{seed}.db"
                generator.generate_customers(100, db, self.emails, seed=seed)
                counts = kinds_by_brand(db)
                self.assertEqual(min(counts[(b, k)] for b in vendors.brand_ids() for k in KINDS),
                                 generator.MIN_PER_KIND)

    def test_ordered_kinds_have_orders_and_member_only_has_none(self):
        generator.generate_customers(100, self.db, self.emails, seed=3)
        for customer in load_customers(self.db):
            if customer["kind"] == "member_only":
                self.assertEqual(customer["purchases"], [])
            else:
                self.assertTrue(customer["purchases"])
                if customer["kind"] == "paid_cancelled":
                    self.assertTrue(all(o["status"] == "cancelled" for o in customer["purchases"]))

    def test_a_small_count_spreads_evenly_and_reports_the_rest(self):
        report = {}
        brands = len(vendors.brand_ids())
        generator.generate_customers(brands * len(KINDS), self.db, self.emails, seed=1, report=report)
        counts = kinds_by_brand(self.db)
        self.assertTrue(all(counts[(b, k)] == 1 for b in vendors.brand_ids() for k in KINDS))
        self.assertEqual(sum(report["short"].values()), brands * len(KINDS) * (generator.MIN_PER_KIND - 1))

    def test_a_later_run_only_tops_up_what_is_missing(self):
        generator.generate_customers(20, self.db, self.emails, seed=1, min_per_kind=0)
        before = kinds_by_brand(self.db)
        missing = sum(max(0, generator.MIN_PER_KIND - before[(b, k)])
                      for b in vendors.brand_ids() for k in KINDS)
        report = {}
        generator.generate_customers(missing, self.db, self.emails, seed=2, report=report)
        self.assertEqual(report["short"], {})
        after = kinds_by_brand(self.db)
        self.assertEqual(sum(after.values()), 20 + missing)

    def test_one_new_brand_gets_every_kind(self):
        joined = (datetime.now(timezone.utc).date() - timedelta(days=30)).isoformat()
        with redirect_stdout(io.StringIO()):
            ManageBrands.main(["--db", str(self.db), "add-brand", "sunrise", "--name", "日出市集",
                               "--domain", "sunrise-market.test", "--platform", "platform-y",
                               "--payment", "payment-q", "--logistics", "logistics-m", "--joined", joined])
        generator.generate_customers(20, self.db, self.emails, seed=4, brand="sunrise")
        counts = kinds_by_brand(self.db)
        self.assertEqual({k: counts[("sunrise", k)] for k in KINDS}, {k: 5 for k in KINDS})

    def test_zero_turns_the_minimum_off_and_negative_is_rejected(self):
        report = {}
        generator.generate_customers(10, self.db, self.emails, seed=1, min_per_kind=0, report=report)
        self.assertEqual(report["short"], {})
        with self.assertRaises(ValueError):
            generator.generate_customers(1, self.db, self.emails, min_per_kind=-1)
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            generator.main(["--db", str(self.db), "--email-list", str(self.emails), "--min-per-kind", "-1"])

    def test_the_command_warns_when_count_is_too_small(self):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = generator.main(["--db", str(self.db), "--email-list", str(self.emails),
                                   "--count", "4", "--seed", "1"])
        self.assertEqual(code, 0)
        self.assertIn("short of 5 per brand and kind", err.getvalue())

    def test_the_plan_is_shuffled(self):
        counts = {("a", k): 0 for k in KINDS}
        slots = generator.plan_slots(counts, 30, 5, random.Random(0))
        self.assertEqual(Counter(slots)[(None, None)], 10)
        self.assertNotEqual(slots[:20], sorted(slots[:20], key=str))


if __name__ == "__main__":
    unittest.main()
