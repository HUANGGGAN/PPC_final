"""Source inference and cross-brand alert tests on simulated mail; no Mailpit needed."""

from contextlib import closing, redirect_stdout
from datetime import date
import io
import json
from pathlib import Path
import tempfile
import unittest

import DetectSource
import SendMail
from db import connect_database, init_customer_db, init_mail_db
from fixtures import captured, full_record, pick, sample_customers, simulate, truth
from vendors import brands_using, order_seen


LATER = date(2099, 1, 1)


def delivered(planned):
    return {(item["leak_id"], item["record"]["vendor"]) for item in planned}


def candidates(customer, record, script, attacker, cta=None):
    message = captured(SendMail.build_message(record, script, attacker, cta=cta))
    return DetectSource.message_evidence(message, customer)


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.customers = sample_customers()

    def test_evidence_never_rules_out_the_true_source(self):
        by_id = {c["id"]: c for c in self.customers}
        for leaks in (1, 2, 3):
            for seed in range(40):
                _, _, planned, rows, _ = simulate(seed, self.customers, leaks=leaks)
                for row, item in zip(rows, planned):
                    evidence = DetectSource.message_evidence(row, by_id[item["record"]["id"]])
                    self.assertIn(item["source"], evidence["candidates"], (leaks, seed, item["script"]))

    def test_member_only_canary_rules_out_payment_and_logistics(self):
        member = pick(self.customers, "bluewhale", "member_only")
        record = SendMail.leaked_record(member, "platform", LATER, "members")
        evidence = candidates(member, record, "account-security", "attacker-b")
        self.assertEqual(set(evidence["candidates"]), {"bluewhale", "platform-x"})
        self.assertTrue(any("member_only" in text for text, *_ in evidence["reasons"]))

    def test_cancelled_order_rules_out_logistics(self):
        cancelled = pick(self.customers, "galaxymall", "paid_cancelled")
        record = SendMail.leaked_record(cancelled, "payment", LATER)
        evidence = candidates(cancelled, record, "recurring-charge", "attacker-c")
        self.assertEqual(set(evidence["candidates"]), {"galaxymall", "platform-x", "payment-q"})
        self.assertIn("amount", evidence["facts"])

    def test_gift_recipient_rules_out_payment_and_buyer_name_rules_out_logistics(self):
        gift = pick(self.customers, "dawnlife", "gift")
        shipped = SendMail.leaked_record(gift, "logistics", LATER)
        by_recipient = candidates(gift, shipped, "parcel-unclaimed", "attacker-b")
        self.assertEqual(set(by_recipient["candidates"]), {"dawnlife", "platform-y", "logistics-l"})
        paid = SendMail.leaked_record(gift, "payment", LATER)
        by_buyer = candidates(gift, paid, "account-security", "attacker-c")
        self.assertEqual(set(by_buyer["candidates"]), {"dawnlife", "platform-y", "payment-q"})

    def test_quoted_item_leaves_only_brand_and_platform(self):
        buyer = pick(self.customers, "dolphin3c", "buyer")
        evidence = candidates(buyer, full_record(buyer), "installment-cancellation", "attacker-a")
        self.assertEqual(set(evidence["candidates"]), {"dolphin3c", "platform-y"})
        self.assertIn("items", evidence["facts"])

    def test_amount_without_its_payment_method_is_not_evidence(self):
        buyer = pick(self.customers, "bluewhale", "buyer")
        evidence = candidates(buyer, full_record(buyer), "refund-verification", "attacker-c", "link")
        self.assertNotIn("amount", evidence["facts"])
        self.assertEqual(len(evidence["candidates"]), 4)

    def test_window_uses_the_date_that_party_first_held_the_data(self):
        buyer = pick(self.customers, "bluewhale", "buyer")
        record = SendMail.leaked_record(buyer, "logistics", LATER)
        evidence = candidates(buyer, record, "address-error", "attacker-b")
        shipped = order_seen(buyer["purchases"][0], "logistics")
        self.assertEqual(evidence["candidates"]["logistics-l"], shipped)
        self.assertEqual(evidence["candidates"]["platform-x"], order_seen(buyer["purchases"][0], "platform"))
        self.assertLess(evidence["candidates"]["platform-x"], shipped)


class InferenceTests(unittest.TestCase):
    def setUp(self):
        self.customers = sample_customers()

    def test_a_single_leak_is_inferred_or_tied_never_wrong(self):
        for seed in range(60):
            _, scenario, planned, rows, _ = simulate(seed, self.customers, leaks=1)
            sources, _ = DetectSource.infer_sources(rows, self.customers)
            results, _ = DetectSource.evaluate_sources(sources, [scenario], delivered(planned))
            self.assertIn(results[0]["status"], ("top", "tied"), (seed, results, sources[0]["source"]))
            self.assertTrue(all(s["consistent"] for s in sources))

    def test_shared_platform_explains_wave_one_and_alerts_the_waiting_brand(self):
        for seed in range(40):
            _, scenario, planned, rows, _ = simulate(seed, self.customers, sources=["platform-x"])
            wave_one = [row for row, item in zip(rows, planned) if item["wave"] == 1]
            hit = {item["record"]["vendor"] for item in planned if item["wave"] == 1}
            if len(hit) >= 2:
                break
        else:
            self.fail("no seed hit two brands in wave 1")
        sources, _ = DetectSource.infer_sources(wave_one, self.customers)
        top = sources[0]
        self.assertEqual((top["source"], top["basis"], top["alternatives"]), ("platform-x", "shared supplier", []))
        self.assertEqual(set(top["hit_brands"]), hit)
        self.assertEqual(top["separate_leaks"], top["hit_brands"])
        waiting = set(brands_using("platform-x")) - hit
        self.assertEqual({a["brand"] for a in top["alerts"]}, waiting)
        results, alert_rows = DetectSource.evaluate_sources(
            sources, [scenario], delivered([item for item in planned if item["wave"] == 1]))
        self.assertEqual(results[0]["status"], "top")
        self.assertTrue(alert_rows and all(row["correct"] for row in alert_rows))
        output = io.StringIO()
        with redirect_stdout(output):
            DetectSource.print_report(sources, {"messages": 1, "explained": 1, "contradictory": 0, "unknown": 0})
        text = output.getvalue()
        self.assertIn("Cross-brand alerts", text)
        self.assertIn("also possible: separate leaks", text)

    def test_one_brand_hit_is_ambiguous_and_its_alerts_say_so(self):
        _, scenario, planned, rows, _ = simulate(4, self.customers, sources=["bluewhale"])
        sources, _ = DetectSource.infer_sources(rows, self.customers)
        top = sources[0]
        self.assertEqual(top["source"], "bluewhale")
        self.assertIn("platform-x", top["alternatives"])
        self.assertEqual(top["basis"], "ambiguous")
        self.assertTrue(top["alerts"])
        self.assertTrue(all(alert["basis"] == "ambiguous" for alert in top["alerts"]))

    def test_mail_before_the_party_could_hold_the_data_is_inconsistent(self):
        buyer = pick(self.customers, "bluewhale", "buyer")
        message = SendMail.build_message(full_record(buyer), "installment-cancellation", "attacker-a")
        early = captured(message, received_at=buyer["registration_date"] + "T00:00:00+00:00")
        sources, _ = DetectSource.infer_sources([early], self.customers)
        self.assertFalse(sources[0]["consistent"])
        output = io.StringIO()
        with redirect_stdout(output):
            DetectSource.print_report(sources, {"messages": 1, "explained": 1, "contradictory": 0, "unknown": 0})
        self.assertIn("INCONSISTENT", output.getvalue())

    def test_separate_brand_leaks_with_different_attackers_are_not_merged(self):
        for seed in range(80):
            _, scenario, planned, rows, _ = simulate(seed, self.customers, sources=["bluewhale", "galaxymall"])
            attackers = {}
            for item in planned:
                attackers.setdefault(item["record"]["vendor"], set()).add(item["attacker"])
            if len(attackers) == 2 and not (attackers["bluewhale"] & attackers["galaxymall"]):
                break
        else:
            self.fail("no seed gave the two brands different attackers")
        sources, _ = DetectSource.infer_sources(rows, self.customers)
        self.assertFalse(any(s["source"] == "platform-x" and len(s["hit_brands"]) == 2 for s in sources), sources)
        results, _ = DetectSource.evaluate_sources(sources, [scenario], delivered(planned))
        self.assertTrue(all(row["status"] in ("top", "tied") for row in results), results)
        splits = [item for s in sources for item in s["evidence_items"] if item["kind"] == "split"]
        self.assertTrue(splits and splits[0]["sources"] == ["platform-x"], splits)

    def test_shared_leak_checks_halve_wrong_sources_for_two_leaks(self):
        # 20 canaries per brand, as in the experiment baseline; with very few
        # canaries a missed brand is not unlikely enough to split a shared leak.
        customers = sample_customers(count=100)

        def wrong(checks):
            DetectSource.CHECKS = checks
            count = 0
            for seed in range(40):
                _, scenario, planned, rows, _ = simulate(seed, customers, leaks=2)
                sources, _ = DetectSource.infer_sources(rows, customers)
                results, _ = DetectSource.evaluate_sources(sources, [scenario], delivered(planned))
                count += sum(row["status"] == "wrong" for row in results)
            return count
        try:
            without, with_checks = wrong(()), wrong(("attacker", "time"))
        finally:
            DetectSource.CHECKS = ("attacker", "time")
        self.assertGreater(without, 0)
        self.assertLessEqual(with_checks * 2, without, (without, with_checks))

    def test_a_real_shared_leak_is_not_split(self):
        for seed in range(40):
            _, _, planned, rows, _ = simulate(seed, self.customers, sources=["platform-x"])
            sources, _ = DetectSource.infer_sources(rows, self.customers)
            self.assertEqual(sources[0]["source"], "platform-x", seed)
            self.assertFalse(any(item["kind"] == "split" for item in sources[0]["evidence_items"]), seed)

    def test_unreached_leak_is_not_scored(self):
        _, scenario, _, _, _ = simulate(1, self.customers, sources=["logistics-m"])
        results, _ = DetectSource.evaluate_sources([], [scenario], set())
        self.assertEqual(results[0]["status"], "not reached")

    def test_command_line_reads_databases_and_truth(self):
        customers, scenario, planned, rows, messages = simulate(2, sources=["platform-x"])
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
                code = DetectSource.main(["--customers-db", str(customers_db), "--emails-db", str(emails_db),
                                          "--truth", str(truth_log)])
            self.assertEqual(code, 0)
            text = output.getvalue()
            self.assertIn("[P1] platform-x", text)
            self.assertIn("at platform-x: inferred", text)


if __name__ == "__main__":
    unittest.main()
