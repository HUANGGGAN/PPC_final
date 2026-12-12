"""The sender allowlist (legitimate.py) and SendMail.py's simulated legitimate notices."""

import random
import unittest

import incidents
import legitimate
import SendMail
from DetectLeak import attribute_leaks
from fixtures import captured, pick, sample_customers, simulate, truth
from vendors import VENDORS, reset_registry


def notice(customer, role, source=None, order=None):
    brand = customer["vendor"]
    source = source or (brand if role == "brand" else VENDORS[brand]["suppliers"][role])
    return {"record": customer, "role": role, "source": source, "order": order}


def row(message, number=900):
    return captured(message, number)


def with_header(message, name, value):
    del message[name]
    if value is not None:
        message[name] = value
    return message


class AllowlistTests(unittest.TestCase):
    def setUp(self):
        reset_registry()
        self.customers = sample_customers()
        self.by_email = {c["email"].lower(): c for c in self.customers}
        self.buyer = pick(self.customers, "bluewhale", "buyer")
        self.member = pick(self.customers, "bluewhale", "member_only")

    def verdict(self, message):
        return legitimate.classify(row(message), self.by_email)

    def test_notices_only_come_from_parties_that_hold_the_canary(self):
        notices = SendMail.plan_notices(self.customers, random.Random(3), 300)
        self.assertEqual({n["role"] for n in notices}, {"brand", "platform", "payment", "logistics"})
        for item in notices:
            customer = item["record"]
            self.assertIn(item["role"], {"brand", "platform", "payment", "logistics"})
            if customer["kind"] == "member_only":
                self.assertEqual(item["role"], "brand")
            if customer["kind"] == "paid_cancelled":
                self.assertNotEqual(item["role"], "logistics")
            expected = customer["vendor"] if item["role"] == "brand" else \
                VENDORS[customer["vendor"]]["suppliers"][item["role"]]
            self.assertEqual(item["source"], expected)
            self.assertEqual(self.verdict(SendMail.build_notice(item))["status"], "legitimate")

    def test_legitimate_mail_is_left_out_of_every_analysis(self):
        _, _, _, phishing, _ = simulate(2, self.customers, sources=["platform-x"])
        notices = [SendMail.build_notice(item) for item in SendMail.plan_notices(self.customers, random.Random(1), 25)]
        rows = phishing + [captured(m, 500 + n) for n, m in enumerate(notices)]
        data = incidents.build(rows, self.customers)
        alone = incidents.build(phishing, self.customers)
        self.assertEqual(data["summary"]["legitimate_messages"], 25)
        self.assertEqual(data["summary"]["messages"], len(rows))
        self.assertEqual([i["source"] for i in data["incidents"]], [i["source"] for i in alone["incidents"]])
        self.assertEqual([r["vendor"] for r in data["brand_reports"]], [r["vendor"] for r in alone["brand_reports"]])
        self.assertEqual(len(data["sender_of"]), len(phishing))
        # Without the allowlist the notices would show up as hits on brands that never leaked.
        unfiltered, _ = attribute_leaks(rows, self.customers)
        self.assertGreater(len(unfiltered), len(alone["brand_reports"]))

    def test_spoofed_allowlisted_domain_stays_a_hit(self):
        message = with_header(SendMail.build_notice(notice(self.buyer, "brand")), "Authentication-Results", None)
        verdict = self.verdict(message)
        self.assertEqual(verdict["status"], "spoofed")
        self.assertEqual(verdict["sources"], ["bluewhale"])
        analysed, _ = legitimate.split([row(message)], self.customers)
        self.assertEqual(len(analysed), 1)
        reports, _ = attribute_leaks(analysed, self.customers)
        self.assertEqual([r["vendor"] for r in reports], ["bluewhale"])
        self.assertIn("冒用", incidents.verdict_text(verdict))

    def test_authentication_results_must_be_ours_single_and_aligned(self):
        good = SendMail.build_notice(notice(self.buyer, "platform", order=self.buyer["purchases"][0]))
        header = str(good["Authentication-Results"])
        forged_twice = SendMail.build_notice(notice(self.buyer, "brand"))
        forged_twice["Authentication-Results"] = forged_twice["Authentication-Results"]
        cases = {
            "another server": with_header(SendMail.build_notice(notice(self.buyer, "brand")), "Authentication-Results",
                                          "mx.attacker.test; dkim=pass header.d=bluewhale-shop.test"),
            "two of ours": forged_twice,
            "failed": with_header(SendMail.build_notice(notice(self.buyer, "brand")), "Authentication-Results",
                                  f"{legitimate.AUTHSERV_ID}; spf=fail smtp.mailfrom=bluewhale-shop.test; dkim=none"),
            "not aligned": with_header(SendMail.build_notice(notice(self.buyer, "brand")), "Authentication-Results",
                                       f"{legitimate.AUTHSERV_ID}; dkim=pass header.d=quickmail-a.test"),
        }
        self.assertEqual(self.verdict(good)["status"], "legitimate", header)
        for name, message in cases.items():
            self.assertEqual(self.verdict(message)["status"], "spoofed", name)

    def test_subdomains_and_spf_count(self):
        message = SendMail.build_notice(notice(self.buyer, "brand"))
        del message["From"]
        message["From"] = "藍鯨購物 <news@mail.bluewhale-shop.test>"
        with_header(message, "Authentication-Results",
                    f"{legitimate.AUTHSERV_ID} 1; spf=pass smtp.mailfrom=bounce@mail.bluewhale-shop.test")
        self.assertEqual(self.verdict(message)["status"], "legitimate")

    def test_a_party_writing_to_a_canary_it_should_not_know_is_flagged(self):
        payment_to_member = SendMail.build_notice(notice(self.member, "payment"))
        other_brands_platform = SendMail.build_notice(notice(self.buyer, "platform", source="platform-y",
                                                             order=self.buyer["purchases"][0]))
        for message in (payment_to_member, other_brands_platform):
            verdict = self.verdict(message)
            self.assertEqual(verdict["status"], "unexpected")
            self.assertIn("不應該", incidents.verdict_text(verdict))
            self.assertEqual(len(legitimate.split([row(message)], self.customers)[0]), 1)

    def test_mail_that_does_not_concern_the_allowlist(self):
        _, _, _, phishing, _ = simulate(2, self.customers, sources=["platform-x"])
        self.assertTrue(all(legitimate.classify(r, self.by_email) is None for r in phishing))
        stranger = SendMail.build_notice(notice(self.buyer, "brand"))
        del stranger["To"]
        stranger["To"] = "someone@example.test"
        self.assertIsNone(self.verdict(stranger))

    def test_score_against_the_ground_truth(self):
        items = SendMail.plan_notices(self.customers, random.Random(5), 4)
        messages = [SendMail.build_notice(item) for item in items]
        _, _, _, phishing, phishing_messages = simulate(2, self.customers, sources=["platform-x"])
        rows = [captured(m, 700 + n) for n, m in enumerate(messages)] + phishing[:3]
        headers = {r["mailpit_id"]: truth(m) for r, m in zip(rows, messages + phishing_messages[:3])}
        _, verdicts = legitimate.split(rows, self.customers)
        self.assertEqual(legitimate.score(verdicts, headers),
                         {"notices": 4, "recognised": 4, "phishing_allowed": 0})


if __name__ == "__main__":
    unittest.main()
