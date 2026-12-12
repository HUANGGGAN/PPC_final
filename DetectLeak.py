#!/usr/bin/env python3
"""Work out which vendor leaked canary addresses, and roughly when.

This uses only what a defender would have: who received each captured message,
when it arrived, and what its text says, matched against the canary customer
table. It never reads the X-PPC-* ground-truth headers. --truth compares the
result with the simulation log afterwards, to score the analysis.

Evidence for each vendor, strongest first:

- Canaries hit: each canary address was given to one vendor only, so mail to
  it points at that vendor.
- Leak on or after (strong): the latest registration date among hit canaries
  (that customer had to exist in the stolen data), or a later purchase the mail
  quotes back to its customer.
- Certainly by (strong): the day the first phishing message arrived.
- Likely before (weak): the first registration after "on or after" whose canary
  was never mailed. Later sign-ups missing from every campaign suggest the data
  was copied before they joined, but attackers may simply have skipped that
  customer.

The two strong bounds assume the canary table's dates and Mailpit's receipt
times are trustworthy. If "on or after" is later than "certainly by", the
evidence contradicts itself and the report is marked inconsistent instead of
giving a window. Possible causes: a date quoted in the mail is not when the data
was copied, the data came from another source, the simulated data is
inconsistent, or several leaks at one vendor were merged into one report.

One report covers all mail to one vendor's canaries. Two leaks at the same
vendor are therefore merged; evaluate() marks such leaks as not scorable.
"""

import argparse
from datetime import date
import json
from pathlib import Path
import sqlite3
import sys

from db import (DATA_DIR, DEFAULT_CUSTOMERS_DB, DEFAULT_EMAILS_DB, all_messages,
                ground_truth_headers, load_customers, load_registry)
import legitimate
from vendors import VENDORS


DEFAULT_TRUTH_LOG = DATA_DIR / "scenarios.jsonl"


def _day(timestamp):
    """The calendar date of an ISO date or timestamp string."""
    return date.fromisoformat(timestamp[:10])


def _message_text(message):
    return (message.get("subject") or "") + "\n" + (
        message.get("text_body") or message.get("html_body") or ""
    )


def find_canary_hits(messages, customers):
    """Pair each message with the canary customers it was sent to.

    Returns (hits, unknown): hits is a list of (message, customer) pairs and
    unknown lists messages that reached no known canary address.
    """
    by_email = {customer["email"].lower(): customer for customer in customers}
    hits, unknown = [], []
    for message in messages:
        matched = False
        for recipient in message.get("recipients") or []:
            customer = by_email.get((recipient.get("Address") or "").lower())
            if customer:
                hits.append((message, customer))
                matched = True
        if not matched:
            unknown.append(message)
    return hits, unknown


def quoted_purchases(text, customer):
    """The customer's real purchases whose item ID and order date both appear in the text.

    The date may be written 2026-03-18 or 2026/03/18.
    """
    quoted = []
    for purchase in customer.get("purchases") or []:
        day = purchase["bought_time"][:10]
        if purchase["ID"] in text and (day in text or day.replace("-", "/") in text):
            quoted.append(purchase)
    return quoted


def attribute_leaks(messages, customers):
    """Build one report per vendor whose canaries received mail, most hit first.

    Hits on customers without a vendor (created before vendors existed) are
    counted in the summary but cannot be attributed.
    """
    hits, unknown = find_canary_hits(messages, customers)
    vendor_customers = {}
    for customer in customers:
        vendor_customers.setdefault(customer.get("vendor") or "", []).append(customer)

    grouped = {}
    for message, customer in hits:
        grouped.setdefault(customer.get("vendor") or "", []).append((message, customer))

    reports = []
    for vendor, pairs in grouped.items():
        if not vendor:
            continue
        hit_customers = {customer["id"]: customer for _, customer in pairs}
        received = sorted(message["received_at"] for message, _ in pairs)
        fields = {"email"}
        leak_after = max(_day(c["registration_date"]) for c in hit_customers.values())
        leak_after_source = "registration"
        for message, customer in pairs:
            text = _message_text(message)
            if customer["name"] and customer["name"] in text:
                fields.add("name")
            for purchase in customer.get("purchases") or []:
                recipient = purchase.get("recipient_name")
                if recipient and recipient != customer["name"] and recipient in text:
                    fields.add("recipient")  # a gift recipient only the shipping side knows
            for purchase in quoted_purchases(text, customer):
                fields.add("orders")
                if _day(purchase["bought_time"]) > leak_after:
                    leak_after = _day(purchase["bought_time"])
                    leak_after_source = "quoted purchase"

        leak_before = _day(received[0])
        issues = []
        if leak_after > leak_before:
            issues.append(
                f"evidence conflicts: on or after {leak_after} ({leak_after_source}) is later "
                f"than the first phishing on {leak_before}"
            )
        later_unhit = [
            _day(customer["registration_date"])
            for customer in vendor_customers[vendor]
            if customer["id"] not in hit_customers
            and _day(customer["registration_date"]) > leak_after
        ]
        likely_before = min(later_unhit) if later_unhit and not issues else None
        if likely_before and likely_before > leak_before:
            likely_before = None

        reports.append({
            "vendor": vendor,
            "vendor_name": VENDORS.get(vendor, {}).get("name", vendor),
            "canaries_hit": len(hit_customers),
            "vendor_canaries": len(vendor_customers[vendor]),
            "messages": len(pairs),
            "first_seen": received[0],
            "last_seen": received[-1],
            "leak_after": leak_after.isoformat(),
            "leak_after_source": leak_after_source,
            "likely_before": likely_before.isoformat() if likely_before else None,
            "leak_before": leak_before.isoformat(),
            "consistent": not issues,
            "issues": issues,
            "fields": sorted(fields),
            "hit_customer_ids": sorted(hit_customers),
        })
    reports.sort(key=lambda report: (-report["canaries_hit"], report["vendor"]))
    summary = {
        "messages": len(messages),
        "canary_messages": len({id(message) for message, _ in hits}),
        "unknown_messages": len(unknown),
        "no_vendor_hits": len(grouped.get("", [])),
    }
    return reports, summary


def load_truth(path):
    """Read the simulation's JSON Lines ground-truth log."""
    runs = []
    with Path(path).open(encoding="utf-8") as log:
        for line in log:
            if line.strip():
                runs.append(json.loads(line))
    return runs


def _leak_brands(leak):
    """Brands a true leak exposed; first-version logs name a single vendor."""
    return leak.get("brands") or [leak["vendor"]]


def _has_items(leak):
    if "has_items" in leak:
        return leak["has_items"]
    return leak.get("fields") == "orders"  # first-version logs


def delivered_pairs(messages, customers, truth_headers):
    """(leak ID, brand) pairs that really received phishing, from the saved ground truth.

    For scoring only: a brand whose canaries got no mail from a leak yet (for
    example, its wave was not sent) cannot be detected and is not counted missed.
    """
    brand_of = {c["email"].lower(): c.get("vendor") or "" for c in customers}
    pairs = set()
    for message in messages:
        truth = {k.lower(): v for k, v in truth_headers.get(message["mailpit_id"], {}).items()}
        leak = (truth.get("x-ppc-leak") or [""])[0]
        for recipient in message.get("recipients") or []:
            brand = brand_of.get((recipient.get("Address") or "").lower())
            if leak and brand:
                pairs.add((leak, brand))
    return pairs


def evaluate(reports, runs, delivered=None):
    """Score the reports against the true leaks; one row per leak and exposed brand.

    A supplier leak exposes several brands, and each gets its own row. A report
    merges all leaks at its brand, so a brand exposed by several true leaks has
    rows that say "merged" and are not scored (None) rather than scored against
    the wrong event. With delivered (see delivered_pairs), rows say whether
    that brand's canaries received the leak's phishing at all.
    """
    by_vendor = {report["vendor"]: report for report in reports}
    leaks = [leak for run in runs for leak in run["leaks"]]
    leaks_per_vendor = {}
    for leak in leaks:
        for brand in _leak_brands(leak):
            leaks_per_vendor[brand] = leaks_per_vendor.get(brand, 0) + 1
    rows = []
    for leak, brand in ((leak, brand) for leak in leaks for brand in _leak_brands(leak)):
        report = by_vendor.get(brand)
        row = {"leak_id": leak["leak_id"], "vendor": brand,
               "source": leak.get("source", brand), "leak_date": leak["leak_date"],
               "reached": None if delivered is None else (leak["leak_id"], brand) in delivered,
               "detected": report is not None,
               "merged": leaks_per_vendor[brand] > 1,
               "certain_window_ok": None, "likely_window_ok": None, "fields_ok": None}
        if report and not row["merged"]:
            truth = date.fromisoformat(leak["leak_date"])
            # An inconsistent report has an empty window, so this is False.
            row["certain_window_ok"] = (
                date.fromisoformat(report["leak_after"]) <= truth
                <= date.fromisoformat(report["leak_before"])
            )
            row["likely_window_ok"] = row["certain_window_ok"] and (
                report["likely_before"] is None
                or truth < date.fromisoformat(report["likely_before"])
            )
            row["fields_ok"] = ("orders" in report["fields"]) == _has_items(leak)
        rows.append(row)
    false_alarms = sorted(set(by_vendor) - set(leaks_per_vendor))
    return rows, false_alarms


def print_report(reports, summary):
    print(
        f"{summary['messages']} captured messages: {summary['canary_messages']} reached canaries, "
        f"{summary['unknown_messages']} reached unknown addresses"
    )
    if summary["no_vendor_hits"]:
        print(f"{summary['no_vendor_hits']} hits on customers without a vendor were not attributed")
    if not reports:
        print("No vendor leak detected.")
    for number, report in enumerate(reports, start=1):
        print(
            f"\n[{number}] {report['vendor']} ({report['vendor_name']}): "
            f"{report['canaries_hit']}/{report['vendor_canaries']} canaries hit "
            f"in {report['messages']} messages"
        )
        if report["consistent"]:
            print(f"    leak on or after   {report['leak_after']}  [strong*, from {report['leak_after_source']}]")
            if report["likely_before"]:
                print(f"    likely before      {report['likely_before']}  [weak: next sign-up never mailed]")
            print(f"    certainly by       {report['leak_before']}  [strong*, first phishing received]")
        else:
            for issue in report["issues"]:
                print(f"    INCONSISTENT: {issue}; no leak window given")
        print(f"    leaked fields seen in mail: {', '.join(report['fields'])}")
        print(f"    phishing received {report['first_seen']} to {report['last_seen']}")
    if reports:
        print("\n* strong bounds assume the canary table's dates and Mailpit's receipt times are trustworthy")


def print_evaluation(rows, false_alarms):
    print("\nCompared with the simulation ground truth:")
    for row in rows:
        label = f"  {row['leak_id']} via {row['source']} -> {row['vendor']} ({row['leak_date']})"
        if row["reached"] is False:
            print(f"{label}: no phishing from this leak reached this brand's canaries yet (not scorable)")
            continue
        if not row["detected"]:
            print(f"{label}: MISSED")
            continue
        row = dict(row, leak_id=f"{row['leak_id']} via {row['source']} ->")
        if row["merged"]:
            print(
                f"  {row['leak_id']} {row['vendor']} ({row['leak_date']}): detected; not scored, "
                "several true leaks at this vendor are merged into one report"
            )
            continue
        marks = ", ".join(
            f"{name} {'ok' if row[key] else 'WRONG'}"
            for name, key in (("window", "certain_window_ok"),
                              ("likely window", "likely_window_ok"),
                              ("fields", "fields_ok"))
        )
        print(f"  {row['leak_id']} {row['vendor']} ({row['leak_date']}): detected; {marks}")
    if false_alarms:
        print(f"  false alarms: {', '.join(false_alarms)}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--customers-db", type=Path, default=DEFAULT_CUSTOMERS_DB, help="canary customer database")
    parser.add_argument("--emails-db", type=Path, default=DEFAULT_EMAILS_DB, help="database written by CatchMail.py")
    parser.add_argument("--truth", type=Path, nargs="?", const=DEFAULT_TRUTH_LOG,
                        help="score against the simulation log (default path if given without a value)")
    args = parser.parse_args(argv)
    try:
        load_registry(args.customers_db)
        customers = load_customers(args.customers_db)
        messages, verdicts = legitimate.split(all_messages(args.emails_db), customers)
        if verdicts:
            legitimate.print_summary(verdicts, len(messages))
        reports, summary = attribute_leaks(messages, customers)
        print_report(reports, summary)
        if args.truth:
            truth_headers = ground_truth_headers(args.emails_db)
            delivered = delivered_pairs(messages, customers, truth_headers)
            print_evaluation(*evaluate(reports, load_truth(args.truth), delivered))
            allow = legitimate.score(verdicts, truth_headers)
            if allow["notices"] or allow["phishing_allowed"]:
                print(f"  allowlist: {allow['recognised']}/{allow['notices']} legitimate notices recognised; "
                      f"{allow['phishing_allowed']} phishing message(s) wrongly allowlisted")
    except (OSError, sqlite3.Error, ValueError, KeyError) as error:
        print(f"Could not analyse leaks: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
