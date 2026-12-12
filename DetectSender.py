#!/usr/bin/env python3
"""Group captured phishing into related sending sources.

A group means the messages share sending infrastructure. It does not prove
one person sent them: attackers can share or rent infrastructure, and From can
be forged.

Only headers and text that a defender would have are used; the X-PPC-*
ground truth is never read, except by --truth to score the result afterwards.

Features of each message:

- Strong identifiers, tied to the attacker's infrastructure: Reply-To
  addresses, the Message-ID domain, link domains in the body, call-back phone
  numbers and LINE IDs in the body, and the From and Return-Path addresses.
  Phone numbers that belong to canaries (quoted back to the victim) are not
  attacker infrastructure and are left out when the canary table is given. From can be forged, so two attackers forging the same
  address would be merged; the weak features below guard against that.
- Weak features, common to many senders: X-Mailer and the time zone in the
  Date header.

Two messages are linked when they share at least one strong identifier and
their weak features do not conflict (a conflict is both messages having an
X-Mailer, or a time zone, and the values differing). Linked messages form a
related-source group, and links chain on purpose: if A links to B and B to
C, all three are one group. An attacker who impersonates each vendor with its own From address and
link domain is still grouped through the Reply-To or Message-ID domain it
reuses.

The Received header is not used: every simulated attacker sends from this one
machine, so it would merge them all. With real mail, the sending server in
Received is a strong identifier.
"""

import argparse
from email.utils import getaddresses, parsedate_to_datetime
from pathlib import Path
import re
import sqlite3
import sys

from DetectLeak import find_canary_hits
import legitimate
from db import (DEFAULT_CUSTOMERS_DB, DEFAULT_EMAILS_DB, all_messages, ground_truth_headers, load_customers,
                load_registry)


STRONG_FEATURES = ("reply_to", "message_id_domain", "link_domains", "callback_numbers", "line_ids",
                   "from_address", "return_path")
WEAK_FEATURES = ("x_mailer", "utc_offset")
LINK_PATTERN = re.compile(r"https?://([A-Za-z0-9.-]+)", re.IGNORECASE)
PHONE_PATTERN = re.compile(r"(?<!\d)0\d{1,3}-\d{3,4}-\d{3,4}(?!\d)")
LINE_PATTERN = re.compile(r"(?<![\w.])@[A-Za-z0-9._-]{3,}")


def _header(headers, name):
    """First value of a header, matched case-insensitively, or ''."""
    for key, values in headers.items():
        if key.lower() == name.lower() and values:
            return values[0]
    return ""


def _addresses(value):
    return {address.lower() for _, address in getaddresses([value]) if address}


def _utc_offset(date_header):
    """'+08:00' from a Date header; None if absent or unparsable."""
    try:
        offset = parsedate_to_datetime(date_header).utcoffset()
    except (TypeError, ValueError, IndexError):
        return None
    if offset is None:
        return None
    minutes = int(offset.total_seconds() // 60)
    sign = "+" if minutes >= 0 else "-"
    return f"{sign}{abs(minutes) // 60:02d}:{abs(minutes) % 60:02d}"


def canary_phones(customers):
    """Phone numbers of canaries and their gift recipients, which are not attacker numbers."""
    phones = set()
    for customer in customers:
        phones.add(customer.get("phone") or "")
        for order in customer.get("purchases") or []:
            phones.add(order.get("recipient_phone") or "")
    phones.discard("")
    return frozenset(phones)


def sender_features(message, exclude_phones=frozenset()):
    """Extract the sender features of one captured message.

    Strong features are sets of strings (empty when absent); weak features are
    a string or None. exclude_phones: canary numbers, see canary_phones().
    """
    headers = message.get("headers") or {}
    message_id = _header(headers, "Message-Id") or message.get("message_id") or ""
    domain = message_id.strip().strip("<>").rpartition("@")[2].lower()
    body = (message.get("text_body") or "") + "\n" + (message.get("html_body") or "")
    sender = (message.get("sender_email") or "").lower()
    return {
        "reply_to": _addresses(_header(headers, "Reply-To")),
        "message_id_domain": {domain} if domain else set(),
        "link_domains": {match.lower().rstrip(".") for match in LINK_PATTERN.findall(body)},
        "callback_numbers": set(PHONE_PATTERN.findall(body)) - exclude_phones,
        "line_ids": {match.lower() for match in LINE_PATTERN.findall(body)},
        "from_address": {sender} if sender else set(),
        "return_path": _addresses(_header(headers, "Return-Path")),
        "x_mailer": _header(headers, "X-Mailer") or None,
        "utc_offset": _utc_offset(_header(headers, "Date")),
    }


def link_evidence(first, second):
    """What links two messages' features: (shared strong values, conflicts)."""
    shared = {
        name: sorted(first[name] & second[name])
        for name in STRONG_FEATURES if first[name] & second[name]
    }
    conflicts = [
        name for name in WEAK_FEATURES
        if first[name] and second[name] and first[name] != second[name]
    ]
    return shared, conflicts


def group_senders(messages, exclude_phones=frozenset()):
    """Return a list of related-source groups, each a list of message indexes, largest first."""
    features = [sender_features(message, exclude_phones) for message in messages]
    parent = list(range(len(messages)))

    def root(index):
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    for i in range(len(messages)):
        for j in range(i + 1, len(messages)):
            shared, conflicts = link_evidence(features[i], features[j])
            if shared and not conflicts:
                parent[root(i)] = root(j)

    groups = {}
    for index in range(len(messages)):
        groups.setdefault(root(index), []).append(index)
    return sorted(groups.values(), key=lambda group: (-len(group), group[0]))


def describe_groups(messages, groups, customers=()):
    """Summarise each group's shared profile and, given customers, the brands it hit."""
    exclude = canary_phones(customers)
    features = [sender_features(message, exclude) for message in messages]
    vendor_of = {}
    if customers:
        for message, customer in find_canary_hits(messages, customers)[0]:
            vendor_of.setdefault(id(message), set()).add(customer.get("vendor") or "?")
    reports = []
    for number, group in enumerate(groups, start=1):
        profile = {}
        for name in STRONG_FEATURES:
            values = {}
            for index in group:
                for value in features[index][name]:
                    values[value] = values.get(value, 0) + 1
            profile[name] = values
        for name in WEAK_FEATURES:
            values = {}
            for index in group:
                value = features[index][name] or "(none)"
                values[value] = values.get(value, 0) + 1
            profile[name] = values
        vendors = set()
        for index in group:
            vendors |= vendor_of.get(id(messages[index]), set())
        reports.append({
            "sender": f"S{number}",
            "messages": len(group),
            "message_indexes": group,
            "profile": profile,
            # Values every message in the group shares: the group's fingerprint.
            "shared_by_all": {
                name: sorted(value for value, count in profile[name].items() if count == len(group))
                for name in STRONG_FEATURES + WEAK_FEATURES
            },
            "vendors": sorted(vendors),
        })
    return reports


def score(groups, true_labels):
    """Pairwise precision and recall of the grouping against true sender labels.

    Precision: of the message pairs put in one group, the share really from one
    sender. Recall: of the pairs really from one sender, the share put together.
    """
    predicted = {}
    for number, group in enumerate(groups):
        for index in group:
            predicted[index] = number
    together = same = both = 0
    indexes = sorted(predicted)
    for position, i in enumerate(indexes):
        for j in indexes[position + 1:]:
            grouped = predicted[i] == predicted[j]
            truly = true_labels[i] == true_labels[j]
            together += grouped
            same += truly
            both += grouped and truly
    precision = both / together if together else 1.0
    recall = both / same if same else 1.0
    return {"precision": precision, "recall": recall}


def _top(values, limit=3):
    items = sorted(values.items(), key=lambda item: (-item[1], item[0]))
    text = ", ".join(f"{value} ({count})" for value, count in items[:limit])
    return text + (f", +{len(items) - limit} more" if len(items) > limit else "")


def print_report(reports):
    print(f"{sum(r['messages'] for r in reports)} messages from {len(reports)} related sending-source group(s) "
          "(shared infrastructure, not proof of one person)")
    for report in reports:
        print(f"\n[{report['sender']}] {report['messages']} messages"
              + (f", canaries of: {', '.join(report['vendors'])}" if report["vendors"] else ""))
        for name in STRONG_FEATURES + WEAK_FEATURES:
            values = report["profile"][name]
            if values and set(values) != {"(none)"} or name in WEAK_FEATURES:
                print(f"    {name:<18} {_top(values)}")
        fingerprint = [f"{name}={', '.join(values)}" for name, values in report["shared_by_all"].items()
                       if values and values != ["(none)"] and name in STRONG_FEATURES]
        print(f"    shared by all:     {'; '.join(fingerprint) or '(nothing: grouped by chained links)'}")


def print_evaluation(reports, true_labels, scores):
    print("\nCompared with the simulation ground truth:")
    for report in reports:
        counts = {}
        for index in report["message_indexes"]:
            counts[true_labels[index]] = counts.get(true_labels[index], 0) + 1
        print(f"  {report['sender']}: {_top(counts, limit=5)}")
    print(f"  pairwise precision {scores['precision']:.0%}, recall {scores['recall']:.0%}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--emails-db", type=Path, default=DEFAULT_EMAILS_DB, help="database written by CatchMail.py")
    parser.add_argument("--customers-db", type=Path, default=DEFAULT_CUSTOMERS_DB,
                        help="canary customers, to show which vendors each sender hit")
    parser.add_argument("--truth", action="store_true",
                        help="score against the X-PPC-Attacker ground truth saved by CatchMail.py")
    args = parser.parse_args(argv)
    try:
        messages = all_messages(args.emails_db)
        customers = []
        if args.customers_db.is_file():
            load_registry(args.customers_db)
            customers = load_customers(args.customers_db)
            messages, verdicts = legitimate.split(messages, customers)
            if verdicts:
                legitimate.print_summary(verdicts, len(messages))
        groups = group_senders(messages, canary_phones(customers))
        reports = describe_groups(messages, groups, customers)
        print_report(reports)
        if args.truth:
            truth = ground_truth_headers(args.emails_db)
            labels = [
                _header(truth.get(message["mailpit_id"], {}), "X-PPC-Attacker") or "(unknown)"
                for message in messages
            ]
            print_evaluation(reports, labels, score(groups, labels))
    except (OSError, sqlite3.Error, ValueError, KeyError) as error:
        print(f"Could not analyse senders: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
