#!/usr/bin/env python3
"""Compare the content of captured phishing: which messages use the same script.

DetectSender.py asks "who sent it" from headers; this asks "what does it say"
from the subject and body. The two differ: attackers can share a script, and
one attacker can use several. The report crosses the two.

How texts are compared:

1. Normalise: details that change per recipient are replaced by placeholders,
   so two copies of one script look the same. Recipient names become <NAME>,
   vendor names <VENDOR>, URLs <URL>, timestamps <TIME>, dates <DATE> and order
   IDs such as SKU-1001 or YF2604242865 <ID>, amounts <AMOUNT>, call-back
   numbers <PHONE> and LINE IDs <LINE>; with the canary table, gift
   recipients' names and addresses too. The simulation's [演練] tag and PPC
   footer are removed, as identical boilerplate in every message would make all of them
   look alike.
2. Split each normalised text into overlapping 3-character pieces (shingles).
   Characters rather than words, since Chinese text has no spaces.
3. Similarity of two messages = Jaccard index of their shingle sets: shared
   pieces / all distinct pieces, from 0 (nothing shared) to 1 (identical).
4. Messages at or above --threshold are linked, and links chain into
   similar-script groups. Chaining can join two messages that are not alike
   through a third (single-linkage chaining); each group reports its lowest
   pair and is marked CHAINED when that pair is below the threshold.

It never reads the X-PPC-* headers; --truth scores the clusters against the
X-PPC-Template ground truth afterwards.
"""

import argparse
from pathlib import Path
import re
import sqlite3
import sys

from DetectSender import _header, group_senders, score
import legitimate
from db import (DEFAULT_CUSTOMERS_DB, DEFAULT_EMAILS_DB, all_messages, ground_truth_headers, load_customers,
                load_registry)
from vendors import VENDORS


DEFAULT_THRESHOLD = 0.6
SHINGLE_SIZE = 3
# Simulation boilerplate that real phishing would not carry.
BOILERPLATE = (re.compile(r"\[演練\]\s*"), re.compile(r"【PPC 本機釣魚郵件演練】[^\n]*"))
PLACEHOLDERS = (
    # URL characters only: Chinese text often follows a URL with no space.
    (re.compile(r"https?://[A-Za-z0-9._~:/?#@!$&'()*+;=%-]+", re.IGNORECASE), "<URL>"),
    (re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2})?(\.\d+)?(Z|[+-]\d{2}:?\d{2})?"), "<TIME>"),
    (re.compile(r"\d{4}[-/]\d{1,2}[-/]\d{1,2}"), "<DATE>"),
    (re.compile(r"NT\$\s?[\d,]+"), "<AMOUNT>"),
    (re.compile(r"信用卡|ATM 轉帳|超商代碼"), "<PAYMENT>"),
    # Call-back numbers such as 02-0000-0101 or 0900-123-456.
    (re.compile(r"(?<!\d)0\d{1,3}-\d{3,4}-\d{3,4}(?!\d)"), "<PHONE>"),
    # LINE IDs such as @shop-care-01 (not the @ inside an email address).
    (re.compile(r"(?<![\w.])@[A-Za-z0-9._-]{3,}"), "<LINE>"),
    # Not \b: Chinese characters count as word characters, so "商品SKU-1" has no boundary.
    (re.compile(r"(?<![A-Za-z0-9])[A-Z]{2,}-\d{3,}(?![0-9])"), "<ID>"),
    # Order, payment and tracking numbers such as YF2604242865.
    (re.compile(r"(?<![A-Za-z0-9])[A-Z]{2}\d{8,}(?![0-9])"), "<ID>"),
)
# A clause (between Chinese punctuation or line breaks) holding a link, phone
# number or LINE ID is the call to action. Attackers swap the contact method
# while keeping the script, so the whole clause becomes one <CTA> slot.
CTA_CLAUSE = re.compile(r"[^，。！；：\n]*(?:<URL>|<PHONE>|<LINE>)[^，。！；：\n]*")


def known_values(customers):
    """Per-recipient strings from the canary table, as (text, placeholder) pairs.

    Gift recipients' names and shipping addresses are not in the To header,
    so they are only replaced when the canary table is given.
    """
    values = {}
    for customer in customers:
        values[customer.get("name") or ""] = "<NAME>"
        for order in customer.get("purchases") or []:
            values[order.get("recipient_name") or ""] = "<NAME>"
            values[order.get("address") or ""] = "<ADDRESS>"
    values.pop("", None)
    return sorted(values.items(), key=lambda item: len(item[0]), reverse=True)


def normalize(message, known=()):
    """The message's subject and body with per-recipient details replaced.

    known: (text, placeholder) pairs from known_values(), longest first.
    """
    body = message.get("text_body") or re.sub(r"<[^>]+>", " ", message.get("html_body") or "")
    text = (message.get("subject") or "") + "\n" + body
    for pattern in BOILERPLATE:
        text = pattern.sub("", text)
    for value, placeholder in known:
        text = text.replace(value, placeholder)
    for pattern, placeholder in PLACEHOLDERS:
        text = pattern.sub(placeholder, text)
    names = {(r.get("Name") or "").strip() for r in message.get("recipients") or []}
    for name in sorted(names - {""}, key=len, reverse=True):
        text = text.replace(name, "<NAME>")
    for vendor in sorted((v["name"] for v in VENDORS.values()), key=len, reverse=True):
        text = text.replace(vendor, "<VENDOR>")
    text = CTA_CLAUSE.sub("<CTA>", text)
    return re.sub(r"\s+", " ", text).strip()


def shingles(text, size=SHINGLE_SIZE):
    """The set of overlapping size-character pieces of the text."""
    if len(text) <= size:
        return {text} if text else set()
    return {text[i:i + size] for i in range(len(text) - size + 1)}


def jaccard(first, second):
    if not first and not second:
        return 1.0
    return len(first & second) / len(first | second)


def similarity_matrix(messages, known=()):
    """Pairwise similarities as a list of lists (1.0 on the diagonal)."""
    sets = [shingles(normalize(message, known)) for message in messages]
    size = len(sets)
    matrix = [[1.0] * size for _ in range(size)]
    for i in range(size):
        for j in range(i + 1, size):
            matrix[i][j] = matrix[j][i] = jaccard(sets[i], sets[j])
    return matrix


def cluster(matrix, threshold=DEFAULT_THRESHOLD):
    """Chain messages with similarity >= threshold; largest cluster first."""
    if not 0 < threshold <= 1:
        raise ValueError("threshold must be above 0 and at most 1")
    parent = list(range(len(matrix)))

    def root(index):
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    for i in range(len(matrix)):
        for j in range(i + 1, len(matrix)):
            if matrix[i][j] >= threshold:
                parent[root(i)] = root(j)
    groups = {}
    for index in range(len(matrix)):
        groups.setdefault(root(index), []).append(index)
    return sorted(groups.values(), key=lambda group: (-len(group), group[0]))


def lowest_pair(matrix, members):
    """The least similar pair in a cluster (1.0 for a single message).

    Links chain, so two members can share a cluster only through others; a
    lowest pair below the threshold shows that happened (single-linkage chaining).
    """
    return min((matrix[i][j] for n, i in enumerate(members) for j in members[n + 1:]), default=1.0)


def _average(matrix, members, others=None):
    """Mean similarity within members, or between members and others."""
    if others is None:
        pairs = [(i, j) for n, i in enumerate(members) for j in members[n + 1:]]
    else:
        pairs = [(i, j) for i in members for j in others]
    return sum(matrix[i][j] for i, j in pairs) / len(pairs) if pairs else 1.0


def analyse(messages, threshold=DEFAULT_THRESHOLD, known=(), sender_groups=None):
    """Content clusters, each with its senders, plus the sender groups used.

    sender_groups: groups already computed by DetectSender.group_senders, so
    callers that show both get the same S labels.
    """
    matrix = similarity_matrix(messages, known)
    clusters = cluster(matrix, threshold)
    if sender_groups is None:
        sender_groups = group_senders(messages)
    sender_of = {index: f"S{n}" for n, group in enumerate(sender_groups, start=1) for index in group}
    reports = []
    for number, members in enumerate(clusters, start=1):
        senders, subjects = {}, {}
        for index in members:
            senders[sender_of[index]] = senders.get(sender_of[index], 0) + 1
            subject = messages[index].get("subject") or "(no subject)"
            subjects[subject] = subjects.get(subject, 0) + 1
        # The member most similar to the rest stands for the cluster.
        sample = max(members, key=lambda i: sum(matrix[i][j] for j in members))
        reports.append({
            "cluster": f"C{number}",
            "messages": len(members),
            "message_indexes": members,
            "within": _average(matrix, members),
            "lowest": lowest_pair(matrix, members),
            "chained": lowest_pair(matrix, members) < threshold,
            "senders": senders,
            "subjects": subjects,
            "sample": normalize(messages[sample], known),
        })
    return reports, sender_groups, matrix


def most_similar(matrix, messages, mailpit_id, limit=5):
    """The messages most similar to one message, most similar first."""
    ids = [message["mailpit_id"] for message in messages]
    if mailpit_id not in ids:
        raise ValueError(f"no captured message has Mailpit ID {mailpit_id}")
    target = ids.index(mailpit_id)
    others = sorted((j for j in range(len(messages)) if j != target),
                    key=lambda j: (-matrix[target][j], j))
    return target, [(j, matrix[target][j]) for j in others[:limit]]


def _counts(values):
    return ", ".join(f"{key} ({count})" for key, count in
                     sorted(values.items(), key=lambda item: (-item[1], item[0])))


def print_report(reports, sender_groups, matrix, threshold):
    print(f"{sum(r['messages'] for r in reports)} messages in {len(reports)} similar-script group(s), "
          f"threshold {threshold:.2f}")
    for report in reports:
        print(f"\n[{report['cluster']}] {report['messages']} messages, "
              f"average similarity within {report['within']:.2f}, lowest pair {report['lowest']:.2f}")
        if report["lowest"] < threshold:
            print("    CHAINED: some members are below the threshold with each other and are only "
                  "linked through other members; check them before treating this as one script")
        print(f"    senders:  {_counts(report['senders'])}")
        print(f"    subjects: {_counts(report['subjects'])}")
        print(f"    sample:   {report['sample'][:160]}")

    senders = [f"S{n}" for n in range(1, len(sender_groups) + 1)]
    print("\nMessages per related-source group (rows) and similar-script group (columns):")
    print("        " + "".join(f"{r['cluster']:>6}" for r in reports))
    for sender in senders:
        print(f"    {sender:<4}" + "".join(f"{r['senders'].get(sender, 0):>6}" for r in reports))
    shared = [r for r in reports if len(r["senders"]) > 1]
    if shared:
        print("\nSimilar script from different related-source groups (shared or copied, not proof of one person):")
        for report in shared:
            print(f"    {report['cluster']}: {', '.join(sorted(report['senders']))}")
    if len(reports) > 1:
        closest = max(
            ((a, b, _average(matrix, a["message_indexes"], b["message_indexes"]))
             for n, a in enumerate(reports) for b in reports[n + 1:]),
            key=lambda item: item[2],
        )
        print(f"\nMost alike different clusters: {closest[0]['cluster']} and {closest[1]['cluster']}, "
              f"average similarity {closest[2]:.2f}")


def print_like(messages, target, similar):
    print(f"\nMost similar to {messages[target]['mailpit_id']} ({messages[target].get('subject')}):")
    for index, value in similar:
        print(f"    {value:.2f}  {messages[index]['mailpit_id']}  {messages[index].get('sender_email')}  "
              f"{messages[index].get('subject')}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--emails-db", type=Path, default=DEFAULT_EMAILS_DB, help="database written by CatchMail.py")
    parser.add_argument("--customers-db", type=Path, default=DEFAULT_CUSTOMERS_DB,
                        help="canary table, to also replace gift recipients' names and addresses")
    parser.add_argument("--threshold", type=float, default=DEFAULT_THRESHOLD,
                        help=f"similarity that links two messages (default: {DEFAULT_THRESHOLD})")
    parser.add_argument("--like", metavar="MAILPIT_ID", help="also list the messages most similar to this one")
    parser.add_argument("--truth", action="store_true",
                        help="score clusters against the X-PPC-Template ground truth saved by CatchMail.py")
    args = parser.parse_args(argv)
    try:
        messages, known = all_messages(args.emails_db), ()
        if args.customers_db.is_file():
            load_registry(args.customers_db)
            customers = load_customers(args.customers_db)
            known = known_values(customers)
            messages, verdicts = legitimate.split(messages, customers)
            if verdicts:
                legitimate.print_summary(verdicts, len(messages))
        reports, sender_groups, matrix = analyse(messages, args.threshold, known)
        print_report(reports, sender_groups, matrix, args.threshold)
        if args.like:
            print_like(messages, *most_similar(matrix, messages, args.like))
        if args.truth:
            truth = ground_truth_headers(args.emails_db)
            labels = [_header(truth.get(m["mailpit_id"], {}), "X-PPC-Template") or "(unknown)"
                      for m in messages]
            print("\nCompared with the simulation ground truth (template used):")
            for report in reports:
                templates = {}
                for index in report["message_indexes"]:
                    templates[labels[index]] = templates.get(labels[index], 0) + 1
                print(f"    {report['cluster']}: {_counts(templates)}")
            scores = score([r["message_indexes"] for r in reports], labels)
            print(f"    pairwise precision {scores['precision']:.0%}, recall {scores['recall']:.0%}")
    except (OSError, sqlite3.Error, ValueError, KeyError) as error:
        print(f"Could not compare content: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
