#!/usr/bin/env python3
"""Infer which party probably leaked, a brand or one of its suppliers, and whom to warn.

DetectLeak.py says which brands' canaries were hit. A hit at brand A could
come from A itself or from A's shop platform, payment provider or logistics
company. This narrows that down with three kinds of evidence, using only the
canary table and what captured mail shows (never the X-PPC-* ground truth):

1. Canary kind: a member who never ordered is only known to the brand and its
   platform; a paid-then-cancelled order never reached logistics.
2. Fields in the mail: an item and order date, or an amount with its payment
   method, only some parties hold (vendors.HOLDINGS); so does a gift
   recipient's name, or the buyer's name when the parcel went to someone else.
   Quoting an order a party never handled rules that party out.
3. Shared suppliers: when several brands are hit, a supplier they all use
   explains every hit with one leak.
4. Does one shared leak fit? One leak gives every brand the same list, cut
   off on the same day, to the same attackers. If an attacker group
   (DetectSender.py) that mailed one brand mailed none of another hit brand's
   canaries, or a brand's hits stop well before the leak date the others
   imply, one leak is unlikely (shared_leak_fit); the brands that do not fit
   are explained separately. This needs enough canaries per brand to show,
   and assumes an attacker mails across the whole list it bought.

Each hit message leaves a set of candidate sources. The sources are chosen
greedily: the source that explains the most remaining messages first, until
every message is explained. This prefers one shared supplier over several
separate brand leaks (the simplest explanation), unless check 4 says one
leak does not fit; with unrelated leaks at the same time it can still be wrong
(Experiment.py measures how often). Sources that explain exactly the same
messages cannot be told apart and are listed as alternatives; the one used by
fewest brands is listed first.

For each source, the leak window is role-aware: the leak happened on or after
the day that party first held every hit canary and quoted order (strong), and
before the first phishing arrived (strong); it was likely before the next canary
that party learned of and that was never mailed (weak).

Cross-brand alerts: brands that use the inferred supplier but have no hit yet
are warned. A warning is never proof. A brand holds all of its own data, so its
own canaries cannot rule it out; and hits at brands that share a supplier look
exactly like separate leaks at each of them. Each alert therefore states its
basis: "shared supplier" (several brands on it were hit), "single brand" or
"ambiguous" (several sources explain the same mail). In simulation, a single
leak is inferred correctly; with several leaks at once the simplest
explanation is often wrong, and so are its alerts.
"""

import argparse
from pathlib import Path
import sqlite3
import sys

from DetectLeak import (DEFAULT_TRUTH_LOG, _day, _message_text, delivered_pairs, find_canary_hits,
                        load_truth, quoted_purchases)
from db import (DEFAULT_CUSTOMERS_DB, DEFAULT_EMAILS_DB, all_messages, ground_truth_headers, load_customers,
                load_registry)
from DetectSender import canary_phones, group_senders
import legitimate
from vendors import (CANARY_KINDS, ROLES, VENDORS, brand_ids, holders, known_since, order_seen,
                     source_for, source_ids, source_info)


FIELD_LABELS = {
    "name": "the buyer's name (the parcel went to someone else)",
    "recipient_name": "a gift recipient's name",
    "items": "an item and its order date",
    "amount": "an amount with its payment method",
    "address": "a shipping address",
    "order_id": "an order number",
    "payment_txn": "a payment transaction number",
    "tracking_no": "a tracking number",
}


def message_evidence(message, customer):
    """Which roles could have leaked the data this message used.

    Returns candidates ({source ID: earliest possible leak date}), the facts
    seen in the mail, and reasons ([(text, roles ruled out, (kind, value))]).
    """
    text = _message_text(message)
    name = customer.get("name") or ""
    orders = customer.get("purchases") or []
    kind = customer.get("kind")
    roles = set(CANARY_KINDS.get(kind, ROLES))
    reasons = []
    if roles != set(ROLES):
        reasons.append((f"canary kind {kind}", set(ROLES) - roles, ("kind", kind)))

    facts = []  # (field, the order it belongs to, or None)
    if name and name in text and orders and all(o.get("recipient_name") != name for o in orders):
        facts.append(("name", None))
    quoted = quoted_purchases(text, customer)
    for order in orders:
        recipient = order.get("recipient_name")
        if recipient and recipient != name and recipient in text:
            facts.append(("recipient_name", order))
        if order in quoted:
            facts.append(("items", order))
        # An amount alone may be a coincidence (補償 NT$500); with its payment method it is not.
        if (order.get("amount") and f"NT${order['amount']:,}" in text
                and order.get("payment_method") and order["payment_method"] in text):
            facts.append(("amount", order))
        for field in ("address", "order_id", "payment_txn", "tracking_no"):
            if order.get(field) and order[field] in text:
                facts.append((field, order))

    for field, _ in facts:
        ruled_out = roles - holders(field)
        if ruled_out:
            reasons.append((f"mail shows {FIELD_LABELS[field]}", ruled_out, ("field", field)))
        roles -= ruled_out

    since_registration = _day(customer["registration_date"])
    candidates = {}
    for role in sorted(roles, key=ROLES.index):
        bound = known_since(customer, role)
        if bound is None:  # an older canary without a kind: assume registration
            bound = since_registration
        for field, order in facts:
            if order is None:
                continue
            seen = order_seen(order, role)
            if seen is None:
                reasons.append(("mail shows an order this party never handled", {role}, ("never handled", None)))
                break
            bound = max(bound, seen)
        else:
            candidates[source_for(customer["vendor"], role)] = bound
    return {"candidates": candidates, "facts": sorted({field for field, _ in facts}), "reasons": reasons}


def _role_names(roles):
    return ", ".join(sorted(roles, key=ROLES.index))


def _describe(source, covered, alternatives, items, customers, rejected=()):
    role, name, affected = source_info(source)
    hits = [items[i] for i in covered]
    hit_brands = sorted({e["brand"] for e in hits}, key=brand_ids().index)
    hit_ids = {e["customer"]["id"] for e in hits}
    leak_after = max(e["candidates"][source] for e in hits)
    leak_before = min(e["received"] for e in hits)
    consistent = leak_after <= leak_before
    later = [
        since for c in customers
        if c.get("vendor") in affected and c["id"] not in hit_ids
        and (since := known_since(c, role)) and since > leak_after
    ]
    likely_before = min(later) if later and consistent else None
    if likely_before and likely_before > leak_before:
        likely_before = None

    tally = {}
    for entry in hits:
        for text, ruled_out, (kind, value) in entry["reasons"]:
            key = (text, kind, value, tuple(sorted(ruled_out, key=ROLES.index)))
            tally[key] = tally.get(key, 0) + 1
    # evidence_items: the same evidence in structured form, for other languages.
    evidence, evidence_items = [], []
    for (text, kind, value, ruled_out), count in sorted(tally.items(), key=lambda item: -item[1]):
        evidence.append(f"{text} ({count} messages): rules out {_role_names(ruled_out)}")
        evidence_items.append({"kind": kind, "value": value, "count": count, "ruled_out": list(ruled_out)})
    if len(hit_brands) > 1:
        evidence.append(f"hits at {len(hit_brands)} brands ({', '.join(hit_brands)}); "
                        f"explained by one leak at: {', '.join([source] + alternatives)}")
        evidence_items.append({"kind": "shared", "value": hit_brands, "count": len(hit_brands),
                               "ruled_out": [], "sources": [source] + alternatives})

    for split in rejected:
        reason = ("an attacker that mailed one brand mailed none of another's canaries"
                  if split["reason"] == "attacker" else
                  "one brand's canaries stop earlier than the leak date the others imply")
        evidence.append(f"one leak at {split['source']} does not fit hits at {', '.join(split['dropped'])}: "
                        f"{reason} (chance {split['chance']:.1%}); treated as separate leaks")
        evidence_items.append({"kind": "split", "value": split["dropped"], "count": len(split["dropped"]),
                               "ruled_out": [], "sources": [split["source"]], "reason": split["reason"]})

    # A brand holds all of its own data, so its own canaries can never rule it
    # out, and hits at brands sharing a supplier look the same as separate
    # leaks at each of them. Every alert therefore says what it rests on.
    if alternatives:
        basis = "ambiguous"
    elif len(hit_brands) > 1:
        basis = "shared supplier"
    else:
        basis = "single brand"
    alerts = []
    for candidate in [source] + alternatives:
        candidate_role, _, candidate_brands = source_info(candidate)
        if candidate_role == "brand":
            continue
        for brand in candidate_brands:
            if brand not in hit_brands:
                alerts.append({"brand": brand, "source": candidate, "basis": basis})
    return {
        "source": source, "role": role, "name": name, "affected_brands": affected,
        "hit_brands": hit_brands, "messages": len(hits), "canaries_hit": len(hit_ids),
        "message_ids": [e["message"].get("mailpit_id") for e in hits],
        "alternatives": alternatives, "leak_after": leak_after.isoformat(),
        "likely_before": likely_before.isoformat() if likely_before else None,
        "leak_before": leak_before.isoformat(), "consistent": consistent,
        "evidence": evidence, "evidence_items": evidence_items, "alerts": alerts, "basis": basis,
        # The explanation this one competes with when it rests on shared suppliers.
        "separate_leaks": hit_brands if role != "brand" and len(hit_brands) > 1 else [],
    }


# One leak at a shared supplier must fit every hit brand. Below this chance the
# hits are treated as separate leaks instead (see shared_leak_fit).
ALPHA = 0.01
CHECKS = ("attacker", "time")  # which patterns shared_leak_fit tests


def shared_leak_fit(source, covered, items, customers):
    """How well one leak at source explains these hits at several brands.

    Returns (chance, reason, brand): the chance of the least likely pattern
    under one leak, why, and at which brand; (1.0, None, None) when nothing
    looks wrong. One leak gives every brand the same list, with the same cutoff
    date, to the same attackers. Two patterns are unlikely under that:

    - attacker: an attacker group (DetectSender) that mailed canaries at one
      brand mailed none of a hit brand's exposed canaries of the same kinds;
    - time: canaries that the supplier held after a brand's last hit, but
      before the leak date that the other brands imply, were all missed.

    Each attacker mails some share r of the list, so missing n canaries has
    chance (1 - r) ** n. Partial or sparse mailing lowers r and so weakens the
    check, which then keeps the shared leak.
    """
    role, _, _ = source_info(source)
    hits = [items[i] for i in covered]
    brands = sorted({e["brand"] for e in hits})
    if len(brands) < 2:
        return 1.0, None, None
    cutoff = max(e["candidates"][source] for e in hits)
    kinds = {e["customer"].get("kind") for e in hits}
    since = {}
    for customer in customers:
        if customer.get("vendor") in brands and customer.get("kind") in kinds:
            day = known_since(customer, role)
            if day and day <= cutoff:
                since[customer["id"]] = (customer["vendor"], customer.get("kind"), day)
    hit_ids = {e["customer"]["id"] for e in hits}
    worst = (1.0, None, None)

    def consider(chance, reason, brand):
        nonlocal worst
        if chance < worst[0]:
            worst = (chance, reason, brand)

    # Attacker groups: every group should reach every hit brand.
    by_group = {}
    for e in hits:
        by_group.setdefault(e["group"], []).append(e)
    for group_hits in (by_group.values() if "attacker" in CHECKS else ()):
        group_ids = {e["customer"]["id"] for e in group_hits}
        group_kinds = {e["customer"].get("kind") for e in group_hits}
        pool = [cid for cid, (_, kind, _) in since.items() if kind in group_kinds]
        share = len(group_ids & set(pool)) / len(pool) if pool else 0
        reached = {e["brand"] for e in group_hits}
        for brand in brands:
            if brand not in reached:
                missed = sum(1 for cid in pool if since[cid][0] == brand)
                consider((1 - share) ** missed, "attacker", brand)

    # Time: no brand should miss everything between its last hit and the cutoff.
    share = len(hit_ids & set(since)) / len(since) if since else 0
    for brand in (brands if "time" in CHECKS else ()):
        last = max(e["candidates"][source] for e in hits if e["brand"] == brand)
        missed = sum(1 for cid, (vendor, _, day) in since.items()
                     if vendor == brand and day > last and cid not in hit_ids)
        consider((1 - share) ** missed, "time", brand)
    return worst


def _fitting_coverage(source, covered, items, customers):
    """The hits one leak at source can explain, and the split that removed the rest.

    Starts from the brand with the most hits and adds brands while the shared
    leak still fits (shared_leak_fit at least ALPHA).
    """
    chance, reason, _ = shared_leak_fit(source, covered, items, customers)
    if chance >= ALPHA:
        return covered, None
    by_brand = {}
    for index in covered:
        by_brand.setdefault(items[index]["brand"], set()).add(index)
    order = sorted(by_brand, key=lambda b: (-len(by_brand[b]), brand_ids().index(b)))
    kept = set(by_brand[order[0]])
    for brand in order[1:]:
        trial = kept | by_brand[brand]
        if shared_leak_fit(source, trial, items, customers)[0] >= ALPHA:
            kept = trial
    dropped = sorted({items[i]["brand"] for i in covered} - {items[i]["brand"] for i in kept},
                     key=brand_ids().index)
    return kept, {"source": source, "dropped": dropped, "reason": reason, "chance": chance}


def infer_sources(messages, customers):
    """Return (sources, summary): the inferred leak sources, most messages first."""
    hits, unknown = find_canary_hits(messages, customers)
    items, unexplained = [], []
    for message, customer in hits:
        if customer.get("vendor") not in VENDORS:
            continue
        entry = {"message": message, "customer": customer, "brand": customer["vendor"],
                 "received": _day(message["received_at"]), **message_evidence(message, customer)}
        (items if entry["candidates"] else unexplained).append(entry)

    # Attacker groups from sending infrastructure (headers and links only).
    groups = group_senders([e["message"] for e in items], canary_phones(customers))
    for number, group in enumerate(groups):
        for index in group:
            items[index]["group"] = number

    remaining = set(range(len(items)))
    sources = []
    while remaining:
        coverage, splits = {}, {}
        for index in remaining:
            for source in items[index]["candidates"]:
                coverage.setdefault(source, set()).add(index)
        for source in list(coverage):
            coverage[source], split = _fitting_coverage(source, coverage[source], items, customers)
            if split:
                splits[source] = split
        size = max(len(covered) for covered in coverage.values())
        best = sorted((s for s, covered in coverage.items() if len(covered) == size),
                      key=lambda s: (len(source_info(s)[2]), source_ids().index(s)))
        primary = best[0]
        covered = coverage[primary]
        alternatives = [s for s in best[1:] if coverage[s] == covered]
        hit_brands = {items[i]["brand"] for i in covered}
        # Shared leaks this choice rejected: they would have explained these hits too.
        rejected = [split for split in splits.values()
                    if hit_brands & set(source_info(split["source"])[2])]
        sources.append(_describe(primary, sorted(covered), alternatives, items, customers, rejected))
        remaining -= covered
    summary = {"messages": len(messages), "explained": len(items),
               "contradictory": len(unexplained), "unknown": len(unknown)}
    return sources, summary


def evaluate_sources(sources, runs, delivered=None):
    """Score inferred sources and alerts against the true leaks.

    Returns (rows, alert_rows). A true leak whose phishing reached no brand
    yet cannot be inferred and says so.
    """
    leaks = [leak for run in runs for leak in run["leaks"]]
    rows = []
    for leak in leaks:
        brands = leak.get("brands") or [leak.get("vendor")]
        reached = [b for b in brands if delivered is None or (leak["leak_id"], b) in delivered]
        row = {"leak_id": leak["leak_id"], "source": leak.get("source", brands[0]),
               "reached": reached, "status": "not reached"}
        if reached:
            if any(s["source"] == row["source"] for s in sources):
                row["status"] = "top"
            elif any(row["source"] in s["alternatives"] for s in sources):
                row["status"] = "tied"
            else:
                row["status"] = "wrong"
                row["inferred"] = sorted({s["source"] for s in sources if set(reached) & set(s["hit_brands"])})
        rows.append(row)
    alert_rows = []
    for source in sources:
        for alert in source["alerts"]:
            exposed = any(leak.get("source") == alert["source"] and alert["brand"] in (leak.get("brands") or [])
                          for leak in leaks)
            alert_rows.append(dict(alert, correct=exposed))
    return rows, alert_rows


def print_report(sources, summary):
    print(f"{summary['messages']} captured messages: {summary['explained']} explained by a possible source, "
          f"{summary['contradictory']} with contradictory evidence, {summary['unknown']} to unknown addresses")
    if not sources:
        print("No leak source inferred.")
    for number, source in enumerate(sources, start=1):
        print(f"\n[P{number}] {source['source']} ({source['role']}, {source['name']}): "
              f"explains {source['messages']} messages, {source['canaries_hit']} canaries, "
              f"brands hit: {', '.join(source['hit_brands'])}")
        if source["alternatives"]:
            print(f"    cannot be told apart from: {', '.join(source['alternatives'])}")
        if source["separate_leaks"]:
            print(f"    also possible: separate leaks at each of {', '.join(source['separate_leaks'])} "
                  "(the hits look the same; one shared leak is the simpler explanation)")
        for line in source["evidence"]:
            print(f"    evidence: {line}")
        if source["consistent"]:
            print(f"    leak on or after   {source['leak_after']}  [strong*, when this party held every hit canary]")
            if source["likely_before"]:
                print(f"    likely before      {source['likely_before']}  [weak: next canary it held was never mailed]")
            print(f"    certainly by       {source['leak_before']}  [strong*, first phishing received]")
        else:
            print(f"    INCONSISTENT: on or after {source['leak_after']} is later than the first phishing "
                  f"on {source['leak_before']}")
    alerts = [a for s in sources for a in s["alerts"]]
    if alerts:
        print("\nCross-brand alerts (not proof of a leak; ask the supplier to check):")
        for alert in alerts:
            brand = VENDORS[alert["brand"]]["name"]
            supplier = source_info(alert["source"])[1]
            note = {
                "shared supplier": "other brands on it were hit; this brand has no hit yet",
                "single brand": "only one brand was hit, so this supplier is one of several possibilities",
                "ambiguous": "the source is ambiguous, so this is one of several possibilities",
            }[alert["basis"]]
            print(f"    {alert['brand']} ({brand}) also uses {alert['source']} ({supplier}): {note}")
    if sources:
        print("\n* strong bounds assume the canary table's dates and Mailpit's receipt times are trustworthy")


def print_evaluation(rows, alert_rows):
    print("\nCompared with the simulation ground truth:")
    labels = {"top": "inferred", "tied": "among indistinguishable alternatives", "wrong": "WRONG",
              "not reached": "no phishing reached any of its brands yet (not scorable)"}
    for row in rows:
        extra = f", inferred {', '.join(row['inferred'])} instead" if row.get("inferred") else ""
        print(f"  {row['leak_id']} at {row['source']}: {labels[row['status']]}{extra}")
    by_basis = {}
    for row in alert_rows:
        counts = by_basis.setdefault(row["basis"], [0, 0])
        counts[0] += row["correct"]
        counts[1] += 1
    for basis, (correct, total) in sorted(by_basis.items()):
        print(f"  alerts ({basis}): {correct}/{total} went to brands that were really exposed")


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
        sources, summary = infer_sources(messages, customers)
        print_report(sources, summary)
        if args.truth:
            delivered = delivered_pairs(messages, customers, ground_truth_headers(args.emails_db))
            print_evaluation(*evaluate_sources(sources, load_truth(args.truth), delivered))
    except (OSError, sqlite3.Error, ValueError, KeyError) as error:
        print(f"Could not infer sources: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
