#!/usr/bin/env python3
"""Generate canary customers of fictional brands, store them in SQLite, and export their emails.

Each customer belongs to one brand and is one of four canary kinds; see
vendors.py and DESIGN.md section 2.

    python Faker.py --count 100                       # canaries for every brand
    python Faker.py --brand sunrise --count 20        # only a newly added brand

Canaries register on random days from --since (default: three years ago, or
the day a brand added with ManageBrands.py joined) until today.

Every brand first gets at least --min-per-kind canaries of each kind (default:
5, counting the canaries already in the database); the rest of --count is
spread at random. With too small a --count the minimum is filled as evenly as
possible and the brands still short are printed.
"""

import argparse
from contextlib import closing
from datetime import date, datetime, time, timedelta, timezone
import json
from pathlib import Path
import random
import sqlite3
import sys

from faker import Faker

from db import (
    DEFAULT_CUSTOMERS_DB,
    DEFAULT_EMAIL_LIST,
    connect_database,
    init_customer_db,
    read_registry,
)
import vendors
from vendors import CANARY_MAIL_DOMAINS, SUPPLIERS, VENDORS




def positive_int(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return number


PAYMENT_METHODS = ("信用卡", "信用卡", "ATM 轉帳", "超商代碼")
KIND_WEIGHTS = {"member_only": 25, "buyer": 40, "gift": 15, "paid_cancelled": 20}
SHIPPING_ROOM = timedelta(days=4)  # orders leave time to pay and ship before now
HISTORY = timedelta(days=3 * 365)  # default registration window
MIN_PER_KIND = 5  # canaries of each kind every brand gets before the rest is random


def fake_phone(rng):
    """A fictional phone number; the 0900 prefix marks it as test data."""
    return f"0900-{rng.randint(0, 999):03d}-{rng.randint(0, 999):03d}"


def make_order(fake, rng, brand, ordered_at, kind, buyer_name, buyer_phone):
    """One order as the brand's platform records it, with every party's ID and time.

    The platform issues order_id, the payment provider payment_txn and the
    logistics company tracking_no, each with its own prefix (vendors.SUPPLIERS).
    A paid_cancelled order has no shipping data. A gift goes to a separate
    canary recipient, the only person the logistics company knows.
    """
    suppliers = {role: SUPPLIERS[s] for role, s in VENDORS[brand]["suppliers"].items()}
    method = rng.choice(PAYMENT_METHODS)
    paid_at = ordered_at + timedelta(minutes=rng.randint(1, 120))
    cancelled = kind == "paid_cancelled"
    shipped_at = None if cancelled else paid_at + timedelta(hours=rng.randint(20, 72))
    gift = kind == "gift"
    return {
        "ID": f"SKU-{rng.randint(1000, 1099)}",
        "bought_time": ordered_at.isoformat(timespec="seconds"),
        "order_id": f"{suppliers['platform']['id_prefix']}{ordered_at:%y%m%d}{rng.randint(0, 99999):05d}",
        "amount": rng.randrange(390, 6000, 10),
        "payment_method": method,
        "installments": rng.choice((1, 3, 6)) if method == "信用卡" else 1,
        "paid_at": paid_at.isoformat(timespec="seconds"),
        "payment_txn": f"{suppliers['payment']['id_prefix']}{rng.randint(0, 10**12 - 1):012d}",
        "status": "cancelled" if cancelled else "shipped",
        "shipped_at": shipped_at.isoformat(timespec="seconds") if shipped_at else None,
        "tracking_no": None if cancelled else
            f"{suppliers['logistics']['id_prefix']}{rng.randint(0, 10**10 - 1):010d}",
        "recipient_name": fake.name() if gift else buyer_name,
        "recipient_phone": fake_phone(rng) if gift else buyer_phone,
        "address": " ".join(fake.address().split()),
    }


def make_customer(fake, rng, now, brands=None, starts=None, brand=None, kind=None):
    """A canary customer of one brand, of one canary kind (vendors.CANARY_KINDS).

    brands: the brand IDs to pick from (default: every brand). starts: each
    brand's earliest registration day (default: three years before now). brand,
    kind: make exactly this brand and kind instead of a random one. Times are
    UTC. Every order is placed after registration and leaves room to be paid
    and shipped before now. A customer registered too recently to have room for
    an order becomes member_only; a requested kind with orders registers early
    enough when the brand's start day allows it.
    """
    brand = brand or rng.choice(brands or vendors.brand_ids())  # each canary address is given to one brand only
    start = (starts or {}).get(brand) or now.date() - HISTORY
    latest_order = now - SHIPPING_ROOM
    end = now.date()
    last_with_room = (latest_order - timedelta(seconds=1)).date()
    if kind not in (None, "member_only") and start <= last_with_room:
        end = last_with_room
    registration_date = fake.date_between(start_date=start, end_date=end)
    registered_at = datetime.combine(registration_date, time.min, tzinfo=timezone.utc)
    kind = kind or rng.choices(list(KIND_WEIGHTS), weights=list(KIND_WEIGHTS.values()))[0]
    if latest_order <= registered_at:
        kind = "member_only"
    name, phone = fake.name(), fake_phone(rng)
    purchases = []
    if kind != "member_only":
        available_seconds = int((latest_order - registered_at).total_seconds())
        for _ in range(rng.randint(1, 3)):
            ordered_at = registered_at + timedelta(seconds=rng.randint(0, available_seconds))
            purchases.append(make_order(fake, rng, brand, ordered_at, kind, name, phone))
        purchases.sort(key=lambda purchase: purchase["bought_time"])
    return {
        "name": name,
        "registration_date": registration_date.isoformat(),
        # An ordinary-looking address in a reserved test domain: no real
        # mailbox, and no pattern that marks it as a canary.
        "email": f"{fake.user_name()}{rng.randint(10, 9999)}@{rng.choice(CANARY_MAIL_DOMAINS)}".lower(),
        "phone": phone,
        "purchases": purchases,
        "vendor": brand,
        "kind": kind,
    }


def registration_start(brand, now, since=None):
    """The earliest day a canary of this brand can have registered.

    A canary can only exist since the brand started using the service, so a
    brand added with a joined date gets canaries from that day on, also when
    canaries are made for every brand at once.
    """
    if since:
        start = since
    else:
        joined = VENDORS[brand].get("joined") if brand else None
        start = max(date.fromisoformat(joined), now.date() - HISTORY) if joined else now.date() - HISTORY
    if start > now.date():
        raise ValueError(f"canaries cannot register in the future ({start})")
    return start


def kind_counts(connection, brands):
    """{(brand, kind): canaries in the database} for these brands, zero included."""
    counts = {(b, kind): 0 for b in brands for kind in KIND_WEIGHTS}
    placeholders = ",".join("?" * len(brands))
    for b, kind, n in connection.execute(
            f"SELECT vendor, kind, COUNT(*) FROM customers WHERE vendor IN ({placeholders}) "
            "GROUP BY vendor, kind", tuple(brands)):
        if (b, kind) in counts:
            counts[(b, kind)] = n
    return counts


def plan_slots(counts, count, minimum, rng):
    """The (brand, kind) of each canary to make; (None, None) is a random one.

    Slots that bring every brand up to minimum canaries of each kind come
    first, one round at a time so a small count spreads evenly; the rest is
    random. The order is shuffled so IDs do not reveal the plan.
    """
    required = []
    for level in range(minimum):
        required.extend(key for key, have in counts.items() if have <= level)
    slots = required[:count] + [(None, None)] * max(0, count - len(required))
    rng.shuffle(slots)
    return slots


def shortfall(counts, minimum):
    """{(brand, kind): missing} for every brand and kind still below minimum."""
    return {key: minimum - have for key, have in counts.items() if have < minimum}


def generate_customers(count=100, db_path=DEFAULT_CUSTOMERS_DB,
                       email_list_path=DEFAULT_EMAIL_LIST, seed=None, brand=None, since=None,
                       min_per_kind=MIN_PER_KIND, report=None):
    """Append customers without deleting existing records; export the complete list.

    brand: only make canaries for this brand (for example one that just joined).
    since: the earliest registration day, a date. min_per_kind: canaries of
    each kind every brand has afterwards, counting existing ones, as far as
    count allows. report: a dict that receives "short", the brands and kinds
    still below min_per_kind.
    """
    if count < 1:
        raise ValueError("count must be a positive integer")
    if min_per_kind < 0:
        raise ValueError("min_per_kind cannot be negative")
    db_path = Path(db_path)
    email_list_path = Path(email_list_path)
    if db_path.resolve() == email_list_path.resolve():
        raise ValueError("the email list and database must be different files")
    fake = Faker("zh_TW")
    fake.seed_instance(seed)
    rng = random.Random(seed)
    now = datetime.now(timezone.utc).replace(microsecond=0)
    generated = []
    with closing(connect_database(db_path)) as connection:
        init_customer_db(connection)
        vendors.apply_registry(*read_registry(connection))
        if brand and brand not in VENDORS:
            raise ValueError(f"unknown brand {brand!r}; add it first with ManageBrands.py add-brand")
        brands = (brand,) if brand else vendors.brand_ids()
        starts = {b: registration_start(b, now, since) for b in brands}
        existing = {row[0] for row in connection.execute("SELECT email FROM customers")}
        counts = kind_counts(connection, brands)
        slots = plan_slots(counts, count, min_per_kind, rng)
        with connection:
            while len(generated) < count:
                want_brand, want_kind = slots[len(generated)]
                customer = make_customer(fake, rng, now, brands, starts, want_brand, want_kind)
                if customer["email"] in existing:
                    continue
                cursor = connection.execute(
                    "INSERT INTO customers (name, registration_date, email, purchases, vendor, kind, phone) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (customer["name"], customer["registration_date"], customer["email"],
                     json.dumps(customer["purchases"], ensure_ascii=False), customer["vendor"],
                     customer["kind"], customer["phone"]),
                )
                customer["id"] = cursor.lastrowid
                generated.append(customer)
                existing.add(customer["email"])
                key = (customer["vendor"], customer["kind"])
                counts[key] = counts.get(key, 0) + 1
        if report is not None:
            report["short"] = shortfall(counts, min_per_kind)
        emails = [row[0] for row in connection.execute("SELECT email FROM customers ORDER BY id")]
    email_list_path.parent.mkdir(parents=True, exist_ok=True)
    email_list_path.write_text("\n".join(emails) + "\n", encoding="utf-8")
    return generated


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--count", type=positive_int, default=100, help="customers to append (default: 100)")
    parser.add_argument("--seed", type=int, help="seed names, dates, addresses, and purchases")
    parser.add_argument("--db", type=Path, default=DEFAULT_CUSTOMERS_DB, help="customer SQLite database")
    parser.add_argument("--email-list", type=Path, default=DEFAULT_EMAIL_LIST, help="output text file, one email per line")
    parser.add_argument("--brand", help="only make canaries for this brand ID (see ManageBrands.py list)")
    parser.add_argument("--since", type=date.fromisoformat, metavar="YYYY-MM-DD",
                        help="earliest registration day (default: 3 years ago, or the brand's joined day)")
    parser.add_argument("--min-per-kind", type=int, default=MIN_PER_KIND, metavar="N",
                        help=f"canaries of each kind every brand gets first (default: {MIN_PER_KIND}; 0 = all random)")
    args = parser.parse_args(argv)
    if args.min_per_kind < 0:
        parser.error("--min-per-kind cannot be negative")
    report = {}
    try:
        customers = generate_customers(args.count, args.db, args.email_list, args.seed, args.brand, args.since,
                                       args.min_per_kind, report)
    except (OSError, sqlite3.Error, ValueError) as error:
        print(f"Could not generate customers: {error}", file=sys.stderr)
        return 1
    kinds = {}
    for customer in customers:
        kinds[customer["kind"]] = kinds.get(customer["kind"], 0) + 1
    target = f" of {args.brand}" if args.brand else ""
    print(f"Added {len(customers)} customers{target} to {args.db}: "
          + ", ".join(f"{kind} {n}" for kind, n in sorted(kinds.items())))
    print(f"Exported the complete email list to {args.email_list}")
    short = report.get("short") or {}
    if short:
        missing = sum(short.values())
        print(f"Warning: {missing} canaries short of {args.min_per_kind} per brand and kind: "
              + ", ".join(f"{b}/{kind} {n}" for (b, kind), n in sorted(short.items()))
              + ". Run again with a larger --count to fill them.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
