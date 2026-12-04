#!/usr/bin/env python3
"""Generate canary customers of fictional brands, store them in SQLite, and export their emails.

Each customer belongs to one brand and is one of four canary kinds; see
vendors.py and DESIGN.md section 2.
"""

import argparse
from contextlib import closing
from datetime import datetime, time, timedelta, timezone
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
)
from vendors import SUPPLIERS, VENDOR_IDS, VENDORS


EMAIL_DOMAINS = ("gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "icloud.com")


def positive_int(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return number


PAYMENT_METHODS = ("信用卡", "信用卡", "ATM 轉帳", "超商代碼")
KIND_WEIGHTS = {"member_only": 25, "buyer": 40, "gift": 15, "paid_cancelled": 20}
SHIPPING_ROOM = timedelta(days=4)  # orders leave time to pay and ship before now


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


def make_customer(fake, rng, now):
    """A canary customer of one brand, of one canary kind (vendors.CANARY_KINDS).

    Times are UTC. Every order is placed after registration and leaves room to
    be paid and shipped before now. A customer registered too recently to have
    room for an order becomes member_only.
    """
    brand = rng.choice(VENDOR_IDS)  # each canary address is given to one brand only
    registration_date = fake.date_between(
        start_date=now.date() - timedelta(days=3 * 365), end_date=now.date()
    )
    registered_at = datetime.combine(registration_date, time.min, tzinfo=timezone.utc)
    kind = rng.choices(list(KIND_WEIGHTS), weights=list(KIND_WEIGHTS.values()))[0]
    latest_order = now - SHIPPING_ROOM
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
        "email": f"ppc.{fake.uuid4().replace('-', '')}@{rng.choice(EMAIL_DOMAINS)}",
        "phone": phone,
        "purchases": purchases,
        "vendor": brand,
        "kind": kind,
    }


def generate_customers(count=100, db_path=DEFAULT_CUSTOMERS_DB,
                       email_list_path=DEFAULT_EMAIL_LIST, seed=None):
    """Append customers without deleting existing records; export the complete list."""
    if count < 1:
        raise ValueError("count must be a positive integer")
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
        existing = {row[0] for row in connection.execute("SELECT email FROM customers")}
        with connection:
            while len(generated) < count:
                customer = make_customer(fake, rng, now)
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
    args = parser.parse_args(argv)
    try:
        customers = generate_customers(args.count, args.db, args.email_list, args.seed)
    except (OSError, sqlite3.Error, ValueError) as error:
        print(f"Could not generate customers: {error}", file=sys.stderr)
        return 1
    print(f"Added {len(customers)} customers to {args.db}")
    print(f"Exported the complete email list to {args.email_list}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
