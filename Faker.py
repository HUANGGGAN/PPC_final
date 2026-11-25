#!/usr/bin/env python3
"""Generate synthetic customers, store them in SQLite, and export their emails."""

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
from vendors import VENDOR_IDS


EMAIL_DOMAINS = ("gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "icloud.com")


def positive_int(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return number


def make_customer(fake, rng, now):
    """Keep purchases between registration and the generation time (all UTC)."""
    registration_date = fake.date_between(
        start_date=now.date() - timedelta(days=3 * 365), end_date=now.date()
    )
    registered_at = datetime.combine(registration_date, time.min, tzinfo=timezone.utc)
    available_seconds = int((now - registered_at).total_seconds())
    purchases = []
    for _ in range(rng.randint(1, 5)):
        bought_at = registered_at + timedelta(seconds=rng.randint(0, available_seconds))
        purchases.append({
            "ID": f"SKU-{rng.randint(1000, 1099)}",
            "bought_time": bought_at.isoformat(timespec="seconds"),
        })
    purchases.sort(key=lambda purchase: purchase["bought_time"])
    return {
        "name": fake.name(),
        "registration_date": registration_date.isoformat(),
        "email": f"ppc.{fake.uuid4().replace('-', '')}@{rng.choice(EMAIL_DOMAINS)}",
        "purchases": purchases,
        # Each canary address is given to exactly one vendor.
        "vendor": rng.choice(VENDOR_IDS),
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
                    "INSERT INTO customers (name, registration_date, email, purchases, vendor) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (customer["name"], customer["registration_date"], customer["email"],
                     json.dumps(customer["purchases"], ensure_ascii=False), customer["vendor"]),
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
