#!/usr/bin/env python3
"""List and add brands, suppliers and allowlisted sender domains in the canary database.

The brand table is data in the canary database (db.py), so a new customer
brand is added with a command, not a code change:

    python ManageBrands.py list
    python ManageBrands.py add-brand sunrise --name 日出市集 --domain sunrise-market.test \\
        --platform platform-y --payment payment-q --logistics logistics-m
    python Faker.py --brand sunrise --count 20          # then plant its canaries
    python ManageBrands.py add-supplier platform-z --role platform --name 極光開店 \\
        --id-prefix JG --domain aurora-shop.test
    python ManageBrands.py allow-sender sunrise --domain news.sunrise-market.test
    python ManageBrands.py remove-sender sunrise --domain news.sunrise-market.test

A brand's and a supplier's own domain is allowlisted when it is added;
allow-sender adds further domains it sends legitimate mail from, for example a
newsletter service. See legitimate.py and DESIGN.md section 8.

Brands and suppliers are never deleted here: canaries and past incidents
refer to them.
"""

import argparse
from contextlib import closing
from datetime import date, datetime, timezone
from pathlib import Path
import sqlite3
import sys

from db import (DEFAULT_CUSTOMERS_DB, add_brand, add_supplier, connect_database, init_customer_db,
                read_registry, set_sender_domain)
import vendors
from vendors import SUPPLIER_ROLES, SUPPLIERS, VENDORS, brands_using, check_brand, check_domain, check_supplier


def _open(path):
    connection = connect_database(path)
    init_customer_db(connection)
    vendors.apply_registry(*read_registry(connection))
    return connection


def print_table(connection):
    canaries = dict(connection.execute("SELECT vendor, COUNT(*) FROM customers GROUP BY vendor").fetchall())
    print("Brands:")
    for brand, info in VENDORS.items():
        suppliers = ", ".join(info["suppliers"][role] for role in SUPPLIER_ROLES)
        joined = f", joined {info['joined']}" if info.get("joined") else ""
        print(f"  {brand:<12} {info['name']}  ({suppliers}){joined}; {canaries.get(brand, 0)} canaries")
    print("Suppliers:")
    for supplier, info in SUPPLIERS.items():
        print(f"  {supplier:<12} {info['role']:<9} {info['name']}  IDs {info['id_prefix']}…; "
              f"brands: {', '.join(brands_using(supplier)) or '-'}")
    print("Allowlisted sender domains:")
    for source in vendors.source_ids():
        print(f"  {source:<12} {', '.join(sorted(vendors.sender_domains(source))) or '-'}")


def _report(problems):
    for problem in problems:
        print(f"  - {problem}", file=sys.stderr)
    return 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--db", type=Path, default=DEFAULT_CUSTOMERS_DB, help="canary customer database")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("list", help="show brands, suppliers and the sender allowlist")

    brand = commands.add_parser("add-brand", help="add a customer brand and the suppliers it uses")
    brand.add_argument("id", help="brand ID, lower case, for example sunrise")
    brand.add_argument("--name", required=True, help="display name")
    brand.add_argument("--domain", required=True, help="the brand's own domain (allowlisted)")
    for role in SUPPLIER_ROLES:
        brand.add_argument(f"--{role}", required=True, help=f"{role} supplier ID")
    brand.add_argument("--joined", type=date.fromisoformat, metavar="YYYY-MM-DD",
                       help="day the brand started using the service (default: today)")

    supplier = commands.add_parser("add-supplier", help="add a shop platform, payment or logistics company")
    supplier.add_argument("id", help="supplier ID, for example platform-z")
    supplier.add_argument("--role", required=True, choices=SUPPLIER_ROLES)
    supplier.add_argument("--name", required=True, help="display name")
    supplier.add_argument("--id-prefix", required=True, help="two capital letters its IDs start with")
    supplier.add_argument("--domain", required=True, help="the domain its notices come from (allowlisted)")

    for name, text in (("allow-sender", "allowlist another sending domain for a brand or supplier"),
                       ("remove-sender", "take a sending domain off the allowlist")):
        sender = commands.add_parser(name, help=text)
        sender.add_argument("source", help="brand or supplier ID")
        sender.add_argument("--domain", required=True)

    args = parser.parse_args(argv)
    try:
        with closing(_open(args.db)) as connection:
            if args.command == "list":
                print_table(connection)
                return 0
            if args.command == "add-brand":
                suppliers = {role: getattr(args, role) for role in SUPPLIER_ROLES}
                domain = args.domain.lower()
                problems = check_brand(args.id, args.name, domain, suppliers)
                if problems:
                    print(f"Cannot add brand {args.id}:", file=sys.stderr)
                    return _report(problems)
                today = datetime.now(timezone.utc).date()
                if args.joined and args.joined > today:
                    return _report([f"--joined {args.joined} is in the future"])
                joined = (args.joined or today).isoformat()
                add_brand(connection, args.id, args.name.strip(), domain, suppliers, joined)
                print(f"Added brand {args.id} ({args.name.strip()}), joined {joined}; allowlisted {domain}")
                for role in SUPPLIER_ROLES:
                    others = [b for b in brands_using(suppliers[role]) if b != args.id]
                    print(f"  {role}: {suppliers[role]}, shared with {', '.join(others) or 'no other brand yet'}")
                print(f"Next: plant its canaries with  python Faker.py --db {args.db} --brand {args.id} --count 20")
                return 0
            if args.command == "add-supplier":
                domain = args.domain.lower()
                problems = check_supplier(args.id, args.role, args.name, args.id_prefix, domain)
                if problems:
                    print(f"Cannot add supplier {args.id}:", file=sys.stderr)
                    return _report(problems)
                add_supplier(connection, args.id, args.role, args.name.strip(), args.id_prefix, domain)
                print(f"Added {args.role} supplier {args.id} ({args.name.strip()}); allowlisted {domain}")
                return 0
            # allow-sender / remove-sender
            if args.source not in vendors.source_ids():
                return _report([f"unknown brand or supplier: {args.source!r} (see: python ManageBrands.py list)"])
            domain = args.domain.lower()
            if args.command == "allow-sender":
                if problems := check_domain(domain):
                    return _report(problems)
                changed = set_sender_domain(connection, args.source, domain, True)
                print(f"{'Allowlisted' if changed else 'Already allowlisted:'} {domain} for {args.source}")
            else:
                changed = set_sender_domain(connection, args.source, domain, False)
                print(f"{'Removed' if changed else 'Not on the allowlist:'} {domain} for {args.source}")
            return 0
    except (OSError, sqlite3.Error, ValueError) as error:
        print(f"Could not update the brand table: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
