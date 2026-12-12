"""Shared test data: canary customers of every brand and kind, and captured rows.

Customers are built with Faker.make_order, so orders carry every party's IDs
and times exactly as the generator writes them, but with fixed, spread-out
dates so tests can reason about leak windows.
"""

from datetime import date, datetime, time, timedelta, timezone
import random

from faker import Faker as FakerFactory

from Faker import fake_phone, make_order
import SendMail
from vendors import CANARY_KINDS, DEFAULT_VENDORS

BRANDS = tuple(DEFAULT_VENDORS)  # the default brand table, in order

KINDS = tuple(CANARY_KINDS)
RECEIVED = datetime(2026, 11, 25, tzinfo=timezone.utc)


def sample_customers(count=40, seed=0):
    """Customer i: brand i % 5, kind (i // 5) % 4, registered 15 * i days after 2025-01-01.

    Customers that order have one order five days after registering.
    """
    fake = FakerFactory("zh_TW")
    fake.seed_instance(seed)
    rng = random.Random(seed)
    customers = []
    for index in range(count):
        brand = BRANDS[index % len(BRANDS)]
        kind = KINDS[(index // len(BRANDS)) % len(KINDS)]
        registered = date(2025, 1, 1) + timedelta(days=15 * index)
        name, phone = f"顧客{index}", fake_phone(rng)
        purchases = []
        if kind != "member_only":
            ordered = datetime.combine(registered + timedelta(days=5), time(12), tzinfo=timezone.utc)
            purchases.append(make_order(fake, rng, brand, ordered, kind, name, phone))
        customers.append({
            "id": index + 1, "name": name, "email": f"canary{index}@yunmail.test", "phone": phone,
            "registration_date": registered.isoformat(), "vendor": brand, "kind": kind,
            "purchases": purchases,
        })
    return customers


def pick(customers, brand, kind, skip=0):
    """The (skip+1)-th customer of this brand and kind."""
    return [c for c in customers if c["vendor"] == brand and c["kind"] == kind][skip]


def full_record(customer):
    """What a brand or platform leak of all orders gives an attacker."""
    return SendMail.leaked_record(customer, "platform", date(2099, 1, 1), "orders")


def captured(message, number=0, received_at=None):
    """Shape an EmailMessage like a row CatchMail.py stores, headers included.

    X-PPC-* headers are left out, as CatchMail.py moves them to truth_json.
    """
    headers = {}
    for name, value in message.items():
        if not name.lower().startswith("x-ppc-"):
            headers.setdefault(name, []).append(str(value))
    sender = message["From"].addresses[0]
    recipient = message["To"].addresses[0]
    return {
        "mailpit_id": str(number),
        "message_id": str(message["Message-ID"]).strip("<>"),
        "sender_name": sender.display_name,
        "sender_email": sender.addr_spec,
        "recipients": [{"Name": recipient.display_name, "Address": recipient.addr_spec}],
        "subject": str(message["Subject"]),
        "text_body": message.get_content(),
        "html_body": "",
        "received_at": received_at or (RECEIVED + timedelta(seconds=number)).isoformat(),
        "headers": headers,
    }


def truth(message):
    """The X-PPC-* headers of a built message, as CatchMail.py saves them."""
    return {name: [str(value)] for name, value in message.items() if name.lower().startswith("x-ppc-")}


def build(item):
    return SendMail.build_message(
        item["record"], item["script"], item["attacker"], item["leak_id"], item["variant"],
        item["cta"], source=item["source"], wave=item["wave"],
    )


def simulate(seed, customers=None, leaks=2, sources=None, run_id="t"):
    """Plan a run and build every message.

    Returns (customers, scenario, planned, rows, messages); rows[i] is the
    captured form of messages[i], which was built from planned[i].
    """
    customers = customers or sample_customers()
    scenario, planned = SendMail.simulate_leaks(
        customers, random.Random(seed), leaks, run_id, sources
    )
    messages = [build(item) for item in planned]
    rows = [captured(message, number) for number, message in enumerate(messages)]
    return customers, scenario, planned, rows, messages
