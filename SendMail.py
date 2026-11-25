#!/usr/bin/env python3
"""Simulate vendor data leaks and phishing from several attackers to local Mailpit.

Scenario for each run:

1. Some vendors leak their customer table on a leak date. A leak contains only
   customers registered by that date and, for order leaks, only purchases made
   by then. A "basic" leak has names and emails but no orders.
2. Each leak is obtained by one or two attackers. Each attacker has its own
   sender identity, headers, link domain, time zone and favourite templates,
   and mails part of the leaked records. Templates overlap between attackers,
   so a template alone does not identify the sender.

The ground truth is written to X-PPC-* headers and appended to
data/scenarios.jsonl. Analysis code must not read either; they exist only to
score the analysis afterwards.
"""

import argparse
from datetime import date, datetime, timedelta, timezone
from email.headerregistry import Address
from email.message import EmailMessage
from email.utils import format_datetime, make_msgid
import json
from pathlib import Path
import random
import smtplib
import sqlite3
import sys

from db import DATA_DIR, DEFAULT_CUSTOMERS_DB, load_customers
from vendors import VENDORS


SMTP_HOST = "127.0.0.1"
DEFAULT_SCENARIO_LOG = DATA_DIR / "scenarios.jsonl"
FOOTER = (
    "【PPC 本機釣魚郵件演練】此信僅供 Mailpit 測試，"
    "所有連結均使用測試網域，請勿提供任何真實個人或付款資料。\n"
)

# needs_order: the template quotes a purchase, so it needs a leak with orders.
TEMPLATES = {
    "installment-cancellation": {
        "subject": "[演練] 訂單付款設定異常，請確認分期設定",
        "needs_order": True,
        "body": (
            "{name} 您好：\n\n"
            "您於 {bought_time} 在{vendor_name}購買的商品 {product_id}，被系統誤設為分期付款。"
            "請立即前往 https://{link_domain}/cancel 確認並取消設定，避免重複扣款。"
        ),
    },
    "delivery-fee": {
        "subject": "[演練] 包裹暫停配送，請補繳運費",
        "needs_order": True,
        "body": (
            "{name} 您好：\n\n"
            "您於 {bought_time} 在{vendor_name}訂購的商品 {product_id} 已到配送站，"
            "因運費不足暫時無法送達。請前往 https://{link_domain}/fee "
            "補繳運費，以免包裹退回。"
        ),
    },
    "refund-verification": {
        "subject": "[演練] 訂單退款通知，請驗證帳戶",
        "needs_order": True,
        "body": (
            "{name} 您好：\n\n"
            "您於 {bought_time} 在{vendor_name}購買的商品 {product_id} 符合退款資格。"
            "請在 24 小時內至 https://{link_domain}/verify 完成帳戶驗證，"
            "以領取本次退款。"
        ),
    },
    "account-security": {
        "subject": "[演練] 帳號異常登入通知，請重新驗證",
        "needs_order": False,
        "body": (
            "{name} 您好：\n\n"
            "系統偵測到您的{vendor_name}會員帳號於異地登入。"
            "請於 12 小時內至 https://{link_domain}/login 重新驗證身分，"
            "以免帳號遭到停用。"
        ),
    },
}

# {vendor_name} and {vendor_slug} are filled from the leaked vendor. All
# domains are fictional and use the reserved .test TLD.
ATTACKERS = {
    "attacker-a": {
        # Impersonates the leaked vendor with a look-alike domain.
        "from_name": "{vendor_name} 客服中心",
        "from_addr": "service@{vendor_slug}-help.test",
        "reply_to": "refund-desk@quickmail-a.test",
        "msgid_domain": "mx1.quickmail-a.test",
        "mailer": "PHPMailer 6.8.0 (https://github.com/PHPMailer/PHPMailer)",
        "link_domain": "{vendor_slug}-secure-pay.test",
        "utc_offset_hours": 8,
        "signature": "{vendor_name} 客服中心 敬上",
        "templates": ("installment-cancellation", "refund-verification"),
    },
    "attacker-b": {
        # Poses as a delivery company.
        "from_name": "宅配物流通知",
        "from_addr": "notice@parcel-tracking.test",
        "reply_to": None,
        "msgid_domain": "parcel-tracking.test",
        "mailer": "Microsoft Outlook 16.0",
        "link_domain": "parcel-fee.test",
        "utc_offset_hours": 0,
        "signature": "物流服務中心",
        "templates": ("delivery-fee", "account-security"),
    },
    "attacker-c": {
        # Generic "member services" sender.
        "from_name": "會員服務中心",
        "from_addr": "member@account-center.test",
        "reply_to": "help@account-center.test",
        "msgid_domain": "smtp.account-center.test",
        "mailer": None,
        "link_domain": "member-verify.test",
        "utc_offset_hours": 7,
        "signature": "會員服務中心 敬啟",
        "templates": ("refund-verification", "account-security", "installment-cancellation"),
    },
}


def positive_int(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return number


def smtp_port(value):
    number = positive_int(value)
    if number > 65535:
        raise argparse.ArgumentTypeError("must be between 1 and 65535")
    return number


def _usable_templates(attacker_id, record):
    """Templates this attacker can fill for this leaked record."""
    return [
        template_id for template_id in ATTACKERS[attacker_id]["templates"]
        if record["purchases"] or not TEMPLATES[template_id]["needs_order"]
    ]


def leaked_record(customer, leak_date, fields):
    """Copy what the attacker actually gets: no orders after the leak date."""
    purchases = []
    if fields == "orders":
        purchases = [
            purchase for purchase in customer.get("purchases") or []
            if datetime.fromisoformat(purchase["bought_time"]).date() <= leak_date
        ]
    return {
        "id": customer["id"],
        "name": customer["name"],
        "email": customer["email"],
        "vendor": customer["vendor"],
        "purchases": purchases,
    }


def simulate_leaks(customers, rng, leak_count=2, run_id="run"):
    """Pick leaking vendors and plan each attacker's messages.

    Returns (scenario, planned) where planned is a list of
    (record, attacker_id, leak_id, template_id) in random send order.
    """
    if leak_count < 1:
        raise ValueError("leak_count must be a positive integer")
    by_vendor = {}
    for customer in customers:
        if customer.get("vendor") in VENDORS:
            by_vendor.setdefault(customer["vendor"], []).append(customer)
    if not by_vendor:
        raise ValueError("no customers have a vendor; regenerate them with Faker.py")

    leaks, campaigns, planned = [], [], []
    for number, vendor in enumerate(
        rng.sample(sorted(by_vendor), min(leak_count, len(by_vendor))), start=1
    ):
        members = by_vendor[vendor]
        dates = sorted(date.fromisoformat(c["registration_date"]) for c in members)
        # Leak between the median and the latest registration, so at least half
        # of the vendor's customers leak and later sign-ups usually do not.
        earliest, latest = dates[len(dates) // 2], dates[-1]
        leak_date = earliest + timedelta(days=rng.randint(0, (latest - earliest).days))
        fields = rng.choice(("basic", "orders"))
        records = [
            leaked_record(c, leak_date, fields)
            for c in members if date.fromisoformat(c["registration_date"]) <= leak_date
        ]
        leak_id = f"{run_id}-leak-{number}"
        leaks.append({
            "leak_id": leak_id,
            "vendor": vendor,
            "leak_date": leak_date.isoformat(),
            "fields": fields,
            "vendor_customers": len(members),
            "customer_ids": [record["id"] for record in records],
        })

        # Attackers only buy a leak whose fields fit at least one of their templates.
        buyers = [a for a in ATTACKERS if any(_usable_templates(a, r) for r in records)]
        for attacker_id in rng.sample(buyers, min(len(buyers), rng.randint(1, 2))):
            usable = [r for r in records if _usable_templates(attacker_id, r)]
            targets = rng.sample(usable, max(1, round(len(usable) * rng.uniform(0.5, 1.0))))
            targets.sort(key=lambda record: record["id"])
            campaigns.append({
                "attacker": attacker_id,
                "leak_id": leak_id,
                "customer_ids": [record["id"] for record in targets],
            })
            for record in targets:
                template_id = rng.choice(_usable_templates(attacker_id, record))
                planned.append((record, attacker_id, leak_id, template_id))

    rng.shuffle(planned)  # receipt order must not reveal the campaign
    scenario = {"run_id": run_id, "leaks": leaks, "campaigns": campaigns}
    return scenario, planned


def build_message(record, template_id, attacker_id, leak_id="", sent_at=None):
    template = TEMPLATES[template_id]
    attacker = ATTACKERS[attacker_id]
    vendor = VENDORS.get(record.get("vendor"), {"name": "本商城"})
    fill = {
        "vendor_name": vendor["name"],
        "vendor_slug": record.get("vendor") or "shop",
    }
    purchases = record.get("purchases") or []
    purchase = purchases[-1] if purchases else {}
    link_domain = attacker["link_domain"].format(**fill)
    body = template["body"].format(
        name=record["name"],
        product_id=purchase.get("ID", "近期訂單"),
        bought_time=purchase.get("bought_time", "近期"),
        link_domain=link_domain,
        **fill,
    )
    tz = timezone(timedelta(hours=attacker["utc_offset_hours"]))
    sent_at = (sent_at or datetime.now(timezone.utc)).astimezone(tz)

    message = EmailMessage()
    message["From"] = Address(
        attacker["from_name"].format(**fill), addr_spec=attacker["from_addr"].format(**fill)
    )
    message["To"] = Address(record["name"], addr_spec=record["email"])
    if attacker["reply_to"]:
        message["Reply-To"] = attacker["reply_to"]
    message["Subject"] = template["subject"]
    message["Date"] = format_datetime(sent_at)
    message["Message-ID"] = make_msgid(domain=attacker["msgid_domain"])
    if attacker["mailer"]:
        message["X-Mailer"] = attacker["mailer"]
    # Ground truth for scoring only; analysis must ignore X-PPC-* headers.
    message["X-PPC-Simulation"] = "true"
    message["X-PPC-Template"] = template_id
    message["X-PPC-Attacker"] = attacker_id
    if leak_id:
        message["X-PPC-Leak"] = leak_id
    message.set_content(
        body + "\n\n" + attacker["signature"].format(**fill) + "\n\n" + FOOTER
    )
    return message


def send_messages(planned, port=1025):
    """Connect only to loopback; recipient domains never select the SMTP server."""
    if not 1 <= port <= 65535:
        raise ValueError("SMTP port must be between 1 and 65535")
    if not planned:
        return 0
    count = 0
    with smtplib.SMTP(SMTP_HOST, port, timeout=10) as smtp:
        for record, attacker_id, leak_id, template_id in planned:
            message = build_message(record, template_id, attacker_id, leak_id)
            smtp.send_message(message, to_addrs=[record["email"]])
            count += 1
    return count


def append_scenario(path, scenario):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as log:
        log.write(json.dumps(scenario, ensure_ascii=False) + "\n")


def print_summary(scenario, planned):
    for leak in scenario["leaks"]:
        print(
            f"{leak['leak_id']}: {leak['vendor']} leaked {len(leak['customer_ids'])}/"
            f"{leak['vendor_customers']} customers on {leak['leak_date']} ({leak['fields']})"
        )
    for campaign in scenario["campaigns"]:
        print(
            f"  {campaign['attacker']} bought {campaign['leak_id']}, "
            f"mails {len(campaign['customer_ids'])} customers"
        )
    print(f"{len(planned)} messages planned")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--db", type=Path, default=DEFAULT_CUSTOMERS_DB, help="customer SQLite database")
    parser.add_argument("--seed", type=int, help="seed which vendors leak, when, and who buys them")
    parser.add_argument("--leaks", type=positive_int, default=2, help="vendors that leak (default: 2)")
    parser.add_argument("--port", type=smtp_port, default=1025, help="local Mailpit SMTP port (default: 1025)")
    parser.add_argument("--scenario-log", type=Path, default=DEFAULT_SCENARIO_LOG,
                        help="JSON Lines ground-truth log, one line per run")
    parser.add_argument("--dry-run", action="store_true", help="print the plan without sending or logging")
    args = parser.parse_args(argv)
    if not args.db.is_file():
        print(f"Customer database not found: {args.db}. Run Faker.py first.", file=sys.stderr)
        return 1
    run_id = "run-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    try:
        customers = load_customers(args.db)
        if not customers:
            print("No customers found. Run Faker.py first.", file=sys.stderr)
            return 1
        scenario, planned = simulate_leaks(customers, random.Random(args.seed), args.leaks, run_id)
        print_summary(scenario, planned)
        if args.dry_run:
            return 0
        sent = send_messages(planned, args.port)
        append_scenario(args.scenario_log, scenario)
    except (OSError, sqlite3.Error, smtplib.SMTPException, ValueError, KeyError) as error:
        print(f"Could not complete sending: {error}. Check Mailpit on localhost:{args.port}.", file=sys.stderr)
        return 1
    print(f"Sent {sent} simulation emails to Mailpit at localhost:{args.port}")
    print(f"Appended the ground truth for {run_id} to {args.scenario_log}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
