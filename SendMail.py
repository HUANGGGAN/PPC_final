#!/usr/bin/env python3
"""Send one of three phishing simulations per customer to local Mailpit."""

import argparse
from datetime import datetime, timezone
from email.headerregistry import Address
from email.message import EmailMessage
from email.utils import format_datetime, make_msgid
from pathlib import Path
import random
import smtplib
import sqlite3
import sys

from db import DEFAULT_CUSTOMERS_DB, load_customers


SMTP_HOST = "127.0.0.1"
TEMPLATES = (
    {
        "name": "installment-cancellation",
        "subject": "[演練] 訂單付款設定異常，請確認分期設定",
        "body": (
            "{name} 您好：\n\n"
            "您於 {bought_time} 購買的商品 {product_id}，被系統誤設為分期付款。"
            "請立即前往 https://billing.example.test/cancel 確認並取消設定，避免重複扣款。"
        ),
    },
    {
        "name": "delivery-fee",
        "subject": "[演練] 包裹暫停配送，請補繳運費",
        "body": (
            "{name} 您好：\n\n"
            "您於 {bought_time} 訂購的商品 {product_id} 已到配送站，"
            "因運費不足暫時無法送達。請前往 https://delivery.example.test/fee "
            "補繳運費，以免包裹退回。"
        ),
    },
    {
        "name": "refund-verification",
        "subject": "[演練] 訂單退款通知，請驗證帳戶",
        "body": (
            "{name} 您好：\n\n"
            "您於 {bought_time} 購買的商品 {product_id} 符合退款資格。"
            "請在 24 小時內至 https://refund.example.test/verify 完成帳戶驗證，"
            "以領取本次退款。"
        ),
    },
)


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


def build_message(customer, template_index):
    template = TEMPLATES[template_index]
    purchases = customer.get("purchases") or []
    purchase = purchases[-1] if purchases else {}
    body = template["body"].format(
        name=customer["name"],
        product_id=purchase.get("ID", "近期訂單"),
        bought_time=purchase.get("bought_time", "近期"),
    )
    message = EmailMessage()
    message["From"] = Address("PPC 模擬客服", "support", "merchant.example.test")
    message["To"] = Address(customer["name"], addr_spec=customer["email"])
    message["Subject"] = template["subject"]
    message["Date"] = format_datetime(datetime.now(timezone.utc))
    message["Message-ID"] = make_msgid(domain="ppc-demo.test")
    message["X-PPC-Simulation"] = "true"
    message["X-PPC-Template"] = template["name"]
    message.set_content(
        body + "\n\n【PPC 本機釣魚郵件演練】此信僅供 Mailpit 測試，"
        "所有連結均使用測試網域，請勿提供任何真實個人或付款資料。\n"
    )
    return message


def send_messages(customers, seed=None, port=1025):
    """Connect only to loopback; recipient domains never select the SMTP server."""
    if not 1 <= port <= 65535:
        raise ValueError("SMTP port must be between 1 and 65535")
    if not customers:
        return 0
    rng = random.Random(seed)
    count = 0
    with smtplib.SMTP(SMTP_HOST, port, timeout=10) as smtp:
        for customer in customers:
            message = build_message(customer, rng.randrange(len(TEMPLATES)))
            smtp.send_message(message, to_addrs=[customer["email"]])
            count += 1
    return count


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=DEFAULT_CUSTOMERS_DB, help="customer SQLite database")
    parser.add_argument("--seed", type=int, help="seed the random template selection")
    parser.add_argument("--limit", type=positive_int, help="send to only the first N customers")
    parser.add_argument("--port", type=smtp_port, default=1025, help="local Mailpit SMTP port (default: 1025)")
    args = parser.parse_args(argv)
    if not args.db.is_file():
        print(f"Customer database not found: {args.db}. Run Faker.py first.", file=sys.stderr)
        return 1
    try:
        customers = load_customers(args.db)
        if args.limit is not None:
            customers = customers[:args.limit]
        if not customers:
            print("No customers found. Run Faker.py first.", file=sys.stderr)
            return 1
        sent = send_messages(customers, args.seed, args.port)
    except (OSError, sqlite3.Error, smtplib.SMTPException, ValueError, KeyError) as error:
        print(f"Could not complete sending: {error}. Check Mailpit on localhost:{args.port}.", file=sys.stderr)
        return 1
    print(f"Sent {sent} simulation emails to Mailpit at localhost:{args.port}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
