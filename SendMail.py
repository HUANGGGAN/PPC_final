#!/usr/bin/env python3
"""Simulate leaks at brands or their suppliers, and the attackers' phishing, to local Mailpit.

Scenario for each run (DESIGN.md sections 3 and 4):

1. Leak sources are brands or suppliers (shop platform, payment, logistics).
   A supplier leak exposes the canaries of every brand that uses it. Each
   party only leaks what it holds (vendors.HOLDINGS) and what it knew by the
   leak date: the platform knows a customer from registration, the payment
   provider from payment, the logistics company from shipping.
2. Each leak is bought by one or two attackers. A scam script has three
   independent parts: the fields it needs, the story (who it pretends to be)
   and the call to action (link, call-back number or LINE ID). An attacker
   uses any of its scripts whose needed fields the leak covers, whatever the
   leak's source, so the story does not reveal where the data came from.
   Each script has two or three reworded variants.
3. Messages are split into waves by brand: wave 1 reaches some of a leak's
   brands, later waves the rest. With --plan, the plan is saved and each wave
   sent separately, so a demo can alert a brand before its own canaries are hit.

With --notices N it instead sends N legitimate notices from the canaries'
brands and suppliers (newsletters, order confirmations, receipts, shipping
notices), to test the allowlist (legitimate.py).

The ground truth is in X-PPC-* headers and data/scenarios.jsonl. Analysis code
must not read either; they exist only to score the analysis afterwards.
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

from db import DATA_DIR, DEFAULT_CUSTOMERS_DB, load_customers, load_registry
from legitimate import AUTHSERV_ID
from vendors import (CANARY_KINDS, HOLDINGS, SUPPLIERS, VENDORS, check_simulation_address, known_since,
                     order_seen, source_ids, source_info)


SMTP_HOST = "127.0.0.1"
DEFAULT_SCENARIO_LOG = DATA_DIR / "scenarios.jsonl"
FOOTER = (
    "【PPC 本機釣魚郵件演練】此信僅供 Mailpit 測試，所有連結、電話與 LINE 帳號均為虛構，"
    "請勿提供任何真實個人或付款資料。\n"
)

# Order-level script needs and the order key that must be present for each.
ORDER_NEEDS = {
    "items": "ID", "amount": "amount", "payment_method": "payment_method",
    "order_date": "bought_time", "address": "address", "recipient_name": "recipient_name",
}

# Each script: story (who it pretends to be), needs (fields the leaked record
# must have), ctas (allowed calls to action), path (link path) and variants
# (reworded subject and body). {cta} is a clause such as 「請立即撥打客服專線 …」.
SCRIPTS = {
    "installment-cancellation": {
        "story": "brand_cs", "needs": {"name", "items", "payment_method", "order_date"},
        "ctas": ("callback", "line"), "path": "cancel",
        "variants": (
            ("[演練] 訂單付款設定異常，請確認分期設定",
             "{name} 您好：\n\n您於 {order_date} 在{brand}購買的商品 {sku}，因系統錯誤被設定為分期付款"
             "（{payment_method}），將於下月起重複扣款。{cta}，以取消分期設定。"),
            ("[演練] 【{brand}】重複扣款通知",
             "親愛的 {name}：\n\n我們發現您在 {order_date} 的訂單（商品 {sku}，付款方式 {payment_method}）"
             "被誤設為每月分期，可能造成多次扣款。{cta}，由專人協助您解除設定。"),
            ("[演練] 分期付款誤設，請盡快處理",
             "{name} 你好，\n\n{brand}系統升級時，誤將你 {order_date} 購買的 {sku} 設為分期扣款"
             "（{payment_method}）。為避免下期繼續扣款，{cta}，客服會協助取消。"),
        ),
    },
    "duplicate-order": {
        "story": "brand_cs", "needs": {"name", "items", "amount", "order_date"},
        "ctas": ("callback", "link"), "path": "order-cancel",
        "variants": (
            ("[演練] 訂單重複成立通知",
             "{name} 您好：\n\n您於 {order_date} 在{brand}訂購的 {sku}（金額 {amount}），系統偵測到重複下單，"
             "第二筆款項即將扣款。{cta}，以取消重複的訂單。"),
            ("[演練] 【{brand}】您的訂單被重複建立",
             "親愛的 {name}：\n\n您 {order_date} 的訂單 {sku}，總金額 {amount}，因網路異常被建立了兩次。"
             "如非本人操作，{cta}，我們將為您取消多出的一筆。"),
        ),
    },
    "recurring-charge": {
        "story": "payment", "needs": {"name", "amount", "payment_method"},
        "ctas": ("callback",), "path": "billing",
        "variants": (
            ("[演練] 定期扣款設定確認",
             "{name} 您好：\n\n金流服務中心通知：您以{payment_method}支付的 {amount} 已被設定為每月定期扣款。"
             "若您未申請此服務，{cta}，以停止後續扣款。"),
            ("[演練] 扣款異常，請確認您的付款設定",
             "{name} 先生／小姐您好，\n\n系統顯示您的{payment_method}交易（{amount}）出現重複授權，"
             "下個月將再次扣款。{cta}，由金流專員協助您取消授權。"),
        ),
    },
    "refund-verification": {
        "story": "payment", "needs": {"name", "amount"},
        "ctas": ("line", "link"), "path": "refund",
        "variants": (
            ("[演練] 訂單退款通知，請驗證帳戶",
             "{name} 您好：\n\n您的一筆 {amount} 款項符合退款資格，但退款帳戶驗證失敗。"
             "{cta}，在 24 小時內完成帳戶驗證，以領取退款。"),
            ("[演練] 退款失敗，請重新提供帳戶資料",
             "親愛的 {name}：\n\n我們嘗試退還 {amount} 給您時發生錯誤，款項目前暫停處理。"
             "{cta}，重新驗證收款帳戶後即可完成退款。"),
            ("[演練] 【退款處理中】需要您的確認",
             "{name} 您好，退款作業通知：\n\n應退金額 {amount} 尚待您確認收款帳戶。"
             "{cta}，逾期未完成將取消本次退款。"),
        ),
    },
    "address-error": {
        "story": "logistics", "needs": {"recipient_name", "address"},
        "ctas": ("link",), "path": "address",
        "variants": (
            ("[演練] 配送地址有誤，包裹暫停配送",
             "{recipient_name} 您好：\n\n您的包裹因地址「{address}」資料不完整而暫停配送。"
             "{cta}，更新收件資訊並支付 NT$30 地址更正費。"),
            ("[演練] 包裹無法投遞通知",
             "{recipient_name} 收件人您好，\n\n寄往 {address} 的包裹因門牌資訊錯誤無法投遞，"
             "將於 48 小時內退回寄件人。{cta}，重新確認地址。"),
        ),
    },
    "parcel-unclaimed": {
        "story": "logistics", "needs": {"recipient_name"},
        "ctas": ("link",), "path": "redeliver",
        "variants": (
            ("[演練] 包裹尚未取件，即將退回",
             "{recipient_name} 您好：\n\n您有一件包裹已到店超過 7 天尚未取件，明日將退回寄件人。"
             "{cta}，預約重新配送。"),
            ("[演練] 最後通知：您的包裹待領取",
             "{recipient_name} 您好，\n\n這是最後一次取件提醒。您的包裹即將逾期退回，"
             "{cta}，支付保管費後即可延長取件時間。"),
        ),
    },
    "account-security": {
        "story": "brand_cs", "needs": {"name"},
        "ctas": ("link", "line"), "path": "login",
        "variants": (
            ("[演練] 帳號異常登入通知，請重新驗證",
             "{name} 您好：\n\n系統偵測到您的{brand}會員帳號於異地登入。"
             "{cta}，在 12 小時內重新驗證身分，以免帳號遭到停用。"),
            ("[演練] 【{brand}】會員帳號安全警示",
             "親愛的 {name}：\n\n您的帳號剛剛在一台新裝置上登入，若不是您本人，"
             "{cta}，立即重設密碼並驗證身分。"),
        ),
    },
    "compensation": {
        "story": "compensation", "needs": {"any_name"},
        "ctas": ("line", "link"), "path": "claim",
        "variants": (
            ("[演練] 個資外洩事件補償申請",
             "{any_name} 您好：\n\n{brand}日前發生資安事件，您的資料可能受到影響。"
             "我們將提供每人 NT$500 購物金作為補償，{cta}，完成身分驗證後即可領取。"),
            ("[演練] 【重要】資料外洩補償領取通知",
             "{any_name} 您好，\n\n因合作廠商系統遭入侵，{brand}向受影響會員致歉並發放補償金。"
             "{cta}，填寫領取資料，名額有限。"),
        ),
    },
}

# {vendor_name} and {vendor_slug} are filled from the canary's brand. All
# domains, numbers and LINE IDs are fictional; 02-0000-xxxx is not a valid
# Taiwanese number. Scripts overlap between attackers, so a script alone does
# not identify the sender.
ATTACKERS = {
    "attacker-a": {
        # Impersonates each brand with a look-alike domain.
        "from_name": "{vendor_name} 客服中心",
        "from_addr": "service@{vendor_slug}-help.test",
        "reply_to": "refund-desk@quickmail-a.test",
        "msgid_domain": "mx1.quickmail-a.test",
        "mailer": "PHPMailer 6.8.0 (https://github.com/PHPMailer/PHPMailer)",
        "link_domain": "{vendor_slug}-secure-pay.test",
        "callback": "02-0000-0101",
        "line_id": "@shop-care-01",
        "utc_offset_hours": 8,
        "signature": "{vendor_name} 客服中心 敬上",
        "scripts": ("installment-cancellation", "duplicate-order", "refund-verification", "compensation"),
    },
    "attacker-b": {
        # Poses as a delivery company.
        "from_name": "宅配物流通知",
        "from_addr": "notice@parcel-tracking.test",
        "reply_to": None,
        "msgid_domain": "parcel-tracking.test",
        "mailer": "Microsoft Outlook 16.0",
        "link_domain": "parcel-fee.test",
        "callback": None,
        "line_id": "@parcel-help-88",
        "utc_offset_hours": 0,
        "signature": "物流服務中心",
        "scripts": ("parcel-unclaimed", "address-error", "account-security", "compensation"),
    },
    "attacker-c": {
        # Generic "member services" and payment sender.
        "from_name": "會員服務中心",
        "from_addr": "member@account-center.test",
        "reply_to": "help@account-center.test",
        "msgid_domain": "smtp.account-center.test",
        "mailer": None,
        "link_domain": "member-verify.test",
        "callback": "02-0000-0277",
        "line_id": None,
        "utc_offset_hours": 7,
        "signature": "會員服務中心 敬啟",
        "scripts": ("recurring-charge", "refund-verification", "account-security", "installment-cancellation"),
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


def _day(timestamp):
    return date.fromisoformat(timestamp[:10])


# --- What each party knew, and when ---------------------------------------

def leaked_record(customer, role, leak_date, scope="orders"):
    """What an attacker gets from this party's copy of a customer on the leak date.

    Only fields the party holds (vendors.HOLDINGS), and only orders it knew
    about by then. A "members" leak from a brand or platform has no orders.
    """
    fields = HOLDINGS[role]
    orders = []
    if scope == "orders":
        for order in customer.get("purchases") or []:
            seen = order_seen(order, role)
            if seen is None or seen > leak_date:
                continue
            copy = {}
            if "items" in fields:
                copy.update(ID=order["ID"], bought_time=order["bought_time"])
            for key in ("amount", "payment_method", "installments", "order_id", "payment_txn"):
                if key in fields:
                    copy[key] = order.get(key)
            if role == "payment":
                copy["paid_at"] = order.get("paid_at")
            for key in ("recipient_name", "recipient_phone", "address", "tracking_no"):
                if key in fields:
                    copy[key] = order.get(key)
            if copy.get("tracking_no") and order.get("shipped_at") and _day(order["shipped_at"]) > leak_date:
                copy["tracking_no"] = None  # not shipped yet when the data was copied
            orders.append(copy)
    return {
        "id": customer["id"],
        "email": customer["email"],
        "vendor": customer["vendor"],
        "name": customer["name"] if "name" in fields else None,
        "phone": customer.get("phone") if "phone" in fields else None,
        "purchases": orders,
    }


# --- Which scripts fit a leaked record ------------------------------------

def order_for(record, needs):
    """The latest order with every order-level field the needs ask for.

    Returns {} when the needs ask for no order field, None when no order fits.
    """
    keys = [ORDER_NEEDS[need] for need in needs if need in ORDER_NEEDS]
    if not keys:
        return {}
    for order in reversed(record.get("purchases") or []):
        if all(order.get(key) for key in keys):
            return order
    return None


def _any_name(record):
    if record.get("name"):
        return record["name"]
    for order in reversed(record.get("purchases") or []):
        if order.get("recipient_name"):
            return order["recipient_name"]
    return None


def script_fits(record, script_id):
    needs = SCRIPTS[script_id]["needs"]
    if "name" in needs and not record.get("name"):
        return False
    if "any_name" in needs and not _any_name(record):
        return False
    return order_for(record, needs) is not None


def _ctas(attacker_id, script_id):
    """Calls to action this attacker has the infrastructure for, for this script."""
    attacker = ATTACKERS[attacker_id]
    available = {"link": True, "callback": bool(attacker["callback"]), "line": bool(attacker["line_id"])}
    return [cta for cta in SCRIPTS[script_id]["ctas"] if available[cta]]


def usable_scripts(attacker_id, record):
    return [
        script_id for script_id in ATTACKERS[attacker_id]["scripts"]
        if _ctas(attacker_id, script_id) and script_fits(record, script_id)
    ]


# --- Leak and campaign planning -------------------------------------------

def simulate_leaks(customers, rng, leak_count=2, run_id="run", sources=None, waves=2):
    """Pick leak sources and plan every attacker's messages.

    sources forces the leaking brands or suppliers; otherwise leak_count of
    them are picked at random. Returns (scenario, planned): planned is a list
    of dicts with record, attacker, leak_id, source, script, variant, cta and
    wave, in random send order.
    """
    if leak_count < 1 or waves < 1:
        raise ValueError("leak_count and waves must be positive integers")
    canaries = [c for c in customers if c.get("vendor") in VENDORS and c.get("kind") in CANARY_KINDS]
    if not canaries:
        raise ValueError("no customers have a brand and canary kind; regenerate them with Faker.py")
    if sources:
        for source in sources:
            source_info(source)  # raises on an unknown ID
        chosen = list(dict.fromkeys(sources))
    else:
        every_source = source_ids()
        chosen = rng.sample(every_source, min(leak_count, len(every_source)))

    leaks, campaigns, planned = [], [], []
    for number, source in enumerate(chosen, start=1):
        role, source_name, brands = source_info(source)
        exposed = [(c, known_since(c, role)) for c in canaries if c["vendor"] in brands]
        exposed = [(c, since) for c, since in exposed if since]
        if not exposed:
            continue
        dates = sorted(since for _, since in exposed)
        # Leak between the median and the latest date this party learned of a
        # canary, so at least half of them leak and later ones usually do not.
        earliest, latest = dates[len(dates) // 2], dates[-1]
        leak_date = earliest + timedelta(days=rng.randint(0, (latest - earliest).days))
        scope = rng.choice(("members", "orders")) if role in ("brand", "platform") else "orders"
        records = [leaked_record(c, role, leak_date, scope) for c, since in exposed if since <= leak_date]
        leak_id = f"{run_id}-leak-{number}"
        hit_brands = sorted({record["vendor"] for record in records}, key=list(VENDORS).index)
        order = hit_brands[:]
        rng.shuffle(order)
        wave_of = {brand: 1 + position * waves // len(order) for position, brand in enumerate(order)}
        leaks.append({
            "leak_id": leak_id,
            "source": source,
            "role": role,
            "source_name": source_name,
            "brands": hit_brands,
            "leak_date": leak_date.isoformat(),
            "scope": scope,
            "fields": sorted(HOLDINGS[role] if scope == "orders" else {"name", "email", "phone"} & HOLDINGS[role]),
            "has_items": scope == "orders" and "items" in HOLDINGS[role],
            "brand_canaries": {b: sum(1 for c in canaries if c["vendor"] == b) for b in hit_brands},
            "customer_ids": [record["id"] for record in records],
            "brand_waves": wave_of,
        })

        # Attackers only buy a leak that fits at least one of their scripts.
        buyers = [a for a in ATTACKERS if any(usable_scripts(a, r) for r in records)]
        for attacker_id in rng.sample(buyers, min(len(buyers), rng.randint(1, 2))):
            usable = [r for r in records if usable_scripts(attacker_id, r)]
            targets = rng.sample(usable, max(1, round(len(usable) * rng.uniform(0.5, 1.0))))
            targets.sort(key=lambda record: record["id"])
            campaigns.append({
                "attacker": attacker_id,
                "leak_id": leak_id,
                "customer_ids": [record["id"] for record in targets],
            })
            for record in targets:
                script_id = rng.choice(usable_scripts(attacker_id, record))
                planned.append({
                    "record": record,
                    "attacker": attacker_id,
                    "leak_id": leak_id,
                    "source": source,
                    "script": script_id,
                    "variant": rng.randrange(len(SCRIPTS[script_id]["variants"])),
                    "cta": rng.choice(_ctas(attacker_id, script_id)),
                    "wave": wave_of[record["vendor"]],
                })

    if not leaks:
        raise ValueError("none of the chosen sources held any canary data")
    rng.shuffle(planned)  # receipt order must not reveal the campaign
    scenario = {"run_id": run_id, "waves": waves, "leaks": leaks, "campaigns": campaigns}
    return scenario, planned


# --- Building messages ----------------------------------------------------

def cta_text(attacker_id, cta, script_id, fill):
    attacker = ATTACKERS[attacker_id]
    if cta == "callback":
        return f"請立即撥打客服專線 {attacker['callback']}"
    if cta == "line":
        return f"請立即加入 LINE 官方客服 {attacker['line_id']}"
    domain = attacker["link_domain"].format(**fill)
    return f"請立即前往 https://{domain}/{SCRIPTS[script_id]['path']}"


def build_message(record, script_id, attacker_id, leak_id="", variant=0, cta=None,
                  sent_at=None, source="", wave=None):
    script = SCRIPTS[script_id]
    attacker = ATTACKERS[attacker_id]
    if not script_fits(record, script_id):
        raise ValueError(f"record {record.get('id')} lacks the fields {script_id} needs")
    cta = cta or _ctas(attacker_id, script_id)[0]
    brand = VENDORS.get(record.get("vendor"), {"name": "本商城"})
    fill = {"vendor_name": brand["name"], "vendor_slug": record.get("vendor") or "shop"}
    order = order_for(record, script["needs"]) or {}
    greeting = record.get("name") if "name" in script["needs"] else (
        order.get("recipient_name") if "recipient_name" in script["needs"] else _any_name(record)
    )
    values = {
        "name": record.get("name") or "",
        "recipient_name": order.get("recipient_name") or "",
        "any_name": _any_name(record) or "",
        "brand": brand["name"],
        "sku": order.get("ID", ""),
        "order_date": order.get("bought_time", "")[:10].replace("-", "/"),
        "amount": f"NT${order['amount']:,}" if order.get("amount") else "",
        "payment_method": order.get("payment_method", ""),
        "address": order.get("address", ""),
        "cta": cta_text(attacker_id, cta, script_id, fill),
    }
    subject, body = script["variants"][variant]
    tz = timezone(timedelta(hours=attacker["utc_offset_hours"]))
    sent_at = (sent_at or datetime.now(timezone.utc)).astimezone(tz)

    message = EmailMessage()
    message["From"] = Address(
        attacker["from_name"].format(**fill), addr_spec=attacker["from_addr"].format(**fill)
    )
    message["To"] = Address(greeting or "", addr_spec=record["email"])
    if attacker["reply_to"]:
        message["Reply-To"] = attacker["reply_to"]
    message["Subject"] = subject.format(**values)
    message["Date"] = format_datetime(sent_at)
    message["Message-ID"] = make_msgid(domain=attacker["msgid_domain"])
    if attacker["mailer"]:
        message["X-Mailer"] = attacker["mailer"]
    # Ground truth for scoring only; analysis must ignore X-PPC-* headers.
    message["X-PPC-Simulation"] = "true"
    message["X-PPC-Template"] = script_id
    message["X-PPC-Variant"] = str(variant)
    message["X-PPC-Story"] = script["story"]
    message["X-PPC-Attacker"] = attacker_id
    if leak_id:
        message["X-PPC-Leak"] = leak_id
    if source:
        message["X-PPC-Source"] = source
    if wave:
        message["X-PPC-Wave"] = str(wave)
    message.set_content(
        body.format(**values) + "\n\n" + attacker["signature"].format(**fill) + "\n\n" + FOOTER
    )
    return message


def send_messages(planned, port=1025):
    """Connect only to loopback; recipient domains never select the SMTP server."""
    if not 1 <= port <= 65535:
        raise ValueError("SMTP port must be between 1 and 65535")
    if not planned:
        return 0
    for item in planned:  # check every recipient before anything is sent
        check_simulation_address(item["record"]["email"])
    count = 0
    with smtplib.SMTP(SMTP_HOST, port, timeout=10) as smtp:
        for item in planned:
            message = build_message(
                item["record"], item["script"], item["attacker"], item["leak_id"],
                item["variant"], item["cta"], source=item["source"], wave=item["wave"],
            )
            smtp.send_message(message, to_addrs=[item["record"]["email"]])
            count += 1
    return count


# --- Legitimate notices (allowlist test) ----------------------------------

NOTICE_FOOTER = "【PPC 本機演練】此信模擬品牌或供應商寄出的正常通知，僅供 Mailpit 測試。\n"
# What each party normally sends a customer whose data it holds, and the order
# key the notice needs (None: no order needed).
NOTICES = {
    "brand": (None, "news", "{brand} 會員電子報：本週新品上架",
              "{name} 您好：\n\n感謝您成為{brand}的會員。本週新品已上架，歡迎回到官網逛逛。\n"
              "不想再收到電子報，可以到會員中心取消訂閱。"),
    "platform": ("bought_time", "no-reply", "{brand} 訂單成立通知 {order_id}",
                 "{name} 您好：\n\n您在{brand}的訂單 {order_id} 已成立，感謝您的購買。\n"
                 "本信由{supplier}代{brand}寄出，請勿直接回覆。"),
    "payment": ("paid_at", "receipt", "{supplier} 付款完成通知",
                "{name} 您好：\n\n您在{brand}的付款已完成，交易序號 {payment_txn}。\n"
                "如有疑問，請直接聯絡{brand}客服。"),
    "logistics": ("shipped_at", "notice", "{supplier} 出貨通知：包裹 {tracking_no}",
                  "{name} 您好：\n\n{brand}的包裹 {tracking_no} 已出貨，預計 1 到 2 天內送達。"),
}


def plan_notices(customers, rng, count):
    """Pick count legitimate notices: a party only writes to canaries whose data it holds.

    Returns dicts with record (the canary), role, source and order (None for
    a newsletter). The brand writes to every canary; the platform about any
    order, the payment provider about paid orders, logistics about shipped ones.
    """
    choices = []
    for customer in customers:
        brand = customer.get("vendor")
        if brand not in VENDORS or customer.get("kind") not in CANARY_KINDS:
            continue
        for role in sorted(CANARY_KINDS[customer["kind"]]):
            key = NOTICES[role][0]
            orders = [o for o in customer.get("purchases") or [] if key and o.get(key)]
            if key is None:
                choices.append({"record": customer, "role": role, "source": brand, "order": None})
            elif orders:
                choices.append({"record": customer, "role": role,
                                "source": VENDORS[brand]["suppliers"][role], "order": rng.choice(orders)})
    if not choices:
        raise ValueError("no canary can receive a notice; regenerate customers with Faker.py")
    return [rng.choice(choices) for _ in range(count)]


def build_notice(item, sent_at=None):
    """A legitimate notice, with the Authentication-Results header our receiving server would add.

    The sender is the party's own allowlisted domain and authentication
    passes for it; see legitimate.py for why the header is trusted only from
    our server.
    """
    record, role, source, order = item["record"], item["role"], item["source"], item["order"] or {}
    brand = VENDORS[record["vendor"]]
    party = brand if role == "brand" else SUPPLIERS[source]
    _, local, subject, body = NOTICES[role]
    values = {"name": record.get("name") or "顧客", "brand": brand["name"], "supplier": party["name"],
              "order_id": order.get("order_id", ""), "payment_txn": order.get("payment_txn", ""),
              "tracking_no": order.get("tracking_no", "")}
    message = EmailMessage()
    message["From"] = Address(party["name"], addr_spec=f"{local}@{party['domain']}")
    message["To"] = Address(record.get("name") or "", addr_spec=record["email"])
    message["Subject"] = subject.format(**values)
    message["Date"] = format_datetime(sent_at or datetime.now(timezone.utc))
    message["Message-ID"] = make_msgid(domain=party["domain"])
    message["Authentication-Results"] = (
        f"{AUTHSERV_ID}; spf=pass smtp.mailfrom={party['domain']}; dkim=pass header.d={party['domain']}"
    )
    message["X-PPC-Simulation"] = "true"
    message["X-PPC-Legit"] = role
    message["X-PPC-Source"] = source
    message.set_content(body.format(**values) + "\n\n" + NOTICE_FOOTER)
    return message


def send_notices(notices, port=1025):
    """Send planned notices to local Mailpit only, like send_messages()."""
    if not 1 <= port <= 65535:
        raise ValueError("SMTP port must be between 1 and 65535")
    if not notices:
        return 0
    for item in notices:
        check_simulation_address(item["record"]["email"])
    with smtplib.SMTP(SMTP_HOST, port, timeout=10) as smtp:
        for item in notices:
            smtp.send_message(build_notice(item), to_addrs=[item["record"]["email"]])
    return len(notices)


# --- Plan files and ground truth ------------------------------------------

def save_plan(path, scenario, planned, sent_waves=()):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    plan = {"scenario": scenario, "planned": planned, "sent_waves": sorted(sent_waves)}
    path.write_text(json.dumps(plan, ensure_ascii=False, indent=1), encoding="utf-8")


def load_plan(path):
    plan = json.loads(Path(path).read_text(encoding="utf-8"))
    return plan["scenario"], plan["planned"], set(plan.get("sent_waves", []))


def append_scenario(path, scenario):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as log:
        log.write(json.dumps(scenario, ensure_ascii=False) + "\n")


def print_summary(scenario, planned):
    for leak in scenario["leaks"]:
        waves = ", ".join(f"{brand} w{wave}" for brand, wave in sorted(leak["brand_waves"].items(),
                                                                        key=lambda item: item[1]))
        print(
            f"{leak['leak_id']}: {leak['source']} ({leak['role']}, {leak['source_name']}) leaked "
            f"{len(leak['customer_ids'])} canaries on {leak['leak_date']} ({leak['scope']}); brands: {waves}"
        )
    for campaign in scenario["campaigns"]:
        print(f"  {campaign['attacker']} bought {campaign['leak_id']}, "
              f"mails {len(campaign['customer_ids'])} customers")
    counts = {}
    for item in planned:
        counts[item["wave"]] = counts.get(item["wave"], 0) + 1
    print(f"{len(planned)} messages planned: " + ", ".join(f"wave {w}: {n}" for w, n in sorted(counts.items())))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--db", type=Path, default=DEFAULT_CUSTOMERS_DB, help="customer SQLite database")
    parser.add_argument("--seed", type=int, help="seed which sources leak, when, and who buys them")
    parser.add_argument("--leaks", type=positive_int, default=2, help="sources that leak (default: 2)")
    parser.add_argument("--source", action="append", metavar="ID",
                        help="make this brand or supplier leak; repeat for several (overrides --leaks)")
    parser.add_argument("--waves", type=positive_int, default=2, help="waves to split brands into (default: 2)")
    parser.add_argument("--plan", type=Path, help="save the plan here, or reuse it if it exists (needed for --wave)")
    parser.add_argument("--new-plan", action="store_true", help="replace an existing --plan file")
    parser.add_argument("--wave", type=positive_int, help="send only this wave of the --plan")
    parser.add_argument("--port", type=smtp_port, default=1025, help="local Mailpit SMTP port (default: 1025)")
    parser.add_argument("--scenario-log", type=Path, default=DEFAULT_SCENARIO_LOG,
                        help="JSON Lines ground-truth log, one line per plan")
    parser.add_argument("--dry-run", action="store_true", help="print the plan without saving or sending")
    parser.add_argument("--notices", type=positive_int, metavar="N",
                        help="send N legitimate notices from brands and suppliers instead of phishing")
    args = parser.parse_args(argv)
    if args.notices:
        return notices_main(args)
    if args.wave and not args.plan:
        parser.error("--wave needs --plan, so later waves reuse the same plan")
    try:
        if args.db.is_file():
            load_registry(args.db)  # brand names and suppliers used in the mail
        if args.plan and args.plan.is_file() and not args.new_plan:
            scenario, planned, sent_waves = load_plan(args.plan)
            print(f"Using the saved plan {args.plan} ({scenario['run_id']})")
            created = False
        else:
            if not args.db.is_file():
                print(f"Customer database not found: {args.db}. Run Faker.py first.", file=sys.stderr)
                return 1
            run_id = "run-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            scenario, planned = simulate_leaks(
                load_customers(args.db), random.Random(args.seed), args.leaks, run_id,
                args.source, args.waves,
            )
            sent_waves, created = set(), True
        print_summary(scenario, planned)
        if args.dry_run:
            return 0
        if created and args.plan:
            save_plan(args.plan, scenario, planned)
            append_scenario(args.scenario_log, scenario)
            print(f"Saved the plan to {args.plan}; appended its ground truth to {args.scenario_log}")
        if args.wave:
            if args.wave in sent_waves:
                print(f"Wave {args.wave} of this plan was already sent.", file=sys.stderr)
                return 1
            batch = [item for item in planned if item["wave"] == args.wave]
        else:
            if sent_waves:
                print("Some waves of this plan were already sent; use --wave.", file=sys.stderr)
                return 1
            batch = planned
        sent = send_messages(batch, args.port)
        if args.plan:
            save_plan(args.plan, scenario, planned,
                      sent_waves | ({args.wave} if args.wave else {item["wave"] for item in planned}))
        elif created:
            append_scenario(args.scenario_log, scenario)
            print(f"Appended the ground truth for {scenario['run_id']} to {args.scenario_log}")
    except (OSError, sqlite3.Error, smtplib.SMTPException, ValueError, KeyError) as error:
        print(f"Could not complete sending: {error}. Check Mailpit on localhost:{args.port}.", file=sys.stderr)
        return 1
    label = f"wave {args.wave}" if args.wave else "all waves"
    print(f"Sent {sent} simulation emails ({label}) to Mailpit at localhost:{args.port}")
    return 0


def notices_main(args):
    """SendMail.py --notices N: legitimate mail only, no leak and no plan."""
    if not args.db.is_file():
        print(f"Customer database not found: {args.db}. Run Faker.py first.", file=sys.stderr)
        return 1
    try:
        load_registry(args.db)
        notices = plan_notices(load_customers(args.db), random.Random(args.seed), args.notices)
        roles = {}
        for item in notices:
            roles[item["role"]] = roles.get(item["role"], 0) + 1
        print(f"{len(notices)} legitimate notices planned: "
              + ", ".join(f"{role} {n}" for role, n in sorted(roles.items())))
        if args.dry_run:
            return 0
        sent = send_notices(notices, args.port)
    except (OSError, sqlite3.Error, smtplib.SMTPException, ValueError, KeyError) as error:
        print(f"Could not send notices: {error}. Check Mailpit on localhost:{args.port}.", file=sys.stderr)
        return 1
    print(f"Sent {sent} legitimate notices to Mailpit at localhost:{args.port}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
