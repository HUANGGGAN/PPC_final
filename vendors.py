"""Fictional brands, the suppliers they share, and who holds which customer data.

Every canary customer belongs to exactly one brand. A brand sells through one
shop platform, takes money through one payment provider and ships through one
logistics company. Each party holds a different slice of the same order, so a
leak at any of them exposes a different set of fields (see HOLDINGS).

All names and domains are fictional; domains use the reserved .test TLD.
See DESIGN.md sections 1 and 2.
"""

from datetime import date

ROLES = ("brand", "platform", "payment", "logistics")
SUPPLIER_ROLES = ("platform", "payment", "logistics")

# Brand IDs are kept from the first version; "vendor" in the code means brand.
# The supplier table is fixed, not random: every supplier serves at least two
# brands, and two brands share at most two suppliers, so the brands that get
# hit narrow down which supplier leaked.
VENDORS = {
    "bluewhale": {"name": "藍鯨購物", "domain": "bluewhale-shop.test", "letter": "A",
                  "suppliers": {"platform": "platform-x", "payment": "payment-p", "logistics": "logistics-l"}},
    "galaxymall": {"name": "星河商城", "domain": "galaxymall.test", "letter": "B",
                   "suppliers": {"platform": "platform-x", "payment": "payment-q", "logistics": "logistics-m"}},
    "maplestore": {"name": "楓葉選物", "domain": "maplestore.test", "letter": "C",
                   "suppliers": {"platform": "platform-x", "payment": "payment-p", "logistics": "logistics-m"}},
    "dawnlife": {"name": "晨光生活", "domain": "dawnlife.test", "letter": "D",
                 "suppliers": {"platform": "platform-y", "payment": "payment-q", "logistics": "logistics-l"}},
    "dolphin3c": {"name": "海豚 3C", "domain": "dolphin3c.test", "letter": "E",
                  "suppliers": {"platform": "platform-y", "payment": "payment-p", "logistics": "logistics-m"}},
}
VENDOR_IDS = tuple(VENDORS)

# id_prefix starts the IDs each supplier issues: platform order numbers,
# payment transaction numbers and tracking numbers. A quoted ID therefore
# shows which supplier's records it came from.
SUPPLIERS = {
    "platform-x": {"role": "platform", "name": "雲帆開店", "id_prefix": "YF"},
    "platform-y": {"role": "platform", "name": "星點商店", "id_prefix": "XD"},
    "payment-p": {"role": "payment", "name": "穩付金流", "id_prefix": "WF"},
    "payment-q": {"role": "payment", "name": "安心付", "id_prefix": "AX"},
    "logistics-l": {"role": "logistics", "name": "疾風物流", "id_prefix": "JF"},
    "logistics-m": {"role": "logistics", "name": "喵喵快遞", "id_prefix": "MM"},
}

# Canary kinds and the parties that ever see each kind's data.
CANARY_KINDS = {
    "member_only": {"brand", "platform"},                     # registered, never ordered
    "buyer": {"brand", "platform", "payment", "logistics"},   # ordered, paid, shipped to self
    "gift": {"brand", "platform", "payment", "logistics"},    # shipped to a separate recipient
    "paid_cancelled": {"brand", "platform", "payment"},       # paid, cancelled before shipping
}

# Which fields each party holds (simplified; DESIGN.md section 1.2).
# Customer-level: name (the buyer), email, phone. Order-level: the rest.
ALL_FIELDS = frozenset({
    "name", "email", "phone", "items", "amount", "payment_method", "installments",
    "order_id", "payment_txn", "recipient_name", "recipient_phone", "address", "tracking_no",
})
HOLDINGS = {
    "brand": ALL_FIELDS,
    "platform": ALL_FIELDS,
    "payment": frozenset({"name", "email", "amount", "payment_method", "installments",
                          "order_id", "payment_txn"}),
    "logistics": frozenset({"email", "recipient_name", "recipient_phone", "address", "tracking_no"}),
}


def holders(field):
    """The roles that hold a field."""
    return {role for role in ROLES if field in HOLDINGS[role]}


def source_for(brand, role):
    """The source ID that plays this role for this brand: the brand itself or a supplier."""
    return brand if role == "brand" else VENDORS[brand]["suppliers"][role]


def _day(timestamp):
    return date.fromisoformat(timestamp[:10])


def order_seen(order, role):
    """The date this party first held this order, or None if it never did.

    The brand and platform see an order when it is placed, the payment
    provider when it is paid, the logistics company when it is shipped.
    """
    key = {"brand": "bought_time", "platform": "bought_time",
           "payment": "paid_at", "logistics": "shipped_at"}[role]
    return _day(order[key]) if order.get(key) else None


def known_since(customer, role):
    """The first date this party held the customer's data, or None if never."""
    if role not in CANARY_KINDS.get(customer.get("kind"), set()):
        return None
    if role in ("brand", "platform"):
        return _day(customer["registration_date"])
    dates = [seen for order in customer.get("purchases") or [] if (seen := order_seen(order, role))]
    return min(dates) if dates else None


def brands_using(supplier_id):
    """Brand IDs that use this supplier, in table order."""
    role = SUPPLIERS[supplier_id]["role"]
    return [brand for brand, info in VENDORS.items() if info["suppliers"][role] == supplier_id]


def source_info(source_id):
    """(role, display name, affected brand IDs) for a brand or supplier ID."""
    if source_id in VENDORS:
        return "brand", VENDORS[source_id]["name"], [source_id]
    if source_id in SUPPLIERS:
        supplier = SUPPLIERS[source_id]
        return supplier["role"], supplier["name"], brands_using(source_id)
    raise ValueError(f"unknown brand or supplier: {source_id}")


SOURCE_IDS = VENDOR_IDS + tuple(SUPPLIERS)
