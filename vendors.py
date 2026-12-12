"""Brands, the suppliers they share, and who holds which customer data.

Every canary customer belongs to exactly one brand. A brand sells through one
shop platform, takes money through one payment provider and ships through one
logistics company. Each party holds a different slice of the same order, so a
leak at any of them exposes a different set of fields (see HOLDINGS).

Which brands and suppliers exist is data, not code: it lives in the brands,
suppliers and sender_domains tables of the canary database (db.py), and
ManageBrands.py adds new ones. db.load_registry() reads those tables into
VENDORS, SUPPLIERS and SENDER_DOMAINS. The three are changed in place, so
modules that imported them see the loaded table. Until a database is loaded
they hold the defaults below, which db.py also writes into a new database.

All names and domains are fictional; domains use the reserved .test TLD.
See DESIGN.md sections 1, 2 and 8.
"""

from datetime import date
import re

ROLES = ("brand", "platform", "payment", "logistics")
SUPPLIER_ROLES = ("platform", "payment", "logistics")

# The default table, written into every new canary database. It is fixed, not
# random: every supplier serves at least two brands, and two brands share at
# most two suppliers, so the brands that get hit narrow down which supplier
# leaked. check_brand() keeps the second rule for brands added later.
# Brand IDs are kept from the first version; "vendor" in the code means brand.
DEFAULT_VENDORS = {
    "bluewhale": {"name": "藍鯨購物", "domain": "bluewhale-shop.test",
                  "suppliers": {"platform": "platform-x", "payment": "payment-p", "logistics": "logistics-l"}},
    "galaxymall": {"name": "星河商城", "domain": "galaxymall.test",
                   "suppliers": {"platform": "platform-x", "payment": "payment-q", "logistics": "logistics-m"}},
    "maplestore": {"name": "楓葉選物", "domain": "maplestore.test",
                   "suppliers": {"platform": "platform-x", "payment": "payment-p", "logistics": "logistics-m"}},
    "dawnlife": {"name": "晨光生活", "domain": "dawnlife.test",
                 "suppliers": {"platform": "platform-y", "payment": "payment-q", "logistics": "logistics-l"}},
    "dolphin3c": {"name": "海豚 3C", "domain": "dolphin3c.test",
                  "suppliers": {"platform": "platform-y", "payment": "payment-p", "logistics": "logistics-m"}},
}

# id_prefix starts the IDs each supplier issues: platform order numbers,
# payment transaction numbers and tracking numbers. A quoted ID therefore
# shows which supplier's records it came from. domain is where the supplier
# sends its own notices from (order confirmations, receipts, shipping notices).
DEFAULT_SUPPLIERS = {
    "platform-x": {"role": "platform", "name": "雲帆開店", "id_prefix": "YF", "domain": "yunfan-shop.test"},
    "platform-y": {"role": "platform", "name": "星點商店", "id_prefix": "XD", "domain": "xingdian-store.test"},
    "payment-p": {"role": "payment", "name": "穩付金流", "id_prefix": "WF", "domain": "wenfu-pay.test"},
    "payment-q": {"role": "payment", "name": "安心付", "id_prefix": "AX", "domain": "anxin-pay.test"},
    "logistics-l": {"role": "logistics", "name": "疾風物流", "id_prefix": "JF", "domain": "jifeng-express.test"},
    "logistics-m": {"role": "logistics", "name": "喵喵快遞", "id_prefix": "MM", "domain": "meow-delivery.test"},
}

# The tables in use. load_registry() / reset_registry() change them in place.
VENDORS = {}
SUPPLIERS = {}
# Allowlist: brand or supplier ID -> the domains its legitimate mail comes
# from. Every party's own domain is on it; ManageBrands.py add-sender adds more,
# for example a newsletter service's domain. See legitimate.py.
SENDER_DOMAINS = {}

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


# Simulated mail only goes to these reserved top-level domains (RFC 2606 and
# RFC 6761), so no canary address can ever belong to a real mailbox. A real
# deployment uses domains we own, with a catch-all mail server (DESIGN.md 2.1).
RESERVED_TLDS = (".test", ".example", ".invalid", ".localhost")
CANARY_MAIL_DOMAINS = ("yunmail.test", "lanpost.test", "inbox-tw.test")


def check_simulation_address(address):
    """Raise ValueError unless the address is in a reserved test domain."""
    domain = str(address).rsplit("@", 1)[-1].strip().lower().rstrip(".")
    if "@" not in str(address) or not domain.endswith(RESERVED_TLDS):
        raise ValueError(f"refusing to use {address!r}: simulated mail only goes to reserved test domains "
                         f"({', '.join(RESERVED_TLDS)}); regenerate the canaries with Faker.py")
    return address


def brand_ids():
    """Brand IDs in table order."""
    return tuple(VENDORS)


def source_ids():
    """Every brand and supplier ID, brands first, in table order."""
    return tuple(VENDORS) + tuple(SUPPLIERS)


def sender_domains(source_id):
    """The allowlisted domains a brand or supplier sends legitimate mail from."""
    return SENDER_DOMAINS.get(source_id, frozenset())


# --- The registry: loading and checking -----------------------------------

ID_PATTERN = re.compile(r"[a-z0-9][a-z0-9-]{1,39}")
DOMAIN_PATTERN = re.compile(r"(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}")


def apply_registry(vendors, suppliers, domains):
    """Replace the tables in use, in place, so imported names stay valid."""
    VENDORS.clear()
    VENDORS.update({brand: {"name": info["name"], "domain": info["domain"],
                            "suppliers": dict(info["suppliers"]), "joined": info.get("joined")}
                    for brand, info in vendors.items()})
    SUPPLIERS.clear()
    SUPPLIERS.update({supplier: dict(info) for supplier, info in suppliers.items()})
    SENDER_DOMAINS.clear()
    SENDER_DOMAINS.update({source: frozenset(found) for source, found in domains.items()})


def default_sender_domains(vendors=None, suppliers=None):
    """Each party's own domain, the allowlist a new database starts with."""
    vendors = DEFAULT_VENDORS if vendors is None else vendors
    suppliers = DEFAULT_SUPPLIERS if suppliers is None else suppliers
    return {source: {info["domain"]} for source, info in {**vendors, **suppliers}.items()}


def reset_registry():
    """Go back to the default table (used before a database is loaded, and by tests)."""
    apply_registry(DEFAULT_VENDORS, DEFAULT_SUPPLIERS, default_sender_domains())


def check_domain(domain):
    """Problems with a sending domain, as a list of messages (empty if fine)."""
    if not DOMAIN_PATTERN.fullmatch(domain or ""):
        return [f"not a valid domain name: {domain!r} (lower case, for example shop.example.test)"]
    return []


def check_brand(brand_id, name, domain, suppliers, vendors=None, supplier_table=None):
    """Problems with a new brand, as a list of messages (empty if it can be added).

    suppliers maps each supplier role to a supplier ID. Two brands must not use
    the same three suppliers: if they did, no pattern of hit brands could tell
    those suppliers apart from each other, so the source could never be narrowed.
    """
    vendors = VENDORS if vendors is None else vendors
    supplier_table = SUPPLIERS if supplier_table is None else supplier_table
    problems = []
    if not ID_PATTERN.fullmatch(brand_id or ""):
        problems.append(f"brand ID {brand_id!r} must be 2-40 lower-case letters, digits or '-'")
    if brand_id in vendors or brand_id in supplier_table:
        problems.append(f"ID {brand_id!r} is already used")
    if not (name or "").strip():
        problems.append("the brand needs a display name")
    problems += check_domain(domain)
    for role in SUPPLIER_ROLES:
        supplier = suppliers.get(role)
        if supplier not in supplier_table:
            problems.append(f"unknown {role} supplier: {supplier!r}")
        elif supplier_table[supplier]["role"] != role:
            problems.append(f"{supplier} is a {supplier_table[supplier]['role']} supplier, not {role}")
    if not problems:
        mine = {suppliers[role] for role in SUPPLIER_ROLES}
        for other, info in vendors.items():
            if set(info["suppliers"].values()) == mine:
                problems.append(f"{other} already uses the same three suppliers; "
                                "change at least one so a leak at one of them can be told apart")
    return problems


def check_supplier(supplier_id, role, name, id_prefix, domain, vendors=None, supplier_table=None):
    """Problems with a new supplier, as a list of messages (empty if it can be added)."""
    vendors = VENDORS if vendors is None else vendors
    supplier_table = SUPPLIERS if supplier_table is None else supplier_table
    problems = []
    if not ID_PATTERN.fullmatch(supplier_id or ""):
        problems.append(f"supplier ID {supplier_id!r} must be 2-40 lower-case letters, digits or '-'")
    if supplier_id in vendors or supplier_id in supplier_table:
        problems.append(f"ID {supplier_id!r} is already used")
    if role not in SUPPLIER_ROLES:
        problems.append(f"role must be one of {', '.join(SUPPLIER_ROLES)}")
    if not (name or "").strip():
        problems.append("the supplier needs a display name")
    if not re.fullmatch(r"[A-Z]{2}", id_prefix or ""):
        problems.append("id_prefix must be two capital letters, for example YF")
    elif any(info["id_prefix"] == id_prefix for info in supplier_table.values()):
        problems.append(f"id_prefix {id_prefix} is already used; quoted IDs would not show the supplier")
    problems += check_domain(domain)
    return problems


reset_registry()
