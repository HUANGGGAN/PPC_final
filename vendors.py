"""Fictional e-commerce vendors that each receive their own canary customers.

Every generated customer is registered at exactly one vendor. When phishing
arrives at a canary address, the vendor that address was given to is the
candidate source of the leak. All names and domains are fictional; domains use
the reserved ``.test`` TLD.
"""

VENDORS = {
    "bluewhale": {"name": "藍鯨購物", "domain": "bluewhale-shop.test"},
    "galaxymall": {"name": "星河商城", "domain": "galaxymall.test"},
    "maplestore": {"name": "楓葉選物", "domain": "maplestore.test"},
    "dawnlife": {"name": "晨光生活", "domain": "dawnlife.test"},
    "dolphin3c": {"name": "海豚 3C", "domain": "dolphin3c.test"},
}

VENDOR_IDS = tuple(VENDORS)
