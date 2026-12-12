"""Shared SQLite schemas and read helpers for the local email demo."""

from contextlib import closing
import json
from pathlib import Path
import sqlite3


DATA_DIR = Path(__file__).resolve().parent / "data"
DEFAULT_CUSTOMERS_DB = DATA_DIR / "customers.db"
DEFAULT_EMAILS_DB = DATA_DIR / "emails.db"
DEFAULT_EMAIL_LIST = DATA_DIR / "emails.txt"


def connect_database(path: str | Path) -> sqlite3.Connection:
    """Open a writable database. The caller must close the connection."""
    path = Path(path).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path, timeout=10)
    connection.row_factory = sqlite3.Row
    return connection


def init_customer_db(connection: sqlite3.Connection) -> None:
    connection.execute(
        """CREATE TABLE IF NOT EXISTS customers (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            registration_date TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            purchases TEXT NOT NULL,
            vendor TEXT NOT NULL DEFAULT '',
            kind TEXT NOT NULL DEFAULT '',
            phone TEXT NOT NULL DEFAULT ''
        )"""
    )
    # vendor: the brand (vendors.py). kind: the canary kind (member_only, buyer,
    # gift, paid_cancelled). purchases: JSON list of orders, see Faker.py.
    # Older databases get the missing columns; their old rows keep empty
    # values and are skipped by the leak simulation.
    columns = {row[1] for row in connection.execute("PRAGMA table_info(customers)")}
    for column in ("vendor", "kind", "phone"):
        if column not in columns:
            connection.execute(f"ALTER TABLE customers ADD COLUMN {column} TEXT NOT NULL DEFAULT ''")
    connection.commit()
    init_registry(connection)


# --- Brands, suppliers and the sender allowlist ---------------------------

REGISTRY_TABLES = ("brands", "suppliers", "sender_domains")


def init_registry(connection: sqlite3.Connection) -> None:
    """Create the brand and supplier tables; a new database gets the default table.

    brands: one row per customer brand and the three suppliers it uses.
    suppliers: shop platforms, payment providers and logistics companies.
    sender_domains: the allowlist, the domains each brand or supplier sends
    legitimate mail from (legitimate.py). source is a brand or supplier ID.
    """
    connection.executescript(
        """CREATE TABLE IF NOT EXISTS suppliers (
            id TEXT PRIMARY KEY,
            role TEXT NOT NULL CHECK (role IN ('platform', 'payment', 'logistics')),
            name TEXT NOT NULL,
            id_prefix TEXT NOT NULL UNIQUE,
            domain TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS brands (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            domain TEXT NOT NULL,
            platform TEXT NOT NULL REFERENCES suppliers(id),
            payment TEXT NOT NULL REFERENCES suppliers(id),
            logistics TEXT NOT NULL REFERENCES suppliers(id),
            joined TEXT
        );
        CREATE TABLE IF NOT EXISTS sender_domains (
            source TEXT NOT NULL,
            domain TEXT NOT NULL,
            PRIMARY KEY (source, domain)
        );"""
    )
    # joined: the day the brand started using the service (YYYY-MM-DD), or
    # NULL for the default brands; Faker.py --brand plants canaries from then.
    if connection.execute("SELECT COUNT(*) FROM brands").fetchone()[0] == 0:
        from vendors import DEFAULT_SUPPLIERS, DEFAULT_VENDORS, default_sender_domains
        with connection:
            for supplier, info in DEFAULT_SUPPLIERS.items():
                connection.execute(
                    "INSERT OR IGNORE INTO suppliers (id, role, name, id_prefix, domain) VALUES (?, ?, ?, ?, ?)",
                    (supplier, info["role"], info["name"], info["id_prefix"], info["domain"]),
                )
            for brand, info in DEFAULT_VENDORS.items():
                connection.execute(
                    "INSERT INTO brands (id, name, domain, platform, payment, logistics) VALUES (?, ?, ?, ?, ?, ?)",
                    (brand, info["name"], info["domain"], info["suppliers"]["platform"],
                     info["suppliers"]["payment"], info["suppliers"]["logistics"]),
                )
            for source, domains in default_sender_domains().items():
                for domain in domains:
                    connection.execute(
                        "INSERT OR IGNORE INTO sender_domains (source, domain) VALUES (?, ?)", (source, domain)
                    )
    connection.commit()


def read_registry(connection: sqlite3.Connection):
    """(vendors, suppliers, sender domains) from the database, or None without the tables."""
    present = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    if not set(REGISTRY_TABLES) <= present:
        return None
    if connection.execute("SELECT COUNT(*) FROM brands").fetchone()[0] == 0:
        return None
    suppliers = {
        row["id"]: {"role": row["role"], "name": row["name"], "id_prefix": row["id_prefix"],
                    "domain": row["domain"]}
        for row in connection.execute("SELECT * FROM suppliers ORDER BY rowid")
    }
    vendors = {
        row["id"]: {"name": row["name"], "domain": row["domain"], "joined": row["joined"],
                    "suppliers": {"platform": row["platform"], "payment": row["payment"],
                                  "logistics": row["logistics"]}}
        for row in connection.execute("SELECT * FROM brands ORDER BY rowid")
    }
    domains = {}
    for row in connection.execute("SELECT source, domain FROM sender_domains ORDER BY rowid"):
        domains.setdefault(row["source"], set()).add(row["domain"])
    return vendors, suppliers, domains


def load_registry(path: str | Path = DEFAULT_CUSTOMERS_DB) -> bool:
    """Use the brands and suppliers stored in this canary database.

    Returns False, keeping the default table, for an older database without
    the tables; it is opened read-only and never changed here.
    """
    import vendors
    with closing(_read_connection(path)) as connection:
        registry = read_registry(connection)
    if registry is None:
        vendors.reset_registry()
        return False
    vendors.apply_registry(*registry)
    return True


def add_brand(connection: sqlite3.Connection, brand_id: str, name: str, domain: str,
              suppliers: dict, joined: str | None = None) -> None:
    """Insert a checked brand (vendors.check_brand) and allowlist its domain."""
    with connection:
        connection.execute(
            "INSERT INTO brands (id, name, domain, platform, payment, logistics, joined) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (brand_id, name, domain, suppliers["platform"], suppliers["payment"], suppliers["logistics"], joined),
        )
        connection.execute("INSERT OR IGNORE INTO sender_domains (source, domain) VALUES (?, ?)", (brand_id, domain))


def add_supplier(connection: sqlite3.Connection, supplier_id: str, role: str, name: str,
                 id_prefix: str, domain: str) -> None:
    """Insert a checked supplier (vendors.check_supplier) and allowlist its domain."""
    with connection:
        connection.execute(
            "INSERT INTO suppliers (id, role, name, id_prefix, domain) VALUES (?, ?, ?, ?, ?)",
            (supplier_id, role, name, id_prefix, domain),
        )
        connection.execute(
            "INSERT OR IGNORE INTO sender_domains (source, domain) VALUES (?, ?)", (supplier_id, domain)
        )


def set_sender_domain(connection: sqlite3.Connection, source: str, domain: str, allowed: bool = True) -> bool:
    """Add a domain to (or remove it from) a party's allowlist. Returns whether anything changed."""
    with connection:
        if allowed:
            cursor = connection.execute(
                "INSERT OR IGNORE INTO sender_domains (source, domain) VALUES (?, ?)", (source, domain)
            )
        else:
            cursor = connection.execute(
                "DELETE FROM sender_domains WHERE source = ? AND domain = ?", (source, domain)
            )
    return cursor.rowcount > 0


def init_mail_db(connection: sqlite3.Connection) -> None:
    connection.executescript(
        """CREATE TABLE IF NOT EXISTS captured_emails (
            id INTEGER PRIMARY KEY,
            mailpit_id TEXT NOT NULL UNIQUE,
            message_id TEXT NOT NULL DEFAULT '',
            sender_name TEXT NOT NULL DEFAULT '',
            sender_email TEXT NOT NULL DEFAULT '',
            recipients TEXT NOT NULL DEFAULT '[]',
            subject TEXT NOT NULL DEFAULT '',
            text_body TEXT NOT NULL DEFAULT '',
            html_body TEXT NOT NULL DEFAULT '',
            received_at TEXT NOT NULL,
            fetched_at TEXT NOT NULL,
            raw_json TEXT NOT NULL,
            headers_json TEXT NOT NULL DEFAULT '',
            truth_json TEXT NOT NULL DEFAULT ''
        );
        CREATE INDEX IF NOT EXISTS captured_emails_received
            ON captured_emails(received_at DESC, id DESC);"""
    )
    # headers_json: every header except X-PPC-*, as {name: [values]}.
    # truth_json: only the X-PPC-* ground-truth headers, for scoring.
    # '' means not fetched yet (rows captured before headers were saved).
    columns = {row[1] for row in connection.execute("PRAGMA table_info(captured_emails)")}
    for column in ("headers_json", "truth_json"):
        if column not in columns:
            connection.execute(
                f"ALTER TABLE captured_emails ADD COLUMN {column} TEXT NOT NULL DEFAULT ''"
            )
    connection.commit()


def _read_connection(path: str | Path) -> sqlite3.Connection:
    path = Path(path).expanduser().resolve()
    if not path.is_file():
        raise FileNotFoundError(f"Database not found: {path}")
    connection = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=10)
    connection.row_factory = sqlite3.Row
    return connection


def load_customers(path: str | Path = DEFAULT_CUSTOMERS_DB) -> list[dict]:
    """Load existing customers, including their decoded purchase histories."""
    with closing(_read_connection(path)) as connection:
        rows = connection.execute("SELECT * FROM customers ORDER BY id").fetchall()
    customers = []
    for row in rows:
        customer = dict(row)
        customer["purchases"] = json.loads(customer["purchases"])
        for column in ("vendor", "kind", "phone"):
            customer.setdefault(column, "")  # older databases opened read-only
        customers.append(customer)
    return customers


def _analysis_message(row: sqlite3.Row) -> dict:
    """Decode a captured row for analysis, without the ground truth.

    The X-PPC-* headers stay out of what analysis code sees; read them only
    through ground_truth_headers() when scoring.
    """
    message = dict(row)
    message["recipients"] = json.loads(message["recipients"])
    message["headers"] = json.loads(message.get("headers_json") or "{}")
    message.pop("headers_json", None)
    message.pop("truth_json", None)
    return message


def all_messages(path: str | Path = DEFAULT_EMAILS_DB) -> list[dict]:
    """Read every captured message, oldest received first, for analysis."""
    with closing(_read_connection(path)) as connection:
        rows = connection.execute(
            "SELECT * FROM captured_emails ORDER BY received_at, id"
        ).fetchall()
    return [_analysis_message(row) for row in rows]


def ground_truth_headers(path: str | Path = DEFAULT_EMAILS_DB) -> dict[str, dict]:
    """Map each Mailpit ID to its X-PPC-* headers. For scoring only."""
    with closing(_read_connection(path)) as connection:
        rows = connection.execute(
            "SELECT mailpit_id, truth_json FROM captured_emails"
        ).fetchall()
    return {row["mailpit_id"]: json.loads(row["truth_json"] or "{}") for row in rows}


def latest_messages(
    path: str | Path = DEFAULT_EMAILS_DB, limit: int = 10
) -> list[dict]:
    """Read newest captured messages without creating or modifying a database."""
    if limit < 1:
        raise ValueError("limit must be positive")
    with closing(_read_connection(path)) as connection:
        rows = connection.execute(
            "SELECT * FROM captured_emails ORDER BY received_at DESC, id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [_analysis_message(row) for row in rows]
