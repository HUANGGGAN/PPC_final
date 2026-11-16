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
            purchases TEXT NOT NULL
        )"""
    )
    connection.commit()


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
            raw_json TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS captured_emails_received
            ON captured_emails(received_at DESC, id DESC);"""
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
        customers.append(customer)
    return customers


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
    messages = []
    for row in rows:
        message = dict(row)
        message["recipients"] = json.loads(message["recipients"])
        messages.append(message)
    return messages
