"""Copy Mailpit messages into the local captured-mail database.

Mailpit API reference: https://mailpit.axllent.org/docs/api-v1/
Fetching message details marks the corresponding Mailpit message as read.

The message summary converts Date to UTC and leaves out headers such as
X-Mailer, so the full headers are fetched separately. X-PPC-* ground-truth
headers are split off into their own column, which analysis code never reads.
"""

from __future__ import annotations

import argparse
from contextlib import ExitStack, closing
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sqlite3
import sys
import time
from urllib.parse import quote, urlsplit

import requests

from db import DEFAULT_EMAILS_DB, connect_database, init_mail_db


class CaptureError(ValueError):
    """Mailpit returned an unexpected response."""


def utc_timestamp(value: str) -> str:
    """Normalize Mailpit RFC3339Nano timestamps for SQLite text ordering."""
    # Python 3.10 requires 3 or 6 fractional digits; Mailpit emits 1 through 9.
    value = re.sub(r"\.(\d+)", lambda match: "." + match[1][:6].ljust(6, "0"), value)
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat(timespec="microseconds")


def _get_json(session: requests.Session, url: str, timeout: float, **kwargs) -> dict:
    response = session.get(url, timeout=timeout, **kwargs)
    response.raise_for_status()
    try:
        payload = response.json()
    except ValueError as exc:
        raise CaptureError(f"Mailpit returned invalid JSON at {url}") from exc
    if not isinstance(payload, dict):
        raise CaptureError(f"Expected a JSON object from {url}")
    return payload


def _text(payload: dict, key: str) -> str:
    value = payload.get(key) or ""
    if not isinstance(value, str):
        raise CaptureError(f"Expected text for Mailpit field {key}")
    return value


TRUTH_PREFIX = "x-ppc-"


def split_headers(headers: dict) -> tuple[dict, dict]:
    """Split Mailpit's {name: [values]} headers into (analysis, ground truth).

    Mailpit canonicalises names (X-PPC-Leak arrives as X-Ppc-Leak), so the
    ground-truth prefix is matched case-insensitively.
    """
    if not isinstance(headers, dict) or any(
        not isinstance(values, list) or any(not isinstance(v, str) for v in values)
        for values in headers.values()
    ):
        raise CaptureError("Mailpit headers must map names to lists of text")
    analysis, truth = {}, {}
    for name, values in headers.items():
        (truth if name.lower().startswith(TRUTH_PREFIX) else analysis)[name] = values
    return analysis, truth


def _fetch_headers(session: requests.Session, base_url: str, mailpit_id: str, timeout: float):
    """Return (analysis_json, truth_json), or None if the message was deleted."""
    try:
        headers = _get_json(
            session, f"{base_url}/api/v1/message/{quote(mailpit_id, safe='')}/headers", timeout
        )
    except requests.HTTPError as exc:
        if exc.response is not None and exc.response.status_code == 404:
            return None
        raise
    analysis, truth = split_headers(headers)
    return json.dumps(analysis, ensure_ascii=False), json.dumps(truth, ensure_ascii=False)


def _message_row(summary: dict, detail: dict) -> tuple:
    mailpit_id = summary["ID"]
    if detail.get("ID", mailpit_id) != mailpit_id:
        raise CaptureError(f"Message ID mismatch for {mailpit_id}")
    sender = detail.get("From") or summary.get("From") or {}
    if not isinstance(sender, dict):
        raise CaptureError(f"Invalid sender for {mailpit_id}")
    recipients = []
    for field in ("To", "Cc", "Bcc"):
        addresses = detail.get(field, summary.get(field)) or []
        if not isinstance(addresses, list) or any(
            not isinstance(address, dict) for address in addresses
        ):
            raise CaptureError(f"Invalid {field} addresses for {mailpit_id}")
        recipients.extend(addresses)

    fetched_at = datetime.now(timezone.utc).isoformat(timespec="microseconds")
    # Created is Mailpit's receipt time. If absent, use capture time rather than
    # the sender-controlled Date header so spoofed dates cannot affect ordering.
    timestamp = summary.get("Created") or fetched_at
    try:
        received_at = utc_timestamp(timestamp)
    except (TypeError, ValueError) as exc:
        raise CaptureError(f"Invalid timestamp for {mailpit_id}: {timestamp!r}") from exc
    return (
        mailpit_id,
        _text(detail, "MessageID"),
        _text(sender, "Name"),
        _text(sender, "Address"),
        json.dumps(recipients, ensure_ascii=False),
        _text(detail, "Subject"),
        _text(detail, "Text"),
        _text(detail, "HTML"),
        received_at,
        fetched_at,
        json.dumps(detail, ensure_ascii=False),
    )


def capture_mail(
    db_path: str | Path = DEFAULT_EMAILS_DB,
    base_url: str = "http://localhost:8025",
    page_size: int = 100,
    timeout: float = 10,
    session: requests.Session | None = None,
) -> int:
    """Scan all pages and return the number of newly stored messages.

    Existing Mailpit IDs are skipped; rows saved before headers were captured
    get their headers filled in while the message is still in Mailpit. Each
    write is committed separately, so a failed request can be retried without
    losing earlier progress or duplicating mail. A supplied session remains
    open for the caller to reuse.
    """
    parsed = urlsplit(base_url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("--base-url must be an HTTP(S) Mailpit URL")
    if page_size <= 0 or timeout <= 0:
        raise ValueError("page_size and timeout must be positive")
    base_url = base_url.rstrip("/")
    inserted = 0
    offset = 0

    with ExitStack() as stack:
        conn = stack.enter_context(closing(connect_database(db_path)))
        init_mail_db(conn)
        if session is None:
            session = stack.enter_context(requests.Session())
        while True:
            page = _get_json(
                session,
                f"{base_url}/api/v1/messages",
                timeout,
                params={"start": offset, "limit": page_size},
            )
            messages = page.get("messages")
            if not isinstance(messages, list):
                raise CaptureError("Mailpit response is missing the messages list")
            if not messages:
                break
            for summary in messages:
                if not isinstance(summary, dict) or not isinstance(summary.get("ID"), str) or not summary["ID"]:
                    raise CaptureError("Mailpit message summary is missing its ID")
                mailpit_id = summary["ID"]
                existing = conn.execute(
                    "SELECT headers_json FROM captured_emails WHERE mailpit_id = ?", (mailpit_id,)
                ).fetchone()
                if existing:
                    if not existing["headers_json"]:
                        headers = _fetch_headers(session, base_url, mailpit_id, timeout)
                        if headers:
                            with conn:
                                conn.execute(
                                    "UPDATE captured_emails SET headers_json = ?, truth_json = ? "
                                    "WHERE mailpit_id = ?",
                                    (*headers, mailpit_id),
                                )
                    continue
                try:
                    detail = _get_json(
                        session,
                        f"{base_url}/api/v1/message/{quote(mailpit_id, safe='')}",
                        timeout,
                    )
                except requests.HTTPError as exc:
                    # The message may have been deleted between listing and fetching.
                    if exc.response is not None and exc.response.status_code == 404:
                        continue
                    raise
                row = _message_row(summary, detail)
                headers = _fetch_headers(session, base_url, mailpit_id, timeout)
                if headers is None:
                    continue  # deleted between fetching the details and the headers
                with conn:
                    cursor = conn.execute(
                        """INSERT INTO captured_emails (
                            mailpit_id, message_id, sender_name, sender_email,
                            recipients, subject, text_body, html_body,
                            received_at, fetched_at, raw_json, headers_json, truth_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(mailpit_id) DO NOTHING""",
                        row + headers,
                    )
                    inserted += cursor.rowcount
            offset += len(messages)
            total = page.get("total")
            if isinstance(total, int) and offset >= total:
                break
            if total is None and len(messages) < page_size:
                break
    return inserted


def _positive_int(value: str) -> int:
    number = int(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return number


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=DEFAULT_EMAILS_DB, help="Captured-mail SQLite file")
    parser.add_argument("--base-url", default="http://localhost:8025", help="Mailpit web/API URL")
    parser.add_argument("--page-size", type=_positive_int, default=100)
    parser.add_argument("--watch", action="store_true", help="Keep polling for new mail; Ctrl+C stops")
    parser.add_argument("--interval", type=_positive_int, default=5, help="Polling interval in seconds (default: 5)")
    args = parser.parse_args(argv)
    try:
        while True:
            try:
                count = capture_mail(args.db, args.base_url, args.page_size)
                print(f"Saved {count} new email(s) to {args.db}", flush=True)
            except (requests.RequestException, sqlite3.Error, OSError, ValueError) as exc:
                print(f"Could not capture mail: {exc}", file=sys.stderr, flush=True)
                if not args.watch:
                    return 1
                print(f"Retrying in {args.interval}s; check Mailpit at {args.base_url}.", file=sys.stderr, flush=True)
            if not args.watch:
                return 0
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\nStopped watching Mailpit.")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
