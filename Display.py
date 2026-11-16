"""Display the ten most recently received emails saved by CatchMail.py.

Run with: streamlit run Display.py
"""

from __future__ import annotations

import argparse
import sqlite3
from pathlib import Path

import streamlit as st

from db import DEFAULT_EMAILS_DB, latest_messages


def format_address(address: dict) -> str:
    name = address.get("Name", "")
    email = address.get("Address", "")
    return f"{name} <{email}>" if name else email


@st.fragment(run_every="5s")
def render_inbox(database: Path) -> None:
    # A button interaction reruns this fragment, including its database query.
    st.button("Refresh now")
    if not database.is_file():
        st.info("No captured email database yet. Run python CatchMail.py first.")
        return

    try:
        messages = latest_messages(database, limit=10)
    except (sqlite3.Error, OSError, ValueError) as exc:
        st.error(f"Unable to read captured emails: {exc}")
        st.info("Choose the email database created by CatchMail.py.")
        return

    if not messages:
        st.info("No captured emails yet. Send a simulation with SendMail.py, then run CatchMail.py.")
        return

    st.caption(f"Showing {len(messages)} most recent emails · Received times are UTC")
    for index, message in enumerate(messages):
        sender = format_address(
            {"Name": message["sender_name"], "Address": message["sender_email"]}
        )
        recipients = ", ".join(format_address(item) for item in message["recipients"])
        with st.container(border=True):
            # Email content is untrusted: text/code render it without HTML,
            # Markdown links, remote images, or scripts.
            st.text(f"Subject: {message['subject'] or '(no subject)'}")
            st.text(f"From: {sender}\nTo: {recipients}\nReceived: {message['received_at']}")
            with st.expander("Read message", expanded=index == 0):
                if message["text_body"]:
                    st.text(message["text_body"])
                elif message["html_body"]:
                    st.caption("This message has an HTML body only. Its source is shown below.")
                    st.code(message["html_body"], language="html")
                else:
                    st.text("(empty message body)")
                st.text(f"Mailpit ID: {message['mailpit_id']}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=DEFAULT_EMAILS_DB, help="Captured email SQLite database")
    args = parser.parse_args()

    st.set_page_config(page_title="PPC · Captured emails", page_icon="📬", layout="wide")
    st.title("Captured emails")
    st.caption("The latest 10 messages saved from Mailpit. The view refreshes every 5 seconds.")
    with st.sidebar:
        st.header("Inbox source")
        database = Path(st.text_input("Email database", value=str(args.db))).expanduser()
        st.caption("Keep CatchMail.py --watch running to import new messages.")
    render_inbox(database)


if __name__ == "__main__":
    main()
