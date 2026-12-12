#!/usr/bin/env python3
"""Run the whole CanaryOrder demo through local Mailpit with one command.

Setup: generate canaries (Faker.py) -> send legitimate notices from brands and
suppliers (SendMail.py) -> capture mail (CatchMail.py). The dashboard then shows
the brands and normal mail but no warnings. Each wave: plan a leak at a
supplier and send that wave (SendMail.py) -> capture mail -> leave out
allowlisted mail and infer the source and alerts (DetectSource.py). Files go to
--dir (default demo/, which git ignores).

    python run_demo.py --reset         # start over: setup only, no phishing yet
    python run_demo.py                 # wave 1: watch the alert appear
    python run_demo.py --wave 2        # later: send wave 2 of the same plan
    python run_demo.py --reset --wave all   # setup and both waves at once
    python run_demo.py --new-brand     # then: a new brand joins and its platform leaks

Without --reset, setup runs first when the demo folder has no canaries yet.

Mailpit must be running on 127.0.0.1 (SMTP 1025, API 8025). Mail already in
Mailpit to other addresses shows up as mail to unknown addresses; add
--clear-mailpit to delete every message in Mailpit first.
"""

import argparse
from datetime import datetime, timedelta, timezone
from pathlib import Path
import shutil
import sys

import requests

import CatchMail
import DetectSource
import Faker as generator
import ManageBrands
import SendMail
import vendors
from db import load_registry

MAILPIT_API = "http://127.0.0.1:8025/api/v1/messages"
# The brand --new-brand adds: on platform-y, so it shares a platform with other
# brands, and it started a year ago, so its canaries can be in a leak.
NEW_BRAND = ("sunrise", "日出市集", "sunrise-market.test", "platform-y", "payment-q", "logistics-m")
NEW_BRAND_HISTORY = timedelta(days=365)


def step(title):
    print(f"\n===== {title}", flush=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--dir", type=Path, default=Path("demo"), help="folder for the demo files (default: demo)")
    parser.add_argument("--wave", choices=("1", "2", "all"),
                        help="which wave to send (default: 1; with --reset: none, setup only)")
    parser.add_argument("--source", default="platform-x",
                        help="brand or supplier ID that leaks (default: platform-x; see ManageBrands.py list)")
    parser.add_argument("--count", type=int, default=150, help="canary customers (default: 150)")
    parser.add_argument("--seed", type=int, default=1, help="seed for canaries and the plan (default: 1)")
    parser.add_argument("--notices", type=int, default=20,
                        help="legitimate notices sent during setup, to show the allowlist (default: 20; 0: none)")
    parser.add_argument("--reset", action="store_true", help="delete the demo folder's files and start over")
    parser.add_argument("--clear-mailpit", action="store_true", help="delete ALL messages in Mailpit first")
    parser.add_argument("--new-brand", action="store_true",
                        help="after the demo: add the brand sunrise (日出市集), make its canaries, "
                             "leak its platform platform-y and analyse")
    args = parser.parse_args(argv)
    if args.new_brand and args.reset:
        parser.error("run --reset first, then --new-brand")
    if args.new_brand and args.wave:
        parser.error("--new-brand sends its own leak; leave out --wave")
    if args.wave is None and not args.reset:
        args.wave = "1"

    folder = args.dir
    customers, emails = folder / "customers.db", folder / "emails.db"
    plan, truth = folder / "plan.json", folder / "scenarios.jsonl"
    if args.reset and folder.exists():
        shutil.rmtree(folder)
    folder.mkdir(parents=True, exist_ok=True)

    try:
        requests.get(MAILPIT_API, params={"limit": 1}, timeout=5).raise_for_status()
        if args.clear_mailpit:
            requests.delete(MAILPIT_API, timeout=10).raise_for_status()
            print("Deleted every message in Mailpit.")
    except requests.RequestException as error:
        print(f"Mailpit is not reachable at {MAILPIT_API}: {error}\n"
              "Start it with: docker start mailpit", file=sys.stderr)
        return 1

    if args.new_brand:
        return new_brand_demo(args, folder, customers, emails, truth)

    if not customers.exists():
        step("1. Generate canary customers")
        if generator.main(["--count", str(args.count), "--seed", str(args.seed), "--db", str(customers),
                           "--email-list", str(folder / "emails.txt")]):
            return 1
        if args.notices > 0:
            step(f"1a. Send {args.notices} legitimate notices from brands and suppliers")
            if SendMail.main(["--db", str(customers), "--seed", str(args.seed), "--notices", str(args.notices)]):
                return 1
        step("1b. Capture mail from Mailpit")
        if CatchMail.main(["--db", str(emails)]):
            return 1

    if args.wave is None:
        step("Next")
        print("Setup done: canaries and normal mail, no phishing yet. Open the dashboard:")
        print(f"  python -m streamlit run Dashboard.py --server.address 127.0.0.1 -- "
              f"--customers-db {customers} --emails-db {emails} --truth {truth}")
        print("Then send wave 1:  python run_demo.py")
        return 0

    waves = ["1", "2"] if args.wave == "all" else [args.wave]
    for wave in waves:
        step(f"2. Send wave {wave} of a leak at {args.source}")
        code = SendMail.main(["--db", str(customers), "--seed", str(args.seed), "--source", args.source,
                              "--plan", str(plan), "--wave", wave, "--scenario-log", str(truth)])
        if code:
            return code
        step("3. Capture mail from Mailpit")
        if CatchMail.main(["--db", str(emails)]):
            return 1
        step(f"4. Infer the leak source after wave {wave}")
        if DetectSource.main(["--customers-db", str(customers), "--emails-db", str(emails),
                              "--truth", str(truth)]):
            return 1

    step("Next")
    print("Open the dashboard:")
    print(f"  python -m streamlit run Dashboard.py --server.address 127.0.0.1 -- "
          f"--customers-db {customers} --emails-db {emails} --truth {truth}")
    if waves == ["1"]:
        print("Then send wave 2:  python run_demo.py --wave 2")
    return 0


def new_brand_demo(args, folder, customers, emails, truth):
    """A brand joins with one command, gets canaries, and its shared platform leaks."""
    brand, name, domain, platform, payment, logistics = NEW_BRAND
    if not customers.exists():
        print("Run the demo first: python run_demo.py --reset", file=sys.stderr)
        return 1
    load_registry(customers)
    if brand in vendors.VENDORS:
        print(f"{name} ({brand}) already joined; start over with: python run_demo.py --reset", file=sys.stderr)
        return 1
    joined = (datetime.now(timezone.utc) - NEW_BRAND_HISTORY).date().isoformat()
    step(f"N1. Add the brand {name} ({brand})")
    if ManageBrands.main(["--db", str(customers), "add-brand", brand, "--name", name, "--domain", domain,
                          "--platform", platform, "--payment", payment, "--logistics", logistics,
                          "--joined", joined]):
        return 1
    step(f"N2. Generate canaries for {name}")
    if generator.main(["--brand", brand, "--count", "20", "--seed", str(args.seed), "--db", str(customers),
                       "--email-list", str(folder / "emails.txt")]):
        return 1
    step(f"N3. Send every wave of a leak at {platform}")
    if SendMail.main(["--db", str(customers), "--seed", str(args.seed), "--source", platform,
                      "--plan", str(folder / "plan-new-brand.json"), "--new-plan",
                      "--scenario-log", str(truth)]):
        return 1
    step("N4. Capture mail from Mailpit")
    if CatchMail.main(["--db", str(emails)]):
        return 1
    step("N5. Infer the leak sources")
    if DetectSource.main(["--customers-db", str(customers), "--emails-db", str(emails), "--truth", str(truth)]):
        return 1
    step("Next")
    print(f"Reload the dashboard (F5) and pick 品牌：{name}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
