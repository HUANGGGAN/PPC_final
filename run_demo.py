#!/usr/bin/env python3
"""Run the whole CanaryOrder demo through local Mailpit with one command.

Steps: generate canaries (Faker.py) -> plan a leak at a supplier and send wave 1
(SendMail.py) -> capture mail (CatchMail.py) -> infer the source and alerts
(DetectSource.py); then, with --wave 2 or --wave all, send the next wave and
analyse again. Files go to --dir (default demo/, which git ignores).

    python run_demo.py                 # wave 1 only: watch the alert appear
    python run_demo.py --wave 2        # later: send wave 2 of the same plan
    python run_demo.py --wave all      # both waves at once
    python run_demo.py --reset         # start over with new canaries and a new plan

Mailpit must be running on 127.0.0.1 (SMTP 1025, API 8025). Mail already in
Mailpit to other addresses shows up as mail to unknown addresses; add
--clear-mailpit to delete every message in Mailpit first.
"""

import argparse
from pathlib import Path
import shutil
import sys

import requests

import CatchMail
import DetectSource
import Faker as generator
import SendMail

MAILPIT_API = "http://127.0.0.1:8025/api/v1/messages"


def step(title):
    print(f"\n===== {title}", flush=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--dir", type=Path, default=Path("demo"), help="folder for the demo files (default: demo)")
    parser.add_argument("--wave", choices=("1", "2", "all"), default="1", help="which wave to send (default: 1)")
    parser.add_argument("--source", default="platform-x", choices=SendMail.SOURCE_IDS,
                        help="brand or supplier that leaks (default: platform-x)")
    parser.add_argument("--count", type=int, default=150, help="canary customers (default: 150)")
    parser.add_argument("--seed", type=int, default=1, help="seed for canaries and the plan (default: 1)")
    parser.add_argument("--reset", action="store_true", help="delete the demo folder's files and start over")
    parser.add_argument("--clear-mailpit", action="store_true", help="delete ALL messages in Mailpit first")
    args = parser.parse_args(argv)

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

    if not customers.exists():
        step("1. Generate canary customers")
        if generator.main(["--count", str(args.count), "--seed", str(args.seed), "--db", str(customers),
                           "--email-list", str(folder / "emails.txt")]):
            return 1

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


if __name__ == "__main__":
    raise SystemExit(main())
