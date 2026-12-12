#!/usr/bin/env python3
"""How source inference holds up when conditions get worse.

The 180 simulations in the tests use friendly conditions: one leak at a time,
attackers mail 50-100% of what they bought, and every canary that is mailed
is seen. This script makes the conditions harsher, one factor at a time, and
counts how often the true leak source is found:

- mail rate: each targeted canary is really mailed only with this probability
  (an attacker mails a small part of a big list);
- simultaneous leaks: 1, 2 or 3 sources leak in the same period;
- canaries per kind: every brand has this many canaries of each kind.

    python Experiment.py                       # 100 runs per condition
    python Experiment.py --runs 30 --out docs/EXPERIMENT.md

It needs no Mailpit: messages are built in memory and shaped like captured
mail. The simulator and the analysis still share one model of who holds which
data (vendors.HOLDINGS), so this measures robustness to sparse and mixed
evidence, not to a wrong model; see the notes printed at the end.
"""

import argparse
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
import io
from pathlib import Path
import random
import sys
import tempfile

import DetectSource
import Faker as generator
import SendMail
import vendors
from db import load_customers

RECEIVED = datetime(2026, 11, 25, tzinfo=timezone.utc)
BASE = {"rate": 1.0, "leaks": 1, "per_kind": 5}
CONDITIONS = (
    ("基準（目前的模擬）", {}),
    ("寄送比例 30%", {"rate": 0.3}),
    ("寄送比例 10%", {"rate": 0.1}),
    ("同時 2 起外洩", {"leaks": 2}),
    ("同時 3 起外洩", {"leaks": 3}),
    ("每種誘餌 2 個、寄送 30%", {"per_kind": 2, "rate": 0.3}),
    ("每種誘餌 10 個、寄送 30%", {"per_kind": 10, "rate": 0.3}),
    ("最差：3 起、寄送 10%、每種 2 個", {"leaks": 3, "rate": 0.1, "per_kind": 2}),
)


def captured(message, number):
    """An EmailMessage shaped like a row CatchMail.py stores (X-PPC-* left out)."""
    headers = {}
    for name, value in message.items():
        if not name.lower().startswith("x-ppc-"):
            headers.setdefault(name, []).append(str(value))
    sender, recipient = message["From"].addresses[0], message["To"].addresses[0]
    return {
        "mailpit_id": str(number), "message_id": str(message["Message-ID"]).strip("<>"),
        "sender_name": sender.display_name, "sender_email": sender.addr_spec,
        "recipients": [{"Name": recipient.display_name, "Address": recipient.addr_spec}],
        "subject": str(message["Subject"]), "text_body": message.get_content(), "html_body": "",
        "received_at": (RECEIVED + timedelta(seconds=number)).isoformat(), "headers": headers,
    }


def make_canaries(per_kind, directory, seed=7):
    """Exactly per_kind canaries of every kind for every default brand."""
    count = per_kind * len(vendors.brand_ids()) * len(vendors.CANARY_KINDS)
    db = Path(directory) / f"canaries-{per_kind}.db"
    generator.generate_customers(count, db, Path(directory) / f"emails-{per_kind}.txt", seed=seed,
                                 min_per_kind=per_kind)
    return load_customers(db)


def one_run(customers, seed, rate, leaks):
    """Simulate one period and score it. Returns per-leak statuses and counters."""
    rng = random.Random(seed)
    scenario, planned = SendMail.simulate_leaks(customers, rng, leaks, f"x{seed}")
    # An attacker mails only part of its list: keep each targeted canary with probability rate.
    mailed = {cid for cid in {item["record"]["id"] for item in planned} if rng.random() < rate}
    kept = [item for item in planned if item["record"]["id"] in mailed]
    rows = []
    for number, item in enumerate(kept):
        message = SendMail.build_message(item["record"], item["script"], item["attacker"], item["leak_id"],
                                         item["variant"], item["cta"], source=item["source"], wave=item["wave"])
        rows.append(captured(message, number))
    by_id = {c["id"]: c for c in customers}
    ruled_out = sum(1 for row, item in zip(rows, kept)
                    if item["source"] not in DetectSource.message_evidence(row, by_id[item["record"]["id"]])["candidates"])
    sources, _ = DetectSource.infer_sources(rows, customers) if rows else ([], {})
    delivered = {(item["leak_id"], item["record"]["vendor"]) for item in kept}
    results, _ = DetectSource.evaluate_sources(sources, [scenario], delivered)
    true_sources = {leak["source"] for leak in scenario["leaks"]}
    false_sources = sum(1 for s in sources if not ({s["source"], *s["alternatives"]} & true_sources))
    # Alerts are what the analysis says after wave 1 (as in the demo); one is
    # right when the alerted brand really was in that leak.
    first = [row for row, item in zip(rows, kept) if item["wave"] == 1]
    early, _ = DetectSource.infer_sources(first, customers) if first else ([], {})
    _, alerts = DetectSource.evaluate_sources(
        early, [scenario], {(i["leak_id"], i["record"]["vendor"]) for i in kept if i["wave"] == 1})
    shared = [a for a in alerts if a["basis"] == "shared supplier"]
    single = [a for a in alerts if a["basis"] != "shared supplier"]
    return {
        "statuses": [row["status"] for row in results],
        "ruled_out": ruled_out,
        "false_sources": false_sources,
        "shared": len(shared), "shared_correct": sum(a["correct"] for a in shared),
        "single": len(single), "single_correct": sum(a["correct"] for a in single),
    }


def run_condition(customers, runs, rate, leaks):
    totals = {"leaks": 0, "top": 0, "tied": 0, "wrong": 0, "not reached": 0,
              "ruled_out": 0, "runs_with_false": 0,
              "shared": 0, "shared_correct": 0, "single": 0, "single_correct": 0}
    for seed in range(runs):
        with redirect_stdout(io.StringIO()):
            result = one_run(customers, seed, rate, leaks)
        for status in result["statuses"]:
            totals["leaks"] += 1
            totals[status] += 1
        totals["ruled_out"] += result["ruled_out"]
        totals["runs_with_false"] += bool(result["false_sources"])
        for key in ("shared", "shared_correct", "single", "single_correct"):
            totals[key] += result[key]
    return totals


def pct(part, whole):
    return f"{100 * part / whole:.0f}%" if whole else "—"


def frac(part, whole):
    return f"{part}/{whole}（{pct(part, whole)}）" if whole else "沒有通知"


def table(rows, runs):
    lines = [
        "| 條件 | 外洩起數 | 找到真正來源 | 和其他來源並列 | 推錯 | 沒寄到誘餌 | 有多推出錯誤來源的模擬 "
        "| 聯防通知正確（多品牌共用） | 聯防通知正確（只有一個品牌被打到） | 證據排除真正來源 |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for label, t in rows:
        lines.append(
            f"| {label} | {t['leaks']} | {pct(t['top'], t['leaks'])} | {pct(t['tied'], t['leaks'])} | "
            f"{pct(t['wrong'], t['leaks'])} | {pct(t['not reached'], t['leaks'])} | "
            f"{pct(t['runs_with_false'], runs)} | {frac(t['shared_correct'], t['shared'])} | "
            f"{frac(t['single_correct'], t['single'])} | {t['ruled_out']} 次 |")
    return "\n".join(lines)


NOTES = """說明
- 每個條件跑 {runs} 次模擬（亂數種子 0–{last}），5 個預設品牌。外洩來源每次隨機挑選（品牌或供應商）。
- 「找到真正來源」：推論列出的來源之一就是真正的來源。「並列」：真正的來源和其他來源證據一樣多，系統無法分辨。
- 「沒寄到誘餌」：詐騙集團剛好沒寄到任何誘餌，系統看不到這起外洩。
- 「有多推出錯誤來源的模擬」：推論結果中，有一個來源和任何真正的外洩都不符。
- 「聯防通知正確」：用第一波的信做推論（和 Demo 一樣），被通知的品牌確實在這起外洩裡就算正確。
  「多品牌共用」是好幾個品牌被打到、找出它們共用的供應商；「只有一個品牌被打到」時分不出是品牌自己還是供應商，
  通知只是預防性提醒。
- 限制：模擬和分析用同一份「誰持有什麼資料」的模型，所以這裡測的是證據稀少、外洩重疊時的表現，
  不是模型本身錯誤時的表現。例如資料其實也流到模型沒列出的第三方（行銷信服務），系統只能指向品牌或平台。"""


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--runs", type=int, default=100, help="simulations per condition (default: 100)")
    parser.add_argument("--out", type=Path, help="also write the table as Markdown to this file")
    args = parser.parse_args(argv)
    if args.runs < 1:
        parser.error("--runs must be positive")
    vendors.reset_registry()
    rows = []
    with tempfile.TemporaryDirectory() as directory:
        pools = {}
        for label, change in CONDITIONS:
            setting = dict(BASE, **change)
            if setting["per_kind"] not in pools:
                with redirect_stdout(io.StringIO()):
                    pools[setting["per_kind"]] = make_canaries(setting["per_kind"], directory)
            print(f"running: {label} …", file=sys.stderr, flush=True)
            rows.append((label, run_condition(pools[setting["per_kind"]], args.runs,
                                              setting["rate"], setting["leaks"])))
    text = table(rows, args.runs) + "\n\n" + NOTES.format(runs=args.runs, last=args.runs - 1)
    print(text)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text("# 嚴苛條件下的推論實驗\n\n由 `python Experiment.py --runs "
                            f"{args.runs} --out {args.out.as_posix()}` 產生。\n\n" + text + "\n",
                            encoding="utf-8")
        print(f"\nWrote {args.out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
