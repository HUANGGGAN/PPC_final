"""Does adding brands make source inference better?

Keeps the 6 suppliers and 20 canaries per brand fixed, grows the number of brands, and
measures how often the true source of each simultaneous leak is found. Results are split
by whether the true source is a shared supplier or a brand itself.

    python BrandsExperiment.py --runs 400 --out docs/EXPERIMENT_BRANDS.md
"""
import argparse
import io
import random
import tempfile
from collections import Counter
from contextlib import closing, redirect_stdout
from pathlib import Path

import DetectSource
import Experiment
import Faker as generator
import SendMail
import vendors
from db import add_brand, connect_database, init_customer_db, load_customers, load_registry

CANARIES_PER_BRAND = 20
BRAND_COUNTS = (5, 10, 20, 40)
LEAK_COUNTS = (2, 3)


def make_world(n_brands, directory, seed=11):
    """The 5 default brands plus extra brands, each with randomly chosen suppliers."""
    db = Path(directory) / f"world-{n_brands}.db"
    with closing(connect_database(db)) as conn:
        init_customer_db(conn)
        rng = random.Random(seed)
        for i in range(5, n_brands):
            suppliers = {"platform": rng.choice(["platform-x", "platform-y"]),
                         "payment": rng.choice(["payment-p", "payment-q"]),
                         "logistics": rng.choice(["logistics-l", "logistics-m"])}
            add_brand(conn, f"brand{i:02d}", f"品牌{i:02d}", f"brand{i:02d}.test", suppliers)
    with redirect_stdout(io.StringIO()):
        generator.generate_customers(CANARIES_PER_BRAND * n_brands, db,
                                     Path(directory) / f"emails-{n_brands}.txt", seed=7, min_per_kind=5)
    load_registry(db)
    return load_customers(db)


def run(customers, runs, leaks):
    """Counter of (true source kind, status) over every leak in `runs` simulations."""
    total = Counter()
    for seed in range(runs):
        rng = random.Random(seed)
        with redirect_stdout(io.StringIO()):
            scenario, planned = SendMail.simulate_leaks(customers, rng, leaks, f"x{seed}")
        rows = [Experiment.captured(
            SendMail.build_message(item["record"], item["script"], item["attacker"], item["leak_id"],
                                   item["variant"], item["cta"], source=item["source"], wave=item["wave"]),
            number) for number, item in enumerate(planned)]
        sources, _ = DetectSource.infer_sources(rows, customers) if rows else ([], {})
        results, _ = DetectSource.evaluate_sources(
            sources, [scenario], {(item["leak_id"], item["record"]["vendor"]) for item in planned})
        roles = {leak["leak_id"]: leak["role"] for leak in scenario["leaks"]}
        for result in results:
            kind = "brand" if roles[result["leak_id"]] == "brand" else "supplier"
            total[(kind, result["status"])] += 1
    return total


def found(total, kind):
    count = sum(value for (k, _), value in total.items() if k == kind)
    return f"{total[(kind, 'top')] / count:.0%}（{count} 起）" if count else "—"


def table(results, runs):
    lines = ["# 品牌數量對推論的影響", "",
             f"由 `python BrandsExperiment.py --runs {runs} --out docs/EXPERIMENT_BRANDS.md` 產生。", "",
             "| 品牌數 | 同時外洩起數 | 找到真正來源：來源是供應商 | 找到真正來源：來源是品牌自己 |",
             "|---|---|---|---|"]
    for (brands, leaks), total in results:
        lines.append(f"| {brands} | {leaks} | {found(total, 'supplier')} | {found(total, 'brand')} |")
    lines += ["", "說明",
              f"- 每個設定跑 {runs} 次模擬（亂數種子 0–{runs - 1}）。供應商固定 6 家，每個品牌 {CANARIES_PER_BRAND} 個誘餌。",
              "- 前 5 個是預設品牌，其餘品牌的開店平台、金流、物流各從 2 家中隨機挑一家。",
              "- 括號內是該類外洩的起數。外洩來源從所有品牌和供應商中隨機挑，品牌越多，抽到供應商的機會越少，所以供應商外洩的樣本較少。",
              "- 限制：真實世界的供應商不只 6 家、品牌更分散，共用同一家供應商的品牌比例較低，效果可能較弱。"]
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--runs", type=int, default=400)
    parser.add_argument("--out", default="")
    args = parser.parse_args(argv)
    results = []
    with tempfile.TemporaryDirectory() as directory:
        for brands in BRAND_COUNTS:
            vendors.reset_registry()
            customers = make_world(brands, directory)
            for leaks in LEAK_COUNTS:
                total = run(customers, args.runs, leaks)
                results.append(((brands, leaks), total))
                print(f"品牌 {brands:2d} 個、同時 {leaks} 起：供應商 {found(total, 'supplier')}、"
                      f"品牌自己 {found(total, 'brand')}", flush=True)
    vendors.reset_registry()
    text = table(results, args.runs)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
