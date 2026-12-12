"""CanaryOrder dashboard: incidents, cross-brand alerts, sources and scripts, supplier checks.

Run with:
    python -m streamlit run Dashboard.py --server.address 127.0.0.1 -- --customers-db demo/customers.db --emails-db demo/emails.db

Database paths can also come from the CANARY_CUSTOMERS_DB, CANARY_EMAILS_DB and
CANARY_TRUTH environment variables. Email content is untrusted and is only
shown as plain text: no HTML, Markdown links or images from mail are rendered.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import sqlite3

import streamlit as st

from db import (DEFAULT_CUSTOMERS_DB, DEFAULT_EMAILS_DB, all_messages, ground_truth_headers, load_customers,
                load_registry)
from incidents import (BASIS_LABELS, ROLE_LABELS, VERDICT_LABELS, brand_name, build, incidents_for_brand,
                       report_markdown, source_label, verdict_text)
import legitimate
import vendors
from vendors import SUPPLIERS, VENDORS, brands_using

ALL_VIEW = "CanaryOrder 營運中心（全部品牌）"


def parse_args():
    parser = argparse.ArgumentParser(description="CanaryOrder dashboard")
    parser.add_argument("--customers-db", default=os.environ.get("CANARY_CUSTOMERS_DB", str(DEFAULT_CUSTOMERS_DB)))
    parser.add_argument("--emails-db", default=os.environ.get("CANARY_EMAILS_DB", str(DEFAULT_EMAILS_DB)))
    parser.add_argument("--truth", default=os.environ.get("CANARY_TRUTH", ""))
    args, _ = parser.parse_known_args()
    return args


ANALYSIS_FILES = ("incidents.py", "DetectLeak.py", "DetectSource.py", "DetectSender.py",
                  "DetectSimilar.py", "legitimate.py", "vendors.py", "db.py")


def code_version():
    """Latest change to the analysis code, so editing it invalidates cached results."""
    here = Path(__file__).resolve().parent
    return max((here / name).stat().st_mtime for name in ANALYSIS_FILES if (here / name).exists())


@st.cache_data(show_spinner="分析信件中…")
def load(customers_path: str, emails_path: str, customers_mtime: float, emails_mtime: float,
         analysis_version: float):
    """Analyse once per database and code version; all three are part of the cache key."""
    load_registry(customers_path)  # brands, suppliers and the allowlist are part of the canary database
    return build(all_messages(emails_path), load_customers(customers_path))


def window_text(item):
    if not item["consistent"]:
        return f"證據矛盾（不早於 {item['leak_after']}，但 {item['leak_before']} 已收到信）"
    likely = f"，可能早於 {item['likely_before']}" if item["likely_before"] else ""
    return f"不早於 {item['leak_after']}{likely}，一定早於 {item['leak_before']}"


def flagged(data, view_brand=None):
    """Spoofed or unexpected messages (legitimate.py), to this brand's canaries if one is given."""
    return {mid: v for mid, v in data["verdicts"].items()
            if v["status"] != "legitimate" and (not view_brand or view_brand in v["brands"])}


def show_banners(data, view_brand):
    warnings = flagged(data, view_brand)
    if warnings:
        st.warning(f"{len(warnings)} 封寄到誘餌的信冒用或異常使用白名單上的寄件網域，請見「正常信件與白名單」。")
    if not view_brand:
        if data["alerts"]:
            st.warning(f"目前有 {len(data['alerts'])} 則聯防通知待發送，請見「事件總覽」。")
        return
    hit, alerts = incidents_for_brand(data, view_brand)
    if hit:
        st.error(f"你的誘餌已被打到：{len(hit)} 個事件。請見「事件詳情」，並依建議行動處理。")
    for alert in alerts:
        st.warning(
            f"聯防通知：與你使用同一家{ROLE_LABELS[source_label_role(alert['source'])]}"
            f"（{SUPPLIERS[alert['source']]['name']}）的其他品牌出現誘餌命中，你的誘餌尚未被打到。"
            "建議主動向該供應商確認。此通知不代表已證實外洩。"
        )
    if not hit and not alerts:
        st.success("目前沒有與你相關的事件或聯防通知。")


def source_label_role(source):
    return SUPPLIERS[source]["role"] if source in SUPPLIERS else "brand"


def overview(data, incidents, view_brand):
    summary = data["summary"]
    cols = st.columns(6)
    legit = [v for v in data["verdicts"].values()
             if v["status"] == "legitimate" and (not view_brand or view_brand in v["brands"])]
    cols[5].metric("正常信件（白名單，不列入分析）", len(legit))
    if view_brand:
        mine = next((r for r in data["brand_reports"] if r["vendor"] == view_brand), None)
        cols[0].metric("你的誘餌被打到", mine["canaries_hit"] if mine else 0)
        cols[1].metric("寄到你的誘餌的信件", mine["messages"] if mine else 0)
        cols[2].metric("最早收到", mine["first_seen"][:10] if mine else "—")
        cols[3].metric("與你相關的事件", len(incidents))
        cols[4].metric("給你的聯防通知", len(incidents_for_brand(data, view_brand)[1]))
    else:
        cols[0].metric("收到的信件", summary["messages"])
        cols[1].metric("寄到誘餌的信件", summary["canary_messages"])
        cols[2].metric("被打到的品牌", summary["brands_hit"])
        cols[3].metric("事件", len(incidents))
        cols[4].metric("聯防通知", len(data["alerts"]))

    st.subheader("事件")
    if not incidents:
        st.info("沒有事件。")
    else:
        st.dataframe([{
            "事件": i["id"],
            "可能來源": i["label"],
            "無法區分的其他來源": "、".join(source_label(s) for s in i["alternatives"]) or "—",
            "被打到的品牌": "、".join(brand_name(b) for b in i["hit_brands"]),
            "誘餌命中": i["canaries_hit"],
            "詐騙信": i["messages"],
            "外洩時間": window_text(i),
            "判斷依據": i["basis_label"],
        } for i in incidents], hide_index=True, width="stretch")

    alerts = data["alerts"] if not view_brand else incidents_for_brand(data, view_brand)[1]
    st.subheader("聯防通知")
    if alerts:
        st.dataframe([{
            "通知對象": brand_name(a["brand"]),
            "共用的供應商": source_label(a["source"]),
            "來自事件": a["incident"],
            "依據": BASIS_LABELS[a["basis"]],
        } for a in alerts], hide_index=True, width="stretch")
        st.caption("聯防通知只是建議向供應商確認，不代表已證實外洩。")
    else:
        st.info("沒有聯防通知。")

    st.subheader("各品牌誘餌命中")
    reports = [r for r in data["brand_reports"] if not view_brand or r["vendor"] == view_brand]
    if reports:
        st.dataframe([{
            "品牌": brand_name(r["vendor"]),
            "命中誘餌 / 誘餌總數": f"{r['canaries_hit']} / {r['vendor_canaries']}",
            "詐騙信": r["messages"],
            "信中出現的資料": "、".join(r["fields"]),
            "首次收到": r["first_seen"][:19],
        } for r in reports], hide_index=True, width="stretch")
    else:
        st.info("你的誘餌尚未被打到。" if view_brand else "沒有品牌的誘餌被打到。")


def detail(data, incidents):
    if not incidents:
        st.info("沒有事件。")
        return
    chosen = st.selectbox("選擇事件", incidents, format_func=lambda i: f"{i['id']}：{i['label']}")
    left, right = st.columns([3, 2])
    with left:
        st.subheader(f"{chosen['id']}：{chosen['label']}")
        if chosen["alternatives"]:
            st.write("無法區分的其他來源：" + "、".join(source_label(s) for s in chosen["alternatives"]))
        if chosen["separate_leaks"]:
            st.write("也可能是：" + "、".join(brand_name(b) for b in chosen["separate_leaks"]) + " 各自外洩")
        st.write(f"判斷依據：{chosen['basis_label']}")
        st.write(f"被打到的品牌：{'、'.join(brand_name(b) for b in chosen['hit_brands'])}")
        st.write(f"誘餌命中 {chosen['canaries_hit']} 個，詐騙信 {chosen['messages']} 封")
        st.markdown("**外洩時間**")
        if chosen["consistent"]:
            st.write(f"不早於 {chosen['leak_after']}（強證據：這一方持有所有被打到的誘餌的時間）")
            if chosen["likely_before"]:
                st.write(f"可能早於 {chosen['likely_before']}（弱證據：之後才有的誘餌沒有收到信）")
            st.write(f"一定早於 {chosen['leak_before']}（強證據：第一封詐騙信）")
        else:
            st.error(window_text(chosen))
        st.markdown("**證據**")
        for line in chosen["evidence_zh"]:
            st.write(f"- {line}")
    with right:
        st.markdown("**寄件來源關聯群組**")
        st.dataframe([{"群組": s, "信件": n} for s, n in chosen["senders"].items()], hide_index=True)
        st.markdown("**相似話術群組**")
        st.dataframe([{"群組": c, "信件": n} for c, n in chosen["scripts"].items()], hide_index=True)

    st.subheader("建議行動")
    for number, (title, text) in enumerate(chosen["recommendations"], start=1):
        st.markdown(f"**{number}. {title}**")
        st.write(text)
    st.download_button("下載事件報告（Markdown）", report_markdown(chosen, data),
                       file_name=f"canaryorder-{chosen['id']}.md", mime="text/markdown")


def senders_and_scripts(data):
    st.subheader("寄件來源關聯群組")
    st.caption("共用寄件基礎設施的信件。不代表是同一個人寄的：基礎設施可以共用或租用，寄件者也可以偽造。")
    st.dataframe([{
        "群組": r["sender"],
        "信件": r["messages"],
        "打到的品牌": "、".join(brand_name(b) for b in r["vendors"]),
        "共同特徵": "；".join(f"{name}={', '.join(values)}" for name, values in r["shared_by_all"].items()
                          if values and values != ["(none)"] and name not in ("x_mailer", "utc_offset")),
        "寄信軟體": "、".join(r["profile"]["x_mailer"]),
        "時區": "、".join(r["profile"]["utc_offset"]),
    } for r in data["sender_reports"]], hide_index=True, width="stretch")

    st.subheader("相似話術群組")
    st.caption("把姓名、金額、編號、聯絡方式換成佔位符號後，以 3 字片段的 Jaccard 相似度分群。認得出複製，認不出改寫。")
    st.dataframe([{
        "群組": r["cluster"],
        "信件": r["messages"],
        "平均相似度": round(r["within"], 2),
        "最低相似度": round(r["lowest"], 2),
        "串接造成": "是，請人工確認" if r["chained"] else "否",
        "寄件來源": "、".join(f"{s}（{n}）" for s, n in r["senders"].items()),
        "主旨": next(iter(r["subjects"])),
    } for r in data["script_reports"]], hide_index=True, width="stretch")

    st.subheader("交叉表：寄件來源 × 話術")
    columns = [r["cluster"] for r in data["script_reports"]]
    st.dataframe([{"寄件來源": s["sender"], **{c: r["senders"].get(s["sender"], 0)
                                            for c, r in zip(columns, data["script_reports"])}}
                  for s in data["sender_reports"]], hide_index=True)
    st.caption("同一欄有多個寄件來源：話術被共用或抄襲。同一列有多個話術：同一個來源使用多種話術。")


def suppliers(data):
    st.caption("每一家供應商的狀態：可能來源、無法排除、較不可能（使用它的品牌有命中，但其他來源更能解釋），或目前沒有跡象。")
    hit_brands = {r["vendor"] for r in data["brand_reports"]}
    rows = []
    for supplier, info in SUPPLIERS.items():
        primary = [i["id"] for i in data["incidents"] if i["source"] == supplier]
        tied = [i["id"] for i in data["incidents"] if supplier in i["alternatives"]]
        using = brands_using(supplier)
        if primary:
            status = "可能來源"
        elif tied:
            status = "無法排除（和可能來源無法區分）"
        elif any(b in hit_brands for b in using):
            status = "較不可能（其他來源更能解釋這些命中）"
        else:
            status = "目前沒有跡象"
        rows.append({
            "供應商": info["name"],
            "角色": ROLE_LABELS[info["role"]],
            "狀態": status,
            "相關事件": "、".join(primary + tied) or "—",
            "使用的品牌": "、".join(brand_name(b) for b in using),
            "已被打到的品牌": "、".join(brand_name(b) for b in using if b in hit_brands) or "—",
            "尚未被打到的品牌": "、".join(brand_name(b) for b in using if b not in hit_brands) or "—",
        })
    st.dataframe(rows, hide_index=True, width="stretch")
    st.subheader("品牌與供應商對應表")
    st.caption("存在誘餌資料庫的 brands 表；新增品牌用 ManageBrands.py add-brand，不用改程式。")
    st.dataframe([{
        "品牌": info["name"],
        **{ROLE_LABELS[role]: SUPPLIERS[s]["name"] for role, s in info["suppliers"].items()},
        "開始使用": info.get("joined") or "—",
    } for info in VENDORS.values()], hide_index=True, width="stretch")


def allowlist(data, view_brand):
    st.caption("誘餌對品牌和供應商來說是一般顧客，也會收到電子報、訂單、付款和出貨通知。"
               "寄件網域在白名單上、通過驗證，而且寄件方本來就該知道這個誘餌，才算正常信件，不列入外洩分析。")
    warnings = flagged(data, view_brand)
    st.subheader("需要注意：冒用或異常使用白名單網域")
    if warnings:
        st.dataframe([{
            "收到時間": data["messages"][mid]["received_at"][:19],
            "寄件者": data["messages"][mid].get("sender_email", ""),
            "判斷": VERDICT_LABELS[v["status"]],
            "說明": verdict_text(v),
            "誘餌的品牌": "、".join(brand_name(b) for b in v["brands"]),
            "主旨": data["messages"][mid].get("subject", ""),
        } for mid, v in warnings.items()], hide_index=True, width="stretch")
        st.caption("這些信仍列入外洩分析：冒用網域本身就是詐騙；寄給不該知道的誘餌，表示寄件方持有不該有的資料。")
    else:
        st.info("沒有。")

    st.subheader("正常信件（不列入分析）")
    legit = {mid: v for mid, v in data["verdicts"].items()
             if v["status"] == "legitimate" and (not view_brand or view_brand in v["brands"])}
    if legit:
        rows = sorted(({
            "收到時間": data["messages"][mid]["received_at"][:19],
            "寄件方": "、".join(source_label(s) for s in v["authenticated"]),
            "寄件者": data["messages"][mid].get("sender_email", ""),
            "誘餌的品牌": "、".join(brand_name(b) for b in v["brands"]),
            "主旨": data["messages"][mid].get("subject", ""),
        } for mid, v in legit.items()), key=lambda row: row["收到時間"], reverse=True)
        st.dataframe(rows[:500], hide_index=True, width="stretch")
        st.caption("寄件方的寄信帳號若被盜用，詐騙信也會通過驗證，所以正常信件仍保留在這裡供人工抽查。")
    else:
        st.info("沒有。")

    st.subheader("寄件白名單")
    sources = vendors.source_ids()
    if view_brand:
        sources = [view_brand] + list(VENDORS[view_brand]["suppliers"].values())
    st.dataframe([{
        "寄件方": source_label(s),
        "白名單網域": "、".join(sorted(vendors.sender_domains(s))) or "—",
    } for s in sources], hide_index=True, width="stretch")
    st.caption("新增網域：python ManageBrands.py allow-sender <品牌或供應商 ID> --domain <網域>")


def mail(data, incidents, view_brand):
    st.caption("信件內容只以純文字顯示，不會開啟連結或載入圖片。")
    options = {"全部信件": None}
    options.update({f"{i['id']}：{i['label']}": set(i["message_ids"]) for i in incidents})
    choice = st.selectbox("範圍", list(options))
    allowed = options[choice]
    if view_brand:
        allowed = set().union(*(i["message_ids"] for i in incidents)) if allowed is None else allowed
    messages = [m for mid, m in data["messages"].items() if allowed is None or mid in allowed]
    messages.sort(key=lambda m: m["received_at"], reverse=True)
    if not messages:
        st.info("沒有信件。")
        return
    st.dataframe([{
        "Mailpit ID": m["mailpit_id"],
        "收到時間": m["received_at"][:19],
        "寄件者": m.get("sender_email", ""),
        "主旨": m.get("subject", ""),
        "寄件來源": data["sender_of"].get(m["mailpit_id"], ""),
        "話術": data["script_of"].get(m["mailpit_id"], ""),
        "白名單判斷": VERDICT_LABELS.get(data["verdicts"].get(m["mailpit_id"], {}).get("status"), "—"),
    } for m in messages[:500]], hide_index=True, width="stretch")
    picked = st.selectbox("閱讀信件", messages[:500],
                          format_func=lambda m: f"{m['received_at'][:19]}  {m.get('subject', '')}")
    recipients = ", ".join(r.get("Address", "") for r in picked.get("recipients") or [])
    st.text(f"From: {picked.get('sender_name', '')} <{picked.get('sender_email', '')}>\nTo: {recipients}\n"
            f"Subject: {picked.get('subject', '')}\nReceived: {picked['received_at']}")
    if picked.get("text_body"):
        st.text(picked["text_body"])
    elif picked.get("html_body"):
        st.code(picked["html_body"], language="html")


def scoring(args, data, emails_path, customers_path):
    """Simulation only: compare with the ground truth the analysis never reads."""
    from DetectLeak import delivered_pairs, load_truth
    from DetectSource import evaluate_sources
    truth_path = st.text_input("標準答案紀錄（scenarios.jsonl）", value=args.truth)
    if not truth_path or not Path(truth_path).is_file():
        st.info("請指定 SendMail.py 寫出的 scenarios.jsonl。")
        return
    messages = list(data["messages"].values())
    truth_headers = ground_truth_headers(emails_path)
    delivered = delivered_pairs(messages, load_customers(customers_path), truth_headers)
    rows, alert_rows = evaluate_sources(data["incidents"], load_truth(truth_path), delivered)
    labels = {"top": "推論正確", "tied": "在無法區分的來源中", "wrong": "推論錯誤", "not reached": "尚未收到信"}
    st.dataframe([{"外洩": r["leak_id"], "真正來源": source_label(r["source"]), "結果": labels[r["status"]]}
                  for r in rows], hide_index=True, width="stretch")
    if alert_rows:
        correct = sum(row["correct"] for row in alert_rows)
        st.write(f"聯防通知：{correct}/{len(alert_rows)} 則送到真正被外洩波及的品牌。")
    allow = legitimate.score(data["verdicts"], truth_headers)
    if allow["notices"] or allow["phishing_allowed"]:
        st.write(f"白名單：模擬的正常通知 {allow['recognised']}/{allow['notices']} 封被認出；"
                 f"{allow['phishing_allowed']} 封詐騙信被誤判為正常信件。")


def main():
    args = parse_args()
    st.set_page_config(page_title="CanaryOrder 儀表板", page_icon="🐤", layout="wide")
    with st.sidebar:
        st.header("CanaryOrder")
        customers_path = st.text_input("誘餌資料庫", value=args.customers_db)
        emails_path = st.text_input("信件資料庫（CatchMail.py）", value=args.emails_db)
        if Path(customers_path).is_file():
            try:
                load_registry(customers_path)  # the brand list below comes from the database
            except (sqlite3.Error, OSError) as error:
                st.error(f"無法讀取品牌表：{error}")
        views = [ALL_VIEW] + list(VENDORS)
        view = st.selectbox("觀看身分", views,
                            format_func=lambda v: v if v == ALL_VIEW else f"品牌：{VENDORS[v]['name']}")
        view_brand = None if view == ALL_VIEW else view
        if st.button("重新分析"):
            load.clear()
        show_scoring = st.checkbox("顯示模擬評分（僅限演練）")
        st.caption("持續執行 CatchMail.py --watch 以匯入新信件，再按「重新分析」。")

    st.title("CanaryOrder 誘餌外洩監控")
    missing = [p for p in (customers_path, emails_path) if not Path(p).is_file()]
    if missing:
        st.info("找不到資料庫：" + "、".join(missing) + "。請先執行 Faker.py、SendMail.py 和 CatchMail.py。")
        return
    try:
        data = load(customers_path, emails_path, Path(customers_path).stat().st_mtime,
                    Path(emails_path).stat().st_mtime, code_version())
    except (sqlite3.Error, OSError, ValueError, KeyError) as error:
        st.error(f"無法讀取資料庫：{error}")
        return

    incidents = data["incidents"] if not view_brand else incidents_for_brand(data, view_brand)[0]
    show_banners(data, view_brand)
    tabs = st.tabs(["事件總覽", "事件詳情", "寄件來源與話術", "供應商調查", "正常信件與白名單", "原始信件"]
                   + (["模擬評分"] if show_scoring else []))
    with tabs[0]:
        overview(data, incidents, view_brand)
    with tabs[1]:
        detail(data, incidents)
    with tabs[2]:
        senders_and_scripts(data)
    with tabs[3]:
        suppliers(data)
    with tabs[4]:
        allowlist(data, view_brand)
    with tabs[5]:
        mail(data, incidents, view_brand)
    if show_scoring:
        with tabs[6]:
            scoring(args, data, emails_path, customers_path)


main()
