"""Join every analysis into incidents, the unit the dashboard and reports show.

One incident is one inferred leak source (DetectSource.py), with the messages
it explains. Every other result is attached through those messages' Mailpit
IDs, never by matching counts: which brands' canaries were hit and when
(DetectLeak.py), which related sending-source groups sent them
(DetectSender.py) and which similar-script groups they belong to
(DetectSimilar.py). See DESIGN.md section 5.4.

Legitimate mail from a canary's brand and suppliers (legitimate.py) is left
out of every analysis first; its verdicts, and the flagged spoofed or
unexpected messages, are returned alongside the incidents.

Like the analyses, this never reads the X-PPC-* ground truth.
"""

from collections import Counter

from DetectLeak import attribute_leaks
from DetectSender import canary_phones, describe_groups, group_senders
from DetectSimilar import DEFAULT_THRESHOLD, analyse, known_values
from DetectSource import infer_sources
import legitimate
from vendors import VENDORS, source_info


ROLE_LABELS = {"brand": "品牌本身", "platform": "開店平台", "payment": "金流", "logistics": "物流"}
BASIS_LABELS = {
    "shared supplier": "多個使用同一家供應商的品牌被打到；也可能是各品牌各自外洩",
    "single brand": "只有一個品牌被打到，無法排除品牌本身或它的其他供應商",
    "ambiguous": "多個來源都能解釋這些信，無法區分",
}


VERDICT_LABELS = {
    "legitimate": "正常信件（白名單）",
    "spoofed": "冒用白名單寄件網域（驗證未通過）",
    "unexpected": "白名單寄件方寄給不該知道的誘餌",
}


KIND_LABELS = {
    "member_only": "只註冊會員、從沒下單的誘餌",
    "buyer": "一般下單的誘餌",
    "gift": "送禮訂單的誘餌",
    "paid_cancelled": "付款後取消出貨的誘餌",
}
FIELD_LABELS = {
    "name": "購買人姓名（但包裹是寄給別人的）",
    "recipient_name": "送禮收件人的姓名",
    "items": "商品和訂購日期",
    "amount": "金額和付款方式",
    "address": "收件地址",
    "order_id": "訂單編號",
    "payment_txn": "金流交易序號",
    "tracking_no": "物流託運單號",
}


def evidence_text(item):
    """One piece of DetectSource evidence as a Chinese sentence."""
    ruled_out = "、".join(ROLE_LABELS[role] for role in item["ruled_out"])
    if item["kind"] == "kind":
        return f"{item['count']} 封信寄給{KIND_LABELS.get(item['value'], item['value'])}：排除{ruled_out}"
    if item["kind"] == "field":
        return f"{item['count']} 封信出現{FIELD_LABELS.get(item['value'], item['value'])}：排除{ruled_out}"
    if item["kind"] == "never handled":
        return f"{item['count']} 封信引用了某一方從沒經手的訂單：排除{ruled_out}"
    brands = "、".join(brand_name(b) for b in item["value"])
    sources = "、".join(source_label(s) for s in item["sources"])
    if item["kind"] == "split":
        why = ("寄到其他品牌的詐騙集團，完全沒寄到這裡的誘餌" if item.get("reason") == "attacker"
               else "這裡被打到的誘餌，停在比其他品牌更早的日期")
        return f"{brands} 不像和其他品牌是同一起外洩（{why}），所以不算進 {sources} 的外洩，分開判斷"
    return f"{item['count']} 個品牌被打到（{brands}），只有 {sources} 能用一次外洩解釋全部"


def brand_name(brand):
    return VENDORS.get(brand, {}).get("name", brand)


def source_label(source):
    role, name, _ = source_info(source)
    return f"{name}（{ROLE_LABELS[role]}）"


def recommendations(incident):
    """Rule-based next steps for one incident, as (title, detail) pairs in Chinese."""
    steps = []
    role = incident["role"]
    candidates = [incident["source"]] + incident["alternatives"]
    window = f"{incident['leak_after']} 之後" + (
        f"、可能在 {incident['likely_before']} 之前" if incident["likely_before"] else "")
    for candidate in candidates:
        candidate_role, name, _ = source_info(candidate)
        if candidate_role == "brand":
            steps.append(("檢查品牌自家系統",
                          f"檢查 {name} 後台帳號、匯出紀錄與員工存取權限，重點時段為 {window}。"))
        else:
            steps.append((f"聯絡{ROLE_LABELS[candidate_role]}：{name}",
                          f"請 {name} 調查 {window} 的資料存取與匯出紀錄，並以書面回覆是否發生外洩。"))
    if len(candidates) > 1:
        steps.append(("同時詢問所有可能來源",
                      "目前證據無法區分以上來源，建議一併詢問，不要只鎖定其中一方。"))
    if role != "brand" and incident["separate_leaks"]:
        steps.append(("確認是否為各自外洩",
                      "各品牌各自外洩也會產生相同的命中，請各品牌同時自查。"))
    steps.append(("保存證據",
                  f"保留事件中 {incident['messages']} 封信的原始內容與完整標頭，以及寄件來源特徵"
                  "（連結網域、回撥電話、LINE ID），供後續調查與通報使用。"))
    steps.append(("通報與下架", "將詐騙連結、電話與 LINE 帳號通報 165，並請網域商或平台下架。"))
    steps.append(("評估通知會員",
                  "依個人資料保護法評估是否需要通知受影響的會員，並提醒會員不要依來信指示操作 ATM 或提供驗證碼。"))
    if incident["alerts"]:
        brands = "、".join(sorted({brand_name(a["brand"]) for a in incident["alerts"]}))
        steps.append(("發出聯防通知",
                      f"通知同樣使用該供應商、但尚未被打到的品牌：{brands}。通知中需註明尚未證實外洩。"))
    return steps


def verdict_text(verdict):
    """One Chinese sentence for an allowlist verdict (legitimate.classify)."""
    parties = "、".join(source_label(s) for s in (verdict["authenticated"] or verdict["sources"]))
    if verdict["status"] == "legitimate":
        return f"來自{parties}，寄件網域 {verdict['domain']} 在白名單上且通過驗證。"
    if verdict["status"] == "spoofed":
        return (f"寄件網域 {verdict['domain']} 屬於{parties}，但沒有通過 DKIM/SPF 驗證："
                "有人冒用這個寄件網域。")
    return (f"{parties}寄出通過驗證的信，但收件的誘餌不應該被它知道："
            "它可能持有不該有的資料，或寄信帳號被盜用。")


def build(messages, customers, threshold=DEFAULT_THRESHOLD):
    """Run every analysis once and join the results into incidents."""
    every_message = messages
    messages, verdicts = legitimate.split(messages, customers)
    sender_groups = group_senders(messages, canary_phones(customers))
    sender_reports = describe_groups(messages, sender_groups, customers)
    script_reports, _, _ = analyse(messages, threshold, known_values(customers), sender_groups)
    brand_reports, leak_summary = attribute_leaks(messages, customers)
    sources, source_summary = infer_sources(messages, customers)

    sender_of, script_of = {}, {}
    for report in sender_reports:
        for index in report["message_indexes"]:
            sender_of[messages[index]["mailpit_id"]] = report["sender"]
    for report in script_reports:
        for index in report["message_indexes"]:
            script_of[messages[index]["mailpit_id"]] = report["cluster"]
    by_id = {message["mailpit_id"]: message for message in every_message}
    brand_report_of = {report["vendor"]: report for report in brand_reports}

    incidents = []
    for number, source in enumerate(sources, start=1):
        ids = source["message_ids"]
        received = sorted(by_id[i]["received_at"] for i in ids)
        incident = dict(source)
        incident.update({
            "id": f"I{number}",
            "label": source_label(source["source"]),
            "basis_label": BASIS_LABELS[source["basis"]],
            "evidence_zh": [evidence_text(item) for item in source["evidence_items"]],
            "senders": dict(Counter(sender_of[i] for i in ids).most_common()),
            "scripts": dict(Counter(script_of[i] for i in ids).most_common()),
            "brand_reports": [brand_report_of[b] for b in source["hit_brands"] if b in brand_report_of],
            "first_seen": received[0],
            "last_seen": received[-1],
        })
        incident["recommendations"] = recommendations(incident)
        incidents.append(incident)

    alerts = [dict(alert, incident=incident["id"]) for incident in incidents for alert in incident["alerts"]]
    hit_messages = {i for incident in incidents for i in incident["message_ids"]}
    return {
        "incidents": incidents,
        "alerts": alerts,
        "brand_reports": brand_reports,
        "sender_reports": sender_reports,
        "script_reports": script_reports,
        "messages": by_id,
        "sender_of": sender_of,
        "script_of": script_of,
        "verdicts": verdicts,
        "summary": {
            "messages": len(every_message),
            "legitimate_messages": legitimate.counts(verdicts)["legitimate"],
            "flagged_messages": sum(v["status"] != "legitimate" for v in verdicts.values()),
            "canary_messages": len(hit_messages),
            "unknown_messages": source_summary["unknown"],
            "brands_hit": len(brand_reports),
            "incidents": len(incidents),
            "alerts": len(alerts),
            "no_brand_hits": leak_summary["no_vendor_hits"],
        },
    }


def incidents_for_brand(data, brand):
    """Incidents that hit this brand, and alerts addressed to it."""
    hit = [i for i in data["incidents"] if brand in i["hit_brands"]]
    alerts = [a for a in data["alerts"] if a["brand"] == brand]
    return hit, alerts


def report_markdown(incident, data):
    """A downloadable response report for one incident (Markdown)."""
    lines = [
        f"# CanaryOrder 事件報告 {incident['id']}",
        "",
        f"- 可能來源：{incident['label']}",
    ]
    if incident["alternatives"]:
        lines.append("- 無法區分的其他來源：" + "、".join(source_label(s) for s in incident["alternatives"]))
    lines += [
        f"- 判斷依據：{incident['basis_label']}",
        "- 被打到的品牌：" + "、".join(brand_name(b) for b in incident["hit_brands"]),
        f"- 誘餌命中：{incident['canaries_hit']} 個，詐騙信 {incident['messages']} 封",
        f"- 首次收到：{incident['first_seen']}，最後收到：{incident['last_seen']}",
        "",
        "## 外洩時間",
        "",
    ]
    if incident["consistent"]:
        lines.append(f"- 不早於 {incident['leak_after']}（強證據）")
        if incident["likely_before"]:
            lines.append(f"- 可能早於 {incident['likely_before']}（弱證據：之後的誘餌沒有收到信）")
        lines.append(f"- 一定早於 {incident['leak_before']}（強證據：第一封詐騙信）")
    else:
        lines.append(f"- 證據矛盾：不早於 {incident['leak_after']}，卻在 {incident['leak_before']} 就收到詐騙信，請人工確認")
    lines += ["", "## 證據", ""]
    lines += [f"- {line}" for line in incident["evidence_zh"]]
    lines += ["", "## 寄件來源與話術", ""]
    lines.append("- 寄件來源關聯群組：" + "、".join(f"{s}（{n} 封）" for s, n in incident["senders"].items()))
    lines.append("- 相似話術群組：" + "、".join(f"{c}（{n} 封）" for c, n in incident["scripts"].items()))
    lines += ["", "## 建議行動", ""]
    lines += [f"{n}. **{title}**：{detail}" for n, (title, detail) in enumerate(incident["recommendations"], start=1)]
    if incident["alerts"]:
        lines += ["", "## 聯防通知對象", ""]
        lines += [f"- {brand_name(a['brand'])}：同樣使用 {source_label(a['source'])}，尚未被打到"
                  for a in incident["alerts"]]
    lines += ["", "## 相關信件（Mailpit ID）", "", ", ".join(incident["message_ids"]), "",
              "> 本報告由模擬資料推論產生；推論與聯防通知皆非外洩證明。", ""]
    return "\n".join(lines)
