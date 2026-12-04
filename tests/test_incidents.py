"""Incident layer and dashboard tests on simulated mail; no Mailpit needed."""

from contextlib import closing
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from streamlit.testing.v1 import AppTest

import incidents
from db import connect_database, init_customer_db, init_mail_db
from fixtures import sample_customers, simulate, truth

DASHBOARD = str(Path(__file__).resolve().parent.parent / "Dashboard.py")


def wave_one_of_platform_x(customers):
    for seed in range(40):
        _, scenario, planned, rows, messages = simulate(seed, customers, sources=["platform-x"])
        keep = [n for n, item in enumerate(planned) if item["wave"] == 1]
        if len({planned[n]["record"]["vendor"] for n in keep}) >= 2:
            return scenario, [planned[n] for n in keep], [rows[n] for n in keep], [messages[n] for n in keep]
    raise AssertionError("no seed hit two brands in wave 1")


def write_databases(directory, customers, rows, messages, scenario):
    customers_db, emails_db = Path(directory) / "customers.db", Path(directory) / "emails.db"
    truth_log = Path(directory) / "scenarios.jsonl"
    truth_log.write_text(json.dumps(scenario, ensure_ascii=False) + "\n", encoding="utf-8")
    with closing(connect_database(customers_db)) as connection:
        init_customer_db(connection)
        for c in customers:
            connection.execute(
                "INSERT INTO customers (id, name, registration_date, email, purchases, vendor, kind, phone) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (c["id"], c["name"], c["registration_date"], c["email"],
                 json.dumps(c["purchases"], ensure_ascii=False), c["vendor"], c["kind"], c["phone"]),
            )
        connection.commit()
    with closing(connect_database(emails_db)) as connection:
        init_mail_db(connection)
        for row, message in zip(rows, messages):
            connection.execute(
                "INSERT INTO captured_emails (mailpit_id, message_id, sender_name, sender_email, recipients, "
                "subject, text_body, received_at, fetched_at, raw_json, headers_json, truth_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '{}', ?, ?)",
                (row["mailpit_id"], row["message_id"], row["sender_name"], row["sender_email"],
                 json.dumps(row["recipients"], ensure_ascii=False), row["subject"], row["text_body"],
                 row["received_at"], row["received_at"], json.dumps(row["headers"], ensure_ascii=False),
                 json.dumps(truth(message))),
            )
        connection.commit()
    return str(customers_db), str(emails_db), str(truth_log)


class IncidentTests(unittest.TestCase):
    def setUp(self):
        self.customers = sample_customers()
        self.scenario, self.planned, self.rows, self.messages = wave_one_of_platform_x(self.customers)
        self.data = incidents.build(self.rows, self.customers)

    def test_one_incident_joins_every_analysis_by_message_id(self):
        self.assertEqual(len(self.data["incidents"]), 1)
        incident = self.data["incidents"][0]
        self.assertEqual((incident["id"], incident["source"]), ("I1", "platform-x"))
        ids = set(incident["message_ids"])
        self.assertEqual(ids, {row["mailpit_id"] for row in self.rows})
        self.assertEqual(sum(incident["senders"].values()), len(ids))
        self.assertEqual(sum(incident["scripts"].values()), len(ids))
        self.assertEqual({r["vendor"] for r in incident["brand_reports"]}, set(incident["hit_brands"]))
        for message_id in ids:
            self.assertIn(self.data["sender_of"][message_id], incident["senders"])
            self.assertIn(self.data["script_of"][message_id], incident["scripts"])
        summary = self.data["summary"]
        self.assertEqual((summary["incidents"], summary["canary_messages"]), (1, len(ids)))

    def test_alerts_and_brand_views(self):
        waiting = self.data["alerts"][0]["brand"]
        hit_brand = self.data["incidents"][0]["hit_brands"][0]
        self.assertEqual(incidents.incidents_for_brand(self.data, waiting)[0], [])
        self.assertEqual(len(incidents.incidents_for_brand(self.data, waiting)[1]), 1)
        self.assertEqual(len(incidents.incidents_for_brand(self.data, hit_brand)[0]), 1)

    def test_recommendations_and_report_name_the_supplier_and_alerts(self):
        incident = self.data["incidents"][0]
        titles = [title for title, _ in incident["recommendations"]]
        self.assertIn("聯絡開店平台：雲帆開店", titles)
        self.assertIn("發出聯防通知", titles)
        self.assertIn("確認是否為各自外洩", titles)
        report = incidents.report_markdown(incident, self.data)
        self.assertIn("雲帆開店（開店平台）", report)
        self.assertIn("聯防通知對象", report)
        self.assertIn("非外洩證明", report)
        self.assertIn(incident["message_ids"][0], report)

    def test_single_brand_incident_advises_asking_every_candidate(self):
        _, _, _, rows, _ = simulate(4, self.customers, sources=["bluewhale"])
        incident = incidents.build(rows, self.customers)["incidents"][0]
        titles = [title for title, _ in incident["recommendations"]]
        self.assertIn("檢查品牌自家系統", titles)
        self.assertIn("同時詢問所有可能來源", titles)


class DashboardTests(unittest.TestCase):
    def test_dashboard_renders_every_view(self):
        customers = sample_customers()
        scenario, _, rows, messages = wave_one_of_platform_x(customers)
        data = incidents.build(rows, customers)
        waiting = data["alerts"][0]["brand"]
        hit_brand = data["incidents"][0]["hit_brands"][0]
        with tempfile.TemporaryDirectory() as directory:
            customers_db, emails_db, truth_log = write_databases(directory, customers, rows, messages, scenario)
            env = {"CANARY_CUSTOMERS_DB": customers_db, "CANARY_EMAILS_DB": emails_db, "CANARY_TRUTH": truth_log}
            with patch.dict(os.environ, env):
                app = AppTest.from_file(DASHBOARD, default_timeout=120)
                app.run()
                self.assertEqual(list(app.exception), [])
                metrics = {m.label: m.value for m in app.metric}
                self.assertEqual(metrics["事件"], "1")
                self.assertEqual(metrics["聯防通知"], "1")
                app.sidebar.selectbox[0].set_value(waiting).run()
                self.assertTrue(any("聯防通知" in w.value for w in app.warning))
                app.sidebar.selectbox[0].set_value(hit_brand).run()
                self.assertTrue(any("已被打到" in e.value for e in app.error))
                app.sidebar.checkbox[0].check().run()
                self.assertEqual(list(app.exception), [])
                self.assertIn("模擬評分", [tab.label for tab in app.tabs])

    def test_missing_databases_show_instructions(self):
        env = {"CANARY_CUSTOMERS_DB": "missing/customers.db", "CANARY_EMAILS_DB": "missing/emails.db"}
        with patch.dict(os.environ, env):
            app = AppTest.from_file(DASHBOARD, default_timeout=60)
            app.run()
            self.assertEqual(list(app.exception), [])
            self.assertTrue(any("找不到資料庫" in i.value for i in app.info))


if __name__ == "__main__":
    unittest.main()
