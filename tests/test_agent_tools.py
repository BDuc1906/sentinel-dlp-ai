"""Kiểm thử tự động cho 5 công cụ an toàn của AI Agent (AgentTools)."""
import os
import tempfile
import unittest
from pathlib import Path

from agent.db import Database
from app.services.agent_tools import AgentTools
from app.services.database_service import DatabaseService


class TestAgentTools(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.db_path = str(self.tmp / "test.db")

        db = Database(self.db_path)
        db.add_event({"kind": "file_created", "path": "C:/data/contract.docx", "sensitivity": 30, "pii": {"cccd": 1}})
        db.add_event({"kind": "usb_write", "path": "E:/backup.zip", "sensitivity": 80, "pii": {"card": 2}})
        self.aid = db.add_alert(
            {"rule": "R02_SENSITIVE_TO_USB", "score": 85, "title": "Ghi tệp PII ra USB", "path": "E:/backup.zip"},
            "high", "Hành vi nghi ngờ rò rỉ dữ liệu qua thiết bị lưu trữ ngoài.", 1
        )
        db.close_all()

        self.db_svc = DatabaseService(self.db_path)
        self.tools = AgentTools(self.db_svc)

    def tearDown(self):
        self.db_svc.close()

    def test_get_alert_detail(self):
        res = self.tools.get_alert_detail(self.aid)
        self.assertEqual(res["id"], self.aid)
        self.assertEqual(res["rule"], "R02_SENSITIVE_TO_USB")
        self.assertEqual(res["score"], 85)
        self.assertIn("Ghi tệp PII", res["title"])

        # Not found
        res_none = self.tools.get_alert_detail(9999)
        self.assertIn("error", res_none)

    def test_get_process_info(self):
        # Query current python test process
        my_pid = os.getpid()
        res = self.tools.get_process_info(my_pid)
        self.assertEqual(res["pid"], my_pid)
        self.assertIn("name", res)
        self.assertGreater(res["memory_rss_mb"], 0)

        # Invalid PID
        res_inv = self.tools.get_process_info(-1)
        self.assertIn("error", res_inv)

    def test_get_file_events(self):
        events = self.tools.get_file_events(limit=5)
        self.assertEqual(len(events), 2)

        usb_events = self.tools.get_file_events(limit=5, kind="usb_write")
        self.assertEqual(len(usb_events), 1)
        self.assertEqual(usb_events[0]["kind"], "usb_write")

    def test_get_risk_summary(self):
        summary = self.tools.get_risk_summary()
        self.assertEqual(summary["total_events"], 2)
        self.assertEqual(summary["high_alerts"], 1)
        self.assertIn("R02_SENSITIVE_TO_USB", summary["top_triggered_rules"])

    def test_generate_security_report(self):
        rep = self.tools.generate_security_report()
        self.assertIn("summary", rep)
        self.assertIn("latest_alerts", rep)
        self.assertEqual(len(rep["latest_alerts"]), 1)
        self.assertIn("Zero Raw PII", rep["privacy_compliance"])

    def test_tools_definition_schema(self):
        defs = AgentTools.get_tools_definition()
        self.assertEqual(len(defs), 8)
        names = {d["function"]["name"] for d in defs}
        expected = {
            "get_alert_detail",
            "investigate_incident",
            "get_process_info",
            "get_file_events",
            "get_risk_summary",
            "get_sensor_health",
            "generate_security_report",
            "propose_response_action",
        }
        self.assertEqual(names, expected)

    def test_execute_tool_dispatch(self):
        res = self.tools.execute_tool("get_risk_summary", {})
        self.assertIn("total_events", res)

        inv = self.tools.execute_tool("investigate_incident", {"alert_id": 1})
        self.assertIn("alert", inv)
        self.assertIn("hybrid_analysis", inv)

        health = self.tools.execute_tool("get_sensor_health", {})
        self.assertIsInstance(health, dict)

        res_unknown = self.tools.execute_tool("unknown_tool", {})
        self.assertIn("error", res_unknown)


if __name__ == "__main__":
    unittest.main()
