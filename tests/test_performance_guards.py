"""Kiểm thử tối ưu hiệu năng: File enrich cache, Dashboard signature caching, SystemMonitorPage Audit Tab & Soak test."""
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from PySide6.QtWidgets import QApplication

from agent.agent import Agent
from agent.config import load_config
from app.services.database_service import DatabaseService
from app.ui.pages.dashboard.page import DashboardPage
from app.ui.pages.system_monitor_page import SystemMonitorPage
from eval.soak_test_windows import run_soak_test


class TestPerformanceGuardsAndAuditUI(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_agent_file_enrich_cache_hit_and_invalidation(self):
        cfg = json.loads(json.dumps(load_config()))
        cfg["db_path"] = str(self.root / "perf.db")
        cfg["log_file"] = str(self.root / "agent.log")
        cfg["quarantine_dir"] = str(self.root / "vault")
        cfg["watch_dirs"] = [str(self.root / "docs")]
        cfg["exclude_dirs"] = []
        cfg["settle_sec"] = 0.0
        cfg["notify_desktop"] = False
        (self.root / "docs").mkdir(parents=True, exist_ok=True)
        (self.root / "vault").mkdir(parents=True, exist_ok=True)

        target = self.root / "docs" / "sample.csv"
        target.write_text("ten,sdt\nAn,0901234567\n", encoding="utf-8")

        agent = Agent(cfg, use_llm=False)
        try:
            r1 = agent._enrich_with_cache({
                "ts": time.time(), "kind": "file_created", "path": str(target),
                "process": {"name": "notepad.exe", "pid": 123},
            })
            self.assertEqual(agent._file_cache_misses, 1)
            self.assertGreater(r1.get("sensitivity", 0), 0)

            r2 = agent._enrich_with_cache({
                "ts": time.time(), "kind": "file_modified", "path": str(target),
                "process": {"name": "notepad.exe", "pid": 123},
            })
            self.assertEqual(agent._file_cache_hits, 1)
            self.assertEqual(r2.get("pii"), r1.get("pii"))

            # Thay đổi kích thước/nội dung file -> cache miss tự động quét lại
            time.sleep(0.02)
            target.write_text("noi dung ghi chu thong thuong hoan toan an toan khong co du lieu nhay cam", encoding="utf-8")
            r3 = agent._enrich_with_cache({
                "ts": time.time(), "kind": "file_modified", "path": str(target),
                "process": {"name": "notepad.exe", "pid": 123},
            })
            self.assertEqual(agent._file_cache_misses, 2)
            self.assertEqual(r3.get("pii"), {})
        finally:
            agent.db.close_all()

    def test_dashboard_refresh_skips_redundant_analytics_when_unchanged(self):
        app = QApplication.instance() or QApplication([])
        db = DatabaseService(self.root / "dash_perf.db")
        try:
            dash = DashboardPage(db)
            with patch.object(db, "get_threat_analytics", wraps=db.get_threat_analytics) as spy:
                dash.refresh_data()  # unchanged signature vs __init__ -> skipped!
                self.assertEqual(spy.call_count, 0)
                dash.refresh_data(force=True)
                self.assertEqual(spy.call_count, 1)
            dash.close()
            app.processEvents()
        finally:
            db.close()

    def test_system_monitor_audit_tab_and_refresh_cache(self):
        app = QApplication.instance() or QApplication([])
        db = DatabaseService(self.root / "audit_ui.db")
        try:
            db.log_audit(actor="ai_harness", action="ai_policy_block", target="execute_shell", status="denied", detail={"k": "v"})
            mon = SystemMonitorPage(db)
            mon.refresh_events()
            self.assertGreaterEqual(mon.table_audit.rowCount(), 1)
            self.assertEqual(mon.table_audit.item(0, 3).text(), "ai_policy_block")
            mon.close()
            app.processEvents()
        finally:
            db.close()

    def test_soak_test_short_smoke_passes(self):
        res = run_soak_test(duration_sec=1.2, interval_sec=0.05)
        self.assertTrue(res["sqlite_integrity_ok"])
        self.assertEqual(res["dropped_events"], 0)
        self.assertGreaterEqual(res["file_cache_hits"], 1)
        self.assertTrue(res["passed"])


if __name__ == "__main__":
    unittest.main()
