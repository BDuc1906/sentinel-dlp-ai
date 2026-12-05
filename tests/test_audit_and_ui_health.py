"""Kiểm thử hoàn thiện UI Product Polish: SettingsPage chuẩn hóa khóa ollama, Audit History, Tray & Spec."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from PySide6.QtWidgets import QApplication

from app.services.database_service import DatabaseService
from app.services.settings_service import SettingsService
from app.ui.pages.assistant_page import AssistantPage
from app.ui.pages.settings_page import SettingsPage
from app.ui.pages.system_monitor_page import SystemMonitorPage

ROOT = Path(__file__).resolve().parent.parent


class TestAuditAndUIPolish(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_settings_page_canonical_ollama_keys_and_no_legacy_duplication(self):
        app = QApplication.instance() or QApplication([])
        cfg_file = self.root / "config.json"
        cfg_file.write_text(
            json.dumps({
                "watch_dirs": [],
                "exclude_dirs": [],
                "thresholds": {"alert_min": 40, "sens_min": 20},
                "ollama_url": "http://127.0.0.1:11434",
                "ollama_model": "qwen2.5:1.5b",
                "ollama": {"enabled": True, "url": "http://localhost:11434", "model": "qwen3.5:4b", "timeout_sec": 60},
                "updater": {"enabled": True, "auto_check": True, "repo": "owner/repo"},
            }),
            encoding="utf-8",
        )
        svc = SettingsService(config_path=str(cfg_file))
        with patch("app.ui.pages.settings_page.QMessageBox.information"), \
             patch.object(svc, "set_startup_enabled"):
            page = SettingsPage(svc)
            self.assertEqual(page.txt_ollama_model.text(), "qwen2.5:1.5b")
            page.txt_ollama_url.setText("http://127.0.0.1:11435")
            page.txt_ollama_model.setText("qwen3.5:2b")
            page._save_all()
            saved = svc.get_config()
            self.assertNotIn("ollama_url", saved)
            self.assertNotIn("ollama_model", saved)
            self.assertEqual(saved["ollama"]["url"], "http://127.0.0.1:11435")
            self.assertEqual(saved["ollama"]["model"], "qwen3.5:2b")
            page.close()
            app.processEvents()

    def test_assistant_page_reads_configured_ollama_model_and_url(self):
        app = QApplication.instance() or QApplication([])
        db = DatabaseService(self.root / "ui.db")
        try:
            with patch("app.ui.pages.assistant_page.SettingsService") as mock_cls:
                mock_cls.return_value.get_config.return_value = {
                    "ollama": {"url": "http://127.0.0.1:22434", "model": "qwen2.5:3b", "timeout_sec": 45}
                }
                page = AssistantPage(db)
                self.assertEqual(page._target_model, "qwen2.5:3b")
                self.assertEqual(page._ollama_url, "http://127.0.0.1:22434")
                self.assertEqual(page._timeout_sec, 45.0)
                page.close()
                app.processEvents()
        finally:
            db.close()

    def test_system_monitor_renders_audit_history_and_sensor_health(self):
        app = QApplication.instance() or QApplication([])
        db = DatabaseService(self.root / "mon.db")
        try:
            db.log_audit(actor="user_ui", action="approve_action", target="action:9:quarantine", status="approved")
            mon = SystemMonitorPage(db)
            mon.refresh_events()
            self.assertGreaterEqual(mon.tabs.count(), 2)
            self.assertEqual(mon.table_audit.rowCount(), 1)
            self.assertEqual(mon.table_audit.item(0, 2).text(), "user_ui")
            mon.close()
            app.processEvents()
        finally:
            db.close()

    def test_pyinstaller_spec_includes_ai_harness_and_correlator(self):
        spec_text = (ROOT / "dlp_agent.spec").read_text(encoding="utf-8")
        for mod in ("agent.correlator", "ai.harness", "ai.agent", "ai.llm"):
            self.assertIn(mod, spec_text)


if __name__ == "__main__":
    unittest.main()
