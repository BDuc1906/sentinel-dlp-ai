"""Kiểm thử tự động ứng dụng PySide6 Desktop và các tầng Service/Controller."""
import os
import sys
import tempfile
import unittest
from pathlib import Path

from PySide6.QtWidgets import QApplication

# Khởi tạo một QApplication duy nhất cho test runner
app = QApplication.instance()
if app is None:
    app = QApplication(sys.argv)

from agent.db import Database
from app.controllers.agent_controller import AgentController
from app.services.database_service import DatabaseService
from app.services.settings_service import SettingsService
from app.ui.main_window import MainWindow


class TestDesktopApp(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.db_path = str(self.tmp / "test.db")
        self.cfg_path = str(self.tmp / "config.json")
        self.quarantine_dir = str(self.tmp / "quarantine")

        # Khởi tạo DB thật
        db = Database(self.db_path)
        db.set_status("heartbeat", 1700000000.0)
        db.set_status("state", "running")
        db.set_status("dropped_events", 0)

        # Thêm 1 event & 1 alert test
        db.add_event({"kind": "file_created", "path": "C:/data/test.txt", "sensitivity": 0, "pii": {}})
        aid = db.add_alert(
            {"rule": "R01_SENSITIVE_FILE", "score": 75, "title": "Phát hiện CCCD", "path": "C:/data/test.txt"},
            "high", "Chi tiết giải thích", 1
        )
        db.add_action(aid, "quarantine", "C:/data/test.txt")

    def test_database_service(self):
        svc = DatabaseService(self.db_path, self.quarantine_dir)
        kpis = svc.get_kpis()
        self.assertEqual(kpis["total_events"], 1)
        self.assertEqual(kpis["high_alerts"], 1)
        self.assertEqual(kpis["pending_actions"], 1)

        # Test listing
        alerts = svc.list_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule"], "R01_SENSITIVE_FILE")

        # Test pending actions & approve
        actions = svc.list_pending_actions()
        self.assertEqual(len(actions), 1)
        act_id = actions[0]["id"]

        svc.approve_action(act_id)
        self.assertEqual(len(svc.list_pending_actions()), 0)

        # Kiểm tra alert status chuyển thành handled
        alert_detail = svc.get_alert_detail(alerts[0]["id"])
        self.assertEqual(alert_detail["status"], "handled")

    def test_settings_service(self):
        svc = SettingsService(self.cfg_path)
        cfg = svc.get_config()
        self.assertIn("watch_dirs", cfg)

        # Thêm thư mục
        folder = str((self.tmp / "watch").resolve())
        added = svc.add_watch_dir(folder)
        self.assertTrue(added)
        saved_dirs = [str(Path(d).resolve()) for d in svc.get_config()["watch_dirs"]]
        self.assertIn(folder, saved_dirs)

        # Xóa thư mục
        removed = svc.remove_watch_dir(folder)
        self.assertTrue(removed)
        saved_dirs_after = [str(Path(d).resolve()) for d in svc.get_config()["watch_dirs"]]
        self.assertNotIn(folder, saved_dirs_after)

    def test_agent_controller(self):
        ctrl = AgentController(project_root=".")
        # Ollama check returns a dict with available boolean and models list
        st = ctrl.check_ollama_status()
        self.assertIn("available", st)
        self.assertIn("models", st)

    def test_main_window_integration(self):
        win = MainWindow(cfg_path=self.cfg_path)
        self.assertEqual(win.stack.count(), 9)
        # Test switching between all 9 pages
        for i in range(9):
            win._switch_page(i)
            self.assertEqual(win.stack.currentIndex(), i)
        win.close()


if __name__ == "__main__":
    unittest.main()
