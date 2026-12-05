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

        # Tạo tệp thật để kiểm thử chu trình cách ly đầy đủ
        self.sample_file = self.tmp / "test_secret.txt"
        self.sample_file.write_text("CCCD: 001099012345", encoding="utf-8")

        # Thêm 1 event & 1 alert test
        db.add_event({"kind": "file_created", "path": str(self.sample_file), "sensitivity": 30, "pii": {"cccd": 1}})
        aid = db.add_alert(
            {"rule": "R01_SENSITIVE_FILE", "score": 75, "title": "Phát hiện CCCD", "path": str(self.sample_file)},
            "high", "Chi tiết giải thích", 1
        )
        db.add_action(aid, "quarantine", str(self.sample_file))

        # Thêm 1 alert trỏ tới tệp không tồn tại để kiểm thử thất bại không được đánh dấu handled
        aid_missing = db.add_alert(
            {"rule": "R01_SENSITIVE_FILE", "score": 75, "title": "Tệp không tồn tại", "path": "C:/data/nonexistent_test.txt"},
            "high", "Chi tiết", 0
        )
        db.add_action(aid_missing, "quarantine", "C:/data/nonexistent_test.txt")
        db.close_all()

    def test_database_service(self):
        svc = DatabaseService(self.db_path, self.quarantine_dir)
        kpis = svc.get_kpis()
        self.assertEqual(kpis["total_events"], 1)
        self.assertEqual(kpis["high_alerts"], 2)
        self.assertEqual(kpis["pending_actions"], 2)

        # Test listing
        alerts = svc.list_alerts()
        self.assertEqual(len(alerts), 2)

        # Test pending actions & approve
        actions = svc.list_pending_actions()
        self.assertEqual(len(actions), 2)
        ok_act = actions[0]
        fail_act = actions[1]

        res_ok = svc.approve_action(ok_act["id"])
        self.assertTrue(res_ok["ok"])
        self.assertFalse(self.sample_file.exists())

        res_fail = svc.approve_action(fail_act["id"])
        self.assertFalse(res_fail["ok"])
        self.assertEqual(len(svc.list_pending_actions()), 0)

        # Chỉ alert thực thi thành công mới chuyển sang handled; alert lỗi vẫn phải open
        ok_detail = svc.get_alert_detail(ok_act["alert_id"])
        fail_detail = svc.get_alert_detail(fail_act["alert_id"])
        self.assertEqual(ok_detail["status"], "handled")
        self.assertEqual(fail_detail["status"], "open")

        # Hành động không được hỗ trợ không bao giờ được đánh dấu executed/handled
        aid_unsup = svc._alerts.add_alert(
            {"rule": "R01_SENSITIVE_FILE", "score": 50, "title": "Unsupported", "path": "C:/data/a.txt"},
            "medium", "Chi tiết", 0,
        )
        unsup_act_id = svc._actions.add_action(aid_unsup, "wipe_disk_unsupported", "C:/")
        res_unsup = svc.approve_action(unsup_act_id)
        self.assertFalse(res_unsup["ok"])
        self.assertEqual(svc._actions.get_action(unsup_act_id)["status"], "failed")
        self.assertIsNotNone(svc._actions.get_action(unsup_act_id)["handled_at"])
        self.assertEqual(svc.get_alert_detail(aid_unsup)["status"], "open")

        # Kiểm tra QuarantineService formatted_time hiển thị đúng từ trường 'time'
        q_items = svc.get_quarantine_files()
        self.assertEqual(len(q_items), 1)
        self.assertNotEqual(q_items[0]["formatted_time"], "Không rõ")
        svc._connection.close()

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
        win._quit_application()

    def test_run_desktop_entrypoint_and_schema(self):
        from unittest.mock import patch
        from app.main import run_desktop
        from shared.storage import DatabaseConnection
        from shared.version import DB_SCHEMA_VERSION

        data_root = self.tmp / "desktop_boot"
        errors = []
        with patch.dict(os.environ, {"DLP_DATA_DIR": str(data_root)}, clear=False):
            os.environ.pop("DLP_AGENT_CONFIG", None)
            run_desktop(["run_app.py"], auto_quit_ms=500, startup_errors=errors)

        self.assertEqual(errors, [])
        db_file = data_root / "data" / "agent.db"
        self.assertTrue(db_file.exists())
        c = DatabaseConnection(str(db_file))
        self.assertEqual(c.get_schema_version(), DB_SCHEMA_VERSION)
        c.close()

    def test_agent_controller_detached_pid_stop(self):
        import json
        import subprocess
        from unittest.mock import patch
        import psutil
        from shared.paths import get_agent_pid_path

        data_root = self.tmp / "pid_test"
        with patch.dict(os.environ, {"DLP_DATA_DIR": str(data_root)}, clear=False):
            proc = subprocess.Popen(
                [sys.executable, "-c", "import time; time.sleep(30)", "--agent"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                ct = psutil.Process(proc.pid).create_time()
                pid_path = get_agent_pid_path()
                pid_path.write_text(json.dumps({"pid": proc.pid, "create_time": ct}), encoding="utf-8")

                # Controller hoàn toàn mới không giữ handle Popen ban đầu
                ctrl = AgentController(project_root=".")
                self.assertTrue(ctrl.is_agent_running())
                stopped = ctrl.stop_agent()
                self.assertTrue(stopped)
                self.assertFalse(ctrl.is_agent_running())
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=3)

    def test_reports_page_honesty_and_db_error_logging(self):
        from unittest.mock import patch
        from app.ui.pages.reports_page import ReportsPage
        from shared.storage import DatabaseConnection

        # 1. Database error tracking
        conn = DatabaseConnection(self.db_path)
        res = conn.fetchall("SELECT * FROM non_existent_table_xyz")
        self.assertEqual(res, [])
        self.assertIsNotNone(conn.last_error)
        conn.close()

        # 2. ReportsPage NOT TESTED / FAIL honesty
        clean_root = self.tmp / "empty_eval_root"
        with patch.dict(os.environ, {"DLP_DATA_DIR": str(clean_root)}, clear=False):
            svc = DatabaseService(self.db_path, self.quarantine_dir)
            rp = ReportsPage(svc)
            self.assertIn("NOT TESTED", rp.lbl_banner_text.text())
            self.assertEqual(rp.card_p1.lbl_value.text(), "NOT TESTED")

            # Mô phỏng kết quả FAIL (4/5 đạt, Trụ cột 3 thất bại)
            rp._apply_scorecard_metrics({
                "meta": {"timestamp": "2026-11-29", "python_version": "3.14"},
                "summary_scorecard": {
                    "total_pillars": 5, "passed_pillars": 4, "compliance_percent": 80.0,
                    "status": "FAIL",
                    "p1_detector_robustness": True, "p2_ueba_machine_learning": True,
                    "p3_endpoint_resource_sla": False, "p4_concurrency_resilience": True,
                    "p5_hitl_data_integrity": True,
                },
                "pillar1_detection": {"overall": {"f1_score": 0.99, "fp_rate_on_hard_negatives": 0.0}},
                "pillar3_sla": {"latencies_ms": {"end_to_end_pipeline_avg_ms": 12.0}, "resource_utilization": {"ram_footprint_mb": 173.9, "idle_cpu_percent": 0.5}},
            })
            self.assertIn("FAIL (4/5", rp.lbl_banner_text.text())
            rp.close()
            svc._connection.close()


if __name__ == "__main__":
    unittest.main()
