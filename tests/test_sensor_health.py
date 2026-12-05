"""Kiểm thử Giai đoạn 3: Chẩn đoán cảm biến thực tế, phát hiện mất kết nối, mất sự kiện và telemetry."""
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import psutil
from PySide6.QtWidgets import QApplication

app = QApplication.instance() or QApplication(sys.argv)

from agent.agent import Agent
from agent.config import load_config
from agent.sensors.file_watcher import FileWatcher
from agent.sensors.process_monitor import ProcessMonitor
from app.services.database_service import DatabaseService
from app.services.settings_service import SettingsService
from app.ui.pages.data_protection_page import DataProtectionPage


class TestSensorHealthAndTelemetry(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp()).resolve()
        self.db_path = str(self.tmp / "sensor.db")

    def test_file_watcher_reports_failed_directory(self):
        fw = FileWatcher(lambda ev: None)
        valid_dir = self.tmp / "valid"
        valid_dir.mkdir()
        missing_dir = self.tmp / "does_not_exist"

        fw.start()
        try:
            self.assertTrue(fw.add(str(valid_dir), "fs"))
            self.assertFalse(fw.add(str(missing_dir), "fs"))
            h = fw.get_health()
            self.assertTrue(h["running"])
            self.assertEqual(len(h["watched_dirs_ok"]), 1)
            self.assertEqual(len(h["watched_dirs_failed"]), 1)
            self.assertIn("does_not_exist", h["watched_dirs_failed"][0]["path"])
        finally:
            fw.stop()

    def test_process_monitor_tracks_access_denied_and_trusted_telemetry(self):
        watch = self.tmp / "protected"
        watch.mkdir()
        secret_file = str(watch / "payroll.xlsx")

        emitted = []
        cfg = {
            "watch_dirs": [str(watch)],
            "trusted_processes": ["trusted_sync.exe"],
            "monitored_apps": ["chrome.exe"],
        }
        pm = ProcessMonitor(cfg, emitted.append)

        # Proc 1: AccessDenied
        p_denied = MagicMock()
        p_denied.info = {"pid": 100, "name": "system_priv.exe"}
        p_denied.open_files.side_effect = psutil.AccessDenied(pid=100)

        # Proc 2: Trusted process WITH external net connection -> emits trusted_telemetry (not silent ignore)
        p_trusted_net = MagicMock()
        p_trusted_net.info = {"pid": 200, "name": "trusted_sync.exe"}
        p_trusted_net.open_files.return_value = [MagicMock(path=secret_file)]
        conn_ext = MagicMock(status="ESTABLISHED", raddr=MagicMock(ip="93.184.216.34"))
        p_trusted_net.net_connections.return_value = [conn_ext]

        # Proc 3: Monitored app (chrome.exe) accessing protected file
        p_chrome = MagicMock()
        p_chrome.info = {"pid": 300, "name": "chrome.exe"}
        p_chrome.open_files.return_value = [MagicMock(path=secret_file)]
        p_chrome.net_connections.return_value = [conn_ext]

        with patch("agent.sensors.process_monitor.psutil.process_iter", return_value=[p_denied, p_trusted_net, p_chrome]):
            pm.poll()

        kinds = [e["kind"] for e in emitted]
        self.assertIn("trusted_telemetry", kinds)
        self.assertIn("app_telemetry", kinds)
        health = pm.get_health()
        self.assertEqual(health["access_denied_count"], 1)
        self.assertEqual(health["trusted_telemetry_count"], 1)
        self.assertEqual(health["monitored_apps_events"], 1)

    def test_sensor_health_service_detects_disconnect_watch_warning_and_dropped_events(self):
        svc = DatabaseService(self.db_path)
        try:
            # 1. Agent chạy bình thường nhưng FileWatcher lỗi 1 thư mục & có dropped_events
            svc._status.set_status("state", "running")
            svc._status.set_status("heartbeat", time.time())
            svc._status.set_status("dropped_events", 12)
            svc._status.set_status("agent.queue_size", 4)
            svc._status.set_status(
                "sensor.file_watcher",
                json.dumps({
                    "running": True,
                    "watched_dirs_ok": ["C:/Protected"],
                    "watched_dirs_failed": [{"path": "C:/Missing", "error": "not found"}],
                    "last_error": "C:/Missing: not found",
                }),
            )
            svc._status.set_status(
                "sensor.process_monitor",
                json.dumps({"running": True, "access_denied_count": 7, "last_poll_ts": time.time(), "last_error": ""}),
            )
            svc._status.set_status(
                "sensor.usb_monitor",
                json.dumps({"running": True, "removable_drives": ["E:\\"], "last_poll_ts": time.time(), "last_error": ""}),
            )

            diag = svc.get_sensor_health_details()
            self.assertEqual(diag["file_watcher"]["status"], "CẢNH BÁO")
            self.assertEqual(diag["file_watcher"]["type"], "warning")
            self.assertIn("7 tiến trình", diag["process_monitor"]["note"])
            self.assertIn("E:\\", diag["usb_monitor"]["note"])
            self.assertEqual(diag["event_pipeline"]["type"], "warning")
            self.assertEqual(diag["event_pipeline"]["dropped_events"], 12)

            # 2. Agent mất heartbeat (bị kill đột ngột khi state vẫn = 'running')
            svc._status.set_status("heartbeat", time.time() - 60.0)
            st = svc.get_agent_status()
            self.assertFalse(st["is_alive"])
            self.assertTrue(st["disconnected"])
            self.assertEqual(st["state"], "disconnected")

            diag_offline = svc.get_sensor_health_details()
            self.assertEqual(diag_offline["file_watcher"]["status"], "MẤT KẾT NỐI")
            self.assertEqual(diag_offline["process_monitor"]["status"], "MẤT KẾT NỐI")
        finally:
            svc.close()

    def test_agent_dropped_events_and_data_protection_exclude_ui(self):
        cfg_file = self.tmp / "cfg.json"
        settings = SettingsService(str(cfg_file))
        watch = self.tmp / "watch"
        excl = watch / "cache"
        watch.mkdir()
        excl.mkdir()
        settings.add_watch_dir(str(watch))
        settings.add_exclude_dir(str(excl))

        page = DataProtectionPage(settings)
        self.assertGreaterEqual(page.list_dirs.count(), 1)
        self.assertEqual(page.list_exclude_dirs.count(), 1)
        self.assertIn("cache", page.list_exclude_dirs.item(0).text())
        page.close()

        # Kiểm tra Agent.emit khi queue đầy đếm đúng dropped_events
        cfg = load_config(str(cfg_file))
        cfg.update(db_path=self.db_path, quarantine_dir=str(self.tmp / "q"), log_file=str(self.tmp / "a.log"))
        ag = Agent(cfg, use_llm=False)
        try:
            ag.q = MagicMock()
            import queue as _q
            ag.q.put_nowait.side_effect = _q.Full()
            ag.emit({"kind": "file_created", "path": str(watch / "x.txt")})
            self.assertEqual(ag.dropped_events, 1)
        finally:
            ag.db.close_all()


if __name__ == "__main__":
    unittest.main()
