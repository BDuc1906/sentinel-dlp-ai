"""Kiểm thử hồi quy P0 cho 5 lỗi logic nền tảng:
1. ProcessMonitor không bỏ sót tiến trình có kết nối mạng ngoài khi open_files() rỗng.
2. UEBA FeatureExtractor cập nhật tháo USB (usb_removed) và hết hạn sau 60s.
3. SequenceCorrelator không ghép nhầm 2 tiến trình khác nhau thành chuỗi C02/C01/C03.
4. Xử lý timestamp, sự kiện đến muộn (out-of-order) và trùng lặp (duplicate).
5. RiskEngine phản ứng đúng trên R01-R11 + Hybrid sau các bản vá P0.
"""
import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from agent.agent import Agent
from agent.config import load_config
from agent.correlator import SequenceCorrelator
from agent.risk_engine import RiskEngine
from agent.sensors.process_monitor import ProcessMonitor
from agent.ueba_features import FeatureExtractor


class TestP0Regressions(unittest.TestCase):
    def setUp(self):
        self.cfg = json.loads(json.dumps(load_config()))
        self.cfg["watch_dirs"] = ["C:\\protected_watch"]
        self.cfg["notify_desktop"] = False

    def test_p0_1_process_monitor_captures_external_network_without_open_files(self):
        """Tiến trình đóng tệp rồi giữ kết nối mạng ngoài vẫn phải phát telemetry process_net."""
        events = []
        pm = ProcessMonitor(self.cfg, events.append)

        fake_proc = SimpleNamespace(
            info={"pid": 4242, "name": "stealer.exe"},
            open_files=lambda: [],  # Không còn mở file trong watch_dirs
            net_connections=lambda kind="inet": [
                SimpleNamespace(status="ESTABLISHED", raddr=SimpleNamespace(ip="93.184.216.34"))
            ],
        )
        with patch("agent.sensors.process_monitor.psutil.process_iter", return_value=[fake_proc]):
            pm.poll()
            # Lặp lại khi remote chưa đổi -> không spam trùng
            pm.poll()

        net_evs = [e for e in events if e["kind"] == "process_net"]
        self.assertEqual(len(net_evs), 1)
        self.assertEqual(net_evs[0]["process"]["pid"], 4242)
        self.assertEqual(net_evs[0]["remote"], ["93.184.216.34"])

    def test_p0_2_ueba_usb_state_clears_on_removal_and_window_expiry(self):
        """Feature usb_inserted phải về 0.0 khi usb_removed hoặc quá 60s không có hoạt động USB."""
        fe = FeatureExtractor(window_seconds=60)
        t0 = 1700000000.0

        v1 = fe.extract_vector(t0, {"ts": t0, "kind": "usb_inserted", "path": "E:/"})
        self.assertEqual(v1[17], 1.0)

        # Trường hợp 1: Rút USB -> trở về 0.0 ngay lập tức
        v2 = fe.extract_vector(t0 + 5, {"ts": t0 + 5, "kind": "usb_removed", "path": "E:/"})
        self.assertEqual(v2[17], 0.0)
        self.assertFalse(fe.usb_attached)

        # Trường hợp 2: Cắm USB nhưng không dùng, sau > 60s tự hết hạn trong cửa sổ trượt
        fe2 = FeatureExtractor(window_seconds=60)
        fe2.extract_vector(t0, {"ts": t0, "kind": "usb_inserted", "path": "E:/"})
        v3 = fe2.extract_vector(t0 + 65, {"ts": t0 + 65, "kind": "file_modified", "path": "C:/docs/a.txt"})
        self.assertEqual(v3[17], 0.0)
        self.assertFalse(fe2.usb_attached)

    def test_p0_3_sequence_correlator_does_not_merge_distinct_processes(self):
        """Không ghép sự kiện đọc tệp của Process A (winword) với kết nối mạng của Process B (spotify)."""
        corr = SequenceCorrelator(window_sec=300)
        t0 = 1700000000.0

        corr.observe({
            "kind": "process_access",
            "ts": t0,
            "path": "C:/protected_watch/hr_cccd.csv",
            "process": {"name": "winword.exe", "pid": 1111},
            "sensitivity": 75,
        })
        # Tiến trình khác mở kết nối mạng -> KHÔNG được kích hoạt C02
        res_other = corr.observe({
            "kind": "process_net",
            "ts": t0 + 5,
            "process": {"name": "spotify.exe", "pid": 2222},
            "files": [],
            "remote": ["93.184.216.34"],
        })
        self.assertNotIn("C02_PROCESS_FILE_TO_NETWORK", res_other["chains_detected"])

        # Chính tiến trình đọc tệp nhạy cảm (winword PID 1111) sau đó nối mạng -> PHẢI bắt C02
        res_same = corr.observe({
            "kind": "process_net",
            "ts": t0 + 8,
            "process": {"name": "winword.exe", "pid": 1111},
            "files": [],
            "remote": ["93.184.216.34"],
        })
        self.assertIn("C02_PROCESS_FILE_TO_NETWORK", res_same["chains_detected"])

    def test_p0_4_event_ordering_late_events_and_duplicate_suppression(self):
        """Sự kiện đến muộn và trùng lặp không làm hỏng debounce hay làm mất cửa sổ RiskEngine."""
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cfg = json.loads(json.dumps(self.cfg))
            cfg["db_path"] = str(tmp / "p0_4.db")
            cfg["quarantine_dir"] = str(tmp / "q")
            cfg["log_file"] = str(tmp / "a.log")
            ag = Agent(cfg, use_llm=False)
            try:
                ev1 = {"ts": 1700000100.0, "kind": "file_modified", "path": "C:/docs/a.txt"}
                ev_late_dup = {"ts": 1700000099.2, "kind": "file_modified", "path": "C:/docs/a.txt"}
                self.assertFalse(ag._debounced(ev1))
                # Sự kiện đến muộn lệch 0.8s vẫn phải bị lọc trùng lặp
                self.assertTrue(ag._debounced(ev_late_dup))

                # RiskEngine: sự kiện đến muộn không làm xóa r04/cooldown bằng đồng hồ lùi
                eng = RiskEngine(cfg)
                eng.evaluate({"ts": 1700000100.0, "kind": "file_created", "path": "C:/docs/k.txt", "sensitivity": 90})
                # Không trả alert lần 2 dù ts lùi 5s (trong cooldown_sec)
                alerts_late = eng.evaluate({"ts": 1700000095.0, "kind": "file_created", "path": "C:/docs/k.txt", "sensitivity": 90})
                self.assertEqual(alerts_late, [])
            finally:
                ag.db.close_all()

    def test_p0_5_risk_engine_catches_short_lived_read_plus_net_chain(self):
        """Kết hợp P0-1 + P0-3: tiến trình đọc file nhạy cảm, đóng handle rồi mở socket -> Hybrid bắt được."""
        eng = RiskEngine(self.cfg)
        t0 = 1700000200.0
        eng.evaluate({
            "kind": "process_access",
            "ts": t0,
            "path": "C:/protected_watch/secret.csv",
            "files": ["C:/protected_watch/secret.csv"],
            "process": {"name": "exfil.exe", "pid": 7777},
            "sensitivity": 70,
        })
        alerts = eng.evaluate({
            "kind": "process_net",
            "ts": t0 + 4,
            "process": {"name": "exfil.exe", "pid": 7777},
            "files": [],
            "remote": ["93.184.216.34"],
        })
        self.assertTrue(any(a["rule"] == "HYBRID_BEHAVIOR_CHAIN" for a in alerts))
        self.assertEqual(alerts[0]["suggested_action"], "block_process")


if __name__ == "__main__":
    unittest.main()
