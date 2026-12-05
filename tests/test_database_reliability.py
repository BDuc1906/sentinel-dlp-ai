"""Kiểm thử độ tin cậy nền tảng Giai đoạn 1: SQLite Migration v3, Close All, Audit Log, Exclude Dirs & Dedup Actions."""
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock

from PySide6.QtWidgets import QApplication

app = QApplication.instance() or QApplication(sys.argv)

from agent.agent import Agent
from agent.config import load_config
from app.services.database_service import DatabaseService
from app.workers.scan_worker import ScanWorker
from shared.storage import AuditRepository, DatabaseConnection
from shared.version import DB_SCHEMA_VERSION


class TestPhase1Reliability(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp()).resolve()

    def test_multithread_close_all_and_integrity(self):
        db_file = self.tmp / "multi.db"
        with DatabaseConnection(db_file) as conn:
            errors = []

            def worker(idx: int):
                try:
                    c = conn.get_connection()
                    c.execute(
                        "INSERT INTO status(key, value) VALUES(?, ?) "
                        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                        (f"k{idx}", str(idx)),
                    )
                    c.commit()
                except Exception as exc:
                    errors.append(str(exc))

            threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()

            self.assertEqual(errors, [])
            ok, msg = conn.integrity_check()
            self.assertTrue(ok, msg)
            self.assertEqual(conn.get_schema_version(), DB_SCHEMA_VERSION)

    def test_migration_from_v1_to_v3_preserves_data(self):
        db_file = self.tmp / "legacy_v1.db"
        raw = sqlite3.connect(str(db_file))
        raw.executescript(
            """
            CREATE TABLE events(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, kind TEXT, path TEXT, process TEXT, sensitivity INTEGER, pii TEXT, detail TEXT);
            CREATE TABLE alerts(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, rule TEXT, score INTEGER, severity TEXT, title TEXT, path TEXT, process TEXT, pid INTEGER, pii TEXT, details TEXT, explanation TEXT, llm_used INTEGER, suggested_action TEXT, status TEXT DEFAULT 'open');
            CREATE TABLE actions(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, alert_id INTEGER, action TEXT, target TEXT, status TEXT DEFAULT 'pending', result TEXT);
            CREATE TABLE status(key TEXT PRIMARY KEY, value TEXT);
            CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY, applied_at REAL, description TEXT);
            INSERT INTO alerts(ts, rule, score, severity, title, path) VALUES (1000.0, 'R01_SENSITIVE_FILE', 70, 'high', 'Old Alert', 'C:/old.txt');
            PRAGMA user_version = 1;
            """
        )
        raw.commit()
        raw.close()

        with DatabaseConnection(db_file) as conn:
            self.assertEqual(conn.get_schema_version(), 3)
            alert_cols = {r["name"] for r in conn.fetchall("PRAGMA table_info(alerts)")}
            self.assertIn("event_id", alert_cols)
            rows = conn.fetchall("SELECT * FROM alerts")
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["title"], "Old Alert")

            audit = AuditRepository(conn)
            aid = audit.log_action("system", "migration_verify", target=str(db_file), status="ok")
            self.assertGreater(aid, 0)
            self.assertEqual(len(audit.list_logs()), 1)

    def test_action_dedup_and_event_id_linking_and_audit_trail(self):
        watch = self.tmp / "watch"
        excl = watch / "ignored_sub"
        watch.mkdir(parents=True)
        excl.mkdir(parents=True)

        cfg = load_config()
        cfg.update(
            watch_dirs=[str(watch)],
            exclude_dirs=[str(excl)],
            db_path=str(self.tmp / "agent.db"),
            quarantine_dir=str(self.tmp / "quarantine"),
            log_file=str(self.tmp / "agent.log"),
            settle_sec=0.0,
            notify_desktop=False,
        )
        ag = Agent(cfg, use_llm=True)
        ag.llm = MagicMock()
        ag.llm.analyze.return_value = {
            "explanation": "LLM xác nhận cần cách ly",
            "risk_adjust": 5,
            "recommended_action": "quarantine",
        }
        try:
            secret_file = watch / "leak.zip"
            secret_file.write_text("dummy", encoding="utf-8")

            # Mô phỏng sự kiện tạo tệp nén chứa PII -> Rule R04 đề xuất quarantine
            ag.handle({
                "kind": "file_created",
                "ts": time.time(),
                "path": str(secret_file),
                "sensitivity": 80,
                "pii": {"cccd": 2},
                "entropy": 5.0,
            })
            alerts = ag.db.list_alerts()
            self.assertEqual(len(alerts), 1)
            self.assertIsNotNone(alerts[0]["event_id"])
            alert_id = alerts[0]["id"]

            # LLM cũng trả về quarantine -> không được tạo thêm bản ghi trùng
            ag.db.add_action_unique(alert_id, "quarantine", str(secret_file))
            actions = ag.db.actions_for_alert(alert_id)
            self.assertEqual(len(actions), 1)

            # Kiểm tra _skip với exclude_dirs và ranh giới own_files
            self.assertTrue(ag._skip({"kind": "file_created", "path": str(excl / "secret.txt")}))
            self.assertTrue(ag._skip({"kind": "file_created", "path": str(self.tmp / "agent.db")}))
            self.assertTrue(ag._skip({"kind": "file_created", "path": str(self.tmp / "agent.db-wal")}))
            self.assertFalse(ag._skip({"kind": "file_created", "path": str(self.tmp / "agent.db_export.txt")}))
        finally:
            ag.db.close_all()

        # Kiểm tra Audit Log khi approve qua DatabaseService
        svc = DatabaseService(cfg["db_path"], cfg["quarantine_dir"])
        try:
            pending = svc.list_pending_actions()
            self.assertEqual(len(pending), 1)
            res = svc.approve_action(pending[0]["id"])
            self.assertTrue(res["ok"])
            logs = svc.list_audit_logs(actor="user")
            self.assertTrue(any(l["action"] == "approve:quarantine" and l["status"] == "executed" for l in logs))
        finally:
            svc.close()

    def test_scan_worker_respects_exclude_dirs(self):
        watch = self.tmp / "scan_root"
        allowed = watch / "keep"
        excluded = watch / "skip_me"
        allowed.mkdir(parents=True)
        excluded.mkdir(parents=True)

        f_keep = allowed / "keep.txt"
        f_skip = excluded / "skip.txt"
        f_keep.write_text("CCCD: 001099012345", encoding="utf-8")
        f_skip.write_text("CCCD: 001099012346", encoding="utf-8")

        findings = []
        done = []
        worker = ScanWorker([str(watch)], max_file_mb=5, exclude_dirs=[str(excluded)])
        worker.finding.connect(findings.append)
        worker.scan_finished.connect(lambda total, n: done.append((total, n)))
        worker.run()

        self.assertEqual(done, [(1, 1)])
        self.assertEqual(len(findings), 1)
        self.assertEqual(Path(findings[0]["path"]).resolve(), f_keep.resolve())


if __name__ == "__main__":
    unittest.main()
