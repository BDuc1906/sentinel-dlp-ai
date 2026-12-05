"""Kiểm thử phục hồi sau sự cố (Crash / Mất điện), WAL Recovery và Updater Rollback."""
import sqlite3
import tempfile
import unittest
from pathlib import Path

from agent import actions
from agent.db import Database
from shared.storage import DatabaseConnection
from updater import UpdateService, create_pre_update_backup
from updater.version_checker import parse_github_release_payload


class TestCrashRecoveryAndUpdaterGuard(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp()).resolve()
        self.qdir = self.tmp / "vault"
        self.qdir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.tmp / "agent.db"

    def test_recover_quarantine_vault_cleans_stale_tmp_and_reports_orphans(self):
        stale_tmp = self.qdir / "1700000000_abcd1234_doc.txt.json.tmp"
        stale_tmp.write_text('{"partial": true}', encoding="utf-8")
        orphan_payload = self.qdir / "1700000001_ef123456_orphan.csv"
        orphan_payload.write_bytes(b"ORPHAN_BYTES")

        res = actions.recover_quarantine_vault(self.qdir)
        self.assertEqual(res["cleaned_tmp"], 1)
        self.assertEqual(res["orphan_count"], 1)
        self.assertFalse(stale_tmp.exists())
        self.assertTrue(orphan_payload.exists())

    def test_recover_interrupted_executing_actions_after_crash(self):
        with Database(str(self.db_path)) as db:
            aid = db.add_alert({"rule": "R01_SENSITIVE_FILE", "score": 80, "title": "Crash Test", "path": "C:/a.txt"}, "high", "x", 0)
            act_id = db.add_action(aid, "quarantine", "C:/a.txt")
            # Mô phỏng tiến trình Agent bị mất điện ngay khi đang ở trạng thái executing
            db.set_action_status(act_id, "executing")

        # Khởi động lại DB & chạy recover
        with Database(str(self.db_path)) as db2:
            recovered = actions.recover_interrupted_actions(db2)
            self.assertEqual(recovered, 1)
            row = db2._actions.get_action(act_id)
            self.assertEqual(row["status"], "failed")
            self.assertIsNotNone(row["handled_at"])
            self.assertIn("gián đoạn", row["result"].lower())
            logs = db2.list_audit_logs(actor="system")
            self.assertTrue(any(l["action"] == "recover:quarantine" for l in logs))

    def test_sqlite_wal_reopen_integrity_after_unclosed_writer(self):
        # Ghi dữ liệu ở chế độ WAL rồi đóng kết nối đột ngột sau commit
        raw = sqlite3.connect(str(self.db_path))
        raw.execute("PRAGMA journal_mode=WAL;")
        raw.execute("CREATE TABLE IF NOT EXISTS probe(id INTEGER PRIMARY KEY, val TEXT);")
        raw.execute("INSERT INTO probe(val) VALUES ('before_power_loss');")
        raw.commit()
        raw.close()

        with DatabaseConnection(self.db_path) as conn:
            ok, msg = conn.integrity_check()
            self.assertTrue(ok, msg)
            rows = conn.fetchall("SELECT val FROM probe")
            self.assertEqual(rows[0]["val"], "before_power_loss")

    def test_updater_script_removes_wal_shm_and_uses_db_path_compat(self):
        data_dir = self.tmp / "app_data"
        (data_dir / "data").mkdir(parents=True)
        db_file = data_dir / "data" / "agent.db"
        cfg_file = data_dir / "config.json"
        cfg_file.write_text("{}", encoding="utf-8")

        c = sqlite3.connect(str(db_file))
        c.execute("PRAGMA user_version = 5;")
        c.commit()
        c.close()

        bak_dir = create_pre_update_backup(
            cfg={"db_path": str(db_file), "_path": str(cfg_file)},
            current_version="2.2.0",
        )
        script_path = UpdateService.build_updater_script(
            setup_exe=self.tmp / "Setup.exe",
            backup_dir=bak_dir,
        )
        ps_txt = script_path.read_text(encoding="utf-8-sig")
        self.assertIn("manifest.json", ps_txt)
        self.assertIn("-wal", ps_txt)
        self.assertIn("-shm", ps_txt)
        self.assertIn("Remove-Item", ps_txt)

        # Kiểm tra parse_github_release_payload dùng db_path thực tế (user_version=5 > target=3 -> chặn hạ cấp)
        payload = {
            "tag_name": "v2.3.0",
            "body": "DB-Schema: 3",
            "assets": [{"name": "Sentinel-DLP-AI-Setup.exe", "browser_download_url": "https://example.com/Setup.exe"}],
        }
        info = parse_github_release_payload(payload, current_version="2.2.0", db_path=db_file)
        self.assertFalse(info.db_compatible)


if __name__ == "__main__":
    unittest.main()
