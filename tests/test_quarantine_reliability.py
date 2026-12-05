"""Kiểm thử độ tin cậy Quarantine, Restore, SHA-256 Rollback & Không báo thành công giả."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from agent import actions
from agent.config import load_config
from agent.db import Database
from app.services.database_service import DatabaseService


class TestQuarantineAndActionReliability(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp()).resolve()
        self.qdir = self.tmp / "vault"
        self.db_path = str(self.tmp / "test.db")

    def test_quarantine_post_move_hash_mismatch_rolls_back(self):
        f = self.tmp / "secret.txt"
        f.write_text("DU LIEU GOC 12345", encoding="utf-8")

        real_sha = actions.sha256_file(f)
        # Lần 1 (tính trên src) trả real_sha, lần 2 (kiểm tra lại trên dest) trả hash sai -> phải rollback
        with patch("agent.actions.sha256_file", side_effect=[real_sha, "deadbeef" * 8]):
            ok, msg = actions.quarantine_file(f, self.qdir)

        self.assertFalse(ok)
        self.assertIn("SHA-256", msg)
        self.assertTrue(f.exists())
        self.assertEqual(f.read_text(encoding="utf-8"), "DU LIEU GOC 12345")
        self.assertEqual(actions.list_quarantine(self.qdir), [])
        self.assertEqual(list(self.qdir.glob("*.json.tmp")), [])

    def test_restore_post_move_hash_mismatch_rolls_back_to_vault(self):
        f = self.tmp / "restore_me.txt"
        f.write_text("NOI DUNG NGUYEN BAN", encoding="utf-8")
        ok, _ = actions.quarantine_file(f, self.qdir)
        self.assertTrue(ok)
        self.assertFalse(f.exists())

        q_item = actions.list_quarantine(self.qdir)[0]
        q_path = Path(q_item["file"])
        real_sha = q_item["sha256"]

        # Lần 1 (trên q) trả đúng hash, lần 2 (sau move ở dest) trả sai -> rollback về Vault và giữ nguyên metadata
        with patch("agent.actions.sha256_file", side_effect=[real_sha, "0" * 64]):
            with self.assertRaises(ValueError):
                actions.restore_file(str(q_path))

        self.assertFalse(f.exists())
        self.assertTrue(q_path.exists())
        self.assertEqual(len(actions.list_quarantine(self.qdir)), 1)

    def test_run_approved_rejects_unsupported_and_invalid_targets_and_logs_audit(self):
        cfg = load_config()
        cfg["quarantine_dir"] = str(self.qdir)

        target_file = self.tmp / "leak.csv"
        target_file.write_text("001099012345", encoding="utf-8")

        with Database(self.db_path) as db:
            aid1 = db.add_alert({"rule": "R01_SENSITIVE_FILE", "score": 80, "title": "T1", "path": str(target_file)}, "high", "x", 0)
            act_ok = db.add_action(aid1, "quarantine", str(target_file))
            db.set_action_status(act_ok, "approved")

            aid2 = db.add_alert({"rule": "R01_SENSITIVE_FILE", "score": 60, "title": "T2", "path": "x"}, "medium", "x", 0)
            act_unsup = db.add_action(aid2, "unknown_dangerous_cmd", "C:/Windows")
            db.set_action_status(act_unsup, "approved")

            aid3 = db.add_alert({"rule": "R05_MASS_FILE_ACCESS", "score": 70, "title": "T3"}, "high", "x", 0)
            act_bad_pid = db.add_action(aid3, "block_process", "not_a_pid")
            db.set_action_status(act_bad_pid, "approved")

            aid4 = db.add_alert({"rule": "R01_SENSITIVE_FILE", "score": 50, "title": "T4"}, "medium", "x", 0)
            act_empty = db.add_action(aid4, "quarantine", "   ")
            db.set_action_status(act_empty, "approved")

            actions.run_approved(db, cfg)

            self.assertEqual(db._actions.get_action(act_ok)["status"], "executed")
            self.assertEqual(db.get_alert(aid1)["status"], "handled")
            self.assertFalse(target_file.exists())

            for failed_id, alert_id in ((act_unsup, aid2), (act_bad_pid, aid3), (act_empty, aid4)):
                self.assertEqual(db._actions.get_action(failed_id)["status"], "failed")
                self.assertEqual(db.get_alert(alert_id)["status"], "open")

            logs = db.list_audit_logs(actor="agent")
            self.assertEqual(len(logs), 4)

    def test_database_service_idempotency_and_restore_audit(self):
        f = self.tmp / "doc.txt"
        f.write_text("SECRET", encoding="utf-8")

        svc = DatabaseService(self.db_path, str(self.qdir))
        try:
            aid = svc._alerts.add_alert({"rule": "R01_SENSITIVE_FILE", "score": 80, "title": "Test", "path": str(f)}, "high", "x", 0)
            act_id = svc._actions.add_action(aid, "quarantine", str(f))

            res1 = svc.approve_action(act_id)
            self.assertTrue(res1["ok"])

            # Phê duyệt lại hành động đã executed -> phải từ chối, không chạy lại
            res2 = svc.approve_action(act_id)
            self.assertFalse(res2["ok"])
            self.assertIn("executed", res2["msg"])

            # Khôi phục và kiểm tra audit log
            q_item = svc.get_quarantine_files()[0]
            restored = svc.restore_quarantined_file(q_item["file"])
            self.assertEqual(Path(restored).resolve(), f.resolve())
            self.assertTrue(f.exists())

            logs = svc.list_audit_logs(actor="user")
            self.assertTrue(any(l["action"] == "restore:quarantine" and l["status"] == "executed" for l in logs))
        finally:
            svc.close()

    def test_restore_permission_error_preserves_vault_and_logs_audit(self):
        f = self.tmp / "perm_doc.txt"
        f.write_text("CRITICAL_BACKUP_DATA", encoding="utf-8")
        svc = DatabaseService(self.db_path, str(self.qdir))
        try:
            ok, _ = actions.quarantine_file(f, self.qdir)
            self.assertTrue(ok)
            q_item = svc.get_quarantine_files()[0]
            with patch("agent.actions.shutil.move", side_effect=PermissionError("Access denied restoring")):
                with self.assertRaises(PermissionError):
                    svc.restore_quarantined_file(q_item["file"])
            # Tệp và metadata trong Vault phải còn nguyên vẹn sau lỗi quyền
            self.assertEqual(len(svc.get_quarantine_files()), 1)
            self.assertTrue(Path(q_item["file"]).exists())
            logs = svc.list_audit_logs(actor="user")
            self.assertTrue(any(l["action"] == "restore:quarantine" and l["status"] == "failed" for l in logs))
        finally:
            svc.close()


if __name__ == "__main__":
    unittest.main()
