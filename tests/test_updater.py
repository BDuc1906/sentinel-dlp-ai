"""Kiểm thử hệ thống Auto Updater: SemVer, GitHub Releases parser, SHA-256 integrity, SQLite Backup & Rollback."""
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from PySide6.QtWidgets import QApplication

app = QApplication.instance()
if app is None:
    app = QApplication(sys.argv)

from app.ui.dialogs.update_dialog import UpdateDialog
from shared import paths
from updater import (
    UpdateInfo,
    UpdateService,
    check_db_compatibility,
    classify_update,
    compute_file_sha256,
    create_pre_update_backup,
    is_newer_version,
    parse_semver,
    parse_sha256_text,
    rollback_from_backup,
    verify_authenticode_signature,
    verify_file_sha256,
)
from updater.version_checker import parse_github_release_payload


class TestAutoUpdater(unittest.TestCase):
    def test_semver_and_classification(self):
        self.assertEqual(parse_semver("v2.3.1"), (2, 3, 1))
        self.assertTrue(is_newer_version("2.2.0", "2.2.1"))
        self.assertFalse(is_newer_version("2.2.0", "2.2.0"))
        self.assertEqual(classify_update("2.2.0", "2.2.1"), "patch")
        self.assertEqual(classify_update("2.2.0", "2.3.0"), "minor")
        self.assertEqual(classify_update("2.2.0", "3.0.0"), "major")
        self.assertEqual(classify_update("2.2.0", "2.1.9"), "none")

    def test_sha256_verification_strictness(self):
        tmp = Path(tempfile.mkdtemp()).resolve()
        fake_setup = tmp / "Sentinel-DLP-AI-Setup.exe"
        fake_setup.write_bytes(b"SENTINEL_TEST_INSTALLER_PAYLOAD_123456")

        real_hash = compute_file_sha256(fake_setup)
        parsed = parse_sha256_text(f"{real_hash}  Sentinel-DLP-AI-Setup.exe", "Sentinel-DLP-AI-Setup.exe")
        self.assertEqual(parsed, real_hash)

        ok, msg = verify_file_sha256(fake_setup, real_hash)
        self.assertTrue(ok, msg)

        # Từ chối nếu hash sai hoặc bị giả mạo
        bad_ok, _ = verify_file_sha256(fake_setup, "0" * 64)
        self.assertFalse(bad_ok)

        # Từ chối nếu thiếu hash
        empty_ok, _ = verify_file_sha256(fake_setup, "")
        self.assertFalse(empty_ok)

    def test_github_release_payload_parsing(self):
        payload = {
            "tag_name": "v2.3.0",
            "name": "Sentinel DLP AI 2.3.0",
            "body": "- Cai thien UEBA\nSHA-256: " + ("a" * 64),
            "html_url": "https://github.com/test/repo/releases/tag/v2.3.0",
            "assets": [
                {
                    "name": "Sentinel-DLP-AI-Setup.exe",
                    "browser_download_url": "https://example.com/Sentinel-DLP-AI-Setup.exe",
                    "size": 120_000_000,
                },
                {
                    "name": "Sentinel-DLP-AI-Setup.exe.sha256",
                    "browser_download_url": "https://example.com/Sentinel-DLP-AI-Setup.exe.sha256",
                },
            ],
        }
        info = parse_github_release_payload(payload, current_version="2.2.0")
        self.assertTrue(info.available)
        self.assertEqual(info.update_type, "minor")
        self.assertEqual(info.latest_version, "2.3.0")
        self.assertEqual(info.expected_sha256, "a" * 64)
        self.assertTrue(info.download_url.endswith("Sentinel-DLP-AI-Setup.exe"))
        self.assertTrue(info.sha256_url.endswith(".sha256"))

    def test_backup_and_rollback_preserves_data(self):
        tmp = Path(tempfile.mkdtemp()).resolve()
        data_dir = tmp / "data_root"
        (data_dir / "data" / "quarantine").mkdir(parents=True)

        db_path = data_dir / "data" / "agent.db"
        conn = sqlite3.connect(str(db_path))
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("CREATE TABLE events (id INTEGER PRIMARY KEY, note TEXT)")
        conn.execute("INSERT INTO events (note) VALUES ('important_original_event')")
        conn.commit()
        conn.close()

        cfg_path = data_dir / "config.json"
        cfg_path.write_text('{"watch_dirs": ["C:/Protected"]}', encoding="utf-8")

        q_file = data_dir / "data" / "quarantine" / "locked.dat"
        q_file.write_text("quarantined-content", encoding="utf-8")

        cfg = {"db_path": str(db_path), "_path": str(cfg_path)}

        with patch.dict(os.environ, {"DLP_DATA_DIR": str(data_dir)}):
            bak_dir = create_pre_update_backup(cfg=cfg, current_version="2.2.0")
            self.assertTrue((bak_dir / "agent.db").exists())
            self.assertTrue((bak_dir / "config.json").exists())

            # Mô phỏng lỗi nâng cấp làm hỏng dữ liệu hiện tại
            conn2 = sqlite3.connect(str(db_path))
            conn2.execute("DELETE FROM events")
            conn2.commit()
            conn2.close()
            cfg_path.write_text('{"corrupted": true}', encoding="utf-8")

            ok, _ = rollback_from_backup(bak_dir)
            self.assertTrue(ok)

            # Kiểm tra dữ liệu đã khôi phục nguyên vẹn + file cách ly vẫn còn
            conn3 = sqlite3.connect(str(db_path))
            rows = conn3.execute("SELECT note FROM events").fetchall()
            conn3.close()
            self.assertEqual(rows, [("important_original_event",)])
            self.assertIn("Protected", cfg_path.read_text(encoding="utf-8"))
            self.assertEqual(q_file.read_text(encoding="utf-8"), "quarantined-content")

            script_path = UpdateService.build_updater_script(
                setup_exe=tmp / "Setup.exe",
                backup_dir=bak_dir,
            )
            self.assertTrue(script_path.exists())
            script_txt = script_path.read_text(encoding="utf-8-sig")
            self.assertIn("SentinelAgent", script_txt)
            self.assertIn("agent.stop", script_txt)
            self.assertLess(script_txt.index("agent.stop"), script_txt.index("Stop-Process -Name \"SentinelAgent\" -Force"))
            self.assertIn("/SILENT", script_txt)

    def test_update_dialog_renders(self):
        info = UpdateInfo(
            available=True,
            current_version="2.2.0",
            latest_version="2.3.0",
            update_type="minor",
            release_name="v2.3.0",
            changelog="- Sua loi giam sat USB\n- Nang cap UEBA",
            download_url="https://example.com/Setup.exe",
        )
        dlg = UpdateDialog(cfg={}, initial_info=info)
        self.assertTrue(dlg.btn_update.isEnabled())
        self.assertIn("2.3.0", dlg.lbl_new_ver.text())
        dlg.close()

    def test_authenticode_policy(self):
        tmp = Path(tempfile.mkdtemp()).resolve()
        unsigned_exe = tmp / "unsigned.exe"
        unsigned_exe.write_bytes(b"NOT_A_SIGNED_PE")

        ok_lax, msg_lax = verify_authenticode_signature(unsigned_exe, require_valid_signature=False)
        self.assertTrue(ok_lax, msg_lax)

        ok_strict, _ = verify_authenticode_signature(unsigned_exe, require_valid_signature=True)
        self.assertFalse(ok_strict)

        # Chữ ký đã bị sửa đổi (HashMismatch) phải bị từ chối ở mọi chế độ
        fake_bad_sig = type("ProcRes", (), {
            "returncode": 0,
            "stdout": '{"Status": "HashMismatch", "Subject": "CN=Fake", "Message": "Bad hash"}',
        })()
        with patch("updater.integrity_checker.subprocess.run", return_value=fake_bad_sig):
            ok_tampered, msg_tampered = verify_authenticode_signature(unsigned_exe, require_valid_signature=False)
            self.assertFalse(ok_tampered)
            self.assertIn("HashMismatch", msg_tampered)

    def test_db_schema_compatibility_blocking_and_release_tags(self):
        tmp = Path(tempfile.mkdtemp()).resolve()
        db_file = tmp / "live.db"
        conn = sqlite3.connect(str(db_file))
        conn.execute("PRAGMA user_version = 4;")
        conn.commit()
        conn.close()

        # 1. Chặn hạ cấp khi DB cục bộ mới hơn bản phát hành
        ok_down, _ = check_db_compatibility("patch", target_schema_ver=2, db_path=db_file)
        self.assertFalse(ok_down)

        # 2. Chặn khi bản phát hành vượt giới hạn hỗ trợ max_supported_schema
        ok_max, _ = check_db_compatibility("minor", max_supported_schema=3, db_path=db_file)
        self.assertFalse(ok_max)

        # 3. Chặn khi DB cục bộ cũ hơn min_supported_schema yêu cầu
        ok_min, _ = check_db_compatibility("major", min_supported_schema=5, db_path=db_file)
        self.assertFalse(ok_min)

        # 4. Chặn khi bản phát hành gắn cờ DB-Breaking: true và kiểm tra UI dialog khóa nút cập nhật
        payload = {
            "tag_name": "v3.0.0",
            "name": "Major Breaking",
            "body": "DB-Breaking: true\nMin-DB-Schema: 2\nDB-Schema: 5",
            "assets": [
                {"name": "Sentinel-DLP-AI-Setup.exe", "browser_download_url": "https://example.com/Setup.exe"}
            ],
        }
        info = parse_github_release_payload(payload, current_version="2.2.0")
        self.assertFalse(info.db_compatible)
        dlg = UpdateDialog(cfg={}, initial_info=info)
        self.assertFalse(dlg.btn_update.isEnabled())
        dlg.close()

        with self.assertRaises(ValueError):
            UpdateService().download_and_verify(info, db_path=db_file)


if __name__ == "__main__":
    unittest.main()
