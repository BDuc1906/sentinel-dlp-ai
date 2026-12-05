import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from agent import actions
from agent.config import load_config
from agent.llm import LLMAnalyzer


class Fake(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'{"models":[]}')

    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        body = json.dumps({"message": {"content": json.dumps(
            {"explanation": "Sao chép hàng loạt ra USB là đáng ngờ.", "risk_adjust": 99,
             "recommended_action": "format_disk"})}}).encode()
        self.send_response(200)
        self.end_headers()
        self.wfile.write(body)


class TestLLMAndActions(unittest.TestCase):
    def test_llm_output_is_clamped_and_whitelisted(self):
        srv = HTTPServer(("127.0.0.1", 0), Fake)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        cfg = load_config()
        cfg["ollama"]["url"] = f"http://127.0.0.1:{srv.server_port}"
        res = LLMAnalyzer(cfg).analyze({"rule": "R03", "score": 70, "title": "x"})
        srv.shutdown()
        srv.server_close()
        self.assertEqual(res["risk_adjust"], cfg["thresholds"]["llm_max_adjust"])
        self.assertEqual(res["recommended_action"], "notify")   # hành động lạ bị loại

    def test_llm_unavailable_returns_none(self):
        cfg = load_config()
        cfg["ollama"]["url"] = "http://127.0.0.1:9"
        self.assertIsNone(LLMAnalyzer(cfg).analyze({"rule": "R03", "score": 70, "title": "x"}))

    def test_quarantine_and_restore(self):
        tmp = Path(tempfile.mkdtemp())
        f = tmp / "a.txt"
        f.write_text("x")
        ok, _ = actions.quarantine_file(f, tmp / "q")
        self.assertTrue(ok and not f.exists())
        q = next(p for p in (tmp / "q").iterdir() if p.suffix == ".txt")
        self.assertEqual(len(actions.list_quarantine(tmp / "q")), 1)
        actions.restore_file(q)
        self.assertTrue(f.exists())
        self.assertEqual(actions.list_quarantine(tmp / "q"), [])

    def test_restore_does_not_overwrite(self):
        tmp = Path(tempfile.mkdtemp())
        f = tmp / "b.txt"
        f.write_text("cu")
        actions.quarantine_file(f, tmp / "q")
        f.write_text("moi")                      # có tệp mới cùng tên ở vị trí gốc
        q = next(p for p in (tmp / "q").iterdir() if p.suffix == ".txt")
        with self.assertRaises(FileExistsError):
            actions.restore_file(q)
        self.assertEqual(f.read_text(), "moi")

    def test_protect_self_and_system(self):
        import os
        self.assertFalse(actions.block_process(os.getpid())[0])

    def test_quarantine_integrity_tampering(self):
        tmp = Path(tempfile.mkdtemp())
        f = tmp / "sensitive_doc.txt"
        f.write_text("Dữ liệu gốc bí mật", encoding="utf-8")
        ok, msg = actions.quarantine_file(f, tmp / "q")
        self.assertTrue(ok)
        q = next(p for p in (tmp / "q").iterdir() if p.suffix == ".txt")
        # Giả lập kẻ tấn công hoặc sự cố phần cứng làm hỏng nội dung tệp trong quarantine
        q.write_text("Dữ liệu đã bị can thiệp trái phép", encoding="utf-8")
        with self.assertRaises(ValueError):
            actions.restore_file(q)

    def test_quarantine_rollback_on_metadata_failure(self):
        import os
        from unittest.mock import patch
        tmp = Path(tempfile.mkdtemp())
        f = tmp / "atomic_test.txt"
        f.write_text("noi dung quan trong", encoding="utf-8")
        qdir = tmp / "q"

        with patch.object(os, "replace", side_effect=OSError("Simulated metadata commit error")):
            ok, msg = actions.quarantine_file(f, qdir)

        self.assertFalse(ok)
        # Tệp gốc phải được khôi phục nguyên vẹn, không bị bỏ lại trong vault
        self.assertTrue(f.exists())
        self.assertEqual(f.read_text(encoding="utf-8"), "noi dung quan trong")
        self.assertEqual(actions.list_quarantine(qdir), [])

    def test_quarantine_detects_orphan_files(self):
        tmp = Path(tempfile.mkdtemp())
        qdir = tmp / "q"
        qdir.mkdir(parents=True)
        orphan = qdir / "1700000000_abcd_orphan.docx"
        orphan.write_bytes(b"ORPHAN_PAYLOAD")

        items = actions.list_quarantine(qdir)
        self.assertEqual(len(items), 1)
        self.assertTrue(items[0]["orphan"])
        self.assertEqual(items[0]["quarantine_id"], "ORPHAN")
        self.assertTrue(len(items[0]["sha256"]) == 64)


if __name__ == "__main__":
    unittest.main()
