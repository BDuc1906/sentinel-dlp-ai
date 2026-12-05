"""Kiểm thử Giai đoạn 4: Địa chỉ VN, API Key/JWT, CSV/JSON có cấu trúc, File lỗi/lớn/không hỗ trợ & Zero Raw PII."""
import json
import logging
import tempfile
import unittest
from pathlib import Path

from agent.agent import Agent
from agent.config import load_config
from agent.detectors import scan_text, sensitivity_level
from agent.file_extractor import extract_text
from eval.evaluate_pii_independent import evaluate_corpus


class TestPIIPrivacyAndFormats(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp()).resolve()

    def test_vietnamese_address_and_non_pii_address_rejection(self):
        res_pos = scan_text("Địa chỉ thường trú: Số 18 đường Nguyễn Trãi, Phường Thượng Đình, Quận Thanh Xuân, Hà Nội")
        self.assertIn("address", res_pos["counts"])
        self.assertNotIn("Số 18 đường Nguyễn Trãi", str(res_pos))

        res_neg = scan_text("Địa chỉ IP: 192.168.1.10\nAddress: localhost:11434\nĐịa chỉ: Phòng họp tầng 2")
        self.assertNotIn("address", res_neg["counts"])

    def test_contextual_negative_cccd_and_placeholders_filtered(self):
        neg = (
            "Mã vận đơn: 079201004512\n"
            "Số hóa đơn: 001201007788\n"
            "OPENAI_API_KEY=sk-proj-YOUR_API_KEY_HERE_REPLACE_ME\n"
            "JWT_SECRET=placeholder_change_me\n"
        )
        res = scan_text(neg)
        self.assertEqual(res["counts"], {})

        pos_jwt = scan_text(
            "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        )
        self.assertIn("api_key", pos_jwt["counts"])

        # Kiểm tra Slack & Stripe token tạo động (tránh chèn chuỗi nguyên văn kích hoạt Secret Scanning repo)
        dyn_tokens = "\n".join([
            "SLACK=" + "xoxb-" + "123456789012-" + "1234567890123-" + "AbCdEfGhIjKlMnOp",
            "STRIPE=" + "sk_" + "live_" + "51N9xYzAbCdEfGhIjKlMnOpQr",
        ])
        dyn_res = scan_text(dyn_tokens)
        self.assertEqual(dyn_res["counts"].get("api_key"), 2)

    def test_sensitivity_levels(self):
        self.assertEqual(sensitivity_level(10), "low")
        self.assertEqual(sensitivity_level(25), "medium")
        self.assertEqual(sensitivity_level(60), "high")
        self.assertEqual(sensitivity_level(85), "critical")

    def test_structured_csv_json_and_edge_file_handling(self):
        # 1. CSV có cột ngữ cảnh -> bắt được so_tai_khoan và dia_chi
        csv_f = self.tmp / "users.csv"
        csv_f.write_text(
            "ho_ten,so_tai_khoan,dia_chi\n"
            'Nguyễn An,190345678910,"Số 12 đường Lê Lợi, Phường Bến Nghé, Quận 1, TP. Hồ Chí Minh"\n',
            encoding="utf-8",
        )
        ext_csv = extract_text(csv_f)
        self.assertEqual(ext_csv.status, "ok")
        scan_csv = scan_text(ext_csv.text)
        self.assertIn("bank", scan_csv["counts"])
        self.assertIn("address", scan_csv["counts"])

        # 2. JSON có khóa ngữ cảnh
        json_f = self.tmp / "cfg.json"
        json_f.write_text(
            json.dumps({"cccd": "079092004815", "db": "postgresql://svc:RealSecret99@10.0.0.5:5432/prod"}),
            encoding="utf-8",
        )
        ext_json = extract_text(json_f)
        self.assertEqual(ext_json.status, "ok")
        scan_json = scan_text(ext_json.text)
        self.assertIn("cccd", scan_json["counts"])
        self.assertIn("db_uri", scan_json["counts"])

        # 3. File rỗng, file quá lớn, file hỏng cấu trúc, định dạng không hỗ trợ
        empty_f = self.tmp / "empty.txt"
        empty_f.write_text("", encoding="utf-8")
        self.assertEqual(extract_text(empty_f).status, "empty")

        big_f = self.tmp / "huge.txt"
        with open(big_f, "wb") as bf:
            bf.seek(2 * 1024 * 1024 + 10)
            bf.write(b"x")
        self.assertEqual(extract_text(big_f, max_mb=1).status, "too_large")

        unsup_f = self.tmp / "movie.mp4"
        unsup_f.write_bytes(b"MP4DATA")
        self.assertEqual(extract_text(unsup_f).status, "unsupported")

        bad_docx = self.tmp / "corrupted.docx"
        bad_docx.write_bytes(b"NOT_A_REAL_DOCX_ARCHIVE")
        res_bad = extract_text(bad_docx)
        self.assertEqual(res_bad.status, "corrupted")
        self.assertEqual(res_bad.text, "")

    def test_zero_raw_pii_in_logs_and_database(self):
        watch = self.tmp / "watch"
        watch.mkdir()
        raw_cccd = "079092004815"
        raw_card = "4111111111111111"
        raw_pw = "UltraSecretPass987!"
        raw_addr = "Số 18 đường Cách Mạng Tháng 8, Phường Bến Thành, Quận 1, TP. Hồ Chí Minh"

        f = watch / "leak.txt"
        f.write_text(
            f"CCCD: {raw_cccd}\nThẻ: {raw_card}\npassword = {raw_pw}\nĐịa chỉ thường trú: {raw_addr}\n",
            encoding="utf-8",
        )

        log_file = self.tmp / "agent.log"
        cfg = load_config()
        cfg.update(
            watch_dirs=[str(watch)],
            db_path=str(self.tmp / "a.db"),
            quarantine_dir=str(self.tmp / "q"),
            log_file=str(log_file),
            settle_sec=0.0,
            notify_desktop=False,
        )

        # Ghi thử log qua handler thật để chắc chắn không có raw PII rơi vào log
        logger = logging.getLogger("dlp")
        fh = logging.FileHandler(log_file, encoding="utf-8")
        logger.addHandler(fh)
        ag = Agent(cfg, use_llm=False)
        try:
            ag.handle({"kind": "file_created", "ts": 1700000000.0, "path": str(f)})
            events = ag.db.list_events()
            alerts = ag.db.list_alerts()
            self.assertEqual(len(events), 1)
            self.assertGreaterEqual(len(alerts), 1)
            combined_db = json.dumps({"events": events, "alerts": alerts}, ensure_ascii=False)
            for secret_val in (raw_cccd, raw_card, raw_pw, "Số 18 đường Cách Mạng Tháng 8"):
                self.assertNotIn(secret_val, combined_db)
        finally:
            ag.db.close_all()
            logger.removeHandler(fh)
            fh.close()

        if log_file.exists():
            log_txt = log_file.read_text(encoding="utf-8")
            for secret_val in (raw_cccd, raw_card, raw_pw, "Số 18 đường Cách Mạng Tháng 8"):
                self.assertNotIn(secret_val, log_txt)

    def test_independent_corpus_evaluation_metrics(self):
        metrics = evaluate_corpus()
        self.assertGreaterEqual(metrics["total_docs"], 26)
        self.assertGreaterEqual(metrics["doc_level"]["f1"], 0.90)
        self.assertLessEqual(metrics["doc_level"]["fpr"], 0.10)
        self.assertGreaterEqual(metrics["span_level"]["tp"], 50)
        self.assertGreaterEqual(metrics["span_level"]["f1"], 0.95)

    def test_real_docx_xlsx_pdf_encrypted_and_ocr_formats(self):
        """Kiểm thử thực tế trích xuất đa định dạng DOCX, XLSX, PDF mã hóa và OCR PNG."""
        from unittest.mock import patch
        from docx import Document
        from openpyxl import Workbook
        from pypdf import PdfWriter

        # 1. DOCX thật chứa CCCD
        docx_f = self.tmp / "hr_real.docx"
        doc = Document()
        doc.add_paragraph("Hợp đồng lao động - Số CCCD: 079092004815 - SDT: 0901234567")
        doc.save(docx_f)
        res_docx = extract_text(docx_f)
        self.assertEqual(res_docx.status, "ok")
        self.assertIn("cccd", scan_text(res_docx.text)["counts"])

        # 2. XLSX thật chứa email và bảng lương
        xlsx_f = self.tmp / "payroll_real.xlsx"
        wb = Workbook()
        ws = wb.active
        ws.append(["ho_ten", "email", "luong_co_ban"])
        ws.append(["Nguyen An", "an.nguyen@corp.vn", 25000000])
        wb.save(xlsx_f)
        res_xlsx = extract_text(xlsx_f)
        self.assertEqual(res_xlsx.status, "ok")
        self.assertIn("email", scan_text(res_xlsx.text)["counts"])

        # 3. PDF được đặt mật khẩu -> trả về trạng thái encrypted rõ ràng
        enc_pdf = self.tmp / "locked.pdf"
        pw = PdfWriter()
        pw.add_blank_page(width=200, height=200)
        pw.encrypt("secret123")
        with open(enc_pdf, "wb") as pf:
            pw.write(pf)
        res_enc = extract_text(enc_pdf)
        self.assertEqual(res_enc.status, "encrypted")
        self.assertEqual(res_enc.text, "")

        # 4. PNG OCR fallback
        png_f = self.tmp / "scan_id.png"
        png_f.write_bytes(b"\x89PNG\r\n\x1a\n")
        with patch("agent.file_extractor._ocr_image", return_value="CCCD: 001195018234 SDT: 0912345678"):
            res_img = extract_text(png_f)
        self.assertEqual(res_img.status, "ok")
        self.assertIn("cccd", scan_text(res_img.text)["counts"])


if __name__ == "__main__":
    unittest.main()
