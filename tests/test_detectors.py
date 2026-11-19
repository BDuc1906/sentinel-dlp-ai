import unittest

from agent.detectors import luhn_ok, scan_text
from eval.synth import gen_card, gen_cccd, rng


class TestDetectors(unittest.TestCase):
    def test_luhn(self):
        self.assertTrue(luhn_ok("4111111111111111"))
        self.assertFalse(luhn_ok("4111111111111112"))

    def test_card(self):
        c = scan_text("Thẻ: 4111 1111 1111 1111")["counts"]
        self.assertEqual(c, {"card": 1})

    def test_cccd_valid_and_invalid(self):
        r = rng(1)
        self.assertEqual(scan_text(f"CCCD {gen_cccd(r)}")["counts"], {"cccd": 1})
        self.assertNotIn("cccd", scan_text("Mã lô 999123456789")["counts"])   # mã tỉnh sai
        self.assertNotIn("cccd", scan_text("Mã 001703456789")["counts"])      # chữ số thứ 4 = 7

    def test_phone_formats(self):
        for s in ("0912345678", "0912 345 678", "+84912345678", "0912.345.678"):
            self.assertEqual(scan_text(f"SĐT {s}")["counts"], {"phone": 1}, s)
        self.assertEqual(scan_text("Hotline 1900 1234")["counts"], {})

    def test_context_numbers(self):
        self.assertEqual(scan_text("CMND: 123456789")["counts"], {"cmnd": 1})
        self.assertEqual(scan_text("Mã số thuế: 0123456789")["counts"], {"mst": 1})
        self.assertEqual(scan_text("Số tài khoản: 0123456789012")["counts"], {"bank": 1})
        self.assertEqual(scan_text("Số lô 123456789")["counts"], {})

    def test_email_and_secret(self):
        self.assertEqual(scan_text("a.b@gmail.com")["counts"], {"email": 1})
        self.assertEqual(scan_text("password = Abc12345!")["counts"], {"secret": 1})

    def test_masking_no_raw_value(self):
        r = scan_text("Thẻ 4111111111111111")
        self.assertNotIn("4111111111111111", str(r))

    def test_no_double_count(self):
        c = scan_text("Số tài khoản: 0912345678")["counts"]
        self.assertEqual(c, {"bank": 1})

    def test_api_keys(self):
        r = scan_text("OpenAI: sk-proj-1234567890123456789012345678901234567890")
        self.assertEqual(r["counts"], {"api_key": 1})
        self.assertNotIn("1234567890123456789012345678901234567890", str(r))

        r_gh = scan_text("GitHub Token: ghp_123456789012345678901234567890123456")
        self.assertEqual(r_gh["counts"], {"api_key": 1})

        r_aws = scan_text("AWS Key: AKIAIOSFODNN7EXAMPLE")
        self.assertEqual(r_aws["counts"], {"api_key": 1})

    def test_db_uri(self):
        uri = "postgres://dbadmin:SuperSecretPass123@10.0.0.1:5432/core_db"
        r = scan_text(f"Connection string: {uri}")
        self.assertEqual(r["counts"], {"db_uri": 1})
        self.assertNotIn("SuperSecretPass123", str(r))
        self.assertIn("dbadmin:***@10.0.0.1:5432/core_db", r["samples"]["db_uri"][0])

    def test_payroll(self):
        txt = "Bảng thanh toán tiền lương nhân viên: Lương cơ bản, BHXH, Thuế TNCN và Thực nhận."
        r = scan_text(txt)
        self.assertEqual(r["counts"], {"payroll": 1})


if __name__ == "__main__":
    unittest.main()
