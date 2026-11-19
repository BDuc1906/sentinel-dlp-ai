import unittest

from agent.config import load_config
from agent.risk_engine import RiskEngine


def ev(kind, ts, **kw):
    e = {"kind": kind, "ts": ts, "sensitivity": 0, "pii": {}}
    e.update(kw)
    return e


class TestRiskEngine(unittest.TestCase):
    def setUp(self):
        self.cfg = load_config()
        self.e = RiskEngine(self.cfg)

    def rules(self, events):
        out = []
        for x in events:
            out += [a["rule"] for a in self.e.evaluate(x)
                    if a["score"] >= self.cfg["thresholds"]["alert_min"]]
        return out

    def test_mass_usb(self):
        r = self.rules([ev("usb_write", i, path=f"E:/{i}.txt") for i in range(12)])
        self.assertIn("R03_MASS_USB_COPY", r)

    def test_few_plain_usb_files_ok(self):
        self.assertEqual(self.rules([ev("usb_write", i, path=f"E:/{i}.txt") for i in range(3)]), [])

    def test_trusted_process_ignored(self):
        e = ev("process_access", 0, process={"name": "explorer.exe", "pid": 1},
               files=[f"C:/x/{i}.txt" for i in range(50)])
        self.assertEqual(self.rules([e]), [])

    def test_cooldown(self):
        evs = [ev("usb_write", i, path=f"E:/{i}.txt") for i in range(20)]
        self.assertEqual(self.rules(evs).count("R03_MASS_USB_COPY"), 1)

    def test_archive_not_double_reported(self):
        """Tệp zip chứa PII: chỉ R04, không thêm R01 (cả khi có sự kiện modified sau đó)."""
        evs = [ev("file_created", 0, path="C:/d/a.zip", sensitivity=100, pii={"cccd": 20}),
               ev("file_modified", 1, path="C:/d/a.zip", sensitivity=100, pii={"cccd": 20})]
        r = self.rules(evs)
        self.assertEqual(r, ["R04_ARCHIVE_SENSITIVE"])

    def test_plain_sensitive_file_still_r01(self):
        r = self.rules([ev("file_created", 0, path="C:/d/a.csv", sensitivity=100, pii={"cccd": 20})])
        self.assertEqual(r, ["R01_SENSITIVE_FILE"])

    def test_high_entropy_ransomware(self):
        e = ev("file_created", 0, path="C:/d/encrypted_doc.dat", sensitivity=0, entropy=7.8)
        r = self.rules([e])
        self.assertIn("R10_HIGH_ENTROPY_ENCRYPTED", r)

    def test_ueba_anomaly(self):
        # Đột biến nhiều tệp nhạy cảm liên tiếp
        evs = [ev("file_created", 1800 + i, path=f"C:/d/secret_{i}.docx", sensitivity=80, entropy=7.5) for i in range(20)]
        r = self.rules(evs)
        self.assertIn("R11_UEBA_ANOMALY", r)


if __name__ == "__main__":
    unittest.main()
