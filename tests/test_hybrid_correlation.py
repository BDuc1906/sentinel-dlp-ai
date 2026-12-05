"""Kiểm thử Giai đoạn 5: Động cơ phát hiện 3 tầng, Tương quan chuỗi sự kiện, Phân cấp 4 mức & Hybrid Benchmark."""
import unittest

from agent.config import load_config
from agent.correlator import SequenceCorrelator
from agent.risk_engine import RiskEngine, severity
from eval.benchmark_hybrid import evaluate_method, get_benchmark_dataset


class TestHybridCorrelationEngine(unittest.TestCase):
    def setUp(self):
        self.cfg = load_config()
        self.engine = RiskEngine(self.cfg)

    def test_four_level_severity_scale(self):
        th = self.cfg["thresholds"]
        self.assertEqual(severity(25, th), "low")
        self.assertEqual(severity(45, th), "medium")
        self.assertEqual(severity(72, th), "high")
        self.assertEqual(severity(90, th), "critical")

    def test_sequence_correlator_detects_low_and_slow_usb_chain(self):
        t0 = 1700000000.0
        # Truy cập 3 tệp nhạy cảm mức trung bình -> sau đó ghi USB (dưới ngưỡng R02=40 và R03=10 files)
        for i in range(3):
            self.engine.evaluate({
                "kind": "file_modified", "ts": t0 + i * 2,
                "path": f"C:/docs/hr_{i}.csv", "sensitivity": 22, "entropy": 4.2, "pii": {"phone": 2}
            })

        alerts = self.engine.evaluate({
            "kind": "usb_write", "ts": t0 + 15,
            "path": "E:/hr_copy.csv", "sensitivity": 22, "entropy": 4.3, "pii": {"phone": 2}
        })
        self.assertTrue(len(alerts) >= 1)
        a = alerts[0]
        self.assertEqual(a["rule"], "HYBRID_BEHAVIOR_CHAIN")
        self.assertIn("reasons", a["details"])
        self.assertIn("confidence", a["details"])
        self.assertIn("tier_breakdown", a["details"])
        self.assertTrue(len(a["details"]["evidence_events"]) >= 2)
        self.assertIn("C01_SENSITIVE_STAGING_TO_USB", a["details"]["tier_breakdown"]["correlated_chains"])

    def test_ransomware_multi_stage_correlation(self):
        corr = SequenceCorrelator(window_sec=300)
        t0 = 1700000000.0
        for i in range(3):
            corr.observe({"kind": "file_modified", "ts": t0 + i, "path": f"C:/d/f{i}.bin", "entropy": 7.45})
        for i in range(3):
            corr.observe({"kind": "file_moved", "ts": t0 + 5 + i, "path": f"C:/d/d{i}.docx", "dest_path": f"C:/d/d{i}.xyz", "entropy": 4.0})
        res = corr.observe({"kind": "file_moved", "ts": t0 + 9, "path": "C:/d/d3.docx", "dest_path": "C:/d/d3.xyz", "entropy": 7.5})
        self.assertIn("C03_RANSOMWARE_ENCRYPT_RENAME", res["chains_detected"])
        self.assertGreater(res["chain_bonus"], 0)

    def test_hybrid_outperforms_rule_only_and_ml_only_on_benchmark(self):
        ds = get_benchmark_dataset()
        r_only = evaluate_method(ds, "rule_only")
        ml_only = evaluate_method(ds, "ml_only")
        hybrid = evaluate_method(ds, "hybrid")

        # Hybrid phải đạt Recall cao hơn Rule-Only (bắt được chuỗi tinh vi M16-M18)
        self.assertGreater(hybrid["recall"], r_only["recall"])
        # Hybrid phải có Precision/F1 cao hơn hoặc bằng cả Rule-Only và ML-Only, và FPR <= ML-Only
        self.assertGreaterEqual(hybrid["f1"], r_only["f1"])
        self.assertGreaterEqual(hybrid["f1"], ml_only["f1"])
        self.assertLessEqual(hybrid["fpr"], ml_only["fpr"])

    def test_unseen_holdout_generalization(self):
        from eval.benchmark_hybrid import get_unseen_holdout_dataset
        u_ds = get_unseen_holdout_dataset()
        u_rule = evaluate_method(u_ds, "rule_only")
        u_hyb = evaluate_method(u_ds, "hybrid")
        self.assertGreaterEqual(u_hyb["recall"], 0.99)
        self.assertEqual(u_hyb["fpr"], 0.0)
        self.assertGreater(u_hyb["recall"], u_rule["recall"])


if __name__ == "__main__":
    unittest.main()
