"""tests/test_ueba.py: Kiểm thử toàn diện hệ thống Machine Learning UEBA (Isolation Forest).
Kiểm tra Feature Extraction, Model Training, Metadata Schema Versioning và Anomaly Detection.
"""
import json
import math
import tempfile
import time
import unittest
from pathlib import Path

import numpy as np

from agent.ueba import UEBAEngine
from agent.ueba_collector import BehaviorCollector, generate_bootstrap_baseline
from agent.ueba_features import FEATURE_NAMES, FEATURE_VERSION, FeatureExtractor
from agent.ueba_training import UEBATrainer


class TestUEBAModule(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.model_path = str(self.tmp / "test_ueba.joblib")
        self.metadata_path = str(self.tmp / "test_metadata.json")

    def test_feature_extractor_vector_dimensions(self):
        """Kiểm tra kích thước vector đặc trưng và mã hóa thời gian Sin/Cos."""
        extractor = FeatureExtractor(window_seconds=60)
        # 12:00 trưa -> hour_val = 12.0 -> angle = pi -> sin(pi) ~ 0, cos(pi) ~ -1
        # Sử dụng timestamp cụ thể tương ứng với 12:00
        dt_noon = datetime = time.mktime(time.strptime("2026-11-22 12:00:00", "%Y-%m-%d %H:%M:%S"))
        ev = {"ts": dt_noon, "kind": "file_modified", "path": "C:/docs/report.docx", "sensitivity": 50, "entropy": 4.5}
        vec = extractor.extract_vector(dt_noon, cur_ev=ev)

        self.assertEqual(len(vec), len(FEATURE_NAMES))
        self.assertEqual(len(vec), 20)
        # Kiểm tra hour_sin ~ 0 và hour_cos ~ -1
        self.assertAlmostEqual(vec[0], 0.0, places=2)
        self.assertAlmostEqual(vec[1], -1.0, places=2)
        # file_rate_60s
        self.assertEqual(vec[4], 1.0)
        # sensitive_files_60s
        self.assertEqual(vec[11], 1.0)
        # avg_sensitivity
        self.assertEqual(vec[13], 50.0)

    def test_feature_extractor_window_pruning(self):
        """Kiểm tra cơ chế loại bỏ sự kiện cũ khỏi cửa sổ trượt 60 giây."""
        extractor = FeatureExtractor(window_seconds=60)
        t0 = 1000.0
        extractor.push_event({"ts": t0, "kind": "file_created", "path": "C:/a.txt", "sensitivity": 0})
        extractor.push_event({"ts": t0 + 10, "kind": "file_created", "path": "C:/b.txt", "sensitivity": 0})
        extractor.push_event({"ts": t0 + 20, "kind": "file_created", "path": "C:/c.txt", "sensitivity": 0})

        # Tại thời điểm t0 + 30: có 3 sự kiện
        v30 = extractor.extract_vector(t0 + 30)
        self.assertEqual(v30[4], 3.0)

        # Tại thời điểm t0 + 65: sự kiện t0 (cũ hơn 60s) bị loại, còn lại 2 sự kiện (t0+10, t0+20)
        v65 = extractor.extract_vector(t0 + 65)
        self.assertEqual(v65[4], 2.0)

        # Tại thời điểm t0 + 75: cả t0 và t0+10 đều cũ hơn 60s, chỉ còn 1 sự kiện (t0+20)
        v75 = extractor.extract_vector(t0 + 75)
        self.assertEqual(v75[4], 1.0)

    def test_collector_and_bootstrap_baseline(self):
        """Kiểm tra ma trận dữ liệu nền bootstrap và tính hợp lệ toán học."""
        X_boot = generate_bootstrap_baseline(n_samples=200, seed=42)
        self.assertEqual(X_boot.shape, (200, 20))
        # Không có giá trị NaN hoặc Inf
        self.assertFalse(np.isnan(X_boot).any())
        self.assertFalse(np.isinf(X_boot).any())
        # Tần suất file phải dương
        self.assertTrue((X_boot[:, 4] > 0).all())

    def test_trainer_pipeline_and_metadata(self):
        """Kiểm tra quy trình huấn luyện, lưu model và metadata."""
        X_boot = generate_bootstrap_baseline(n_samples=300, seed=2026)
        trainer = UEBATrainer(n_estimators=50, contamination=0.03, random_state=2026)
        ok, msg, meta = trainer.train_model(X_boot, self.model_path, self.metadata_path, training_source="test_run")

        self.assertTrue(ok)
        self.assertTrue(Path(self.model_path).exists())
        self.assertTrue(Path(self.metadata_path).exists())

        # Kiểm tra metadata content
        with open(self.metadata_path, "r", encoding="utf-8") as f:
            saved_meta = json.load(f)
        self.assertEqual(saved_meta["feature_version"], FEATURE_VERSION)
        self.assertEqual(saved_meta["feature_count"], 20)
        self.assertIn("calibration", saved_meta)
        self.assertIn("p50", saved_meta["calibration"])

    def test_ueba_engine_schema_compatibility(self):
        """Kiểm tra cơ chế nạp mô hình và tự động hồi phục khi schema metadata không tương thích."""
        # Tạo metadata giả với version cũ 1.0 và 6 features
        bad_meta = {
            "model_version": "1.0.0",
            "feature_version": "1.0",
            "feature_count": 6,
            "feature_names": ["hour", "is_off", "rate", "sens", "ent", "exts"]
        }
        Path(self.metadata_path).write_text(json.dumps(bad_meta), encoding="utf-8")
        Path(self.model_path).write_text("corrupted_content", encoding="utf-8")

        # Khởi tạo engine với metadata cũ -> Phải tự động phát hiện không tương thích và tái tạo đúng schema 2.0
        engine = UEBAEngine(model_path=self.model_path, metadata_path=self.metadata_path)
        self.assertIsNotNone(engine.model)
        self.assertEqual(engine.metadata.get("feature_version"), FEATURE_VERSION)
        self.assertEqual(engine.metadata.get("feature_count"), 20)

    def test_anomaly_detection_distinction(self):
        """Kiểm tra khả năng phân biệt rõ rệt giữa hành vi làm việc bình thường và hành vi rủi ro."""
        engine = UEBAEngine(model_path=self.model_path, metadata_path=self.metadata_path)

        # 1. Kịch bản bình thường: 1 file word trong giờ hành chính
        t_work = time.mktime(time.strptime("2026-11-22 10:15:00", "%Y-%m-%d %H:%M:%S"))
        normal_ev = {
            "ts": t_work, "kind": "file_modified", "path": "C:/work/baocao.docx",
            "sensitivity": 0, "entropy": 4.1
        }
        score_norm, is_anom_norm, reasons_norm = engine.evaluate_event(normal_ev)
        self.assertFalse(is_anom_norm)
        self.assertLessEqual(score_norm, 45)

        # 2. Kịch bản tấn công: Đêm muộn, quét và đổi tên 30 tệp nhạy cảm liên tiếp, entropy cao
        t_night = time.mktime(time.strptime("2026-11-22 23:45:00", "%Y-%m-%d %H:%M:%S"))
        # Giả lập 25 tệp liên tục trong vòng 30s
        for i in range(25):
            attack_ev = {
                "ts": t_night + i, "kind": "file_moved", "path": f"C:/db/payroll_{i}.xlsx",
                "dest_path": f"C:/db/payroll_{i}.locked", "sensitivity": 85, "entropy": 7.8
            }
            score_att, is_anom_att, reasons_att = engine.evaluate_event(attack_ev)

        self.assertTrue(is_anom_att)
        self.assertGreaterEqual(score_att, 60)
        self.assertTrue(len(reasons_att) > 0)


if __name__ == "__main__":
    unittest.main()
