"""agent.ueba_training: Quy trình huấn luyện, kiểm định và hiệu chuẩn mô hình UEBA Isolation Forest.
Tạo Model Artifact kèm Metadata Schema phiên bản và tham số hiệu chuẩn phân phối.
"""
import datetime
import json
import logging
import os
import time
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest

from .ueba_collector import BehaviorCollector, generate_bootstrap_baseline
from .ueba_features import FEATURE_NAMES, FEATURE_VERSION

log = logging.getLogger("dlp.ueba.training")


class UEBATrainer:
    """Động cơ huấn luyện mô hình Isolation Forest từ Baseline hành vi người dùng."""

    def __init__(
        self,
        n_estimators: int = 150,
        contamination: float = 0.03,
        random_state: int = 2026,
        n_jobs: int = -1,
    ):
        self.n_estimators = n_estimators
        self.contamination = contamination
        self.random_state = random_state
        self.n_jobs = n_jobs

    def train_model(
        self,
        X: np.ndarray,
        model_path: str,
        metadata_path: Optional[str] = None,
        training_source: str = "bootstrap_baseline",
    ) -> Tuple[bool, str, Dict[str, Any]]:
        """Huấn luyện mô hình Isolation Forest từ ma trận đặc trưng X và lưu trữ kèm metadata.
        
        Args:
            X: Ma trận đặc trưng 2D có số cột khớp với len(FEATURE_NAMES).
            model_path: Đường dẫn tệp đích (.joblib) lưu mô hình.
            metadata_path: Đường dẫn tệp đích (.json) lưu metadata schema.
            training_source: Nguồn dữ liệu ('personalized_events' hoặc 'bootstrap_baseline').
            
        Returns:
            (success, message, metadata_dict)
        """
        # 1. Kiểm tra tính hợp lệ của dữ liệu đầu vào
        if X is None or len(X) < 50:
            return False, f"Tập dữ liệu quá nhỏ ({len(X) if X is not None else 0} mẫu), cần tối thiểu 50 mẫu", {}

        if X.shape[1] != len(FEATURE_NAMES):
            return False, f"Số chiều đặc trưng ({X.shape[1]}) không khớp với schema ({len(FEATURE_NAMES)})", {}

        if np.isnan(X).any() or np.isinf(X).any():
            return False, "Dữ liệu đặc trưng chứa giá trị NaN hoặc Inf bất hợp lệ", {}

        # 2. Phân chia tập huấn luyện (80%) và tập kiểm định hiệu chuẩn (20%)
        n_samples = len(X)
        rng = np.random.default_rng(self.random_state)
        indices = rng.permutation(n_samples)
        split_idx = int(0.8 * n_samples)
        train_idx, val_idx = indices[:split_idx], indices[split_idx:]

        X_train = X[train_idx]
        X_val = X[val_idx]

        log.info("Bắt đầu huấn luyện Isolation Forest với %d mẫu train, %d mẫu validation...", len(X_train), len(X_val))

        # 3. Khởi tạo và huấn luyện Isolation Forest
        model = IsolationForest(
            n_estimators=self.n_estimators,
            contamination=self.contamination,
            max_samples="auto",
            random_state=self.random_state,
            n_jobs=self.n_jobs,
        )
        model.fit(X_train)

        # 4. Hiệu chuẩn phân phối điểm bất thường (Calibration) trên tập validation
        val_scores = model.decision_function(X_val)
        calib_stats = {
            "p01": float(np.percentile(val_scores, 1)),
            "p05": float(np.percentile(val_scores, 5)),
            "p50": float(np.percentile(val_scores, 50)),
            "min": float(np.min(val_scores)),
            "max": float(np.max(val_scores)),
            "mean": float(np.mean(val_scores)),
            "std": float(np.std(val_scores)),
        }

        # 5. Sanity Check (Kiểm tra an toàn: Mô hình bắt buộc phải phát hiện mẫu tấn công cực đoan)
        extreme_anomaly = np.zeros((1, len(FEATURE_NAMES)), dtype=float)
        # Giờ đêm, cuối tuần, tốc độ 80 tệp/60s, 30 tệp nhạy cảm, entropy 7.8, ghi USB
        extreme_anomaly[0, 3] = 1.0   # is_off_hours
        extreme_anomaly[0, 4] = 80.0  # file_rate_60s
        extreme_anomaly[0, 5] = 75.0  # unique_files_60s
        extreme_anomaly[0, 9] = 50.0  # file_rename_count (Ransomware)
        extreme_anomaly[0, 11] = 30.0 # sensitive_files_60s
        extreme_anomaly[0, 15] = 7.8  # avg_entropy
        extreme_anomaly[0, 16] = 25.0 # high_entropy_count
        extreme_anomaly[0, 17] = 1.0  # usb_inserted
        extreme_anomaly[0, 18] = 40.0 # usb_write_count
        extreme_anomaly[0, 19] = 20.0 # usb_sensitive_count

        test_pred = model.predict(extreme_anomaly)[0]
        test_score = float(model.decision_function(extreme_anomaly)[0])

        if test_pred != -1 and test_score > calib_stats["p05"]:
            return False, f"Kiểm tra an toàn thất bại: Mô hình không nhận diện được mẫu dị biệt cực đoan (Score: {test_score})", {}

        # 6. Lưu trữ Model Artifact (.joblib)
        m_path = Path(model_path)
        m_path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(model, str(m_path))

        # 7. Lưu trữ Model Metadata (.json)
        if not metadata_path:
            metadata_path = str(m_path.with_name("model_metadata.json"))
        meta_p = Path(metadata_path)
        meta_p.parent.mkdir(parents=True, exist_ok=True)

        meta_dict = {
            "model_version": "2.0.0",
            "algorithm": "IsolationForest",
            "feature_version": FEATURE_VERSION,
            "feature_names": FEATURE_NAMES,
            "feature_count": len(FEATURE_NAMES),
            "training_samples": int(len(X_train)),
            "validation_samples": int(len(X_val)),
            "contamination": float(self.contamination),
            "n_estimators": int(self.n_estimators),
            "calibration": calib_stats,
            "training_source": training_source,
            "created_at": time.time(),
            "created_at_iso": datetime.datetime.now().isoformat(),
        }

        meta_p.write_text(json.dumps(meta_dict, indent=2, ensure_ascii=False), encoding="utf-8")
        msg = (f"Huấn luyện thành công Isolation Forest từ {len(X)} mẫu ({training_source}). "
               f"Model: {m_path.name}, Metadata: {meta_p.name}")
        log.info(msg)
        return True, msg, meta_dict


def train_from_sqlite(db_path: str, model_path: str, metadata_path: str = None) -> Tuple[bool, str, Dict[str, Any]]:
    """Trích xuất sự kiện từ SQLite DB thật và huấn luyện mô hình UEBA.
    Nếu cơ sở dữ liệu chưa đủ 50 mẫu, tự động kích hoạt Bootstrap Baseline có ghi log cảnh báo rõ ràng.
    """
    from agent.db import Database
    db = Database(db_path)
    events = db.list_events(limit=10000)

    collector = BehaviorCollector(window_seconds=60)
    X = collector.events_to_feature_matrix(events, step_seconds=30) if events else np.empty((0, len(FEATURE_NAMES)))

    trainer = UEBATrainer()
    if len(X) >= 50:
        return trainer.train_model(X, model_path, metadata_path, training_source="personalized_events")
    else:
        log.warning("Số sự kiện thực tế trong DB chưa đủ (%d mẫu < 50). Sử dụng Bootstrap Baseline (1200 mẫu chuẩn phòng ngừa)...", len(X))
        X_boot = generate_bootstrap_baseline(n_samples=1200)
        return trainer.train_model(X_boot, model_path, metadata_path, training_source="bootstrap_baseline")
