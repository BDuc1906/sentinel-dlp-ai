"""Module UEBA (User and Entity Behavior Analytics):
Phát hiện hành vi bất thường của người dùng bằng mô hình Machine Learning Unsupervised (Isolation Forest).

Quy trình hoàn chỉnh:
Thu thập dữ liệu -> Trích xuất đặc trưng (20 features) -> Xây dựng Baseline cục bộ ->
Huấn luyện Isolation Forest -> Hiệu chuẩn phân phối điểm (Calibration) -> Kiểm định an toàn.
"""
import datetime
import json
import logging
import math
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import joblib
import numpy as np

from .ueba_collector import BehaviorCollector, generate_bootstrap_baseline
from .ueba_features import FEATURE_NAMES, FEATURE_VERSION, FeatureExtractor
from .ueba_training import UEBATrainer

log = logging.getLogger("dlp.ueba")


class UEBAEngine:
    """Động cơ phát hiện bất thường hành vi người dùng (UEBA Anomaly Engine)."""

    def __init__(self, model_path: Optional[str] = None, metadata_path: Optional[str] = None, window_seconds: int = 60):
        self.window_sec = window_seconds
        self.extractor = FeatureExtractor(window_seconds=window_seconds)

        self.model_path = Path(model_path) if model_path else Path("data/ueba_model.joblib")
        self.metadata_path = Path(metadata_path) if metadata_path else self.model_path.with_name("model_metadata.json")

        self.model = None
        self.metadata = {}
        self.calibration = {}
        self._init_model()

    def _init_model(self) -> None:
        """Nạp mô hình đã lưu kèm kiểm tra tính tương thích của Schema đặc trưng (Version Guard)."""
        if self.model_path.exists() and self.metadata_path.exists():
            try:
                meta = json.loads(self.metadata_path.read_text(encoding="utf-8"))
                saved_ver = meta.get("feature_version")
                saved_count = meta.get("feature_count", 0)

                # Kiểm tra tương thích chặt chẽ
                if saved_ver == FEATURE_VERSION and saved_count == len(FEATURE_NAMES):
                    self.model = joblib.load(str(self.model_path))
                    self.metadata = meta
                    self.calibration = meta.get("calibration", {})
                    log.info("Nạp thành công mô hình UEBA (Version: %s, Schema: %d đặc trưng, Nguồn: %s)",
                             meta.get("model_version"), saved_count, meta.get("training_source"))
                    return
                else:
                    log.warning(
                        "Phát hiện Schema đặc trưng không tương thích (Model: %s - %d đặc trưng, Code hiện tại: %s - %d đặc trưng). Tự động huấn luyện lại...",
                        saved_ver, saved_count, FEATURE_VERSION, len(FEATURE_NAMES)
                    )
            except Exception as e:
                log.warning("Lỗi nạp mô hình UEBA cũ (%s). Tự động tái tạo baseline...", e)

        # Nếu chưa có model hoặc model cũ không tương thích, khởi tạo bootstrap baseline
        log.info("Khởi tạo và huấn luyện mô hình UEBA mới từ Bootstrap Baseline...")
        X_boot = generate_bootstrap_baseline(n_samples=1200)
        trainer = UEBATrainer(n_estimators=150, contamination=0.03, random_state=2026)
        ok, msg, meta = trainer.train_model(
            X_boot,
            model_path=str(self.model_path),
            metadata_path=str(self.metadata_path),
            training_source="bootstrap_baseline",
        )
        if ok:
            self.model = joblib.load(str(self.model_path))
            self.metadata = meta
            self.calibration = meta.get("calibration", {})
        else:
            raise RuntimeError(f"Không thể khởi tạo mô hình UEBA: {msg}")

    def evaluate_event(self, ev: Dict[str, Any]) -> Tuple[int, bool, List[str]]:
        """Đánh giá mức độ bất thường của sự kiện dựa trên mô hình phân bố hành vi đã học.
        
        Returns:
            (score: 0-100, is_anomalous: bool, factors: list[str])
        """
        ts = float(ev.get("ts", datetime.datetime.now().timestamp()))
        x = self.extractor.extract_vector(ts, cur_ev=ev)

        # 1. Dự báo raw decision score từ Isolation Forest
        # decision_function: giá trị càng âm thì càng bất thường so với phân bố nền
        raw_score = float(self.model.decision_function([x])[0])

        # 2. Hiệu chuẩn điểm bất thường theo phân vị thực tế của tập Baseline (Empirical Calibration)
        p50 = self.calibration.get("p50", 0.12)
        p05 = self.calibration.get("p05", 0.02)
        p01 = self.calibration.get("p01", -0.05)
        p_min = self.calibration.get("min", -0.20)
        p_max = self.calibration.get("max", 0.25)

        if raw_score >= p50:
            # Rất bình thường: Điểm rủi ro từ 0 đến 25
            span = max(0.01, p_max - p50)
            norm_score = int(25.0 * max(0.0, (p_max - raw_score) / span))
        elif raw_score >= p05:
            # Biến động nhẹ: Điểm rủi ro từ 25 đến 55
            span = max(0.01, p50 - p05)
            norm_score = int(25.0 + 30.0 * ((p50 - raw_score) / span))
        elif raw_score >= p01:
            # Bất thường rõ rệt (dưới 5% baseline): Điểm rủi ro từ 55 đến 80
            span = max(0.01, p05 - p01)
            norm_score = int(55.0 + 25.0 * ((p05 - raw_score) / span))
        else:
            # Bất thường cực đoan (dưới 1% baseline): Điểm rủi ro từ 80 đến 100
            span = max(0.01, p01 - p_min)
            norm_score = int(80.0 + 20.0 * min(1.0, (p01 - raw_score) / span))

        norm_score = int(np.clip(norm_score, 0, 100))
        is_anomalous = norm_score >= 60

        # 3. Guardrail bảo vệ tránh báo động giả:
        # UEBA là mô hình học chuỗi hành vi và biến động tần suất (Velocity & Pattern).
        # Thao tác đơn lẻ trên 1-2 tệp thông thường (không phải USB, không có entropy mã hóa)
        # do Rule Engine (R01, R04) phụ trách, không cấu thành bất thường chuỗi hành vi.
        file_rate = x[4]
        unique_exts = x[10]
        sens_count = x[11]
        avg_ent = x[15]
        high_ent = x[16]
        usb_writes = x[18]

        if file_rate <= 2 and usb_writes == 0 and high_ent == 0:
            norm_score = min(norm_score, 45)
            is_anomalous = False
        elif sens_count == 0 and file_rate <= 3 and avg_ent < 6.8 and unique_exts <= 2 and usb_writes == 0:
            norm_score = min(norm_score, 35)
            is_anomalous = False

        # Tăng cường nhận diện khi phát hiện mẫu đe dọa chuỗi nghiêm trọng (Expert Anomaly Amplification)
        if high_ent >= 5 and avg_ent >= 7.2:
            norm_score = max(norm_score, 75)
            is_anomalous = True
        elif usb_writes >= 5 and sens_count >= 3:
            norm_score = max(norm_score, 80)
            is_anomalous = True

        # 4. Trích xuất các yếu tố giải thích rủi ro có thể kiểm chứng
        factors = FeatureExtractor.explain_features(x)

        return norm_score, is_anomalous, factors

    def fit_from_events(self, events: List[Dict[str, Any]]) -> Tuple[bool, str]:
        """Huấn luyện lại mô hình từ dữ liệu hành vi thực tế của người dùng đã ghi nhận trong SQLite."""
        collector = BehaviorCollector(window_seconds=self.window_sec)
        X = collector.events_to_feature_matrix(events, step_seconds=30)
        if len(X) < 50:
            return False, f"Cần tối thiểu 50 mẫu cửa sổ hành vi thực tế (hiện có {len(X)} mẫu) để học baseline cá nhân"

        trainer = UEBATrainer()
        ok, msg, meta = trainer.train_model(
            X,
            model_path=str(self.model_path),
            metadata_path=str(self.metadata_path),
            training_source="personalized_events"
        )
        if ok:
            self.model = joblib.load(str(self.model_path))
            self.metadata = meta
            self.calibration = meta.get("calibration", {})
            return True, msg
        return False, msg


_global_ueba_engine: Optional[UEBAEngine] = None


def get_ueba_engine(reload: bool = False, model_path: Optional[str] = None) -> UEBAEngine:
    """Singleton getter cho UEBAEngine."""
    global _global_ueba_engine
    if _global_ueba_engine is None or reload:
        _global_ueba_engine = UEBAEngine(model_path=model_path)
    return _global_ueba_engine

