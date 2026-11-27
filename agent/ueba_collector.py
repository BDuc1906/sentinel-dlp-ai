"""agent.ueba_collector: Thu thập và tổng hợp dữ liệu hành vi thực tế để xây dựng Baseline.
Chỉ trích xuất các đặc trưng số học thống kê (Zero Raw PII Storage).
"""
import datetime
import math
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np

from .ueba_features import FEATURE_NAMES, FeatureExtractor


class BehaviorCollector:
    """Bộ thu thập dữ liệu hành vi bình thường của người dùng từ cơ sở dữ liệu SQLite hoặc luồng sự kiện."""

    def __init__(self, window_seconds: int = 60):
        self.window_sec = window_seconds

    def events_to_feature_matrix(self, events: List[Dict[str, Any]], step_seconds: int = 30) -> np.ndarray:
        """Chuyển đổi danh sách các sự kiện thô từ cảm biến thành ma trận đặc trưng số học.
        
        Args:
            events: Danh sách dict sự kiện (phải có ts, kind, path, sensitivity, entropy).
            step_seconds: Bước nhảy thời gian giữa các mẫu đặc trưng (mặc định 30 giây để tạo chuỗi dữ liệu liên tục).
        
        Returns:
            np.ndarray có kích thước (N, 20) với 20 đặc trưng số học.
        """
        if not events:
            return np.empty((0, len(FEATURE_NAMES)), dtype=float)

        sorted_events = sorted(events, key=lambda e: float(e.get("ts", 0)))
        t_start = float(sorted_events[0].get("ts", 0))
        t_end = float(sorted_events[-1].get("ts", 0))

        extractor = FeatureExtractor(window_seconds=self.window_sec)
        samples = []

        cur_idx = 0
        n_events = len(sorted_events)

        # Trượt từ thời điểm bắt đầu đến kết thúc theo bước step_seconds
        t_current = t_start
        while t_current <= t_end:
            # Đẩy tất cả sự kiện diễn ra đến thời điểm t_current vào extractor
            while cur_idx < n_events and float(sorted_events[cur_idx].get("ts", 0)) <= t_current:
                extractor.push_event(sorted_events[cur_idx])
                cur_idx += 1

            vec = extractor.extract_vector(t_current)
            # Chỉ ghi nhận các mẫu có ít nhất 1 thao tác tệp trong cửa sổ để tránh lạm phát mẫu rỗng
            if vec[4] > 0:  # file_rate_60s > 0
                samples.append(vec)

            t_current += step_seconds

        if not samples:
            return np.empty((0, len(FEATURE_NAMES)), dtype=float)

        return np.array(samples, dtype=float)

    def export_csv(self, matrix: np.ndarray, output_path: str) -> None:
        """Lưu trữ ma trận đặc trưng vào tệp CSV phục vụ kiểm toán và huấn luyện."""
        out_p = Path(output_path)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        header = ",".join(FEATURE_NAMES)
        np.savetxt(str(out_p), matrix, delimiter=",", header=header, comments="", fmt="%.6f")


def generate_bootstrap_baseline(n_samples: int = 1200, seed: int = 2026) -> np.ndarray:
    """Sinh tập dữ liệu nền bootstrap đại diện cho hành vi bình thường của nhân viên văn phòng.
    Được sử dụng làm baseline khởi tạo ban đầu khi hệ thống mới cài đặt chưa đủ lịch sử thực tế.
    """
    rng = np.random.default_rng(seed)
    
    # 1. Nhóm Thời gian: Giờ hành chính 08:00 - 17:30 (85%), Ngoài giờ nhẹ 18:00 - 20:30 (12%), Đêm muộn (3%)
    hours = []
    is_off = []
    is_weekend = []
    
    for _ in range(n_samples):
        r = rng.random()
        is_wk = 1.0 if rng.random() < 0.10 else 0.0  # 10% làm việc cuối tuần
        if is_wk:
            h = rng.uniform(9.0, 16.0)
            off = 1.0
        elif r < 0.85:
            h = rng.uniform(8.0, 17.5)
            off = 0.0
        elif r < 0.97:
            h = rng.uniform(17.5, 20.5)
            off = 1.0
        else:
            h = rng.choice([rng.uniform(6.0, 8.0), rng.uniform(20.5, 22.5)])
            off = 1.0
        hours.append(h)
        is_off.append(off)
        is_weekend.append(is_wk)

    hours = np.array(hours)
    angles = 2.0 * math.pi * (hours / 24.0)
    hour_sin = np.sin(angles)
    hour_cos = np.cos(angles)
    is_off = np.array(is_off)
    is_weekend = np.array(is_weekend)

    # 2. Nhóm thao tác tệp bình thường:
    # file_rate: 1 - 8 tệp/phút (trung bình 3.0)
    file_rate = rng.poisson(lam=2.8, size=n_samples).clip(1, 10).astype(float)
    unique_files = np.maximum(1.0, file_rate * rng.uniform(0.7, 1.0, size=n_samples)).astype(float)

    create_cnt = (file_rate * rng.uniform(0.1, 0.4, size=n_samples)).round()
    modify_cnt = (file_rate - create_cnt).clip(0, None)
    delete_cnt = rng.choice([0.0, 1.0], p=[0.92, 0.08], size=n_samples)
    rename_cnt = rng.choice([0.0, 1.0], p=[0.95, 0.05], size=n_samples)
    unique_exts = rng.choice([1.0, 2.0, 3.0], p=[0.70, 0.25, 0.05], size=n_samples)

    # 3. Dữ liệu nhạy cảm bình thường:
    # Đa phần không nhạy cảm, thỉnh thoảng mở 1 tài liệu có PII (tỷ lệ 10-15%)
    sens_files = rng.binomial(n=1, p=0.12, size=n_samples).astype(float)
    sens_ratio = sens_files / file_rate
    avg_sens = np.where(sens_files > 0, rng.uniform(25.0, 60.0, size=n_samples), 0.0)
    max_sens = avg_sens.copy()

    # Entropy tệp văn bản / mã nguồn bình thường: 3.2 - 5.5
    avg_entropy = rng.normal(loc=4.2, scale=0.45, size=n_samples).clip(2.5, 6.2)
    high_ent_cnt = np.zeros(n_samples, dtype=float)  # Rất hiếm khi có file entropy >= 7.0 bình thường

    # 4. USB ngoại vi bình thường: Hầu hết là 0
    usb_inserted = rng.choice([0.0, 1.0], p=[0.96, 0.04], size=n_samples)
    usb_writes = np.where(usb_inserted > 0, rng.poisson(lam=1.5, size=n_samples).clip(0, 4), 0.0).astype(float)
    usb_sens = np.zeros(n_samples, dtype=float)

    matrix = np.column_stack([
        hour_sin, hour_cos, is_weekend, is_off,
        file_rate, unique_files, create_cnt, modify_cnt, delete_cnt, rename_cnt, unique_exts,
        sens_files, sens_ratio, avg_sens, max_sens, avg_entropy, high_ent_cnt,
        usb_inserted, usb_writes, usb_sens
    ])

    return matrix
