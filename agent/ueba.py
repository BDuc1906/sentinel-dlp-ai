"""Module UEBA (User and Entity Behavior Analytics):
Phát hiện hành vi bất thường của người dùng bằng mô hình Machine Learning Unsupervised (Isolation Forest).

Kết hợp:
- Bối cảnh thời gian (Giờ làm việc, ngoài giờ, cuối tuần).
- Tần suất thao tác tệp trong cửa sổ trượt (File velocity).
- Tỷ lệ truy cập dữ liệu nhạy cảm (Sensitive touch rate).
- Độ hỗn loạn dữ liệu (Entropy) và độ đa dạng định dạng tệp (Unique extensions).
"""
import datetime
import math
import os
from collections import deque
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest

FEATURE_NAMES = [
    "hour",              # Giờ trong ngày (0.0 - 23.99)
    "is_off_hours",       # 1 nếu ngoài giờ (trước 7h, sau 19h hoặc cuối tuần), 0 nếu giờ hành chính
    "file_rate_60s",     # Số thao tác tệp trong 60 giây gần nhất
    "sens_rate_60s",     # Số tệp nhạy cảm (sens > 0) trong 60 giây gần nhất
    "avg_entropy",       # Độ hỗn loạn trung bình của các tệp (0.0 - 8.0)
    "unique_exts",       # Số loại đuôi tệp khác nhau bị tác động
]


def _generate_normal_baseline(n_samples=600, seed=2026):
    """Sinh dữ liệu nền đại diện cho hành vi làm việc bình thường của nhân viên văn phòng."""
    rng = np.random.default_rng(seed)
    
    # Giờ làm việc: 8h - 18h (80% xác suất), 18h - 21h (15%), ngoài giờ rất hiếm (5%)
    hours = []
    is_off = []
    for _ in range(n_samples):
        r = rng.random()
        if r < 0.85:
            h = rng.uniform(8.0, 17.5)
            off = 0
        elif r < 0.95:
            h = rng.uniform(17.5, 20.0)
            off = 1
        else:
            h = rng.choice([rng.uniform(6.0, 8.0), rng.uniform(20.0, 22.0)])
            off = 1
        hours.append(h)
        is_off.append(off)
        
    hours = np.array(hours)
    is_off = np.array(is_off)
    
    # Tần suất file bình thường: 1 - 6 file/phút
    file_rate = rng.poisson(lam=2.5, size=n_samples).clip(1, 10)
    
    # Tần suất tệp nhạy cảm bình thường: 0 hoặc 1 file
    sens_rate = rng.binomial(n=1, p=0.15, size=n_samples)
    
    # Entropy bình thường của file văn bản / tài liệu: 3.2 - 5.2
    avg_entropy = rng.normal(loc=4.2, scale=0.5, size=n_samples).clip(2.5, 6.0)
    
    # Số đuôi tệp: 1 - 2 đuôi (docx, xlsx, txt)
    unique_exts = rng.choice([1, 2, 3], p=[0.7, 0.25, 0.05], size=n_samples)
    
    X = np.column_stack([hours, is_off, file_rate, sens_rate, avg_entropy, unique_exts])
    return X


class UEBAEngine:
    def __init__(self, model_path=None):
        self.window_sec = 60
        self.events_window = deque()  # (ts, path, ext, sens, entropy)
        self.model_path = Path(model_path) if model_path else None
        self.model = None
        self._init_model()

    def _init_model(self):
        if self.model_path and self.model_path.exists():
            try:
                self.model = joblib.load(self.model_path)
                return
            except Exception:
                pass
                
        # Khởi tạo và huấn luyện mô hình nền với Isolation Forest
        X_train = _generate_normal_baseline()
        self.model = IsolationForest(
            n_estimators=100,
            contamination=0.03,  # Kỳ vọng tỷ lệ bất thường thấp trong dữ liệu nền
            random_state=2026,
            n_jobs=-1,
        )
        self.model.fit(X_train)
        
        if self.model_path:
            self.model_path.parent.mkdir(parents=True, exist_ok=True)
            try:
                joblib.dump(self.model, self.model_path)
            except Exception:
                pass

    def fit_from_events(self, events: list):
        """Huấn luyện mô hình Isolation Forest từ dữ liệu sự kiện người dùng thực tế (Local Baseline)."""
        if len(events) < 50:
            return False, f"Cần tối thiểu 50 sự kiện thực tế (hiện có {len(events)}) để xây dựng baseline cá nhân hóa"

        sorted_events = sorted(events, key=lambda e: e.get("ts", 0))
        temp_window = deque()
        X = []
        for ev in sorted_events:
            ts = ev.get("ts", 0)
            while temp_window and ts - temp_window[0][0] > self.window_sec:
                temp_window.popleft()
            ext = os.path.splitext(ev.get("path") or "")[1].lower()
            sens = ev.get("sensitivity", 0)
            ent = ev.get("entropy", 4.0)
            temp_window.append((ts, ev.get("path"), ext, sens, ent))

            file_rate = len(temp_window)
            sens_rate = sum(1 for e in temp_window if e[3] > 0)
            avg_ent = sum(e[4] for e in temp_window) / file_rate if file_rate else 4.0
            unique_exts = len({e[2] for e in temp_window if e[2]})

            dt = datetime.datetime.fromtimestamp(ts)
            hour = dt.hour + dt.minute / 60.0
            is_weekend = 1 if dt.weekday() >= 5 else 0
            is_off_hours = 1 if (dt.hour < 7 or dt.hour >= 19 or is_weekend) else 0

            X.append([hour, is_off_hours, file_rate, sens_rate, avg_ent, unique_exts])

        X_train = np.array(X, dtype=float)
        self.model = IsolationForest(
            n_estimators=100,
            contamination=0.03,
            random_state=2026,
            n_jobs=-1
        )
        self.model.fit(X_train)
        if self.model_path:
            self.model_path.parent.mkdir(parents=True, exist_ok=True)
            joblib.dump(self.model, self.model_path)
        return True, f"Đã huấn luyện baseline cá nhân thành công từ {len(X)} sự kiện thực tế"

    def _extract_features(self, ts, cur_ev):
        """Trích xuất vector đặc trưng tại thời điểm ts."""
        dt = datetime.datetime.fromtimestamp(ts)
        hour = dt.hour + dt.minute / 60.0
        is_weekend = 1 if dt.weekday() >= 5 else 0
        is_off_hours = 1 if (dt.hour < 7 or dt.hour >= 19 or is_weekend) else 0

        # Làm sạch các sự kiện cũ quá 60s
        while self.events_window and ts - self.events_window[0][0] > self.window_sec:
            self.events_window.popleft()

        # Thêm sự kiện hiện tại vào cửa sổ
        ext = os.path.splitext(cur_ev.get("path") or "")[1].lower()
        sens = cur_ev.get("sensitivity", 0)
        ent = cur_ev.get("entropy", 4.0)
        self.events_window.append((ts, cur_ev.get("path"), ext, sens, ent))

        file_rate = len(self.events_window)
        sens_rate = sum(1 for e in self.events_window if e[3] > 0)
        avg_ent = sum(e[4] for e in self.events_window) / file_rate if file_rate else 4.0
        unique_exts = len({e[2] for e in self.events_window if e[2]})

        x = np.array([hour, is_off_hours, file_rate, sens_rate, avg_ent, unique_exts], dtype=float)
        return x

    def evaluate_event(self, ev):
        """Đánh giá sự kiện và trả về (score: 0-100, is_anomalous: bool, factors: list[str])."""
        ts = ev.get("ts", datetime.datetime.now().timestamp())
        x = self._extract_features(ts, ev)
        
        # decision_function: giá trị càng âm thì càng dị biệt (bất thường)
        # Điểm bình thường thường dao động từ +0.05 đến +0.25
        raw_score = float(self.model.decision_function([x])[0])
        
        # Chuẩn hóa về thang điểm rủi ro 0 - 100:
        # raw_score <= -0.1 -> score ~ 80-100
        # raw_score >= 0.15 -> score ~ 0-20
        norm_score = int(np.clip((0.15 - raw_score) * 250, 0, 100))
        
        is_anomalous = norm_score >= 60
        factors = []
        
        hour, is_off, file_rate, sens_rate, avg_ent, u_exts = x

        # Bảo vệ tránh báo động giả: Một hành vi đơn lẻ, không nhạy cảm, không đột biến
        # tốc độ và không có entropy cao thì KHÔNG ĐƯỢC coi là bất thường chỉ vì thời điểm ngoài giờ.
        if sens_rate == 0 and file_rate <= 3 and avg_ent < 6.8 and u_exts <= 2:
            norm_score = min(norm_score, 35)
            is_anomalous = False

        if is_off:
            factors.append(f"Hoạt động ngoài giờ hành chính ({hour:.1f}h)")
        if file_rate >= 12:
            factors.append(f"Tần suất thao tác tệp đột biến ({int(file_rate)} tệp/60s)")
        if sens_rate >= 3:
            factors.append(f"Truy cập nhiều tệp nhạy cảm liên tiếp ({int(sens_rate)} tệp/60s)")
        if avg_ent >= 7.2:
            factors.append(f"Độ hỗn loạn byte tệp cao bất thường (Entropy {avg_ent:.2f}/8.0)")
        if u_exts >= 4:
            factors.append(f"Tác động lên nhiều định dạng đuôi tệp khác nhau ({int(u_exts)} đuôi)")

        return norm_score, is_anomalous, factors
