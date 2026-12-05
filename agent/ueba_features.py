"""agent.ueba_features: Trích xuất và chuẩn hóa vector đặc trưng hành vi (Feature Engineering).
Mô hình hóa hành vi người dùng trên 4 nhóm đặc trưng: Thời gian, Thao tác tệp, Dữ liệu nhạy cảm, Thiết bị USB.
TUYỆT ĐỐI KHÔNG LƯU GIỮ NỘI DUNG TỆP HOẶC GIÁ TRỊ PII THÔ TRONG VECTOR ĐẶC TRƯNG.
"""
import datetime
import math
import os
from collections import deque
from pathlib import Path
from typing import Any, Dict, List, Tuple

import numpy as np

# Phiên bản schema đặc trưng phục vụ kiểm tra tương thích khi nạp mô hình
FEATURE_VERSION = "2.0"

# Danh sách 20 đặc trưng số học được chuẩn hóa
FEATURE_NAMES = [
    # Nhóm A: Thời gian hoạt động (Mã hóa vòng tròn Sin/Cos tránh gián đoạn 23:59 -> 00:01)
    "hour_sin",               # sin(2*pi*hour/24)
    "hour_cos",               # cos(2*pi*hour/24)
    "is_weekend",             # 1 nếu thứ Bảy / Chủ nhật, ngược lại 0
    "is_off_hours",           # 1 nếu ngoài khung giờ 07:00 - 19:00 hoặc cuối tuần

    # Nhóm B: Hoạt động tệp tin trong cửa sổ trượt 60 giây (File Velocity & Operations)
    "file_rate_60s",          # Tổng số thao tác tệp trong 60 giây
    "unique_files_60s",       # Số lượng tệp tin phân biệt bị tác động
    "file_create_count",      # Số tệp tin mới được tạo
    "file_modify_count",      # Số lần chỉnh sửa nội dung tệp
    "file_delete_count",      # Số tệp bị xóa
    "file_rename_count",      # Số tệp bị đổi tên hoặc di chuyển
    "unique_exts",            # Số loại phần mở rộng (đuôi tệp) phân biệt

    # Nhóm C: Tương tác với dữ liệu nhạy cảm & Độ hỗn loạn (Sensitivity & Entropy)
    "sensitive_files_60s",    # Số tệp có chứa PII/Bí mật (sensitivity > 0)
    "sensitive_ratio",        # Tỷ lệ tệp nhạy cảm trên tổng số tệp (sensitive_files / file_rate)
    "avg_sensitivity",        # Điểm nhạy cảm trung bình của các tệp (0 - 100)
    "max_sensitivity",        # Điểm nhạy cảm cao nhất trong cửa sổ
    "avg_entropy",            # Độ hỗn loạn thông tin Shannon trung bình (0.0 - 8.0)
    "high_entropy_count",     # Số tệp có entropy >= 7.0 (dấu hiệu nén/mã hóa)

    # Nhóm D: Tương tác với thiết bị ngoại vi USB
    "usb_inserted",           # 1 nếu có sự kiện gắn thiết bị USB trong cửa sổ, ngược lại 0
    "usb_write_count",        # Số tệp tin được ghi vào ổ đĩa USB
    "usb_sensitive_count",    # Số tệp nhạy cảm (sens > 0) được ghi vào USB
]


class FeatureExtractor:
    """Bộ trích xuất đặc trưng hành vi người dùng sử dụng cửa sổ trượt thời gian thực (Sliding Window)."""

    def __init__(self, window_seconds: int = 60):
        self.window_sec = window_seconds
        # Lưu các sự kiện trong cửa sổ: (ts, kind, path, ext, sens, ent, is_usb)
        self.window = deque()
        self.usb_attached = False
        self._usb_inserted_ts: float | None = None
        self._max_seen_ts: float = 0.0

    def push_event(self, ev: Dict[str, Any]) -> None:
        """Đẩy một sự kiện từ cảm biến vào cửa sổ trượt (hỗ trợ giữ thứ tự nếu đến muộn)."""
        try:
            ts = float(ev.get("ts") if ev.get("ts") is not None else datetime.datetime.now().timestamp())
        except (TypeError, ValueError):
            ts = datetime.datetime.now().timestamp()
        if ts > self._max_seen_ts:
            self._max_seen_ts = ts

        kind = ev.get("kind", "")
        if kind in ("usb_removed", "usb_unplugged", "usb_ejected"):
            # Cập nhật trạng thái tháo USB: tắt usb_attached & loại bỏ dấu vết usb_inserted trước đó
            self.usb_attached = False
            self._usb_inserted_ts = None
            self.window = deque(e for e in self.window if e[1] != "usb_inserted")
            return

        path = ev.get("dest_path") or ev.get("path") or ""
        ext = os.path.splitext(path)[1].lower() if path else ""
        sens = float(ev.get("sensitivity", 0) or 0)
        ent = float(ev.get("entropy", 4.0) or 4.0)

        is_usb = kind in ("usb_inserted", "usb_write") or bool(ev.get("is_usb", False))
        if kind == "usb_inserted":
            self.usb_attached = True
            self._usb_inserted_ts = ts

        entry = (ts, kind, path, ext, sens, ent, is_usb)
        if not self.window or ts >= self.window[-1][0]:
            self.window.append(entry)
        else:
            # Sự kiện đến muộn (out-of-order): chèn đúng thứ tự timestamp
            items = list(self.window)
            items.append(entry)
            items.sort(key=lambda x: x[0])
            self.window = deque(items)

    def prune_old(self, current_ts: float) -> None:
        """Loại bỏ các sự kiện đã vượt quá độ dài cửa sổ trượt (mặc định 60s) và tự hết hạn trạng thái USB."""
        ref_ts = max(float(current_ts), self._max_seen_ts)
        while self.window and (ref_ts - self.window[0][0]) > self.window_sec:
            self.window.popleft()
        if self.usb_attached:
            usb_expired = self._usb_inserted_ts is None or (ref_ts - self._usb_inserted_ts) > self.window_sec
            has_recent_usb = any(e[6] for e in self.window)
            if usb_expired and not has_recent_usb:
                self.usb_attached = False
                self._usb_inserted_ts = None

    def extract_vector(self, current_ts: float, cur_ev: Dict[str, Any] = None) -> np.ndarray:
        """Trích xuất vector 20 đặc trưng số học tại thời điểm current_ts."""
        try:
            ts_val = float(current_ts)
        except (TypeError, ValueError):
            ts_val = datetime.datetime.now().timestamp()
        if cur_ev:
            self.push_event(cur_ev)
        self.prune_old(ts_val)

        # 1. Nhóm A: Thời gian
        dt = datetime.datetime.fromtimestamp(current_ts)
        hour_val = dt.hour + dt.minute / 60.0 + dt.second / 3600.0
        angle = 2.0 * math.pi * (hour_val / 24.0)
        hour_sin = math.sin(angle)
        hour_cos = math.cos(angle)
        is_weekend = 1.0 if dt.weekday() >= 5 else 0.0
        is_off_hours = 1.0 if (dt.hour < 7 or dt.hour >= 19 or is_weekend == 1.0) else 0.0

        # 2. Nhóm B: Thao tác tệp
        file_rate = float(len(self.window))
        unique_paths = len({e[2] for e in self.window if e[2]})
        unique_exts = len({e[3] for e in self.window if e[3]})

        create_cnt = sum(1.0 for e in self.window if e[1] in ("file_created", "file_added"))
        modify_cnt = sum(1.0 for e in self.window if e[1] in ("file_modified", "file_written"))
        delete_cnt = sum(1.0 for e in self.window if e[1] in ("file_deleted", "file_removed"))
        rename_cnt = sum(1.0 for e in self.window if e[1] in ("file_moved", "file_renamed"))

        # 3. Nhóm C: Dữ liệu nhạy cảm & Entropy
        sens_events = [e for e in self.window if e[4] > 0]
        sens_count = float(len(sens_events))
        sens_ratio = (sens_count / file_rate) if file_rate > 0 else 0.0
        avg_sens = (sum(e[4] for e in sens_events) / sens_count) if sens_count > 0 else 0.0
        max_sens = max((e[4] for e in self.window), default=0.0)

        avg_ent = (sum(e[5] for e in self.window) / file_rate) if file_rate > 0 else 4.0
        high_ent_cnt = sum(1.0 for e in self.window if e[5] >= 7.0)

        # 4. Nhóm D: USB
        usb_ins = 1.0 if (self.usb_attached or any(e[6] for e in self.window)) else 0.0
        usb_writes = sum(1.0 for e in self.window if e[6] and e[1] in ("usb_write", "file_created", "file_modified"))
        usb_sens = sum(1.0 for e in self.window if e[6] and e[4] > 0)

        vector = np.array([
            hour_sin, hour_cos, is_weekend, is_off_hours,
            file_rate, float(unique_paths), create_cnt, modify_cnt, delete_cnt, rename_cnt, float(unique_exts),
            sens_count, sens_ratio, avg_sens, max_sens, avg_ent, high_ent_cnt,
            usb_ins, usb_writes, usb_sens
        ], dtype=float)

        return vector

    @staticmethod
    def explain_features(vec: np.ndarray) -> List[str]:
        """Tạo danh sách các lý do bất thường dễ hiểu dựa trên các đặc trưng vượt ngưỡng."""
        reasons = []
        # Mapping index to values
        is_off = vec[3] >= 0.5
        file_rate = vec[4]
        unique_exts = vec[10]
        sens_count = vec[11]
        sens_ratio = vec[12]
        avg_ent = vec[15]
        high_ent = vec[16]
        usb_writes = vec[18]
        usb_sens = vec[19]

        if is_off and (sens_count > 0 or file_rate >= 10):
            reasons.append("Hoạt động xử lý tệp/dữ liệu vào khung giờ bất thường (ngoài giờ hành chính)")
        if file_rate >= 15:
            reasons.append(f"Tần suất thao tác tệp tăng đột biến ({int(file_rate)} thao tác trong 60s)")
        if sens_count >= 3:
            reasons.append(f"Truy cập nhiều tệp nhạy cảm liên tiếp ({int(sens_count)} tệp có PII/Secret)")
        if sens_ratio >= 0.5 and file_rate >= 5:
            reasons.append(f"Tỷ lệ tệp nhạy cảm bị truy cập chiếm hơn {int(sens_ratio * 100)}% tổng số thao tác")
        if high_ent >= 3 or avg_ent >= 7.2:
            reasons.append(f"Độ hỗn loạn byte tệp cao bất thường (Entropy {avg_ent:.2f}/8.0 - dấu hiệu mã hóa/nén)")
        if unique_exts >= 4:
            reasons.append(f"Tác động hàng loạt lên nhiều định dạng đuôi tệp khác nhau ({int(unique_exts)} đuôi tệp)")
        if usb_sens >= 1:
            reasons.append(f"Phát hiện sao chép tệp chứa dữ liệu nhạy cảm ra thiết bị USB ngoại vi ({int(usb_sens)} tệp)")
        elif usb_writes >= 8:
            reasons.append(f"Tốc độ ghi lượng lớn tệp tin ra thiết bị ngoại vi USB ({int(usb_writes)} tệp/60s)")

        return reasons
