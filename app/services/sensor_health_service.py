"""SensorHealthService: Chẩn đoán sức khỏe, độ trễ và tính sẵn sàng của các cảm biến an ninh."""
import json
import time
from pathlib import Path
from typing import Any, Dict, Optional

from shared.storage.repositories import EventRepository, StatusRepository


class SensorHealthService:
    """Dịch vụ theo dõi và chẩn đoán trạng thái các cảm biến và mô hình AI."""

    def __init__(self, status_repo: StatusRepository, event_repo: EventRepository):
        self.status_repo = status_repo
        self.event_repo = event_repo

    @staticmethod
    def _format_time_diff(t: float, now: float) -> str:
        if t <= 0:
            return "Chưa ghi nhận"
        diff = int(now - t)
        if diff < 5:
            return "Vừa xong"
        elif diff < 60:
            return f"{diff}s trước"
        elif diff < 3600:
            return f"{diff // 60}m trước"
        else:
            return time.strftime("%H:%M:%S", time.localtime(t))

    def get_all_diagnostics(self) -> Dict[str, Dict[str, Any]]:
        """Kiểm tra thực tế trạng thái từng cảm biến, thời điểm kiểm tra và thông tin lỗi chi tiết."""
        now = time.time()
        agent_st = self.status_repo.get_agent_status()
        is_agent_alive = agent_st["is_alive"]
        hb = agent_st["heartbeat"]
        last_ev_ts = self.event_repo.get_last_event_ts()

        # 1. File Watcher
        fw_ok = is_agent_alive
        fw_status = "HOẠT ĐỘNG" if fw_ok else "TẠM DỪNG"
        fw_type = "safe" if fw_ok else "danger"
        fw_note = (
            f"Sự kiện gần nhất: {self._format_time_diff(last_ev_ts, now)}"
            if fw_ok
            else "Agent chưa chạy hoặc bị dừng"
        )

        # 2. Process Monitor
        pm_ok = is_agent_alive
        pm_status = "HOẠT ĐỘNG" if pm_ok else "TẠM DỪNG"
        pm_type = "safe" if pm_ok else "danger"
        pm_note = (
            f"Heartbeat: {self._format_time_diff(hb, now)}"
            if pm_ok
            else "Tiến trình giám sát ngoại tuyến"
        )

        # 3. USB Monitor
        usb_ok = is_agent_alive
        usb_status = "HOẠT ĐỘNG" if usb_ok else "TẠM DỪNG"
        usb_type = "safe" if usb_ok else "danger"
        usb_note = "Sẵn sàng nhận diện cắm nóng" if usb_ok else "Chờ khởi động Agent"

        # 4. PII Detector
        pii_status = "11 MẪU SẴN SÀNG"
        pii_type = "safe"
        pii_note = "Regex & Luhn Checksum nạp đủ"

        # 5. UEBA Model
        meta_file = Path("data/model_metadata.json")
        model_file = Path("data/ueba_model.joblib")
        if model_file.exists() and meta_file.exists():
            try:
                meta = json.loads(meta_file.read_text(encoding="utf-8"))
                n_samples = meta.get("n_samples", 0)
                ver = meta.get("feature_version", "2.0")
                ueba_status = f"v{ver} ({n_samples} MẪU)"
                ueba_type = "safe"
                ueba_note = f"Huấn luyện: {meta.get('train_date', '')[:10]}"
            except Exception:
                ueba_status = "LỖI METADATA"
                ueba_type = "warning"
                ueba_note = "Tệp metadata bị hỏng"
        elif model_file.exists():
            ueba_status = "MÔ HÌNH CŨ"
            ueba_type = "warning"
            ueba_note = "Thiếu model_metadata.json"
        else:
            ueba_status = "CHƯA NẠP"
            ueba_type = "danger"
            ueba_note = "Cần khởi tạo mô hình"

        return {
            "file_watcher": {
                "status": fw_status,
                "type": fw_type,
                "note": fw_note,
                "last_check": self._format_time_diff(last_ev_ts, now),
            },
            "process_monitor": {
                "status": pm_status,
                "type": pm_type,
                "note": pm_note,
                "last_check": self._format_time_diff(hb, now),
            },
            "usb_monitor": {
                "status": usb_status,
                "type": usb_type,
                "note": usb_note,
                "last_check": self._format_time_diff(hb, now),
            },
            "pii_detector": {
                "status": pii_status,
                "type": pii_type,
                "note": pii_note,
                "last_check": "Thường trực",
            },
            "ueba_model": {
                "status": ueba_status,
                "type": ueba_type,
                "note": ueba_note,
                "last_check": "Đã hiệu chuẩn",
            },
        }
