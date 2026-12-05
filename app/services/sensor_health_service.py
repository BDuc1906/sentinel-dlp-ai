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

    @staticmethod
    def _parse_json_status(raw: Optional[str]) -> Dict[str, Any]:
        if not raw:
            return {}
        try:
            val = json.loads(raw)
            return val if isinstance(val, dict) else {}
        except Exception:
            return {}

    def get_all_diagnostics(self) -> Dict[str, Dict[str, Any]]:
        """Kiểm tra thực tế trạng thái từng cảm biến, mất kết nối Agent, mất sự kiện và giới hạn kỹ thuật."""
        now = time.time()
        all_st = self.status_repo.get_all_status()
        agent_st = self.status_repo.get_agent_status()
        is_agent_alive = agent_st["is_alive"]
        is_disconnected = agent_st.get("disconnected", False)
        hb = agent_st["heartbeat"]
        dropped = agent_st.get("dropped_events", 0)
        queue_size = agent_st.get("queue_size", 0)
        last_ev_ts = self.event_repo.get_last_event_ts()

        fw_raw = self._parse_json_status(all_st.get("sensor.file_watcher"))
        pm_raw = self._parse_json_status(all_st.get("sensor.process_monitor"))
        usb_raw = self._parse_json_status(all_st.get("sensor.usb_monitor"))

        offline_status = "MẤT KẾT NỐI" if is_disconnected else "TẠM DỪNG"
        offline_note = (
            f"Mất heartbeat ({agent_st['heartbeat_text']}) — Agent có thể bị dừng đột ngột"
            if is_disconnected
            else "Agent chưa chạy hoặc đã dừng chủ động"
        )

        # 1. File Watcher (trạng thái thực từ Watchdog & danh sách thư mục watch/fail)
        if not is_agent_alive:
            fw_status, fw_type, fw_note = offline_status, "danger", offline_note
        elif fw_raw:
            ok_dirs = fw_raw.get("watched_dirs_ok", [])
            fail_dirs = fw_raw.get("watched_dirs_failed", [])
            fw_running = bool(fw_raw.get("running", True))
            if not fw_running or (fail_dirs and not ok_dirs):
                fw_status = "LỖI"
                fw_type = "danger"
                fw_note = fw_raw.get("last_error") or "Watchdog không theo dõi được thư mục nào"
            elif fail_dirs:
                fw_status = "CẢNH BÁO"
                fw_type = "warning"
                fw_note = f"Theo dõi {len(ok_dirs)} thư mục, lỗi {len(fail_dirs)} thư mục"
            else:
                fw_status = "HOẠT ĐỘNG"
                fw_type = "safe"
                fw_note = f"Đang giám sát {len(ok_dirs)} thư mục · Sự kiện: {self._format_time_diff(last_ev_ts, now)}"
        else:
            fw_status = "HOẠT ĐỘNG"
            fw_type = "safe"
            fw_note = f"Sự kiện gần nhất: {self._format_time_diff(last_ev_ts, now)}"

        # 2. Process Monitor (trạng thái thực, AccessDenied & giới hạn polling)
        if not is_agent_alive:
            pm_status, pm_type, pm_note = offline_status, "danger", offline_note
        elif pm_raw and pm_raw.get("last_error"):
            pm_status = "LỖI"
            pm_type = "danger"
            pm_note = str(pm_raw.get("last_error"))[:120]
        elif pm_raw:
            denied = int(pm_raw.get("access_denied_count", 0) or 0)
            pm_status = "HOẠT ĐỘNG"
            pm_type = "safe"
            pm_note = (
                f"Giới hạn quyền: bỏ qua {denied} tiến trình hệ thống (AccessDenied); polling có thể sót tiến trình ngắn"
                if denied > 0
                else "Polling psutil.open_files() (có thể bỏ sót tiến trình cực ngắn)"
            )
        else:
            pm_status = "HOẠT ĐỘNG"
            pm_type = "safe"
            pm_note = f"Heartbeat: {self._format_time_diff(hb, now)}"

        # 3. USB Monitor
        if not is_agent_alive:
            usb_status, usb_type, usb_note = offline_status, "danger", offline_note
        elif usb_raw and usb_raw.get("last_error"):
            usb_status = "LỖI"
            usb_type = "danger"
            usb_note = str(usb_raw.get("last_error"))[:120]
        elif usb_raw:
            drives = usb_raw.get("removable_drives", [])
            usb_status = "HOẠT ĐỘNG"
            usb_type = "safe"
            usb_note = (
                f"Đang gắn {len(drives)} ổ USB ({', '.join(drives[:3])})"
                if drives
                else "Sẵn sàng nhận diện cắm nóng USB"
            )
        else:
            usb_status = "HOẠT ĐỘNG"
            usb_type = "safe"
            usb_note = "Sẵn sàng nhận diện cắm nóng"

        # 4. PII Detector
        pii_status = "SẴN SÀNG"
        pii_type = "safe"
        pii_note = "Regex + Checksum + Context (11 nhóm PII/Secret)"

        # 5. UEBA Model
        from shared.paths import get_ueba_paths
        model_file, meta_file = get_ueba_paths()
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

        # 6. Event Pipeline & Loss Telemetry
        if dropped > 0:
            pipe_status = f"MẤT {dropped} SỰ KIỆN"
            pipe_type = "warning"
            pipe_note = f"Hàng đợi sự kiện từng đầy (đang chờ: {queue_size})"
        elif not is_agent_alive:
            pipe_status = offline_status
            pipe_type = "danger"
            pipe_note = offline_note
        else:
            pipe_status = "ỔN ĐỊNH"
            pipe_type = "safe"
            pipe_note = f"Hàng đợi: {queue_size} | Mất sự kiện: {dropped}"

        return {
            "file_watcher": {
                "status": fw_status,
                "type": fw_type,
                "note": fw_note,
                "last_check": self._format_time_diff(last_ev_ts, now),
                "details": fw_raw,
            },
            "process_monitor": {
                "status": pm_status,
                "type": pm_type,
                "note": pm_note,
                "last_check": self._format_time_diff(pm_raw.get("last_poll_ts", hb) if pm_raw else hb, now),
                "details": pm_raw,
            },
            "usb_monitor": {
                "status": usb_status,
                "type": usb_type,
                "note": usb_note,
                "last_check": self._format_time_diff(usb_raw.get("last_poll_ts", hb) if usb_raw else hb, now),
                "details": usb_raw,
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
            "event_pipeline": {
                "status": pipe_status,
                "type": pipe_type,
                "note": pipe_note,
                "last_check": self._format_time_diff(hb, now),
                "dropped_events": dropped,
                "queue_size": queue_size,
            },
        }
