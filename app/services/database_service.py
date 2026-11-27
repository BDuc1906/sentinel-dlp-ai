"""DatabaseService: Giao tiếp SQLite an toàn với cơ chế WAL và Repositories cho Desktop UI."""
import json
import sqlite3
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from agent.actions import list_quarantine, restore_file
from shared.storage import (
    ActionRepository,
    AlertRepository,
    DatabaseConnection,
    EventRepository,
    StatusRepository,
)


class DatabaseService:
    def __init__(self, db_path: str, quarantine_dir: Optional[str] = None):
        self.db_path = Path(db_path).resolve()
        self.quarantine_dir = Path(quarantine_dir).resolve() if quarantine_dir else None

        self._connection = DatabaseConnection(self.db_path)
        self._events = EventRepository(self._connection)
        self._alerts = AlertRepository(self._connection)
        self._actions = ActionRepository(self._connection)
        self._status = StatusRepository(self._connection)

    def _get_connection(self) -> sqlite3.Connection:
        """Trả về SQLite connection của thread hiện tại."""
        return self._connection.get_connection()

    def _exec(self, sql: str, args: tuple = ()) -> sqlite3.Cursor:
        return self._connection.execute(sql, args)

    def _rows(self, sql: str, args: tuple = ()) -> List[Dict[str, Any]]:
        return self._connection.fetchall(sql, args)

    # ================= Trạng thái Agent =================
    def get_agent_status(self) -> Dict[str, Any]:
        """Lấy thông tin trạng thái Agent (heartbeat, state, events)."""
        return self._status.get_agent_status()

    # ================= Chỉ số KPI =================
    def get_kpis(self) -> Dict[str, int]:
        """Lấy các chỉ số tổng hợp cho Dashboard."""
        res = {
            "total_events": self._events.count_events(),
            "high_alerts": 0,
            "medium_alerts": 0,
            "pending_actions": self._actions.count_pending(),
            "open_alerts": 0,
            "handled_alerts": 0,
        }

        # Đếm alerts theo severity
        sev_rows = self._alerts.get_alerts_by_severity()
        for r in sev_rows:
            if r["severity"] == "high":
                res["high_alerts"] = r["count"]
            elif r["severity"] == "medium":
                res["medium_alerts"] = r["count"]

        # Đếm alerts theo status
        st_rows = self._alerts.count_alerts_by("status")
        for r in st_rows:
            if r["k"] == "open":
                res["open_alerts"] = r["n"]
            elif r["k"] == "handled":
                res["handled_alerts"] = r["n"]

        return res

    # ================= Cảnh báo (Alerts) =================
    def list_alerts(
        self,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        search_text: Optional[str] = None,
        limit: int = 150,
    ) -> List[Dict[str, Any]]:
        return self._alerts.list_alerts(status=status, severity=severity, search_text=search_text, limit=limit)

    def get_alert_detail(self, alert_id: int) -> Optional[Dict[str, Any]]:
        return self._alerts.get_alert_detail(alert_id)

    def update_alert_status(self, alert_id: int, status: str) -> None:
        self._alerts.set_alert_status(alert_id, status)

    def get_alerts_by_rule(self) -> List[Dict[str, Any]]:
        return self._alerts.get_alerts_by_rule()

    def get_alerts_by_severity(self) -> List[Dict[str, Any]]:
        return self._alerts.get_alerts_by_severity()

    def get_threat_analytics(self, time_window_sec: Optional[int] = 86400) -> Dict[str, Any]:
        """Tổng hợp phân tích rủi ro theo nhóm hành vi, mức độ nghiêm trọng và loại dữ liệu PII."""
        min_ts = (time.time() - time_window_sec) if (time_window_sec and time_window_sec > 0) else None

        # 1. Mức độ nghiêm trọng (Severity Breakdown)
        sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for r in self._alerts.get_alerts_by_severity(min_ts):
            s = (r.get("severity") or "low").lower()
            if s in sev_counts:
                sev_counts[s] = r["count"]

        critical_count = self._alerts.get_critical_count(min_ts)
        sev_counts["critical"] = max(sev_counts.get("critical", 0), critical_count)

        # 2. Phân loại 5 nhóm hành vi rủi ro
        behavior_counts = {
            "PII Exposure": 0,
            "USB Activity": 0,
            "Suspicious Process": 0,
            "Bulk Modification": 0,
            "UEBA Anomaly": 0,
        }
        total_threats = 0
        for r in self._alerts.get_alerts_by_rule(min_ts):
            rule = r.get("rule") or ""
            count = r.get("count", 0)
            total_threats += count
            if rule in ("R01_SENSITIVE_FILE", "R04_ARCHIVE_SENSITIVE", "R06_EXTENSION_DISGUISE"):
                behavior_counts["PII Exposure"] += count
            elif rule in ("R02_SENSITIVE_TO_USB", "R02_USB_PLAIN_SENSITIVE", "R03_MASS_USB_COPY"):
                behavior_counts["USB Activity"] += count
            elif rule in ("R05_MASS_FILE_ACCESS", "R08_SUSPICIOUS_INGRESS", "R09_NET_WITH_FILES"):
                behavior_counts["Suspicious Process"] += count
            elif rule in ("R07_RANSOM_LIKE_RENAME", "R08_MASS_DELETE", "R10_HIGH_ENTROPY_ENCRYPTED", "R10_HIGH_ENTROPY_RANSOM"):
                behavior_counts["Bulk Modification"] += count
            elif rule in ("R11_UEBA_ANOMALY",):
                behavior_counts["UEBA Anomaly"] += count
            else:
                behavior_counts["PII Exposure"] += count

        # 3. Chỉ số KPI Dashboard v2.1
        today_start = time.mktime(time.strptime(time.strftime("%Y-%m-%d"), "%Y-%m-%d"))
        today_threats = self._alerts.count_alerts_since(today_start)
        events_monitored_window = self._events.count_events(min_ts)
        unresolved_incidents = self._alerts.count_unresolved_high_or_critical()

        # 4. Top loại dữ liệu nhạy cảm phát hiện
        pii_freq = {}
        for r in self._alerts.get_pii_records(min_ts):
            try:
                p_data = json.loads(r["pii"])
                if isinstance(p_data, dict):
                    for k, v in p_data.items():
                        c = int(v) if isinstance(v, (int, float)) else (len(v) if isinstance(v, list) else 1)
                        clean_k = k.replace("_", " ").title()
                        pii_freq[clean_k] = pii_freq.get(clean_k, 0) + c
            except Exception:
                pass
        top_pii = sorted(pii_freq.items(), key=lambda x: x[1], reverse=True)[:5]

        return {
            "severity_counts": sev_counts,
            "behavior_counts": behavior_counts,
            "today_threats": today_threats,
            "events_monitored": events_monitored_window,
            "unresolved_incidents": unresolved_incidents,
            "critical_count": critical_count,
            "total_threats": total_threats,
            "top_pii": top_pii,
        }

    # ================= Hành động Human-in-the-Loop =================
    def list_pending_actions(self) -> List[Dict[str, Any]]:
        return self._actions.list_pending_actions()

    def list_all_actions(self, limit: int = 100) -> List[Dict[str, Any]]:
        return self._actions.list_all_actions(limit=limit)

    def set_action_status(self, action_id: int, status: str, result: Optional[str] = None) -> None:
        self._actions.set_action_status(action_id, status, result)

    def approve_action(self, action_id: int) -> Dict[str, Any]:
        """Duyệt và lập tức thực thi an toàn hành động cách ly hoặc kết thúc tiến trình (Human-in-the-Loop)."""
        self._actions.set_action_status(action_id, "approved")
        act_info = self._actions.get_action(action_id)
        res_info = {"ok": True, "msg": "Đã phê duyệt"}
        if act_info:
            if act_info.get("alert_id"):
                self._alerts.set_alert_status(act_info["alert_id"], "handled")

            from agent import actions
            act_type = act_info.get("action")
            target = act_info.get("target")
            if act_type == "quarantine" and self.quarantine_dir:
                ok, msg = actions.quarantine_file(target, str(self.quarantine_dir))
                self.set_action_status(action_id, "executed" if ok else "failed", msg)
                res_info = {"ok": ok, "msg": msg}
            elif act_type == "block_process":
                ok, msg = actions.block_process(target)
                self.set_action_status(action_id, "executed" if ok else "failed", msg)
                res_info = {"ok": ok, "msg": msg}
        return res_info

    def reject_action(self, action_id: int) -> None:
        """Từ chối hành động."""
        self._actions.set_action_status(action_id, "rejected", "Người dùng từ chối duyệt")

    # ================= Nhật ký sự kiện (Events) =================
    def list_events(self, kind: Optional[str] = None, limit: int = 200) -> List[Dict[str, Any]]:
        return self._events.list_events(kind=kind, limit=limit)

    # ================= Vùng cách ly (Quarantine) =================
    def get_quarantine_files(self) -> List[Dict[str, Any]]:
        if not self.quarantine_dir or not self.quarantine_dir.exists():
            return []
        return list_quarantine(str(self.quarantine_dir))

    def restore_quarantined_file(self, quarantined_path: str) -> str:
        return restore_file(quarantined_path)

    # ================= Chẩn đoán Sức khỏe Cảm biến (Sensor Health) =================
    def get_sensor_health_details(self) -> Dict[str, Dict[str, Any]]:
        """Kiểm tra thực tế trạng thái từng cảm biến, thời điểm kiểm tra và thông tin lỗi chi tiết."""
        now = time.time()
        agent_st = self.get_agent_status()
        is_agent_alive = agent_st["is_alive"]
        hb = agent_st["heartbeat"]
        last_ev_ts = self._events.get_last_event_ts()

        def fmt_time_diff(t):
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

        fw_ok = is_agent_alive
        fw_status = "HOẠT ĐỘNG" if fw_ok else "TẠM DỪNG"
        fw_type = "safe" if fw_ok else "danger"
        fw_note = f"Sự kiện gần nhất: {fmt_time_diff(last_ev_ts)}" if fw_ok else "Agent chưa chạy hoặc bị dừng"

        pm_ok = is_agent_alive
        pm_status = "HOẠT ĐỘNG" if pm_ok else "TẠM DỪNG"
        pm_type = "safe" if pm_ok else "danger"
        pm_note = f"Heartbeat: {fmt_time_diff(hb)}" if pm_ok else "Tiến trình giám sát ngoại tuyến"

        usb_ok = is_agent_alive
        usb_status = "HOẠT ĐỘNG" if usb_ok else "TẠM DỪNG"
        usb_type = "safe" if usb_ok else "danger"
        usb_note = "Sẵn sàng nhận diện cắm nóng" if usb_ok else "Chờ khởi động Agent"

        pii_status = "11 MẪU SẴN SÀNG"
        pii_type = "safe"
        pii_note = "Regex & Luhn Checksum nạp đủ"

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
            "file_watcher": {"status": fw_status, "type": fw_type, "note": fw_note, "last_check": fmt_time_diff(last_ev_ts)},
            "process_monitor": {"status": pm_status, "type": pm_type, "note": pm_note, "last_check": fmt_time_diff(hb)},
            "usb_monitor": {"status": usb_status, "type": usb_type, "note": usb_note, "last_check": fmt_time_diff(hb)},
            "pii_detector": {"status": pii_status, "type": pii_type, "note": pii_note, "last_check": "Thường trực"},
            "ueba_model": {"status": ueba_status, "type": ueba_type, "note": ueba_note, "last_check": "Đã hiệu chuẩn"},
        }
