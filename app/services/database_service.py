"""DatabaseService: Facade tổng hợp dữ liệu cho ứng dụng Desktop, kết nối Repositories và Services."""
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional

from shared.storage import (
    ActionRepository,
    AlertRepository,
    DatabaseConnection,
    EventRepository,
    StatusRepository,
)
from .dashboard_service import DashboardService
from .quarantine_service import QuarantineService
from .sensor_health_service import SensorHealthService


class DatabaseService:
    """Tầng Facade trung tâm điều phối Storage Repositories và Business Services."""

    def __init__(self, db_path: str, quarantine_dir: Optional[str] = None):
        self.db_path = Path(db_path).resolve()
        self.quarantine_dir = Path(quarantine_dir).resolve() if quarantine_dir else None

        # 1. Tầng Storage Repositories
        self._connection = DatabaseConnection(self.db_path)
        self._events = EventRepository(self._connection)
        self._alerts = AlertRepository(self._connection)
        self._actions = ActionRepository(self._connection)
        self._status = StatusRepository(self._connection)

        # 2. Tầng Business Services chuyên biệt
        self.dashboard_service = DashboardService(
            self._alerts, self._events, self._actions, self._status
        )
        self.quarantine_service = QuarantineService(self.quarantine_dir)
        self.sensor_health_service = SensorHealthService(self._status, self._events)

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

    # ================= Chỉ số KPI & Phân tích rủi ro =================
    def get_kpis(self) -> Dict[str, int]:
        """Lấy các chỉ số tổng hợp cho Dashboard."""
        return self.dashboard_service.get_kpis()

    def get_threat_analytics(self, time_window_sec: Optional[int] = 86400) -> Dict[str, Any]:
        """Tổng hợp phân tích rủi ro theo nhóm hành vi, mức độ nghiêm trọng và loại dữ liệu PII."""
        return self.dashboard_service.get_threat_analytics(time_window_sec)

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

            act_type = act_info.get("action")
            target = act_info.get("target")
            if act_type == "quarantine" and self.quarantine_dir:
                ok, msg = self.quarantine_service.quarantine(target)
                self.set_action_status(action_id, "executed" if ok else "failed", msg)
                res_info = {"ok": ok, "msg": msg}
            elif act_type == "block_process":
                from agent import actions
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
        return self.quarantine_service.list_quarantined_files()

    def restore_quarantined_file(self, quarantined_path: str) -> str:
        return self.quarantine_service.restore(quarantined_path)

    # ================= Chẩn đoán Sức khỏe Cảm biến (Sensor Health) =================
    def get_sensor_health_details(self) -> Dict[str, Dict[str, Any]]:
        return self.sensor_health_service.get_all_diagnostics()
