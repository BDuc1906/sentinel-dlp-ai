"""IncidentController: Điều phối quy trình xử lý sự cố và phê duyệt can thiệp Human-in-the-Loop."""
from typing import Any, Dict, List, Optional

from PySide6.QtCore import QObject, Signal

from app.services.database_service import DatabaseService
from app.services.quarantine_service import QuarantineService


class IncidentController(QObject):
    """Controller phụ trách nghiệp vụ trung tâm sự cố, phê duyệt hành động và kiểm tra tính hợp lệ."""

    action_executed = Signal(int, bool, str)  # action_id, is_success, message
    alert_status_changed = Signal(int, str)  # alert_id, new_status

    def __init__(
        self,
        db_service: DatabaseService,
        quarantine_service: Optional[QuarantineService] = None,
        parent=None,
    ):
        super().__init__(parent)
        self.db = db_service
        self.quarantine_svc = quarantine_service or getattr(db_service, "quarantine_service", None)

    def get_pending_actions(self) -> List[Dict[str, Any]]:
        """Lấy danh sách các hành động đang chờ người dùng phê duyệt."""
        return self.db.list_pending_actions()

    def get_alerts(
        self,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        search_text: Optional[str] = None,
        limit: int = 150,
    ) -> List[Dict[str, Any]]:
        """Lọc và tìm kiếm danh sách sự cố an ninh."""
        return self.db.list_alerts(status=status, severity=severity, search_text=search_text, limit=limit)

    def get_alert_detail(self, alert_id: int) -> Optional[Dict[str, Any]]:
        """Lấy chi tiết hồ sơ sự cố cùng bằng chứng kỹ thuật."""
        return self.db.get_alert_detail(alert_id)

    def approve_action(self, action_id: int) -> Dict[str, Any]:
        """Phê duyệt và thi hành hành động can thiệp (Cách ly hoặc dừng tiến trình)."""
        res = self.db.approve_action(action_id)
        is_ok = res.get("ok", True) if isinstance(res, dict) else True
        msg = res.get("msg", "Đã phê duyệt") if isinstance(res, dict) else "Đã phê duyệt"
        self.action_executed.emit(action_id, is_ok, msg)
        return res

    def reject_action(self, action_id: int) -> None:
        """Từ chối thi hành hành động can thiệp."""
        self.db.reject_action(action_id)
        self.action_executed.emit(action_id, False, "Đã từ chối thi hành hành động")

    def set_alert_status(self, alert_id: int, status: str) -> None:
        """Cập nhật trạng thái xử lý sự cố (handled, dismissed, false_positive, open)."""
        self.db.update_alert_status(alert_id, status)
        self.alert_status_changed.emit(alert_id, status)
