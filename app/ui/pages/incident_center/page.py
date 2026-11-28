"""IncidentCenterPage: Trung tâm xử lý sự cố an ninh & Phê duyệt hành động (Human-in-the-Loop v2.1)."""
from typing import Optional

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QSplitter, QVBoxLayout, QWidget

from app.controllers.incident_controller import IncidentController
from app.services.database_service import DatabaseService
from app.ui.components.toast import ToastNotification

from .actions_panel import ACTION_NAMES_VI, ActionsPanelWidget
from .alerts_table import AlertsTableWidget
from .incident_detail import STATUS_NAMES_VI, IncidentDetailWidget


class IncidentCenterPage(QWidget):
    """Trang điều hành xử lý sự cố lắp ráp từ các sub-widgets chuyên biệt."""

    def __init__(
        self,
        db_service: DatabaseService,
        incident_controller: Optional[IncidentController] = None,
        parent=None,
    ):
        super().__init__(parent)
        self.db = db_service
        self.controller = incident_controller or IncidentController(db_service, parent=self)
        self.current_alert_id: Optional[int] = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(14)

        # 1. Hàng đợi phê duyệt Human-in-the-Loop
        self.actions_panel = ActionsPanelWidget(self)
        self.actions_panel.action_approved.connect(self._approve_action)
        self.actions_panel.action_rejected.connect(self._reject_action)
        layout.addWidget(self.actions_panel)

        # 2. Main Splitter: Danh sách sự cố (Trái) & Chi tiết sự cố (Phải)
        splitter = QSplitter(Qt.Horizontal)

        self.alerts_table = AlertsTableWidget(self)
        self.alerts_table.filter_changed.connect(self.refresh_alerts)
        self.alerts_table.alert_selected.connect(self._on_alert_selected)
        splitter.addWidget(self.alerts_table)

        self.incident_detail = IncidentDetailWidget(self)
        self.incident_detail.status_changed.connect(self._set_alert_status)
        splitter.addWidget(self.incident_detail)

        splitter.setSizes([520, 480])
        layout.addWidget(splitter)

        # Tương thích ngược: Cho phép truy cập thuộc tính nếu test tham chiếu
        self.table_pending = self.actions_panel.table_pending
        self.table_alerts = self.alerts_table.table_alerts
        self.txt_detail = self.incident_detail.txt_detail

        self.refresh_all()

    def refresh_all(self):
        self.refresh_pending()
        self.refresh_alerts()

    def refresh_pending(self):
        pending = self.db.list_pending_actions()
        self.actions_panel.update_pending_actions(pending)

    def refresh_alerts(self):
        params = self.alerts_table.get_filter_params()
        alerts = self.db.list_alerts(
            status=params["status"],
            severity=params["severity"],
            search_text=params["search_text"],
            limit=150,
        )
        self.alerts_table.update_alerts(alerts)
        if not alerts:
            self.incident_detail.show_placeholder()

    def _on_alert_selected(self, alert_id: int):
        self.current_alert_id = alert_id
        a = self.db.get_alert_detail(alert_id)
        if a:
            self.incident_detail.display_alert(a)

    def _approve_action(self, action_id: int, action_data: dict):
        from app.ui.dialogs.confirmation_dialog import ActionConfirmDialog

        action_code = action_data.get("action", "")
        action_vi = ACTION_NAMES_VI.get(action_code, action_code)
        target = action_data.get("target", "-")
        dlg = ActionConfirmDialog(action_vi, target, action_data, self)
        if dlg.exec() != ActionConfirmDialog.Accepted:
            return

        res = self.controller.approve_action(action_id)
        msg = res.get("msg", "Đã phê duyệt") if isinstance(res, dict) else "Đã phê duyệt"
        is_ok = res.get("ok", True) if isinstance(res, dict) else True

        toast = ToastNotification(
            self.window(),
            "Phê duyệt hành động",
            msg,
            "success" if is_ok else "warning",
        )
        toast.show_toast()
        self.refresh_all()

    def _reject_action(self, action_id: int):
        self.controller.reject_action(action_id)
        toast = ToastNotification(
            self.window(),
            "Từ chối hành động",
            f"Đã từ chối hành động can thiệp #{action_id}.",
            "info",
        )
        toast.show_toast()
        self.refresh_all()

    def _set_alert_status(self, status: str):
        if not self.current_alert_id:
            return
        self.controller.set_alert_status(self.current_alert_id, status)
        self.refresh_alerts()
        self._on_alert_selected(self.current_alert_id)
