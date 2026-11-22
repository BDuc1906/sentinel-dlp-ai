"""NotificationService: Quản lý thông báo màn hình Windows (Tray Balloons & Toast Notifications)."""
import time
from typing import Optional, Set

from PySide6.QtWidgets import QSystemTrayIcon


class NotificationService:
    def __init__(self, tray_icon: Optional[QSystemTrayIcon] = None):
        self.tray_icon = tray_icon
        self._notified_alert_ids: Set[int] = set()

    def set_tray_icon(self, tray_icon: QSystemTrayIcon):
        self.tray_icon = tray_icon

    def notify_alert(self, alert: dict):
        """Phát thông báo cho một cảnh báo an ninh mới."""
        aid = alert.get("id")
        if aid in self._notified_alert_ids:
            return
        self._notified_alert_ids.add(aid)

        sev = alert.get("severity", "info").lower()
        title = f"🛡️ CẢNH BÁO AN NINH [{sev.upper()}]: {alert.get('title', '')}"
        
        target = alert.get("path") or alert.get("process") or "Hệ thống"
        msg = f"Đối tượng: {target}\nĐiểm rủi ro: {alert.get('score', 0)}/100 | Luật: {alert.get('rule', '')}"

        icon_type = QSystemTrayIcon.Information
        if sev == "high" or sev == "critical":
            icon_type = QSystemTrayIcon.Critical
        elif sev == "medium" or sev == "warning":
            icon_type = QSystemTrayIcon.Warning

        self.show_message(title, msg, icon_type, duration_ms=6000)

    def show_message(self, title: str, message: str, icon_type=QSystemTrayIcon.Information, duration_ms: int = 5000):
        """Hiển thị thông báo qua System Tray."""
        if self.tray_icon and self.tray_icon.isVisible():
            self.tray_icon.showMessage(title, message, icon_type, duration_ms)
