"""TrayManager: Quản lý biểu tượng khay hệ thống (System Tray Icon) và menu ngữ cảnh."""
from pathlib import Path
from PySide6.QtCore import QObject, Signal
from PySide6.QtGui import QAction, QIcon, QPixmap
from PySide6.QtWidgets import QMenu, QSystemTrayIcon


class TrayManager(QObject):
    show_window_requested = Signal()
    toggle_monitoring_requested = Signal()
    scan_requested = Signal()
    quit_requested = Signal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.tray = QSystemTrayIcon(parent)

        # Nạp Icon
        icon_path = Path(__file__).resolve().parent.parent.parent / "resources" / "icons" / "app_icon.png"
        if icon_path.exists():
            self.tray.setIcon(QIcon(str(icon_path)))
        else:
            self.tray.setIcon(self.tray.style().standardIcon(self.tray.style().SP_ShieldIcon))

        self.tray.setToolTip("Sentinel DLP AI - Enterprise Data Defense")

        # Context Menu
        self.menu = QMenu()
        self.menu.setStyleSheet("""
            QMenu {
                background-color: #172337;
                color: #E5EDF7;
                border: 1px solid #2A3A52;
                border-radius: 6px;
                padding: 4px;
            }
            QMenu::item {
                padding: 6px 16px;
                border-radius: 4px;
            }
            QMenu::item:selected {
                background-color: #1E2D43;
                color: #22D3EE;
            }
            QMenu::separator {
                height: 1px;
                background-color: #2A3A52;
                margin: 4px 8px;
            }
        """)

        self.act_show = QAction("📊 Mở bảng điều khiển Sentinel", self)
        self.act_show.triggered.connect(self.show_window_requested.emit)
        self.menu.addAction(self.act_show)

        self.menu.addSeparator()

        self.act_toggle = QAction("🛡️ Tạm dừng / Tiếp tục giám sát", self)
        self.act_toggle.triggered.connect(self.toggle_monitoring_requested.emit)
        self.menu.addAction(self.act_toggle)

        self.act_scan = QAction("🔍 Quét thư mục bảo vệ ngay", self)
        self.act_scan.triggered.connect(self.scan_requested.emit)
        self.menu.addAction(self.act_scan)

        self.menu.addSeparator()

        self.act_quit = QAction("❌ Thoát hoàn toàn ứng dụng", self)
        self.act_quit.triggered.connect(self.quit_requested.emit)
        self.menu.addAction(self.act_quit)

        self.tray.setContextMenu(self.menu)
        self.tray.activated.connect(self._on_activated)
        self.tray.show()

    def _on_activated(self, reason):
        if reason in (QSystemTrayIcon.Trigger, QSystemTrayIcon.DoubleClick):
            self.show_window_requested.emit()

    def update_agent_status(self, is_alive: bool):
        if is_alive:
            self.act_toggle.setText("⏸️ Tạm dừng Agent")
            self.tray.setToolTip("Sentinel DLP AI: Đang bảo vệ dữ liệu (Active)")
        else:
            self.act_toggle.setText("▶️ Bật Agent giám sát")
            self.tray.setToolTip("Sentinel DLP AI: Đang dừng (Stopped)")

    def show_balloon(self, title: str, message: str, icon_type=QSystemTrayIcon.Information, timeout_ms=5000):
        if self.tray.isVisible():
            self.tray.showMessage(title, message, icon_type, timeout_ms)
