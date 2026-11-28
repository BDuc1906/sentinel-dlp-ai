"""MainWindow: Cửa sổ trung tâm kết nối Sidebar, TitleBar và 9 phân hệ chức năng."""
from pathlib import Path
from PySide6.QtCore import QTimer, Qt
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import (
    QApplication,
    QHBoxLayout,
    QMainWindow,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from app.controllers.agent_controller import AgentController
from app.controllers.incident_controller import IncidentController
from app.services.database_service import DatabaseService
from app.services.notification_service import NotificationService
from app.services.settings_service import SettingsService
from app.theme.palette import BG_MAIN
from app.ui.pages.assistant_page import AssistantPage
from app.ui.pages.dashboard_page import DashboardPage
from app.ui.pages.data_protection_page import DataProtectionPage
from app.ui.pages.incident_center_page import IncidentCenterPage
from app.ui.pages.quarantine_page import QuarantinePage
from app.ui.pages.reports_page import ReportsPage
from app.ui.pages.risk_detection_page import RiskDetectionPage
from app.ui.pages.settings_page import SettingsPage
from app.ui.pages.system_monitor_page import SystemMonitorPage
from app.ui.sidebar import Sidebar
from app.ui.title_bar import TitleBar
from app.ui.tray_manager import TrayManager
from app.workers.ollama_worker import OllamaCheckWorker


class MainWindow(QMainWindow):
    PAGE_TITLES = [
        "Tổng quan hệ thống",
        "Bảo vệ dữ liệu & Quét nhạy cảm",
        "Giám sát hệ thống & Nhật ký sự kiện",
        "Phát hiện rủi ro & Học máy UEBA",
        "Trợ lý an ninh AI cục bộ (Qwen)",
        "Trung tâm xử lý sự cố (Human-in-the-Loop)",
        "Vùng cách ly an toàn (Quarantine Vault)",
        "Báo cáo kiểm toán & Đánh giá an ninh",
        "Cài đặt & Thông số vận hành",
    ]

    def __init__(self, cfg_path: str = "config.json"):
        super().__init__()
        self.setWindowTitle("Sentinel DLP AI - Enterprise Data Defense v2.0")
        self.resize(1280, 800)
        self.setMinimumSize(1024, 680)

        # Đặt App Icon
        icon_path = Path("resources/icons/app_icon.png")
        if icon_path.exists():
            self.setWindowIcon(QIcon(str(icon_path)))

        # Khởi tạo các services
        self.settings_service = SettingsService(cfg_path)
        cfg = self.settings_service.get_config()
        self.db_service = DatabaseService(cfg["db_path"], cfg["quarantine_dir"])
        self.agent_controller = AgentController(project_root=".")
        self.incident_controller = IncidentController(self.db_service, parent=self)

        # Widget chính
        central = QWidget()
        central.setObjectName("CentralWidget")
        self.setCentralWidget(central)

        root_layout = QHBoxLayout(central)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        # 1. Sidebar bên trái
        self.sidebar = Sidebar()
        self.sidebar.page_changed.connect(self._switch_page)
        self.sidebar.about_requested.connect(self._show_about_dialog)
        root_layout.addWidget(self.sidebar)

        # 2. Vùng làm việc bên phải (TitleBar + Stacked Pages)
        content_box = QWidget()
        content_layout = QVBoxLayout(content_box)
        content_layout.setContentsMargins(0, 0, 0, 0)
        content_layout.setSpacing(0)

        self.title_bar = TitleBar()
        self.title_bar.toggle_agent_requested.connect(self._toggle_agent)
        self.title_bar.refresh_requested.connect(self._manual_refresh)
        content_layout.addWidget(self.title_bar)

        self.stack = QStackedWidget()
        content_layout.addWidget(self.stack)

        root_layout.addWidget(content_box)

        # 3. Quản lý 9 trang chức năng theo cơ chế Lazy Loading (Tối ưu Startup Latency)
        self._pages = [None] * 9
        self._page_factories = [
            lambda: DashboardPage(self.db_service, self.settings_service, self.agent_controller),
            lambda: DataProtectionPage(self.settings_service),
            lambda: SystemMonitorPage(self.db_service),
            lambda: RiskDetectionPage(self.db_service),
            lambda: AssistantPage(self.db_service),
            lambda: IncidentCenterPage(self.db_service, self.incident_controller),
            lambda: QuarantinePage(self.db_service),
            lambda: ReportsPage(self.db_service),
            lambda: SettingsPage(self.settings_service),
        ]

        # Khởi tạo trước trang 0 (Dashboard), các trang 1-8 đặt widget giữ chỗ
        self._pages[0] = self._page_factories[0]()
        self.stack.addWidget(self._pages[0])
        for _ in range(1, 9):
            placeholder = QWidget()
            self.stack.addWidget(placeholder)

        # 4. System Tray & Notification Service
        self._force_quit = False
        self._ollama_worker = None
        self.tray_manager = TrayManager(self)
        self.notification_service = NotificationService(self.tray_manager.tray)
        self.tray_manager.show_window_requested.connect(self._restore_from_tray)
        self.tray_manager.toggle_monitoring_requested.connect(self._toggle_agent)
        self.tray_manager.scan_requested.connect(lambda: self._switch_page(1))
        self.tray_manager.quit_requested.connect(self._quit_application)

        # 5. Timer làm mới trạng thái (Chu kỳ 4 giây, không nghẽn UI)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self._poll_status)
        self.timer.start(4000)

        self._poll_status()

    # ---------- Lazy Loading Properties ----------
    def _get_or_create_page(self, index: int) -> QWidget:
        if 0 <= index < len(self._pages):
            if self._pages[index] is None:
                widget = self._page_factories[index]()
                self._pages[index] = widget
                # Thay thế placeholder trong stack bằng widget thật
                old_widget = self.stack.widget(index)
                self.stack.removeWidget(old_widget)
                old_widget.deleteLater()
                self.stack.insertWidget(index, widget)
            return self._pages[index]
        return None

    @property
    def page_dashboard(self):
        return self._get_or_create_page(0)

    @property
    def page_data_prot(self):
        return self._get_or_create_page(1)

    @property
    def page_sys_mon(self):
        return self._get_or_create_page(2)

    @property
    def page_risk(self):
        return self._get_or_create_page(3)

    @property
    def page_assistant(self):
        return self._get_or_create_page(4)

    @property
    def page_incident(self):
        return self._get_or_create_page(5)

    @property
    def page_quarantine(self):
        return self._get_or_create_page(6)

    @property
    def page_reports(self):
        return self._get_or_create_page(7)

    @property
    def page_settings(self):
        return self._get_or_create_page(8)

    # ---------- Điều khiển giao diện ----------
    def _restore_from_tray(self):
        self.showNormal()
        self.activateWindow()
        self.raise_()

    def _quit_application(self):
        self._force_quit = True
        self.timer.stop()
        if self._ollama_worker and self._ollama_worker.isRunning():
            self._ollama_worker.wait(1000)
        QApplication.quit()

    def _switch_page(self, index: int):
        widget = self._get_or_create_page(index)
        self.stack.setCurrentIndex(index)
        if 0 <= index < len(self.PAGE_TITLES):
            self.title_bar.set_title(self.PAGE_TITLES[index])
        
        # Làm mới dữ liệu trang khi người dùng chuyển tab
        if hasattr(widget, "refresh_data"):
            widget.refresh_data()
        elif hasattr(widget, "refresh_events"):
            widget.refresh_events()
        elif hasattr(widget, "refresh_all"):
            widget.refresh_all()
        elif hasattr(widget, "refresh_vault"):
            widget.refresh_vault()
        elif hasattr(widget, "refresh_report"):
            widget.refresh_report()

    def _toggle_agent(self):
        st = self.db_service.get_agent_status()
        if st.get("is_alive") or self.agent_controller.is_agent_running():
            self.agent_controller.stop_agent()
        else:
            self.agent_controller.start_agent()
        self._poll_status()

    def _manual_refresh(self):
        self._poll_status()
        self._switch_page(self.stack.currentIndex())

    def _on_ollama_status_checked(self, available: bool, model: str):
        """Nhận kết quả từ worker ngầm và cập nhật UI TitleBar cùng Dashboard (không bao giờ khựng UI)."""
        self.title_bar.update_ollama_status(available, model)
        if self._pages[0] is not None and hasattr(self._pages[0], "set_ollama_status"):
            self._pages[0].set_ollama_status(available, model)

    def _poll_status(self):
        # 1. Kiểm tra trạng thái Agent (từ SQLite)
        st = self.db_service.get_agent_status()
        is_alive = st.get("is_alive", False) or self.agent_controller.is_agent_running()
        self.title_bar.update_agent_status(is_alive, st.get("state", "stopped"), st.get("heartbeat_text", ""))
        self.tray_manager.update_agent_status(is_alive)

        # 2. Kiểm tra Ollama bất đồng bộ qua QThread worker (Zero UI blocking)
        cfg = self.settings_service.get_config()
        ollama_cfg = cfg.get("ollama", {})
        if ollama_cfg.get("enabled", True):
            if self._ollama_worker is None or not self._ollama_worker.isRunning():
                ollama_url = cfg.get("ollama_url") or ollama_cfg.get("url", "http://localhost:11434")
                ollama_model = cfg.get("ollama_model") or ollama_cfg.get("model", "qwen3.5:4b")
                self._ollama_worker = OllamaCheckWorker(self.agent_controller, ollama_url, ollama_model, self)
                self._ollama_worker.status_checked.connect(self._on_ollama_status_checked)
                self._ollama_worker.start()

        # 3. Thông báo cảnh báo mới nếu bật notify_desktop
        if cfg.get("notify_desktop", True):
            recent_alerts = self.db_service.list_alerts(limit=3)
            for a in recent_alerts:
                if a.get("severity") in ("high", "medium") and a.get("status") == "open":
                    self.notification_service.notify_alert(a)

        # 4. Nếu đang ở Dashboard thì refresh KPI nhẹ nhàng
        if self.stack.currentIndex() == 0 and self._pages[0] is not None:
            self._pages[0].refresh_data()
        elif self.stack.currentIndex() == 5 and self._pages[5] is not None:
            self._pages[5].refresh_pending()

    def _show_about_dialog(self):
        """Hiển thị hộp thoại giới thiệu sản phẩm và thông số kỹ thuật."""
        from app.ui.dialogs.about_dialog import AboutDialog
        dlg = AboutDialog(self)
        dlg.exec()

    def closeEvent(self, event):
        """Khi bấm X, thu nhỏ xuống khay hệ thống thay vì tắt ứng dụng."""
        if self._force_quit:
            self.timer.stop()
            if self._ollama_worker and self._ollama_worker.isRunning():
                self._ollama_worker.wait(1000)
            event.accept()
        else:
            event.ignore()
            self.hide()
            self.tray_manager.show_balloon(
                "Sentinel DLP đang chạy ngầm",
                "Ứng dụng tiếp tục bảo vệ dữ liệu trên khay hệ thống.\nNhấp đúp vào biểu tượng để mở lại.",
                timeout_ms=3000
            )
