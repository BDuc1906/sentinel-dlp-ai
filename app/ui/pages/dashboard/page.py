"""DashboardPage: Trung tâm điều hành an ninh dữ liệu (Enterprise Cybersecurity - Dark SOC v2.1)."""
import time
from typing import Any, Dict, Optional

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QButtonGroup,
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from app.controllers.agent_controller import AgentController
from app.services.database_service import DatabaseService
from app.services.settings_service import SettingsService
from app.theme.palette import ACCENT, BORDER, TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY

from .kpi_section import KpiSectionWidget
from .protection_health import ProtectionHealthWidget
from .recent_alerts import RecentAlertsWidget
from .threat_analytics import BehaviorBar, ThreatAnalyticsWidget


class DashboardPage(QWidget):
    """Trang tổng quan SOC Enterprise v2.1 lắp ráp từ các sub-widgets chuyên biệt."""

    TIME_WINDOWS = {
        0: ("24 Giờ", 86400),
        1: ("7 Ngày", 7 * 86400),
        2: ("30 Ngày", 30 * 86400),
        3: ("Tất cả", None),
    }

    def __init__(
        self,
        db_service: DatabaseService,
        settings_service: Optional[SettingsService] = None,
        agent_controller: Optional[AgentController] = None,
        parent=None,
    ):
        super().__init__(parent)
        self.db = db_service
        self.settings_svc = settings_service
        self.agent_ctrl = agent_controller
        self._current_window_sec: Optional[int] = 86400

        # Cache chống nháy giao diện & tránh tính toán lại Analytics dư thừa khi idle
        self._last_alert_ids: Optional[list] = None
        self._last_dash_sig: Any = None
        self._last_dash_refresh_ts: float = 0.0

        scroll = QScrollArea(self)
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        scroll.setStyleSheet("QScrollArea { background: transparent; border: none; }")

        content = QWidget()
        main_layout = QVBoxLayout(content)
        main_layout.setContentsMargins(20, 16, 20, 16)
        main_layout.setSpacing(16)

        # 1. Header & Bộ lọc thời gian
        filter_header = QHBoxLayout()
        lbl_dash_title = QLabel("TỔNG QUAN AN NINH & GIÁM SÁT ĐIỂM CUỐI (SOC DASHBOARD v2.1)")
        lbl_dash_title.setStyleSheet(f"font-size: 13px; font-weight: 700; color: {TEXT_PRIMARY}; letter-spacing: 0.5px;")
        filter_header.addWidget(lbl_dash_title)
        filter_header.addStretch()

        lbl_filter = QLabel("Khoảng thời gian:")
        lbl_filter.setStyleSheet(f"font-size: 11px; color: {TEXT_MUTED};")
        filter_header.addWidget(lbl_filter)

        self.btn_time_group = QButtonGroup(self)
        self.btn_time_group.setExclusive(True)

        for btn_id, (label, _) in self.TIME_WINDOWS.items():
            btn = QPushButton(label)
            btn.setCheckable(True)
            btn.setCursor(Qt.PointingHandCursor)
            btn.setStyleSheet(f"""
                QPushButton {{
                    background-color: #111C2E;
                    border: 1px solid {BORDER};
                    color: {TEXT_SECONDARY};
                    padding: 4px 10px;
                    border-radius: 4px;
                    font-size: 11px;
                    font-weight: 600;
                }}
                QPushButton:hover {{
                    background-color: #172337;
                    color: {TEXT_PRIMARY};
                }}
                QPushButton:checked {{
                    background-color: #1E2D43;
                    border-color: {ACCENT};
                    color: {ACCENT};
                }}
            """)
            self.btn_time_group.addButton(btn, btn_id)
            filter_header.addWidget(btn)
            if btn_id == 0:
                btn.setChecked(True)

        self.btn_time_group.idClicked.connect(self._on_time_filter_changed)
        main_layout.addLayout(filter_header)

        # 2. 4 Thẻ chỉ số KPI (KpiSectionWidget)
        self.kpi_section = KpiSectionWidget()
        main_layout.addWidget(self.kpi_section)

        # 3. Phân tích mối đe dọa & Protection Health
        middle_layout = QHBoxLayout()
        middle_layout.setSpacing(14)

        self.threat_analytics = ThreatAnalyticsWidget()
        middle_layout.addWidget(self.threat_analytics, stretch=5)

        self.protection_health = ProtectionHealthWidget()
        middle_layout.addWidget(self.protection_health, stretch=5)

        main_layout.addLayout(middle_layout)

        # 4. Danh sách cảnh báo mới nhất
        self.recent_alerts = RecentAlertsWidget()
        main_layout.addWidget(self.recent_alerts)

        scroll.setWidget(content)
        outer_layout = QVBoxLayout(self)
        outer_layout.setContentsMargins(0, 0, 0, 0)
        outer_layout.addWidget(scroll)

        # Tương thích ngược: Cho phép truy cập trực tiếp các card từ ngoài nếu có test tham chiếu
        self.card_agent = self.kpi_section.card_agent
        self.card_threats_today = self.kpi_section.card_threats_today
        self.card_events_window = self.kpi_section.card_events_window
        self.card_unresolved = self.kpi_section.card_unresolved
        self.table_alerts = self.recent_alerts.table_alerts

        self.refresh_data()

    def _on_time_filter_changed(self, btn_id: int):
        _, w_sec = self.TIME_WINDOWS.get(btn_id, ("24 Giờ", 86400))
        self._current_window_sec = w_sec
        self.refresh_data(force=True)

    def set_ollama_status(self, is_ready: bool, model_name: str = "qwen3.5:4b"):
        self.protection_health.set_ollama_status(is_ready, model_name)

    def set_ollama_environment(self, env: Dict[str, Any]):
        self.protection_health.set_ollama_environment(env)

    def refresh_data(self, force: bool = False):
        """Làm mới dữ liệu Dashboard (bỏ qua tái vẽ Analytics nếu trạng thái DB không đổi)."""
        st = self.db.get_agent_status()
        alerts = self.db.list_alerts(limit=10)
        curr_ids = [(a.get("id"), a.get("status")) for a in alerts]
        last_ev_ts = self.db._events.get_last_event_ts()
        pending_cnt = len(self.db.list_pending_actions())
        sig = (
            self._current_window_sec,
            st.get("state"),
            st.get("is_alive"),
            st.get("dropped_events"),
            last_ev_ts,
            pending_cnt,
            tuple(curr_ids),
        )
        now = time.time()
        if not force and self._last_dash_sig == sig and (now - self._last_dash_refresh_ts) < 25.0:
            return
        self._last_dash_sig = sig
        self._last_dash_refresh_ts = now

        analytics = self.db.get_threat_analytics(time_window_sec=self._current_window_sec)
        self.kpi_section.update_kpis(st, analytics)
        self.threat_analytics.update_analytics(analytics)

        health = self.db.get_sensor_health_details()
        self.protection_health.update_health(health)

        if force or curr_ids != self._last_alert_ids:
            self._last_alert_ids = curr_ids
            self.recent_alerts.update_alerts(alerts)
