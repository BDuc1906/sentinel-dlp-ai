"""DashboardPage: Trang tổng quan giám sát an ninh dữ liệu và tình trạng cảm biến."""
import time
from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QScrollArea,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from app.services.database_service import DatabaseService
from app.theme.palette import (
    ACCENT,
    BG_SURFACE,
    BORDER,
    CRITICAL,
    PRIMARY,
    SUCCESS,
    TEXT_MUTED,
    TEXT_PRIMARY,
    TEXT_SECONDARY,
    WARNING,
)
from app.ui.components.metric_card import MetricCard
from app.ui.components.status_badge import StatusBadge


class DashboardPage(QWidget):
    def __init__(self, db_service: DatabaseService, parent=None):
        super().__init__(parent)
        self.db = db_service

        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(24, 20, 24, 20)
        main_layout.setSpacing(20)

        # 1. Row KPI Cards
        kpi_layout = QHBoxLayout()
        kpi_layout.setSpacing(16)

        self.card_high = MetricCard("Cảnh báo mức cao", "0", "Cần xử lý ngay", CRITICAL)
        self.card_med = MetricCard("Cảnh báo trung bình", "0", "Hành vi nghi vấn", WARNING)
        self.card_pending = MetricCard("Hành động chờ duyệt", "0", "Human-in-the-Loop", ACCENT)
        self.card_events = MetricCard("Tổng sự kiện", "0", "Giám sát thời gian thực", PRIMARY)

        kpi_layout.addWidget(self.card_high)
        kpi_layout.addWidget(self.card_med)
        kpi_layout.addWidget(self.card_pending)
        kpi_layout.addWidget(self.card_events)
        main_layout.addLayout(kpi_layout)

        # 2. Middle Row: Trạng thái cảm biến (Sensor Health Matrix)
        sensor_card = QFrame()
        sensor_card.setObjectName("Card")
        sensor_card.setStyleSheet(f"""
            QFrame#Card {{
                background-color: {BG_SURFACE};
                border: 1px solid {BORDER};
                border-radius: 8px;
            }}
        """)
        sensor_layout = QVBoxLayout(sensor_card)
        sensor_layout.setContentsMargins(18, 14, 18, 14)
        sensor_layout.setSpacing(10)

        lbl_sensor_title = QLabel("MA TRẬN CẢM BIẾN AN NINH (SENSOR HEALTH)")
        lbl_sensor_title.setStyleSheet(f"font-size: 13px; font-weight: 700; color: {TEXT_PRIMARY};")
        sensor_layout.addWidget(lbl_sensor_title)

        grid = QGridLayout()
        grid.setHorizontalSpacing(24)
        grid.setVerticalSpacing(10)

        self.sensors = [
            ("📁 Watchdog File Monitor", "Hoạt động", "safe", 0, 0),
            ("⚙️ Process Monitor (psutil)", "Hoạt động", "safe", 0, 1),
            ("💾 USB Device Sensor", "Hoạt động", "safe", 0, 2),
            ("🔍 WinRT Native OCR", "Sẵn sàng", "safe", 1, 0),
            ("🧠 UEBA Anomaly Engine", "Đã huấn luyện", "safe", 1, 1),
            ("🤖 Local Ollama (Qwen 4B)", "Cục bộ", "info", 1, 2),
        ]

        for name, status, badge_type, row, col in self.sensors:
            row_box = QHBoxLayout()
            lbl = QLabel(name)
            lbl.setStyleSheet(f"color: {TEXT_SECONDARY}; font-size: 12px; font-weight: 500;")
            badge = StatusBadge(status, badge_type)
            row_box.addWidget(lbl)
            row_box.addStretch()
            row_box.addWidget(badge)
            grid.addLayout(row_box, row, col)

        sensor_layout.addLayout(grid)
        main_layout.addWidget(sensor_card)

        # 3. Bottom Row: Danh sách cảnh báo gần nhất
        table_card = QFrame()
        table_card.setObjectName("Card")
        table_card.setStyleSheet(f"""
            QFrame#Card {{
                background-color: {BG_SURFACE};
                border: 1px solid {BORDER};
                border-radius: 8px;
            }}
        """)
        table_layout = QVBoxLayout(table_card)
        table_layout.setContentsMargins(18, 14, 18, 14)
        table_layout.setSpacing(10)

        header_box = QHBoxLayout()
        lbl_table = QLabel("CẢNH BÁO AN NINH GẦN NHẤT")
        lbl_table.setStyleSheet(f"font-size: 13px; font-weight: 700; color: {TEXT_PRIMARY};")
        header_box.addWidget(lbl_table)
        header_box.addStretch()
        table_layout.addLayout(header_box)

        self.table_alerts = QTableWidget()
        self.table_alerts.setColumnCount(6)
        self.table_alerts.setHorizontalHeaderLabels([
            "Thời gian", "Mức độ", "Điểm", "Luật vi phạm", "Tệp / Tiến trình", "Tiêu đề sự cố"
        ])
        self.table_alerts.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.table_alerts.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.table_alerts.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.table_alerts.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeToContents)
        self.table_alerts.horizontalHeader().setSectionResizeMode(4, QHeaderView.Interactive)
        self.table_alerts.horizontalHeader().setSectionResizeMode(5, QHeaderView.Stretch)
        self.table_alerts.setColumnWidth(4, 220)
        self.table_alerts.verticalHeader().setVisible(False)
        self.table_alerts.setSelectionBehavior(QTableWidget.SelectRows)
        self.table_alerts.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table_alerts.setAlternatingRowColors(True)

        table_layout.addWidget(self.table_alerts)
        main_layout.addWidget(table_card)

    def refresh_data(self):
        """Cập nhật dữ liệu từ SQLite."""
        # 1. Update KPIs
        kpis = self.db.get_kpis()
        self.card_high.set_value(str(kpis.get("high_alerts", 0)))
        self.card_med.set_value(str(kpis.get("medium_alerts", 0)))
        self.card_pending.set_value(str(kpis.get("pending_actions", 0)))
        self.card_events.set_value(f"{kpis.get('total_events', 0):,}")

        # 2. Update Table Alerts
        alerts = self.db.list_alerts(limit=8)
        self.table_alerts.setRowCount(len(alerts))

        for row, a in enumerate(alerts):
            ts_str = time.strftime("%H:%M:%S %d/%m", time.localtime(a.get("ts", 0)))
            sev = a.get("severity", "info").upper()
            score = str(a.get("score", 0))
            rule = a.get("rule", "")
            target = a.get("path") or a.get("process") or "-"
            title = a.get("title", "")

            # Item cells
            item_ts = QTableWidgetItem(ts_str)
            item_score = QTableWidgetItem(f"{score}/100")
            item_rule = QTableWidgetItem(rule)
            item_target = QTableWidgetItem(target)
            item_title = QTableWidgetItem(title)

            # Center alignment
            item_ts.setTextAlignment(Qt.AlignCenter)
            item_score.setTextAlignment(Qt.AlignCenter)

            self.table_alerts.setItem(row, 0, item_ts)
            
            # Badge for severity
            badge = StatusBadge(sev, sev.lower())
            self.table_alerts.setCellWidget(row, 1, badge)

            self.table_alerts.setItem(row, 2, item_score)
            self.table_alerts.setItem(row, 3, item_rule)
            self.table_alerts.setItem(row, 4, item_target)
            self.table_alerts.setItem(row, 5, item_title)
