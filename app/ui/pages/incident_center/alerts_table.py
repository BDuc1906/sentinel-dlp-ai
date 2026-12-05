"""Thành phần bảng lọc và tìm kiếm danh sách sự cố (Alerts Triage Table)."""
from typing import Any, Dict, List, Optional

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QComboBox,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
)

from app.theme.palette import ACCENT, BG_SURFACE, BORDER, TEXT_PRIMARY
from app.ui.components.empty_state import EmptyStateWidget
from app.ui.components.status_badge import StatusBadge


class AlertsTableWidget(QFrame):
    """Khung lọc và hiển thị danh sách sự cố an ninh."""

    filter_changed = Signal()
    alert_selected = Signal(int)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("Card")
        self.setStyleSheet(
            f"QFrame#Card {{ background-color: {BG_SURFACE}; border: 1px solid {BORDER}; border-radius: 8px; }}"
        )
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(8)

        lbl_list = QLabel("DANH SÁCH SỰ CỐ AN NINH (INCIDENT TRIAGE)")
        lbl_list.setStyleSheet(f"font-size: 12px; font-weight: 700; color: {TEXT_PRIMARY};")
        layout.addWidget(lbl_list)

        # Thanh tìm kiếm và bộ lọc đa tiêu chí
        filter_box = QHBoxLayout()
        filter_box.setSpacing(6)

        self.txt_search = QLineEdit()
        self.txt_search.setPlaceholderText("Tìm theo ID, tệp tin, tiến trình, quy tắc...")
        self.txt_search.setStyleSheet(f"""
            QLineEdit {{
                background-color: #0D1828;
                color: {TEXT_PRIMARY};
                border: 1px solid {BORDER};
                border-radius: 4px;
                padding: 4px 8px;
                font-size: 11px;
            }}
            QLineEdit:focus {{
                border-color: {ACCENT};
            }}
        """)
        self.txt_search.textChanged.connect(self.filter_changed.emit)
        filter_box.addWidget(self.txt_search, stretch=5)

        self.cb_severity = QComboBox()
        self.cb_severity.addItem("Tất cả mức", "all")
        self.cb_severity.addItem("Critical", "critical")
        self.cb_severity.addItem("High", "high")
        self.cb_severity.addItem("Medium", "medium")
        self.cb_severity.addItem("Low", "low")
        self.cb_severity.setStyleSheet("font-size: 11px; padding: 3px 6px;")
        self.cb_severity.currentIndexChanged.connect(self.filter_changed.emit)
        filter_box.addWidget(self.cb_severity, stretch=3)

        self.cb_status = QComboBox()
        self.cb_status.addItem("Tất cả trạng thái", "all")
        self.cb_status.addItem("Chờ xử lý (open)", "open")
        self.cb_status.addItem("Đã xử lý (handled)", "handled")
        self.cb_status.addItem("Bỏ qua", "dismissed")
        self.cb_status.addItem("Báo động giả", "false_positive")
        self.cb_status.setStyleSheet("font-size: 11px; padding: 3px 6px;")
        self.cb_status.currentIndexChanged.connect(self.filter_changed.emit)
        filter_box.addWidget(self.cb_status, stretch=3)

        layout.addLayout(filter_box)

        # Bảng hiển thị
        self.table_alerts = QTableWidget()
        self.table_alerts.setColumnCount(5)
        self.table_alerts.setHorizontalHeaderLabels([
            "ID", "Mức độ", "Điểm", "Luật vi phạm", "Tiêu đề sự cố"
        ])
        self.table_alerts.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.table_alerts.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.table_alerts.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.table_alerts.horizontalHeader().setSectionResizeMode(3, QHeaderView.Interactive)
        self.table_alerts.horizontalHeader().setSectionResizeMode(4, QHeaderView.Stretch)
        self.table_alerts.setColumnWidth(3, 170)
        self.table_alerts.verticalHeader().setVisible(False)
        self.table_alerts.setAlternatingRowColors(True)
        self.table_alerts.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table_alerts.setSelectionBehavior(QTableWidget.SelectRows)
        self.table_alerts.setSortingEnabled(True)
        self.table_alerts.itemSelectionChanged.connect(self._on_selection_changed)

        layout.addWidget(self.table_alerts)

        self.empty_alerts = EmptyStateWidget(
            icon="shield-check",
            title="Không có sự cố nào phù hợp",
            description="Không tìm thấy bản ghi nào khớp với điều kiện tìm kiếm hoặc bộ lọc hiện tại.",
        )
        self.empty_alerts.setVisible(False)
        layout.addWidget(self.empty_alerts)

    def get_filter_params(self) -> Dict[str, Any]:
        return {
            "status": self.cb_status.currentData(),
            "severity": self.cb_severity.currentData(),
            "search_text": self.txt_search.text().strip(),
        }

    def update_alerts(self, alerts: List[Dict[str, Any]]):
        if not alerts:
            self.table_alerts.setVisible(False)
            self.empty_alerts.setVisible(True)
            return

        self.table_alerts.setSortingEnabled(False)
        self.table_alerts.setVisible(True)
        self.empty_alerts.setVisible(False)
        self.table_alerts.setRowCount(len(alerts))

        for row, a in enumerate(alerts):
            aid = str(a.get("id"))
            sev_str = a.get("severity", "info").upper()
            score = str(a.get("score", 0))
            rule = a.get("rule", "")
            title = a.get("title", "")

            item_id = QTableWidgetItem(aid)
            item_id.setTextAlignment(Qt.AlignCenter)
            badge_sev = StatusBadge(sev_str, sev_str.lower())
            item_score = QTableWidgetItem(f"{score}/100")
            item_score.setTextAlignment(Qt.AlignCenter)
            item_rule = QTableWidgetItem(rule)
            item_title = QTableWidgetItem(title)

            self.table_alerts.setItem(row, 0, item_id)
            self.table_alerts.setCellWidget(row, 1, badge_sev)
            self.table_alerts.setItem(row, 2, item_score)
            self.table_alerts.setItem(row, 3, item_rule)
            self.table_alerts.setItem(row, 4, item_title)

        self.table_alerts.setSortingEnabled(True)

    def _on_selection_changed(self):
        rows = self.table_alerts.selectionModel().selectedRows()
        if not rows:
            return
        row = rows[0].row()
        aid_item = self.table_alerts.item(row, 0)
        if aid_item:
            self.alert_selected.emit(int(aid_item.text()))
