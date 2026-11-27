"""Thành phần bảng cảnh báo mới nhất thời gian thực (Recent Alerts Log)."""
import time
from typing import Any, Dict, List

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFrame,
    QHeaderView,
    QLabel,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
)

from app.theme.palette import BG_SURFACE, BORDER, TEXT_PRIMARY
from app.ui.components.status_badge import StatusBadge


class RecentAlertsWidget(QFrame):
    """Bảng hiển thị các cảnh báo bảo mật mới nhất."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("Card")
        self.setStyleSheet(
            f"QFrame#Card {{ background-color: {BG_SURFACE}; border: 1px solid {BORDER}; border-radius: 8px; }}"
        )
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 12, 16, 12)
        layout.setSpacing(8)

        lbl_tbl_title = QLabel("CẢNH BÁO & SỰ CỐ MỚI NHẤT (REAL-TIME ALERTS LOG)")
        lbl_tbl_title.setStyleSheet(f"font-size: 12px; font-weight: 700; color: {TEXT_PRIMARY};")
        layout.addWidget(lbl_tbl_title)

        self.table_alerts = QTableWidget()
        self.table_alerts.setColumnCount(6)
        self.table_alerts.setHorizontalHeaderLabels([
            "Thời gian", "Mức độ", "Điểm rủi ro", "Luật vi phạm", "Đối tượng tác động", "Trạng thái"
        ])
        self.table_alerts.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.table_alerts.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.table_alerts.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.table_alerts.horizontalHeader().setSectionResizeMode(3, QHeaderView.Interactive)
        self.table_alerts.horizontalHeader().setSectionResizeMode(4, QHeaderView.Stretch)
        self.table_alerts.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeToContents)
        self.table_alerts.setColumnWidth(3, 190)
        self.table_alerts.verticalHeader().setVisible(False)
        self.table_alerts.setAlternatingRowColors(True)
        self.table_alerts.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table_alerts.setSelectionBehavior(QTableWidget.SelectRows)
        self.table_alerts.setFixedHeight(180)

        layout.addWidget(self.table_alerts)

    def update_alerts(self, alerts: List[Dict[str, Any]]):
        self.table_alerts.setRowCount(len(alerts))
        for row, a in enumerate(alerts):
            ts_str = time.strftime("%H:%M:%S", time.localtime(a.get("ts", 0)))
            sev_str = a.get("severity", "info").upper()
            score_str = f"{a.get('score', 0)}/100"
            rule_str = a.get("rule", "")
            target_str = a.get("path") or a.get("process") or a.get("title") or "-"
            status_str = "Chờ xử lý" if a.get("status") == "open" else "Đã xử lý"

            item_ts = QTableWidgetItem(ts_str)
            item_ts.setTextAlignment(Qt.AlignCenter)
            badge_sev = StatusBadge(sev_str, a.get("severity", "info").lower())
            item_score = QTableWidgetItem(score_str)
            item_score.setTextAlignment(Qt.AlignCenter)
            item_rule = QTableWidgetItem(rule_str)
            item_target = QTableWidgetItem(target_str)
            item_target.setToolTip(target_str)
            badge_st = StatusBadge(status_str, "warning" if a.get("status") == "open" else "safe")

            self.table_alerts.setItem(row, 0, item_ts)
            self.table_alerts.setCellWidget(row, 1, badge_sev)
            self.table_alerts.setItem(row, 2, item_score)
            self.table_alerts.setItem(row, 3, item_rule)
            self.table_alerts.setItem(row, 4, item_target)
            self.table_alerts.setCellWidget(row, 5, badge_st)
