"""Thành phần hàng đợi phê duyệt can thiệp Human-in-the-Loop (Actions Panel)."""
import time
from typing import Any, Callable, Dict, List, Optional

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from app.theme.palette import ACCENT, BG_SURFACE, BORDER

ACTION_NAMES_VI = {
    "quarantine": "Cách ly tệp vào Vault an toàn",
    "block_process": "Dừng tiến trình nghi ngờ (Kill Process)",
    "ask_user": "Yêu cầu người dùng xác nhận",
    "notify": "Chỉ phát cảnh báo",
}


class ActionsPanelWidget(QFrame):
    """Bảng hiển thị hàng đợi các hành động cách ly hoặc dừng tiến trình đang chờ người dùng phê duyệt."""

    action_approved = Signal(int, dict)
    action_rejected = Signal(int)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("Card")
        self.setStyleSheet(
            f"QFrame#Card {{ background-color: {BG_SURFACE}; border: 1px solid {BORDER}; border-left: 4px solid {ACCENT}; border-radius: 8px; }}"
        )
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 10, 16, 10)
        layout.setSpacing(6)

        lbl_hitl = QLabel("⚡ HÀNG ĐỢI PHÊ DUYỆT HÀNH ĐỘNG CAN THIỆP (HUMAN-IN-THE-LOOP)")
        lbl_hitl.setStyleSheet(f"font-size: 12px; font-weight: 700; color: {ACCENT};")
        layout.addWidget(lbl_hitl)

        self.table_pending = QTableWidget()
        self.table_pending.setFixedHeight(110)
        self.table_pending.setColumnCount(6)
        self.table_pending.setHorizontalHeaderLabels([
            "ID", "Thời gian", "Hành động đề xuất", "Đối tượng tác động", "Sự cố liên quan", "Phê duyệt"
        ])
        self.table_pending.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.table_pending.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.table_pending.horizontalHeader().setSectionResizeMode(2, QHeaderView.Interactive)
        self.table_pending.horizontalHeader().setSectionResizeMode(3, QHeaderView.Stretch)
        self.table_pending.horizontalHeader().setSectionResizeMode(4, QHeaderView.Interactive)
        self.table_pending.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeToContents)
        self.table_pending.setColumnWidth(2, 210)
        self.table_pending.setColumnWidth(4, 180)
        self.table_pending.verticalHeader().setVisible(False)
        self.table_pending.setAlternatingRowColors(True)
        self.table_pending.setEditTriggers(QTableWidget.NoEditTriggers)

        layout.addWidget(self.table_pending)

    def update_pending_actions(self, pending: List[Dict[str, Any]]):
        self.table_pending.setRowCount(len(pending))
        for row, act in enumerate(pending):
            aid = str(act.get("id"))
            ts = time.strftime("%H:%M:%S", time.localtime(act.get("timestamp") or act.get("ts", 0)))
            action_code = act.get("action", "")
            action_vi = ACTION_NAMES_VI.get(action_code, action_code)
            target = act.get("target", "-")
            title = act.get("title") or act.get("alert_title") or f"Alert #{act.get('alert_id')}"

            item_id = QTableWidgetItem(aid)
            item_id.setTextAlignment(Qt.AlignCenter)
            item_ts = QTableWidgetItem(ts)
            item_ts.setTextAlignment(Qt.AlignCenter)
            item_act = QTableWidgetItem(action_vi)
            item_tgt = QTableWidgetItem(target)
            item_tgt.setToolTip(target)
            item_title = QTableWidgetItem(title)

            self.table_pending.setItem(row, 0, item_id)
            self.table_pending.setItem(row, 1, item_ts)
            self.table_pending.setItem(row, 2, item_act)
            self.table_pending.setItem(row, 3, item_tgt)
            self.table_pending.setItem(row, 4, item_title)

            btn_widget = QWidget()
            btn_l = QHBoxLayout(btn_widget)
            btn_l.setContentsMargins(4, 2, 4, 2)
            btn_l.setSpacing(6)

            btn_ok = QPushButton("Duyệt")
            btn_ok.setCursor(Qt.PointingHandCursor)
            btn_ok.setStyleSheet(
                "background-color: #065F46; color: #34D399; font-size: 11px; padding: 3px 8px; font-weight: 600;"
            )
            btn_ok.clicked.connect(lambda _, a_id=act.get("id"), a_data=act: self.action_approved.emit(a_id, a_data))

            btn_no = QPushButton("Từ chối")
            btn_no.setCursor(Qt.PointingHandCursor)
            btn_no.setStyleSheet(
                "background-color: #7F1D1D; color: #F87171; font-size: 11px; padding: 3px 8px;"
            )
            btn_no.clicked.connect(lambda _, a_id=act.get("id"): self.action_rejected.emit(a_id))

            btn_l.addWidget(btn_ok)
            btn_l.addWidget(btn_no)
            self.table_pending.setCellWidget(row, 5, btn_widget)
