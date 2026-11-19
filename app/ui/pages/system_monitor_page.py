"""SystemMonitorPage: Nhật ký giám sát sự kiện hệ thống thời gian thực (Events Audit Log)."""
import json
import time
from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QComboBox,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPushButton,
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
    PRIMARY,
    TEXT_MUTED,
    TEXT_PRIMARY,
    TEXT_SECONDARY,
)
from app.ui.components.status_badge import StatusBadge

EVENT_NAMES_VI = {
    "file_created": "Tạo tệp mới",
    "file_modified": "Sửa đổi nội dung",
    "file_moved": "Đổi tên / di chuyển",
    "file_deleted": "Xóa tệp",
    "usb_inserted": "Cắm thiết bị USB",
    "usb_write": "Ghi tệp ra USB",
    "process_access": "Tiến trình đọc tệp",
    "process_net": "Tiến trình gửi mạng",
}


class SystemMonitorPage(QWidget):
    def __init__(self, db_service: DatabaseService, parent=None):
        super().__init__(parent)
        self.db = db_service

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(16)

        # 1. Filter Bar
        filter_card = QFrame()
        filter_card.setObjectName("Card")
        filter_card.setStyleSheet(f"QFrame#Card {{ background-color: {BG_SURFACE}; border: 1px solid {BORDER}; border-radius: 8px; }}")
        filter_layout = QHBoxLayout(filter_card)
        filter_layout.setContentsMargins(16, 10, 16, 10)
        filter_layout.setSpacing(12)

        lbl_filter = QLabel("LỌC SỰ KIỆN:")
        lbl_filter.setStyleSheet(f"font-size: 12px; font-weight: 700; color: {TEXT_PRIMARY};")
        filter_layout.addWidget(lbl_filter)

        self.cb_kind = QComboBox()
        self.cb_kind.setFixedWidth(200)
        self.cb_kind.addItem("Tất cả loại sự kiện", "all")
        for k, v in EVENT_NAMES_VI.items():
            self.cb_kind.addItem(f"{v} ({k})", k)
        self.cb_kind.currentIndexChanged.connect(self.refresh_events)
        filter_layout.addWidget(self.cb_kind)

        lbl_search = QLabel("Tìm kiếm:")
        lbl_search.setStyleSheet(f"font-size: 12px; color: {TEXT_SECONDARY};")
        filter_layout.addWidget(lbl_search)

        self.txt_search = QLineEdit()
        self.txt_search.setPlaceholderText("Lọc theo tên tệp, đường dẫn hoặc tiến trình...")
        self.txt_search.textChanged.connect(self.refresh_events)
        filter_layout.addWidget(self.txt_search)

        btn_reload = QPushButton("🔄 Tải lại")
        btn_reload.clicked.connect(self.refresh_events)
        filter_layout.addWidget(btn_reload)

        layout.addWidget(filter_card)

        # 2. Events Table
        table_card = QFrame()
        table_card.setObjectName("Card")
        table_card.setStyleSheet(f"QFrame#Card {{ background-color: {BG_SURFACE}; border: 1px solid {BORDER}; border-radius: 8px; }}")
        table_layout = QVBoxLayout(table_card)
        table_layout.setContentsMargins(18, 14, 18, 14)
        table_layout.setSpacing(10)

        lbl_title = QLabel("NHẬT KÝ SỰ KIỆN THỜI GIAN THỰC (SYSTEM AUDIT TRAIL)")
        lbl_title.setStyleSheet(f"font-size: 13px; font-weight: 700; color: {TEXT_PRIMARY};")
        table_layout.addWidget(lbl_title)

        self.table_events = QTableWidget()
        self.table_events.setColumnCount(7)
        self.table_events.setHorizontalHeaderLabels([
            "ID", "Thời gian", "Loại sự kiện", "Tiến trình", "Đường dẫn đối tượng", "Độ nhạy", "Chi tiết kỹ thuật"
        ])
        self.table_events.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.table_events.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.table_events.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.table_events.horizontalHeader().setSectionResizeMode(3, QHeaderView.Interactive)
        self.table_events.horizontalHeader().setSectionResizeMode(4, QHeaderView.Interactive)
        self.table_events.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeToContents)
        self.table_events.horizontalHeader().setSectionResizeMode(6, QHeaderView.Stretch)
        self.table_events.setColumnWidth(3, 160)
        self.table_events.setColumnWidth(4, 250)
        self.table_events.verticalHeader().setVisible(False)
        self.table_events.setAlternatingRowColors(True)
        self.table_events.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table_events.setSelectionBehavior(QTableWidget.SelectRows)

        table_layout.addWidget(self.table_events)
        layout.addWidget(table_card)

    def refresh_events(self):
        kind = self.cb_kind.currentData()
        search_kw = self.txt_search.text().lower().strip()

        events = self.db.list_events(kind=kind, limit=250)
        
        # Lọc theo từ khóa nếu có
        if search_kw:
            events = [
                e for e in events
                if search_kw in (e.get("path") or "").lower()
                or search_kw in (e.get("process") or "").lower()
                or search_kw in (e.get("kind") or "").lower()
            ]

        self.table_events.setRowCount(len(events))

        for row, ev in enumerate(events):
            eid = str(ev.get("id"))
            ts_str = time.strftime("%H:%M:%S %d/%m", time.localtime(ev.get("ts", 0)))
            k = ev.get("kind", "")
            kind_vi = EVENT_NAMES_VI.get(k, k)
            proc = ev.get("process") or "-"
            path = ev.get("path") or "-"
            sens = ev.get("sensitivity", 0)

            # Format detail
            detail_obj = {}
            try:
                detail_obj = json.loads(ev.get("detail") or "{}")
            except Exception:
                pass
            detail_str = json.dumps(detail_obj, ensure_ascii=False) if detail_obj else "-"

            item_id = QTableWidgetItem(eid)
            item_id.setTextAlignment(Qt.AlignCenter)
            item_ts = QTableWidgetItem(ts_str)
            item_ts.setTextAlignment(Qt.AlignCenter)

            badge_kind = StatusBadge(kind_vi, "neutral" if "file" in k else "info")

            item_proc = QTableWidgetItem(proc)
            item_path = QTableWidgetItem(path)
            item_path.setToolTip(path)

            badge_sens = StatusBadge(f"{sens}", "critical" if sens >= 60 else ("warning" if sens > 0 else "neutral"))

            item_det = QTableWidgetItem(detail_str)
            item_det.setToolTip(detail_str)

            self.table_events.setItem(row, 0, item_id)
            self.table_events.setItem(row, 1, item_ts)
            self.table_events.setCellWidget(row, 2, badge_kind)
            self.table_events.setItem(row, 3, item_proc)
            self.table_events.setItem(row, 4, item_path)
            self.table_events.setCellWidget(row, 5, badge_sens)
            self.table_events.setItem(row, 6, item_det)
