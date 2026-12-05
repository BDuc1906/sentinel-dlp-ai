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
    QTabWidget,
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
    "app_telemetry": "Telemetry ứng dụng giám sát",
    "trusted_telemetry": "Telemetry tiến trình tin cậy",
}


class SystemMonitorPage(QWidget):
    def __init__(self, db_service: DatabaseService, parent=None):
        super().__init__(parent)
        self.db = db_service
        self._last_events_sig = None
        self._last_audit_sig = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(16)

        # 0. Sensor Health & Technical Scope Banner
        diag_card = QFrame()
        diag_card.setObjectName("Card")
        diag_card.setStyleSheet(f"QFrame#Card {{ background-color: {BG_SURFACE}; border: 1px solid {BORDER}; border-radius: 8px; }}")
        diag_layout = QVBoxLayout(diag_card)
        diag_layout.setContentsMargins(16, 10, 16, 10)
        diag_layout.setSpacing(6)

        diag_top = QHBoxLayout()
        lbl_diag_hdr = QLabel("TRẠNG THÁI CẢM BIẾN & GIỚI HẠN GIÁM SÁT THỰC TẾ")
        lbl_diag_hdr.setStyleSheet(f"font-size: 12px; font-weight: 700; color: {ACCENT};")
        diag_top.addWidget(lbl_diag_hdr)
        diag_top.addStretch()
        self.lbl_sensor_summary = QLabel("Đang đọc trạng thái cảm biến...")
        self.lbl_sensor_summary.setStyleSheet(f"font-size: 11px; color: {TEXT_PRIMARY}; font-family: monospace;")
        diag_top.addWidget(self.lbl_sensor_summary)
        diag_layout.addLayout(diag_top)

        self.lbl_sensor_limits = QLabel(
            "Giới hạn kỹ thuật: File Watcher chỉ theo dõi thư mục đã cấu hình + USB di động; "
            "Process Monitor dùng polling psutil.open_files() nên có thể bỏ sót tiến trình tồn tại cực ngắn hoặc bị hệ thống từ chối quyền (AccessDenied); "
            "ứng dụng không sử dụng Kernel MiniFilter Driver và không chặn luồng mạng/clipboard trực tiếp."
        )
        self.lbl_sensor_limits.setWordWrap(True)
        self.lbl_sensor_limits.setStyleSheet(f"font-size: 11px; color: {TEXT_MUTED};")
        diag_layout.addWidget(self.lbl_sensor_limits)
        layout.addWidget(diag_card)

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

        btn_reload = QPushButton("Tải lại")
        from app.theme.icons import get_icon
        btn_reload.setIcon(get_icon("refresh-cw", color=TEXT_PRIMARY, size=16))
        btn_reload.clicked.connect(lambda: self.refresh_events(force=True))
        filter_layout.addWidget(btn_reload)

        layout.addWidget(filter_card)

        # 2. Tab Events + Audit Logs
        self.tabs = QTabWidget()
        self.tabs.setStyleSheet(
            f"QTabWidget::pane {{ border: 1px solid {BORDER}; border-radius: 8px; background-color: {BG_SURFACE}; }}"
            f"QTabBar::tab {{ background-color: #111C2E; color: {TEXT_SECONDARY}; padding: 8px 16px; border-top-left-radius: 6px; border-top-right-radius: 6px; }}"
            f"QTabBar::tab:selected {{ background-color: {BG_SURFACE}; color: {ACCENT}; font-weight: 700; }}"
        )

        # Tab 1: Events Table
        table_card = QFrame()
        table_card.setObjectName("Card")
        table_layout = QVBoxLayout(table_card)
        table_layout.setContentsMargins(16, 12, 16, 12)
        table_layout.setSpacing(10)

        lbl_title = QLabel("NHẬT KÝ SỰ KIỆN THỜI GIAN THỰC (SYSTEM EVENTS)")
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
        self.tabs.addTab(table_card, "Sự kiện cảm biến")

        # Tab 2: Audit Trail Table
        audit_card = QFrame()
        audit_card.setObjectName("Card")
        audit_layout = QVBoxLayout(audit_card)
        audit_layout.setContentsMargins(16, 12, 16, 12)
        audit_layout.setSpacing(10)

        lbl_audit = QLabel("NHẬT KÝ KIỂM TOÁN HÀNH ĐỘNG & AI HARNESS (AUDIT TRAIL)")
        lbl_audit.setStyleSheet(f"font-size: 13px; font-weight: 700; color: {TEXT_PRIMARY};")
        audit_layout.addWidget(lbl_audit)

        self.table_audit = QTableWidget()
        self.table_audit.setColumnCount(7)
        self.table_audit.setHorizontalHeaderLabels([
            "ID", "Thời gian", "Tác nhân", "Hành động", "Đối tượng", "Trạng thái", "Chi tiết"
        ])
        self.table_audit.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.table_audit.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.table_audit.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.table_audit.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeToContents)
        self.table_audit.horizontalHeader().setSectionResizeMode(4, QHeaderView.Interactive)
        self.table_audit.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeToContents)
        self.table_audit.horizontalHeader().setSectionResizeMode(6, QHeaderView.Stretch)
        self.table_audit.setColumnWidth(4, 220)
        self.table_audit.verticalHeader().setVisible(False)
        self.table_audit.setAlternatingRowColors(True)
        self.table_audit.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table_audit.setSelectionBehavior(QTableWidget.SelectRows)
        audit_layout.addWidget(self.table_audit)

        self.tabs.addTab(audit_card, "Kiểm toán AI & HITL")
        layout.addWidget(self.tabs)

    def refresh_events(self, force: bool = False):
        try:
            health = self.db.get_sensor_health_details()
            fw = health.get("file_watcher", {})
            pm = health.get("process_monitor", {})
            usb = health.get("usb_monitor", {})
            pipe = health.get("event_pipeline", {})
            self.lbl_sensor_summary.setText(
                f"FileWatcher: {fw.get('status')} | Process: {pm.get('status')} | "
                f"USB: {usb.get('status')} | Mất sự kiện: {pipe.get('dropped_events', 0)}"
            )
        except Exception:
            pass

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

        sig = (kind, search_kw, len(events), events[0].get("id") if events else None)
        if force or sig != self._last_events_sig:
            self._last_events_sig = sig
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

        self.refresh_audit_logs(force=force)

    def refresh_audit_logs(self, force: bool = False):
        if not hasattr(self.db, "list_audit_logs"):
            return
        audits = self.db.list_audit_logs(limit=200)
        asig = (len(audits), audits[0].get("id") if audits else None)
        if not force and asig == self._last_audit_sig:
            return
        self._last_audit_sig = asig
        self.table_audit.setRowCount(len(audits))
        for row, a in enumerate(audits):
            aid = str(a.get("id", ""))
            ts_str = time.strftime("%H:%M:%S %d/%m", time.localtime(a.get("ts", 0)))
            actor = str(a.get("actor") or "-")
            action = str(a.get("action") or "-")
            target = str(a.get("target") or "-")
            status = str(a.get("status") or "-")
            detail = str(a.get("detail") or "-")

            it_id = QTableWidgetItem(aid)
            it_id.setTextAlignment(Qt.AlignCenter)
            it_ts = QTableWidgetItem(ts_str)
            it_ts.setTextAlignment(Qt.AlignCenter)
            st_level = "danger" if status in ("denied", "failed", "blocked") else ("safe" if status in ("ok", "executed") else "warning")

            self.table_audit.setItem(row, 0, it_id)
            self.table_audit.setItem(row, 1, it_ts)
            self.table_audit.setItem(row, 2, QTableWidgetItem(actor))
            self.table_audit.setItem(row, 3, QTableWidgetItem(action))
            self.table_audit.setItem(row, 4, QTableWidgetItem(target))
            self.table_audit.setCellWidget(row, 5, StatusBadge(status, st_level))
            self.table_audit.setItem(row, 6, QTableWidgetItem(detail))
