"""DataProtectionPage: Quản lý phạm vi bảo vệ dữ liệu và quét tìm dữ liệu nhạy cảm theo yêu cầu."""
import json
from pathlib import Path
from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QProgressBar,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from app.services.settings_service import SettingsService
from app.theme.icons import get_icon
from app.theme.palette import (
    ACCENT,
    BG_SURFACE,
    BORDER,
    PRIMARY,
    SUCCESS,
    TEXT_MUTED,
    TEXT_PRIMARY,
    TEXT_SECONDARY,
    WARNING,
)
from app.ui.components.status_badge import StatusBadge
from app.workers.scan_worker import ScanWorker


class DataProtectionPage(QWidget):
    def __init__(self, settings_service: SettingsService, parent=None):
        super().__init__(parent)
        self.settings = settings_service
        self.worker = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(18)

        # 1. Top Section: Quản lý thư mục giám sát
        top_card = QFrame()
        top_card.setObjectName("Card")
        top_card.setStyleSheet(f"QFrame#Card {{ background-color: {BG_SURFACE}; border: 1px solid {BORDER}; border-radius: 8px; }}")
        top_layout = QVBoxLayout(top_card)
        top_layout.setContentsMargins(18, 14, 18, 14)
        top_layout.setSpacing(12)

        lbl_scope = QLabel("PHẠM VI THƯ MỤC GIÁM SÁT & BẢO VỆ DỮ LIỆU")
        lbl_scope.setStyleSheet(f"font-size: 13px; font-weight: 700; color: {TEXT_PRIMARY};")
        top_layout.addWidget(lbl_scope)

        btn_box = QHBoxLayout()
        self.btn_add_dir = QPushButton("Thêm thư mục bảo vệ")
        self.btn_add_dir.setIcon(get_icon("plus", color="#FFFFFF", size=16))
        self.btn_add_dir.setCursor(Qt.PointingHandCursor)
        self.btn_add_dir.clicked.connect(self._add_folder)

        self.btn_del_dir = QPushButton("Bỏ chọn thư mục")
        self.btn_del_dir.setIcon(get_icon("trash", color="#FFFFFF", size=16))
        self.btn_del_dir.setCursor(Qt.PointingHandCursor)
        self.btn_del_dir.clicked.connect(self._remove_folder)

        self.btn_scan_now = QPushButton("Quét an ninh ngay")
        self.btn_scan_now.setIcon(get_icon("scan-search", color="#FFFFFF", size=16))
        self.btn_scan_now.setCursor(Qt.PointingHandCursor)
        self.btn_scan_now.setStyleSheet(f"""
            QPushButton {{
                background-color: {PRIMARY};
                color: #FFFFFF;
                font-weight: 700;
                padding: 7px 18px;
                border-radius: 6px;
            }}
            QPushButton:hover {{
                background-color: #2563EB;
            }}
        """)
        self.btn_scan_now.clicked.connect(self._toggle_scan)

        btn_box.addWidget(self.btn_add_dir)
        btn_box.addWidget(self.btn_del_dir)
        btn_box.addStretch()
        btn_box.addWidget(self.btn_scan_now)
        top_layout.addLayout(btn_box)

        self.list_dirs = QListWidget()
        self.list_dirs.setFixedHeight(75)
        self.list_dirs.setStyleSheet(f"background-color: #0D1828; border: 1px solid {BORDER}; border-radius: 6px;")
        top_layout.addWidget(self.list_dirs)

        # Cấu hình thư mục loại trừ minh bạch (Exclude Dirs)
        excl_hdr = QHBoxLayout()
        lbl_excl = QLabel("THƯ MỤC LOẠI TRỪ MINH BẠCH (EXCLUDE DIRS)")
        lbl_excl.setStyleSheet(f"font-size: 11px; font-weight: 700; color: {TEXT_SECONDARY};")
        excl_hdr.addWidget(lbl_excl)
        excl_hdr.addStretch()

        self.btn_add_excl = QPushButton("Thêm loại trừ")
        self.btn_add_excl.setIcon(get_icon("plus", color=TEXT_PRIMARY, size=14))
        self.btn_add_excl.setCursor(Qt.PointingHandCursor)
        self.btn_add_excl.clicked.connect(self._add_exclude_folder)

        self.btn_del_excl = QPushButton("Bỏ loại trừ")
        self.btn_del_excl.setIcon(get_icon("trash", color=TEXT_PRIMARY, size=14))
        self.btn_del_excl.setCursor(Qt.PointingHandCursor)
        self.btn_del_excl.clicked.connect(self._remove_exclude_folder)

        excl_hdr.addWidget(self.btn_add_excl)
        excl_hdr.addWidget(self.btn_del_excl)
        top_layout.addLayout(excl_hdr)

        self.list_exclude_dirs = QListWidget()
        self.list_exclude_dirs.setFixedHeight(58)
        self.list_exclude_dirs.setStyleSheet(f"background-color: #0D1828; border: 1px solid {BORDER}; border-radius: 6px;")
        top_layout.addWidget(self.list_exclude_dirs)

        lbl_scope_note = QLabel(
            "Phạm vi thực tế: chỉ giám sát các thư mục bảo vệ ở trên và ổ USB di động (bỏ qua thư mục loại trừ, vùng cách ly và tệp DB/log nội bộ). "
            "Khởi động lại Agent sau khi thay đổi danh sách thư mục để Watchdog áp dụng."
        )
        lbl_scope_note.setWordWrap(True)
        lbl_scope_note.setStyleSheet(f"font-size: 11px; color: {TEXT_MUTED};")
        top_layout.addWidget(lbl_scope_note)

        # Progress bar
        self.progress_bar = QProgressBar()
        self.progress_bar.setFixedHeight(12)
        self.progress_bar.setVisible(False)
        top_layout.addWidget(self.progress_bar)

        self.lbl_scan_status = QLabel("Trạng thái: Sẵn sàng quét.")
        self.lbl_scan_status.setStyleSheet(f"color: {TEXT_SECONDARY}; font-size: 12px;")
        top_layout.addWidget(self.lbl_scan_status)

        layout.addWidget(top_card)

        # 2. Bottom Section: Kết quả phát hiện tệp chứa dữ liệu nhạy cảm
        bottom_card = QFrame()
        bottom_card.setObjectName("Card")
        bottom_card.setStyleSheet(f"QFrame#Card {{ background-color: {BG_SURFACE}; border: 1px solid {BORDER}; border-radius: 8px; }}")
        bottom_layout = QVBoxLayout(bottom_card)
        bottom_layout.setContentsMargins(18, 14, 18, 14)
        bottom_layout.setSpacing(10)

        lbl_findings = QLabel("KẾT QUẢ PHÁT HIỆN DỮ LIỆU NHẠY CẢM (ZERO RAW LEAK)")
        lbl_findings.setStyleSheet(f"font-size: 13px; font-weight: 700; color: {TEXT_PRIMARY};")
        bottom_layout.addWidget(lbl_findings)

        self.table_findings = QTableWidget()
        self.table_findings.setColumnCount(5)
        self.table_findings.setHorizontalHeaderLabels([
            "Tên tệp", "Định dạng", "Điểm nhạy cảm", "Dữ liệu nhận diện (Số lượng)", "Mẫu dữ liệu đã che (Masked)"
        ])
        self.table_findings.horizontalHeader().setSectionResizeMode(0, QHeaderView.Interactive)
        self.table_findings.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.table_findings.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.table_findings.horizontalHeader().setSectionResizeMode(3, QHeaderView.Interactive)
        self.table_findings.horizontalHeader().setSectionResizeMode(4, QHeaderView.Stretch)
        self.table_findings.setColumnWidth(0, 240)
        self.table_findings.setColumnWidth(3, 260)
        self.table_findings.verticalHeader().setVisible(False)
        self.table_findings.setAlternatingRowColors(True)
        self.table_findings.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table_findings.setSelectionBehavior(QTableWidget.SelectRows)

        bottom_layout.addWidget(self.table_findings)
        layout.addWidget(bottom_card)

        self.refresh_dirs()

    def refresh_dirs(self):
        self.list_dirs.clear()
        self.list_exclude_dirs.clear()
        cfg = self.settings.get_config()
        for d in cfg.get("watch_dirs", []):
            exists = Path(d).is_dir()
            suffix = "" if exists else "  [KHÔNG TỒN TẠI]"
            item = QListWidgetItem(get_icon("folder", color=ACCENT if exists else WARNING, size=18), f"{d}{suffix}")
            item.setData(Qt.UserRole, d)
            self.list_dirs.addItem(item)

        for ex in cfg.get("exclude_dirs", []):
            item = QListWidgetItem(get_icon("folder", color=TEXT_MUTED, size=16), ex)
            item.setData(Qt.UserRole, ex)
            self.list_exclude_dirs.addItem(item)

    def _add_folder(self):
        folder = QFileDialog.getExistingDirectory(self, "Chọn thư mục bảo vệ")
        if folder:
            self.settings.add_watch_dir(folder)
            self.refresh_dirs()

    def _remove_folder(self):
        item = self.list_dirs.currentItem()
        if item:
            folder = item.data(Qt.UserRole) or item.text().strip()
            self.settings.remove_watch_dir(folder)
            self.refresh_dirs()

    def _add_exclude_folder(self):
        folder = QFileDialog.getExistingDirectory(self, "Chọn thư mục loại trừ giám sát")
        if folder:
            self.settings.add_exclude_dir(folder)
            self.refresh_dirs()

    def _remove_exclude_folder(self):
        item = self.list_exclude_dirs.currentItem()
        if item:
            folder = item.data(Qt.UserRole) or item.text().strip()
            self.settings.remove_exclude_dir(folder)
            self.refresh_dirs()

    def _toggle_scan(self):
        if self.worker and self.worker.isRunning():
            self.worker.cancel()
            self.btn_scan_now.setText("Quét an ninh ngay")
            self.btn_scan_now.setIcon(get_icon("scan-search", color="#FFFFFF", size=16))
            self.lbl_scan_status.setText("Trạng thái: Đã hủy quét.")
            self.progress_bar.setVisible(False)
            return

        cfg = self.settings.get_config()
        dirs = cfg.get("watch_dirs", [])
        if not dirs:
            self.lbl_scan_status.setText("Chưa có thư mục nào trong danh sách bảo vệ!")
            return

        self.table_findings.setRowCount(0)
        self.progress_bar.setValue(0)
        self.progress_bar.setVisible(True)
        self.btn_scan_now.setText("Dừng quét")
        self.btn_scan_now.setIcon(get_icon("x", color="#FFFFFF", size=16))
        self.lbl_scan_status.setText("Đang chuẩn bị quét danh sách tệp...")

        self.worker = ScanWorker(
            dirs,
            max_file_mb=cfg.get("max_file_mb", 20),
            exclude_dirs=cfg.get("exclude_dirs", []),
        )
        self.worker.progress.connect(self._on_progress)
        self.worker.finding.connect(self._on_finding)
        self.worker.scan_finished.connect(self._on_finished)
        self.worker.error.connect(self._on_error)
        self.worker.start()

    def _on_progress(self, current: int, total: int, fpath: str):
        if total > 0:
            pct = int((current / total) * 100)
            self.progress_bar.setValue(pct)
            fname = Path(fpath).name
            self.lbl_scan_status.setText(f"Đang quét ({current}/{total}): {fname}")

    def _on_finding(self, f: dict):
        row = self.table_findings.rowCount()
        self.table_findings.insertRow(row)

        fname = f.get("filename", "")
        ext = f.get("ext", "").upper()
        sens = f.get("sensitivity", 0)
        pii = f.get("pii", {})
        samples = f.get("samples", {})

        pii_str = ", ".join(f"{k}: {v}" for k, v in pii.items() if v > 0)
        smp_parts = []
        for k, vals in samples.items():
            if vals:
                smp_parts.append(f"{k}: {' | '.join(vals)}")
        smp_str = "; ".join(smp_parts)

        item_fn = QTableWidgetItem(fname)
        item_fn.setToolTip(f.get("path", ""))
        item_ext = QTableWidgetItem(ext)
        item_ext.setTextAlignment(Qt.AlignCenter)
        
        badge_sens = StatusBadge(f"{sens}/100", "critical" if sens >= 60 else "warning")

        item_pii = QTableWidgetItem(pii_str)
        item_smp = QTableWidgetItem(smp_str)
        item_smp.setToolTip(smp_str)

        self.table_findings.setItem(row, 0, item_fn)
        self.table_findings.setItem(row, 1, item_ext)
        self.table_findings.setCellWidget(row, 2, badge_sens)
        self.table_findings.setItem(row, 3, item_pii)
        self.table_findings.setItem(row, 4, item_smp)

    def _on_finished(self, total: int, findings: int):
        self.progress_bar.setValue(100)
        self.btn_scan_now.setText("Quét an ninh ngay")
        self.btn_scan_now.setIcon(get_icon("scan-search", color="#FFFFFF", size=16))
        self.lbl_scan_status.setText(f"Hoàn thành: Đã quét {total} tệp, phát hiện {findings} tệp có dữ liệu nhạy cảm.")

    def _on_error(self, err: str):
        self.btn_scan_now.setText("Quét an ninh ngay")
        self.btn_scan_now.setIcon(get_icon("scan-search", color="#FFFFFF", size=16))
        self.lbl_scan_status.setText(f"Lỗi: {err}")
