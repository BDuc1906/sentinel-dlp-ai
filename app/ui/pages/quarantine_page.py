"""QuarantinePage: Quản lý vùng cách ly an toàn (Secure Isolation Vault)."""
import time
from pathlib import Path
from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMessageBox,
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
    SUCCESS,
    TEXT_MUTED,
    TEXT_PRIMARY,
    TEXT_SECONDARY,
    WARNING,
)
from app.ui.components.status_badge import StatusBadge


class QuarantinePage(QWidget):
    def __init__(self, db_service: DatabaseService, parent=None):
        super().__init__(parent)
        self.db = db_service

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(16)

        # 1. Info Banner
        banner = QFrame()
        banner.setObjectName("Card")
        banner.setStyleSheet(f"QFrame#Card {{ background-color: {BG_SURFACE}; border: 1px solid {BORDER}; border-left: 4px solid #F59E0B; border-radius: 8px; }}")
        b_layout = QVBoxLayout(banner)
        b_layout.setContentsMargins(18, 14, 18, 14)
        b_layout.setSpacing(6)

        b_title_box = QHBoxLayout()
        lbl_vault_icon = QLabel()
        from app.theme.icons import get_icon, get_pixmap
        lbl_vault_icon.setPixmap(get_pixmap("quarantine", color="#F59E0B", size=18))
        lbl_b1 = QLabel("VÙNG CÁCH LY AN TOÀN (ISOLATION VAULT)")
        lbl_b1.setStyleSheet(f"font-size: 13px; font-weight: 700; color: #F59E0B;")
        b_title_box.addWidget(lbl_vault_icon)
        b_title_box.addWidget(lbl_b1)
        b_title_box.addStretch()

        lbl_b2 = QLabel(
            "Các tệp nghi vấn (tệp nén chứa PII, tệp bị đổi đuôi che giấu, tệp nghi ngờ mã hóa Ransomware) "
            "sau khi được phê duyệt sẽ được di chuyển vào vùng cách ly an toàn và ngắt quyền thực thi. "
            "Bạn có thể khôi phục lại vị trí ban đầu bất kỳ lúc nào."
        )
        lbl_b2.setStyleSheet(f"font-size: 12px; color: {TEXT_SECONDARY}; line-height: 1.4;")
        lbl_b2.setWordWrap(True)

        b_layout.addLayout(b_title_box)
        b_layout.addWidget(lbl_b2)
        layout.addWidget(banner)

        # 2. Table of Quarantined Files
        table_card = QFrame()
        table_card.setObjectName("Card")
        table_card.setStyleSheet(f"QFrame#Card {{ background-color: {BG_SURFACE}; border: 1px solid {BORDER}; border-radius: 8px; }}")
        table_layout = QVBoxLayout(table_card)
        table_layout.setContentsMargins(18, 14, 18, 14)
        table_layout.setSpacing(10)

        header_box = QHBoxLayout()
        lbl_table = QLabel("DANH SÁCH TỆP ĐANG BỊ CÁCH LY")
        lbl_table.setStyleSheet(f"font-size: 13px; font-weight: 700; color: {TEXT_PRIMARY};")
        header_box.addWidget(lbl_table)
        header_box.addStretch()

        self.btn_refresh = QPushButton("Làm mới Vault")
        self.btn_refresh.setIcon(get_icon("refresh-cw", color=TEXT_PRIMARY, size=16))
        self.btn_refresh.clicked.connect(self.refresh_vault)
        header_box.addWidget(self.btn_refresh)
        table_layout.addLayout(header_box)

        self.table_vault = QTableWidget()
        self.table_vault.setColumnCount(5)
        self.table_vault.setHorizontalHeaderLabels([
            "Tên tệp trong Vault", "Vị trí gốc ban đầu", "Thời gian cách ly", "Mã SHA-256", "Thao tác"
        ])
        self.table_vault.horizontalHeader().setSectionResizeMode(0, QHeaderView.Interactive)
        self.table_vault.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self.table_vault.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.table_vault.horizontalHeader().setSectionResizeMode(3, QHeaderView.Interactive)
        self.table_vault.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeToContents)
        self.table_vault.setColumnWidth(0, 200)
        self.table_vault.setColumnWidth(3, 160)
        self.table_vault.verticalHeader().setVisible(False)
        self.table_vault.setAlternatingRowColors(True)
        self.table_vault.setEditTriggers(QTableWidget.NoEditTriggers)

        table_layout.addWidget(self.table_vault)
        layout.addWidget(table_card)

        self.refresh_vault()

    def refresh_vault(self):
        items = self.db.get_quarantine_files()
        self.table_vault.setRowCount(len(items))

        for row, it in enumerate(items):
            fname = Path(it.get("file", "")).name
            orig = it.get("original", "-")
            ts_str = time.strftime("%H:%M:%S %d/%m/%Y", time.localtime(it.get("time", 0)))
            sha = it.get("sha256", "-")[:16] + "..." if it.get("sha256") else "-"

            item_fn = QTableWidgetItem(fname)
            item_orig = QTableWidgetItem(orig)
            item_orig.setToolTip(orig)
            item_ts = QTableWidgetItem(ts_str)
            item_ts.setTextAlignment(Qt.AlignCenter)
            item_sha = QTableWidgetItem(sha)
            item_sha.setToolTip(it.get("sha256", ""))

            self.table_vault.setItem(row, 0, item_fn)
            self.table_vault.setItem(row, 1, item_orig)
            self.table_vault.setItem(row, 2, item_ts)
            self.table_vault.setItem(row, 3, item_sha)

            btn_restore = QPushButton("Khôi phục")
            btn_restore.setCursor(Qt.PointingHandCursor)
            btn_restore.setStyleSheet("background-color: #065F46; color: #34D399; font-size: 11px; padding: 4px 10px;")
            btn_restore.clicked.connect(lambda _, f=it.get("file"): self._restore_file(f))
            self.table_vault.setCellWidget(row, 4, btn_restore)

    def _restore_file(self, quarantined_path: str):
        reply = QMessageBox.question(
            self,
            "Xác nhận khôi phục",
            "Bạn có chắc chắn muốn khôi phục tệp này về lại vị trí ban đầu?",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No
        )
        if reply == QMessageBox.Yes:
            try:
                dest = self.db.restore_quarantined_file(quarantined_path)
                QMessageBox.information(self, "Thành công", f"Đã khôi phục tệp an toàn về:\n{dest}")
                self.refresh_vault()
            except Exception as e:
                QMessageBox.critical(self, "Lỗi", f"Không thể khôi phục tệp: {e}")
