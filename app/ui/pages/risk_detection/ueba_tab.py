"""Tab phân hệ Trí tuệ nhân tạo UEBA & Quản lý vòng đời mô hình (UEBA Machine Learning Center)."""
import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QProgressBar,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from app.theme.icons import get_icon
from app.theme.palette import (
    ACCENT,
    BG_SURFACE,
    BORDER,
    TEXT_MUTED,
    TEXT_PRIMARY,
    TEXT_SECONDARY,
)
from app.ui.components.empty_state import EmptyStateWidget
from app.ui.components.risk_gauge import RiskScoreGauge
from app.ui.components.status_badge import StatusBadge
from app.ui.components.toast import ToastNotification
from app.workers.ueba_worker import UEBAWorker
from .model_status import ModelStatusWidget


class UebaTabWidget(QWidget):
    """Tab tích hợp KPI, đồng hồ đo rủi ro hành vi, bộ điều khiển huấn luyện và lịch sử cảnh báo R11."""

    def __init__(self, db_path: str, parent=None):
        super().__init__(parent)
        self.db_path = db_path
        self._ueba_worker: Optional[UEBAWorker] = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(14)

        # 1. KPI Trạng thái mô hình
        self.model_status = ModelStatusWidget()
        layout.addWidget(self.model_status)

        # 2. Hàng giữa: Risk Gauge & Quản lý vòng đời mô hình
        middle_row = QHBoxLayout()
        middle_row.setSpacing(14)

        # 2A. Risk Score Gauge Card
        gauge_card = QFrame()
        gauge_card.setObjectName("Card")
        gauge_card.setStyleSheet(
            f"QFrame#Card {{ background-color: {BG_SURFACE}; border: 1px solid {BORDER}; border-radius: 8px; }}"
        )
        gauge_layout = QVBoxLayout(gauge_card)
        gauge_layout.setContentsMargins(14, 12, 14, 12)
        gauge_layout.setSpacing(6)

        lbl_g_title = QLabel("ĐIỂM RỦI RO HÀNH VI TỔNG HỢP")
        lbl_g_title.setStyleSheet(f"font-size: 11px; font-weight: 700; color: {TEXT_SECONDARY};")
        gauge_layout.addWidget(lbl_g_title)

        self.risk_gauge = RiskScoreGauge(score=15, title="UEBA BEHAVIOR ANOMALY", parent=gauge_card)
        gauge_layout.addWidget(self.risk_gauge, alignment=Qt.AlignCenter)
        middle_row.addWidget(gauge_card, stretch=4)

        # 2B. Model Lifecycle Management Card
        mgmt_card = QFrame()
        mgmt_card.setObjectName("Card")
        mgmt_card.setStyleSheet(
            f"QFrame#Card {{ background-color: {BG_SURFACE}; border: 1px solid {BORDER}; border-radius: 8px; }}"
        )
        mgmt_layout = QVBoxLayout(mgmt_card)
        mgmt_layout.setContentsMargins(16, 14, 16, 14)
        mgmt_layout.setSpacing(10)

        lbl_mgmt = QLabel("QUẢN LÝ VÒNG ĐỜI MÔ HÌNH (CONTINUOUS LEARNING)")
        lbl_mgmt.setStyleSheet(f"font-size: 12px; font-weight: 700; color: {ACCENT};")
        mgmt_layout.addWidget(lbl_mgmt)

        lbl_desc = QLabel(
            "Mô hình học máy Isolation Forest học quy luật thao tác tệp, tốc độ truy cập và chu kỳ thời gian. "
            "Bạn có thể khởi tạo tập mẫu giả lập hoặc huấn luyện từ các sự kiện thực tế trong cơ sở dữ liệu."
        )
        lbl_desc.setWordWrap(True)
        lbl_desc.setStyleSheet(f"font-size: 11px; color: {TEXT_SECONDARY}; line-height: 1.3;")
        mgmt_layout.addWidget(lbl_desc)

        # Buttons Grid
        btn_grid = QGridLayout()
        btn_grid.setSpacing(8)

        self.btn_bootstrap = QPushButton("Khởi tạo 1200 mẫu Bootstrap")
        self.btn_bootstrap.setIcon(get_icon("database"))
        self.btn_bootstrap.setCursor(Qt.PointingHandCursor)
        self.btn_bootstrap.setStyleSheet(
            f"QPushButton {{ background-color: #1E2D43; color: {TEXT_PRIMARY}; border: 1px solid {BORDER}; border-radius: 6px; padding: 7px; }} QPushButton:hover {{ background-color: #2A3A52; color: {ACCENT}; }}"
        )
        self.btn_bootstrap.clicked.connect(lambda: self._run_worker("bootstrap_train"))

        self.btn_train_db = QPushButton("Huấn luyện từ sự kiện thật (DB)")
        self.btn_train_db.setIcon(get_icon("play", color="#34D399"))
        self.btn_train_db.setCursor(Qt.PointingHandCursor)
        self.btn_train_db.setStyleSheet(
            "QPushButton {{ background-color: #065F46; color: #34D399; border: 1px solid #059669; border-radius: 6px; padding: 7px; font-weight: 600; }} QPushButton:hover {{ background-color: #047857; color: #FFFFFF; }}"
        )
        self.btn_train_db.clicked.connect(lambda: self._run_worker("train_from_db"))

        self.btn_eval = QPushButton("Kiểm định 100 kịch bản")
        self.btn_eval.setIcon(get_icon("shield-check"))
        self.btn_eval.setCursor(Qt.PointingHandCursor)
        self.btn_eval.setStyleSheet(
            f"QPushButton {{ background-color: #1E2D43; color: {TEXT_PRIMARY}; border: 1px solid {BORDER}; border-radius: 6px; padding: 7px; }} QPushButton:hover {{ background-color: #2A3A52; color: {ACCENT}; }}"
        )
        self.btn_eval.clicked.connect(lambda: self._run_worker("evaluate_benchmark"))

        self.btn_reload = QPushButton("Nạp lại mô hình")
        self.btn_reload.setIcon(get_icon("refresh-cw"))
        self.btn_reload.setCursor(Qt.PointingHandCursor)
        self.btn_reload.setStyleSheet(
            f"QPushButton {{ background-color: #1E2D43; color: {TEXT_PRIMARY}; border: 1px solid {BORDER}; border-radius: 6px; padding: 7px; }} QPushButton:hover {{ background-color: #2A3A52; color: {ACCENT}; }}"
        )
        self.btn_reload.clicked.connect(lambda: self._run_worker("reload_model"))

        btn_grid.addWidget(self.btn_bootstrap, 0, 0)
        btn_grid.addWidget(self.btn_train_db, 0, 1)
        btn_grid.addWidget(self.btn_eval, 1, 0)
        btn_grid.addWidget(self.btn_reload, 1, 1)
        mgmt_layout.addLayout(btn_grid)

        # Progress bar
        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_bar.setFixedHeight(12)
        self.progress_bar.setTextVisible(False)
        self.progress_bar.setStyleSheet(f"""
            QProgressBar {{ background-color: #0D1828; border: 1px solid {BORDER}; border-radius: 4px; }}
            QProgressBar::chunk {{ background-color: {ACCENT}; border-radius: 3px; }}
        """)
        mgmt_layout.addWidget(self.progress_bar)

        self.lbl_worker_status = QLabel("Mô hình đang ở trạng thái giám sát ổn định.")
        self.lbl_worker_status.setStyleSheet(f"font-size: 11px; color: {TEXT_MUTED};")
        mgmt_layout.addWidget(self.lbl_worker_status)

        middle_row.addWidget(mgmt_card, stretch=6)
        layout.addLayout(middle_row)

        # 3. Lịch sử cảnh báo R11 (Anomaly Detection History)
        anom_card = QFrame()
        anom_card.setObjectName("Card")
        anom_card.setStyleSheet(
            f"QFrame#Card {{ background-color: {BG_SURFACE}; border: 1px solid {BORDER}; border-radius: 8px; }}"
        )
        anom_layout = QVBoxLayout(anom_card)
        anom_layout.setContentsMargins(16, 12, 16, 12)
        anom_layout.setSpacing(8)

        lbl_anom = QLabel("NHẬT KÝ PHÁT HIỆN HÀNH VI LỆCH CHUẨN (R11_UEBA_ANOMALY)")
        lbl_anom.setStyleSheet(f"font-size: 12px; font-weight: 700; color: {TEXT_PRIMARY};")
        anom_layout.addWidget(lbl_anom)

        self.table_anom = QTableWidget()
        self.table_anom.setColumnCount(5)
        self.table_anom.setHorizontalHeaderLabels([
            "Thời gian", "Điểm rủi ro", "Mức độ", "Mục tiêu vi phạm", "Giải thích đặc trưng lệch chuẩn"
        ])
        self.table_anom.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.table_anom.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.table_anom.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.table_anom.horizontalHeader().setSectionResizeMode(3, QHeaderView.Interactive)
        self.table_anom.horizontalHeader().setSectionResizeMode(4, QHeaderView.Stretch)
        self.table_anom.setColumnWidth(3, 200)
        self.table_anom.verticalHeader().setVisible(False)
        self.table_anom.setAlternatingRowColors(True)
        self.table_anom.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table_anom.setSelectionBehavior(QTableWidget.SelectRows)
        self.table_anom.setFixedHeight(180)
        anom_layout.addWidget(self.table_anom)

        # Empty state widget
        self.empty_anom = EmptyStateWidget(
            icon="shield-check",
            title="Chưa ghi nhận hành vi lệch chuẩn nghiêm trọng",
            description="Mô hình UEBA chưa phát hiện bất thường vượt ngưỡng. Các thao tác đều tuân thủ hành vi nền bình thường.",
        )
        anom_layout.addWidget(self.empty_anom)

        layout.addWidget(anom_card)

    def update_anomalies(self, anoms: List[Dict[str, Any]]):
        if not anoms:
            self.table_anom.setVisible(False)
            self.empty_anom.setVisible(True)
            self.risk_gauge.set_score(12)
            return

        self.table_anom.setVisible(True)
        self.empty_anom.setVisible(False)
        self.table_anom.setRowCount(len(anoms))

        max_score = 0
        for row, a in enumerate(anoms):
            score = a.get("score", 0)
            if score > max_score:
                max_score = score
            sev = a.get("severity", "medium")
            ts = a.get("timestamp") or str(a.get("ts", ""))
            target = a.get("target") or a.get("path") or "Hành vi người dùng"
            details = a.get("details") or a.get("explanation") or "Lệch chuẩn tần suất hoặc thời gian truy cập"

            item_ts = QTableWidgetItem(str(ts)[:19])
            item_score = QTableWidgetItem(f"{score}/100")
            item_score.setTextAlignment(Qt.AlignCenter)
            badge_sev = StatusBadge(sev.upper(), sev.lower())
            item_target = QTableWidgetItem(str(target))
            item_details = QTableWidgetItem(str(details))

            self.table_anom.setItem(row, 0, item_ts)
            self.table_anom.setItem(row, 1, item_score)
            self.table_anom.setCellWidget(row, 2, badge_sev)
            self.table_anom.setItem(row, 3, item_target)
            self.table_anom.setItem(row, 4, item_details)

        self.risk_gauge.set_score(max(15, max_score))

    def _run_worker(self, action: str):
        if self._ueba_worker and self._ueba_worker.isRunning():
            return

        self._set_buttons_enabled(False)
        self.progress_bar.setValue(5)

        self._ueba_worker = UEBAWorker(action=action, db_path=self.db_path, parent=self)
        self._ueba_worker.progress.connect(self._on_worker_progress)
        self._ueba_worker.finished.connect(self._on_worker_finished)
        self._ueba_worker.error.connect(self._on_worker_error)
        self._ueba_worker.start()

    def _set_buttons_enabled(self, enabled: bool):
        self.btn_bootstrap.setEnabled(enabled)
        self.btn_train_db.setEnabled(enabled)
        self.btn_eval.setEnabled(enabled)
        self.btn_reload.setEnabled(enabled)

    def _on_worker_progress(self, val: int, msg: str):
        self.progress_bar.setValue(val)
        self.lbl_worker_status.setText(msg)

    def _on_worker_finished(self, res: dict):
        self._set_buttons_enabled(True)
        self.progress_bar.setValue(100)
        self.lbl_worker_status.setText(res.get("msg", "Tác vụ hoàn tất thành công!"))

        # Báo cho parent làm mới toàn bộ dữ liệu
        parent_page = self.parent()
        while parent_page and not hasattr(parent_page, "refresh_all"):
            parent_page = parent_page.parent()
        if parent_page and hasattr(parent_page, "refresh_all"):
            parent_page.refresh_all()

        toast = ToastNotification(self.window(), "UEBA Machine Learning", res.get("msg", "Thành công"), "success")
        toast.show_toast()

    def _on_worker_error(self, err: str):
        self._set_buttons_enabled(True)
        self.progress_bar.setValue(0)
        self.lbl_worker_status.setText(f"Lỗi: {err}")

        toast = ToastNotification(self.window(), "Lỗi Mô hình UEBA", err, "critical")
        toast.show_toast()
