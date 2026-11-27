"""RiskDetectionPage: Trung tâm trí tuệ nhân tạo UEBA & Danh mục luật phòng vệ an ninh (R01 - R11).
Tích hợp giao diện điều hành mô hình học máy Isolation Forest, hiển thị đặc trưng hành vi và quản lý vòng đời mô hình.
"""
import json
from pathlib import Path
from typing import Any, Dict, Optional

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from app.services.database_service import DatabaseService
from app.theme.palette import (
    ACCENT,
    BG_MAIN,
    BG_SURFACE,
    BORDER,
    CRITICAL,
    INFO,
    PRIMARY,
    SUCCESS,
    TEXT_MUTED,
    TEXT_PRIMARY,
    TEXT_SECONDARY,
    WARNING,
)
from app.ui.components.empty_state import EmptyStateWidget
from app.ui.components.metric_card import MetricCard
from app.ui.components.risk_gauge import RiskScoreGauge
from app.ui.components.status_badge import StatusBadge
from app.ui.components.toast import ToastNotification
from app.workers.ueba_worker import UEBAWorker

RULE_CATALOG = [
    ("R01", "R01_SENSITIVE_FILE", "Tạo tệp chứa nhiều dữ liệu nhạy cảm", "Rule Engine", "Notify", "info"),
    ("R02", "R02_SENSITIVE_TO_USB", "Ghi tệp nhạy cảm ra thiết bị ngoại vi USB", "Rule Engine", "Ask User", "warning"),
    ("R03", "R03_MASS_USB_COPY", "Sao chép hàng loạt tệp ra USB trong thời gian ngắn", "Velocity Check", "Ask User", "warning"),
    ("R04", "R04_ARCHIVE_SENSITIVE", "Tạo tệp nén (zip/rar/7z) chứa dữ liệu nhạy cảm", "Data Pipeline", "Quarantine", "critical"),
    ("R05", "R05_MASS_FILE_ACCESS", "Tiến trình lạ truy cập đồng thời hàng loạt tệp", "Process Sensor", "Block Process", "critical"),
    ("R06", "R06_EXTENSION_DISGUISE", "Đổi đuôi tệp nhạy cảm sang đuôi che giấu (.dat/.tmp)", "Disguise Detector", "Quarantine", "critical"),
    ("R07", "R07_RANSOM_LIKE_RENAME", "Hàng loạt tệp bị đổi sang cùng đuôi lạ (Nghi Ransomware)", "Ransomware Rule", "Ask User", "critical"),
    ("R08", "R08_MASS_DELETE", "Xóa hàng loạt tệp trong thời gian ngắn", "Velocity Check", "Ask User", "warning"),
    ("R09", "R09_NET_WITH_FILES", "Tiến trình lạ vừa đọc tệp vừa mở socket ra ngoài mạng", "Network Sensor", "Block Process", "critical"),
    ("R10", "R10_HIGH_ENTROPY_ENCRYPTED", "Tệp có độ hỗn loạn Shannon Entropy cao (>7.6/8.0)", "Shannon Entropy", "Ask User", "critical"),
    ("R11", "R11_UEBA_ANOMALY", "Hành vi bất thường ngoài quy luật nền (Isolation Forest)", "UEBA ML Engine", "Ask User", "warning"),
]


class RiskDetectionPage(QWidget):
    """Trang quản lý Động cơ rủi ro kết hợp và Hệ thống phân tích hành vi người dùng UEBA."""

    def __init__(self, db_service: DatabaseService, parent=None):
        super().__init__(parent)
        self.db = db_service
        self._ueba_worker: Optional[UEBAWorker] = None

        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(20, 16, 20, 16)
        main_layout.setSpacing(12)

        # Tab Widget phân chia 2 phân hệ rõ ràng
        self.tabs = QTabWidget()
        self.tabs.setStyleSheet(f"""
            QTabWidget::pane {{
                border: 1px solid {BORDER};
                background: {BG_MAIN};
                border-radius: 8px;
            }}
            QTabBar::tab {{
                background: #111C2E;
                color: {TEXT_SECONDARY};
                padding: 8px 18px;
                border-top-left-radius: 6px;
                border-top-right-radius: 6px;
                font-weight: 600;
                font-size: 12px;
                margin-right: 4px;
            }}
            QTabBar::tab:selected {{
                background: {BG_SURFACE};
                color: {ACCENT};
                border-bottom: 2px solid {ACCENT};
            }}
            QTabBar::tab:hover {{
                color: {TEXT_PRIMARY};
            }}
        """)

        # Tab 1: UEBA Machine Learning Center
        tab_ueba = self._build_ueba_tab()
        self.tabs.addTab(tab_ueba, "🧠 Trí tuệ nhân tạo UEBA (Isolation Forest)")

        # Tab 2: Security Rules Matrix
        tab_rules = self._build_rules_tab()
        self.tabs.addTab(tab_rules, "📋 Ma trận luật xác định (R01 - R11)")

        main_layout.addWidget(self.tabs)
        self.refresh_all()

    # =========================================================================
    # TAB 1: UEBA MACHINE LEARNING SUBSYSTEM
    # =========================================================================
    def _build_ueba_tab(self) -> QWidget:
        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(14)

        # 1. Model Status KPI Cards
        kpi_row = QHBoxLayout()
        kpi_row.setSpacing(12)

        self.card_version = MetricCard("PHIÊN BẢN ĐẶC TRƯNG", "v2.0", "20 Sin/Cos & Velocity Features", PRIMARY)
        self.card_samples = MetricCard("SỐ MẪU BASELINE", "0", "Mẫu hành vi chuẩn", INFO)
        self.card_val_anom = MetricCard("TỶ LỆ BẤT THƯỜNG DỰ KIẾN", "0.0%", "Kiểm định trên tập Validation", WARNING)
        self.card_status = MetricCard("TRẠNG THÁI MÔ HÌNH", "SẴN SÀNG", "Isolation Forest loaded", SUCCESS)

        kpi_row.addWidget(self.card_version)
        kpi_row.addWidget(self.card_samples)
        kpi_row.addWidget(self.card_val_anom)
        kpi_row.addWidget(self.card_status)
        layout.addLayout(kpi_row)

        # 2. Middle Row: Risk Gauge & Model Management Controls
        middle_row = QHBoxLayout()
        middle_row.setSpacing(14)

        # 2A. Risk Score Gauge Card
        gauge_card = QFrame()
        gauge_card.setObjectName("Card")
        gauge_card.setStyleSheet(f"QFrame#Card {{ background-color: {BG_SURFACE}; border: 1px solid {BORDER}; border-radius: 8px; }}")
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
        mgmt_card.setStyleSheet(f"QFrame#Card {{ background-color: {BG_SURFACE}; border: 1px solid {BORDER}; border-radius: 8px; }}")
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

        self.btn_bootstrap = QPushButton("📦 Khởi tạo 1200 Mẫu Bootstrap")
        self.btn_bootstrap.setCursor(Qt.PointingHandCursor)
        self.btn_bootstrap.setStyleSheet(f"QPushButton {{ background-color: #1E2D43; color: {TEXT_PRIMARY}; border: 1px solid {BORDER}; border-radius: 6px; padding: 7px; }} QPushButton:hover {{ background-color: #2A3A52; color: {ACCENT}; }}")
        self.btn_bootstrap.clicked.connect(lambda: self._run_worker("bootstrap_train"))

        self.btn_train_db = QPushButton("🚀 Huấn luyện từ Sự kiện Thật (DB)")
        self.btn_train_db.setCursor(Qt.PointingHandCursor)
        self.btn_train_db.setStyleSheet(f"QPushButton {{ background-color: #065F46; color: #34D399; border: 1px solid #059669; border-radius: 6px; padding: 7px; font-weight: 600; }} QPushButton:hover {{ background-color: #047857; color: #FFFFFF; }}")
        self.btn_train_db.clicked.connect(lambda: self._run_worker("train_from_db"))

        self.btn_eval = QPushButton("🧪 Kiểm định 100 Kịch bản")
        self.btn_eval.setCursor(Qt.PointingHandCursor)
        self.btn_eval.setStyleSheet(f"QPushButton {{ background-color: #1E2D43; color: {TEXT_PRIMARY}; border: 1px solid {BORDER}; border-radius: 6px; padding: 7px; }} QPushButton:hover {{ background-color: #2A3A52; color: {ACCENT}; }}")
        self.btn_eval.clicked.connect(lambda: self._run_worker("evaluate_benchmark"))

        self.btn_reload = QPushButton("🔄 Nạp lại Mô hình")
        self.btn_reload.setCursor(Qt.PointingHandCursor)
        self.btn_reload.setStyleSheet(f"QPushButton {{ background-color: #1E2D43; color: {TEXT_PRIMARY}; border: 1px solid {BORDER}; border-radius: 6px; padding: 7px; }} QPushButton:hover {{ background-color: #2A3A52; color: {ACCENT}; }}")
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

        # 3. Anomaly Detection History (R11 Events)
        anom_card = QFrame()
        anom_card.setObjectName("Card")
        anom_card.setStyleSheet(f"QFrame#Card {{ background-color: {BG_SURFACE}; border: 1px solid {BORDER}; border-radius: 8px; }}")
        anom_layout = QVBoxLayout(anom_card)
        anom_layout.setContentsMargins(16, 12, 16, 12)
        anom_layout.setSpacing(8)

        lbl_anom = QLabel("NHẬT KÝ PHÁT HIỆN HÀNH VI LỆCH CHUẨN (R11_UEBA_ANOMALY)")
        lbl_anom.setStyleSheet(f"font-size: 12px; font-weight: 700; color: {TEXT_PRIMARY};")
        anom_layout.addWidget(lbl_anom)

        self.table_anom = QTableWidget()
        self.table_anom.setColumnCount(5)
        self.table_anom.setHorizontalHeaderLabels(["Thời gian", "Điểm rủi ro", "Mức độ", "Mục tiêu vi phạm", "Giải thích đặc trưng lệch chuẩn"])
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
            icon="🛡️",
            title="Chưa ghi nhận hành vi lệch chuẩn nghiêm trọng",
            description="Mô hình UEBA chưa phát hiện bất thường vượt ngưỡng. Các thao tác đều tuân thủ hành vi nền bình thường.",
        )
        anom_layout.addWidget(self.empty_anom)

        layout.addWidget(anom_card)
        return container

    # =========================================================================
    # TAB 2: RULES MATRIX CATALOG
    # =========================================================================
    def _build_rules_tab(self) -> QWidget:
        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(12)

        # Banner
        banner = QFrame()
        banner.setObjectName("Card")
        banner.setStyleSheet(f"QFrame#Card {{ background-color: {BG_SURFACE}; border: 1px solid {BORDER}; border-left: 4px solid {ACCENT}; border-radius: 8px; }}")
        b_layout = QVBoxLayout(banner)
        b_layout.setContentsMargins(16, 12, 16, 12)
        b_layout.setSpacing(4)

        lbl_b1 = QLabel("KIẾN TRÚC ĐỘNG CƠ RỦI RO KẾT HỢP (HYBRID ENGINE & DETERMINISTIC SUPREMACY)")
        lbl_b1.setStyleSheet(f"font-size: 12px; font-weight: 700; color: {ACCENT};")
        lbl_b2 = QLabel(
            "Cơ chế phòng thủ 2 tầng: Tầng 1 lọc xác định theo luật (R01-R10) với thời gian phản hồi < 5ms. "
            "Tầng 2 kết hợp học máy Isolation Forest (R11) và Trợ lý AI Qwen cục bộ để phân tích giải thích ngữ cảnh."
        )
        lbl_b2.setStyleSheet(f"font-size: 11px; color: {TEXT_SECONDARY}; line-height: 1.4;")
        lbl_b2.setWordWrap(True)
        b_layout.addWidget(lbl_b1)
        b_layout.addWidget(lbl_b2)
        layout.addWidget(banner)

        # Rules Table
        table_card = QFrame()
        table_card.setObjectName("Card")
        table_card.setStyleSheet(f"QFrame#Card {{ background-color: {BG_SURFACE}; border: 1px solid {BORDER}; border-radius: 8px; }}")
        table_layout = QVBoxLayout(table_card)
        table_layout.setContentsMargins(16, 12, 16, 12)
        table_layout.setSpacing(8)

        lbl_table = QLabel("DANH MỤC 11 QUY TẮC AN NINH HỆ THỐNG (R01 - R11)")
        lbl_table.setStyleSheet(f"font-size: 12px; font-weight: 700; color: {TEXT_PRIMARY};")
        table_layout.addWidget(lbl_table)

        self.table_rules = QTableWidget()
        self.table_rules.setColumnCount(6)
        self.table_rules.setHorizontalHeaderLabels([
            "Mã", "Tên quy tắc", "Cơ chế phát hiện", "Phân loại", "Khuyến nghị", "Số lần vi phạm"
        ])
        self.table_rules.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.table_rules.horizontalHeader().setSectionResizeMode(1, QHeaderView.Interactive)
        self.table_rules.horizontalHeader().setSectionResizeMode(2, QHeaderView.Stretch)
        self.table_rules.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeToContents)
        self.table_rules.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeToContents)
        self.table_rules.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeToContents)
        self.table_rules.setColumnWidth(1, 220)
        self.table_rules.verticalHeader().setVisible(False)
        self.table_rules.setAlternatingRowColors(True)
        self.table_rules.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table_rules.setSelectionBehavior(QTableWidget.SelectRows)

        table_layout.addWidget(self.table_rules)
        layout.addWidget(table_card)
        return container

    # =========================================================================
    # REFRESH & DATA LOGIC
    # =========================================================================
    def refresh_all(self):
        self._refresh_model_metadata()
        self._refresh_rules_catalog()
        self._refresh_anomalies_table()

    def _refresh_model_metadata(self):
        meta_file = Path("data/model_metadata.json")
        model_file = Path("data/ueba_model.joblib")

        if meta_file.exists():
            try:
                with open(meta_file, "r", encoding="utf-8") as f:
                    meta = json.load(f)
                n_samples = meta.get("n_samples", 0)
                ver = meta.get("feature_version", "2.0")
                val_anom = meta.get("metrics", {}).get("val_anomaly_rate", 0.05)
                train_date = meta.get("train_date", "")[:16]

                self.card_version.set_value(f"v{ver}", f"Cập nhật: {train_date}")
                self.card_samples.set_value(f"{n_samples}", "Mẫu phân tích bình thường")
                self.card_val_anom.set_value(f"{val_anom:.1%}", "Tỷ lệ dự báo trên Validation")
            except Exception:
                self.card_samples.set_value("N/A", "Lỗi đọc metadata")
        else:
            self.card_samples.set_value("Chưa có", "Cần khởi tạo baseline")

        if model_file.exists():
            self.card_status.set_value("SẴN SÀNG", "Đang trực tiếp suy luận", is_active=True)
        else:
            self.card_status.set_value("CHƯA NẠP", "Cần huấn luyện mô hình", is_active=False)

    def _refresh_rules_catalog(self):
        rule_counts = {r["rule"]: r["count"] for r in self.db.get_alerts_by_rule()}
        self.table_rules.setRowCount(len(RULE_CATALOG))

        for row, (code, full_rule, desc, tech, act, badge_type) in enumerate(RULE_CATALOG):
            count = rule_counts.get(full_rule, 0)

            item_code = QTableWidgetItem(code)
            item_code.setTextAlignment(Qt.AlignCenter)
            item_rule = QTableWidgetItem(full_rule)
            item_desc = QTableWidgetItem(desc)
            item_tech = QTableWidgetItem(tech)
            item_tech.setTextAlignment(Qt.AlignCenter)

            badge_act = StatusBadge(act, badge_type)
            badge_count = StatusBadge(f"{count} lần", "warning" if count > 0 else "neutral")

            self.table_rules.setItem(row, 0, item_code)
            self.table_rules.setItem(row, 1, item_rule)
            self.table_rules.setItem(row, 2, item_desc)
            self.table_rules.setItem(row, 3, item_tech)
            self.table_rules.setCellWidget(row, 4, badge_act)
            self.table_rules.setCellWidget(row, 5, badge_count)

    def _refresh_anomalies_table(self):
        sql = "SELECT timestamp, score, severity, target, details FROM alerts WHERE rule = 'R11_UEBA_ANOMALY' ORDER BY id DESC LIMIT 15"
        anoms = self.db._rows(sql)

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
            ts = a.get("timestamp", "")
            target = a.get("target", "") or "Hành vi người dùng"
            details = a.get("details", "") or "Lệch chuẩn tần suất hoặc thời gian truy cập"

            item_ts = QTableWidgetItem(ts[:19])
            item_score = QTableWidgetItem(f"{score}/100")
            item_score.setTextAlignment(Qt.AlignCenter)
            badge_sev = StatusBadge(sev.upper(), sev.lower())
            item_target = QTableWidgetItem(target)
            item_details = QTableWidgetItem(details)

            self.table_anom.setItem(row, 0, item_ts)
            self.table_anom.setItem(row, 1, item_score)
            self.table_anom.setCellWidget(row, 2, badge_sev)
            self.table_anom.setItem(row, 3, item_target)
            self.table_anom.setItem(row, 4, item_details)

        self.risk_gauge.set_score(max(15, max_score))

    # =========================================================================
    # WORKER CONTROLLER
    # =========================================================================
    def _run_worker(self, action: str):
        if self._ueba_worker and self._ueba_worker.isRunning():
            return

        self._set_buttons_enabled(False)
        self.progress_bar.setValue(5)

        self._ueba_worker = UEBAWorker(action=action, db_path=self.db.db_path, parent=self)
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
        self.refresh_all()

        # Hiển thị toast thông báo
        toast = ToastNotification(self.window(), "UEBA Machine Learning", res.get("msg", "Thành công"), "success")
        toast.show_toast()

    def _on_worker_error(self, err: str):
        self._set_buttons_enabled(True)
        self.progress_bar.setValue(0)
        self.lbl_worker_status.setText(f"❌ {err}")

        toast = ToastNotification(self.window(), "Lỗi Mô hình UEBA", err, "critical")
        toast.show_toast()
