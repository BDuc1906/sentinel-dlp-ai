"""RiskDetectionPage: Danh mục luật phát hiện R01-R11 và cơ chế chấm điểm rủi ro kết hợp UEBA."""
from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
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
    CRITICAL,
    PRIMARY,
    SUCCESS,
    TEXT_MUTED,
    TEXT_PRIMARY,
    TEXT_SECONDARY,
    WARNING,
)
from app.ui.components.status_badge import StatusBadge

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
    def __init__(self, db_service: DatabaseService, parent=None):
        super().__init__(parent)
        self.db = db_service

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(16)

        # 1. Model & Engine Explainability Banner
        banner = QFrame()
        banner.setObjectName("Card")
        banner.setStyleSheet(f"QFrame#Card {{ background-color: {BG_SURFACE}; border: 1px solid {BORDER}; border-left: 4px solid {ACCENT}; border-radius: 8px; }}")
        b_layout = QVBoxLayout(banner)
        b_layout.setContentsMargins(18, 14, 18, 14)
        b_layout.setSpacing(6)

        lbl_b1 = QLabel("KIẾN TRÚC ĐỘNG CƠ RỦI RO KẾT HỢP (HYBRID RISK & UEBA ENGINE)")
        lbl_b1.setStyleSheet(f"font-size: 13px; font-weight: 700; color: {ACCENT};")
        lbl_b2 = QLabel(
            "Hệ thống vận hành cơ chế 2 tầng: Tầng 1 lọc thô theo luật tĩnh (R01-R10) với độ trễ < 5ms. "
            "Tầng 2 kết hợp mô hình học máy Isolation Forest (R11) trích xuất vector 6 chiều (giờ làm việc, vận tốc file, "
            "vận tốc PII, entropy trung bình) và Local LLM Qwen để phân tích ngữ cảnh chuyên sâu."
        )
        lbl_b2.setStyleSheet(f"font-size: 12px; color: {TEXT_SECONDARY}; line-height: 1.4;")
        lbl_b2.setWordWrap(True)

        b_layout.addWidget(lbl_b1)
        b_layout.addWidget(lbl_b2)
        layout.addWidget(banner)

        # 2. Rules Catalog Table
        table_card = QFrame()
        table_card.setObjectName("Card")
        table_card.setStyleSheet(f"QFrame#Card {{ background-color: {BG_SURFACE}; border: 1px solid {BORDER}; border-radius: 8px; }}")
        table_layout = QVBoxLayout(table_card)
        table_layout.setContentsMargins(18, 14, 18, 14)
        table_layout.setSpacing(10)

        header_box = QHBoxLayout()
        lbl_table = QLabel("DANH MỤC LUẬT BẢO MẬT & PHÁT HIỆN RỦI RO (R01 - R11)")
        lbl_table.setStyleSheet(f"font-size: 13px; font-weight: 700; color: {TEXT_PRIMARY};")
        header_box.addWidget(lbl_table)
        header_box.addStretch()

        btn_refresh = QPushButton("🔄 Tải lại thống kê")
        btn_refresh.clicked.connect(self.refresh_stats)
        header_box.addWidget(btn_refresh)
        table_layout.addLayout(header_box)

        self.table_rules = QTableWidget()
        self.table_rules.setColumnCount(6)
        self.table_rules.setHorizontalHeaderLabels([
            "Mã", "Tên luật hệ thống", "Mô tả cơ chế phát hiện", "Công nghệ", "Hành động khuyến nghị", "Số lần kích hoạt"
        ])
        self.table_rules.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.table_rules.horizontalHeader().setSectionResizeMode(1, QHeaderView.Interactive)
        self.table_rules.horizontalHeader().setSectionResizeMode(2, QHeaderView.Stretch)
        self.table_rules.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeToContents)
        self.table_rules.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeToContents)
        self.table_rules.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeToContents)
        self.table_rules.setColumnWidth(1, 230)
        self.table_rules.verticalHeader().setVisible(False)
        self.table_rules.setAlternatingRowColors(True)
        self.table_rules.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table_rules.setSelectionBehavior(QTableWidget.SelectRows)

        table_layout.addWidget(self.table_rules)
        layout.addWidget(table_card)

        self.refresh_stats()

    def refresh_stats(self):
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
