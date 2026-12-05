"""RiskDetectionPage: Trung tâm trí tuệ nhân tạo UEBA & Danh mục luật phòng vệ an ninh (R01 - R11)."""
import json
from pathlib import Path
from typing import Optional

from PySide6.QtWidgets import QTabWidget, QVBoxLayout, QWidget

from app.services.database_service import DatabaseService
from app.theme.palette import ACCENT, BG_MAIN, BG_SURFACE, BORDER, TEXT_PRIMARY, TEXT_SECONDARY

from .rules_tab import RULE_CATALOG, RulesTabWidget
from .ueba_tab import UebaTabWidget


class RiskDetectionPage(QWidget):
    """Trang quản lý Động cơ rủi ro kết hợp và Hệ thống phân tích hành vi người dùng UEBA."""

    def __init__(self, db_service: DatabaseService, parent=None):
        super().__init__(parent)
        self.db = db_service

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

        from app.theme.icons import get_icon

        # Tab 1: UEBA Machine Learning Center
        self.tab_ueba = UebaTabWidget(db_path=str(self.db.db_path), parent=self)
        self.tabs.addTab(self.tab_ueba, get_icon("brain-circuit", color=ACCENT, size=16), "Trí tuệ nhân tạo UEBA (Isolation Forest)")

        # Tab 2: Security Rules Matrix
        self.tab_rules = RulesTabWidget(parent=self)
        self.tabs.addTab(self.tab_rules, get_icon("file-text", color=ACCENT, size=16), "Ma trận luật xác định (R01 - R11)")

        main_layout.addWidget(self.tabs)

        # Tương thích ngược: Cho phép truy cập thuộc tính nếu test tham chiếu
        self.risk_gauge = self.tab_ueba.risk_gauge
        self.table_rules = self.tab_rules.table_rules
        self.table_anom = self.tab_ueba.table_anom

        self.refresh_all()

    def refresh_all(self):
        """Làm mới toàn bộ dữ liệu trên cả 2 tab."""
        self._refresh_model_metadata()
        self._refresh_rules_catalog()
        self._refresh_anomalies_table()

    def _refresh_model_metadata(self):
        from shared.paths import get_ueba_paths
        model_file, meta_file = get_ueba_paths()
        meta = None
        if meta_file.exists():
            try:
                with open(meta_file, "r", encoding="utf-8") as f:
                    meta = json.load(f)
            except Exception:
                meta = None
        self.tab_ueba.model_status.update_model_metadata(meta, model_file.exists())

    def _refresh_rules_catalog(self):
        rule_counts = {r["rule"]: r["count"] for r in self.db.get_alerts_by_rule()}
        self.tab_rules.update_rules(rule_counts)

    def _refresh_anomalies_table(self):
        sql = "SELECT * FROM alerts WHERE rule = 'R11_UEBA_ANOMALY' ORDER BY id DESC LIMIT 15"
        anoms = self.db._rows(sql)
        self.tab_ueba.update_anomalies(anoms)
