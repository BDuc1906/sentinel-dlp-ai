"""Sidebar: Thanh điều hướng thanh lịch phong cách Modern Enterprise EDR."""
from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QButtonGroup,
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
)

from app.theme.palette import (
    ACCENT,
    BG_SIDEBAR,
    BORDER,
    PRIMARY,
    TEXT_MUTED,
    TEXT_PRIMARY,
    TEXT_SECONDARY,
)


class Sidebar(QFrame):
    page_changed = Signal(int)

    NAV_ITEMS = [
        ("📊", "Tổng quan", 0),
        ("📁", "Bảo vệ dữ liệu", 1),
        ("🖥️", "Giám sát hệ thống", 2),
        ("⚡", "Phát hiện rủi ro", 3),
        ("🤖", "Trợ lý AI (Qwen)", 4),
        ("🚨", "Xử lý sự cố", 5),
        ("🔒", "Vùng cách ly", 6),
        ("📈", "Báo cáo & Kiểm toán", 7),
        ("⚙️", "Cài đặt hệ thống", 8),
    ]

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("Sidebar")
        self.setFixedWidth(230)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 18, 12, 16)
        layout.setSpacing(6)

        # 1. Header & Brand
        brand_frame = QFrame()
        brand_layout = QVBoxLayout(brand_frame)
        brand_layout.setContentsMargins(4, 0, 4, 16)
        brand_layout.setSpacing(2)

        lbl_logo = QLabel("🛡️ SENTINEL AI")
        lbl_logo.setStyleSheet(f"font-size: 17px; font-weight: 800; color: {TEXT_PRIMARY}; letter-spacing: 0.5px;")
        
        lbl_sub = QLabel("Local DLP & Threat Defense")
        lbl_sub.setStyleSheet(f"font-size: 11px; color: {ACCENT}; font-weight: 600;")

        brand_layout.addWidget(lbl_logo)
        brand_layout.addWidget(lbl_sub)
        layout.addWidget(brand_frame)

        # Separator line
        sep = QFrame()
        sep.setFixedHeight(1)
        sep.setStyleSheet(f"background-color: {BORDER};")
        layout.addWidget(sep)
        layout.addSpacing(6)

        # 2. Navigation Buttons
        self.btn_group = QButtonGroup(self)
        self.btn_group.setExclusive(True)
        self.buttons = []

        for icon, label, idx in self.NAV_ITEMS:
            btn = QPushButton(f"  {icon}   {label}")
            btn.setObjectName("NavBtn")
            btn.setProperty("class", "NavBtn")
            btn.setCheckable(True)
            btn.setCursor(Qt.PointingHandCursor)
            
            # Styling via QSS class property
            btn.setStyleSheet(f"""
                QPushButton {{
                    text-align: left;
                    padding: 10px 14px;
                    border: none;
                    border-radius: 6px;
                    color: {TEXT_SECONDARY};
                    font-size: 13px;
                    font-weight: 500;
                    background-color: transparent;
                }}
                QPushButton:hover {{
                    background-color: #172337;
                    color: {TEXT_PRIMARY};
                }}
                QPushButton:checked {{
                    background-color: #1E2D43;
                    color: {ACCENT};
                    font-weight: 700;
                    border-left: 3px solid {ACCENT};
                }}
            """)
            
            self.btn_group.addButton(btn, idx)
            self.buttons.append(btn)
            layout.addWidget(btn)

        self.btn_group.idClicked.connect(self._on_btn_clicked)
        self.buttons[0].setChecked(True)

        layout.addStretch()

        # 3. Bottom Security Badge
        footer_frame = QFrame()
        footer_frame.setStyleSheet(f"""
            QFrame {{
                background-color: #0D1828;
                border: 1px solid {BORDER};
                border-radius: 6px;
                padding: 8px;
            }}
        """)
        footer_layout = QVBoxLayout(footer_frame)
        footer_layout.setContentsMargins(6, 6, 6, 6)
        footer_layout.setSpacing(2)

        lbl_f1 = QLabel("🔒 ZERO RAW LEAK")
        lbl_f1.setStyleSheet(f"font-size: 10px; font-weight: 700; color: {TEXT_MUTED};")
        lbl_f2 = QLabel("100% Cục bộ & Riêng tư")
        lbl_f2.setStyleSheet(f"font-size: 11px; color: #34D399; font-weight: 600;")

        footer_layout.addWidget(lbl_f1)
        footer_layout.addWidget(lbl_f2)
        layout.addWidget(footer_frame)

    def _on_btn_clicked(self, page_id: int):
        self.page_changed.emit(page_id)

    def set_active_page(self, index: int):
        if 0 <= index < len(self.buttons):
            self.buttons[index].setChecked(True)
