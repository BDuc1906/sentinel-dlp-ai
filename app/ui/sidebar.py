"""Sidebar: Thanh điều hướng phong cách Modern Enterprise EDR với nhận diện thương hiệu Sentinel DLP AI."""
from pathlib import Path
from PySide6.QtCore import QSize, Qt, Signal
from PySide6.QtGui import QPixmap
from PySide6.QtWidgets import (
    QButtonGroup,
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
)

from app.theme.icons import (
    COLOR_ACTIVE,
    COLOR_DEFAULT,
    get_icon,
    get_pixmap,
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
    about_requested = Signal()

    NAV_ITEMS = [
        ("dashboard", "Tổng quan", 0),
        ("shield-check", "Bảo vệ dữ liệu", 1),
        ("monitor", "Giám sát hệ thống", 2),
        ("brain-circuit", "Rủi ro & UEBA ML", 3),
        ("bot", "Trợ lý AI (Qwen)", 4),
        ("shield-alert", "Xử lý sự cố", 5),
        ("quarantine", "Vùng cách ly", 6),
        ("reports", "Báo cáo & Kiểm toán", 7),
        ("settings", "Cài đặt hệ thống", 8),
    ]

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("Sidebar")
        self.setFixedWidth(240)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 16, 12, 14)
        layout.setSpacing(6)

        # 1. Header & Brand Logo
        brand_frame = QFrame()
        brand_layout = QHBoxLayout(brand_frame)
        brand_layout.setContentsMargins(4, 2, 4, 12)
        brand_layout.setSpacing(10)

        # Logo Icon
        self.lbl_logo_img = QLabel()
        logo_pix = get_pixmap("logo", size=36)
        if logo_pix.isNull():
            from shared.paths import get_resource_path
            logo_path = get_resource_path("resources", "branding", "logo-symbol.png")
            if logo_path.exists():
                logo_pix = QPixmap(str(logo_path)).scaled(36, 36, Qt.KeepAspectRatio, Qt.SmoothTransformation)
        self.lbl_logo_img.setPixmap(logo_pix)
        brand_layout.addWidget(self.lbl_logo_img)

        # Brand Text
        brand_text_box = QVBoxLayout()
        brand_text_box.setSpacing(1)

        lbl_logo = QLabel("SENTINEL DLP")
        lbl_logo.setStyleSheet(f"font-size: 15px; font-weight: 800; color: {TEXT_PRIMARY}; letter-spacing: 0.5px;")

        lbl_sub = QLabel("AI Threat Defense")
        lbl_sub.setStyleSheet(f"font-size: 11px; color: {ACCENT}; font-weight: 600;")

        brand_text_box.addWidget(lbl_logo)
        brand_text_box.addWidget(lbl_sub)
        brand_layout.addLayout(brand_text_box)
        brand_layout.addStretch()

        layout.addWidget(brand_frame)

        # Separator line
        sep = QFrame()
        sep.setFixedHeight(1)
        sep.setStyleSheet(f"background-color: {BORDER};")
        layout.addWidget(sep)
        layout.addSpacing(4)

        # 2. Navigation Buttons (Lucide Outline Icons)
        self.btn_group = QButtonGroup(self)
        self.btn_group.setExclusive(True)
        self.buttons = []

        for icon_name, label, idx in self.NAV_ITEMS:
            btn = QPushButton(f"  {label}")
            btn.setObjectName("NavBtn")
            btn.setProperty("class", "NavBtn")
            btn.setCheckable(True)
            btn.setCursor(Qt.PointingHandCursor)
            btn.setIcon(get_icon(icon_name, color=COLOR_DEFAULT, size=20))
            btn.setIconSize(QSize(20, 20))

            # Styling với hiệu ứng hover và active indicator bên trái
            btn.setStyleSheet(f"""
                QPushButton {{
                    text-align: left;
                    padding: 9px 12px;
                    border: none;
                    border-radius: 6px;
                    color: {TEXT_SECONDARY};
                    font-size: 12.5px;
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
        self._update_icon_colors(0)
        self.buttons[0].setChecked(True)

        layout.addStretch()

        # 3. Bottom Security Badge & About Button
        footer_frame = QFrame()
        footer_frame.setStyleSheet(f"""
            QFrame {{
                background-color: #0D1828;
                border: 1px solid {BORDER};
                border-radius: 6px;
                padding: 6px;
            }}
        """)
        footer_layout = QVBoxLayout(footer_frame)
        footer_layout.setContentsMargins(8, 6, 8, 6)
        footer_layout.setSpacing(3)

        badge_row = QHBoxLayout()
        badge_row.setSpacing(6)
        lbl_badge_icon = QLabel()
        lbl_badge_icon.setPixmap(get_pixmap("shield-check", color=ACCENT, size=14))
        lbl_f1 = QLabel("ZERO RAW LEAK")
        lbl_f1.setStyleSheet(f"font-size: 10px; font-weight: 700; color: {TEXT_MUTED}; letter-spacing: 0.5px;")
        badge_row.addWidget(lbl_badge_icon)
        badge_row.addWidget(lbl_f1)
        badge_row.addStretch()

        lbl_f2 = QLabel("100% Cục bộ & Riêng tư")
        lbl_f2.setStyleSheet("font-size: 11px; color: #34D399; font-weight: 600;")

        footer_layout.addLayout(badge_row)
        footer_layout.addWidget(lbl_f2)
        layout.addWidget(footer_frame)

        # About Button
        btn_about = QPushButton(" Giới thiệu phần mềm")
        btn_about.setIcon(get_icon("info", color=TEXT_MUTED, size=15))
        btn_about.setIconSize(QSize(15, 15))
        btn_about.setCursor(Qt.PointingHandCursor)
        btn_about.setStyleSheet(f"""
            QPushButton {{
                background: transparent;
                border: none;
                color: {TEXT_MUTED};
                font-size: 11px;
                text-align: left;
                padding: 6px 8px;
            }}
            QPushButton:hover {{
                color: {ACCENT};
            }}
        """)
        btn_about.clicked.connect(self.about_requested.emit)
        layout.addWidget(btn_about)

    def _update_icon_colors(self, active_idx: int):
        for i, btn in enumerate(self.buttons):
            icon_name = self.NAV_ITEMS[i][0]
            if i == active_idx:
                btn.setIcon(get_icon(icon_name, color=COLOR_ACTIVE, size=20))
            else:
                btn.setIcon(get_icon(icon_name, color=COLOR_DEFAULT, size=20))

    def _on_btn_clicked(self, page_id: int):
        self._update_icon_colors(page_id)
        self.page_changed.emit(page_id)

    def set_active_page(self, index: int):
        if 0 <= index < len(self.buttons):
            self.buttons[index].setChecked(True)
            self._update_icon_colors(index)
