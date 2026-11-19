"""MetricCard: Thành phần hiển thị chỉ số KPI phong cách Dark Enterprise Cybersecurity."""
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QVBoxLayout

from app.theme.palette import (
    BG_SURFACE,
    BORDER,
    PRIMARY,
    TEXT_MUTED,
    TEXT_PRIMARY,
    TEXT_SECONDARY,
)


class MetricCard(QFrame):
    def __init__(self, title: str, value: str = "0", subtext: str = "", accent_color: str = PRIMARY, parent=None):
        super().__init__(parent)
        self.setObjectName("Card")
        self.setStyleSheet(f"""
            QFrame#Card {{
                background-color: {BG_SURFACE};
                border: 1px solid {BORDER};
                border-left: 4px solid {accent_color};
                border-radius: 8px;
            }}
        """)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(4)

        # Title
        self.lbl_title = QLabel(title.upper())
        self.lbl_title.setStyleSheet(f"color: {TEXT_SECONDARY}; font-size: 11px; font-weight: 700; letter-spacing: 0.5px;")
        layout.addWidget(self.lbl_title)

        # Value
        self.lbl_value = QLabel(value)
        self.lbl_value.setStyleSheet(f"color: {TEXT_PRIMARY}; font-size: 26px; font-weight: 700;")
        layout.addWidget(self.lbl_value)

        # Subtext / Delta
        if subtext:
            self.lbl_subtext = QLabel(subtext)
            self.lbl_subtext.setStyleSheet(f"color: {TEXT_MUTED}; font-size: 11px;")
            layout.addWidget(self.lbl_subtext)
        else:
            self.lbl_subtext = None

    def set_value(self, val: str, subtext: str = None):
        self.lbl_value.setText(str(val))
        if subtext and self.lbl_subtext:
            self.lbl_subtext.setText(subtext)
