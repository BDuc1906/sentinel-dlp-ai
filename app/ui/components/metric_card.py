"""MetricCard: Thành phần hiển thị chỉ số KPI phong cách Dark Enterprise Cybersecurity.
Hỗ trợ hiệu ứng đếm số mượt mà (QVariantAnimation) và đèn tín hiệu Pulse trực quan.
"""
import re
from PySide6.QtCore import Property, QEasingCurve, QPoint, QRect, Qt, QTimer, QVariantAnimation
from PySide6.QtGui import QBrush, QColor, QPainter, QPen
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QVBoxLayout, QWidget

from app.theme.palette import (
    BG_SURFACE,
    BORDER,
    PRIMARY,
    SUCCESS,
    TEXT_MUTED,
    TEXT_PRIMARY,
    TEXT_SECONDARY,
)


class PulseDot(QWidget):
    """Đèn nháy tròn Pulse mô phỏng trạng thái hoạt động trực tiếp của Agent."""

    def __init__(self, color_hex: str = SUCCESS, parent=None):
        super().__init__(parent)
        self._color = QColor(color_hex)
        self._radius = 5.0
        self._growing = True
        self.setFixedSize(16, 16)

        self._timer = QTimer(self)
        self._timer.setInterval(120)
        self._timer.timeout.connect(self._pulse_step)
        self._active = False

    def set_active(self, active: bool, color_hex: str = SUCCESS):
        self._active = active
        self._color = QColor(color_hex)
        if active and not self._timer.isActive():
            self._timer.start()
        elif not active and self._timer.isActive():
            self._timer.stop()
            self._radius = 5.0
        self.update()

    def _pulse_step(self):
        if self._growing:
            self._radius += 0.5
            if self._radius >= 7.0:
                self._growing = False
        else:
            self._radius -= 0.5
            if self._radius <= 4.0:
                self._growing = True
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)

        center = QPoint(self.width() // 2, self.height() // 2)

        if self._active:
            # Halo mờ
            halo_color = QColor(self._color)
            halo_color.setAlpha(60)
            painter.setBrush(QBrush(halo_color))
            painter.setPen(Qt.NoPen)
            painter.drawEllipse(center, int(self._radius), int(self._radius))

        # Điểm lõi
        painter.setBrush(QBrush(self._color))
        painter.setPen(Qt.NoPen)
        painter.drawEllipse(center, 4, 4)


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

        # Title Row
        title_row = QHBoxLayout()
        title_row.setContentsMargins(0, 0, 0, 0)
        title_row.setSpacing(6)

        self.lbl_title = QLabel(title.upper())
        self.lbl_title.setStyleSheet(f"color: {TEXT_SECONDARY}; font-size: 11px; font-weight: 700; letter-spacing: 0.5px;")
        title_row.addWidget(self.lbl_title)

        self.pulse_dot = PulseDot(SUCCESS, self)
        self.pulse_dot.setVisible(False)
        title_row.addWidget(self.pulse_dot)
        title_row.addStretch()
        layout.addLayout(title_row)

        # Value Row
        self.lbl_value = QLabel(value)
        self.lbl_value.setStyleSheet(f"color: {TEXT_PRIMARY}; font-size: 26px; font-weight: 700;")
        layout.addWidget(self.lbl_value)

        # Subtext
        if subtext:
            self.lbl_subtext = QLabel(subtext)
            self.lbl_subtext.setStyleSheet(f"color: {TEXT_MUTED}; font-size: 11px;")
            layout.addWidget(self.lbl_subtext)
        else:
            self.lbl_subtext = None

        # Animation đếm số
        self._current_int = 0
        self._anim = QVariantAnimation(self)
        self._anim.setDuration(450)
        self._anim.setEasingCurve(QEasingCurve.OutCubic)
        self._anim.valueChanged.connect(self._on_count_step)

    def _on_count_step(self, val):
        self.lbl_value.setText(f"{int(val):,}")

    def set_value(self, val: str, subtext: str = None, is_active: bool = False, active_color: str = SUCCESS):
        val_str = str(val).strip()

        # Hiển thị hoặc ẩn PulseDot nếu thẻ này quản lý trạng thái
        if "ACTIVE" in val_str.upper() or is_active:
            self.pulse_dot.setVisible(True)
            self.pulse_dot.set_active(True, active_color)
        elif "STOPPED" in val_str.upper() or "OFFLINE" in val_str.upper():
            self.pulse_dot.setVisible(True)
            self.pulse_dot.set_active(False, "#EF4444")
        else:
            self.pulse_dot.setVisible(False)

        # Kiểm tra nếu giá trị là số nguyên thuần túy để kích hoạt animation đếm
        num_clean = re.sub(r"[^\d]", "", val_str)
        if num_clean and val_str.isdigit():
            target_int = int(num_clean)
            if target_int != self._current_int:
                self._anim.stop()
                self._anim.setStartValue(self._current_int)
                self._anim.setEndValue(target_int)
                self._current_int = target_int
                self._anim.start()
            else:
                self.lbl_value.setText(f"{target_int:,}")
        else:
            self._anim.stop()
            self.lbl_value.setText(val_str)

        if subtext and self.lbl_subtext:
            self.lbl_subtext.setText(subtext)

    def set_subtitle(self, text: str) -> None:
        if self.lbl_subtext is not None:
            self.lbl_subtext.setText(text)

    def set_accent_color(self, accent_color: str) -> None:
        self.setStyleSheet(f"""
            QFrame#Card {{
                background-color: {BG_SURFACE};
                border: 1px solid {BORDER};
                border-left: 4px solid {accent_color};
                border-radius: 8px;
            }}
        """)
