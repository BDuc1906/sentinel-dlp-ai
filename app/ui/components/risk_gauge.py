"""RiskScoreGauge: Đồng hồ đo điểm rủi ro an ninh (Enterprise Cybersecurity SOC Gauge).
Sử dụng QPainter vẽ vòng cung đa sắc độ, tích hợp QVariantAnimation để chuyển động mượt mà.
"""
import math
from PySide6.QtCore import Property, QEasingCurve, QPointF, QRectF, Qt, QVariantAnimation
from PySide6.QtGui import QBrush, QColor, QFont, QLinearGradient, QPainter, QPen
from PySide6.QtWidgets import QWidget

from app.theme.palette import (
    BG_SURFACE,
    BORDER,
    CRITICAL,
    SUCCESS,
    TEXT_MUTED,
    TEXT_PRIMARY,
    TEXT_SECONDARY,
    WARNING,
)


class RiskScoreGauge(QWidget):
    """Widget đồng hồ đo rủi ro dạng vòng cung (240 độ)."""

    def __init__(self, score: int = 0, title: str = "ĐIỂM RỦI RO HỆ THỐNG", parent=None):
        super().__init__(parent)
        self._score = max(0, min(100, score))
        self._animated_score = float(self._score)
        self._title = title
        self.setMinimumSize(180, 150)
        self.setMaximumHeight(200)

        # Animation chuyển điểm mượt mà
        self._anim = QVariantAnimation(self)
        self._anim.setDuration(500)
        self._anim.setEasingCurve(QEasingCurve.OutCubic)
        self._anim.valueChanged.connect(self._on_anim_value)

    def _on_anim_value(self, val):
        self._animated_score = float(val)
        self.update()

    def set_score(self, score: int):
        target = max(0, min(100, score))
        if target == self._score:
            return
        self._anim.stop()
        self._anim.setStartValue(self._animated_score)
        self._anim.setEndValue(float(target))
        self._score = target
        self._anim.start()

    def get_score(self) -> int:
        return self._score

    def _get_status_info(self, score: float):
        if score < 35:
            return "AN TOÀN", SUCCESS, "Rủi ro thấp, hành vi bình thường"
        elif score < 70:
            return "CẢNH GIÁC", WARNING, "Có dấu hiệu bất thường cần lưu ý"
        else:
            return "NGUY HIỂM", CRITICAL, "Phát hiện hành vi đe dọa cao"

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)

        w = self.width()
        h = self.height()
        side = min(w, h)

        # Tọa độ vẽ cung tròn
        margin = 16
        diameter = side - margin * 2
        rect = QRectF((w - diameter) / 2, 8, diameter, diameter)

        # 1. Vẽ cung nền xám (240 độ: từ 150 độ đến 390 độ / -30 độ)
        start_angle = 150 * 16
        span_angle = -240 * 16

        pen_bg = QPen(QColor("#1E2D43"), 10)
        pen_bg.setCapStyle(Qt.RoundCap)
        painter.setPen(pen_bg)
        painter.drawArc(rect, start_angle, span_angle)

        # 2. Vẽ cung rủi ro theo điểm số
        score_ratio = self._animated_score / 100.0
        active_span = int(span_angle * score_ratio)

        status_text, status_color, status_desc = self._get_status_info(self._animated_score)

        pen_fg = QPen(QColor(status_color), 10)
        pen_fg.setCapStyle(Qt.RoundCap)
        painter.setPen(pen_fg)
        if abs(active_span) > 0:
            painter.drawArc(rect, start_angle, active_span)

        # 3. Vẽ text ở tâm: Điểm số
        center_x = w / 2
        center_y = rect.center().y() + 10

        # Số điểm
        font_score = QFont("Segoe UI", 24, QFont.Bold)
        painter.setFont(font_score)
        painter.setPen(QColor(TEXT_PRIMARY))
        score_str = f"{int(round(self._animated_score))}"
        fm = painter.fontMetrics()
        painter.drawText(int(center_x - fm.horizontalAdvance(score_str) / 2), int(center_y), score_str)

        # Phần phụ "/100"
        font_denom = QFont("Segoe UI", 10)
        painter.setFont(font_denom)
        painter.setPen(QColor(TEXT_MUTED))
        painter.drawText(int(center_x + fm.horizontalAdvance(score_str) / 2 + 4), int(center_y - 2), "/100")

        # 4. Trạng thái dưới điểm
        font_status = QFont("Segoe UI", 10, QFont.Bold)
        painter.setFont(font_status)
        painter.setPen(QColor(status_color))
        fm_status = painter.fontMetrics()
        painter.drawText(
            int(center_x - fm_status.horizontalAdvance(status_text) / 2),
            int(center_y + 20),
            status_text,
        )

        # 5. Tiêu đề dưới cùng
        font_title = QFont("Segoe UI", 9)
        painter.setFont(font_title)
        painter.setPen(QColor(TEXT_SECONDARY))
        fm_title = painter.fontMetrics()
        painter.drawText(
            int(center_x - fm_title.horizontalAdvance(self._title) / 2),
            int(h - 6),
            self._title,
        )
