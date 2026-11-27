"""ToastNotification: Hộp thông báo nổi (Floating Toast) mượt mà không làm chặn giao diện."""
from PySide6.QtCore import QEasingCurve, QPoint, QPropertyAnimation, Qt, QTimer
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from app.theme.palette import (
    ACCENT,
    BG_SURFACE_ELEVATED,
    BORDER,
    CRITICAL,
    SUCCESS,
    TEXT_MUTED,
    TEXT_PRIMARY,
    TEXT_SECONDARY,
    WARNING,
)


class ToastNotification(QFrame):
    """Thẻ thông báo toast nổi với hiệu ứng trượt/mờ nhẹ."""

    COLOR_MAP = {
        "info": (ACCENT, "ℹ️"),
        "success": (SUCCESS, "✅"),
        "warning": (WARNING, "⚠️"),
        "critical": (CRITICAL, "🚨"),
    }

    def __init__(self, parent: QWidget, title: str, message: str, level: str = "info", duration_ms: int = 3500):
        super().__init__(parent)
        self.setWindowFlags(Qt.SubWindow | Qt.FramelessWindowHint)
        self.setAttribute(Qt.WA_ShowWithoutActivating)

        accent_color, icon_str = self.COLOR_MAP.get(level, (ACCENT, "ℹ️"))

        self.setStyleSheet(f"""
            QFrame {{
                background-color: {BG_SURFACE_ELEVATED};
                border: 1px solid {BORDER};
                border-left: 4px solid {accent_color};
                border-radius: 6px;
            }}
        """)
        self.setFixedWidth(360)

        layout = QHBoxLayout(self)
        layout.setContentsMargins(14, 10, 10, 10)
        layout.setSpacing(10)

        # Icon
        lbl_icon = QLabel(icon_str)
        lbl_icon.setStyleSheet("font-size: 18px;")
        layout.addWidget(lbl_icon, alignment=Qt.AlignTop)

        # Content
        content_box = QVBoxLayout()
        content_box.setSpacing(2)
        lbl_title = QLabel(title)
        lbl_title.setStyleSheet(f"font-size: 12px; font-weight: 700; color: {TEXT_PRIMARY};")
        lbl_msg = QLabel(message)
        lbl_msg.setWordWrap(True)
        lbl_msg.setStyleSheet(f"font-size: 11px; color: {TEXT_SECONDARY}; line-height: 1.3;")

        content_box.addWidget(lbl_title)
        content_box.addWidget(lbl_msg)
        layout.addLayout(content_box)

        # Close btn
        btn_close = QPushButton("✕")
        btn_close.setFixedSize(20, 20)
        btn_close.setCursor(Qt.PointingHandCursor)
        btn_close.setStyleSheet(f"""
            QPushButton {{
                background: transparent;
                border: none;
                color: {TEXT_MUTED};
                font-size: 11px;
            }}
            QPushButton:hover {{
                color: {TEXT_PRIMARY};
            }}
        """)
        btn_close.clicked.connect(self.hide_toast)
        layout.addWidget(btn_close, alignment=Qt.AlignTop)

        self.adjustSize()

        # Timer tự đóng
        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.setInterval(duration_ms)
        self._timer.timeout.connect(self.hide_toast)

        # Animation xuất hiện
        self._anim = QPropertyAnimation(self, b"pos")
        self._anim.setDuration(220)
        self._anim.setEasingCurve(QEasingCurve.OutCubic)

    def show_toast(self):
        parent = self.parentWidget()
        if not parent:
            return
        # Định vị ở góc trên bên phải của cửa sổ cha
        p_geom = parent.geometry()
        target_x = parent.width() - self.width() - 24
        target_y = 65  # Ngay dưới Header bar
        start_y = 30   # Trượt xuống từ trên

        self.move(target_x, start_y)
        self.show()
        self.raise_()

        self._anim.stop()
        self._anim.setStartValue(QPoint(target_x, start_y))
        self._anim.setEndValue(QPoint(target_x, target_y))
        self._anim.start()
        self._timer.start()

    def hide_toast(self):
        self._timer.stop()
        self.hide()
        self.deleteLater()
