"""ToastNotification: Hộp thông báo nổi (Floating Toast) mượt mà chuẩn Lucide Icons."""
from PySide6.QtCore import QEasingCurve, QPoint, QPropertyAnimation, QSize, Qt, QTimer
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from app.theme.icons import get_icon, get_pixmap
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
    """Thẻ thông báo toast nổi với hiệu ứng trượt/mờ nhẹ và icon vector Lucide sắc nét."""

    COLOR_MAP = {
        "info": (ACCENT, "info"),
        "success": (SUCCESS, "check-circle"),
        "warning": (WARNING, "alert-triangle"),
        "critical": (CRITICAL, "octagon-alert"),
    }

    def __init__(self, parent: QWidget, title: str, message: str, level: str = "info", duration_ms: int = 3500):
        super().__init__(parent)
        self.setWindowFlags(Qt.SubWindow | Qt.FramelessWindowHint)
        self.setAttribute(Qt.WA_ShowWithoutActivating)

        accent_color, icon_name = self.COLOR_MAP.get(level, (ACCENT, "info"))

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

        # Vector Icon
        lbl_icon = QLabel()
        lbl_icon.setPixmap(get_pixmap(icon_name, color=accent_color, size=22))
        lbl_icon.setFixedSize(22, 22)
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

        # Close btn with Lucide x icon
        btn_close = QPushButton()
        btn_close.setIcon(get_icon("x", color=TEXT_MUTED, size=14))
        btn_close.setIconSize(QSize(14, 14))
        btn_close.setFixedSize(20, 20)
        btn_close.setCursor(Qt.PointingHandCursor)
        btn_close.setStyleSheet("""
            QPushButton {
                background: transparent;
                border: none;
            }
            QPushButton:hover {
                background-color: #1E2D43;
                border-radius: 3px;
            }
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
        self._anim = None

    def show_toast(self):
        """Hiển thị toast ở góc dưới bên phải cửa sổ cha."""
        if not self.parent():
            return

        parent_rect = self.parent().rect()
        margin = 20
        target_x = parent_rect.width() - self.width() - margin
        target_y = parent_rect.height() - self.height() - margin

        # Vị trí xuất phát thấp hơn một chút để trượt lên
        start_y = target_y + 15
        self.move(target_x, start_y)
        self.show()

        self._anim = QPropertyAnimation(self, b"pos")
        self._anim.setDuration(220)
        self._anim.setStartValue(QPoint(target_x, start_y))
        self._anim.setEndValue(QPoint(target_x, target_y))
        self._anim.setEasingCurve(QEasingCurve.OutCubic)
        self._anim.start()

        self._timer.start()

    def hide_toast(self):
        """Ẩn và đóng toast."""
        self._timer.stop()
        curr_pos = self.pos()
        target_y = curr_pos.y() + 15

        self._anim = QPropertyAnimation(self, b"pos")
        self._anim.setDuration(160)
        self._anim.setStartValue(curr_pos)
        self._anim.setEndValue(QPoint(curr_pos.x(), target_y))
        self._anim.setEasingCurve(QEasingCurve.InCubic)
        self._anim.finished.connect(self.close)
        self._anim.start()
