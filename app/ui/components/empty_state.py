"""EmptyState & ErrorState: Thành phần hiển thị trạng thái dữ liệu trống hoặc lỗi trực quan chuẩn Lucide."""
from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from app.theme.icons import get_pixmap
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
)


class EmptyStateWidget(QFrame):
    """Hiển thị khi danh sách sự cố hoặc cảnh báo trống (Hệ thống an toàn)."""
    action_clicked = Signal()

    def __init__(
        self,
        icon: str = "shield-check",
        title: str = "Hệ thống an toàn - Không có mối đe dọa nào",
        description: str = "Sentinel DLP AI đang chủ động giám sát tệp tin, tiến trình và thiết bị ngoại vi theo thời gian thực.",
        action_text: str = "",
        parent=None,
    ):
        super().__init__(parent)
        self.setObjectName("Card")
        self.setStyleSheet(f"""
            QFrame#Card {{
                background-color: {BG_SURFACE};
                border: 1px dashed {BORDER};
                border-radius: 8px;
            }}
        """)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(32, 28, 32, 28)
        layout.setSpacing(10)
        layout.setAlignment(Qt.AlignCenter)

        # Lucide Vector Icon
        lbl_icon = QLabel()
        icon_name = icon if icon else "shield-check"
        lbl_icon.setPixmap(get_pixmap(icon_name, color=ACCENT, size=44))
        lbl_icon.setAlignment(Qt.AlignCenter)
        layout.addWidget(lbl_icon)

        # Title
        lbl_title = QLabel(title)
        lbl_title.setStyleSheet(f"font-size: 15px; font-weight: 700; color: {TEXT_PRIMARY};")
        lbl_title.setAlignment(Qt.AlignCenter)
        layout.addWidget(lbl_title)

        # Description
        lbl_desc = QLabel(description)
        lbl_desc.setWordWrap(True)
        lbl_desc.setStyleSheet(f"font-size: 12px; color: {TEXT_SECONDARY}; line-height: 1.4;")
        lbl_desc.setAlignment(Qt.AlignCenter)
        layout.addWidget(lbl_desc)

        # Optional Action Button
        if action_text:
            btn = QPushButton(action_text)
            btn.setCursor(Qt.PointingHandCursor)
            btn.setStyleSheet(f"""
                QPushButton {{
                    background-color: #1E2D43;
                    color: {ACCENT};
                    border: 1px solid {ACCENT};
                    border-radius: 6px;
                    padding: 6px 16px;
                    font-weight: 600;
                }}
                QPushButton:hover {{
                    background-color: {ACCENT};
                    color: #0B1220;
                }}
            """)
            btn.clicked.connect(self.action_clicked.emit)
            layout.addWidget(btn, alignment=Qt.AlignCenter)


class ErrorStateWidget(QFrame):
    """Hiển thị khi thành phần hệ thống hoặc dịch vụ bên ngoài gặp lỗi."""
    retry_clicked = Signal()

    def __init__(
        self,
        title: str = "Không thể tải dữ liệu",
        error_msg: str = "Vui lòng kiểm tra lại dịch vụ Ollama hoặc quyền truy cập cơ sở dữ liệu.",
        parent=None,
    ):
        super().__init__(parent)
        self.setObjectName("Card")
        self.setStyleSheet(f"""
            QFrame#Card {{
                background-color: {BG_SURFACE};
                border: 1px solid {CRITICAL};
                border-radius: 8px;
            }}
        """)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(8)
        layout.setAlignment(Qt.AlignCenter)

        # Lucide alert-triangle icon
        lbl_icon = QLabel()
        lbl_icon.setPixmap(get_pixmap("alert-triangle", color=CRITICAL, size=38))
        lbl_icon.setAlignment(Qt.AlignCenter)
        layout.addWidget(lbl_icon)

        lbl_title = QLabel(title)
        lbl_title.setStyleSheet(f"font-size: 14px; font-weight: 700; color: {CRITICAL};")
        lbl_title.setAlignment(Qt.AlignCenter)
        layout.addWidget(lbl_title)

        lbl_desc = QLabel(error_msg)
        lbl_desc.setWordWrap(True)
        lbl_desc.setStyleSheet(f"font-size: 11px; color: {TEXT_SECONDARY};")
        lbl_desc.setAlignment(Qt.AlignCenter)
        layout.addWidget(lbl_desc)

        btn_retry = QPushButton("Thử lại")
        btn_retry.setCursor(Qt.PointingHandCursor)
        btn_retry.setStyleSheet(f"""
            QPushButton {{
                background-color: #7F1D1D;
                color: #F87171;
                border: 1px solid {CRITICAL};
                border-radius: 4px;
                padding: 5px 14px;
                font-weight: 600;
            }}
            QPushButton:hover {{
                background-color: {CRITICAL};
                color: #FFFFFF;
            }}
        """)
        btn_retry.clicked.connect(self.retry_clicked.emit)
        layout.addWidget(btn_retry, alignment=Qt.AlignCenter)
