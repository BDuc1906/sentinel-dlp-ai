"""TitleBar: Thanh tiêu đề trên cùng hiển thị trạng thái hệ thống và nút điều khiển."""
from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QPushButton

from app.theme.palette import (
    ACCENT,
    BG_SIDEBAR,
    BORDER,
    CRITICAL,
    PRIMARY,
    SUCCESS,
    TEXT_MUTED,
    TEXT_PRIMARY,
    TEXT_SECONDARY,
)
from app.ui.components.status_badge import StatusBadge


class TitleBar(QFrame):
    toggle_agent_requested = Signal()
    refresh_requested = Signal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("Header")
        self.setFixedHeight(58)

        layout = QHBoxLayout(self)
        layout.setContentsMargins(20, 8, 20, 8)
        layout.setSpacing(14)

        # 1. Page Title & Breadcrumb
        self.lbl_title = QLabel("TỔNG QUAN HỆ THỐNG")
        self.lbl_title.setStyleSheet(f"font-size: 16px; font-weight: 700; color: {TEXT_PRIMARY};")
        layout.addWidget(self.lbl_title)

        layout.addStretch()

        # 2. Ollama Status Badge
        self.badge_ollama = StatusBadge("OLLAMA OFFLINE", "neutral")
        layout.addWidget(self.badge_ollama)

        # 3. Agent Running Status
        self.badge_agent = StatusBadge("AGENT: CHƯA CHẠY", "danger")
        layout.addWidget(self.badge_agent)

        # 4. Action Buttons
        self.btn_toggle_agent = QPushButton("Khởi động Agent")
        self.btn_toggle_agent.setCursor(Qt.PointingHandCursor)
        self.btn_toggle_agent.setStyleSheet(f"""
            QPushButton {{
                background-color: {PRIMARY};
                color: #FFFFFF;
                border: none;
                border-radius: 6px;
                padding: 6px 14px;
                font-weight: 600;
            }}
            QPushButton:hover {{
                background-color: #2563EB;
            }}
        """)
        self.btn_toggle_agent.clicked.connect(self.toggle_agent_requested.emit)
        layout.addWidget(self.btn_toggle_agent)

        self.btn_refresh = QPushButton("🔄")
        self.btn_refresh.setToolTip("Làm mới dữ liệu")
        self.btn_refresh.setCursor(Qt.PointingHandCursor)
        self.btn_refresh.setFixedSize(32, 32)
        self.btn_refresh.setStyleSheet(f"""
            QPushButton {{
                background-color: #172337;
                border: 1px solid {BORDER};
                border-radius: 6px;
                color: {TEXT_SECONDARY};
                font-size: 14px;
            }}
            QPushButton:hover {{
                background-color: #1E2D43;
                color: {TEXT_PRIMARY};
            }}
        """)
        self.btn_refresh.clicked.connect(self.refresh_requested.emit)
        layout.addWidget(self.btn_refresh)

    def set_title(self, text: str):
        self.lbl_title.setText(text.upper())

    def update_agent_status(self, is_alive: bool, state: str = "stopped"):
        if is_alive:
            self.badge_agent.set_badge("🛡️ ĐANG BẢO VỆ", "safe")
            self.btn_toggle_agent.setText("Dừng Agent")
            self.btn_toggle_agent.setStyleSheet(f"""
                QPushButton {{
                    background-color: #7F1D1D;
                    color: #F87171;
                    border: 1px solid #DC2626;
                    border-radius: 6px;
                    padding: 6px 14px;
                    font-weight: 600;
                }}
                QPushButton:hover {{
                    background-color: #991B1B;
                    color: #FFFFFF;
                }}
            """)
        else:
            self.badge_agent.set_badge(f"AGENT: {state.upper()}", "danger")
            self.btn_toggle_agent.setText("Khởi động Agent")
            self.btn_toggle_agent.setStyleSheet(f"""
                QPushButton {{
                    background-color: {PRIMARY};
                    color: #FFFFFF;
                    border: none;
                    border-radius: 6px;
                    padding: 6px 14px;
                    font-weight: 600;
                }}
                QPushButton:hover {{
                    background-color: #2563EB;
                }}
            """)

    def update_ollama_status(self, is_available: bool, model_name: str = "qwen3.5:4b"):
        if is_available:
            self.badge_ollama.set_badge(f"🤖 {model_name} SẴN SÀNG", "info")
        else:
            self.badge_ollama.set_badge("🤖 OLLAMA OFFLINE", "neutral")
