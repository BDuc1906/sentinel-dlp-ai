"""TitleBar: Thanh tiêu đề trên cùng hiển thị trạng thái hệ thống, heartbeat và nút điều khiển v2.2."""
from PySide6.QtCore import QSize, Qt, Signal
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QPushButton

from app.theme.icons import get_icon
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
        layout.setSpacing(12)

        # 1. Page Title
        self.lbl_title = QLabel("TỔNG QUAN HỆ THỐNG")
        self.lbl_title.setStyleSheet(f"font-size: 15px; font-weight: 700; color: {TEXT_PRIMARY};")
        layout.addWidget(self.lbl_title)

        layout.addStretch()

        # 2. Heartbeat Indicator
        self.lbl_heartbeat = QLabel("Heartbeat: Đang kết nối...")
        self.lbl_heartbeat.setStyleSheet(f"font-size: 11px; color: {TEXT_MUTED}; margin-right: 6px;")
        layout.addWidget(self.lbl_heartbeat)

        # 3. Separate Status Badges
        # Badge A: Agent Process Status
        self.badge_agent = StatusBadge("AGENT: STOPPED", "danger")
        layout.addWidget(self.badge_agent)

        # Badge B: Protection Mode Status
        self.badge_protection = StatusBadge("BẢO VỆ: TẮT", "danger")
        layout.addWidget(self.badge_protection)

        # Badge C: Ollama AI Status
        self.badge_ollama = StatusBadge("OLLAMA: OFFLINE", "neutral")
        layout.addWidget(self.badge_ollama)

        # 4. Action Buttons
        self.btn_toggle_agent = QPushButton("Khởi động Agent")
        self.btn_toggle_agent.setIcon(get_icon("play", color="#FFFFFF", size=14))
        self.btn_toggle_agent.setIconSize(QSize(14, 14))
        self.btn_toggle_agent.setCursor(Qt.PointingHandCursor)
        self.btn_toggle_agent.setStyleSheet(f"""
            QPushButton {{
                background-color: {PRIMARY};
                color: #FFFFFF;
                border: none;
                border-radius: 6px;
                padding: 6px 14px;
                font-weight: 600;
                font-size: 12px;
            }}
            QPushButton:hover {{
                background-color: #2563EB;
            }}
        """)
        self.btn_toggle_agent.clicked.connect(self.toggle_agent_requested.emit)
        layout.addWidget(self.btn_toggle_agent)

        self.btn_refresh = QPushButton()
        self.btn_refresh.setIcon(get_icon("refresh-cw", color=TEXT_SECONDARY, size=16))
        self.btn_refresh.setIconSize(QSize(16, 16))
        self.btn_refresh.setToolTip("Làm mới dữ liệu")
        self.btn_refresh.setCursor(Qt.PointingHandCursor)
        self.btn_refresh.setFixedSize(32, 32)
        self.btn_refresh.setStyleSheet(f"""
            QPushButton {{
                background-color: #172337;
                border: 1px solid {BORDER};
                border-radius: 6px;
            }}
            QPushButton:hover {{
                background-color: #1E2D43;
                border-color: {ACCENT};
            }}
        """)
        self.btn_refresh.clicked.connect(self.refresh_requested.emit)
        layout.addWidget(self.btn_refresh)

    def set_title(self, text: str):
        self.lbl_title.setText(text.upper())

    def update_agent_status(self, is_alive: bool, state: str = "stopped", heartbeat_text: str = ""):
        if heartbeat_text:
            self.lbl_heartbeat.setText(f"Heartbeat: {heartbeat_text}")

        if is_alive:
            self.badge_agent.set_badge("AGENT: RUNNING", "safe")
            self.badge_protection.set_badge("BẢO VỆ: HOẠT ĐỘNG", "safe")
            self.btn_toggle_agent.setText("Dừng Agent")
            self.btn_toggle_agent.setIcon(get_icon("pause", color="#F87171", size=14))
            self.btn_toggle_agent.setStyleSheet("""
                QPushButton {
                    background-color: #7F1D1D;
                    color: #F87171;
                    border: 1px solid #DC2626;
                    border-radius: 6px;
                    padding: 6px 14px;
                    font-weight: 600;
                    font-size: 12px;
                }
                QPushButton:hover {
                    background-color: #991B1B;
                    color: #FFFFFF;
                }
            """)
        else:
            self.badge_agent.set_badge("AGENT: STOPPED", "danger")
            self.badge_protection.set_badge("BẢO VỆ: TẮT", "danger")
            self.btn_toggle_agent.setText("Khởi động Agent")
            self.btn_toggle_agent.setIcon(get_icon("play", color="#FFFFFF", size=14))
            self.btn_toggle_agent.setStyleSheet(f"""
                QPushButton {{
                    background-color: {PRIMARY};
                    color: #FFFFFF;
                    border: none;
                    border-radius: 6px;
                    padding: 6px 14px;
                    font-weight: 600;
                    font-size: 12px;
                }}
                QPushButton:hover {{
                    background-color: #2563EB;
                }}
            """)

    def update_ollama_status(self, available: bool, model_name: str = ""):
        if available:
            short_model = model_name.split(":")[0] if model_name else "ONLINE"
            self.badge_ollama.set_badge(f"AI: {short_model.upper()}", "safe")
        else:
            self.badge_ollama.set_badge("AI: OFFLINE", "neutral")
