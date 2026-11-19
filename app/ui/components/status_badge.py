"""StatusBadge: Huy hiệu trạng thái và mức độ nghiêm trọng (Severity/Status)."""
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QLabel

from app.theme.palette import (
    CRITICAL,
    CRITICAL_BG,
    INFO,
    PRIMARY,
    SUCCESS,
    SUCCESS_BG,
    TEXT_MUTED,
    WARNING,
    WARNING_BG,
)


class StatusBadge(QLabel):
    def __init__(self, text: str = "", badge_type: str = "info", parent=None):
        super().__init__(text, parent)
        self.setAlignment(Qt.AlignCenter)
        self.set_badge(text, badge_type)

    def set_badge(self, text: str, badge_type: str):
        self.setText(text.upper())
        
        bg = "#1E2D43"
        fg = "#E5EDF7"
        border = "#2A3A52"

        t = badge_type.lower()
        if t in ("high", "critical", "danger", "stopped"):
            bg = "#3A141A"
            fg = "#F87171"
            border = "#7F1D1D"
        elif t in ("medium", "warning", "pending", "open"):
            bg = "#38230D"
            fg = "#FBBF24"
            border = "#92400E"
        elif t in ("low", "info", "handled"):
            bg = "#0C2E46"
            fg = "#38BDF8"
            border = "#0369A1"
        elif t in ("safe", "success", "approved", "running", "active"):
            bg = "#093325"
            fg = "#34D399"
            border = "#065F46"
        elif t in ("dismissed", "muted", "neutral"):
            bg = "#18202F"
            fg = "#94A3B8"
            border = "#334155"

        self.setStyleSheet(f"""
            QLabel {{
                background-color: {bg};
                color: {fg};
                border: 1px solid {border};
                border-radius: 4px;
                padding: 3px 8px;
                font-size: 11px;
                font-weight: 700;
            }}
        """)
