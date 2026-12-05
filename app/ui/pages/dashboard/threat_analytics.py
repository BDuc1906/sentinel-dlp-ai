"""Thành phần thanh tỷ lệ phân bổ hành vi rủi ro và phân tích mối đe dọa (Threat Analytics)."""
from typing import Any, Dict

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QProgressBar,
    QVBoxLayout,
    QWidget,
)

from app.theme.icons import get_pixmap
from app.theme.palette import (
    ACCENT,
    BG_SURFACE,
    BORDER,
    TEXT_MUTED,
    TEXT_PRIMARY,
    TEXT_SECONDARY,
)
from app.ui.components.status_badge import StatusBadge


class BehaviorBar(QWidget):
    """Thanh hiển thị tỷ lệ phân bổ hành vi rủi ro mượt mà."""

    def __init__(self, label: str, icon_name: str, color_hex: str, parent=None):
        super().__init__(parent)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 2, 0, 2)
        layout.setSpacing(8)

        self.lbl_icon = QLabel()
        pix = get_pixmap(icon_name, color=color_hex, size=14)
        self.lbl_icon.setPixmap(pix)
        self.lbl_icon.setFixedSize(16, 16)
        self.lbl_icon.setAlignment(Qt.AlignCenter)
        layout.addWidget(self.lbl_icon)

        self.lbl_name = QLabel(label)
        self.lbl_name.setStyleSheet(f"color: {TEXT_SECONDARY}; font-size: 11px; font-weight: 500;")
        self.lbl_name.setFixedWidth(145)
        layout.addWidget(self.lbl_name)

        self.bar = QProgressBar()
        self.bar.setRange(0, 100)
        self.bar.setValue(0)
        self.bar.setTextVisible(False)
        self.bar.setFixedHeight(8)
        self.bar.setStyleSheet(f"""
            QProgressBar {{
                background-color: #172337;
                border: 1px solid #1E2D43;
                border-radius: 4px;
            }}
            QProgressBar::chunk {{
                background-color: {color_hex};
                border-radius: 3px;
            }}
        """)
        layout.addWidget(self.bar)

        self.lbl_count = QLabel("0 (0%)")
        self.lbl_count.setStyleSheet(f"color: {TEXT_MUTED}; font-size: 11px; font-weight: 600;")
        self.lbl_count.setFixedWidth(70)
        self.lbl_count.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
        layout.addWidget(self.lbl_count)

    def set_data(self, count: int, total: int):
        pct = int((count / total) * 100) if total > 0 else 0
        self.bar.setValue(pct)
        self.lbl_count.setText(f"{count} ({pct}%)")


class ThreatAnalyticsWidget(QFrame):
    """Khung hiển thị phân tích mối đe dọa, mức độ nghiêm trọng và top PII."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("Card")
        self.setStyleSheet(
            f"QFrame#Card {{ background-color: {BG_SURFACE}; border: 1px solid {BORDER}; border-radius: 8px; }}"
        )
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 12, 16, 12)
        layout.setSpacing(8)

        threat_top_row = QHBoxLayout()
        lbl_threat_title = QLabel("PHÂN TÍCH MỐI ĐE DỌA & HÀNH VI (THREAT ANALYTICS)")
        lbl_threat_title.setStyleSheet(f"font-size: 12px; font-weight: 700; color: {TEXT_PRIMARY};")
        threat_top_row.addWidget(lbl_threat_title)
        threat_top_row.addStretch()

        self.badge_crit = StatusBadge("CRIT: 0", "critical")
        self.badge_high = StatusBadge("HIGH: 0", "high")
        self.badge_med = StatusBadge("MED: 0", "medium")
        self.badge_low = StatusBadge("LOW: 0", "low")
        threat_top_row.addWidget(self.badge_crit)
        threat_top_row.addWidget(self.badge_high)
        threat_top_row.addWidget(self.badge_med)
        threat_top_row.addWidget(self.badge_low)
        layout.addLayout(threat_top_row)

        # 5 nhóm hành vi rủi ro
        self.bar_pii = BehaviorBar("PII Exposure", "shield-alert", "#EF4444")
        self.bar_usb = BehaviorBar("USB Activity", "usb", "#F59E0B")
        self.bar_proc = BehaviorBar("Suspicious Process", "cpu", "#3B82F6")
        self.bar_ransom = BehaviorBar("Bulk Modification", "file-text", "#EC4899")
        self.bar_ueba = BehaviorBar("UEBA Anomaly", "brain-circuit", "#8B5CF6")

        layout.addWidget(self.bar_pii)
        layout.addWidget(self.bar_usb)
        layout.addWidget(self.bar_proc)
        layout.addWidget(self.bar_ransom)
        layout.addWidget(self.bar_ueba)

        # Top loại dữ liệu PII bị phát hiện
        top_pii_box = QHBoxLayout()
        top_pii_box.setSpacing(6)
        lbl_pii_head = QLabel("Top PII phát hiện:")
        lbl_pii_head.setStyleSheet(f"font-size: 11px; color: {TEXT_MUTED}; font-weight: 600;")
        top_pii_box.addWidget(lbl_pii_head)

        self.lbl_top_pii_tags = QLabel("Chưa phát hiện dữ liệu nhạy cảm")
        self.lbl_top_pii_tags.setStyleSheet(f"font-size: 11px; color: {ACCENT};")
        top_pii_box.addWidget(self.lbl_top_pii_tags)
        top_pii_box.addStretch()
        layout.addLayout(top_pii_box)

    def update_analytics(self, analytics: Dict[str, Any]):
        sev = analytics.get("severity_counts", {})
        self.badge_crit.set_badge(f"CRIT: {sev.get('critical', 0)}", "critical")
        self.badge_high.set_badge(f"HIGH: {sev.get('high', 0)}", "high")
        self.badge_med.set_badge(f"MED: {sev.get('medium', 0)}", "medium")
        self.badge_low.set_badge(f"LOW: {sev.get('low', 0)}", "low")

        beh = analytics.get("behavior_counts", {})
        tot = max(1, sum(beh.values()))
        self.bar_pii.set_data(beh.get("PII Exposure", 0), tot)
        self.bar_usb.set_data(beh.get("USB Activity", 0), tot)
        self.bar_proc.set_data(beh.get("Suspicious Process", 0), tot)
        self.bar_ransom.set_data(beh.get("Bulk Modification", 0), tot)
        self.bar_ueba.set_data(beh.get("UEBA Anomaly", 0), tot)

        top_pii = analytics.get("top_pii", [])
        if top_pii:
            tags = " • ".join([f"{name} ({count})" for name, count in top_pii])
            self.lbl_top_pii_tags.setText(tags)
        else:
            self.lbl_top_pii_tags.setText("Không phát hiện dữ liệu nhạy cảm trong kỳ")
