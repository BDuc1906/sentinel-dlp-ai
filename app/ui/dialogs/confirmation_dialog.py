"""ConfirmationDialog: Hộp thoại xác nhận can thiệp an ninh (Human-in-the-Loop Safeguard)."""
from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
)

from app.theme.palette import (
    ACCENT,
    BG_MAIN,
    BG_SURFACE,
    BORDER,
    CRITICAL,
    PRIMARY,
    TEXT_MUTED,
    TEXT_PRIMARY,
    TEXT_SECONDARY,
    WARNING,
)


class ActionConfirmDialog(QDialog):
    def __init__(self, action_name: str, target: str, alert_info: dict, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Xác nhận can thiệp an ninh - Sentinel DLP")
        self.setFixedSize(500, 320)
        self.setStyleSheet(f"""
            QDialog {{
                background-color: {BG_MAIN};
                color: {TEXT_PRIMARY};
            }}
        """)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(14)

        # 1. Header Banner
        banner = QFrame()
        banner.setStyleSheet(f"""
            QFrame {{
                background-color: #3A141A;
                border: 1px solid #7F1D1D;
                border-radius: 8px;
                padding: 12px;
            }}
        """)
        b_layout = QHBoxLayout(banner)
        b_layout.setContentsMargins(8, 4, 8, 4)
        
        lbl_icon = QLabel()
        from app.theme.icons import get_pixmap
        lbl_icon.setPixmap(get_pixmap("alert-triangle", color="#F87171", size=24))
        lbl_icon.setFixedSize(24, 24)
        b_layout.addWidget(lbl_icon)

        title_box = QVBoxLayout()
        lbl_t1 = QLabel("CẢNH BÁO: HÀNH ĐỘNG CÓ THỂ ẢNH HƯỞNG HỆ THỐNG")
        lbl_t1.setStyleSheet("color: #F87171; font-weight: 700; font-size: 13px;")
        lbl_t2 = QLabel("Hệ thống yêu cầu con người phê duyệt trước khi can thiệp (Zero Automated False Quarantine).")
        lbl_t2.setStyleSheet(f"color: {TEXT_SECONDARY}; font-size: 11px;")
        title_box.addWidget(lbl_t1)
        title_box.addWidget(lbl_t2)
        b_layout.addLayout(title_box)

        layout.addWidget(banner)

        # 2. Details
        detail_card = QFrame()
        detail_card.setStyleSheet(f"background-color: {BG_SURFACE}; border: 1px solid {BORDER}; border-radius: 8px; padding: 12px;")
        d_layout = QVBoxLayout(detail_card)
        d_layout.setContentsMargins(10, 8, 10, 8)
        d_layout.setSpacing(6)

        lbl_act = QLabel(f"<b>Hành động:</b> <span style='color: #22D3EE;'>{action_name}</span>")
        lbl_tgt = QLabel(f"<b>Đối tượng tác động:</b> <span style='color: #FBBF24;'>{target}</span>")
        lbl_tgt.setWordWrap(True)
        lbl_rule = QLabel(f"<b>Sự cố kích hoạt:</b> {alert_info.get('title', 'N/A')} (Điểm rủi ro: {alert_info.get('score', 0)}/100)")
        
        d_layout.addWidget(lbl_act)
        d_layout.addWidget(lbl_tgt)
        d_layout.addWidget(lbl_rule)
        layout.addWidget(detail_card)

        # 3. Checkbox confirm
        self.chk_agree = QCheckBox("Tôi đã xác minh và đồng ý thực thi hành động can thiệp này.")
        self.chk_agree.stateChanged.connect(self._on_check_changed)
        layout.addWidget(self.chk_agree)

        # 4. Buttons
        btn_box = QHBoxLayout()
        btn_box.addStretch()

        self.btn_cancel = QPushButton("Hủy bỏ")
        self.btn_cancel.clicked.connect(self.reject)
        btn_box.addWidget(self.btn_cancel)

        self.btn_confirm = QPushButton("Xác nhận thực thi")
        self.btn_confirm.setEnabled(False)
        self.btn_confirm.setStyleSheet("""
            QPushButton:enabled {
                background-color: #DC2626;
                color: #FFFFFF;
                font-weight: 700;
            }
            QPushButton:enabled:hover {
                background-color: #B91C1C;
            }
        """)
        self.btn_confirm.clicked.connect(self.accept)
        btn_box.addWidget(self.btn_confirm)

        layout.addLayout(btn_box)

    def _on_check_changed(self, state):
        self.btn_confirm.setEnabled(state == Qt.Checked)
