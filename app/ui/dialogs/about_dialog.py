"""AboutDialog: Hộp thoại giới thiệu thông tin phần mềm Sentinel DLP AI."""
from pathlib import Path
from PySide6.QtCore import Qt
from PySide6.QtGui import QPixmap
from PySide6.QtWidgets import (
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from app.theme.palette import (
    ACCENT,
    BG_MAIN,
    BG_SURFACE,
    BORDER,
    PRIMARY,
    TEXT_MUTED,
    TEXT_PRIMARY,
    TEXT_SECONDARY,
)


class AboutDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Giới thiệu Sentinel DLP AI")
        self.setFixedSize(540, 520)
        self.setStyleSheet(f"""
            QDialog {{
                background-color: {BG_MAIN};
                border: 1px solid {BORDER};
            }}
        """)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 24, 28, 24)
        layout.setSpacing(16)

        # 1. Header with Logo
        header_box = QHBoxLayout()
        header_box.setSpacing(16)

        logo_lbl = QLabel()
        from app.theme.icons import get_pixmap
        logo_pix = get_pixmap("logo", size=64)
        if logo_pix.isNull():
            from shared.paths import get_resource_path
            logo_path = get_resource_path("resources", "branding", "logo-symbol.png")
            if logo_path.exists():
                logo_pix = QPixmap(str(logo_path)).scaled(64, 64, Qt.KeepAspectRatio, Qt.SmoothTransformation)
        logo_lbl.setPixmap(logo_pix)
        header_box.addWidget(logo_lbl)

        title_box = QVBoxLayout()
        title_box.setSpacing(2)
        lbl_name = QLabel("SENTINEL DLP AI")
        lbl_name.setStyleSheet(f"font-size: 20px; font-weight: 800; color: {TEXT_PRIMARY}; letter-spacing: 0.5px;")
        lbl_sub = QLabel("Enterprise Data Defense & Local Threat Hunting")
        lbl_sub.setStyleSheet(f"font-size: 12px; color: {ACCENT}; font-weight: 600;")
        from shared.version import APP_VERSION
        lbl_ver = QLabel(f"Phiên bản: {APP_VERSION} (Enterprise SOC Edition)")
        lbl_ver.setStyleSheet(f"font-size: 11px; color: {TEXT_MUTED};")

        title_box.addWidget(lbl_name)
        title_box.addWidget(lbl_sub)
        title_box.addWidget(lbl_ver)
        header_box.addLayout(title_box)
        header_box.addStretch()

        layout.addLayout(header_box)

        # Phân cách
        sep = QFrame()
        sep.setFixedHeight(1)
        sep.setStyleSheet(f"background-color: {BORDER};")
        layout.addWidget(sep)

        # 2. Tech Specs Card
        card = QFrame()
        card.setObjectName("Card")
        card.setStyleSheet(f"""
            QFrame#Card {{
                background-color: {BG_SURFACE};
                border: 1px solid {BORDER};
                border-radius: 8px;
            }}
        """)
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(16, 14, 16, 14)
        card_layout.setSpacing(8)

        lbl_desc = QLabel(
            "Sentinel DLP AI là hệ thống bảo vệ dữ liệu cá nhân và phát hiện hành vi rủi ro "
            "vận hành cục bộ trên hệ điều hành Windows. Hệ thống kết hợp cơ chế kiểm soát theo luật xác định, "
            "học máy bất thường (UEBA Isolation Forest) và mô hình ngôn ngữ lớn (Local LLM Qwen)."
        )
        lbl_desc.setWordWrap(True)
        lbl_desc.setStyleSheet(f"color: {TEXT_SECONDARY}; font-size: 12px; line-height: 1.4;")
        card_layout.addWidget(lbl_desc)

        specs_text = (
            "• <b>Triết lý an ninh:</b> Zero Raw PII Storage & Deterministic Rule Supremacy<br>"
            "• <b>Phát hiện rủi ro:</b> Động cơ 2 tầng (Luật R01-R10 & UEBA Isolation Forest R11)<br>"
            "• <b>Trợ lý AI:</b> Local Ollama (Qwen 3.5) phân tích giải thích ngữ cảnh bất đồng bộ<br>"
            "• <b>Vùng cách ly:</b> Xác thực toàn vẹn mật mã SHA-256 chống giả mạo<br>"
            "• <b>Giao diện:</b> PySide6 Dark SOC, tối ưu độ trễ với cơ chế Lazy Loading"
        )
        lbl_specs = QLabel(specs_text)
        lbl_specs.setStyleSheet(f"color: {TEXT_PRIMARY}; font-size: 11px;")
        card_layout.addWidget(lbl_specs)

        layout.addWidget(card)

        # 3. Author & License
        footer_info = QLabel(
            "<b>Đồ án Tốt nghiệp Kỹ sư An toàn Thông tin</b><br>"
            "Tác giả: <b>Bùi Anh Đức</b> (BDuc1906)<br>"
            "Giấy phép: MIT License (Học thuật & Nghiên cứu)"
        )
        footer_info.setStyleSheet(f"color: {TEXT_SECONDARY}; font-size: 11px;")
        layout.addWidget(footer_info)

        # 4. Buttons
        btn_box = QHBoxLayout()
        btn_box.addStretch()

        btn_close = QPushButton("Đóng")
        btn_close.setCursor(Qt.PointingHandCursor)
        btn_close.setStyleSheet(f"""
            QPushButton {{
                background-color: {PRIMARY};
                color: #FFFFFF;
                border: none;
                border-radius: 6px;
                padding: 8px 24px;
                font-weight: 600;
            }}
            QPushButton:hover {{
                background-color: #2563EB;
            }}
        """)
        btn_close.clicked.connect(self.accept)
        btn_box.addWidget(btn_close)

        layout.addLayout(btn_box)
