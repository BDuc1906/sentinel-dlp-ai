"""SplashScreen: Màn hình khởi động Cyber Security SOC cao cấp (v2.2).
Trải nghiệm mở ứng dụng mượt mà, chuyên nghiệp: Logo Fade-in/Glow, tiến trình thật (Zero Fake Percentage),
và chuyển cảnh Fade-out nhẹ nhàng sang Dashboard dưới 2 giây.
"""
from pathlib import Path
from typing import Callable, Optional

from PySide6.QtCore import (
    QEasingCurve,
    QPropertyAnimation,
    QRect,
    QSize,
    Qt,
    QTimer,
    Signal,
)
from PySide6.QtGui import (
    QColor,
    QFont,
    QPainter,
    QPixmap,
)
from PySide6.QtWidgets import (
    QFrame,
    QGraphicsDropShadowEffect,
    QGraphicsOpacityEffect,
    QHBoxLayout,
    QLabel,
    QProgressBar,
    QVBoxLayout,
    QWidget,
)

from app.theme.icons import get_pixmap
from app.theme.palette import (
    ACCENT,
    BG_MAIN,
    BG_SURFACE,
    BORDER,
    TEXT_MUTED,
    TEXT_PRIMARY,
    TEXT_SECONDARY,
)


class SplashScreen(QWidget):
    """Màn hình khởi động động phong cách Enterprise SOC Security."""
    init_completed = Signal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowFlags(Qt.WindowStaysOnTopHint | Qt.FramelessWindowHint)
        self.setAttribute(Qt.WA_TranslucentBackground, True)
        self.setFixedSize(540, 340)

        # Căn giữa màn hình
        screen_geo = self.screen().geometry()
        x = (screen_geo.width() - self.width()) // 2
        y = (screen_geo.height() - self.height()) // 2
        self.move(x, y)

        # Hiệu ứng mờ đục toàn bộ cửa sổ (dùng cho Fade-in và Fade-out)
        self.window_opacity_effect = QGraphicsOpacityEffect(self)
        self.setGraphicsEffect(self.window_opacity_effect)
        self.window_opacity_effect.setOpacity(0.0)

        # Container chính bo góc với viền Cyber
        container = QFrame(self)
        container.setGeometry(10, 10, 520, 320)
        container.setStyleSheet(f"""
            QFrame {{
                background-color: #0B1220;
                border: 1px solid #1E2D43;
                border-radius: 12px;
            }}
        """)

        # Drop shadow cho viền nổi bật
        shadow = QGraphicsDropShadowEffect(self)
        shadow.setBlurRadius(28)
        shadow.setColor(QColor(34, 211, 238, 55)) # Cyan glow
        shadow.setOffset(0, 4)
        container.setGraphicsEffect(shadow)

        layout = QVBoxLayout(container)
        layout.setContentsMargins(36, 32, 36, 24)
        layout.setSpacing(0)

        # 1. Top Section: Logo Khiên với Glow nhẹ
        logo_box = QHBoxLayout()
        logo_box.setAlignment(Qt.AlignCenter)
        
        self.lbl_logo = QLabel()
        logo_pix = get_pixmap("logo", size=68)
        if logo_pix.isNull():
            # Fallback sang logo-symbol.png
            from shared.paths import get_resource_path
            logo_p = get_resource_path("resources", "branding", "logo-symbol.png")
            if logo_p.exists():
                logo_pix = QPixmap(str(logo_p)).scaled(68, 68, Qt.KeepAspectRatio, Qt.SmoothTransformation)
        self.lbl_logo.setPixmap(logo_pix)
        self.lbl_logo.setFixedSize(68, 68)
        self.lbl_logo.setAlignment(Qt.AlignCenter)

        # Logo Glow effect
        logo_shadow = QGraphicsDropShadowEffect(self)
        logo_shadow.setBlurRadius(20)
        logo_shadow.setColor(QColor(34, 211, 238, 140)) # Bright cyan glow
        logo_shadow.setOffset(0, 0)
        self.lbl_logo.setGraphicsEffect(logo_shadow)

        logo_box.addWidget(self.lbl_logo)
        layout.addLayout(logo_box)
        layout.addSpacing(14)

        # 2. Product Name & Tagline
        lbl_title = QLabel("SENTINEL DLP AI")
        lbl_title.setAlignment(Qt.AlignCenter)
        lbl_title.setStyleSheet(f"""
            font-size: 20px;
            font-weight: 800;
            color: {TEXT_PRIMARY};
            letter-spacing: 1.5px;
        """)
        layout.addWidget(lbl_title)
        layout.addSpacing(4)

        lbl_tagline = QLabel("Protect Data. Detect Risk. Act Intelligently.")
        lbl_tagline.setAlignment(Qt.AlignCenter)
        lbl_tagline.setStyleSheet(f"""
            font-size: 12px;
            font-weight: 600;
            color: {ACCENT};
            letter-spacing: 0.5px;
        """)
        layout.addWidget(lbl_tagline)

        layout.addStretch()

        # 3. Status Text & Percentage Row
        status_row = QHBoxLayout()
        self.lbl_status = QLabel("Initializing Security Core...")
        self.lbl_status.setStyleSheet(f"font-size: 11px; font-weight: 600; color: {TEXT_SECONDARY};")
        
        self.lbl_percent = QLabel("0%")
        self.lbl_percent.setStyleSheet(f"font-size: 11px; font-weight: 700; color: {ACCENT};")
        
        status_row.addWidget(self.lbl_status)
        status_row.addStretch()
        status_row.addWidget(self.lbl_percent)
        layout.addLayout(status_row)
        layout.addSpacing(6)

        # 4. Sleek Progress Bar (Cyan Glow Bar)
        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_bar.setTextVisible(False)
        self.progress_bar.setFixedHeight(4)
        self.progress_bar.setStyleSheet(f"""
            QProgressBar {{
                background-color: #0D1828;
                border: none;
                border-radius: 2px;
            }}
            QProgressBar::chunk {{
                background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0,
                    stop:0 #0284C7, stop:1 #22D3EE);
                border-radius: 2px;
            }}
        """)
        layout.addWidget(self.progress_bar)
        layout.addSpacing(12)

        # 5. Footer: Edition & Architecture
        footer_row = QHBoxLayout()
        lbl_edition = QLabel("v2.2 Enterprise SOC Edition")
        lbl_edition.setStyleSheet(f"font-size: 10px; color: {TEXT_MUTED}; font-weight: 500;")
        
        lbl_mode = QLabel("Local AI Defense • Zero Raw Leak")
        lbl_mode.setStyleSheet(f"font-size: 10px; color: {TEXT_MUTED}; font-weight: 500;")
        
        footer_row.addWidget(lbl_edition)
        footer_row.addStretch()
        footer_row.addWidget(lbl_mode)
        layout.addLayout(footer_row)

        self._anim = None

    def start_fade_in(self):
        """Hiệu ứng xuất hiện mượt mà (Fade-in 200ms)."""
        self.show()
        self._anim = QPropertyAnimation(self.window_opacity_effect, b"opacity")
        self._anim.setDuration(200)
        self._anim.setStartValue(0.0)
        self._anim.setEndValue(1.0)
        self._anim.setEasingCurve(QEasingCurve.OutCubic)
        self._anim.start()

    def update_progress(self, percent: int, message: str):
        """Cập nhật trạng thái tiến trình khởi tạo thật."""
        self.progress_bar.setValue(percent)
        self.lbl_percent.setText(f"{percent}%")
        self.lbl_status.setText(message)

    def fade_out_and_close(self, on_finished: Optional[Callable[[], None]] = None):
        """Hiệu ứng chuyển cảnh mờ dần sang cửa sổ chính (Fade-out 200ms)."""
        self._anim = QPropertyAnimation(self.window_opacity_effect, b"opacity")
        self._anim.setDuration(200)
        self._anim.setStartValue(1.0)
        self._anim.setEndValue(0.0)
        self._anim.setEasingCurve(QEasingCurve.InCubic)

        def _on_done():
            self.close()
            if on_finished:
                on_finished()

        self._anim.finished.connect(_on_done)
        self._anim.start()
