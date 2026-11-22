"""SettingsPage: Cấu hình hệ thống, ngưỡng rủi ro, kết nối Ollama và thông số vận hành."""
import json
from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from app.controllers.agent_controller import AgentController
from app.services.settings_service import SettingsService
from app.theme.palette import (
    ACCENT,
    BG_SURFACE,
    BORDER,
    PRIMARY,
    SUCCESS,
    TEXT_MUTED,
    TEXT_PRIMARY,
    TEXT_SECONDARY,
    WARNING,
)
from app.ui.components.status_badge import StatusBadge


class SettingsPage(QWidget):
    def __init__(self, settings_service: SettingsService, parent=None):
        super().__init__(parent)
        self.settings = settings_service

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(16)

        # 1. Header
        header = QFrame()
        header.setObjectName("Card")
        header.setStyleSheet(f"QFrame#Card {{ background-color: {BG_SURFACE}; border: 1px solid {BORDER}; border-radius: 8px; }}")
        h_layout = QHBoxLayout(header)
        h_layout.setContentsMargins(18, 12, 18, 12)
        h_layout.setSpacing(12)

        lbl_t = QLabel("CẤU HÌNH THÔNG SỐ VẬN HÀNH & CHÍNH SÁCH BẢO MẬT")
        lbl_t.setStyleSheet(f"font-size: 13px; font-weight: 700; color: {TEXT_PRIMARY};")
        h_layout.addWidget(lbl_t)
        h_layout.addStretch()

        self.btn_save = QPushButton("💾 Lưu toàn bộ cấu hình")
        self.btn_save.setCursor(Qt.PointingHandCursor)
        self.btn_save.setStyleSheet(f"""
            QPushButton {{
                background-color: {PRIMARY};
                color: #FFFFFF;
                font-weight: 700;
                padding: 7px 18px;
                border-radius: 6px;
            }}
            QPushButton:hover {{
                background-color: #2563EB;
            }}
        """)
        self.btn_save.clicked.connect(self._save_all)
        h_layout.addWidget(self.btn_save)

        layout.addWidget(header)

        # 2. Main Tab Widget
        self.tabs = QTabWidget()
        self.tabs.setStyleSheet(f"""
            QTabWidget::pane {{
                border: 1px solid {BORDER};
                background-color: {BG_SURFACE};
                border-radius: 8px;
                padding: 16px;
            }}
            QTabBar::tab {{
                background-color: #111C2E;
                color: {TEXT_SECONDARY};
                padding: 8px 16px;
                border: 1px solid {BORDER};
                border-bottom: none;
                border-top-left-radius: 6px;
                border-top-right-radius: 6px;
                margin-right: 4px;
            }}
            QTabBar::tab:selected {{
                background-color: {BG_SURFACE};
                color: {ACCENT};
                font-weight: 700;
                border-bottom: 2px solid {ACCENT};
            }}
        """)

        # Tab 1: Form trực quan
        tab_form = QWidget()
        form_layout = QVBoxLayout(tab_form)
        form_layout.setSpacing(16)

        grid = QGridLayout()
        grid.setHorizontalSpacing(24)
        grid.setVerticalSpacing(14)

        # Ngưỡng rủi ro
        grid.addWidget(QLabel("<b>NGƯỠNG RỦI RO & PHÁT HIỆN</b>"), 0, 0, 1, 2)
        
        grid.addWidget(QLabel("Điểm cảnh báo tối thiểu (alert_min):"), 1, 0)
        self.spin_alert_min = QSpinBox()
        self.spin_alert_min.setRange(10, 100)
        grid.addWidget(self.spin_alert_min, 1, 1)

        grid.addWidget(QLabel("Độ nhạy tối thiểu (sens_min):"), 2, 0)
        self.spin_sens_min = QSpinBox()
        self.spin_sens_min.setRange(1, 100)
        grid.addWidget(self.spin_sens_min, 2, 1)

        # Cảm biến & File
        grid.addWidget(QLabel("<b>CẢM BIẾN & THỜI GIAN QUÉT</b>"), 3, 0, 1, 2)

        grid.addWidget(QLabel("Dung lượng tệp tối đa quét (MB):"), 4, 0)
        self.spin_max_mb = QSpinBox()
        self.spin_max_mb.setRange(1, 200)
        grid.addWidget(self.spin_max_mb, 4, 1)

        grid.addWidget(QLabel("Chu kỳ quét tiến trình (giây):"), 5, 0)
        self.spin_poll_sec = QSpinBox()
        self.spin_poll_sec.setRange(1, 60)
        grid.addWidget(self.spin_poll_sec, 5, 1)

        # Mô hình AI Ollama
        grid.addWidget(QLabel("<b>KẾT NỐI AI CỤC BỘ (OLLAMA)</b>"), 6, 0, 1, 2)

        grid.addWidget(QLabel("URL dịch vụ Ollama:"), 7, 0)
        self.txt_ollama_url = QLineEdit()
        grid.addWidget(self.txt_ollama_url, 7, 1)

        grid.addWidget(QLabel("Tên mô hình (Model):"), 8, 0)
        self.txt_ollama_model = QLineEdit()
        grid.addWidget(self.txt_ollama_model, 8, 1)

        # Tùy chọn thông báo & tự động
        grid.addWidget(QLabel("<b>QUYỀN TỰ ĐỘNG & THÔNG BÁO</b>"), 9, 0, 1, 2)

        self.chk_notify = QCheckBox("Bật thông báo màn hình Windows (Windows Toast)")
        grid.addWidget(self.chk_notify, 10, 0, 1, 2)

        self.chk_startup = QCheckBox("Tự động khởi động cùng Windows khi đăng nhập (Startup with Windows)")
        grid.addWidget(self.chk_startup, 11, 0, 1, 2)

        self.chk_quarantine_auto = QCheckBox("Tự động cách ly tệp khi rủi ro nghiêm trọng (Không hỏi)")
        grid.addWidget(self.chk_quarantine_auto, 12, 0, 1, 2)

        self.chk_block_auto = QCheckBox("Tự động chặn tiến trình lạ khi rò rỉ dữ liệu (Không hỏi)")
        grid.addWidget(self.chk_block_auto, 13, 0, 1, 2)

        form_layout.addLayout(grid)
        form_layout.addStretch()
        self.tabs.addTab(tab_form, "Thiết lập cơ bản")

        # Tab 2: Raw JSON Editor
        tab_json = QWidget()
        json_layout = QVBoxLayout(tab_json)
        json_layout.setSpacing(10)

        lbl_j = QLabel("Chỉnh sửa cấu hình nâng cao dạng JSON (Hệ thống sẽ kiểm tra cú pháp trước khi lưu):")
        lbl_j.setStyleSheet(f"color: {TEXT_SECONDARY}; font-size: 12px;")
        json_layout.addWidget(lbl_j)

        self.txt_raw_json = QPlainTextEdit()
        self.txt_raw_json.setStyleSheet("background-color: #0D1828; color: #E5EDF7; font-family: 'Consolas', monospace; font-size: 12px;")
        json_layout.addWidget(self.txt_raw_json)

        self.tabs.addTab(tab_json, "Nâng cao (config.json)")

        layout.addWidget(self.tabs)

        self.load_settings()

    def load_settings(self):
        cfg = self.settings.get_config()
        th = cfg.get("thresholds", {})

        self.spin_alert_min.setValue(th.get("alert_min", 40))
        self.spin_sens_min.setValue(th.get("sens_min", 20))
        self.spin_max_mb.setValue(cfg.get("max_file_mb", 20))
        self.spin_poll_sec.setValue(cfg.get("process_poll_sec", 10))

        self.txt_ollama_url.setText(cfg.get("ollama_url", "http://localhost:11434"))
        self.txt_ollama_model.setText(cfg.get("ollama_model", "qwen3.5:4b"))

        self.chk_notify.setChecked(cfg.get("notify_desktop", True))
        self.chk_startup.setChecked(self.settings.is_startup_enabled())
        self.chk_quarantine_auto.setChecked(cfg.get("quarantine_auto", False))
        self.chk_block_auto.setChecked(cfg.get("block_process_auto", False))

        self.txt_raw_json.setPlainText(self.settings.get_raw_json())

    def _save_all(self):
        # Nếu đang ở Tab 2 (JSON editor)
        if self.tabs.currentIndex() == 1:
            try:
                raw_text = self.txt_raw_json.toPlainText()
                self.settings.save_raw_json(raw_text)
                self.load_settings()
                QMessageBox.information(self, "Thành công", "Đã lưu cấu hình JSON thành công!")
            except json.JSONDecodeError as e:
                QMessageBox.critical(self, "Lỗi cú pháp JSON", f"Không thể lưu do JSON sai cú pháp:\n{e}")
            return

        # Nếu đang ở Tab 1 (Form trực quan)
        cfg = self.settings.get_config()
        cfg.setdefault("thresholds", {})
        cfg["thresholds"]["alert_min"] = self.spin_alert_min.value()
        cfg["thresholds"]["sens_min"] = self.spin_sens_min.value()
        cfg["max_file_mb"] = self.spin_max_mb.value()
        cfg["process_poll_sec"] = self.spin_poll_sec.value()
        cfg["ollama_url"] = self.txt_ollama_url.text().strip()
        cfg["ollama_model"] = self.txt_ollama_model.text().strip()
        cfg["notify_desktop"] = self.chk_notify.isChecked()
        cfg["quarantine_auto"] = self.chk_quarantine_auto.isChecked()
        cfg["block_process_auto"] = self.chk_block_auto.isChecked()

        try:
            self.settings.save_config(cfg)
            self.settings.set_startup_enabled(self.chk_startup.isChecked())
            self.txt_raw_json.setPlainText(self.settings.get_raw_json())
            QMessageBox.information(self, "Thành công", "Đã lưu cấu hình thành công!\n(Lưu ý: Khởi động lại Agent để áp dụng ngay các thay đổi cảm biến)")
        except Exception as e:
            QMessageBox.critical(self, "Lỗi lưu cấu hình", str(e))
