"""Main entry point for PySide6 Desktop Application."""
import os
import sys
from pathlib import Path

# Thêm root vào sys.path để import agent và app
ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from PySide6.QtCore import Qt
from PySide6.QtGui import QFont
from PySide6.QtWidgets import QApplication

from app.ui.main_window import MainWindow


def run_desktop():
    # Cấu hình thuộc tính ứng dụng
    QApplication.setApplicationName("DLP Sentinel AI")
    QApplication.setOrganizationName("DeepMind Academy")

    app = QApplication(sys.argv)

    # Nạp stylesheet Dark Theme
    qss_path = ROOT_DIR / "app" / "theme" / "dark.qss"
    if qss_path.exists():
        app.setStyleSheet(qss_path.read_text(encoding="utf-8"))

    # Đặt font chuẩn
    font = QFont("Segoe UI", 10)
    app.setFont(font)

    window = MainWindow(cfg_path=str(ROOT_DIR / "config.json"))
    window.show()

    return app.exec()


if __name__ == "__main__":
    sys.exit(run_desktop())
