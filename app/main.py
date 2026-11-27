"""Main entry point for PySide6 Desktop Application."""
import os
import sys
import time
from pathlib import Path

# Thêm root vào sys.path để import agent và app
ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from PySide6.QtCore import Qt
from PySide6.QtGui import QFont, QIcon, QPixmap
from PySide6.QtWidgets import QApplication, QSplashScreen

from app.ui.main_window import MainWindow


def run_desktop():
    # Cấu hình thuộc tính ứng dụng
    QApplication.setApplicationName("Sentinel DLP AI")
    QApplication.setOrganizationName("DeepMind Academy")

    app = QApplication(sys.argv)

    # Đặt icon ứng dụng
    icon_path = ROOT_DIR / "resources" / "icons" / "app_icon.png"
    if icon_path.exists():
        app.setWindowIcon(QIcon(str(icon_path)))

    # Nạp stylesheet Dark Theme
    qss_path = ROOT_DIR / "app" / "theme" / "dark.qss"
    if qss_path.exists():
        app.setStyleSheet(qss_path.read_text(encoding="utf-8"))

    # Đặt font chuẩn
    font = QFont("Segoe UI", 10)
    app.setFont(font)

    # Hiển thị Splash Screen trong quá trình khởi tạo ứng dụng
    splash_path = ROOT_DIR / "resources" / "images" / "splash_screen.png"
    splash = None
    if splash_path.exists():
        splash_pix = QPixmap(str(splash_path))
        splash = QSplashScreen(splash_pix, Qt.WindowStaysOnTopHint | Qt.FramelessWindowHint)
        splash.show()
        app.processEvents()

    # Khởi tạo MainWindow
    window = MainWindow(cfg_path=str(ROOT_DIR / "config.json"))

    if splash:
        time.sleep(0.4)  # Giữ splash mượt mà 400ms để người dùng thấy thương hiệu
        splash.finish(window)

    window.show()

    return app.exec()


if __name__ == "__main__":
    sys.exit(run_desktop())
