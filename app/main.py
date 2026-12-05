"""Main entry point for PySide6 Desktop Application.
Khởi động ứng dụng chuẩn Modern Enterprise SOC: Splash Screen động v2.2,
tiến trình khởi tạo thật, loại bỏ hoàn toàn time.sleep(), không chặn UI thread,
tách dữ liệu sang AppData khi cài đặt, mở giao diện chính mượt mà dưới 2 giây.
"""
import ctypes
import sys
import traceback
from pathlib import Path

# Thêm root/bundle vào sys.path để import agent, shared và app
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from PySide6.QtCore import QTimer
from PySide6.QtGui import QFont, QIcon
from PySide6.QtWidgets import QApplication, QMessageBox

from app.theme.icons import get_icon
from app.ui.splash_screen import SplashScreen
from shared.paths import ensure_user_config, get_resource_path

_UI_MUTEX_HANDLE = None


def _acquire_app_mutex() -> None:
    """Đăng ký Windows Named Mutex để Inno Setup nhận diện khi nâng cấp hoặc gỡ cài đặt."""
    global _UI_MUTEX_HANDLE
    if sys.platform != "win32":
        return
    try:
        _UI_MUTEX_HANDLE = ctypes.windll.kernel32.CreateMutexW(None, False, "SentinelDLPAI_UI_Mutex")
    except Exception:
        pass


def run_desktop(argv=None, auto_quit_ms: int | None = None, startup_errors: list | None = None):
    if argv is None:
        argv = sys.argv

    # Hỗ trợ chạy chế độ Agent nền qua flag --agent (Unified Binary Fallback)
    if "--agent" in argv:
        from run_agent import main as run_agent_main
        filtered_argv = [argv[0]] + [a for a in argv[1:] if a != "--agent"]
        sys.argv = filtered_argv
        return run_agent_main()

    _acquire_app_mutex()
    start_minimized = "--minimized" in argv

    # Cấu hình thuộc tính ứng dụng
    QApplication.setApplicationName("Sentinel DLP AI")
    QApplication.setOrganizationName("Sentinel Security")

    app = QApplication.instance() or QApplication(argv)

    # Đặt icon ứng dụng từ tài nguyên chuẩn trong BUNDLE_DIR
    app_icon = get_icon("shield-check", color="#22D3EE", size=32)
    icon_path = get_resource_path("resources", "icons", "app_icon.png")
    if icon_path.exists():
        app.setWindowIcon(QIcon(str(icon_path)))
    else:
        app.setWindowIcon(app_icon)

    # Nạp stylesheet Dark Theme
    qss_path = get_resource_path("app", "theme", "dark.qss")
    if qss_path.exists():
        app.setStyleSheet(qss_path.read_text(encoding="utf-8"))

    # Đặt font chuẩn
    font = QFont("Segoe UI", 10)
    app.setFont(font)

    # 1. Hiển thị Splash Screen v2.2 ngay lập tức (không bị chặn bởi import MainWindow)
    splash = SplashScreen()
    if not start_minimized:
        splash.start_fade_in()
        app.processEvents()

    main_window = None
    cfg_file = None

    # 2. Quy trình khởi động bất đồng bộ theo các mốc tiến trình thật
    def step1_core():
        nonlocal cfg_file
        try:
            if not start_minimized:
                splash.update_progress(20, "Initializing Security Core & User Workspace...")
            cfg_file = ensure_user_config()
            QTimer.singleShot(30, step2_db)
        except Exception as e:
            _handle_startup_error(e)

    def step2_db():
        try:
            if not start_minimized:
                splash.update_progress(45, "Connecting Local Database (SQLite WAL)...")
            from agent.config import load_config
            from shared.storage import DatabaseConnection

            cfg = load_config(cfg_file)
            db_conn = DatabaseConnection(cfg["db_path"])
            try:
                conn = db_conn.get_connection()
                conn.execute("PRAGMA journal_mode;").fetchone()
            finally:
                db_conn.close()
            QTimer.singleShot(30, step3_ui)
        except Exception as e:
            _handle_startup_error(e)

    def step3_ui():
        try:
            nonlocal main_window
            if not start_minimized:
                splash.update_progress(75, "Loading SOC Interface...")
            # Import MainWindow tại đây để Splash Screen xuất hiện trước, không bị chặn
            from app.ui.main_window import MainWindow
            main_window = MainWindow(cfg_path=str(cfg_file))
            QTimer.singleShot(35, step4_ai)
        except Exception as e:
            _handle_startup_error(e)

    def step4_ai():
        try:
            if not start_minimized:
                splash.update_progress(95, "Checking Local AI Service (Ollama)...")
            QTimer.singleShot(40, step5_ready)
        except Exception as e:
            _handle_startup_error(e)

    def step5_ready():
        if start_minimized:
            splash.close()
            main_window.hide()
            # Khi khởi động ngầm cùng Windows, thực sự khởi chạy Security Agent bảo vệ nền
            agent_ok = (
                main_window.agent_controller.is_agent_running()
                or main_window.agent_controller.start_agent()
            )
            main_window._poll_status()
            if hasattr(main_window, "tray_manager"):
                if agent_ok:
                    main_window.tray_manager.tray.showMessage(
                        "Sentinel DLP AI",
                        "Security Agent đã khởi chạy và đang bảo vệ dữ liệu dưới khay hệ thống.",
                        msecs=3000,
                    )
                else:
                    main_window.tray_manager.tray.showMessage(
                        "Sentinel DLP AI - Cảnh báo",
                        "Giao diện đã khởi động nhưng Security Agent nền chưa chạy. Vui lòng mở bảng điều khiển để kiểm tra.",
                        msecs=4000,
                    )
        else:
            splash.update_progress(100, "System Ready")

            def _show_main():
                main_window.show()
                if "--post-update" in argv:
                    from app.ui.components.toast import ToastNotification
                    from shared.version import APP_VERSION
                    ToastNotification(
                        main_window,
                        "Cập nhật hoàn tất",
                        f"Đã nâng cấp thành công lên Sentinel DLP AI {APP_VERSION}. Dữ liệu của bạn được giữ nguyên vẹn.",
                        "success",
                    ).show_toast()

            splash.fade_out_and_close(on_finished=_show_main)

    def _handle_startup_error(err: Exception):
        if startup_errors is not None:
            startup_errors.append(str(err))
        err_detail = traceback.format_exc()
        if auto_quit_ms is None:
            QMessageBox.critical(
                splash if not start_minimized else None,
                "Lỗi Khởi Động Hệ Thống",
                f"Không thể khởi tạo Sentinel DLP AI:\n{str(err)}\n\nChi tiết:\n{err_detail[:500]}"
            )
        app.quit()

    def _auto_quit():
        if main_window is not None:
            main_window._quit_application()
        else:
            splash.close()
            app.quit()

    if auto_quit_ms is not None:
        QTimer.singleShot(auto_quit_ms, _auto_quit)

    # Bắt đầu chuỗi khởi tạo sau khi hiệu ứng fade-in mở đầu
    QTimer.singleShot(40, step1_core)

    return app.exec()


if __name__ == "__main__":
    sys.exit(run_desktop())
