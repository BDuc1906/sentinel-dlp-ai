"""UpdateDialog: Hộp thoại kiểm tra, xác thực SHA-256 và cập nhật phiên bản Sentinel DLP AI."""
from pathlib import Path
from typing import Optional

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QApplication,
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QTextBrowser,
    QVBoxLayout,
)

from app.theme.icons import COLOR_ACTIVE, get_icon, get_pixmap
from app.theme.palette import (
    ACCENT,
    BG_MAIN,
    BG_SURFACE,
    BORDER,
    PRIMARY,
    SUCCESS,
    TEXT_MUTED,
    TEXT_PRIMARY,
    TEXT_SECONDARY,
)
from app.ui.components.status_badge import StatusBadge
from app.workers.update_worker import UpdateCheckWorker, UpdateInstallWorker
from shared.version import APP_VERSION, DEFAULT_UPDATE_REPO
from updater import UpdateInfo, UpdateService


class UpdateDialog(QDialog):
    """Giao diện cập nhật phần mềm chuẩn Dark SOC: Kiểm tra -> SHA-256 -> Backup -> Cài đặt."""

    def __init__(
        self,
        cfg: dict,
        repo: str = DEFAULT_UPDATE_REPO,
        initial_info: Optional[UpdateInfo] = None,
        parent=None,
    ):
        super().__init__(parent)
        self.cfg = cfg
        self.repo = repo
        self._info: Optional[UpdateInfo] = initial_info
        self._check_worker: Optional[UpdateCheckWorker] = None
        self._install_worker: Optional[UpdateInstallWorker] = None

        self.setWindowTitle("Cập nhật Sentinel DLP AI")
        self.setFixedSize(560, 490)
        self.setStyleSheet(f"QDialog {{ background-color: {BG_MAIN}; border: 1px solid {BORDER}; }}")

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 22, 24, 22)
        layout.setSpacing(14)

        # 1. Header Card (Trạng thái hiện tại)
        hdr = QFrame()
        hdr.setStyleSheet(f"QFrame {{ background-color: {BG_SURFACE}; border: 1px solid {BORDER}; border-radius: 8px; }}")
        hdr_layout = QHBoxLayout(hdr)
        hdr_layout.setContentsMargins(16, 12, 16, 12)
        hdr_layout.setSpacing(12)

        logo_lbl = QLabel()
        logo_lbl.setPixmap(get_pixmap("logo", size=44))
        logo_lbl.setFixedSize(46, 46)
        hdr_layout.addWidget(logo_lbl)

        title_col = QVBoxLayout()
        title_col.setSpacing(2)
        lbl_app = QLabel(f"Sentinel DLP AI · Phiên bản {APP_VERSION}")
        lbl_app.setStyleSheet(f"font-size: 14px; font-weight: 700; color: {TEXT_PRIMARY}; border: none;")
        self.lbl_status_sub = QLabel("Ứng dụng đang được bảo vệ")
        self.lbl_status_sub.setStyleSheet(f"font-size: 11px; color: {TEXT_SECONDARY}; border: none;")
        title_col.addWidget(lbl_app)
        title_col.addWidget(self.lbl_status_sub)
        hdr_layout.addLayout(title_col, 1)

        self.badge_state = StatusBadge("KIỂM TRA", "neutral")
        hdr_layout.addWidget(self.badge_state)
        layout.addWidget(hdr)

        # 2. Update Info Card
        info_card = QFrame()
        info_card.setStyleSheet(f"QFrame {{ background-color: {BG_SURFACE}; border: 1px solid {BORDER}; border-radius: 8px; }}")
        info_layout = QVBoxLayout(info_card)
        info_layout.setContentsMargins(16, 14, 16, 14)
        info_layout.setSpacing(10)

        top_row = QHBoxLayout()
        self.lbl_update_heading = QLabel("Đang kết nối GitHub Releases...")
        self.lbl_update_heading.setStyleSheet(f"font-size: 14px; font-weight: 700; color: {ACCENT}; border: none;")
        top_row.addWidget(self.lbl_update_heading)
        top_row.addStretch()
        self.badge_type = StatusBadge("PATCH", "safe")
        self.badge_type.setVisible(False)
        top_row.addWidget(self.badge_type)
        info_layout.addLayout(top_row)

        self.lbl_new_ver = QLabel("")
        self.lbl_new_ver.setStyleSheet(f"font-size: 12px; font-weight: 600; color: {TEXT_PRIMARY}; border: none;")
        self.lbl_new_ver.setVisible(False)
        info_layout.addWidget(self.lbl_new_ver)

        self.txt_changelog = QTextBrowser()
        self.txt_changelog.setStyleSheet(
            f"background-color: #0D1828; border: 1px solid {BORDER}; border-radius: 6px; "
            f"padding: 10px; color: {TEXT_SECONDARY}; font-size: 12px;"
        )
        self.txt_changelog.setPlainText("Đang kiểm tra thông tin phát hành mới nhất...")
        info_layout.addWidget(self.txt_changelog, 1)

        # Bảo vệ dữ liệu note
        lbl_preserve = QLabel(
            "Dữ liệu bảo vệ: SQLite Database, Lịch sử sự cố, Vùng cách ly (Quarantine), "
            "Cấu hình và Mô hình UEBA được tự động sao lưu và giữ nguyên vẹn."
        )
        lbl_preserve.setWordWrap(True)
        lbl_preserve.setStyleSheet(f"font-size: 11px; color: {TEXT_MUTED}; border: none;")
        info_layout.addWidget(lbl_preserve)

        layout.addWidget(info_card, 1)

        # 3. Progress Bar
        prog_box = QVBoxLayout()
        prog_box.setSpacing(4)
        self.lbl_progress = QLabel("Sẵn sàng kiểm tra cập nhật")
        self.lbl_progress.setStyleSheet(f"font-size: 11px; color: {TEXT_SECONDARY};")
        self.progress = QProgressBar()
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        self.progress.setFixedHeight(10)
        self.progress.setTextVisible(False)
        self.progress.setStyleSheet(
            f"QProgressBar {{ background-color: #111C2E; border: 1px solid {BORDER}; border-radius: 5px; }}"
            f"QProgressBar::chunk {{ background-color: {ACCENT}; border-radius: 4px; }}"
        )
        prog_box.addWidget(self.lbl_progress)
        prog_box.addWidget(self.progress)
        layout.addLayout(prog_box)

        # 4. Action Buttons
        btn_row = QHBoxLayout()
        self.btn_recheck = QPushButton("Kiểm tra lại")
        self.btn_recheck.setIcon(get_icon("refresh-cw", size=14))
        self.btn_recheck.setCursor(Qt.PointingHandCursor)
        self.btn_recheck.setStyleSheet(
            f"QPushButton {{ background-color: #1E2D43; color: {TEXT_PRIMARY}; border: 1px solid {BORDER}; border-radius: 6px; padding: 7px 14px; }}"
            "QPushButton:hover { background-color: #2A3A52; }"
        )
        self.btn_recheck.clicked.connect(self.start_check)

        btn_row.addWidget(self.btn_recheck)
        btn_row.addStretch()

        self.btn_defer = QPushButton("Hoãn cập nhật")
        self.btn_defer.setCursor(Qt.PointingHandCursor)
        self.btn_defer.setStyleSheet(
            f"QPushButton {{ background-color: transparent; color: {TEXT_SECONDARY}; border: 1px solid {BORDER}; border-radius: 6px; padding: 7px 14px; }}"
            f"QPushButton:hover {{ color: {TEXT_PRIMARY}; background-color: #172337; }}"
        )
        self.btn_defer.clicked.connect(self.reject)

        self.btn_update = QPushButton("Tải & Cập nhật ngay")
        self.btn_update.setIcon(get_icon("download", color="#FFFFFF", size=14))
        self.btn_update.setCursor(Qt.PointingHandCursor)
        self.btn_update.setEnabled(False)
        self.btn_update.setStyleSheet(
            f"QPushButton {{ background-color: {PRIMARY}; color: #FFFFFF; border-radius: 6px; padding: 7px 18px; font-weight: 700; }}"
            "QPushButton:hover { background-color: #2563EB; }"
            "QPushButton:disabled { background-color: #1E293B; color: #64748B; }"
        )
        self.btn_update.clicked.connect(self._start_download_install)

        btn_row.addWidget(self.btn_defer)
        btn_row.addWidget(self.btn_update)
        layout.addLayout(btn_row)

        if self._info is not None:
            self._apply_info(self._info)
        else:
            self.start_check()

    def start_check(self):
        if self._check_worker and self._check_worker.isRunning():
            return
        self.btn_recheck.setEnabled(False)
        self.btn_update.setEnabled(False)
        self.badge_state.set_badge("ĐANG KIỂM TRA", "neutral")
        self.lbl_update_heading.setText(f"Đang kiểm tra bản mới tại {self.repo}...")
        self.progress.setRange(0, 0)

        from shared.paths import resolve_data_path
        db_path = resolve_data_path(self.cfg["db_path"]) if isinstance(self.cfg, dict) and self.cfg.get("db_path") else None
        self._check_worker = UpdateCheckWorker(
            repo=self.repo,
            current_version=APP_VERSION,
            db_path=db_path,
            parent=self,
        )
        self._check_worker.checked.connect(self._apply_info)
        self._check_worker.start()

    def _apply_info(self, info: UpdateInfo):
        self._info = info
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        self.btn_recheck.setEnabled(True)

        if info.error:
            self.badge_state.set_badge("CHƯA KẾT NỐI", "warning")
            self.lbl_update_heading.setText("Không thể kiểm tra bản cập nhật mới")
            self.lbl_new_ver.setVisible(False)
            self.badge_type.setVisible(False)
            self.txt_changelog.setPlainText(
                f"{info.error}\n\n"
                f"Kho lưu trữ phát hành: https://github.com/{self.repo}/releases\n"
                "Hệ thống bảo vệ vẫn hoạt động bình thường ở phiên bản hiện tại."
            )
            self.lbl_progress.setText("Kiểm tra hoàn tất (không có thay đổi)")
            return

        if not info.available:
            self.badge_state.set_badge("MỚI NHẤT", "safe")
            self.lbl_update_heading.setText("Bạn đang sử dụng phiên bản mới nhất!")
            self.lbl_new_ver.setText(f"Phiên bản hiện tại: {info.current_version} · Mới nhất: {info.latest_version}")
            self.lbl_new_ver.setVisible(True)
            self.badge_type.setVisible(False)
            self.txt_changelog.setMarkdown(info.changelog)
            self.lbl_progress.setText("Không cần cập nhật thêm.")
            self.btn_update.setEnabled(False)
            return

        # Có bản cập nhật mới!
        self.badge_state.set_badge("CÓ BẢN MỚI", "warning")
        self.lbl_update_heading.setText("Có bản cập nhật mới!")
        self.lbl_new_ver.setText(f"Phiên bản {info.latest_version}  ({info.release_name})")
        self.lbl_new_ver.setVisible(True)

        up_type = (info.update_type or "patch").upper()
        badge_map = {"PATCH": "safe", "MINOR": "warning", "MAJOR": "high"}
        self.badge_type.set_badge(up_type, badge_map.get(up_type, "neutral"))
        self.badge_type.setVisible(True)

        self.txt_changelog.setMarkdown(info.changelog)
        if not info.db_compatible:
            compat_msg = info.extra.get("db_compat_msg") or "Cơ sở dữ liệu không tương thích để nâng cấp tự động."
            self.lbl_progress.setText(compat_msg)
            self.btn_update.setEnabled(False)
        else:
            self.lbl_progress.setText("Nhấn 'Tải & Cập nhật ngay' để tải về và xác thực SHA-256.")
            self.btn_update.setEnabled(bool(info.download_url))

    def _start_download_install(self):
        if not self._info or not self._info.available:
            return
        if self._install_worker and self._install_worker.isRunning():
            return

        self.btn_update.setEnabled(False)
        self.btn_recheck.setEnabled(False)
        self.btn_defer.setEnabled(False)

        self._install_worker = UpdateInstallWorker(info=self._info, cfg=self.cfg, parent=self)
        self._install_worker.progress.connect(self._on_install_progress)
        self._install_worker.ready_to_install.connect(self._on_ready_to_install)
        self._install_worker.failed.connect(self._on_install_failed)
        self._install_worker.start()

    def _on_install_progress(self, pct: int, msg: str):
        self.progress.setValue(pct)
        self.lbl_progress.setText(msg)

    def _on_ready_to_install(self, setup_exe_str: str, backup_dir_str: str, sha_msg: str):
        self.progress.setValue(100)
        self.lbl_progress.setText(f"{sha_msg} · Đã sao lưu DB an toàn!")

        ans = QMessageBox.question(
            self,
            "Xác nhận cài đặt bản cập nhật",
            f"Đã tải và xác thực toàn vẹn thành công ({sha_msg}).\n"
            "Dữ liệu SQLite và cấu hình đã được sao lưu dự phòng.\n\n"
            "Ứng dụng và Security Agent sẽ tạm đóng trong giây lát để cài đặt phiên bản mới rồi tự khởi động lại. Tiếp tục?",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.Yes,
        )
        if ans != QMessageBox.Yes:
            self.btn_update.setEnabled(True)
            self.btn_recheck.setEnabled(True)
            self.btn_defer.setEnabled(True)
            return

        UpdateService.launch_external_updater(Path(setup_exe_str), Path(backup_dir_str))
        # Đóng an toàn ứng dụng để file .exe không bị Windows khóa
        win = self.parent()
        if win and hasattr(win, "_quit_application"):
            win._quit_application()
        else:
            QApplication.quit()

    def _on_install_failed(self, err: str):
        self.progress.setValue(0)
        self.lbl_progress.setText("Cập nhật bị hủy để bảo vệ an toàn.")
        self.btn_update.setEnabled(True)
        self.btn_recheck.setEnabled(True)
        self.btn_defer.setEnabled(True)
        QMessageBox.critical(self, "Lỗi cập nhật", err)
