"""app.workers.update_worker: Luồng nền kiểm tra và tải bản cập nhật an toàn không chặn UI."""
from PySide6.QtCore import QThread, Signal

from shared.version import APP_VERSION, DEFAULT_UPDATE_REPO
from updater import UpdateInfo, UpdateService, create_pre_update_backup


class UpdateCheckWorker(QThread):
    """Kiểm tra phiên bản mới từ GitHub Releases ở tiến trình nền."""
    checked = Signal(object)  # UpdateInfo

    def __init__(
        self,
        repo: str = DEFAULT_UPDATE_REPO,
        current_version: str = APP_VERSION,
        db_path=None,
        parent=None,
    ):
        super().__init__(parent)
        self.repo = repo
        self.current_version = current_version
        self.db_path = db_path

    def run(self):
        svc = UpdateService(repo=self.repo)
        info = svc.check_for_updates(current_version=self.current_version, db_path=self.db_path)
        self.checked.emit(info)


class UpdateInstallWorker(QThread):
    """Tải bộ cài đặt, kiểm tra SHA-256 và sao lưu dữ liệu SQLite/Config trước khi cập nhật."""
    progress = Signal(int, str)
    ready_to_install = Signal(str, str, str)  # (setup_exe_path, backup_dir_path, sha_message)
    failed = Signal(str)

    def __init__(self, info: UpdateInfo, cfg: dict, parent=None):
        super().__init__(parent)
        self.info = info
        self.cfg = cfg

    def run(self):
        try:
            from shared.paths import resolve_data_path

            svc = UpdateService()
            upd_cfg = self.cfg.get("updater", {}) if isinstance(self.cfg, dict) else {}
            db_path = resolve_data_path(self.cfg["db_path"]) if isinstance(self.cfg, dict) and self.cfg.get("db_path") else None
            require_auth = bool(upd_cfg.get("require_authenticode", False) or upd_cfg.get("expected_signer"))
            setup_path, sha_msg = svc.download_and_verify(
                self.info,
                progress_cb=lambda pct, msg: self.progress.emit(int(pct * 0.9), msg),
                require_authenticode=require_auth,
                expected_signer=upd_cfg.get("expected_signer"),
                db_path=db_path,
            )
            self.progress.emit(95, "Đang sao lưu cơ sở dữ liệu SQLite & cấu hình trước nâng cấp...")
            backup_dir = create_pre_update_backup(self.cfg, current_version=self.info.current_version)
            self.progress.emit(100, "Sẵn sàng cài đặt bản cập nhật an toàn!")
            self.ready_to_install.emit(str(setup_path), str(backup_dir), sha_msg)
        except Exception as e:
            self.failed.emit(str(e))
