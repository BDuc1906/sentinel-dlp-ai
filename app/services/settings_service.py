"""SettingsService: Quản lý đọc, ghi và kiểm tra tính hợp lệ của cấu hình config.json."""
import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from agent.config import DEFAULTS, load_config
from shared.paths import ensure_user_config, get_app_dir, get_data_dir, is_frozen


class SettingsService:
    def __init__(self, config_path: Optional[str] = None):
        if config_path:
            self.config_path = Path(config_path).resolve()
        else:
            self.config_path = ensure_user_config()

    def get_config(self) -> Dict[str, Any]:
        """Tải cấu hình hiện tại kết hợp giá trị mặc định."""
        return load_config(self.config_path)

    def get_raw_json(self) -> str:
        """Đọc nguyên bản chuỗi JSON trong file."""
        if self.config_path.exists():
            return self.config_path.read_text(encoding="utf-8")
        return json.dumps(DEFAULTS, indent=2, ensure_ascii=False)

    def save_config(self, cfg_data: Dict[str, Any]) -> None:
        """Lưu cấu hình an toàn kèm tạo file backup."""
        # 1. Backup file cũ nếu tồn tại
        if self.config_path.exists():
            backup_path = self.config_path.with_suffix(".json.bak")
            try:
                shutil.copy2(self.config_path, backup_path)
            except Exception:
                pass

        # 2. Loại bỏ các trường nội bộ bắt đầu bằng dấu gạch dưới
        clean_cfg = {k: v for k, v in cfg_data.items() if not k.startswith("_")}

        # 3. Ghi file mới
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        content = json.dumps(clean_cfg, indent=2, ensure_ascii=False)
        self.config_path.write_text(content, encoding="utf-8")

    def save_raw_json(self, raw_str: str) -> None:
        """Kiểm tra cú pháp JSON và lưu file."""
        parsed = json.loads(raw_str)  # Sẽ bắn JSONDecodeError nếu lỗi
        self.save_config(parsed)

    def add_watch_dir(self, dir_path: str) -> bool:
        """Thêm thư mục cần giám sát bảo vệ."""
        cfg = self.get_config()
        p = str(Path(dir_path).resolve())
        dirs = [str(Path(d).resolve()) for d in cfg.get("watch_dirs", [])]
        if p not in dirs:
            dirs.append(p)
            cfg["watch_dirs"] = dirs
            self.save_config(cfg)
            return True
        return False

    def remove_watch_dir(self, dir_path: str) -> bool:
        """Xóa thư mục khỏi phạm vi giám sát."""
        cfg = self.get_config()
        p = str(Path(dir_path).resolve())
        dirs = [str(Path(d).resolve()) for d in cfg.get("watch_dirs", [])]
        if p in dirs:
            dirs.remove(p)
            cfg["watch_dirs"] = dirs
            self.save_config(cfg)
            return True
        return False

    def add_exclude_dir(self, dir_path: str) -> bool:
        """Thêm thư mục vào danh sách loại trừ giám sát."""
        cfg = self.get_config()
        p = str(Path(dir_path).resolve())
        excl = [str(Path(d).resolve()) for d in cfg.get("exclude_dirs", [])]
        if p not in excl:
            excl.append(p)
            cfg["exclude_dirs"] = excl
            self.save_config(cfg)
            return True
        return False

    def remove_exclude_dir(self, dir_path: str) -> bool:
        """Xóa thư mục khỏi danh sách loại trừ."""
        cfg = self.get_config()
        p = str(Path(dir_path).resolve())
        excl = [str(Path(d).resolve()) for d in cfg.get("exclude_dirs", [])]
        if p in excl:
            excl.remove(p)
            cfg["exclude_dirs"] = excl
            self.save_config(cfg)
            return True
        return False

    def get_suggested_protected_dirs(self) -> List[Dict[str, Any]]:
        """Trả về danh sách thư mục người dùng gợi ý cho trình hướng dẫn chọn vùng bảo vệ."""
        cfg = self.get_config()
        current = {os.path.normcase(str(Path(d).resolve())) for d in cfg.get("watch_dirs", [])}
        candidates = [
            ("Tài liệu cá nhân (Documents)", Path.home() / "Documents"),
            ("Màn hình chính (Desktop)", Path.home() / "Desktop"),
            ("Tệp tải xuống (Downloads)", Path.home() / "Downloads"),
            ("Đồng bộ đám mây (OneDrive)", Path.home() / "OneDrive"),
            ("Vùng thử nghiệm (Sandbox)", get_data_dir() / "data" / "sandbox"),
        ]
        out: List[Dict[str, Any]] = []
        seen_paths = set()
        for label, raw_p in candidates:
            try:
                rp = raw_p.resolve()
            except Exception:
                continue
            key = os.path.normcase(str(rp))
            if key in seen_paths or not rp.exists() or not rp.is_dir():
                continue
            seen_paths.add(key)
            out.append({
                "label": label,
                "path": str(rp),
                "already_watched": key in current,
            })
        return out

    def get_folder_coverage_status(self) -> List[Dict[str, Any]]:
        """Kiểm tra trạng thái thực tế của từng thư mục bảo vệ và loại trừ."""
        cfg = self.get_config()
        excl_norm = {os.path.normcase(str(Path(d).resolve())) for d in cfg.get("exclude_dirs", [])}
        rows: List[Dict[str, Any]] = []
        for raw_d in cfg.get("watch_dirs", []):
            p = Path(raw_d)
            p_norm = os.path.normcase(str(p.resolve()))
            if not p.exists() or not p.is_dir():
                st, btype, reason = "KHÔNG TỒN TẠI", "danger", "Đường dẫn chưa tồn tại trên đĩa"
            elif p_norm in excl_norm:
                st, btype, reason = "BỊ LOẠI TRỪ", "warning", "Đang nằm đồng thời trong exclude_dirs"
            elif not os.access(str(p), os.R_OK):
                st, btype, reason = "THIẾU QUYỀN", "danger", "Không có quyền đọc thư mục"
            else:
                st, btype, reason = "ĐANG BẢO VỆ", "safe", "Sẵn sàng giám sát thời gian thực"
            rows.append({
                "path": str(p),
                "role": "watch",
                "status": st,
                "badge_type": btype,
                "reason": reason,
            })
        for raw_e in cfg.get("exclude_dirs", []):
            p = Path(raw_e)
            exists = p.exists() and p.is_dir()
            rows.append({
                "path": str(p),
                "role": "exclude",
                "status": "LOẠI TRỪ" if exists else "KHÔNG TỒN TẠI",
                "badge_type": "neutral",
                "reason": "Bỏ qua khi quét & giám sát tệp" if exists else "Thư mục loại trừ chưa tồn tại",
            })
        return rows

    # ================= Khởi động cùng Windows (Startup with Windows) =================
    REG_RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
    APP_NAME = "SentinelDLPAgent"

    def is_startup_enabled(self) -> bool:
        """Kiểm tra xem ứng dụng đã được đăng ký khởi động cùng Windows chưa."""
        import sys
        if sys.platform != "win32":
            return False
        import winreg
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, self.REG_RUN_KEY, 0, winreg.KEY_READ) as key:
                val, _ = winreg.QueryValueEx(key, self.APP_NAME)
                return bool(val)
        except Exception:
            return False

    def set_startup_enabled(self, enable: bool) -> bool:
        """Bật/tắt tự động khởi động cùng Windows qua Registry."""
        if sys.platform != "win32":
            return False
        import winreg
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, self.REG_RUN_KEY, 0, winreg.KEY_SET_VALUE) as key:
                if enable:
                    if is_frozen():
                        cmd = f'"{sys.executable}" --minimized'
                    else:
                        run_script = get_app_dir() / "run_app.py"
                        pyw_bin = sys.executable.replace("python.exe", "pythonw.exe")
                        cmd = f'"{pyw_bin}" "{run_script}" --minimized'
                    winreg.SetValueEx(key, self.APP_NAME, 0, winreg.REG_SZ, cmd)
                else:
                    try:
                        winreg.DeleteValue(key, self.APP_NAME)
                    except FileNotFoundError:
                        pass
            return True
        except Exception:
            return False
