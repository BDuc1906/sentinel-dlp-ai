"""SettingsService: Quản lý đọc, ghi và kiểm tra tính hợp lệ của cấu hình config.json."""
import json
import shutil
from pathlib import Path
from typing import Any, Dict

from agent.config import DEFAULTS, load_config


class SettingsService:
    def __init__(self, config_path: str = "config.json"):
        self.config_path = Path(config_path).resolve()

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
