"""QuarantineService: Quản lý vùng cách ly tệp an toàn, kiểm tra tính toàn vẹn SHA-256."""
import hashlib
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from agent.actions import list_quarantine, quarantine_file, restore_file


class QuarantineService:
    """Dịch vụ chuyên biệt quản lý kho cách ly tệp nghi ngờ mã độc hoặc rò rỉ dữ liệu."""

    def __init__(self, quarantine_dir: Optional[str] = None):
        self.quarantine_dir = Path(quarantine_dir).resolve() if quarantine_dir else None

    @staticmethod
    def calculate_sha256(file_path: Path) -> str:
        """Tính mã băm SHA-256 theo từng chunk 64KB để tránh tràn RAM đối với tệp lớn."""
        if not file_path.exists() or not file_path.is_file():
            return ""
        hasher = hashlib.sha256()
        try:
            with open(file_path, "rb") as f:
                while chunk := f.read(65536):
                    hasher.update(chunk)
            return hasher.hexdigest()
        except Exception:
            return ""

    def list_quarantined_files(self) -> List[Dict[str, Any]]:
        """Lấy danh sách tệp trong kho cách ly kèm thông số chi tiết."""
        if not self.quarantine_dir or not self.quarantine_dir.exists():
            return []
        files = list_quarantine(str(self.quarantine_dir))
        # Bổ sung tính toán dung lượng MB và timestamp định dạng
        for item in files:
            size_bytes = item.get("size", 0)
            item["size_mb"] = round(size_bytes / (1024 * 1024), 3) if size_bytes else 0.0
            ts = item.get("ts") or item.get("time", 0)
            item["formatted_time"] = (
                time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts)) if ts else "Không rõ"
            )
        return files

    def quarantine(self, src_path: str, reason: str = "", alert_id: Optional[int] = None) -> Tuple[bool, str]:
        """Di chuyển tệp vào kho cách ly."""
        if not self.quarantine_dir:
            return False, "Chưa cấu hình thư mục cách ly"
        return quarantine_file(src_path, str(self.quarantine_dir), reason=reason, alert_id=alert_id)

    def restore(self, quarantined_path: str) -> str:
        """Khôi phục tệp từ kho cách ly về vị trí ban đầu."""
        return restore_file(quarantined_path)

    def get_vault_stats(self) -> Dict[str, Any]:
        """Thống kê tổng số lượng tệp và dung lượng trong kho cách ly."""
        files = self.list_quarantined_files()
        total_size = sum(f.get("size", 0) for f in files)
        return {
            "total_files": len(files),
            "total_size_bytes": total_size,
            "total_size_mb": round(total_size / (1024 * 1024), 2),
            "vault_path": str(self.quarantine_dir) if self.quarantine_dir else "None",
        }
