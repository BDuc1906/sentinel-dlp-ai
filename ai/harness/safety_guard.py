"""ai.harness.safety_guard: Ngăn hành động nguy hiểm, bảo vệ tiến trình hệ thống & tệp nội bộ."""
import os
from pathlib import Path
from typing import Optional, Tuple

import psutil

from agent.actions import PROTECTED
from shared.paths import is_subpath

PROPOSAL_ACTIONS = {"quarantine", "block_process"}


class SafetyGuard:
    """Chặn tuyệt đối hành động tự ý xóa/cách ly/kill hoặc tác động vào tiến trình/tệp được bảo vệ."""

    def __init__(self, protected_dirs: Optional[list] = None):
        self.protected_dirs = [str(Path(d).resolve()) for d in (protected_dirs or []) if d]

    def validate_proposal(self, action: str, target: str) -> Tuple[bool, str]:
        act = (action or "").strip().lower()
        if act not in PROPOSAL_ACTIONS:
            return False, (
                f"Hành động '{action}' không nằm trong danh sách được phép đề xuất ({sorted(PROPOSAL_ACTIONS)})."
            )

        tgt = (target or "").strip()
        if not tgt:
            return False, "Thiếu đối tượng mục tiêu hợp lệ cho đề xuất xử lý."

        if act == "block_process":
            try:
                pid = int(tgt)
            except (TypeError, ValueError):
                return False, f"PID không hợp lệ: {tgt}"
            if pid <= 0 or pid == os.getpid():
                return False, "Từ chối đề xuất kết thúc chính tiến trình ứng dụng hoặc PID hệ thống."
            try:
                pname = psutil.Process(pid).name().lower()
                if pname in PROTECTED:
                    return False, f"Từ chối đề xuất dừng tiến trình hệ thống được bảo vệ: {pname}"
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
            return True, "Hợp lệ để tạo yêu cầu chờ người dùng phê duyệt (HITL)."

        if act == "quarantine":
            resolved_tgt = str(Path(tgt).resolve())
            for pdir in self.protected_dirs:
                if is_subpath(resolved_tgt, pdir):
                    return False, "Từ chối cách ly tệp dữ liệu/cấu hình nội bộ của Sentinel DLP AI."
            return True, "Hợp lệ để tạo yêu cầu cách ly chờ người dùng phê duyệt (HITL)."

        return False, "Hành động không hợp lệ."
