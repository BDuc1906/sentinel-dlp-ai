"""Kho lưu trữ nhật ký kiểm toán thao tác (AuditRepository)."""
import json
import time
from typing import Any, Dict, List, Optional

from ..connection import DatabaseConnection


class AuditRepository:
    """Ghi và truy vấn bảng `audit_logs` cho các thao tác hệ thống, AI và người dùng."""

    def __init__(self, connection: DatabaseConnection):
        self.connection = connection

    def log_action(
        self,
        actor: str,
        action: str,
        target: Optional[str] = None,
        status: str = "ok",
        detail: Any = None,
        ts: Optional[float] = None,
    ) -> int:
        """Ghi một bản ghi kiểm toán vào `audit_logs`."""
        detail_str = (
            detail
            if isinstance(detail, str)
            else json.dumps(detail or {}, ensure_ascii=False, default=str)
        )
        cur = self.connection.execute(
            "INSERT INTO audit_logs(ts, actor, action, target, status, detail) VALUES(?,?,?,?,?,?)",
            (
                ts if ts is not None else time.time(),
                str(actor),
                str(action),
                str(target) if target is not None else None,
                str(status),
                detail_str,
            ),
        )
        return cur.lastrowid

    def list_logs(
        self, actor: Optional[str] = None, limit: int = 200
    ) -> List[Dict[str, Any]]:
        """Lấy danh sách nhật ký kiểm toán mới nhất."""
        if actor and actor != "all":
            return self.connection.fetchall(
                "SELECT * FROM audit_logs WHERE actor=? ORDER BY id DESC LIMIT ?",
                (actor, limit),
            )
        return self.connection.fetchall(
            "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?", (limit,)
        )
