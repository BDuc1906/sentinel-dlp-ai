"""Kho lưu trữ hành động phản hồi (ActionRepository)."""
import time
from typing import Any, Dict, List, Optional

from ..connection import DatabaseConnection


class ActionRepository:
    """Truy vấn và thao tác trên bảng actions."""

    def __init__(self, connection: DatabaseConnection):
        self.connection = connection

    def add_action(self, alert_id: int, action: str, target: Any) -> int:
        cur = self.connection.execute(
            "INSERT INTO actions(ts,alert_id,action,target) VALUES(?,?,?,?)",
            (time.time(), alert_id, action, str(target)),
        )
        return cur.lastrowid

    def has_active_action(self, alert_id: int, action: str, target: Any) -> bool:
        """Kiểm tra đã có hành động `pending` hoặc `approved` trùng `(alert_id, action, target)` chưa."""
        row = self.connection.fetchone(
            "SELECT id FROM actions WHERE alert_id=? AND action=? AND target=? "
            "AND status IN ('pending', 'approved') LIMIT 1",
            (alert_id, action, str(target)),
        )
        return row is not None

    def add_action_unique(self, alert_id: int, action: str, target: Any) -> Optional[int]:
        """Chỉ thêm hành động chờ duyệt nếu chưa tồn tại bản ghi đang hoạt động trùng lặp."""
        if self.has_active_action(alert_id, action, target):
            return None
        return self.add_action(alert_id, action, target)

    def set_action_status(
        self, action_id: int, status: str, result: Optional[str] = None
    ) -> None:
        if status in ("executed", "failed", "rejected"):
            self.connection.execute(
                "UPDATE actions SET status=?, result=COALESCE(?,result), handled_at=? WHERE id=?",
                (status, result, time.time(), action_id),
            )
        else:
            self.connection.execute(
                "UPDATE actions SET status=?, result=COALESCE(?,result) WHERE id=?",
                (status, result, action_id),
            )

    def actions_for_alert(self, alert_id: int) -> List[Dict[str, Any]]:
        return self.connection.fetchall(
            "SELECT * FROM actions WHERE alert_id=? ORDER BY id", (alert_id,)
        )

    def actions_by_status(self, status: str) -> List[Dict[str, Any]]:
        return self.connection.fetchall(
            "SELECT * FROM actions WHERE status=? ORDER BY id", (status,)
        )

    def list_pending_actions(self) -> List[Dict[str, Any]]:
        sql = """
            SELECT a.id, a.ts, a.alert_id, a.action, a.target, a.status, a.result,
                   al.title, al.severity, al.score, al.rule
            FROM actions a
            LEFT JOIN alerts al ON a.alert_id = al.id
            WHERE a.status = 'pending'
            ORDER BY a.id ASC
        """
        return self.connection.fetchall(sql)

    def list_all_actions(self, limit: int = 100) -> List[Dict[str, Any]]:
        sql = """
            SELECT a.id, a.ts, a.alert_id, a.action, a.target, a.status, a.result, a.handled_at,
                   al.title, al.severity, al.score, al.rule
            FROM actions a
            LEFT JOIN alerts al ON a.alert_id = al.id
            ORDER BY a.id DESC LIMIT ?
        """
        return self.connection.fetchall(sql, (limit,))

    def get_action(self, action_id: int) -> Optional[Dict[str, Any]]:
        return self.connection.fetchone(
            "SELECT id, ts, alert_id, action, target, status, result, handled_at FROM actions WHERE id=?",
            (action_id,),
        )

    def count_pending(self) -> int:
        row = self.connection.fetchone("SELECT COUNT(*) AS c FROM actions WHERE status='pending'")
        return int(row["c"]) if row else 0
