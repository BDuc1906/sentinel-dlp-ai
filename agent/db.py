"""Lưu sự kiện, cảnh báo, hành động chờ duyệt vào SQLite (Agent facade trên Shared Storage)."""
from pathlib import Path
from typing import Any, Dict, List, Optional

from shared.storage import (
    ActionRepository,
    AlertRepository,
    AuditRepository,
    DatabaseConnection,
    EventRepository,
    SCHEMA,
    StatusRepository,
)


class Database:
    """Facade tương thích ngược cho Database layer của Agent, ủy quyền sang Shared Storage Repositories."""

    def __init__(self, path: str):
        self._connection = DatabaseConnection(path)
        self.conn = self._connection.get_connection()
        self.lock = self._connection._lock

        self._events = EventRepository(self._connection)
        self._alerts = AlertRepository(self._connection)
        self._actions = ActionRepository(self._connection)
        self._status = StatusRepository(self._connection)
        self._audit = AuditRepository(self._connection)

    def _exec(self, sql: str, args: tuple = ()):
        return self._connection.execute(sql, args)

    def _rows(self, sql: str, args: tuple = ()):
        return self._connection.fetchall(sql, args)

    # ---- ghi ----
    def add_event(self, ev: Dict[str, Any]):
        return self._events.add_event(ev)

    def add_alert(
        self,
        a: Dict[str, Any],
        severity: str,
        explanation: str,
        llm_used: bool | int,
        event_id: Optional[int] = None,
    ) -> int:
        return self._alerts.add_alert(a, severity, explanation, llm_used, event_id=event_id)

    def add_action(self, alert_id: int, action: str, target: Any):
        return self._actions.add_action(alert_id, action, target)

    def add_action_unique(self, alert_id: int, action: str, target: Any):
        return self._actions.add_action_unique(alert_id, action, target)

    def add_audit_log(
        self,
        actor: str,
        action: str,
        target: Optional[str] = None,
        status: str = "ok",
        detail: Any = None,
    ) -> int:
        return self._audit.log_action(actor, action, target=target, status=status, detail=detail)

    def list_audit_logs(self, actor: Optional[str] = None, limit: int = 200):
        return self._audit.list_logs(actor=actor, limit=limit)

    def set_action_status(self, action_id: int, status: str, result: Optional[str] = None):
        self._actions.set_action_status(action_id, status, result)

    def set_alert_status(self, alert_id: int, status: str):
        self._alerts.set_alert_status(alert_id, status)

    def update_alert_llm(self, alert_id: int, score: int, severity: str, explanation: str, suggested_action: str):
        self._alerts.update_alert_llm(alert_id, score, severity, explanation, suggested_action)

    def set_status(self, key: str, value: Any):
        self._status.set_status(key, value)

    # ---- đọc ----
    def get_status(self, key: str, default: Optional[str] = None):
        return self._status.get_status(key, default)

    def list_alerts(self, status: Optional[str] = None, limit: int = 200):
        return self._alerts.list_alerts(status=status, limit=limit)

    def get_alert(self, alert_id: int):
        return self._alerts.get_alert(alert_id)

    def list_events(self, limit: int = 500, kind: Optional[str] = None):
        return self._events.list_events(kind=kind, limit=limit)

    def actions_for_alert(self, alert_id: int):
        return self._actions.actions_for_alert(alert_id)

    def actions_by_status(self, status: str):
        return self._actions.actions_by_status(status)

    def count_alerts_by(self, column: str):
        return self._alerts.count_alerts_by(column)

    def close(self):
        self._connection.close()

    def close_all(self):
        self._connection.close_all()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close_all()
