"""Kho lưu trữ sự kiện cảm biến (EventRepository)."""
import json
import time
from typing import Any, Dict, List, Optional

from ..connection import DatabaseConnection


class EventRepository:
    """Truy vấn và thao tác trên bảng events."""

    def __init__(self, connection: DatabaseConnection):
        self.connection = connection

    def add_event(self, ev: Dict[str, Any]) -> int:
        proc = ev.get("process") or {}
        detail = {
            k: v
            for k, v in ev.items()
            if k not in ("kind", "ts", "path", "process", "pii", "sensitivity", "samples")
        }
        if isinstance(detail.get("files"), list):
            detail["files"] = detail["files"][:20]

        cur = self.connection.execute(
            "INSERT INTO events(ts,kind,path,process,sensitivity,pii,detail) VALUES(?,?,?,?,?,?,?)",
            (
                ev.get("ts", time.time()),
                ev["kind"],
                ev.get("dest_path") or ev.get("path"),
                proc.get("name") if isinstance(proc, dict) else str(proc),
                ev.get("sensitivity", 0),
                json.dumps(ev.get("pii", {}), ensure_ascii=False),
                json.dumps(detail, ensure_ascii=False, default=str),
            ),
        )
        return cur.lastrowid

    def list_events(self, kind: Optional[str] = None, limit: int = 200) -> List[Dict[str, Any]]:
        if kind and kind != "all":
            return self.connection.fetchall(
                "SELECT * FROM events WHERE kind=? ORDER BY id DESC LIMIT ?", (kind, limit)
            )
        return self.connection.fetchall("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,))

    def get_last_event_ts(self) -> float:
        row = self.connection.fetchone("SELECT ts FROM events ORDER BY id DESC LIMIT 1")
        return float(row["ts"]) if row and row.get("ts") else 0.0

    def count_events(self, min_ts: Optional[float] = None) -> int:
        if min_ts is not None:
            row = self.connection.fetchone("SELECT COUNT(*) AS c FROM events WHERE ts >= ?", (min_ts,))
        else:
            row = self.connection.fetchone("SELECT COUNT(*) AS c FROM events")
        return int(row["c"]) if row else 0
