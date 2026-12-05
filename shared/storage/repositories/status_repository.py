"""Kho lưu trữ trạng thái hệ thống và Agent (StatusRepository)."""
import time
from typing import Any, Dict, Optional

from ..connection import DatabaseConnection


class StatusRepository:
    """Truy vấn và thao tác trên bảng status."""

    def __init__(self, connection: DatabaseConnection):
        self.connection = connection

    def set_status(self, key: str, value: Any) -> None:
        self.connection.execute(
            "INSERT INTO status(key,value) VALUES(?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, str(value)),
        )

    def get_status(self, key: str, default: Optional[str] = None) -> Optional[str]:
        row = self.connection.fetchone("SELECT value FROM status WHERE key=?", (key,))
        return row["value"] if row else default

    def get_all_status(self) -> Dict[str, str]:
        rows = self.connection.fetchall("SELECT key, value FROM status")
        return {r["key"]: r["value"] for r in rows}

    def get_agent_status(self) -> Dict[str, Any]:
        st = self.get_all_status()
        hb = float(st.get("heartbeat", 0) or 0)
        now = time.time()
        raw_state = st.get("state", "stopped")
        is_alive = (now - hb) < 15.0 and raw_state == "running"
        disconnected = (not is_alive) and (raw_state == "running") and (hb > 0)

        last_sec = int(now - hb) if hb > 0 else -1
        if last_sec < 0:
            hb_text = "Chưa có tín hiệu"
        elif last_sec < 5:
            hb_text = "Vừa xong"
        elif last_sec < 60:
            hb_text = f"{last_sec}s trước"
        else:
            hb_text = f"{last_sec // 60}m trước"

        effective_state = "running" if is_alive else ("disconnected" if disconnected else raw_state)

        return {
            "is_alive": is_alive,
            "disconnected": disconnected,
            "state": effective_state,
            "heartbeat": hb,
            "last_seen_sec": last_sec,
            "heartbeat_text": hb_text,
            "dropped_events": int(st.get("dropped_events", 0) or 0),
            "queue_size": int(st.get("agent.queue_size", 0) or 0),
            "last_error": st.get("agent.last_error", ""),
        }
