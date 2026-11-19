"""DatabaseService: Giao tiếp SQLite an toàn với cơ chế WAL dành riêng cho ứng dụng Desktop."""
import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from agent.actions import list_quarantine, restore_file


class DatabaseService:
    def __init__(self, db_path: str, quarantine_dir: Optional[str] = None):
        self.db_path = Path(db_path).resolve()
        self.quarantine_dir = Path(quarantine_dir).resolve() if quarantine_dir else None
        self._local = threading.local()

    def _get_connection(self) -> sqlite3.Connection:
        """Mỗi thread sử dụng một connection riêng với timeout và WAL."""
        if not hasattr(self._local, "conn") or self._local.conn is None:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(
                str(self.db_path),
                timeout=5.0,
                check_same_thread=False
            )
            conn.row_factory = sqlite3.Row
            try:
                conn.execute("PRAGMA journal_mode=WAL")
                conn.execute("PRAGMA busy_timeout=5000")
            except Exception:
                pass
            self._local.conn = conn
        return self._local.conn

    def _exec(self, sql: str, args: tuple = ()) -> sqlite3.Cursor:
        conn = self._get_connection()
        cur = conn.execute(sql, args)
        conn.commit()
        return cur

    def _rows(self, sql: str, args: tuple = ()) -> List[Dict[str, Any]]:
        conn = self._get_connection()
        try:
            cur = conn.execute(sql, args)
            return [dict(r) for r in cur.fetchall()]
        except sqlite3.OperationalError:
            return []

    # ================= Trạng thái Agent =================
    def get_agent_status(self) -> Dict[str, Any]:
        """Lấy thông tin trạng thái Agent (heartbeat, state, events)."""
        rows = self._rows("SELECT key, value FROM status")
        st = {r["key"]: r["value"] for r in rows}
        
        hb = float(st.get("heartbeat", 0) or 0)
        now = time.time()
        is_alive = (now - hb) < 15.0 and st.get("state") == "running"
        
        return {
            "is_alive": is_alive,
            "state": "running" if is_alive else st.get("state", "stopped"),
            "heartbeat": hb,
            "last_seen_sec": int(now - hb) if hb > 0 else -1,
            "dropped_events": int(st.get("dropped_events", 0)),
        }

    # ================= Chỉ số KPI =================
    def get_kpis(self) -> Dict[str, int]:
        """Lấy các chỉ số tổng hợp cho Dashboard."""
        res = {
            "total_events": 0,
            "high_alerts": 0,
            "medium_alerts": 0,
            "pending_actions": 0,
            "open_alerts": 0,
            "handled_alerts": 0,
        }
        
        # Đếm events
        ev_rows = self._rows("SELECT COUNT(*) AS c FROM events")
        if ev_rows:
            res["total_events"] = ev_rows[0]["c"]

        # Đếm alerts theo severity
        sev_rows = self._rows("SELECT severity, COUNT(*) AS c FROM alerts GROUP BY severity")
        for r in sev_rows:
            if r["severity"] == "high":
                res["high_alerts"] = r["c"]
            elif r["severity"] == "medium":
                res["medium_alerts"] = r["c"]

        # Đếm alerts theo status
        st_rows = self._rows("SELECT status, COUNT(*) AS c FROM alerts GROUP BY status")
        for r in st_rows:
            if r["status"] == "open":
                res["open_alerts"] = r["c"]
            elif r["status"] == "handled":
                res["handled_alerts"] = r["c"]

        # Đếm pending actions
        act_rows = self._rows("SELECT COUNT(*) AS c FROM actions WHERE status='pending'")
        if act_rows:
            res["pending_actions"] = act_rows[0]["c"]

        return res

    # ================= Cảnh báo (Alerts) =================
    def list_alerts(self, status: Optional[str] = None, severity: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
        """Lấy danh sách cảnh báo có bộ lọc."""
        sql = "SELECT * FROM alerts WHERE 1=1"
        args = []
        if status and status != "all":
            sql += " AND status=?"
            args.append(status)
        if severity and severity != "all":
            sql += " AND severity=?"
            args.append(severity)
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(limit)
        return self._rows(sql, tuple(args))

    def get_alert_detail(self, alert_id: int) -> Optional[Dict[str, Any]]:
        rows = self._rows("SELECT * FROM alerts WHERE id=?", (alert_id,))
        if not rows:
            return None
        alert = rows[0]
        # Kèm danh sách hành động của alert
        alert["actions"] = self._rows("SELECT * FROM actions WHERE alert_id=? ORDER BY id", (alert_id,))
        return alert

    def update_alert_status(self, alert_id: int, status: str) -> None:
        self._exec("UPDATE alerts SET status=? WHERE id=?", (status, alert_id))

    def get_alerts_by_rule(self) -> List[Dict[str, Any]]:
        return self._rows("SELECT rule, COUNT(*) as count FROM alerts GROUP BY rule ORDER BY count DESC")

    def get_alerts_by_severity(self) -> List[Dict[str, Any]]:
        return self._rows("SELECT severity, COUNT(*) as count FROM alerts GROUP BY severity")

    # ================= Hành động Human-in-the-Loop =================
    def list_pending_actions(self) -> List[Dict[str, Any]]:
        sql = """
            SELECT a.id, a.ts, a.alert_id, a.action, a.target, a.status, a.result,
                   al.title, al.severity, al.score, al.rule
            FROM actions a
            LEFT JOIN alerts al ON a.alert_id = al.id
            WHERE a.status = 'pending'
            ORDER BY a.id ASC
        """
        return self._rows(sql)

    def list_all_actions(self, limit: int = 100) -> List[Dict[str, Any]]:
        sql = """
            SELECT a.id, a.ts, a.alert_id, a.action, a.target, a.status, a.result,
                   al.title, al.severity, al.score, al.rule
            FROM actions a
            LEFT JOIN alerts al ON a.alert_id = al.id
            ORDER BY a.id DESC LIMIT ?
        """
        return self._rows(sql, (limit,))

    def approve_action(self, action_id: int) -> None:
        """Duyệt thực thi hành động cách ly hoặc chặn tiến trình."""
        self._exec("UPDATE actions SET status='approved' WHERE id=?", (action_id,))
        # Tự động cập nhật alert tương ứng sang handled
        rows = self._rows("SELECT alert_id FROM actions WHERE id=?", (action_id,))
        if rows and rows[0]["alert_id"]:
            self._exec("UPDATE alerts SET status='handled' WHERE id=?", (rows[0]["alert_id"],))

    def reject_action(self, action_id: int) -> None:
        """Từ chối hành động."""
        self._exec("UPDATE actions SET status='rejected', result='Người dùng từ chối duyệt' WHERE id=?", (action_id,))

    # ================= Nhật ký sự kiện (Events) =================
    def list_events(self, kind: Optional[str] = None, limit: int = 200) -> List[Dict[str, Any]]:
        if kind and kind != "all":
            return self._rows("SELECT * FROM events WHERE kind=? ORDER BY id DESC LIMIT ?", (kind, limit))
        return self._rows("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,))

    # ================= Vùng cách ly (Quarantine) =================
    def get_quarantine_files(self) -> List[Dict[str, Any]]:
        if not self.quarantine_dir or not self.quarantine_dir.exists():
            return []
        return list_quarantine(str(self.quarantine_dir))

    def restore_quarantined_file(self, quarantined_path: str) -> str:
        return restore_file(quarantined_path)
