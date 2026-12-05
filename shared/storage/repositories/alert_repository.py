"""Kho lưu trữ cảnh báo an ninh (AlertRepository)."""
import json
import time
from typing import Any, Dict, List, Optional, Tuple

from ..connection import DatabaseConnection


class AlertRepository:
    """Truy vấn và thao tác trên bảng alerts."""

    def __init__(self, connection: DatabaseConnection):
        self.connection = connection

    def add_alert(
        self,
        a: Dict[str, Any],
        severity: str,
        explanation: str,
        llm_used: bool | int,
        event_id: Optional[int] = None,
    ) -> int:
        cur = self.connection.execute(
            "INSERT INTO alerts(ts,event_id,rule,score,severity,title,path,process,pid,pii,details,"
            "explanation,llm_used,suggested_action) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                a.get("ts", time.time()),
                event_id if event_id is not None else a.get("event_id"),
                a["rule"],
                a["score"],
                severity,
                a["title"],
                a.get("path"),
                a.get("process"),
                a.get("pid"),
                json.dumps(a.get("pii", {}), ensure_ascii=False),
                json.dumps(a.get("details", {}), ensure_ascii=False, default=str),
                explanation,
                int(llm_used),
                a.get("suggested_action", "notify"),
            ),
        )
        return cur.lastrowid

    def get_alert(self, alert_id: int) -> Optional[Dict[str, Any]]:
        return self.connection.fetchone("SELECT * FROM alerts WHERE id=?", (alert_id,))

    def get_alert_detail(self, alert_id: int) -> Optional[Dict[str, Any]]:
        alert = self.get_alert(alert_id)
        if not alert:
            return None
        alert["actions"] = self.connection.fetchall(
            "SELECT * FROM actions WHERE alert_id=? ORDER BY id", (alert_id,)
        )
        return alert

    def list_alerts(
        self,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        search_text: Optional[str] = None,
        limit: int = 150,
    ) -> List[Dict[str, Any]]:
        sql = "SELECT * FROM alerts WHERE 1=1"
        args = []
        if status and status != "all":
            sql += " AND status=?"
            args.append(status)
        if severity and severity != "all":
            sql += " AND severity=?"
            args.append(severity)
        if search_text and search_text.strip():
            kw = f"%{search_text.strip()}%"
            sql += " AND (title LIKE ? OR rule LIKE ? OR path LIKE ? OR process LIKE ? OR id LIKE ?)"
            args.extend([kw, kw, kw, kw, kw])
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(limit)
        return self.connection.fetchall(sql, tuple(args))

    def set_alert_status(self, alert_id: int, status: str) -> None:
        self.connection.execute("UPDATE alerts SET status=? WHERE id=?", (status, alert_id))

    def update_alert_llm(
        self,
        alert_id: int,
        score: int,
        severity: str,
        explanation: str,
        suggested_action: str,
    ) -> None:
        self.connection.execute(
            "UPDATE alerts SET score=?, severity=?, explanation=?, llm_used=1, suggested_action=? WHERE id=?",
            (score, severity, explanation, suggested_action, alert_id),
        )

    def count_alerts_by(self, column: str) -> List[Dict[str, Any]]:
        assert column in ("severity", "rule", "status")
        return self.connection.fetchall(f"SELECT {column} AS k, COUNT(*) AS n FROM alerts GROUP BY {column}")

    def get_alerts_by_rule(self, min_ts: Optional[float] = None) -> List[Dict[str, Any]]:
        if min_ts:
            return self.connection.fetchall(
                "SELECT rule, COUNT(*) as count FROM alerts WHERE ts >= ? GROUP BY rule ORDER BY count DESC",
                (min_ts,),
            )
        return self.connection.fetchall(
            "SELECT rule, COUNT(*) as count FROM alerts GROUP BY rule ORDER BY count DESC"
        )

    def get_alerts_by_severity(self, min_ts: Optional[float] = None) -> List[Dict[str, Any]]:
        if min_ts:
            return self.connection.fetchall(
                "SELECT severity, COUNT(*) as count FROM alerts WHERE ts >= ? GROUP BY severity",
                (min_ts,),
            )
        return self.connection.fetchall("SELECT severity, COUNT(*) as count FROM alerts GROUP BY severity")

    def get_critical_count(self, min_ts: Optional[float] = None) -> int:
        if min_ts:
            row = self.connection.fetchone(
                "SELECT COUNT(*) as c FROM alerts WHERE score >= 85 AND ts >= ?", (min_ts,)
            )
        else:
            row = self.connection.fetchone("SELECT COUNT(*) as c FROM alerts WHERE score >= 85")
        return int(row["c"]) if row else 0

    def count_unresolved_high_or_critical(self) -> int:
        row = self.connection.fetchone(
            "SELECT COUNT(*) as c FROM alerts WHERE status='open' AND (severity IN ('critical', 'high') OR score >= 70)"
        )
        return int(row["c"]) if row else 0

    def count_alerts_since(self, min_ts: float) -> int:
        row = self.connection.fetchone("SELECT COUNT(*) as c FROM alerts WHERE ts >= ?", (min_ts,))
        return int(row["c"]) if row else 0

    def get_pii_records(self, min_ts: Optional[float] = None) -> List[Dict[str, Any]]:
        if min_ts:
            return self.connection.fetchall(
                "SELECT pii FROM alerts WHERE ts >= ? AND pii IS NOT NULL AND pii != ''", (min_ts,)
            )
        return self.connection.fetchall("SELECT pii FROM alerts WHERE pii IS NOT NULL AND pii != ''")
