"""Lưu sự kiện, cảnh báo, hành động chờ duyệt vào SQLite (agent ghi, dashboard đọc/duyệt)."""
import json
import sqlite3
import threading
import time
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, kind TEXT, path TEXT, process TEXT,
  sensitivity INTEGER, pii TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS alerts(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, rule TEXT, score INTEGER, severity TEXT,
  title TEXT, path TEXT, process TEXT, pid INTEGER, pii TEXT, details TEXT,
  explanation TEXT, llm_used INTEGER, suggested_action TEXT, status TEXT DEFAULT 'open');
CREATE TABLE IF NOT EXISTS actions(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, alert_id INTEGER, action TEXT,
  target TEXT, status TEXT DEFAULT 'pending', result TEXT);
CREATE TABLE IF NOT EXISTS status(key TEXT PRIMARY KEY, value TEXT);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts);
"""


class Database:
    def __init__(self, path):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(path, check_same_thread=False, timeout=10)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.lock = threading.Lock()
        with self.lock:
            self.conn.executescript(SCHEMA)

    def _exec(self, sql, args=()):
        with self.lock:
            cur = self.conn.execute(sql, args)
            self.conn.commit()
            return cur

    def _rows(self, sql, args=()):
        with self.lock:
            return [dict(r) for r in self.conn.execute(sql, args).fetchall()]

    # ---- ghi ----
    def add_event(self, ev):
        proc = ev.get("process") or {}
        detail = {k: v for k, v in ev.items()
                  if k not in ("kind", "ts", "path", "process", "pii", "sensitivity", "samples")}
        if isinstance(detail.get("files"), list):
            detail["files"] = detail["files"][:20]
        self._exec(
            "INSERT INTO events(ts,kind,path,process,sensitivity,pii,detail) VALUES(?,?,?,?,?,?,?)",
            (ev.get("ts", time.time()), ev["kind"], ev.get("dest_path") or ev.get("path"),
             proc.get("name"), ev.get("sensitivity", 0),
             json.dumps(ev.get("pii", {}), ensure_ascii=False),
             json.dumps(detail, ensure_ascii=False, default=str)))

    def add_alert(self, a, severity, explanation, llm_used):
        cur = self._exec(
            "INSERT INTO alerts(ts,rule,score,severity,title,path,process,pid,pii,details,"
            "explanation,llm_used,suggested_action) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (a.get("ts", time.time()), a["rule"], a["score"], severity, a["title"],
             a.get("path"), a.get("process"), a.get("pid"),
             json.dumps(a.get("pii", {}), ensure_ascii=False),
             json.dumps(a.get("details", {}), ensure_ascii=False, default=str),
             explanation, int(llm_used), a.get("suggested_action", "notify")))
        return cur.lastrowid

    def add_action(self, alert_id, action, target):
        self._exec("INSERT INTO actions(ts,alert_id,action,target) VALUES(?,?,?,?)",
                   (time.time(), alert_id, action, str(target)))

    def set_action_status(self, action_id, status, result=None):
        self._exec("UPDATE actions SET status=?, result=COALESCE(?,result) WHERE id=?",
                   (status, result, action_id))

    def set_alert_status(self, alert_id, status):
        self._exec("UPDATE alerts SET status=? WHERE id=?", (status, alert_id))

    def update_alert_llm(self, alert_id, score, severity, explanation, suggested_action):
        self._exec(
            "UPDATE alerts SET score=?, severity=?, explanation=?, llm_used=1, suggested_action=? WHERE id=?",
            (score, severity, explanation, suggested_action, alert_id),
        )

    def set_status(self, key, value):
        self._exec("INSERT INTO status(key,value) VALUES(?,?) "
                   "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, str(value)))

    # ---- đọc ----
    def get_status(self, key, default=None):
        r = self._rows("SELECT value FROM status WHERE key=?", (key,))
        return r[0]["value"] if r else default

    def list_alerts(self, status=None, limit=200):
        if status:
            return self._rows("SELECT * FROM alerts WHERE status=? ORDER BY id DESC LIMIT ?",
                              (status, limit))
        return self._rows("SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,))

    def get_alert(self, alert_id):
        r = self._rows("SELECT * FROM alerts WHERE id=?", (alert_id,))
        return r[0] if r else None

    def list_events(self, limit=500, kind=None):
        if kind:
            return self._rows("SELECT * FROM events WHERE kind=? ORDER BY id DESC LIMIT ?",
                              (kind, limit))
        return self._rows("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,))

    def actions_for_alert(self, alert_id):
        return self._rows("SELECT * FROM actions WHERE alert_id=? ORDER BY id", (alert_id,))

    def actions_by_status(self, status):
        return self._rows("SELECT * FROM actions WHERE status=? ORDER BY id", (status,))

    def count_alerts_by(self, column):
        assert column in ("severity", "rule", "status")
        return self._rows(f"SELECT {column} AS k, COUNT(*) AS n FROM alerts GROUP BY {column}")
