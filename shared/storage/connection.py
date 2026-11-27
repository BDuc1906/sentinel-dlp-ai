"""Quản lý kết nối SQLite thread-safe với WAL mode và connection caching."""
import sqlite3
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from .schema import SCHEMA


class DatabaseConnection:
    """Quản lý kết nối SQLite cho từng thread với WAL mode và timeout chuẩn hóa."""

    def __init__(self, db_path: Union[str, Path]):
        self.db_path = Path(db_path).resolve() if str(db_path) != ":memory:" else db_path
        if str(db_path) != ":memory:":
            Path(db_path).resolve().parent.mkdir(parents=True, exist_ok=True)
        self._local = threading.local()
        self._lock = threading.Lock()
        self._init_db()

    def _init_db(self) -> None:
        conn = self.get_connection()
        with self._lock:
            conn.executescript(SCHEMA)
            conn.commit()

    def get_connection(self) -> sqlite3.Connection:
        """Lấy SQLite connection cho thread hiện tại."""
        if not hasattr(self._local, "conn") or self._local.conn is None:
            conn = sqlite3.connect(
                str(self.db_path),
                timeout=10.0,
                check_same_thread=False,
            )
            conn.row_factory = sqlite3.Row
            try:
                conn.execute("PRAGMA journal_mode=WAL")
                conn.execute("PRAGMA busy_timeout=5000")
            except Exception:
                pass
            self._local.conn = conn
        return self._local.conn

    def execute(self, sql: str, args: Tuple[Any, ...] = ()) -> sqlite3.Cursor:
        """Thực thi câu lệnh SQL ghi với transaction commit an toàn."""
        with self._lock:
            conn = self.get_connection()
            cur = conn.execute(sql, args)
            conn.commit()
            return cur

    def fetchall(self, sql: str, args: Tuple[Any, ...] = ()) -> List[Dict[str, Any]]:
        """Truy vấn danh sách bản ghi và trả về List[dict]."""
        conn = self.get_connection()
        try:
            cur = conn.execute(sql, args)
            return [dict(r) for r in cur.fetchall()]
        except sqlite3.OperationalError:
            return []

    def fetchone(self, sql: str, args: Tuple[Any, ...] = ()) -> Optional[Dict[str, Any]]:
        """Truy vấn 1 bản ghi và trả về Dict hoặc None."""
        conn = self.get_connection()
        try:
            cur = conn.execute(sql, args)
            row = cur.fetchone()
            return dict(row) if row else None
        except sqlite3.OperationalError:
            return None

    def executescript(self, script: str) -> None:
        """Thực thi nhiều câu lệnh SQL trong script."""
        with self._lock:
            conn = self.get_connection()
            conn.executescript(script)
            conn.commit()

    def close(self) -> None:
        """Đóng kết nối SQLite của thread hiện tại."""
        if hasattr(self._local, "conn") and self._local.conn is not None:
            try:
                self._local.conn.close()
            except Exception:
                pass
            self._local.conn = None
