"""Quản lý kết nối SQLite thread-safe với WAL mode, schema migration và ghi nhận lỗi rõ ràng."""
import logging
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from shared.version import DB_SCHEMA_VERSION
from .schema import SCHEMA

log = logging.getLogger("dlp.storage")


class DatabaseConnection:
    """Quản lý kết nối SQLite cho từng thread với WAL mode, timeout chuẩn hóa và migration."""

    def __init__(self, db_path: Union[str, Path]):
        self.db_path = Path(db_path).resolve() if str(db_path) != ":memory:" else db_path
        if str(db_path) != ":memory:":
            Path(db_path).resolve().parent.mkdir(parents=True, exist_ok=True)
        self._local = threading.local()
        self._lock = threading.RLock()
        self._all_connections: List[sqlite3.Connection] = []
        self.last_error: Optional[str] = None
        self._init_db()

    def _init_db(self) -> None:
        conn = self.get_connection()
        with self._lock:
            conn.executescript(SCHEMA)
            self._run_migrations(conn)
            conn.commit()

    def _run_migrations(self, conn: sqlite3.Connection) -> None:
        """Kiểm tra `PRAGMA user_version` và áp dụng nâng cấp lược đồ lũy tiến theo DB_SCHEMA_VERSION."""
        row = conn.execute("PRAGMA user_version").fetchone()
        current_ver = int(row[0]) if row else 0

        if current_ver > DB_SCHEMA_VERSION:
            log.warning(
                "Phiên bản DB hiện tại (v%d) mới hơn ứng dụng (v%d). Giữ nguyên cấu trúc hiện có.",
                current_ver,
                DB_SCHEMA_VERSION,
            )
            return

        if current_ver < 1:
            conn.execute(
                "INSERT OR IGNORE INTO schema_migrations(version, applied_at, description) VALUES (?, ?, ?)",
                (1, time.time(), "Khởi tạo bảng nền tảng events, alerts, actions, status"),
            )
            current_ver = 1

        if current_ver < 2:
            # Migration v2: thêm chỉ mục hiệu năng cho status và cột audit handled_at nếu thiếu
            conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_actions_status ON actions(status)")
            cols = {r[1] for r in conn.execute("PRAGMA table_info(actions)").fetchall()}
            if "handled_at" not in cols:
                conn.execute("ALTER TABLE actions ADD COLUMN handled_at REAL")
            conn.execute(
                "INSERT OR IGNORE INTO schema_migrations(version, applied_at, description) VALUES (?, ?, ?)",
                (2, time.time(), "Bổ sung chỉ mục trạng thái alerts/actions và trường handled_at"),
            )
            current_ver = 2

        if current_ver < 3:
            # Migration v3: liên kết alerts.event_id và bảng audit_logs kiểm toán thao tác
            alert_cols = {r[1] for r in conn.execute("PRAGMA table_info(alerts)").fetchall()}
            if "event_id" not in alert_cols:
                conn.execute("ALTER TABLE alerts ADD COLUMN event_id INTEGER")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_event_id ON alerts(event_id)")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_logs(
                  id INTEGER PRIMARY KEY AUTOINCREMENT,
                  ts REAL NOT NULL,
                  actor TEXT NOT NULL,
                  action TEXT NOT NULL,
                  target TEXT,
                  status TEXT NOT NULL,
                  detail TEXT
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_logs(ts)")
            conn.execute(
                "INSERT OR IGNORE INTO schema_migrations(version, applied_at, description) VALUES (?, ?, ?)",
                (3, time.time(), "Bổ sung alerts.event_id và bảng audit_logs"),
            )
            current_ver = 3

        conn.execute(f"PRAGMA user_version = {current_ver}")

    def get_schema_version(self) -> int:
        """Trả về phiên bản schema SQLite hiện hành."""
        conn = self.get_connection()
        row = conn.execute("PRAGMA user_version").fetchone()
        return int(row[0]) if row else 0

    def integrity_check(self) -> Tuple[bool, str]:
        """Kiểm tra toàn vẹn vật lý của cơ sở dữ liệu SQLite (`PRAGMA integrity_check`)."""
        conn = self.get_connection()
        try:
            rows = conn.execute("PRAGMA integrity_check").fetchall()
            msgs = [str(r[0]) for r in rows]
            ok = len(msgs) == 1 and msgs[0].lower() == "ok"
            return ok, "; ".join(msgs)
        except sqlite3.Error as e:
            self.last_error = str(e)
            return False, str(e)

    def get_connection(self) -> sqlite3.Connection:
        """Lấy SQLite connection cho thread hiện tại."""
        existing = getattr(self._local, "conn", None)
        if existing is not None:
            with self._lock:
                if existing in self._all_connections:
                    return existing
            self._local.conn = None

        conn = sqlite3.connect(
            str(self.db_path),
            timeout=10.0,
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA busy_timeout=5000")
            conn.execute("PRAGMA foreign_keys=ON")
        except sqlite3.Error as e:
            log.warning("Không thể cấu hình WAL/busy_timeout cho SQLite: %s", e)
        self._local.conn = conn
        with self._lock:
            self._all_connections.append(conn)
        return self._local.conn

    def execute(self, sql: str, args: Tuple[Any, ...] = ()) -> sqlite3.Cursor:
        """Thực thi câu lệnh SQL ghi với transaction commit an toàn."""
        with self._lock:
            conn = self.get_connection()
            try:
                cur = conn.execute(sql, args)
                conn.commit()
                self.last_error = None
                return cur
            except sqlite3.Error as e:
                self.last_error = str(e)
                log.error("Lỗi thực thi SQLite execute (%s): %s", sql[:80], e)
                raise

    def fetchall(self, sql: str, args: Tuple[Any, ...] = (), raise_on_error: bool = False) -> List[Dict[str, Any]]:
        """Truy vấn danh sách bản ghi và trả về List[dict]. Ghi log đầy đủ khi có lỗi DB."""
        conn = self.get_connection()
        try:
            cur = conn.execute(sql, args)
            self.last_error = None
            return [dict(r) for r in cur.fetchall()]
        except sqlite3.Error as e:
            self.last_error = str(e)
            log.error("Lỗi truy vấn SQLite fetchall (%s): %s", sql[:80], e)
            if raise_on_error:
                raise
            return []

    def fetchone(self, sql: str, args: Tuple[Any, ...] = (), raise_on_error: bool = False) -> Optional[Dict[str, Any]]:
        """Truy vấn 1 bản ghi và trả về Dict hoặc None. Ghi log đầy đủ khi có lỗi DB."""
        conn = self.get_connection()
        try:
            cur = conn.execute(sql, args)
            row = cur.fetchone()
            self.last_error = None
            return dict(row) if row else None
        except sqlite3.Error as e:
            self.last_error = str(e)
            log.error("Lỗi truy vấn SQLite fetchone (%s): %s", sql[:80], e)
            if raise_on_error:
                raise
            return None

    def executescript(self, script: str) -> None:
        """Thực thi nhiều câu lệnh SQL trong script."""
        with self._lock:
            conn = self.get_connection()
            try:
                conn.executescript(script)
                conn.commit()
                self.last_error = None
            except sqlite3.Error as e:
                self.last_error = str(e)
                log.error("Lỗi thực thi SQLite script: %s", e)
                raise

    def close(self) -> None:
        """Đóng kết nối SQLite của thread hiện tại."""
        if hasattr(self._local, "conn") and self._local.conn is not None:
            conn = self._local.conn
            try:
                conn.close()
            except Exception as e:
                log.warning("Lỗi đóng kết nối SQLite: %s", e)
            with self._lock:
                if conn in self._all_connections:
                    self._all_connections.remove(conn)
            self._local.conn = None

    def close_all(self) -> None:
        """Đóng toàn bộ kết nối SQLite đã mở trên mọi luồng."""
        with self._lock:
            conns = list(self._all_connections)
            self._all_connections.clear()
        for conn in conns:
            try:
                conn.close()
            except Exception as e:
                log.warning("Lỗi đóng kết nối SQLite trong close_all: %s", e)
        if hasattr(self._local, "conn"):
            self._local.conn = None

    def __enter__(self) -> "DatabaseConnection":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close_all()
