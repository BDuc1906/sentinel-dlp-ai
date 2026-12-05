"""Schema DDL và các bước nâng cấp lược đồ (Migrations) cho SQLite Sentinel DLP AI."""

SCHEMA = """
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL,
  kind TEXT,
  path TEXT,
  process TEXT,
  sensitivity INTEGER,
  pii TEXT,
  detail TEXT
);

CREATE TABLE IF NOT EXISTS alerts(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL,
  event_id INTEGER,
  rule TEXT,
  score INTEGER,
  severity TEXT,
  title TEXT,
  path TEXT,
  process TEXT,
  pid INTEGER,
  pii TEXT,
  details TEXT,
  explanation TEXT,
  llm_used INTEGER,
  suggested_action TEXT,
  status TEXT DEFAULT 'open'
);

CREATE TABLE IF NOT EXISTS actions(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL,
  alert_id INTEGER,
  action TEXT,
  target TEXT,
  status TEXT DEFAULT 'pending',
  result TEXT,
  handled_at REAL
);

CREATE TABLE IF NOT EXISTS status(
  key TEXT PRIMARY KEY,
  value TEXT
);

CREATE TABLE IF NOT EXISTS audit_logs(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL NOT NULL,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  target TEXT,
  status TEXT NOT NULL,
  detail TEXT
);

CREATE TABLE IF NOT EXISTS schema_migrations(
  version INTEGER PRIMARY KEY,
  applied_at REAL,
  description TEXT
);

CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_logs(ts);
"""
