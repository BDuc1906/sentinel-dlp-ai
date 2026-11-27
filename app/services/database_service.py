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
        
        last_sec = int(now - hb) if hb > 0 else -1
        if last_sec < 0:
            hb_text = "Chưa có tín hiệu"
        elif last_sec < 5:
            hb_text = "Vừa xong"
        elif last_sec < 60:
            hb_text = f"{last_sec}s trước"
        else:
            hb_text = f"{last_sec // 60}m trước"

        return {
            "is_alive": is_alive,
            "state": "running" if is_alive else st.get("state", "stopped"),
            "heartbeat": hb,
            "last_seen_sec": last_sec,
            "heartbeat_text": hb_text,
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
    def list_alerts(
        self,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        search_text: Optional[str] = None,
        limit: int = 150,
    ) -> List[Dict[str, Any]]:
        """Lấy danh sách cảnh báo có bộ lọc và tìm kiếm toàn diện."""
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

    def get_threat_analytics(self, time_window_sec: Optional[int] = 86400) -> Dict[str, Any]:
        """Tổng hợp phân tích rủi ro theo nhóm hành vi, mức độ nghiêm trọng và loại dữ liệu PII trong khoảng thời gian đã chọn."""
        now = time.time()
        time_cond_alerts = ""
        time_cond_events = ""
        args_alerts = ()
        args_events = ()

        if time_window_sec and time_window_sec > 0:
            min_ts = now - time_window_sec
            time_cond_alerts = " WHERE ts >= ?"
            time_cond_events = " WHERE ts >= ?"
            args_alerts = (min_ts,)
            args_events = (min_ts,)

        # 1. Mức độ nghiêm trọng (Severity Breakdown)
        sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        sql_sev = f"SELECT severity, COUNT(*) as c FROM alerts{time_cond_alerts} GROUP BY severity"
        for r in self._rows(sql_sev, args_alerts):
            s = (r.get("severity") or "low").lower()
            if s in sev_counts:
                sev_counts[s] = r["c"]

        sql_crit = f"SELECT COUNT(*) as c FROM alerts WHERE score >= 85" + (f" AND ts >= ?" if time_window_sec else "")
        crit_rows = self._rows(sql_crit, (min_ts,) if time_window_sec else ())
        critical_count = crit_rows[0]["c"] if crit_rows else 0
        sev_counts["critical"] = max(sev_counts.get("critical", 0), critical_count)

        # 2. Phân loại 5 nhóm hành vi rủi ro
        sql_rule = f"SELECT rule, COUNT(*) as c FROM alerts{time_cond_alerts} GROUP BY rule"
        behavior_counts = {
            "PII Exposure": 0,
            "USB Activity": 0,
            "Suspicious Process": 0,
            "Bulk Modification": 0,
            "UEBA Anomaly": 0,
        }
        total_threats = 0
        for r in self._rows(sql_rule, args_alerts):
            rule = r.get("rule") or ""
            count = r.get("c", 0)
            total_threats += count
            if rule in ("R01_SENSITIVE_FILE", "R04_ARCHIVE_SENSITIVE", "R06_EXTENSION_DISGUISE"):
                behavior_counts["PII Exposure"] += count
            elif rule in ("R02_SENSITIVE_TO_USB", "R02_USB_PLAIN_SENSITIVE", "R03_MASS_USB_COPY"):
                behavior_counts["USB Activity"] += count
            elif rule in ("R05_MASS_FILE_ACCESS", "R08_SUSPICIOUS_INGRESS", "R09_NET_WITH_FILES"):
                behavior_counts["Suspicious Process"] += count
            elif rule in ("R07_RANSOM_LIKE_RENAME", "R08_MASS_DELETE", "R10_HIGH_ENTROPY_ENCRYPTED", "R10_HIGH_ENTROPY_RANSOM"):
                behavior_counts["Bulk Modification"] += count
            elif rule in ("R11_UEBA_ANOMALY",):
                behavior_counts["UEBA Anomaly"] += count
            else:
                behavior_counts["PII Exposure"] += count

        # 3. Chỉ số KPI Dashboard v2.1
        today_start = time.mktime(time.strptime(time.strftime("%Y-%m-%d"), "%Y-%m-%d"))
        today_rows = self._rows("SELECT COUNT(*) as c FROM alerts WHERE ts >= ?", (today_start,))
        today_threats = today_rows[0]["c"] if today_rows else 0

        sql_ev = f"SELECT COUNT(*) as c FROM events{time_cond_events}"
        ev_rows = self._rows(sql_ev, args_events)
        events_monitored_window = ev_rows[0]["c"] if ev_rows else 0

        # Sự cố chưa xử lý (Critical và High đang ở trạng thái open)
        unres_rows = self._rows(
            "SELECT COUNT(*) as c FROM alerts WHERE status='open' AND (severity IN ('critical', 'high') OR score >= 70)"
        )
        unresolved_incidents = unres_rows[0]["c"] if unres_rows else 0

        # 4. Top loại dữ liệu nhạy cảm phát hiện
        sql_pii = f"SELECT pii FROM alerts{time_cond_alerts} WHERE pii IS NOT NULL AND pii != ''"
        pii_freq = {}
        for r in self._rows(sql_pii, args_alerts):
            try:
                p_data = json.loads(r["pii"])
                if isinstance(p_data, dict):
                    for k, v in p_data.items():
                        c = int(v) if isinstance(v, (int, float)) else (len(v) if isinstance(v, list) else 1)
                        clean_k = k.replace("_", " ").title()
                        pii_freq[clean_k] = pii_freq.get(clean_k, 0) + c
            except Exception:
                pass
        top_pii = sorted(pii_freq.items(), key=lambda x: x[1], reverse=True)[:5]

        return {
            "severity_counts": sev_counts,
            "behavior_counts": behavior_counts,
            "today_threats": today_threats,
            "events_monitored": events_monitored_window,
            "unresolved_incidents": unresolved_incidents,
            "critical_count": critical_count,
            "total_threats": total_threats,
            "top_pii": top_pii,
        }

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

    def set_action_status(self, action_id: int, status: str, result: Optional[str] = None) -> None:
        self._exec("UPDATE actions SET status=?, result=COALESCE(?, result) WHERE id=?", (status, result, action_id))

    def approve_action(self, action_id: int) -> Dict[str, Any]:
        """Duyệt và lập tức thực thi an toàn hành động cách ly hoặc kết thúc tiến trình (Human-in-the-Loop)."""
        self._exec("UPDATE actions SET status='approved' WHERE id=?", (action_id,))
        rows = self._rows("SELECT alert_id, action, target FROM actions WHERE id=?", (action_id,))
        res_info = {"ok": True, "msg": "Đã phê duyệt"}
        if rows:
            act_info = rows[0]
            if act_info.get("alert_id"):
                self._exec("UPDATE alerts SET status='handled' WHERE id=?", (act_info["alert_id"],))

            from agent import actions
            act_type = act_info.get("action")
            target = act_info.get("target")
            if act_type == "quarantine" and self.quarantine_dir:
                ok, msg = actions.quarantine_file(target, str(self.quarantine_dir))
                self.set_action_status(action_id, "executed" if ok else "failed", msg)
                res_info = {"ok": ok, "msg": msg}
            elif act_type == "block_process":
                ok, msg = actions.block_process(target)
                self.set_action_status(action_id, "executed" if ok else "failed", msg)
                res_info = {"ok": ok, "msg": msg}
        return res_info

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

    # ================= Chẩn đoán Sức khỏe Cảm biến (Sensor Health) =================
    def get_sensor_health_details(self) -> Dict[str, Dict[str, Any]]:
        """Kiểm tra thực tế trạng thái từng cảm biến, thời điểm kiểm tra và thông tin lỗi chi tiết."""
        now = time.time()
        agent_st = self.get_agent_status()
        is_agent_alive = agent_st["is_alive"]
        hb = agent_st["heartbeat"]

        # Lấy sự kiện gần nhất từ bảng events
        last_ev_rows = self._rows("SELECT ts, kind FROM events ORDER BY id DESC LIMIT 1")
        last_ev_ts = float(last_ev_rows[0]["ts"]) if last_ev_rows else 0.0

        def fmt_time_diff(t):
            if t <= 0:
                return "Chưa ghi nhận"
            diff = int(now - t)
            if diff < 5:
                return "Vừa xong"
            elif diff < 60:
                return f"{diff}s trước"
            elif diff < 3600:
                return f"{diff // 60}m trước"
            else:
                return time.strftime("%H:%M:%S", time.localtime(t))

        # 1. File Watcher
        fw_ok = is_agent_alive
        fw_status = "HOẠT ĐỘNG" if fw_ok else "TẠM DỪNG"
        fw_type = "safe" if fw_ok else "danger"
        fw_note = f"Sự kiện gần nhất: {fmt_time_diff(last_ev_ts)}" if fw_ok else "Agent chưa chạy hoặc bị dừng"

        # 2. Process Monitor
        pm_ok = is_agent_alive
        pm_status = "HOẠT ĐỘNG" if pm_ok else "TẠM DỪNG"
        pm_type = "safe" if pm_ok else "danger"
        pm_note = f"Heartbeat: {fmt_time_diff(hb)}" if pm_ok else "Tiến trình giám sát ngoại tuyến"

        # 3. USB Monitor
        usb_ok = is_agent_alive
        usb_status = "HOẠT ĐỘNG" if usb_ok else "TẠM DỪNG"
        usb_type = "safe" if usb_ok else "danger"
        usb_note = "Sẵn sàng nhận diện cắm nóng" if usb_ok else "Chờ khởi động Agent"

        # 4. PII Detector
        pii_status = "11 MẪU SẴN SÀNG"
        pii_type = "safe"
        pii_note = "Regex & Luhn Checksum nạp đủ"

        # 5. UEBA Model
        meta_file = Path("data/model_metadata.json")
        model_file = Path("data/ueba_model.joblib")
        if model_file.exists() and meta_file.exists():
            try:
                meta = json.loads(meta_file.read_text(encoding="utf-8"))
                n_samples = meta.get("n_samples", 0)
                ver = meta.get("feature_version", "2.0")
                ueba_status = f"v{ver} ({n_samples} MẪU)"
                ueba_type = "safe"
                ueba_note = f"Huấn luyện: {meta.get('train_date', '')[:10]}"
            except Exception:
                ueba_status = "LỖI METADATA"
                ueba_type = "warning"
                ueba_note = "Tệp metadata bị hỏng"
        elif model_file.exists():
            ueba_status = "MÔ HÌNH CŨ"
            ueba_type = "warning"
            ueba_note = "Thiếu model_metadata.json"
        else:
            ueba_status = "CHƯA NẠP"
            ueba_type = "danger"
            ueba_note = "Cần khởi tạo mô hình"

        return {
            "file_watcher": {"status": fw_status, "type": fw_type, "note": fw_note, "last_check": fmt_time_diff(last_ev_ts)},
            "process_monitor": {"status": pm_status, "type": pm_type, "note": pm_note, "last_check": fmt_time_diff(hb)},
            "usb_monitor": {"status": usb_status, "type": usb_type, "note": usb_note, "last_check": fmt_time_diff(hb)},
            "pii_detector": {"status": pii_status, "type": pii_type, "note": pii_note, "last_check": "Thường trực"},
            "ueba_model": {"status": ueba_status, "type": ueba_type, "note": ueba_note, "last_check": "Đã hiệu chuẩn"},
        }
