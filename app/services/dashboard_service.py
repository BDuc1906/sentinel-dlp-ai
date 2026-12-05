"""DashboardService: Tính toán các chỉ số KPI, phân tích nhóm mối đe dọa và tổng hợp báo cáo."""
import json
import time
from typing import Any, Dict, List, Optional, Tuple

from shared.storage.repositories import (
    ActionRepository,
    AlertRepository,
    EventRepository,
    StatusRepository,
)


class DashboardService:
    """Dịch vụ chuyên biệt xử lý số liệu tổng hợp cho SOC Dashboard v2.1."""

    def __init__(
        self,
        alert_repo: AlertRepository,
        event_repo: EventRepository,
        action_repo: ActionRepository,
        status_repo: StatusRepository,
    ):
        self.alert_repo = alert_repo
        self.event_repo = event_repo
        self.action_repo = action_repo
        self.status_repo = status_repo

    def get_kpis(self) -> Dict[str, int]:
        """Lấy các chỉ số KPI cơ bản."""
        res = {
            "total_events": self.event_repo.count_events(),
            "critical_alerts": 0,
            "high_alerts": 0,
            "medium_alerts": 0,
            "low_alerts": 0,
            "pending_actions": self.action_repo.count_pending(),
            "open_alerts": 0,
            "handled_alerts": 0,
        }

        sev_rows = self.alert_repo.get_alerts_by_severity()
        for r in sev_rows:
            sev = (r["severity"] or "").lower()
            if sev == "critical":
                res["critical_alerts"] += r["count"]
                res["high_alerts"] += r["count"]
            elif sev == "high":
                res["high_alerts"] += r["count"]
            elif sev == "medium":
                res["medium_alerts"] += r["count"]
            elif sev == "low":
                res["low_alerts"] += r["count"]

        st_rows = self.alert_repo.count_alerts_by("status")
        for r in st_rows:
            if r["k"] == "open":
                res["open_alerts"] = r["n"]
            elif r["k"] == "handled":
                res["handled_alerts"] = r["n"]

        return res

    def get_threat_analytics(self, time_window_sec: Optional[int] = 86400) -> Dict[str, Any]:
        """Phân tích dữ liệu rủi ro đa chiều trong khung thời gian xác định."""
        min_ts = (
            (time.time() - time_window_sec)
            if (time_window_sec is not None and time_window_sec > 0)
            else None
        )

        # 1. Mức độ nghiêm trọng (Severity Breakdown)
        sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for r in self.alert_repo.get_alerts_by_severity(min_ts):
            s = (r.get("severity") or "low").lower()
            if s in sev_counts:
                sev_counts[s] = r["count"]

        critical_count = self.alert_repo.get_critical_count(min_ts)
        sev_counts["critical"] = max(sev_counts.get("critical", 0), critical_count)

        # 2. Phân loại 5 nhóm hành vi rủi ro
        behavior_counts = {
            "PII Exposure": 0,
            "USB Activity": 0,
            "Suspicious Process": 0,
            "Bulk Modification": 0,
            "UEBA Anomaly": 0,
        }
        total_threats = 0
        for r in self.alert_repo.get_alerts_by_rule(min_ts):
            rule = r.get("rule") or ""
            count = r.get("count", 0)
            total_threats += count
            if rule in ("R01_SENSITIVE_FILE", "R04_ARCHIVE_SENSITIVE", "R06_EXTENSION_DISGUISE"):
                behavior_counts["PII Exposure"] += count
            elif rule in ("R02_SENSITIVE_TO_USB", "R02_USB_PLAIN_SENSITIVE", "R03_MASS_USB_COPY"):
                behavior_counts["USB Activity"] += count
            elif rule in ("R05_MASS_FILE_ACCESS", "R08_SUSPICIOUS_INGRESS", "R09_NET_WITH_FILES"):
                behavior_counts["Suspicious Process"] += count
            elif rule in (
                "R07_RANSOM_LIKE_RENAME",
                "R08_MASS_DELETE",
                "R10_HIGH_ENTROPY_ENCRYPTED",
                "R10_HIGH_ENTROPY_RANSOM",
            ):
                behavior_counts["Bulk Modification"] += count
            elif rule in ("R11_UEBA_ANOMALY",):
                behavior_counts["UEBA Anomaly"] += count
            else:
                behavior_counts["PII Exposure"] += count

        # 3. Chỉ số KPI Dashboard v2.1
        today_start = time.mktime(time.strptime(time.strftime("%Y-%m-%d"), "%Y-%m-%d"))
        today_threats = self.alert_repo.count_alerts_since(today_start)
        events_monitored_window = self.event_repo.count_events(min_ts)
        unresolved_incidents = self.alert_repo.count_unresolved_high_or_critical()

        # 4. Top loại dữ liệu nhạy cảm phát hiện
        pii_freq: Dict[str, int] = {}
        for r in self.alert_repo.get_pii_records(min_ts):
            try:
                p_data = json.loads(r["pii"])
                if isinstance(p_data, dict):
                    for k, v in p_data.items():
                        c = (
                            int(v)
                            if isinstance(v, (int, float))
                            else (len(v) if isinstance(v, list) else 1)
                        )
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

    def get_recent_alerts(self, limit: int = 5) -> List[Dict[str, Any]]:
        """Lấy danh sách các cảnh báo mới nhất."""
        return self.alert_repo.list_alerts(limit=limit)
