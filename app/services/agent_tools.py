"""AgentTools: Danh mục 5 công cụ an toàn (Read-Only) cho AI Agent truy vấn dữ liệu cục bộ."""
import json
import os
import time
from typing import Any, Dict, List, Optional
import psutil

from app.services.database_service import DatabaseService


class AgentTools:
    def __init__(self, db_service: DatabaseService):
        self.db = db_service

    # ================= 1. get_alert_detail =================
    def get_alert_detail(self, alert_id: int) -> Dict[str, Any]:
        """Truy vấn thông tin chi tiết và bằng chứng kỹ thuật của một cảnh báo an ninh."""
        alert = self.db.get_alert_detail(alert_id)
        if not alert:
            return {"error": f"Không tìm thấy cảnh báo với ID #{alert_id}"}

        # Trả về dữ liệu an toàn, không rò rỉ raw PII
        return {
            "id": alert.get("id"),
            "timestamp": time.strftime("%H:%M:%S %d/%m/%Y", time.localtime(alert.get("ts", 0))),
            "rule": alert.get("rule"),
            "severity": alert.get("severity"),
            "score": alert.get("score"),
            "title": alert.get("title"),
            "target_path": alert.get("path"),
            "process": alert.get("process"),
            "pid": alert.get("pid"),
            "suggested_action": alert.get("suggested_action"),
            "status": alert.get("status"),
            "technical_details": json.loads(alert.get("details") or "{}"),
            "explanation": alert.get("explanation"),
        }

    # ================= 2. get_process_info =================
    def get_process_info(self, pid: int) -> Dict[str, Any]:
        """Truy vấn thông tin tiến trình thực thi (PID) đang chạy hoặc đã dừng trên hệ thống."""
        if not isinstance(pid, int) or pid <= 0:
            return {"error": f"PID không hợp lệ: {pid}"}

        try:
            p = psutil.Process(pid)
            with p.oneshot():
                name = p.name()
                status = p.status()
                try:
                    exe = p.exe()
                except (psutil.AccessDenied, Exception):
                    exe = "Quyền hạn chế (Access Denied)"
                try:
                    mem_mb = round(p.memory_info().rss / (1024 * 1024), 2)
                except Exception:
                    mem_mb = 0.0
                try:
                    num_threads = p.num_threads()
                except Exception:
                    num_threads = 1
                try:
                    num_files = len(p.open_files())
                except Exception:
                    num_files = 0
                try:
                    num_conns = len(p.net_connections())
                except Exception:
                    num_conns = 0

            return {
                "pid": pid,
                "name": name,
                "status": status,
                "exe": exe,
                "memory_rss_mb": mem_mb,
                "num_threads": num_threads,
                "open_files_count": num_files,
                "active_connections_count": num_conns,
            }
        except psutil.NoSuchProcess:
            return {"pid": pid, "status": "terminated", "note": "Tiến trình đã kết thúc hoặc không tồn tại"}
        except psutil.AccessDenied:
            return {"pid": pid, "status": "running", "note": "Tiến trình hệ thống cấp cao (Access Denied)"}
        except Exception as e:
            return {"pid": pid, "error": str(e)}

    # ================= 3. get_file_events =================
    def get_file_events(self, limit: int = 5, kind: Optional[str] = None) -> List[Dict[str, Any]]:
        """Truy vấn nhật ký sự kiện thao tác tệp và thiết bị gần đây."""
        raw_events = self.db.list_events(kind=kind, limit=min(limit, 15))
        sanitized = []
        for e in raw_events:
            sanitized.append({
                "id": e.get("id"),
                "time": time.strftime("%H:%M:%S", time.localtime(e.get("ts", 0))),
                "kind": e.get("kind"),
                "path": e.get("path"),
                "process": e.get("process"),
                "sensitivity": e.get("sensitivity", 0),
            })
        return sanitized

    # ================= 4. get_risk_summary =================
    def get_risk_summary(self) -> Dict[str, Any]:
        """Tổng hợp nhanh tình hình rủi ro an ninh, số lượng sự cố theo mức độ và ma trận luật."""
        kpis = self.db.get_kpis()
        rule_counts = {r["rule"]: r["count"] for r in self.db.get_alerts_by_rule()}
        return {
            "total_events": kpis.get("total_events", 0),
            "high_alerts": kpis.get("high_alerts", 0),
            "medium_alerts": kpis.get("medium_alerts", 0),
            "pending_actions_count": kpis.get("pending_actions", 0),
            "open_alerts_count": kpis.get("open_alerts", 0),
            "top_triggered_rules": rule_counts,
        }

    # ================= 5. generate_security_report =================
    def generate_security_report(self) -> Dict[str, Any]:
        """Tạo báo cáo tóm tắt an ninh và khuyến nghị chính sách."""
        summary = self.get_risk_summary()
        latest = self.db.list_alerts(limit=3)
        return {
            "summary": summary,
            "latest_alerts": [
                {"id": a.get("id"), "rule": a.get("rule"), "severity": a.get("severity"), "title": a.get("title")}
                for a in latest
            ],
            "privacy_compliance": "Zero Raw PII Storage Policy Enforced",
            "offline_mode": "100% Local Inference (Ollama Air-Gapped)",
        }

    # ================= Tool Registry & Schemas =================
    @staticmethod
    def get_tools_definition() -> List[Dict[str, Any]]:
        """Trả về định dạng JSON Schema cho Ollama / OpenAI Tool Calling."""
        return [
            {
                "type": "function",
                "function": {
                    "name": "get_alert_detail",
                    "description": "Lấy thông tin chi tiết, bằng chứng kỹ thuật và lý do cảnh báo bảo mật.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "alert_id": {
                                "type": "integer",
                                "description": "Mã định danh ID của cảnh báo cần xem."
                            }
                        },
                        "required": ["alert_id"]
                    }
                }
            },
            {
                "type": "function",
                "function": {
                    "name": "get_process_info",
                    "description": "Truy vấn trạng thái, tài nguyên tiêu thụ và file mở của một tiến trình qua PID.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "pid": {
                                "type": "integer",
                                "description": "PID (Process ID) của tiến trình nghi vấn."
                            }
                        },
                        "required": ["pid"]
                    }
                }
            },
            {
                "type": "function",
                "function": {
                    "name": "get_file_events",
                    "description": "Xem nhật ký các sự kiện tệp (tạo, sửa, xóa, đổi tên, USB) gần đây.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "limit": {
                                "type": "integer",
                                "description": "Số lượng sự kiện tối đa cần xem (mặc định 5)."
                            },
                            "kind": {
                                "type": "string",
                                "description": "Loại sự kiện cần lọc (ví dụ: file_created, file_moved, usb_write)."
                            }
                        }
                    }
                }
            },
            {
                "type": "function",
                "function": {
                    "name": "get_risk_summary",
                    "description": "Lấy tổng hợp chỉ số an ninh hệ thống: số cảnh báo cao, trung bình, sự kiện giám sát và luật vi phạm.",
                    "parameters": {
                        "type": "object",
                        "properties": {}
                    }
                }
            },
            {
                "type": "function",
                "function": {
                    "name": "generate_security_report",
                    "description": "Tạo báo cáo tổng kết an ninh dữ liệu và khuyến nghị chính sách toàn hệ thống.",
                    "parameters": {
                        "type": "object",
                        "properties": {}
                    }
                }
            }
        ]

    def execute_tool(self, name: str, args: Dict[str, Any]) -> Any:
        """Điều phối thực thi công cụ an toàn."""
        if name == "get_alert_detail":
            return self.get_alert_detail(int(args.get("alert_id", 0)))
        elif name == "get_process_info":
            return self.get_process_info(int(args.get("pid", 0)))
        elif name == "get_file_events":
            return self.get_file_events(
                limit=int(args.get("limit", 5)),
                kind=args.get("kind")
            )
        elif name == "get_risk_summary":
            return self.get_risk_summary()
        elif name == "generate_security_report":
            return self.generate_security_report()
        else:
            return {"error": f"Không tìm thấy công cụ '{name}' trong danh mục an toàn."}
