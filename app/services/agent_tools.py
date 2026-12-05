"""AgentTools: Danh mục công cụ an toàn (Read-Only & HITL Proposal) cho AI Agent truy vấn cục bộ."""
import json
import time
from typing import Any, Dict, List, Optional
import psutil

from ai.harness.context_manager import ContextManager
from ai.harness.safety_guard import SafetyGuard
from app.services.database_service import DatabaseService


def _redact_obj(val: Any) -> Any:
    """Đệ quy che giấu mọi chuỗi nghi ngờ PII/Secret trong kết quả công cụ AI."""
    if isinstance(val, str):
        return ContextManager.redact_raw_pii(val)
    if isinstance(val, list):
        return [_redact_obj(x) for x in val]
    if isinstance(val, dict):
        return {k: _redact_obj(v) for k, v in val.items()}
    return val


class AgentTools:
    def __init__(self, db_service: DatabaseService):
        self.db = db_service
        protected = []
        db_p = getattr(db_service, "db_path", None)
        if db_p:
            protected.append(str(getattr(db_p, "parent", db_p)))
        q_dir = getattr(db_service, "quarantine_dir", None)
        if q_dir:
            protected.append(str(q_dir))
        self.safety_guard = SafetyGuard(protected_dirs=protected)

    # ================= 1. get_alert_detail =================
    def get_alert_detail(self, alert_id: int) -> Dict[str, Any]:
        """Truy vấn thông tin chi tiết và bằng chứng kỹ thuật của một cảnh báo an ninh."""
        alert = self.db.get_alert_detail(alert_id)
        if not alert:
            return {"error": f"Không tìm thấy cảnh báo với ID #{alert_id}"}

        # Trả về dữ liệu an toàn, không rò rỉ raw PII
        return _redact_obj({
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
        })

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
    def generate_security_report(self, alert_id: Optional[int] = None, limit: int = 5) -> Dict[str, Any]:
        """Tạo báo cáo tóm tắt an ninh, sự cố gần đây và khuyến nghị chính sách."""
        summary = self.get_risk_summary()
        latest = self.db.list_alerts(limit=max(1, min(10, int(limit))))
        focused = self.get_alert_detail(int(alert_id)) if alert_id else None
        return _redact_obj({
            "summary": summary,
            "focused_incident": focused,
            "latest_alerts": [
                {
                    "id": a.get("id"),
                    "rule": a.get("rule"),
                    "severity": a.get("severity"),
                    "score": a.get("score"),
                    "title": a.get("title"),
                    "status": a.get("status"),
                }
                for a in latest
            ],
            "privacy_compliance": "Zero Raw PII Storage Policy Enforced",
            "offline_mode": "100% Local Inference (Ollama Air-Gapped)",
        })

    # ================= 6. investigate_incident =================
    def investigate_incident(self, alert_id: int) -> Dict[str, Any]:
        """Điều tra tổng hợp một cảnh báo: chi tiết kỹ thuật, chuỗi sự kiện liên quan, tiến trình và trạng thái hành động."""
        detail = self.get_alert_detail(alert_id)
        if "error" in detail:
            return detail

        tech = detail.get("technical_details") or {}
        path_val = detail.get("target_path")
        proc_val = detail.get("process")
        pid_val = detail.get("pid")

        recent_events = self.db.list_events(limit=25)
        related_events = []
        for ev in recent_events:
            if (path_val and ev.get("path") == path_val) or (proc_val and ev.get("process") == proc_val):
                related_events.append({
                    "id": ev.get("id"),
                    "time": time.strftime("%H:%M:%S", time.localtime(ev.get("ts", 0))),
                    "kind": ev.get("kind"),
                    "path": ev.get("path"),
                    "process": ev.get("process"),
                    "sensitivity": ev.get("sensitivity", 0),
                })
                if len(related_events) >= 8:
                    break

        proc_info = self.get_process_info(int(pid_val)) if pid_val and int(pid_val) > 0 else None
        actions = [
            {"id": act.get("id"), "action": act.get("action"), "status": act.get("status"), "target": act.get("target")}
            for act in self.db.list_all_actions(limit=30)
            if act.get("alert_id") == alert_id
        ]

        return _redact_obj({
            "alert": detail,
            "hybrid_analysis": {
                "reasons": tech.get("reasons", []),
                "confidence": tech.get("confidence"),
                "tier_breakdown": tech.get("tier_breakdown", {}),
                "evidence_events": tech.get("evidence_events", []),
            },
            "related_recent_events": related_events,
            "process_snapshot": proc_info,
            "existing_actions": actions,
            "hitl_notice": "Mọi biện pháp cách ly/chặn tiến trình phải qua đề xuất chờ người dùng duyệt.",
        })

    # ================= 7. get_sensor_health =================
    def get_sensor_health(self) -> Dict[str, Any]:
        """Lấy trạng thái hoạt động thực tế của Agent và từng cảm biến (File, Process, USB, Pipeline)."""
        if hasattr(self.db, "get_sensor_health_details"):
            diag = self.db.get_sensor_health_details()
        else:
            diag = {}
        return _redact_obj(diag)

    # ================= 8. propose_response_action =================
    def propose_response_action(
        self,
        alert_id: int,
        action: str,
        reason: str,
        target: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Tạo đề xuất xử lý chờ người dùng phê duyệt (HITL Pending). TUYỆT ĐỐI không tự ý thực thi."""
        alert = self.db.get_alert_detail(int(alert_id))
        if not alert:
            return {"proposal_created": False, "error": f"Không tìm thấy cảnh báo #{alert_id}."}

        act = (action or "").strip().lower()
        resolved_target = (target or "").strip()
        if not resolved_target:
            if act == "quarantine":
                resolved_target = str(alert.get("path") or "").strip()
            elif act == "block_process":
                pid_raw = alert.get("pid")
                resolved_target = str(pid_raw) if pid_raw and int(pid_raw) > 0 else ""

        ok, guard_msg = self.safety_guard.validate_proposal(act, resolved_target)
        if not ok:
            if hasattr(self.db, "log_audit"):
                self.db.log_audit(
                    actor="ai_agent",
                    action="ai_propose_rejected",
                    target=f"alert:{alert_id}:{act}",
                    status="denied",
                    detail={"reason": guard_msg},
                )
            return {"proposal_created": False, "error": guard_msg}

        action_id = None
        if hasattr(self.db, "_actions"):
            action_id = self.db._actions.add_action_unique(int(alert_id), act, resolved_target)

        if hasattr(self.db, "log_audit"):
            self.db.log_audit(
                actor="ai_agent",
                action="ai_propose_action",
                target=f"alert:{alert_id}:{act}",
                status="pending" if action_id else "duplicate",
                detail={
                    "action_id": action_id,
                    "reason": ContextManager.redact_raw_pii(str(reason or ""))[:240],
                },
            )

        return _redact_obj({
            "proposal_created": True,
            "action_id": action_id,
            "duplicate_existing": action_id is None,
            "alert_id": int(alert_id),
            "action": act,
            "target": resolved_target,
            "status": "pending",
            "hitl_required": True,
            "message": (
                "Đã tạo đề xuất chờ người dùng phê duyệt tại Trung tâm xử lý sự cố (Incident Center)."
                if action_id
                else "Đã có đề xuất xử lý đang hoạt động cho cảnh báo này."
            ),
        })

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
                    "name": "investigate_incident",
                    "description": "Điều tra toàn diện một cảnh báo: phân tích Hybrid Risk, chuỗi sự kiện liên quan, tiến trình và trạng thái xử lý.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "alert_id": {
                                "type": "integer",
                                "description": "Mã ID của cảnh báo cần điều tra."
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
                    "name": "get_sensor_health",
                    "description": "Kiểm tra sức khỏe cảm biến thực tế: Agent heartbeat, FileWatcher, ProcessMonitor, USBMonitor và event pipeline.",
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
                    "description": "Tạo báo cáo tổng kết an ninh dữ liệu hoặc báo cáo chi tiết cho một cảnh báo.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "alert_id": {
                                "type": "integer",
                                "description": "Tùy chọn ID cảnh báo muốn tập trung trong báo cáo."
                            },
                            "limit": {
                                "type": "integer",
                                "description": "Số lượng cảnh báo mới nhất đưa vào báo cáo (mặc định 5)."
                            }
                        }
                    }
                }
            },
            {
                "type": "function",
                "function": {
                    "name": "propose_response_action",
                    "description": "Tạo đề xuất xử lý sự cố (quarantine hoặc block_process) đưa vào hàng đợi CHỜ NGƯỜI DÙNG PHÊ DUYỆT (HITL), không tự động thực thi.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "alert_id": {
                                "type": "integer",
                                "description": "ID cảnh báo liên quan."
                            },
                            "action": {
                                "type": "string",
                                "enum": ["quarantine", "block_process"],
                                "description": "Loại đề xuất: 'quarantine' (cách ly tệp) hoặc 'block_process' (chặn tiến trình)."
                            },
                            "reason": {
                                "type": "string",
                                "description": "Lý do an ninh ngắn gọn để người dùng xem xét phê duyệt."
                            },
                            "target": {
                                "type": "string",
                                "description": "Đường dẫn tệp hoặc PID (tùy chọn nếu suy ra từ alert_id)."
                            }
                        },
                        "required": ["alert_id", "action", "reason"]
                    }
                }
            }
        ]

    def execute_tool(self, name: str, args: Dict[str, Any]) -> Any:
        """Điều phối thực thi công cụ an toàn."""
        if name == "get_alert_detail":
            return self.get_alert_detail(int(args.get("alert_id", 0)))
        elif name == "investigate_incident":
            return self.investigate_incident(int(args.get("alert_id", 0)))
        elif name == "get_process_info":
            return self.get_process_info(int(args.get("pid", 0)))
        elif name == "get_file_events":
            return _redact_obj(self.get_file_events(
                limit=int(args.get("limit", 5)),
                kind=args.get("kind")
            ))
        elif name == "get_risk_summary":
            return _redact_obj(self.get_risk_summary())
        elif name == "get_sensor_health":
            return self.get_sensor_health()
        elif name == "generate_security_report":
            aid = args.get("alert_id")
            return self.generate_security_report(
                alert_id=int(aid) if aid is not None else None,
                limit=int(args.get("limit", 5)),
            )
        elif name == "propose_response_action":
            return self.propose_response_action(
                alert_id=int(args.get("alert_id", 0)),
                action=str(args.get("action", "")),
                reason=str(args.get("reason", "")),
                target=args.get("target"),
            )
        else:
            return {"error": f"Không tìm thấy công cụ '{name}' trong danh mục an toàn."}
