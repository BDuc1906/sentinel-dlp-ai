"""ai.harness.policy_engine: Kiểm soát quyền truy cập công cụ ở tầng backend (không phụ thuộc prompt LLM)."""
from dataclasses import dataclass
from typing import Any, Dict, Set

from .input_validator import InputValidator
from .safety_guard import SafetyGuard

READ_ONLY_TOOLS: Set[str] = {
    "get_alert_detail",
    "get_process_info",
    "get_file_events",
    "get_risk_summary",
    "investigate_incident",
    "get_sensor_health",
    "generate_security_report",
}

PROPOSAL_TOOLS: Set[str] = {
    "propose_response_action",
}


@dataclass
class PolicyDecision:
    allowed: bool
    mode: str  # "read_only" | "proposal_hitl" | "denied"
    reason: str
    clean_args: Dict[str, Any]


class PolicyEngine:
    """Thực thi nguyên tắc: AI chỉ hỗ trợ quyết định, không được tự ý thực thi hành động can thiệp."""

    def __init__(self, safety_guard: SafetyGuard):
        self.safety_guard = safety_guard
        self.allowed_tools = READ_ONLY_TOOLS | PROPOSAL_TOOLS

    def authorize_tool(self, tool_name: str, raw_args: Any) -> PolicyDecision:
        if tool_name not in self.allowed_tools:
            return PolicyDecision(
                allowed=False,
                mode="denied",
                reason=f"Công cụ '{tool_name}' không nằm trong danh sách cho phép (Allowlist).",
                clean_args={},
            )

        try:
            clean_args = InputValidator.validate_tool_args(tool_name, raw_args)
        except ValueError as exc:
            return PolicyDecision(
                allowed=False,
                mode="denied",
                reason=str(exc),
                clean_args={},
            )

        if tool_name in READ_ONLY_TOOLS:
            return PolicyDecision(
                allowed=True,
                mode="read_only",
                reason="Cho phép truy vấn chỉ đọc (Read-Only).",
                clean_args=clean_args,
            )

        if tool_name == "propose_response_action":
            action = str(clean_args.get("action", "")).strip().lower()
            target = str(clean_args.get("target", "")).strip()
            if not target and "alert_id" in clean_args:
                # Cho phép backend điền target từ alert_id nếu chưa truyền rõ, sẽ kiểm tra lại trong tool
                if action in ("quarantine", "block_process"):
                    return PolicyDecision(
                        allowed=True,
                        mode="proposal_hitl",
                        reason="Cho phép tạo đề xuất chờ người dùng duyệt (HITL Pending).",
                        clean_args=clean_args,
                    )
            ok, msg = self.safety_guard.validate_proposal(action, target)
            return PolicyDecision(
                allowed=ok,
                mode="proposal_hitl" if ok else "denied",
                reason=msg,
                clean_args=clean_args,
            )

        return PolicyDecision(allowed=False, mode="denied", reason="Từ chối mặc định.", clean_args={})
