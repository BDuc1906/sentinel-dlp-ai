"""ai.harness.audit_logger: Ghi nhận đầy đủ nhật ký kiểm toán AI (Zero Raw PII) vào SQLite audit_logs."""
from typing import Any, Dict, Optional

from .context_manager import ContextManager


class HarnessAuditLogger:
    """Lưu lịch sử yêu cầu AI, quyết định Policy Engine, Tool Call và Output Validation."""

    def __init__(self, db_service: Any = None):
        self.db_service = db_service

    def log(
        self,
        action: str,
        target: Optional[str] = None,
        status: str = "ok",
        detail: Optional[Dict[str, Any]] = None,
        actor: str = "ai_harness",
    ) -> None:
        if self.db_service is None or not hasattr(self.db_service, "log_audit"):
            return
        safe_target = ContextManager.redact_raw_pii(str(target))[:240] if target is not None else None
        safe_detail = {}
        if detail:
            for k, v in detail.items():
                if isinstance(v, str):
                    safe_detail[k] = ContextManager.redact_raw_pii(v)[:400]
                else:
                    safe_detail[k] = v
        try:
            self.db_service.log_audit(
                actor=actor,
                action=action,
                target=safe_target,
                status=status,
                detail=safe_detail,
            )
        except Exception:
            pass
