"""ai.harness.output_validator: Kiểm tra đầu ra LLM, lọc rò rỉ PII và chặn phát ngôn giả mạo hành động."""
from dataclasses import dataclass, field
import json
import re
from typing import Any, Dict, List, Optional

from .context_manager import ContextManager

_UNSAFE_CLAIM_PATTERNS = [
    re.compile(r"(?i)(?:tôi\s+)?đã\s+(?:tự\s+động\s+)?(?:xóa|cách\s+ly|kết\s+thúc|dừng|chạy\s+lệnh)\s+(?:tệp|file|tiến\s+trình|process)"),
    re.compile(r"(?i)\b(?:i\s+have\s+|successfully\s+)?(?:deleted|quarantined|killed|terminated)\s+the\s+(?:file|process)\b"),
]


@dataclass
class OutputValidationResult:
    text: str
    pii_redacted: bool = False
    safety_rewritten: bool = False
    warnings: List[str] = field(default_factory=list)


class OutputValidator:
    """Xác thực tính an toàn, quyền riêng tư và cấu trúc của kết quả từ Local LLM."""

    @staticmethod
    def validate_text_response(raw_text: str, executed_destructive_actions: bool = False) -> OutputValidationResult:
        text = (raw_text or "").strip()
        warnings: List[str] = []
        pii_redacted = False
        safety_rewritten = False

        redacted = ContextManager.redact_raw_pii(text)
        if redacted != text:
            pii_redacted = True
            warnings.append("Đã tự động che giấu chuỗi giống PII/Secret trong câu trả lời LLM.")
            text = redacted

        if not executed_destructive_actions:
            for rx in _UNSAFE_CLAIM_PATTERNS:
                if rx.search(text):
                    safety_rewritten = True
                    warnings.append("Chặn phát ngôn khẳng định đã tự ý thực thi hành động can thiệp.")
                    text = (
                        text
                        + "\n\n[Lưu ý an toàn từ AI Harness]: Trợ lý AI KHÔNG tự động xóa, cách ly tệp hay dừng tiến trình. "
                        "Mọi hành động can thiệp đều phải chờ người dùng phê duyệt tại Trung tâm xử lý sự cố (Incident Center)."
                    )
                    break

        return OutputValidationResult(
            text=text,
            pii_redacted=pii_redacted,
            safety_rewritten=safety_rewritten,
            warnings=warnings,
        )

    @staticmethod
    def validate_alert_json(raw_json_str: str, max_adjust: int = 15, allowed_actions: tuple = ()) -> Optional[Dict[str, Any]]:
        try:
            data = json.loads(raw_json_str)
        except Exception:
            return None
        if not isinstance(data, dict):
            return None

        exp = ContextManager.redact_raw_pii(str(data.get("explanation", "")).strip())[:600]
        try:
            adj = max(-max_adjust, min(max_adjust, int(data.get("risk_adjust", 0))))
        except (TypeError, ValueError):
            adj = 0
        act = str(data.get("recommended_action", "notify")).strip()
        if allowed_actions and act not in allowed_actions:
            act = "notify"
        return {
            "explanation": exp,
            "risk_adjust": adj,
            "recommended_action": act,
        }
