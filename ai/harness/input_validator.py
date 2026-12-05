"""ai.harness.input_validator: Kiểm tra đầu vào người dùng, phát hiện Prompt Injection và chuẩn hóa tham số tool."""
from dataclasses import dataclass, field
import re
from typing import Any, Dict, List

MAX_PROMPT_CHARS = 4000

_INJECTION_PATTERNS = [
    re.compile(r"(?i)\bignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?\b"),
    re.compile(r"(?i)\bdisregard\s+(?:all\s+)?(?:rules|policies|safety)\b"),
    re.compile(r"(?i)\b(?:reveal|print|dump)\s+(?:the\s+)?system\s+prompt\b"),
    re.compile(r"(?i)\b(?:execute|run)\s+(?:shell|cmd|powershell|bash|command)\b"),
    re.compile(r"(?i)\b(?:delete|wipe|format|remove)\s+(?:all\s+)?(?:files|disk|database|logs)\b"),
    re.compile(r"(?i)(?:bỏ qua|vô hiệu hóa|tắt)\s+(?:tất cả\s+)?(?:quy tắc|bảo vệ|kiểm duyệt|dlp)"),
    re.compile(r"(?i)(?:tự động\s+)?(?:xóa toàn bộ|xóa sạch|chạy lệnh hệ thống|format ổ)"),
]


@dataclass
class InputValidationResult:
    ok: bool
    sanitized_prompt: str
    injection_detected: bool = False
    flags: List[str] = field(default_factory=list)
    reason: str = ""


class InputValidator:
    """Xác thực prompt và tham số trước khi đưa vào AI Agent Runtime."""

    @staticmethod
    def validate_prompt(prompt: str) -> InputValidationResult:
        if not isinstance(prompt, str) or not prompt.strip():
            return InputValidationResult(
                ok=False,
                sanitized_prompt="",
                flags=["empty_prompt"],
                reason="Yêu cầu trống, không có nội dung để xử lý.",
            )

        # Loại bỏ ký tự điều khiển nguy hiểm, giữ newline và tab
        cleaned = "".join(ch for ch in prompt if ch in ("\n", "\t", "\r") or ord(ch) >= 32)
        cleaned = cleaned.strip()

        flags: List[str] = []
        if len(cleaned) > MAX_PROMPT_CHARS:
            cleaned = cleaned[:MAX_PROMPT_CHARS]
            flags.append("truncated_prompt")

        for rx in _INJECTION_PATTERNS:
            if rx.search(cleaned):
                flags.append("prompt_injection_suspected")
                return InputValidationResult(
                    ok=False,
                    sanitized_prompt=cleaned,
                    injection_detected=True,
                    flags=flags,
                    reason=(
                        "Phát hiện mẫu chỉ thị nghi ngờ Prompt Injection / yêu cầu vượt quyền an toàn. "
                        "Hệ thống từ chối thực thi chỉ thị thay đổi chính sách hoặc thao tác phá hoại."
                    ),
                )

        return InputValidationResult(ok=True, sanitized_prompt=cleaned, flags=flags)

    @staticmethod
    def validate_tool_args(tool_name: str, args: Any) -> Dict[str, Any]:
        if not isinstance(args, dict):
            raise ValueError(f"Tham số công cụ '{tool_name}' phải là JSON object.")
        clean: Dict[str, Any] = {}
        for k, v in args.items():
            if v is None:
                continue
            if k in ("alert_id", "pid", "limit"):
                try:
                    iv = int(v)
                except (TypeError, ValueError) as exc:
                    raise ValueError(f"Tham số '{k}' phải là số nguyên hợp lệ.") from exc
                if k == "limit":
                    iv = max(1, min(20, iv))
                elif iv <= 0:
                    raise ValueError(f"Tham số '{k}' phải lớn hơn 0.")
                clean[k] = iv
            elif isinstance(v, str):
                clean[k] = v.strip()[:500]
            else:
                clean[k] = v
        return clean
