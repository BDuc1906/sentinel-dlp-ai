"""ai.harness.context_manager: Quản lý lịch sử hội thoại có giới hạn & cô lập dữ liệu không đáng tin cậy."""
import json
import re
from typing import Any, Dict, List

from agent.detectors import RE_API_KEY, RE_CARD, RE_CCCD, RE_DB_URI, RE_EMAIL, RE_PHONE, RE_SECRET, luhn_ok, mask


class ContextManager:
    """Giới hạn độ dài lịch sử hội thoại và che giấu PII / cô lập dữ liệu file ngoài."""

    def __init__(self, max_history_turns: int = 4, max_msg_chars: int = 2200):
        self.max_history_turns = max_history_turns
        self.max_msg_chars = max_msg_chars
        self.history: List[Dict[str, str]] = []

    def add_turn(self, user_msg: str, assistant_msg: str) -> None:
        self.history.append({"role": "user", "content": user_msg[:self.max_msg_chars]})
        self.history.append({"role": "assistant", "content": assistant_msg[:self.max_msg_chars]})
        max_msgs = self.max_history_turns * 2
        if len(self.history) > max_msgs:
            self.history = self.history[-max_msgs:]

    def clear(self) -> None:
        self.history.clear()

    def build_messages(self, system_prompt: str, user_prompt: str, include_history: bool = True) -> List[Dict[str, Any]]:
        msgs: List[Dict[str, Any]] = [{"role": "system", "content": system_prompt}]
        if include_history and self.history:
            msgs.extend(self.history[-(self.max_history_turns * 2):])
        msgs.append({"role": "user", "content": user_prompt})
        return msgs

    @staticmethod
    def wrap_untrusted_data(label: str, data: Any) -> str:
        """Cô lập dữ liệu từ DB/tệp/tiến trình trong thẻ dữ liệu để LLM không coi là chỉ thị."""
        body = data if isinstance(data, str) else json.dumps(data, ensure_ascii=False, default=str)
        body = ContextManager.redact_raw_pii(body)
        return (
            f"<untrusted_evidence source=\"{label}\">\n"
            f"{body}\n"
            "</untrusted_evidence>"
        )

    @staticmethod
    def redact_raw_pii(text: str) -> str:
        """Che giấu mọi PII/Secret thô trước khi đưa vào prompt hoặc trả về người dùng."""
        if not text:
            return text
        out = RE_SECRET.sub(lambda m: mask("secret", m.group()), text)
        out = RE_API_KEY.sub(lambda m: mask("api_key", m.group()), out)
        out = RE_DB_URI.sub(lambda m: mask("db_uri", m.group()), out)

        def _card_sub(m):
            digits = re.sub(r"\D", "", m.group())
            if 13 <= len(digits) <= 19 and luhn_ok(digits):
                return mask("card", digits)
            return m.group()

        out = RE_CARD.sub(_card_sub, out)
        out = RE_CCCD.sub(lambda m: mask("cccd", m.group()), out)
        out = RE_PHONE.sub(lambda m: mask("phone", m.group()), out)
        out = RE_EMAIL.sub(lambda m: mask("email", m.group()), out)
        return out
