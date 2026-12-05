"""Lớp suy luận: gọi LLM cục bộ (Ollama) để giải thích cảnh báo và đề xuất hành động.

LLM KHÔNG phát hiện, KHÔNG tự thực thi: chỉ giải thích, chỉnh điểm nhẹ (±llm_max_adjust)
và chọn hành động trong danh sách trắng. Mọi hành động nguy hiểm vẫn cần người dùng duyệt.
"""
import json
import time
import urllib.error
import urllib.request

from ai.harness.context_manager import ContextManager
from ai.harness.output_validator import OutputValidator

ALLOWED_ACTIONS = ("notify", "ask_user", "quarantine", "block_process", "none")

SYSTEM_PROMPT = (
    "Bạn là chuyên gia an toàn thông tin trong một công cụ bảo vệ dữ liệu cá nhân chạy cục bộ. "
    "Bạn nhận một cảnh báo (JSON, dữ liệu cá nhân đã được che). Hãy: (1) giải thích ngắn gọn "
    "bằng tiếng Việt vì sao hành vi này đáng ngờ hoặc có thể vô hại, tối đa 3 câu; "
    "(2) đề xuất risk_adjust là số nguyên từ -15 đến 15 (âm nếu có vẻ vô hại, dương nếu nguy hiểm hơn); "
    "(3) chọn recommended_action trong: notify, ask_user, quarantine, block_process, none. "
    "Chỉ dựa trên dữ liệu được cung cấp, không bịa thêm. "
    'Chỉ trả về JSON dạng {"explanation": "...", "risk_adjust": 0, "recommended_action": "notify"}.'
)


class LLMAnalyzer:
    def __init__(self, cfg):
        o = cfg["ollama"]
        self.url, self.model = o["url"].rstrip("/"), o["model"]
        self.timeout = o["timeout_sec"]
        self.keep_alive = o.get("keep_alive", "10m")
        self.max_adjust = cfg["thresholds"]["llm_max_adjust"]
        self._ok_until = 0.0
        self._ok = False
        self._consecutive_failures = 0

    def available(self):
        if time.time() < self._ok_until:
            return self._ok
        try:
            urllib.request.urlopen(self.url + "/api/tags", timeout=2).read()
            self._ok = True
        except Exception:
            self._ok = False
        self._ok_until = time.time() + 30
        return self._ok

    def _post(self, payload):
        req = urllib.request.Request(
            self.url + "/api/chat", data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"})
        return json.loads(urllib.request.urlopen(req, timeout=self.timeout).read())

    def analyze(self, alert):
        if not self.available():
            return None
        brief = {k: alert.get(k) for k in
                 ("rule", "score", "title", "path", "process", "pii", "details")}
        safe_brief_json = ContextManager.redact_raw_pii(json.dumps(brief, ensure_ascii=False))
        payload = {
            "model": self.model, "stream": False, "format": "json", "think": False,
            "keep_alive": self.keep_alive,
            "options": {"temperature": 0.1, "num_ctx": 4096},
            "messages": [{"role": "system", "content": SYSTEM_PROMPT},
                         {"role": "user", "content": safe_brief_json}],
        }
        try:
            try:
                data = self._post(payload)
            except urllib.error.HTTPError:
                payload.pop("think", None)
                data = self._post(payload)
            self._consecutive_failures = 0
            raw_content = data.get("message", {}).get("content", "")
            validated = OutputValidator.validate_alert_json(
                raw_content,
                max_adjust=self.max_adjust,
                allowed_actions=ALLOWED_ACTIONS,
            )
            return validated
        except Exception:
            self._consecutive_failures += 1
            if self._consecutive_failures >= 3:
                self._ok = False
                self._ok_until = time.time() + 60
            return None
