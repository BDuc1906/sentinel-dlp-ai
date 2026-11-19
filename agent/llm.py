"""Lớp suy luận: gọi LLM cục bộ (Ollama) để giải thích cảnh báo và đề xuất hành động.

LLM KHÔNG phát hiện, KHÔNG tự thực thi: chỉ giải thích, chỉnh điểm nhẹ (±llm_max_adjust)
và chọn hành động trong danh sách trắng. Mọi hành động nguy hiểm vẫn cần người dùng duyệt.
"""
import json
import time
import urllib.error
import urllib.request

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
        self.max_adjust = cfg["thresholds"]["llm_max_adjust"]
        self._ok_until = 0.0
        self._ok = False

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
        payload = {
            "model": self.model, "stream": False, "format": "json", "think": False,
            "options": {"temperature": 0.1, "num_ctx": 4096},
            "messages": [{"role": "system", "content": SYSTEM_PROMPT},
                         {"role": "user", "content": json.dumps(brief, ensure_ascii=False)}],
        }
        try:
            try:
                data = self._post(payload)
            except urllib.error.HTTPError:
                payload.pop("think")
                data = self._post(payload)
            res = json.loads(data["message"]["content"])
            adj = max(-self.max_adjust, min(self.max_adjust, int(res.get("risk_adjust", 0))))
            act = res.get("recommended_action", "notify")
            return {"explanation": str(res.get("explanation", "")).strip()[:600],
                    "risk_adjust": adj,
                    "recommended_action": act if act in ALLOWED_ACTIONS else "notify"}
        except Exception:
            return None
