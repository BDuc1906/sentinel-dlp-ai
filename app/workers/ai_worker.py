"""AIWorker: Xử lý suy luận và trả lời từ mô hình AI cục bộ (Qwen via Ollama) ở luồng nền."""
import json
import urllib.request
from typing import Optional

from PySide6.QtCore import QThread, Signal


class AIWorker(QThread):
    chunk_received = Signal(str)
    response_ready = Signal(str)
    error = Signal(str)

    def __init__(self, prompt: str, system_prompt: Optional[str] = None, model: str = "qwen3.5:4b", base_url: str = "http://localhost:11434"):
        super().__init__()
        self.prompt = prompt
        self.system_prompt = system_prompt or (
            "Bạn là trợ lý an ninh mạng và bảo vệ dữ liệu cục bộ (DLP Security Assistant). "
            "Nhiệm vụ của bạn là giải thích các cảnh báo an ninh, phân tích hành vi đáng ngờ (Ransomware, rò rỉ dữ liệu, "
            "exfiltration qua USB hoặc mạng) và tư vấn phương án khắc phục an toàn cho người dùng bằng tiếng Việt. "
            "Tuyệt đối không rò rỉ dữ liệu cá nhân ra ngoài."
        )
        self.model = model
        self.base_url = base_url.rstrip("/")
        self._is_cancelled = False

    def cancel(self):
        self._is_cancelled = True

    def run(self):
        try:
            url = f"{self.base_url}/api/generate"
            payload = {
                "model": self.model,
                "prompt": self.prompt,
                "system": self.system_prompt,
                "stream": False,
                "options": {
                    "temperature": 0.2,
                    "num_predict": 768
                }
            }
            body = json.dumps(payload).encode("utf-8")
            req = urllib.request.Request(
                url,
                data=body,
                headers={"Content-Type": "application/json"}
            )
            
            with urllib.request.urlopen(req, timeout=45) as resp:
                if self._is_cancelled:
                    return
                if resp.status == 200:
                    raw_data = resp.read().decode("utf-8")
                    data = json.loads(raw_data)
                    answer = data.get("response", "").strip()
                    self.response_ready.emit(answer)
                else:
                    self.error.emit(f"Ollama trả về mã lỗi HTTP {resp.status}")
        except urllib.error.URLError as e:
            self.error.emit(f"Không thể kết nối đến Ollama tại {self.base_url}. Hãy chắc chắn Ollama đang chạy! ({e.reason})")
        except Exception as e:
            self.error.emit(f"Lỗi phân tích AI: {str(e)}")
