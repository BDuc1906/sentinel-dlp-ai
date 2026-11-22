"""AIWorker: Vòng lặp Agent cục bộ (OODA Loop) kết hợp Ollama Tool Calling đa công cụ."""
import json
import urllib.error
import urllib.request
from typing import List, Optional

from PySide6.QtCore import QThread, Signal

from app.services.agent_tools import AgentTools


class AIWorker(QThread):
    tool_called = Signal(str, dict)          # tool_name, arguments
    response_ready = Signal(str, list)       # final_answer, tools_used
    error = Signal(str)

    DEFAULT_SYSTEM_PROMPT = (
        "Bạn là trợ lý an ninh mạng và bảo vệ dữ liệu cục bộ (DLP Security Assistant) tích hợp trên Windows. "
        "Nhiệm vụ của bạn là giải thích các cảnh báo an ninh, phân tích hành vi đáng ngờ (Ransomware, rò rỉ dữ liệu, "
        "exfiltration qua USB hoặc mạng) và tư vấn phương án khắc phục an toàn cho người dùng bằng tiếng Việt.\n\n"
        "BẢO VỆ DỮ LIỆU & QUYỀN RIÊNG TƯ:\n"
        "- Tuyệt đối không rò rỉ dữ liệu cá nhân thô (Raw PII) ra ngoài.\n"
        "- Sử dụng các công cụ được cung cấp để truy vấn chính xác dữ liệu từ cơ sở dữ liệu SQLite cục bộ "
        "(chi tiết cảnh báo, thông tin tiến trình qua PID, sự kiện tệp gần đây, tóm tắt rủi ro, báo cáo).\n"
        "- Trả lời có căn cứ xác thực từ kết quả công cụ, không tự bịa đặt dữ liệu sự cố."
    )

    def __init__(
        self,
        prompt: str,
        agent_tools: Optional[AgentTools] = None,
        system_prompt: Optional[str] = None,
        model: str = "qwen3.5:4b",
        base_url: str = "http://localhost:11434",
        max_turns: int = 3
    ):
        super().__init__()
        self.prompt = prompt
        self.agent_tools = agent_tools
        self.system_prompt = system_prompt or self.DEFAULT_SYSTEM_PROMPT
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.max_turns = max_turns
        self._is_cancelled = False

    def cancel(self):
        self._is_cancelled = True

    def _call_ollama(self, messages: List[dict], tools: Optional[List[dict]] = None) -> dict:
        """Gửi request tới Ollama /api/chat."""
        url = f"{self.base_url}/api/chat"
        payload = {
            "model": self.model,
            "messages": messages,
            "stream": False,
            "options": {
                "temperature": 0.2,
                "num_predict": 768
            }
        }
        if tools:
            payload["tools"] = tools

        body = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=body,
            headers={"Content-Type": "application/json"}
        )

        with urllib.request.urlopen(req, timeout=60) as resp:
            if resp.status == 200:
                return json.loads(resp.read().decode("utf-8"))
            raise RuntimeError(f"Ollama trả về mã lỗi HTTP {resp.status}")

    def run(self):
        try:
            tools_used = []
            messages = [
                {"role": "system", "content": self.system_prompt},
                {"role": "user", "content": self.prompt}
            ]

            tools_def = AgentTools.get_tools_definition() if self.agent_tools else None

            # Vòng lặp Agent OODA (Quan sát -> Định hướng -> Quyết định -> Hành động)
            for turn in range(self.max_turns):
                if self._is_cancelled:
                    return

                res = self._call_ollama(messages, tools=tools_def if turn == 0 else None)
                msg = res.get("message", {})
                tool_calls = msg.get("tool_calls", [])

                if not tool_calls:
                    # Model đã đưa ra câu trả lời cuối cùng
                    answer = msg.get("content", "").strip()
                    self.response_ready.emit(answer, tools_used)
                    return

                # Xử lý các tool calls từ model
                messages.append(msg)
                for tc in tool_calls:
                    if self._is_cancelled:
                        return
                    fn = tc.get("function", {})
                    name = fn.get("name")
                    args = fn.get("arguments", {})
                    if isinstance(args, str):
                        try:
                            args = json.loads(args)
                        except Exception:
                            args = {}

                    self.tool_called.emit(name, args)
                    tools_used.append({"name": name, "args": args})

                    # Thực thi công cụ an toàn
                    tool_result = self.agent_tools.execute_tool(name, args)
                    messages.append({
                        "role": "tool",
                        "content": json.dumps(tool_result, ensure_ascii=False)
                    })

            # Nếu vượt quá số vòng lặp tối đa, lấy câu trả lời từ lượt cuối
            final_res = self._call_ollama(messages, tools=None)
            final_answer = final_res.get("message", {}).get("content", "").strip()
            self.response_ready.emit(final_answer, tools_used)

        except urllib.error.URLError as e:
            self.error.emit(f"Không thể kết nối đến Ollama tại {self.base_url}. Hãy chắc chắn Ollama đang chạy! ({e.reason})")
        except Exception as e:
            self.error.emit(f"Lỗi Agent Loop: {str(e)}")
