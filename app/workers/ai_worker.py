"""AIWorker: Luồng nền PySide6 thực thi SecurityAgentOrchestrator với AI Harness và Streaming NDJSON."""
from typing import Optional
import urllib.error

from PySide6.QtCore import QThread, Signal

from ai.agent import SecurityAgentOrchestrator
from ai.llm import COMPACT_SOC_SYSTEM_PROMPT
from app.services.agent_tools import AgentTools


class AIWorker(QThread):
    token_received = Signal(str)             # token chunk khi streaming
    tool_called = Signal(str, dict)          # tool_name, arguments
    metrics_ready = Signal(dict)             # TTFT, latency, tok/s, model, processor
    proposals_ready = Signal(list)           # các đề xuất HITL chờ duyệt
    status_changed = Signal(str)             # trạng thái luồng suy luận
    response_ready = Signal(str, list)       # final_answer, tools_used
    error = Signal(str)

    DEFAULT_SYSTEM_PROMPT = COMPACT_SOC_SYSTEM_PROMPT

    def __init__(
        self,
        prompt: str,
        agent_tools: Optional[AgentTools] = None,
        system_prompt: Optional[str] = None,
        model: str = "qwen3.5:4b",
        base_url: str = "http://localhost:11434",
        max_turns: int = 4,
        orchestrator: Optional[SecurityAgentOrchestrator] = None,
        include_history: bool = True,
        timeout_sec: float = 60.0,
    ):
        super().__init__()
        self.prompt = prompt
        self.agent_tools = agent_tools
        self.system_prompt = system_prompt or self.DEFAULT_SYSTEM_PROMPT
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.max_turns = max(1, int(max_turns))
        self.orchestrator = orchestrator
        self.include_history = include_history
        self.timeout_sec = float(timeout_sec)
        self._is_cancelled = False

    def cancel(self):
        self._is_cancelled = True
        if self.orchestrator is not None:
            self.orchestrator.cancel()

    def _get_orchestrator(self) -> SecurityAgentOrchestrator:
        if self.orchestrator is not None:
            self.orchestrator.llm_client.model = self.model
            self.orchestrator.llm_client.base_url = self.base_url
            self.orchestrator.llm_client.timeout_sec = self.timeout_sec
            return self.orchestrator
        self.orchestrator = SecurityAgentOrchestrator(
            agent_tools=self.agent_tools,
            db_service=getattr(self.agent_tools, "db", None) if self.agent_tools else None,
            model=self.model,
            base_url=self.base_url,
            system_prompt=self.system_prompt,
            timeout_sec=self.timeout_sec,
            max_iterations=max(self.max_turns, 4),
        )
        return self.orchestrator

    def run(self):
        try:
            self.status_changed.emit("Đang kết nối Local LLM (Streaming)...")
            orch = self._get_orchestrator()
            if self._is_cancelled:
                orch.cancel()
                return

            result = orch.run(
                prompt=self.prompt,
                on_token=lambda tok: self.token_received.emit(tok),
                on_tool=lambda name, args: self.tool_called.emit(name, args),
                include_history=self.include_history,
            )

            runtime_info = orch.llm_client.inspect_runtime()
            metrics = dict(result.metrics or {})
            metrics["processor"] = runtime_info.get("processor", "unknown")
            metrics["loaded"] = runtime_info.get("loaded", False)
            self.metrics_ready.emit(metrics)

            if result.proposals:
                self.proposals_ready.emit(result.proposals)

            self.response_ready.emit(result.answer, result.tools_used)

        except urllib.error.URLError as e:
            self.error.emit(
                f"Không thể kết nối đến Ollama tại {self.base_url}. Hãy chắc chắn Ollama đang chạy! ({e.reason})"
            )
        except TimeoutError:
            self.error.emit(
                f"Quá thời gian chờ phản hồi từ mô hình {self.model} ({int(self.timeout_sec)}s). "
                "Bạn có thể giảm độ dài câu hỏi hoặc kiểm tra tải CPU/GPU trong `ollama ps`."
            )
        except Exception as e:
            self.error.emit(f"Lỗi AI Agent Harness: {str(e)}")
