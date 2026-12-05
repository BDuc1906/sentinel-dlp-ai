"""ai.agent.orchestrator: Điều phối Local AI Agent qua AIHarnessRuntime & Controlled Tools."""
from typing import Any, Callable, List, Optional

from ai.harness.runtime import AIHarnessRuntime, HarnessRunResult
from ai.harness.tool_registry import ToolRegistry
from ai.llm import COMPACT_SOC_SYSTEM_PROMPT, OllamaClient


class SecurityAgentOrchestrator:
    """Lớp điều phối Agent chuẩn hóa kết nối AgentTools, AI Harness và Ollama Streaming."""

    def __init__(
        self,
        agent_tools: Any,
        db_service: Any = None,
        model: str = "qwen3.5:4b",
        base_url: str = "http://localhost:11434",
        system_prompt: Optional[str] = None,
        timeout_sec: float = 60.0,
        max_iterations: int = 4,
        protected_dirs: Optional[List[str]] = None,
    ):
        self.agent_tools = agent_tools
        self.llm_client = OllamaClient(
            base_url=base_url,
            model=model,
            timeout_sec=timeout_sec,
        )
        self.registry = self._build_registry(agent_tools)
        self.runtime = AIHarnessRuntime(
            llm_client=self.llm_client,
            tool_registry=self.registry,
            db_service=db_service or getattr(agent_tools, "db", None),
            system_prompt=system_prompt or COMPACT_SOC_SYSTEM_PROMPT,
            protected_dirs=protected_dirs,
            max_iterations=max_iterations,
            llm_timeout_sec=timeout_sec,
        )

    @staticmethod
    def _build_registry(agent_tools: Any) -> ToolRegistry:
        reg = ToolRegistry()
        if agent_tools is None:
            return reg
        schemas = {
            s["function"]["name"]: s
            for s in agent_tools.get_tools_definition()
        }
        proposal_names = {"propose_response_action"}
        for name, schema in schemas.items():
            fn = getattr(agent_tools, name, None)
            if callable(fn):
                mode = "proposal_hitl" if name in proposal_names else "read_only"
                reg.register(name, fn, schema, mode=mode)
        return reg

    def run(
        self,
        prompt: str,
        on_token: Optional[Callable[[str], None]] = None,
        on_tool: Optional[Callable[[str, dict], None]] = None,
        include_history: bool = True,
    ) -> HarnessRunResult:
        return self.runtime.run_turn_loop(
            prompt=prompt,
            on_token=on_token,
            on_tool=on_tool,
            include_history=include_history,
        )

    def cancel(self) -> None:
        self.runtime.cancel()

    def clear_history(self) -> None:
        self.runtime.context.clear()
