"""ai.harness.tool_registry: Quản lý danh sách công cụ được phép (Allowlist) và JSON Schema cho Tool Calling."""
from typing import Any, Callable, Dict, List


class ToolRegistry:
    """Đăng ký và quản lý các công cụ điều tra an toàn cho AI Agent."""

    def __init__(self):
        self._handlers: Dict[str, Callable[..., Any]] = {}
        self._schemas: Dict[str, Dict[str, Any]] = {}
        self._modes: Dict[str, str] = {}

    def register(
        self,
        name: str,
        handler: Callable[..., Any],
        schema: Dict[str, Any],
        mode: str = "read_only",
    ) -> None:
        self._handlers[name] = handler
        self._schemas[name] = schema
        self._modes[name] = mode

    def is_registered(self, name: str) -> bool:
        return name in self._handlers

    def get_handler(self, name: str) -> Callable[..., Any] | None:
        return self._handlers.get(name)

    def get_mode(self, name: str) -> str:
        return self._modes.get(name, "denied")

    def get_schemas(self) -> List[Dict[str, Any]]:
        return list(self._schemas.values())

    def list_names(self) -> List[str]:
        return sorted(self._handlers.keys())
