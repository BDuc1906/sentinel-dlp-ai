"""ai.llm: Client và trình quản lý prompt cho Local LLM (Ollama)."""
from .ollama_client import OllamaClient
from .prompt_manager import COMPACT_SOC_SYSTEM_PROMPT

__all__ = ["COMPACT_SOC_SYSTEM_PROMPT", "OllamaClient"]
