"""OllamaCheckWorker: Luồng ngầm kiểm tra trạng thái Ollama không chặn giao diện (UI non-blocking)."""
from PySide6.QtCore import QThread, Signal
from app.controllers.agent_controller import AgentController


class OllamaCheckWorker(QThread):
    """Worker QThread kiểm tra kết nối tới Ollama API trong nền và phát tín hiệu khi hoàn tất."""
    status_checked = Signal(bool, str)  # (is_available, model_name)

    def __init__(self, agent_controller: AgentController, url: str = "http://localhost:11434", model: str = "qwen3.5:4b", parent=None):
        super().__init__(parent)
        self.controller = agent_controller
        self.url = url
        self.model = model

    def run(self):
        try:
            st = self.controller.check_ollama_status(self.url)
            self.status_checked.emit(st.get("available", False), self.model)
        except Exception:  # noqa: BLE001
            self.status_checked.emit(False, self.model)
