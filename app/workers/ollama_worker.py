"""OllamaCheckWorker & OllamaPullWorker: Luồng ngầm kiểm tra và cài đặt mô hình AI cục bộ không chặn giao diện."""
import subprocess
import sys

from PySide6.QtCore import QThread, Signal

from app.controllers.agent_controller import AgentController


class OllamaCheckWorker(QThread):
    """Worker QThread kiểm tra chi tiết môi trường Ollama & model trong nền."""
    status_checked = Signal(bool, str)  # (is_available, model_name)
    environment_checked = Signal(dict)  # Chi tiết {installed, service_running, model_ready, state, ...}

    def __init__(
        self,
        agent_controller: AgentController,
        url: str = "http://localhost:11434",
        model: str = "qwen3.5:4b",
        parent=None,
    ):
        super().__init__(parent)
        self.controller = agent_controller
        self.url = url
        self.model = model

    def run(self):
        try:
            env = self.controller.inspect_ollama_environment(self.url, self.model)
            self.environment_checked.emit(env)
            is_ready = bool(env.get("service_running") and env.get("model_ready"))
            self.status_checked.emit(is_ready, self.model)
        except Exception:  # noqa: BLE001
            self.environment_checked.emit({
                "installed": False,
                "service_running": False,
                "model_ready": False,
                "target_model": self.model,
                "state": "not_installed",
                "models": [],
            })
            self.status_checked.emit(False, self.model)


class OllamaSetupWorker(QThread):
    """Worker QThread hỗ trợ khởi động Ollama hoặc tải mô hình Qwen qua `ollama pull`."""
    progress_line = Signal(str)
    finished = Signal(bool, str)

    def __init__(self, action: str, model: str = "qwen3.5:4b", url: str = "http://localhost:11434", parent=None):
        super().__init__(parent)
        self.action = action  # "start_service" hoặc "pull_model"
        self.model = model
        self.url = url

    def run(self):
        try:
            if self.action == "start_service":
                self.progress_line.emit("Đang khởi chạy dịch vụ nền Ollama...")
                ok = AgentController.start_ollama_service(self.url)
                if ok:
                    self.finished.emit(True, "Dịch vụ Ollama đã khởi chạy thành công.")
                else:
                    self.finished.emit(False, "Không thể khởi động Ollama. Hãy thử mở ứng dụng Ollama từ Start Menu.")
                return

            if self.action == "pull_model":
                exe = AgentController.find_ollama_executable()
                if not exe:
                    self.finished.emit(False, "Không tìm thấy tệp thực thi Ollama trên hệ thống.")
                    return

                if not AgentController.check_ollama_status(self.url).get("available"):
                    self.progress_line.emit("Đang khởi động dịch vụ Ollama...")
                    AgentController.start_ollama_service(self.url)

                self.progress_line.emit(f"Đang tải mô hình {self.model} (có thể mất vài phút tùy tốc độ mạng)...")
                creation_flags = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
                proc = subprocess.Popen(
                    [exe, "pull", self.model],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    creationflags=creation_flags,
                )
                last_line = ""
                if proc.stdout:
                    for raw_line in proc.stdout:
                        line = raw_line.strip()
                        if line and line != last_line:
                            last_line = line
                            self.progress_line.emit(line[-120:])
                ret = proc.wait()
                if ret == 0:
                    self.finished.emit(True, f"Đã tải thành công mô hình {self.model}!")
                else:
                    self.finished.emit(False, f"Tải mô hình thất bại (mã thoát {ret}).")
        except Exception as e:
            self.finished.emit(False, f"Lỗi thiết lập Ollama: {e}")
