"""AgentController: Điều khiển tiến trình chạy ngầm của DLP Security Agent từ Desktop UI."""
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Optional
import urllib.request
import json

from PySide6.QtCore import QObject, Signal


class AgentController(QObject):
    status_changed = Signal(bool, str) # is_running, message

    def __init__(self, project_root: str = "."):
        super().__init__()
        self.root = Path(project_root).resolve()
        self.process: Optional[subprocess.Popen] = None
        self._thread: Optional[threading.Thread] = None

    def is_agent_running(self) -> bool:
        """Kiểm tra xem tiến trình agent có đang chạy không."""
        if self.process is not None:
            if self.process.poll() is None:
                return True
            self.process = None
        return False

    def start_agent(self) -> bool:
        """Khởi động agent trong một subprocess độc lập sử dụng python venv hiện tại."""
        if self.is_agent_running():
            return True

        python_bin = sys.executable
        run_agent_script = self.root / "run_agent.py"

        if not run_agent_script.exists():
            self.status_changed.emit(False, "Không tìm thấy run_agent.py")
            return False

        try:
            # Chạy nền với flags tránh hiện cửa sổ console trên Windows
            creation_flags = 0
            if sys.platform == "win32":
                creation_flags = subprocess.CREATE_NO_WINDOW

            self.process = subprocess.Popen(
                [python_bin, str(run_agent_script)],
                cwd=str(self.root),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=creation_flags
            )
            self.status_changed.emit(True, f"Agent đã khởi chạy (PID: {self.process.pid})")
            return True
        except Exception as e:
            self.status_changed.emit(False, f"Lỗi khởi chạy Agent: {e}")
            return False

    def stop_agent(self) -> bool:
        """Dừng tiến trình agent an toàn."""
        if self.process is not None:
            try:
                self.process.terminate()
                try:
                    self.process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    self.process.kill()
                self.process = None
                self.status_changed.emit(False, "Agent đã dừng")
                return True
            except Exception as e:
                self.status_changed.emit(False, f"Lỗi dừng Agent: {e}")
                return False
        return True

    @staticmethod
    def check_ollama_status(url: str = "http://localhost:11434") -> dict:
        """Kiểm tra dịch vụ Ollama cục bộ và danh sách model sẵn có."""
        try:
            req = urllib.request.Request(f"{url}/api/tags", headers={"User-Agent": "DLP-Agent/1.0"})
            with urllib.request.urlopen(req, timeout=1.5) as resp:
                if resp.status == 200:
                    data = json.loads(resp.read().decode("utf-8"))
                    models = [m.get("name") for m in data.get("models", [])]
                    return {"available": True, "models": models}
        except Exception:
            pass
        return {"available": False, "models": []}
