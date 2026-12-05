"""AgentController: Điều khiển tiến trình chạy ngầm của DLP Security Agent từ Desktop UI."""
import os
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Optional
import urllib.request
import json

import psutil
from PySide6.QtCore import QObject, Signal

from shared.paths import (
    get_agent_launch_command,
    get_agent_pid_path,
    get_agent_stop_signal_path,
    get_app_dir,
    is_frozen,
)


class AgentController(QObject):
    status_changed = Signal(bool, str)  # is_running, message

    def __init__(self, project_root: Optional[str] = None, config_path: Optional[str] = None):
        super().__init__()
        self.root = Path(project_root).resolve() if project_root else get_app_dir()
        self.config_path = config_path
        self.process: Optional[subprocess.Popen] = None
        self._thread: Optional[threading.Thread] = None

    @staticmethod
    def _find_detached_agent_process() -> Optional[psutil.Process]:
        """Tìm tiến trình Agent đang chạy nền qua tệp PID (kể cả khi Desktop UI đã mở lại)."""
        pid_path = get_agent_pid_path()
        if not pid_path.exists():
            return None
        try:
            info = json.loads(pid_path.read_text(encoding="utf-8"))
            pid = int(info.get("pid", 0))
            if pid <= 0:
                return None
            proc = psutil.Process(pid)
            if not proc.is_running() or proc.status() == psutil.STATUS_ZOMBIE:
                return None
            # Xác minh đúng tiến trình Sentinel Agent (tránh PID reuse)
            saved_ct = float(info.get("create_time", 0) or 0)
            if saved_ct > 0 and abs(proc.create_time() - saved_ct) > 2.5:
                return None
            name_low = (proc.name() or "").lower()
            cmd_joined = " ".join(proc.cmdline() or []).lower()
            if "sentinelagent" in name_low or "run_agent" in cmd_joined or "--agent" in cmd_joined:
                return proc
        except Exception:
            pass
        return None

    def is_agent_running(self) -> bool:
        """Kiểm tra xem tiến trình agent có đang chạy không (kể cả sau khi khởi động lại Desktop)."""
        if self.process is not None:
            if self.process.poll() is None:
                return True
            self.process = None
        return self._find_detached_agent_process() is not None

    def start_agent(self) -> bool:
        """Khởi động agent trong một tiến trình nền độc lập (hỗ trợ cả Dev mode và bản đóng gói .exe)."""
        if self.is_agent_running():
            return True

        cmd, work_dir = get_agent_launch_command(self.config_path)

        # Kiểm tra tệp thực thi hoặc script tồn tại
        if is_frozen():
            target_bin = Path(cmd[0])
            if not target_bin.exists():
                self.status_changed.emit(False, f"Không tìm thấy tệp thực thi Agent: {target_bin.name}")
                return False
        else:
            run_agent_script = self.root / "run_agent.py"
            if not run_agent_script.exists():
                self.status_changed.emit(False, "Không tìm thấy run_agent.py")
                return False
            cmd[1] = str(run_agent_script)
            work_dir = self.root

        try:
            # Xóa cờ dừng cũ nếu còn sót trước khi khởi chạy
            get_agent_stop_signal_path().unlink(missing_ok=True)

            creation_flags = 0
            if sys.platform == "win32":
                creation_flags = subprocess.CREATE_NO_WINDOW

            self.process = subprocess.Popen(
                cmd,
                cwd=str(work_dir),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=creation_flags,
            )
            self.status_changed.emit(True, f"Agent đã khởi chạy (PID: {self.process.pid})")
            return True
        except Exception as e:
            self.status_changed.emit(False, f"Lỗi khởi chạy Agent: {e}")
            return False

    def stop_agent(self) -> bool:
        """Dừng tiến trình agent an toàn (hỗ trợ cả tiến trình con trực tiếp và tiến trình nền từ phiên trước)."""
        stop_sig = get_agent_stop_signal_path()
        pid_path = get_agent_pid_path()
        detached_proc = self._find_detached_agent_process()

        if self.process is None and detached_proc is None:
            pid_path.unlink(missing_ok=True)
            stop_sig.unlink(missing_ok=True)
            self.status_changed.emit(False, "Agent đã dừng")
            return True

        try:
            # 1. Gửi tín hiệu dừng êm để vòng lặp chính giải phóng cảm biến & SQLite
            try:
                stop_sig.write_text("stop", encoding="utf-8")
            except Exception:
                pass

            deadline = time.time() + 6.0
            while time.time() < deadline:
                p_alive = self.process is not None and self.process.poll() is None
                d_alive = detached_proc is not None and detached_proc.is_running()
                if not p_alive and not d_alive:
                    break
                time.sleep(0.15)

            # 2. Fallback dừng cưỡng bức nếu chưa tự thoát
            if self.process is not None and self.process.poll() is None:
                self.process.terminate()
                try:
                    self.process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    self.process.kill()
            self.process = None

            if detached_proc is not None and detached_proc.is_running():
                detached_proc.terminate()
                try:
                    detached_proc.wait(timeout=2)
                except psutil.TimeoutExpired:
                    detached_proc.kill()

            pid_path.unlink(missing_ok=True)
            stop_sig.unlink(missing_ok=True)

            # 3. Đồng bộ trạng thái DB ngay lập tức để UI không hiển thị sai
            try:
                from agent.config import load_config
                from shared.storage import DatabaseConnection, StatusRepository

                cfg = load_config(self.config_path)
                db_p = Path(cfg["db_path"])
                if db_p.exists():
                    conn = DatabaseConnection(str(db_p))
                    try:
                        StatusRepository(conn).set_status("state", "stopped")
                    finally:
                        conn.close_all()
            except Exception:
                pass

            self.status_changed.emit(False, "Agent đã dừng")
            return True
        except Exception as e:
            self.status_changed.emit(False, f"Lỗi dừng Agent: {e}")
            return False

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

    @staticmethod
    def find_ollama_executable() -> Optional[str]:
        """Tìm tệp thực thi Ollama trên Windows/PATH."""
        found = shutil.which("ollama")
        if found:
            return found
        if sys.platform == "win32":
            local_app = os.environ.get("LOCALAPPDATA", "")
            prog_files = os.environ.get("ProgramFiles", r"C:\Program Files")
            candidates = [
                Path(local_app) / "Programs" / "Ollama" / "ollama.exe" if local_app else None,
                Path(prog_files) / "Ollama" / "ollama.exe",
            ]
            for c in candidates:
                if c and c.exists():
                    return str(c)
        return None

    @classmethod
    def inspect_ollama_environment(
        cls,
        url: str = "http://localhost:11434",
        target_model: str = "qwen3.5:4b",
    ) -> dict:
        """Kiểm tra chi tiết 3 lớp môi trường Local AI: đã cài Ollama chưa, service chạy chưa, có model chưa."""
        exe_path = cls.find_ollama_executable()
        status = cls.check_ollama_status(url)
        service_running = bool(status.get("available"))
        models = status.get("models") or []
        installed = bool(exe_path) or service_running

        base_name = target_model.split(":")[0].lower()
        model_ready = any(
            (m or "").lower() == target_model.lower()
            or (m or "").lower().startswith(f"{base_name}:")
            for m in models
        )

        if service_running and model_ready:
            state = "ready"
        elif service_running and not model_ready:
            state = "missing_model"
        elif installed and not service_running:
            state = "service_stopped"
        else:
            state = "not_installed"

        return {
            "installed": installed,
            "exe_path": exe_path,
            "service_running": service_running,
            "models": models,
            "model_ready": model_ready,
            "target_model": target_model,
            "state": state,
        }

    @classmethod
    def start_ollama_service(cls, url: str = "http://localhost:11434") -> bool:
        """Thử khởi chạy dịch vụ nền `ollama serve` nếu Ollama đã cài đặt."""
        if cls.check_ollama_status(url).get("available"):
            return True
        exe_path = cls.find_ollama_executable()
        if not exe_path:
            return False
        try:
            creation_flags = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
            subprocess.Popen(
                [exe_path, "serve"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=creation_flags,
            )
            for _ in range(8):
                time.sleep(0.5)
                if cls.check_ollama_status(url).get("available"):
                    return True
        except Exception:
            pass
        return False
