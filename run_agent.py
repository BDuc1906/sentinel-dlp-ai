"""Chạy agent nền:  python run_agent.py [--no-llm] [--check] [--config config.json]"""
import argparse
import ctypes
import json
import logging
import os
import sys
from logging.handlers import RotatingFileHandler
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agent.config import load_config
from shared.paths import get_agent_pid_path, get_agent_stop_signal_path

_AGENT_MUTEX_HANDLE = None


def _write_agent_pid() -> Path:
    """Lưu thông tin PID và thời điểm khởi tạo tiến trình Agent để UI quản lý bền vững."""
    pid_path = get_agent_pid_path()
    stop_sig = get_agent_stop_signal_path()
    stop_sig.unlink(missing_ok=True)
    create_ts = 0.0
    try:
        import psutil
        create_ts = psutil.Process(os.getpid()).create_time()
    except Exception:
        pass
    payload = {"pid": os.getpid(), "create_time": create_ts, "exe": sys.executable}
    pid_path.write_text(json.dumps(payload), encoding="utf-8")
    return pid_path


def _cleanup_agent_pid() -> None:
    try:
        pid_path = get_agent_pid_path()
        if pid_path.exists():
            data = json.loads(pid_path.read_text(encoding="utf-8"))
            if data.get("pid") == os.getpid():
                pid_path.unlink(missing_ok=True)
    except Exception:
        pass
    try:
        get_agent_stop_signal_path().unlink(missing_ok=True)
    except Exception:
        pass


def _acquire_agent_mutex() -> None:
    """Đăng ký Windows Named Mutex cho tiến trình Agent để Inno Setup nhận diện."""
    global _AGENT_MUTEX_HANDLE
    if sys.platform != "win32":
        return
    try:
        _AGENT_MUTEX_HANDLE = ctypes.windll.kernel32.CreateMutexW(None, False, "SentinelDLPAI_Agent_Mutex")
    except Exception:
        pass


def setup_logging(path):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    handlers = [
        RotatingFileHandler(path, maxBytes=2_000_000, backupCount=3, encoding="utf-8")
    ]
    # Khi đóng gói console=False trên Windows, sys.stdout có thể là None
    if sys.stdout is not None:
        handlers.append(logging.StreamHandler(sys.stdout))
    for h in handlers:
        h.setFormatter(fmt)
        root.addHandler(h)


def check(cfg):
    from agent.llm import LLMAnalyzer
    print("Cấu hình:", cfg["_path"])
    for d in cfg["watch_dirs"]:
        print(f"  [{'OK' if os.path.isdir(d) else 'THIẾU'}] thư mục theo dõi: {d}")
    llm = LLMAnalyzer(cfg)
    print(f"  [{'OK' if llm.available() else 'CHƯA CHẠY'}] Ollama {cfg['ollama']['url']} "
          f"(model {cfg['ollama']['model']})")
    print("  Gợi ý: ollama pull", cfg["ollama"]["model"])


def main():
    ap = argparse.ArgumentParser(description="DLP Agent cục bộ")
    ap.add_argument("--config")
    ap.add_argument("--no-llm", action="store_true", help="chỉ dùng luật, không gọi LLM")
    ap.add_argument("--check", action="store_true", help="kiểm tra môi trường rồi thoát")
    args = ap.parse_args()
    cfg = load_config(args.config)
    if args.check:
        return check(cfg)
    _acquire_agent_mutex()
    setup_logging(cfg["log_file"])
    _write_agent_pid()
    from agent.agent import Agent
    try:
        Agent(cfg, use_llm=not args.no_llm).run()
    except KeyboardInterrupt:
        logging.getLogger("dlp").info("Đã dừng agent")
    finally:
        _cleanup_agent_pid()
    return 0


if __name__ == "__main__":
    sys.exit(main() or 0)
