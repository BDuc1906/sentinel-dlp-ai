"""shared.paths: Quản lý đường dẫn tập trung cho cả chế độ phát triển (Dev) và bản cài đặt đóng gói (Frozen/Installed).

Phân tách rạch ròi 3 vùng lưu trữ theo chuẩn Windows Application Architecture:
1. BUNDLE_DIR (Read-Only): Tài nguyên tĩnh đi kèm bản phân phối (resources/, dark.qss, scripts/, template config).
2. APP_DIR (Read-Only): Thư mục cài đặt chứa tệp thực thi (SentinelDLP.exe, SentinelAgent.exe).
3. DATA_DIR (Writable): Vùng dữ liệu người dùng (%LOCALAPPDATA%\\SentinelDLPAI khi đã cài đặt, hoặc root dự án khi chạy dev).
"""
import json
import os
import shutil
import sys
from pathlib import Path
from typing import List, Optional, Tuple


APP_DATA_FOLDER_NAME = "SentinelDLPAI"


def is_frozen() -> bool:
    """Kiểm tra ứng dụng có đang chạy dưới dạng tệp thực thi đóng gói (PyInstaller) hay không."""
    return bool(getattr(sys, "frozen", False))


def get_app_dir() -> Path:
    """Thư mục chứa tệp thực thi (.exe khi đóng gói) hoặc thư mục gốc mã nguồn (khi chạy dev)."""
    if is_frozen():
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


def get_bundle_dir() -> Path:
    """Thư mục chứa tài nguyên chỉ đọc (resources, themes, scripts) được đóng gói trong bản phân phối."""
    if is_frozen():
        meipass = getattr(sys, "_MEIPASS", None)
        if meipass:
            return Path(meipass).resolve()
        return get_app_dir()
    return Path(__file__).resolve().parent.parent


def get_data_dir() -> Path:
    """Thư mục dữ liệu có quyền ghi (Database SQLite, Logs, Quarantine, UEBA Model, Config người dùng).

    Thứ tự ưu tiên:
    1. Biến môi trường `DLP_DATA_DIR` (hữu ích cho test hoặc tùy biến doanh nghiệp).
    2. Nếu đang chạy chế độ đóng gói (frozen) và không có cờ `portable.mode` cạnh `.exe`:
       Lưu tại `%LOCALAPPDATA%\\SentinelDLPAI` để không ghi đè vào Program Files.
    3. Ngược lại (Dev mode hoặc Portable mode): Lưu tại thư mục gốc ứng dụng (`get_app_dir()`).
    """
    env_dir = os.environ.get("DLP_DATA_DIR")
    if env_dir:
        data_dir = Path(env_dir).expanduser().resolve()
    elif is_frozen() and not (get_app_dir() / "portable.mode").exists():
        local_app_data = os.environ.get("LOCALAPPDATA")
        base = Path(local_app_data) if local_app_data else (Path.home() / "AppData" / "Local")
        data_dir = (base / APP_DATA_FOLDER_NAME).resolve()
    else:
        data_dir = get_app_dir()

    data_dir.mkdir(parents=True, exist_ok=True)
    return data_dir


def get_resource_path(*parts: str) -> Path:
    """Lấy đường dẫn tới tài nguyên tĩnh trong BUNDLE_DIR (ví dụ: resources/icons/app_icon.png)."""
    bundle_candidate = get_bundle_dir().joinpath(*parts)
    if bundle_candidate.exists():
        return bundle_candidate
    # Dự phòng trường hợp một số tài nguyên nằm ngang cấp thư mục .exe
    return get_app_dir().joinpath(*parts)


def get_user_config_path() -> Path:
    """Trả về đường dẫn tệp cấu hình `config.json` của người dùng."""
    env_cfg = os.environ.get("DLP_AGENT_CONFIG")
    if env_cfg:
        return Path(env_cfg).expanduser().resolve()
    return get_data_dir() / "config.json"


def ensure_user_config() -> Path:
    """Đảm bảo tệp `config.json` tồn tại trong vùng dữ liệu người dùng và sẵn sàng cho cả UI lẫn Agent."""
    cfg_path = get_user_config_path()
    data_root = cfg_path.parent
    data_root.mkdir(parents=True, exist_ok=True)
    (data_root / "data").mkdir(parents=True, exist_ok=True)
    (data_root / "data" / "quarantine").mkdir(parents=True, exist_ok=True)

    if not cfg_path.exists():
        template = get_resource_path("config.json")
        if template.exists() and template.resolve() != cfg_path.resolve():
            try:
                shutil.copy2(template, cfg_path)
            except Exception:
                pass

        # Đảm bảo nếu template dùng data/sandbox thì thư mục sandbox trong DATA_DIR được tạo sẵn
        sandbox_dir = data_root / "data" / "sandbox"
        sandbox_dir.mkdir(parents=True, exist_ok=True)

        if not cfg_path.exists():
            default_cfg = {
                "watch_dirs": ["data/sandbox"],
                "exclude_dirs": [],
                "db_path": "data/agent.db",
                "quarantine_dir": "data/quarantine",
                "log_file": "data/agent.log",
                "ueba_model_path": "data/ueba_model.joblib",
            }
            cfg_path.write_text(json.dumps(default_cfg, indent=2, ensure_ascii=False), encoding="utf-8")

    return cfg_path


def resolve_data_path(raw_path: str | Path) -> Path:
    """Chuẩn hóa đường dẫn cấu hình (tương đối -> gắn vào DATA_DIR, `~` -> thư mục Home)."""
    expanded = Path(os.path.expanduser(str(raw_path)))
    if expanded.is_absolute():
        return expanded
    return get_data_dir() / expanded


def is_subpath(target: str | Path, parent_dir: str | Path) -> bool:
    """Kiểm tra `target` có nằm trong hoặc trùng `parent_dir` theo đúng ranh giới thư mục."""
    try:
        t_norm = os.path.normcase(str(Path(os.path.expanduser(str(target))).resolve()))
        p_norm = os.path.normcase(str(Path(os.path.expanduser(str(parent_dir))).resolve()))
        return os.path.commonpath([t_norm, p_norm]) == p_norm
    except (ValueError, TypeError, OSError):
        return False


def get_ueba_paths(cfg: Optional[dict] = None) -> Tuple[Path, Path]:
    """Trả về cặp đường dẫn `(ueba_model_path, model_metadata_path)` nhất quán."""
    if cfg and cfg.get("ueba_model_path"):
        model_p = resolve_data_path(cfg["ueba_model_path"])
    else:
        model_p = get_data_dir() / "data" / "ueba_model.joblib"
    meta_p = model_p.with_name("model_metadata.json")
    return model_p, meta_p


def get_eval_dir() -> Path:
    """Thư mục lưu báo cáo kiểm định Validated MVP (có quyền ghi)."""
    eval_dir = get_data_dir() / "data" / "eval"
    eval_dir.mkdir(parents=True, exist_ok=True)
    return eval_dir


def get_agent_pid_path() -> Path:
    """Đường dẫn tệp lưu PID tiến trình Agent nền để Desktop nhận diện kể cả sau khi khởi động lại UI."""
    pid_path = get_data_dir() / "data" / "agent.pid"
    pid_path.parent.mkdir(parents=True, exist_ok=True)
    return pid_path


def get_agent_stop_signal_path() -> Path:
    """Tệp tín hiệu yêu cầu Agent dừng an toàn trước khi fallback sang TerminateProcess."""
    sig_path = get_data_dir() / "data" / "agent.stop"
    sig_path.parent.mkdir(parents=True, exist_ok=True)
    return sig_path


def get_agent_launch_command(config_path: Optional[str] = None) -> Tuple[List[str], Path]:
    """Xác định lệnh khởi chạy tiến trình Security Agent phù hợp cho môi trường hiện tại.

    Returns:
        Tuple[command_args, working_directory]
    """
    cfg_arg = str(Path(config_path).resolve()) if config_path else str(ensure_user_config())

    if is_frozen():
        app_dir = get_app_dir()
        agent_exe = app_dir / "SentinelAgent.exe"
        if agent_exe.exists():
            return [str(agent_exe), "--config", cfg_arg], get_data_dir()
        # Fallback: chế độ unified binary dispatch nếu chỉ có SentinelDLP.exe
        return [sys.executable, "--agent", "--config", cfg_arg], get_data_dir()

    root_dir = get_app_dir()
    run_agent_py = root_dir / "run_agent.py"
    return [sys.executable, str(run_agent_py), "--config", cfg_arg], root_dir
