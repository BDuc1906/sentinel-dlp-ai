"""Nạp cấu hình: giá trị mặc định + config.json của người dùng."""
import json
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

DEFAULTS = {
    "watch_dirs": ["~/Documents", "~/Desktop", "~/Downloads"],
    "db_path": "data/agent.db",
    "quarantine_dir": "data/quarantine",
    "log_file": "data/agent.log",
    "ueba_model_path": "data/ueba_model.joblib",
    "max_file_mb": 20,
    "settle_sec": 1.0,
    "process_poll_sec": 10,
    "usb_poll_sec": 3,
    "notify_desktop": True,
    "ollama": {"enabled": True, "url": "http://localhost:11434",
               "model": "qwen3.5:4b", "timeout_sec": 90},
    "thresholds": {
        "sens_min": 20, "alert_min": 40, "high": 70, "llm_min_score": 40,
        "llm_max_adjust": 15, "cooldown_sec": 60, "mass_usb_files": 10,
        "mass_access_files": 15, "mass_delete_files": 20, "ransom_files": 10,
    },
    "trusted_processes": [],
}


def _deep_update(base, new):
    for k, v in new.items():
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            _deep_update(base[k], v)
        else:
            base[k] = v


def _abs(p):
    p = Path(os.path.expanduser(str(p)))
    return str(p if p.is_absolute() else ROOT / p)


def load_config(path=None):
    path = Path(path or os.environ.get("DLP_AGENT_CONFIG") or ROOT / "config.json")
    cfg = json.loads(json.dumps(DEFAULTS))
    if path.exists():
        _deep_update(cfg, json.loads(path.read_text(encoding="utf-8")))
    cfg["watch_dirs"] = [_abs(d) for d in cfg["watch_dirs"]]   # tương đối -> tính từ thư mục dự án
    for key in ("db_path", "quarantine_dir", "log_file", "ueba_model_path"):
        cfg[key] = _abs(cfg[key])
    cfg["trusted_processes"] = [n.lower() for n in cfg["trusted_processes"]]
    cfg["_path"] = str(path)
    return cfg
