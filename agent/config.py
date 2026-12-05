"""Nạp cấu hình: giá trị mặc định + config.json của người dùng."""
import json
import os
from pathlib import Path

from shared.paths import ensure_user_config, get_data_dir, resolve_data_path

ROOT = get_data_dir()

DEFAULTS = {
    "watch_dirs": ["~/Documents", "~/Desktop", "~/Downloads"],
    "exclude_dirs": [],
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
    "updater": {"enabled": True, "auto_check": True,
                "repo": "buianhduc/sentinel-dlp-ai",
                "require_authenticode": False, "expected_signer": ""},
    "thresholds": {
        "sens_min": 20, "alert_min": 40, "high": 70, "critical": 85, "llm_min_score": 40,
        "llm_max_adjust": 15, "cooldown_sec": 60, "mass_usb_files": 10,
        "mass_access_files": 15, "mass_delete_files": 20, "ransom_files": 10,
        "ueba_min": 60,
    },
    "trusted_processes": [
        "explorer.exe", "msmpeng.exe", "searchindexer.exe", "searchprotocolhost.exe"
    ],
    "monitored_apps": [
        "chrome.exe", "msedge.exe", "firefox.exe",
        "onedrive.exe", "dropbox.exe", "googledrivefs.exe"
    ],
}


def _deep_update(base, new):
    for k, v in new.items():
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            _deep_update(base[k], v)
        else:
            base[k] = v


def _abs(p):
    return str(resolve_data_path(p))


def load_config(path=None):
    path = Path(path) if path else ensure_user_config()
    cfg = json.loads(json.dumps(DEFAULTS))
    if path.exists():
        _deep_update(cfg, json.loads(path.read_text(encoding="utf-8")))
    cfg["watch_dirs"] = [_abs(d) for d in cfg.get("watch_dirs", [])]   # tương đối -> tính từ DATA_DIR
    cfg["exclude_dirs"] = [_abs(d) for d in cfg.get("exclude_dirs", [])]
    for key in ("db_path", "quarantine_dir", "log_file", "ueba_model_path"):
        cfg[key] = _abs(cfg[key])
    cfg["trusted_processes"] = [n.lower() for n in cfg.get("trusted_processes", [])]
    cfg["monitored_apps"] = [n.lower() for n in cfg.get("monitored_apps", [])]
    cfg["_path"] = str(path)
    return cfg
