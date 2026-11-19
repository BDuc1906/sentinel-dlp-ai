"""Lớp hành động. Hành động nguy hiểm (cách ly, kết thúc tiến trình) chỉ chạy khi đã được duyệt."""
import json
import logging
import os
import shutil
import time
from pathlib import Path

import psutil

log = logging.getLogger("dlp.actions")
PROTECTED = {"system", "explorer.exe", "winlogon.exe", "csrss.exe", "services.exe",
             "lsass.exe", "svchost.exe", "wininit.exe", "smss.exe", "init", "systemd"}


def notify(title, message, enabled=True):
    log.warning("CẢNH BÁO: %s - %s", title, message)
    if not enabled:
        return
    try:
        from plyer import notification
        notification.notify(title=title, message=message[:250], app_name="DLP Agent", timeout=10)
    except Exception:
        pass


def quarantine_file(path, qdir):
    src = Path(path)
    if not src.is_file():
        return False, "Tệp không còn tồn tại"
    Path(qdir).mkdir(parents=True, exist_ok=True)
    dest = Path(qdir) / f"{int(time.time())}_{src.name}"
    shutil.move(str(src), str(dest))
    dest.with_suffix(dest.suffix + ".json").write_text(
        json.dumps({"original": str(src.resolve()), "time": time.time()}, ensure_ascii=False),
        encoding="utf-8")
    return True, f"Đã cách ly vào {dest}"


def restore_file(quarantined_path):
    """Đưa tệp về vị trí gốc. Không ghi đè nếu ở đó đã có tệp khác (ném FileExistsError)."""
    q = Path(quarantined_path)
    meta_path = q.with_suffix(q.suffix + ".json")
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    dest = Path(meta["original"])
    if dest.exists():
        raise FileExistsError(f"Đã có tệp tại {dest}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(q), str(dest))
    meta_path.unlink(missing_ok=True)
    return str(dest)


def list_quarantine(qdir):
    """Danh sách tệp đang bị cách ly: [{file, original, time}], mới nhất trước."""
    out = []
    d = Path(qdir)
    if not d.is_dir():
        return out
    for m in d.glob("*.json"):
        f = m.with_name(m.name[:-5])
        if not f.is_file():
            continue
        try:
            meta = json.loads(m.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        out.append({"file": str(f), "original": meta.get("original", ""), "time": meta.get("time", 0)})
    return sorted(out, key=lambda x: x["time"], reverse=True)


def block_process(pid):
    pid = int(pid)
    if pid == os.getpid():
        return False, "Không thể kết thúc chính agent"
    try:
        p = psutil.Process(pid)
        if p.name().lower() in PROTECTED:
            return False, f"Tiến trình hệ thống '{p.name()}' được bảo vệ"
        p.terminate()
        try:
            p.wait(3)
        except psutil.TimeoutExpired:
            p.kill()
        return True, f"Đã kết thúc tiến trình {p.name()} (PID {pid})"
    except psutil.NoSuchProcess:
        return False, "Tiến trình không còn tồn tại"
    except psutil.AccessDenied:
        return False, "Không đủ quyền (cần chạy agent với quyền cao hơn)"


def run_approved(db, cfg):
    for a in db.actions_by_status("approved"):
        try:
            if a["action"] == "quarantine":
                ok, msg = quarantine_file(a["target"], cfg["quarantine_dir"])
            elif a["action"] == "block_process":
                ok, msg = block_process(a["target"])
            else:
                ok, msg = False, "Hành động không được hỗ trợ"
        except Exception as e:  # noqa: BLE001
            ok, msg = False, f"Lỗi: {e}"
        db.set_action_status(a["id"], "done" if ok else "failed", msg)
        log.info("Hành động #%s %s -> %s", a["id"], a["action"], msg)
