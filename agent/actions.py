"""Lớp hành động: Cách ly tệp an toàn (SHA-256 Integrity), kết thúc tiến trình và thông báo.
Hành động can thiệp chỉ thực thi khi có sự phê duyệt tường minh (Human-in-the-Loop).
"""
import hashlib
import json
import logging
import os
import shutil
import time
import uuid
from pathlib import Path

import psutil

log = logging.getLogger("dlp.actions")
PROTECTED = {
    "system", "explorer.exe", "winlogon.exe", "csrss.exe", "services.exe",
    "lsass.exe", "svchost.exe", "wininit.exe", "smss.exe", "init", "systemd"
}


def sha256_file(path: Path) -> str:
    """Tính mã băm SHA-256 của tệp tin theo từng khối 64KB (Zero Memory Blowup)."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def notify(title: str, message: str, enabled: bool = True) -> None:
    """Gửi thông báo hệ thống."""
    log.warning("CẢNH BÁO: %s - %s", title, message)
    if not enabled:
        return
    try:
        from plyer import notification
        notification.notify(title=title, message=message[:250], app_name="Sentinel DLP", timeout=10)
    except Exception:  # noqa: BLE001
        pass


def quarantine_file(path, qdir, reason: str = "", alert_id: int = None):
    """Cách ly tệp tin vào vùng lưu trữ an toàn (Quarantine Vault) kèm mã băm SHA-256 và metadata."""
    src = Path(path)
    if not src.is_file():
        return False, "Tệp không còn tồn tại"

    q_path = Path(qdir)
    q_path.mkdir(parents=True, exist_ok=True)

    try:
        # 1. Tính toán tính toàn vẹn SHA-256 trước khi di chuyển
        file_hash = sha256_file(src)
        file_size = src.stat().st_size
        qid = uuid.uuid4().hex[:8]

        # 2. Tạo tên tệp cách ly an toàn chống trùng lặp (Timestamp_UUID_Filename)
        dest = q_path / f"{int(time.time())}_{qid}_{src.name}"
        shutil.move(str(src), str(dest))

        # 3. Ghi tệp metadata độc lập (.json)
        meta_data = {
            "quarantine_id": qid,
            "original": str(src.resolve()),
            "original_name": src.name,
            "size_bytes": file_size,
            "sha256": file_hash,
            "time": time.time(),
            "reason": reason,
            "alert_id": alert_id,
        }
        dest.with_suffix(dest.suffix + ".json").write_text(
            json.dumps(meta_data, ensure_ascii=False, indent=2),
            encoding="utf-8"
        )
        log.info("Đã cách ly an toàn tệp %s -> %s (SHA-256: %s)", src.name, dest.name, file_hash[:16])
        return True, f"Đã cách ly an toàn vào {dest.name} (SHA-256: {file_hash[:8]}...)"
    except Exception as e:
        log.exception("Lỗi khi cách ly tệp: %s", path)
        return False, f"Lỗi cách ly tệp: {e}"


def restore_file(quarantined_path: str) -> str:
    """Đưa tệp về vị trí gốc kèm kiểm tra toàn vẹn mã băm SHA-256.
    Không ghi đè nếu ở đích đã có tệp khác (ném FileExistsError).
    """
    q = Path(quarantined_path)
    meta_path = q.with_suffix(q.suffix + ".json")
    if not meta_path.exists():
        raise FileNotFoundError(f"Không tìm thấy metadata của tệp cách ly: {meta_path}")

    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    dest = Path(meta["original"])

    if dest.exists():
        raise FileExistsError(f"Đã có tệp tồn tại tại vị trí gốc: {dest}")

    # Kiểm tra tính toàn vẹn SHA-256 của tệp trong vùng cách ly
    expected_hash = meta.get("sha256")
    if expected_hash and q.is_file():
        current_hash = sha256_file(q)
        if current_hash != expected_hash:
            raise ValueError(
                f"Cảnh báo toàn vẹn: Tệp cách ly đã bị thay đổi (Băm hiện tại: {current_hash[:8]} != Gốc: {expected_hash[:8]})"
            )

    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(q), str(dest))
    meta_path.unlink(missing_ok=True)
    log.info("Đã khôi phục toàn vẹn tệp %s -> %s", q.name, dest)
    return str(dest)


def list_quarantine(qdir):
    """Danh sách tệp đang bị cách ly với đầy đủ thông tin: [{file, original, time, size, sha256, quarantine_id}]."""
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
        out.append({
            "file": str(f),
            "original": meta.get("original", ""),
            "original_name": meta.get("original_name", f.name),
            "time": meta.get("time", 0),
            "size": meta.get("size_bytes", f.stat().st_size if f.exists() else 0),
            "sha256": meta.get("sha256", ""),
            "quarantine_id": meta.get("quarantine_id", ""),
            "reason": meta.get("reason", ""),
        })
    return sorted(out, key=lambda x: x["time"], reverse=True)


def block_process(pid):
    """Kết thúc tiến trình đáng ngờ sau khi được người dùng phê duyệt."""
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
    """Thực thi các hành động đã được phê duyệt trong DB."""
    for a in db.actions_by_status("approved"):
        try:
            if a["action"] == "quarantine":
                ok, msg = quarantine_file(a["target"], cfg["quarantine_dir"])
            elif a["action"] == "block_process":
                ok, msg = block_process(a["target"])
            else:
                ok, msg = False, "Hành động không được hỗ trợ"
            db.set_action_status(a["id"], "executed" if ok else "failed", msg)
        except Exception as e:
            db.set_action_status(a["id"], "failed", str(e))
