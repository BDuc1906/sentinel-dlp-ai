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
    """Cách ly tệp tin an toàn kiểu giao dịch (Atomic Metadata + Rollback) kèm mã băm SHA-256."""
    src = Path(path)
    if not src.is_file():
        return False, "Tệp không còn tồn tại"

    q_path = Path(qdir)
    q_path.mkdir(parents=True, exist_ok=True)

    qid = uuid.uuid4().hex[:8]
    dest = q_path / f"{int(time.time())}_{qid}_{src.name}"
    meta_path = dest.with_suffix(dest.suffix + ".json")
    meta_tmp = dest.with_suffix(dest.suffix + ".json.tmp")
    moved_file = False

    try:
        # 1. Tính SHA-256 và chuẩn bị metadata trước khi chạm vào tệp gốc
        file_hash = sha256_file(src)
        file_size = src.stat().st_size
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
        meta_json = json.dumps(meta_data, ensure_ascii=False, indent=2)

        # 2. Ghi tệp tạm metadata trước (kiểm tra quyền ghi và dung lượng ổ đĩa Vault)
        meta_tmp.write_text(meta_json, encoding="utf-8")

        # 3. Di chuyển tệp gốc vào Vault, kiểm tra SHA-256 tại đích và xác nhận metadata atomically
        shutil.move(str(src), str(dest))
        moved_file = True
        dest_hash = sha256_file(dest)
        if dest_hash != file_hash:
            raise ValueError(
                f"Kiểm tra SHA-256 sau di chuyển thất bại ({dest_hash[:8]} != {file_hash[:8]})"
            )
        os.replace(str(meta_tmp), str(meta_path))

        log.info("Đã cách ly an toàn tệp %s -> %s (SHA-256: %s)", src.name, dest.name, file_hash[:16])
        return True, f"Đã cách ly an toàn vào {dest.name} (SHA-256: {file_hash[:8]}...)"
    except Exception as e:
        # Rollback nếu đã di chuyển tệp nhưng xác thực/ghi metadata thất bại
        if moved_file and dest.exists() and not src.exists():
            try:
                shutil.move(str(dest), str(src))
            except Exception:
                pass
        elif dest.exists() and src.exists():
            try:
                dest.unlink()
            except Exception:
                pass
        meta_tmp.unlink(missing_ok=True)
        log.exception("Lỗi khi cách ly tệp: %s", path)
        return False, f"Lỗi cách ly tệp: {e}"


def restore_file(quarantined_path: str) -> str:
    """Đưa tệp về vị trí gốc kèm kiểm tra toàn vẹn mã băm SHA-256 và rollback khi lỗi.
    Không ghi đè nếu ở đích đã có tệp khác (ném FileExistsError).
    """
    q = Path(quarantined_path)
    if not q.is_file():
        raise FileNotFoundError(f"Không tìm thấy tệp trong vùng cách ly: {q}")

    meta_path = q.with_suffix(q.suffix + ".json")
    if not meta_path.exists():
        raise FileNotFoundError(f"Không tìm thấy metadata của tệp cách ly: {meta_path}")

    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    orig_raw = meta.get("original")
    if not orig_raw:
        raise ValueError(f"Metadata bị thiếu đường dẫn gốc: {meta_path}")
    dest = Path(orig_raw)

    if dest.exists():
        raise FileExistsError(f"Đã có tệp tồn tại tại vị trí gốc: {dest}")

    # Kiểm tra tính toàn vẹn SHA-256 của tệp trong vùng cách ly trước khi khôi phục
    expected_hash = meta.get("sha256")
    if expected_hash:
        current_hash = sha256_file(q)
        if current_hash != expected_hash:
            raise ValueError(
                f"Cảnh báo toàn vẹn: Tệp cách ly đã bị thay đổi (Băm hiện tại: {current_hash[:8]} != Gốc: {expected_hash[:8]})"
            )

    moved_to_dest = False
    try:
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(q), str(dest))
        moved_to_dest = True

        if expected_hash:
            dest_hash = sha256_file(dest)
            if dest_hash != expected_hash:
                raise ValueError(
                    f"Cảnh báo toàn vẹn tại đích khôi phục ({dest_hash[:8]} != {expected_hash[:8]})"
                )

        meta_path.unlink(missing_ok=True)
        log.info("Đã khôi phục toàn vẹn tệp %s -> %s", q.name, dest)
        return str(dest)
    except Exception:
        if moved_to_dest and dest.exists() and not q.exists():
            try:
                shutil.move(str(dest), str(q))
            except Exception:
                pass
        elif moved_to_dest and dest.exists() and q.exists():
            try:
                dest.unlink()
            except Exception:
                pass
        raise


def list_quarantine(qdir):
    """Danh sách tệp trong vùng cách ly (bao gồm cả tệp mồ côi thiếu metadata nếu phát hiện)."""
    out = []
    d = Path(qdir)
    if not d.is_dir():
        return out

    known_payloads = set()
    for m in d.glob("*.json"):
        f = m.with_name(m.name[:-5])
        if not f.is_file():
            continue
        known_payloads.add(f.resolve())
        try:
            meta = json.loads(m.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            meta = {}
        out.append({
            "file": str(f),
            "original": meta.get("original", ""),
            "original_name": meta.get("original_name", f.name),
            "time": meta.get("time", 0),
            "size": meta.get("size_bytes", f.stat().st_size if f.exists() else 0),
            "sha256": meta.get("sha256", ""),
            "quarantine_id": meta.get("quarantine_id", ""),
            "reason": meta.get("reason", ""),
            "orphan": False if meta else True,
        })

    # Phát hiện các tệp mồ côi trong Vault không có sidecar metadata
    for item in d.iterdir():
        if not item.is_file():
            continue
        if item.name.endswith(".json") or item.name.endswith(".json.tmp"):
            continue
        if item.resolve() in known_payloads:
            continue
        try:
            fhash = sha256_file(item)
            st = item.stat()
            out.append({
                "file": str(item),
                "original": "(Không rõ - thiếu tệp metadata)",
                "original_name": item.name,
                "time": st.st_mtime,
                "size": st.st_size,
                "sha256": fhash,
                "quarantine_id": "ORPHAN",
                "reason": "Tệp mồ côi phát hiện trong Quarantine Vault",
                "orphan": True,
            })
        except OSError:
            continue

    return sorted(out, key=lambda x: x["time"], reverse=True)


def block_process(pid):
    """Kết thúc tiến trình đáng ngờ sau khi được người dùng phê duyệt."""
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return False, f"PID không hợp lệ: {pid}"
    if pid <= 0:
        return False, f"PID không hợp lệ: {pid}"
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


def recover_quarantine_vault(qdir) -> dict:
    """Dọn các tệp `.json.tmp` dở dang sau sự cố mất điện/crash và thống kê tệp mồ côi."""
    d = Path(qdir)
    cleaned_tmp = 0
    if d.is_dir():
        for tmp_f in d.glob("*.json.tmp"):
            try:
                tmp_f.unlink()
                cleaned_tmp += 1
            except OSError:
                pass
    orphans = [it for it in list_quarantine(qdir) if it.get("orphan")]
    if cleaned_tmp or orphans:
        log.warning(
            "Khôi phục Vault sau khởi động: đã dọn %d tệp tạm (.json.tmp), phát hiện %d tệp mồ côi.",
            cleaned_tmp,
            len(orphans),
        )
    return {"cleaned_tmp": cleaned_tmp, "orphan_count": len(orphans)}


def recover_interrupted_actions(db) -> int:
    """Chuyển các hành động bị treo ở trạng thái `executing` (do crash/mất điện) sang `failed`."""
    stuck = db.actions_by_status("executing")
    for a in stuck:
        msg = "Hành động bị gián đoạn do sự cố dừng đột ngột/mất điện trước khi hoàn tất"
        db.set_action_status(a["id"], "failed", msg)
        if hasattr(db, "add_audit_log"):
            db.add_audit_log(
                "system",
                f"recover:{a['action']}",
                target=a.get("target"),
                status="failed",
                detail={"action_id": a["id"], "alert_id": a.get("alert_id"), "msg": msg},
            )
    if stuck:
        log.warning("Đã khôi phục %d hành động bị gián đoạn từ phiên trước.", len(stuck))
    return len(stuck)


def run_approved(db, cfg):
    """Thực thi các hành động đã được phê duyệt trong DB kèm trạng thái executing & audit log."""
    for a in db.actions_by_status("approved"):
        db.set_action_status(a["id"], "executing")
        try:
            target = a.get("target")
            if not target or not str(target).strip():
                ok, msg = False, "Thiếu đối tượng thực thi hợp lệ"
            elif a["action"] == "quarantine":
                ok, msg = quarantine_file(
                    target,
                    cfg["quarantine_dir"],
                    reason=f"Approved action #{a['id']}",
                    alert_id=a.get("alert_id"),
                )
            elif a["action"] == "block_process":
                ok, msg = block_process(target)
            else:
                ok, msg = False, f"Hành động không được hỗ trợ: {a['action']}"

            db.set_action_status(a["id"], "executed" if ok else "failed", msg)
            if ok and a.get("alert_id"):
                db.set_alert_status(a["alert_id"], "handled")
            if hasattr(db, "add_audit_log"):
                db.add_audit_log(
                    "agent",
                    f"execute:{a['action']}",
                    target=target,
                    status="executed" if ok else "failed",
                    detail={"action_id": a["id"], "alert_id": a.get("alert_id"), "msg": msg},
                )
        except Exception as e:
            db.set_action_status(a["id"], "failed", str(e))
            if hasattr(db, "add_audit_log"):
                db.add_audit_log(
                    "agent",
                    f"execute:{a['action']}",
                    target=a.get("target"),
                    status="failed",
                    detail={"action_id": a["id"], "alert_id": a.get("alert_id"), "error": str(e)},
                )
