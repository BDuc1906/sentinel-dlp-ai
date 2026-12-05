"""Theo dõi hệ thống tệp bằng watchdog. Thư mục gắn tag 'usb' phát sinh sự kiện usb_write."""
import os
import time
from typing import Any, Dict

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer


class _Handler(FileSystemEventHandler):
    def __init__(self, emit, tag):
        self.emit, self.tag = emit, tag

    def _send(self, kind, path, dest=None):
        if self.tag == "usb":
            if kind in ("file_created", "file_modified"):
                self.emit({"kind": "usb_write", "path": path})
            elif kind == "file_moved":
                self.emit({"kind": "usb_write", "path": dest})
            return
        ev = {"kind": kind, "path": path}
        if dest:
            ev["dest_path"] = dest
        self.emit(ev)

    def on_created(self, e):
        if not e.is_directory:
            self._send("file_created", e.src_path)

    def on_modified(self, e):
        if not e.is_directory:
            self._send("file_modified", e.src_path)

    def on_moved(self, e):
        if not e.is_directory:
            self._send("file_moved", e.src_path, e.dest_path)

    def on_deleted(self, e):
        if not e.is_directory:
            self._send("file_deleted", e.src_path)


class FileWatcher:
    def __init__(self, emit):
        self.emit = emit
        self.observer = Observer()
        self.watches = {}
        self.dir_status: Dict[str, Dict[str, Any]] = {}
        self.last_error: str = ""
        self._started = False

    def add(self, path, tag="fs"):
        if path in self.watches:
            return True
        if not os.path.isdir(path):
            msg = "Thư mục không tồn tại hoặc không thể truy cập"
            self.last_error = f"{path}: {msg}"
            self.dir_status[path] = {"tag": tag, "ok": False, "error": msg}
            return False
        try:
            self.watches[path] = self.observer.schedule(_Handler(self.emit, tag), path, recursive=True)
            self.dir_status[path] = {"tag": tag, "ok": True, "error": ""}
            return True
        except Exception as exc:
            self.last_error = f"{path}: {exc}"
            self.dir_status[path] = {"tag": tag, "ok": False, "error": str(exc)}
            return False

    def remove(self, path):
        w = self.watches.pop(path, None)
        self.dir_status.pop(path, None)
        if w is not None:
            try:
                self.observer.unschedule(w)
            except Exception:
                pass

    def start(self):
        self.observer.start()
        self._started = True

    def stop(self):
        self._started = False
        try:
            self.observer.stop()
            self.observer.join(timeout=3)
        except Exception as exc:
            self.last_error = str(exc)

    def get_health(self) -> Dict[str, Any]:
        """Trả về trạng thái thực tế của Watchdog Observer và từng thư mục giám sát."""
        watched_ok = [p for p, info in self.dir_status.items() if info.get("ok")]
        watched_failed = [
            {"path": p, "error": info.get("error", "")}
            for p, info in self.dir_status.items()
            if not info.get("ok")
        ]
        return {
            "running": bool(self._started and self.observer.is_alive()),
            "watched_dirs_ok": watched_ok,
            "watched_dirs_failed": watched_failed,
            "last_error": self.last_error,
            "checked_at": time.time(),
        }
