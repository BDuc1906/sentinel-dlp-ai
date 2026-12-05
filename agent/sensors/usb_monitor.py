"""Phát hiện cắm/rút ổ đĩa di động (USB) tương thích đa nền tảng và Windows Win32 API."""
import sys
import time
from typing import Any, Dict

import psutil


def _is_removable_win32(mountpoint):
    """Sử dụng Win32 GetDriveTypeW (DRIVE_REMOVABLE = 2) cho Windows."""
    if sys.platform != "win32":
        return False
    try:
        import ctypes
        p = mountpoint.rstrip("/\\") + "\\"
        drive_type = ctypes.windll.kernel32.GetDriveTypeW(p)
        return drive_type == 2  # DRIVE_REMOVABLE
    except Exception:
        return False


def _mounts():
    res = set()
    for part in psutil.disk_partitions(all=False):
        opts = (part.opts or "").lower()
        mp = part.mountpoint
        if "cdrom" in opts:
            continue
        if "removable" in opts or _is_removable_win32(mp) or mp.startswith(("/media/", "/run/media/", "/Volumes/")):
            res.add(mp)
    return res


class USBMonitor:
    def __init__(self):
        self.known = _mounts()
        self.last_poll_ts = time.time()
        self.last_error = ""

    def initial(self):
        return set(self.known)

    def poll(self):
        """Trả về (mới_cắm, mới_rút)."""
        try:
            cur = _mounts()
            new, gone = cur - self.known, self.known - cur
            self.known = cur
            self.last_poll_ts = time.time()
            self.last_error = ""
            return new, gone
        except Exception as exc:
            self.last_poll_ts = time.time()
            self.last_error = str(exc)
            raise

    def get_health(self) -> Dict[str, Any]:
        return {
            "running": not bool(self.last_error),
            "removable_drives": sorted(self.known),
            "last_poll_ts": self.last_poll_ts,
            "last_error": self.last_error,
        }
