"""Phát hiện cắm/rút ổ đĩa di động (USB)."""
import psutil


def _mounts():
    res = set()
    for part in psutil.disk_partitions(all=False):
        opts = (part.opts or "").lower()
        mp = part.mountpoint
        if "cdrom" in opts:
            continue
        if "removable" in opts or mp.startswith(("/media/", "/run/media/", "/Volumes/")):
            res.add(mp)
    return res


class USBMonitor:
    def __init__(self):
        self.known = _mounts()

    def initial(self):
        return set(self.known)

    def poll(self):
        """Trả về (mới_cắm, mới_rút)."""
        cur = _mounts()
        new, gone = cur - self.known, self.known - cur
        self.known = cur
        return new, gone
