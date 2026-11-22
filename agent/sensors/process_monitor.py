"""Quan sát tiến trình: tệp đang mở trong thư mục được bảo vệ và kết nối mạng ra ngoài."""
import ipaddress
import os

import psutil

from ..file_extractor import SCAN_EXT


def _external(ip):
    try:
        a = ipaddress.ip_address(ip)
        return not (a.is_private or a.is_loopback or a.is_link_local)
    except ValueError:
        return False


class ProcessMonitor:
    def __init__(self, cfg, emit):
        self.cfg, self.emit = cfg, emit
        self.watch = tuple(os.path.normcase(d.rstrip("\\/") + os.sep) for d in cfg["watch_dirs"])
        self.trusted = set(cfg["trusted_processes"])
        self.seen = {}   # pid -> set(file đã báo)

    def poll(self):
        me, alive = os.getpid(), set()
        for p in psutil.process_iter(["pid", "name"]):
            pid, name = p.info["pid"], (p.info["name"] or "")
            alive.add(pid)
            if pid == me or name.lower() in self.trusted:
                continue
            try:
                files = [f.path for f in p.open_files()
                         if os.path.normcase(f.path).startswith(self.watch)
                         and os.path.splitext(f.path)[1].lower() in SCAN_EXT]
            except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                continue
            if not files:
                continue
            seen = self.seen.setdefault(pid, set())
            new = [f for f in files if f not in seen]
            if new:
                seen.update(new)
                self.emit({"kind": "process_access", "process": {"name": name, "pid": pid},
                           "files": new[:200], "count": len(new)})
            remote = self._remote(p)
            if remote:
                self.emit({"kind": "process_net", "process": {"name": name, "pid": pid},
                           "files": files[:200], "remote": remote})
        for pid in list(self.seen):
            if pid not in alive:
                del self.seen[pid]

    @staticmethod
    def _remote(p):
        try:
            fn = getattr(p, "net_connections", None) or p.connections
            return sorted({c.raddr.ip for c in fn(kind="inet")
                           if c.raddr and c.status == "ESTABLISHED" and _external(c.raddr.ip)})
        except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
            return []
