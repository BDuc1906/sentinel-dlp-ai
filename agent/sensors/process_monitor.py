"""Quan sát tiến trình: tệp đang mở trong thư mục được bảo vệ và kết nối mạng ra ngoài.

Giới hạn kỹ thuật: sử dụng psutil.open_files() theo chu kỳ polling nên không đảm bảo thu được
mọi truy cập tệp của tiến trình tồn tại rất ngắn; các tiến trình đặc quyền hệ thống có thể trả AccessDenied.
"""
import ipaddress
import os
import time
from typing import Any, Dict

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
        self.watch = tuple(os.path.normcase(d.rstrip("\\/") + os.sep) for d in cfg.get("watch_dirs", []))
        self.trusted = {n.lower() for n in cfg.get("trusted_processes", [])}
        self.monitored_apps = {n.lower() for n in cfg.get("monitored_apps", [])}
        self.seen = {}   # pid -> set(file đã báo)
        self._seen_net = {}  # pid -> tuple(remote ips đã báo gần nhất)
        self.last_poll_ts = 0.0
        self.access_denied_count = 0
        self.trusted_telemetry_count = 0
        self.monitored_apps_events = 0
        self.last_error = ""

    def poll(self):
        me, alive = os.getpid(), set()
        denied_this_round = 0
        self.last_poll_ts = time.time()
        try:
            for p in psutil.process_iter(["pid", "name"]):
                pid, name = p.info["pid"], (p.info["name"] or "")
                alive.add(pid)
                if pid == me:
                    continue
                name_low = name.lower()
                is_trusted = name_low in self.trusted
                is_monitored_app = name_low in self.monitored_apps
                try:
                    files = [f.path for f in p.open_files()
                             if os.path.normcase(f.path).startswith(self.watch)
                             and os.path.splitext(f.path)[1].lower() in SCAN_EXT]
                except psutil.AccessDenied:
                    denied_this_round += 1
                    files = []
                except (psutil.NoSuchProcess, OSError):
                    continue

                seen = self.seen.get(pid, set())
                new = [f for f in files if f not in seen]

                # Trusted process: chỉ kiểm tra kết nối mạng nếu đang giữ/đã từng chạm tệp trong vùng bảo vệ
                # hoặc thuộc nhóm monitored_apps, tránh quét socket toàn bộ tiến trình OS vô hại.
                if is_trusted and not is_monitored_app:
                    if not files and pid not in self.seen:
                        continue
                    remote = self._remote(p)
                    if new and remote:
                        self.seen.setdefault(pid, set()).update(new)
                        self._seen_net[pid] = tuple(remote)
                        self.trusted_telemetry_count += 1
                        self.emit({
                            "kind": "trusted_telemetry",
                            "process": {"name": name, "pid": pid},
                            "files": new[:50],
                            "count": len(new),
                            "remote": remote[:5],
                            "trusted": True,
                        })
                    elif remote and tuple(remote) != self._seen_net.get(pid):
                        self._seen_net[pid] = tuple(remote)
                        self.trusted_telemetry_count += 1
                        self.emit({
                            "kind": "trusted_telemetry",
                            "process": {"name": name, "pid": pid},
                            "files": files[:50],
                            "count": len(files),
                            "remote": remote[:5],
                            "trusted": True,
                        })
                    continue

                # Tiến trình thông thường & monitored_apps: KHÔNG được bỏ qua nếu không mở file trong watch_dirs
                # nhưng vẫn có kết nối mạng ngoài (ví dụ tiến trình đọc tệp xong đóng handle rồi mới gửi mạng).
                remote = self._remote(p)
                if not files and not remote:
                    continue

                remote_key = tuple(remote)
                net_changed = bool(remote) and (remote_key != self._seen_net.get(pid) or bool(new))

                if is_monitored_app:
                    if new or net_changed:
                        if new:
                            self.seen.setdefault(pid, set()).update(new)
                        if remote:
                            self._seen_net[pid] = remote_key
                        self.monitored_apps_events += 1
                        self.emit({
                            "kind": "app_telemetry",
                            "process": {"name": name, "pid": pid},
                            "files": (new or files)[:100],
                            "count": len(new or files),
                            "remote": remote[:5],
                            "monitored_app": True,
                        })
                    continue

                if new:
                    self.seen.setdefault(pid, set()).update(new)
                    self.emit({"kind": "process_access", "process": {"name": name, "pid": pid},
                               "files": new[:200], "count": len(new)})
                if remote and (files or net_changed):
                    self._seen_net[pid] = remote_key
                    self.emit({"kind": "process_net", "process": {"name": name, "pid": pid},
                               "files": files[:200], "remote": remote})

            for pid in list(self.seen):
                if pid not in alive:
                    del self.seen[pid]
            for pid in list(self._seen_net):
                if pid not in alive:
                    del self._seen_net[pid]
            self.access_denied_count = denied_this_round
            self.last_error = ""
        except Exception as exc:
            self.last_error = str(exc)
            raise

    def get_health(self) -> Dict[str, Any]:
        return {
            "running": self.last_poll_ts > 0 and not self.last_error,
            "last_poll_ts": self.last_poll_ts,
            "access_denied_count": self.access_denied_count,
            "trusted_telemetry_count": self.trusted_telemetry_count,
            "monitored_apps_events": self.monitored_apps_events,
            "last_error": self.last_error,
            "limitation": "Polling psutil.open_files(): có thể bỏ sót tiến trình tồn tại rất ngắn.",
        }

    @staticmethod
    def _remote(p):
        try:
            fn = getattr(p, "net_connections", None) or p.connections
            return sorted({c.raddr.ip for c in fn(kind="inet")
                           if c.raddr and c.status == "ESTABLISHED" and _external(c.raddr.ip)})
        except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
            return []
