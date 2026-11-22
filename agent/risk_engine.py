"""Lớp phát hiện hành vi rủi ro: luật có trạng thái (cửa sổ thời gian) – lõi xác định,
dễ giải thích và đo lường. LLM chỉ điều chỉnh nhẹ điểm sau đó."""
import os
from collections import deque

from .file_extractor import ARCHIVE_EXT, SCAN_EXT
from .ueba import UEBAEngine

DISGUISE_EXT = {".tmp", ".dat", ".bin", ".bak", ".old", ".dll", ".sys", ".jpg", ".png", ".enc", ".locked"}


def severity(score, th):
    if score >= th["high"]:
        return "high"
    return "medium" if score >= th["alert_min"] else "info"


def _ext(p):
    if not p:
        return ""
    e = os.path.splitext(p)[1].lower()
    if not e and os.path.basename(p).startswith("."):
        return os.path.basename(p).lower()
    return e


def _norm(p):
    return os.path.normcase(os.path.normpath(p))


class RiskEngine:
    def __init__(self, cfg):
        self.th = cfg["thresholds"]
        self.trusted = set(cfg.get("trusted_processes", []))
        self.usb = deque()        # (ts, path, sens)
        self.moved = deque()      # (ts, new_ext)
        self.deleted = deque()    # ts
        self.access = deque()     # (ts, pid, file)
        self.recent_sensitive = {}  # path -> ts
        self.r04_paths = {}         # path -> ts đã báo R04 (để R01 không báo trùng)
        self.cool = {}
        self.ueba = UEBAEngine(cfg.get("ueba_model_path"))

    # ---------- tiện ích ----------
    def _expire(self, ts):
        for dq, win, key in ((self.usb, 60, 0), (self.moved, 30, 0), (self.deleted, 30, None),
                             (self.access, 30, 0)):
            while dq and ts - (dq[0] if key is None else dq[0][key]) > win:
                dq.popleft()
        for p in [p for p, t in self.recent_sensitive.items() if ts - t > 600]:
            del self.recent_sensitive[p]
        for p in [p for p, t in self.r04_paths.items() if ts - t > 600]:
            del self.r04_paths[p]

    def _ok(self, rule, key, ts):
        k = (rule, key)
        if ts - self.cool.get(k, -1e18) < self.th["cooldown_sec"]:
            return False
        self.cool[k] = ts
        return True

    def _alert(self, ev, rule, score, title, action, **kw):
        proc = ev.get("process") or {}
        return {"ts": ev.get("ts"), "rule": rule, "score": int(min(100, round(score))),
                "title": title, "path": ev.get("dest_path") or ev.get("path"),
                "process": proc.get("name"), "pid": proc.get("pid"),
                "pii": ev.get("pii", {}), "suggested_action": action,
                "details": kw.get("details", {})}

    # ---------- đánh giá ----------
    def evaluate(self, ev):
        ts, kind = ev.get("ts", 0), ev["kind"]
        sens = int(ev.get("sensitivity", 0))
        th, out = self.th, []
        self._expire(ts)
        path = ev.get("dest_path") or ev.get("path")

        if kind in ("file_created", "file_modified", "file_moved", "usb_write") \
                and sens >= th["sens_min"] and path:
            self.recent_sensitive[_norm(path)] = ts

        # Tệp nén chứa PII đã có R04 (nặng hơn) nên R01 không báo trùng cho cùng tệp.
        covered_by_r04 = bool(path) and _ext(path) in ARCHIVE_EXT and (
            kind == "file_created" or _norm(path) in self.r04_paths)
        if kind in ("file_created", "file_modified") and sens > 0 and not covered_by_r04:
            s = 10 + 0.35 * sens
            if s >= th["alert_min"] and self._ok("R01", path, ts):
                out.append(self._alert(ev, "R01_SENSITIVE_FILE", s,
                           "Tệp chứa nhiều dữ liệu cá nhân nhạy cảm", "notify"))

        entropy = float(ev.get("entropy", 0.0))
        if kind in ("file_created", "file_modified") and entropy >= 7.6 and _ext(path) not in ARCHIVE_EXT:
            if self._ok("R10", path, ts):
                out.append(self._alert(ev, "R10_HIGH_ENTROPY_ENCRYPTED", 75,
                           f"Tệp có độ hỗn loạn rất cao ({entropy}/8.0 - nghi ngờ mã hóa/Ransomware)",
                           "ask_user", details={"entropy": entropy}))

        # Đánh giá bất thường theo mô hình UEBA (Machine Learning)
        if kind in ("file_created", "file_modified", "file_moved", "usb_write"):
            ueba_score, is_anom, factors = self.ueba.evaluate_event(ev)
            has_risk_context = (sens > 0 or len(self.access) >= 5 or entropy >= 7.0 or kind == "usb_write")
            if is_anom and ueba_score >= th.get("ueba_min", 60) and has_risk_context and self._ok("R11", "ueba", ts):
                out.append(self._alert(ev, "R11_UEBA_ANOMALY", ueba_score,
                           f"Hành vi bất thường so với thói quen nền (UEBA Score: {ueba_score}/100)",
                           "ask_user", details={"anomaly_score": ueba_score, "factors": factors}))

        if kind == "file_created" and _ext(path) in ARCHIVE_EXT:
            n_recent = len(self.recent_sensitive)
            if sens > 0 or n_recent >= 3:
                s = 35 + 0.5 * sens + (10 if n_recent >= 3 else 0)
                if self._ok("R04", path, ts):
                    self.r04_paths[_norm(path)] = ts
                    out.append(self._alert(ev, "R04_ARCHIVE_SENSITIVE", s,
                               "Tạo tệp nén chứa/ngay sau khi truy cập dữ liệu nhạy cảm",
                               "quarantine", details={"recent_sensitive_files": n_recent}))

        if kind == "file_moved":
            src, dst = ev.get("path"), ev.get("dest_path")
            if _ext(src) in SCAN_EXT and _ext(dst) in DISGUISE_EXT and sens >= th["sens_min"]:
                s = 35 + 0.4 * sens
                if self._ok("R06", dst, ts):
                    out.append(self._alert(ev, "R06_EXTENSION_DISGUISE", s,
                               "Đổi đuôi tệp nhạy cảm sang loại khó nhận biết", "quarantine"))
            if _ext(src) in SCAN_EXT and _ext(dst) != _ext(src):
                self.moved.append((ts, _ext(dst)))
                same = sum(1 for _, e in self.moved if e == _ext(dst))
                if same >= th["ransom_files"] and self._ok("R07", _ext(dst), ts):
                    out.append(self._alert(ev, "R07_RANSOM_LIKE_RENAME", 80,
                               f"Hàng loạt tệp bị đổi sang đuôi '{_ext(dst)}' (nghi mã hóa/phá hoại)",
                               "ask_user", details={"count": same, "new_ext": _ext(dst)}))

        if kind == "file_deleted":
            self.deleted.append(ts)
            if len(self.deleted) >= th["mass_delete_files"] and self._ok("R08", "all", ts):
                out.append(self._alert(ev, "R08_MASS_DELETE", 55,
                           "Xóa hàng loạt tệp trong thời gian ngắn", "ask_user",
                           details={"count": len(self.deleted)}))

        if kind == "usb_write":
            self.usb.append((ts, path, sens))
            s = 25 + 0.5 * sens
            if s >= th["alert_min"] and self._ok("R02", path, ts):
                out.append(self._alert(ev, "R02_SENSITIVE_TO_USB", s,
                           "Ghi tệp chứa dữ liệu nhạy cảm ra thiết bị USB", "ask_user"))
            if len(self.usb) >= th["mass_usb_files"]:
                mx = max(x[2] for x in self.usb)
                s = 60 + min(15, len(self.usb) - th["mass_usb_files"]) + 0.2 * mx
                if self._ok("R03", "all", ts):
                    out.append(self._alert(ev, "R03_MASS_USB_COPY", s,
                               "Sao chép hàng loạt tệp ra USB", "ask_user",
                               details={"files": len(self.usb), "max_sensitivity": mx}))
            if _ext(path) in ARCHIVE_EXT and sens > 0 and self._ok("R04U", path, ts):
                self.r04_paths[_norm(path)] = ts
                out.append(self._alert(ev, "R04_ARCHIVE_SENSITIVE", 55 + 0.3 * sens,
                           "Ghi tệp nén chứa dữ liệu nhạy cảm ra USB", "quarantine"))

        proc = (ev.get("process") or {})
        pname = (proc.get("name") or "").lower()
        if kind == "process_access" and pname not in self.trusted:
            for f in ev.get("files", []):
                self.access.append((ts, proc.get("pid"), f))
            files = {f for _, pid, f in self.access if pid == proc.get("pid")}
            if len(files) >= th["mass_access_files"] and self._ok("R05", proc.get("pid"), ts):
                hit = any(_norm(f) in self.recent_sensitive for f in files)
                s = 45 + min(20, len(files) - th["mass_access_files"]) + (15 if hit else 0)
                out.append(self._alert(ev, "R05_MASS_FILE_ACCESS", s,
                           f"Tiến trình lạ '{proc.get('name')}' truy cập hàng loạt tệp",
                           "block_process", details={"files": len(files), "touches_sensitive": hit}))

        if kind == "process_net" and pname not in self.trusted:
            files = ev.get("files", [])
            hit = any(_norm(f) in self.recent_sensitive for f in files)
            if files and self._ok("R09", proc.get("pid"), ts):
                s = 55 + (20 if hit else 0) + (5 if len(files) >= th["mass_access_files"] else 0)
                out.append(self._alert(ev, "R09_NET_WITH_FILES", s,
                           f"Tiến trình '{proc.get('name')}' vừa mở tệp vừa kết nối mạng ngoài",
                           "block_process",
                           details={"remote": ev.get("remote", [])[:5], "touches_sensitive": hit}))
        return out
