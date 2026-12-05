"""agent.correlator: Bộ tương quan chuỗi sự kiện đa nguồn (Sequence Correlation Engine).

Liên kết chuỗi hành vi giữa tệp tin, tiến trình, thiết bị USB và kết nối mạng trong cửa sổ trượt,
tạo bằng chứng chuỗi (Zero Raw PII) để Tầng 3 Hybrid Risk Engine đánh giá rủi ro chính xác.
"""
from collections import deque
import os
from typing import Any, Dict, List


def _norm(p: str) -> str:
    return os.path.normcase(os.path.normpath(p)) if p else ""


def _dir_scope(p: str) -> str:
    return _norm(os.path.dirname(p)) if p else ""


def _same_actor(ev_a: Dict[str, Any], ev_b: Dict[str, Any]) -> bool:
    """Xác định 2 sự kiện có cùng tiến trình hay không. Từ chối tuyệt đối nếu 2 tiến trình khác nhau."""
    pid_a, pid_b = ev_a.get("pid"), ev_b.get("pid")
    pname_a = (ev_a.get("process") or "").strip().lower()
    pname_b = (ev_b.get("process") or "").strip().lower()

    if pid_a and pid_b:
        return int(pid_a) == int(pid_b)
    if pname_a and pname_b:
        return pname_a == pname_b
    return False


def _same_actor_or_path_overlap(cur_summary: Dict[str, Any], cur_files: List[str], hist_item: Dict[str, Any]) -> bool:
    """Cho phép ghép chuỗi nếu cùng tiến trình HOẶC bên history là FS event không có tên process nhưng trùng tệp."""
    pid_cur, pname_cur = cur_summary.get("pid"), (cur_summary.get("process") or "").strip().lower()
    pid_hist, pname_hist = hist_item.get("pid"), (hist_item.get("process") or "").strip().lower()

    if (pid_cur or pname_cur) and (pid_hist or pname_hist):
        return _same_actor(cur_summary, hist_item)

    # Nếu sự kiện tệp trước đó xuất phát từ Watchdog (process=None), chỉ ghép khi trùng đường dẫn hoặc tên tệp
    hist_path = _norm(hist_item.get("path") or "")
    if not hist_path:
        return False
    norm_cur_files = {_norm(f) for f in cur_files if f}
    if cur_summary.get("path"):
        norm_cur_files.add(_norm(cur_summary["path"]))
    return hist_path in norm_cur_files


def _summary(ev: Dict[str, Any]) -> Dict[str, Any]:
    proc = ev.get("process") or {}
    return {
        "ts": round(float(ev.get("ts", 0)), 2),
        "kind": ev.get("kind"),
        "path": ev.get("dest_path") or ev.get("path"),
        "process": proc.get("name") if isinstance(proc, dict) else (str(proc) if proc else None),
        "pid": proc.get("pid") if isinstance(proc, dict) else None,
        "sensitivity": int(ev.get("sensitivity", 0) or 0),
        "entropy": float(ev.get("entropy", 0.0) or 0.0),
    }


class SequenceCorrelator:
    """Theo dõi và tương quan chuỗi sự kiện trong cửa sổ 300 giây."""

    def __init__(self, window_sec: int = 300):
        self.window_sec = window_sec
        self.history: deque[Dict[str, Any]] = deque()
        self.usb_attached_at: float = 0.0
        self._max_seen_ts: float = 0.0

    def _expire(self, ts: float) -> None:
        ref_ts = max(ts, self._max_seen_ts)
        while self.history and (ref_ts - self.history[0]["ts"]) > self.window_sec:
            self.history.popleft()
        if self.usb_attached_at and (ref_ts - self.usb_attached_at) > self.window_sec:
            self.usb_attached_at = 0.0

    def observe(self, ev: Dict[str, Any]) -> Dict[str, Any]:
        """Ghi nhận sự kiện mới và trả về kết quả tương quan chuỗi."""
        try:
            ts = float(ev.get("ts", 0) or 0)
        except (TypeError, ValueError):
            ts = 0.0
        if ts > self._max_seen_ts:
            self._max_seen_ts = ts

        kind = ev.get("kind", "")
        if kind in ("usb_removed", "usb_unplugged", "usb_ejected"):
            self.usb_attached_at = 0.0
            self._expire(ts)
            return {"chains_detected": [], "chain_bonus": 0, "chain_reasons": [], "evidence_events": []}

        path = ev.get("dest_path") or ev.get("path") or ""
        sens = int(ev.get("sensitivity", 0) or 0)
        ent = float(ev.get("entropy", 0.0) or 0.0)
        proc = ev.get("process") or {}
        pid = proc.get("pid") if isinstance(proc, dict) else None
        pname = (proc.get("name") or "").lower() if isinstance(proc, dict) else ""
        cur_summary = _summary(ev)
        cur_files = list(ev.get("files") or [])

        self._expire(ts)
        if kind == "usb_inserted":
            self.usb_attached_at = ts

        chains: List[str] = []
        reasons: List[str] = []
        evidence: List[Dict[str, Any]] = []
        bonus = 0

        # Lọc các sự kiện trước đó trong cửa sổ
        prior_sens = [
            h for h in self.history
            if h["sensitivity"] >= 20 and h["kind"] in ("file_created", "file_modified", "file_moved", "process_access")
        ]

        # Chuỗi C01: Truy cập/tạo tệp nhạy cảm -> Xuất ra USB (tránh ghép 2 tiến trình khác nhau khi cả 2 biết process)
        if kind == "usb_write":
            compatible_prior = [
                h for h in prior_sens
                if (not (cur_summary.get("process") or cur_summary.get("pid"))
                    or not (h.get("process") or h.get("pid"))
                    or _same_actor(cur_summary, h))
            ]
            distinct_prior_paths = {_norm(h["path"]) for h in compatible_prior if h["path"]}
            recent_usb_writes = [h for h in self.history if h["kind"] == "usb_write" and (ts - h["ts"]) <= 120]
            if (sens >= 20 or len(recent_usb_writes) >= 4) and distinct_prior_paths:
                chains.append("C01_SENSITIVE_STAGING_TO_USB")
                bonus += 15
                reasons.append(
                    f"Chuỗi hành vi: sau khi chạm {len(distinct_prior_paths)} tệp nhạy cảm, hệ thống ghi dữ liệu ra USB"
                )
                evidence.extend(compatible_prior[-3:])
            elif self.usb_attached_at and (ts - self.usb_attached_at) <= 120 and len(recent_usb_writes) >= 3 and sens >= 10:
                chains.append("C01_USB_INSERT_BURST_EXFIL")
                bonus += 12
                reasons.append(
                    f"Chuỗi hành vi: cắm USB và ghi liên tiếp {len(recent_usb_writes) + 1} tệp có dữ liệu cá nhân"
                )
                evidence.extend(recent_usb_writes[-3:])

        # Chuỗi C02: Tiến trình đọc tệp nhạy cảm/nhiều tệp -> mở kết nối mạng ngoài
        # CHỈ ghép cùng PID/tên tiến trình hoặc trùng đường dẫn tệp Watchdog; KHÔNG ghép 2 tiến trình khác nhau.
        if kind in ("process_net", "app_telemetry") and ev.get("remote"):
            same_proc_reads = [
                h for h in self.history
                if h["kind"] in ("process_access", "app_telemetry", "file_created", "file_modified", "file_moved")
                and _same_actor(cur_summary, h)
                and (h["kind"] in ("process_access", "app_telemetry") or h["sensitivity"] >= 20)
            ]
            path_overlap_reads = [
                h for h in prior_sens
                if not (h.get("process") or h.get("pid"))
                and _same_actor_or_path_overlap(cur_summary, cur_files, h)
            ]
            matched_reads = same_proc_reads or path_overlap_reads
            if matched_reads:
                chains.append("C02_PROCESS_FILE_TO_NETWORK")
                bonus += 15
                reasons.append(
                    f"Chuỗi hành vi: tiến trình '{proc.get('name', 'unknown')}' kết nối mạng ngoài ({', '.join(ev.get('remote', [])[:2])}) sau khi truy cập tệp trong vùng bảo vệ"
                )
                evidence.extend(matched_reads[-3:])

        # Chuỗi C03: Ransomware đa giai đoạn (cùng actor hoặc cùng thư mục đối với sự kiện Watchdog)
        cur_dir = _dir_scope(path)
        recent_renames_del = [
            h for h in self.history
            if h["kind"] in ("file_moved", "file_deleted")
            and (ts - h["ts"]) <= 60
            and (
                _same_actor(cur_summary, h)
                or (
                    not (cur_summary.get("process") and h.get("process"))
                    and (not cur_dir or _dir_scope(h.get("path") or "") == cur_dir)
                )
            )
        ]
        recent_high_ent = [
            h for h in self.history
            if h["entropy"] >= 7.2
            and (ts - h["ts"]) <= 60
            and (
                _same_actor(cur_summary, h)
                or (
                    not (cur_summary.get("process") and h.get("process"))
                    and (not cur_dir or _dir_scope(h.get("path") or "") == cur_dir)
                )
            )
        ]
        if (ent >= 7.2 and len(recent_renames_del) >= 3) or (
            kind in ("file_moved", "file_deleted") and len(recent_high_ent) >= 2 and len(recent_renames_del) >= 3
        ):
            chains.append("C03_RANSOMWARE_ENCRYPT_RENAME")
            bonus += 20
            reasons.append(
                f"Chuỗi nghi Ransomware: kết hợp tệp entropy cao và {len(recent_renames_del)} thao tác đổi tên/xóa trong 60s"
            )
            evidence.extend((recent_high_ent + recent_renames_del)[-4:])

        # Chuỗi C04: Truy cập/nén nhiều tệp nhạy cảm ngoài giờ hoặc dưới ngưỡng luật đơn lẻ
        recent_file_ops = [
            h for h in self.history
            if (ts - h["ts"]) <= 120 and h["kind"] in ("file_created", "file_modified", "file_moved", "usb_write")
        ]
        sens_recent = [h for h in recent_file_ops if h["sensitivity"] >= 20]
        if kind in ("file_created", "file_modified", "file_moved") and path.lower().endswith((".zip", ".rar", ".7z", ".tar", ".gz")):
            matching_staging = [
                h for h in prior_sens
                if (not (cur_summary.get("process") or cur_summary.get("pid"))
                    or not (h.get("process") or h.get("pid"))
                    or _same_actor(cur_summary, h))
            ]
            if len(matching_staging) >= 2:
                chains.append("C04_SENSITIVE_STAGING_ARCHIVE")
                bonus += 12
                reasons.append(
                    f"Chuỗi đóng gói dữ liệu: tạo tệp nén sau chuỗi truy cập {len(matching_staging)} tệp nhạy cảm"
                )
                evidence.extend(matching_staging[-3:])
        elif sens >= 20 and len(sens_recent) >= 4 and kind in ("file_created", "file_modified", "usb_write"):
            chains.append("C04_LOW_AND_SLOW_SENSITIVE_BURST")
            bonus += 10
            reasons.append(
                f"Chuỗi thu gom dữ liệu nhạy cảm: {len(sens_recent) + (1 if sens >= 20 else 0)} tệp nhạy cảm trong 120s"
            )
            evidence.extend(sens_recent[-3:])

        if not self.history or cur_summary["ts"] >= self.history[-1]["ts"]:
            self.history.append(cur_summary)
        else:
            items = list(self.history)
            items.append(cur_summary)
            items.sort(key=lambda x: x["ts"])
            self.history = deque(items)

        # Khử trùng lặp evidence theo (ts, kind, path)
        dedup_ev = []
        seen_keys = set()
        for item in evidence + ([cur_summary] if chains else []):
            k = (item.get("ts"), item.get("kind"), item.get("path"))
            if k not in seen_keys:
                seen_keys.add(k)
                dedup_ev.append(item)

        return {
            "chains_detected": chains,
            "chain_bonus": min(25, bonus),
            "chain_reasons": reasons,
            "evidence_events": dedup_ev[:8],
        }
