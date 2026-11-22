"""Vòng lặp Agent: Quan sát (cảm biến) -> Suy luận (luật + LLM) -> Hành động (thông báo/đề xuất)."""
import logging
import os
import queue
import threading
import time
from pathlib import Path

from . import actions
from .db import Database
from .llm import LLMAnalyzer
from .pipeline import enrich
from .risk_engine import RiskEngine, severity

log = logging.getLogger("dlp.agent")
IGNORE_SUFFIX = (".crdownload", ".part", ".swp", ".partial")


def template_explanation(a):
    pii = ", ".join(f"{k}×{v}" for k, v in (a.get("pii") or {}).items()) or "không có"
    return (f"{a['title']}. Luật {a['rule']}, điểm rủi ro {a['score']}/100. "
            f"Dữ liệu cá nhân phát hiện: {pii}.")


class Agent:
    def __init__(self, cfg, use_llm=True):
        self.cfg = cfg
        self.th = cfg["thresholds"]
        self.db = Database(cfg["db_path"])
        self.engine = RiskEngine(cfg)
        self.llm = LLMAnalyzer(cfg) if (use_llm and cfg["ollama"]["enabled"]) else None
        self.q = queue.Queue(maxsize=20000)
        self._llm_queue = queue.Queue(maxsize=200)
        self.last_seen = {}
        # Bỏ qua dữ liệu của chính agent: thư mục cách ly + tệp DB/log (kể cả -wal, .1...).
        # Không bỏ cả thư mục data/ vì có thể người dùng đặt vùng theo dõi trong đó.
        self.own_dirs = tuple(os.path.normcase(str(Path(p))) for p in
                              (cfg["quarantine_dir"], cfg["db_path"], cfg["log_file"]))
        self.running = False
        self._stop_event = threading.Event()
        self.dropped_events = 0

    # ---------- điều khiển vòng đời ----------
    def stop(self):
        """Dừng agent an toàn (thread-safe, idempotent)."""
        log.info("Nhận tín hiệu dừng Agent...")
        self.running = False
        self._stop_event.set()

    # ---------- nhận sự kiện ----------
    def emit(self, ev):
        ev.setdefault("ts", time.time())
        try:
            self.q.put_nowait(ev)
        except queue.Full:
            self.dropped_events += 1
            if self.dropped_events % 100 == 1:
                log.warning("Hàng đợi sự kiện đầy! Đã bỏ qua %d sự kiện mới", self.dropped_events)

    def _skip(self, ev):
        p = ev.get("dest_path") or ev.get("path")
        if not p:
            return False
        name = os.path.basename(p)
        if name.startswith(("~$", ".")) or name.lower().endswith(IGNORE_SUFFIX):
            return True
        return os.path.normcase(p).startswith(self.own_dirs)

    def _debounced(self, ev):
        if ev["kind"] not in ("file_created", "file_modified", "usb_write"):
            return False
        key = (ev["kind"], ev.get("path"))
        if ev["ts"] - self.last_seen.get(key, 0) < 2.0:
            return True
        self.last_seen[key] = ev["ts"]
        if len(self.last_seen) > 5000:
            self.last_seen.clear()
        return False

    # ---------- xử lý ----------
    def handle(self, ev):
        if self._skip(ev) or self._debounced(ev):
            return
        wait = ev["ts"] + self.cfg["settle_sec"] - time.time()
        if wait > 0 and ev["kind"].startswith(("file_", "usb_")):
            time.sleep(wait)             # chờ tệp ghi xong rồi mới quét
        ev = enrich(ev, self.cfg)
        self.db.add_event(ev)
        for a in self.engine.evaluate(ev):
            self.handle_alert(a)

    def handle_alert(self, a):
        if a["score"] < self.th["alert_min"]:
            return
        explanation = template_explanation(a)
        act = a.get("suggested_action", "notify")
        if act == "quarantine" and not a.get("path"):
            act = "ask_user"
        if act == "block_process" and not a.get("pid"):
            act = "ask_user"
        a["suggested_action"] = act
        sev = severity(a["score"], self.th)
        alert_id = self.db.add_alert(a, sev, explanation, 0)
        if act == "quarantine":
            self.db.add_action(alert_id, "quarantine", a["path"])
        elif act == "block_process":
            self.db.add_action(alert_id, "block_process", a["pid"])
        log.warning("[%s] #%s %s (%s)", sev.upper(), alert_id, a["title"], a["score"])
        if sev == "high":
            actions.notify("DLP Agent: rủi ro cao", a["title"], self.cfg["notify_desktop"])

        # Đẩy sang luồng xử lý LLM bất đồng bộ (Zero event loop blocking)
        if self.llm and a["score"] >= self.th["llm_min_score"]:
            try:
                self._llm_queue.put_nowait((alert_id, dict(a), explanation))
            except queue.Full:
                log.warning("Hàng đợi suy luận LLM đầy, bỏ qua làm giàu AI cho alert #%s", alert_id)

    def _llm_worker_loop(self):
        """Worker ngầm xử lý phân tích LLM độc lập mà không chặn vòng lặp chính của Agent."""
        while self.running and not self._stop_event.is_set():
            try:
                item = self._llm_queue.get(timeout=1.0)
            except queue.Empty:
                continue

            alert_id, a, orig_explanation = item
            try:
                res = self.llm.analyze(a)
                if not res:
                    continue
                # NGUYÊN TẮC BẢO MẬT: LLM chỉ tinh chỉnh ngữ cảnh, không được phép xóa bỏ
                # hay hạ điểm một cảnh báo mà Rule Engine đã xác định xuống dưới ngưỡng (alert_min).
                new_score = max(self.th["alert_min"], min(100, a["score"] + res.get("risk_adjust", 0)))
                new_sev = severity(new_score, self.th)
                new_explanation = res.get("explanation") or orig_explanation
                new_act = res.get("recommended_action") or a.get("suggested_action", "notify")

                self.db.update_alert_llm(alert_id, new_score, new_sev, new_explanation, new_act)
                log.info("LLM [Enrichment #%s] hoàn tất: Score=%d, Action=%s", alert_id, new_score, new_act)

                if new_act in ("quarantine", "block_process"):
                    target = a.get("path") if new_act == "quarantine" else a.get("pid")
                    if target:
                        self.db.add_action(alert_id, new_act, str(target))
            except Exception:  # noqa: BLE001
                log.exception("Lỗi khi worker LLM phân tích alert #%s", alert_id)

    def _heartbeat(self):
        """Ghi nhịp tim ở luồng riêng để không bị vòng lặp chính làm trễ."""
        while self.running and not self._stop_event.is_set():
            try:
                self.db.set_status("heartbeat", time.time())
                self.db.set_status("state", "running")
                self.db.set_status("dropped_events", self.dropped_events)
            except Exception:  # noqa: BLE001
                log.exception("Lỗi ghi heartbeat")
            self._stop_event.wait(5)

    def _process_loop(self, pm):
        """Quét tiến trình ở luồng riêng."""
        while self.running and not self._stop_event.is_set():
            try:
                pm.poll()
            except Exception:  # noqa: BLE001
                log.exception("Lỗi quét tiến trình")
            self._stop_event.wait(self.cfg["process_poll_sec"])

    # ---------- vòng lặp chính ----------
    def run(self):
        from .sensors.file_watcher import FileWatcher
        from .sensors.process_monitor import ProcessMonitor
        from .sensors.usb_monitor import USBMonitor

        fw, usb, pm = FileWatcher(self.emit), USBMonitor(), ProcessMonitor(self.cfg, self.emit)
        fw.start()
        for d in self.cfg["watch_dirs"]:
            if os.path.isdir(d):
                fw.add(d, "fs")
                log.info("Theo dõi thư mục: %s", d)
            else:
                log.warning("Bỏ qua (không tồn tại): %s", d)
        for mp in usb.initial():
            fw.add(mp, "usb")
        self.running = True
        self._stop_event.clear()
        hb_thread = threading.Thread(target=self._heartbeat, daemon=True)
        pm_thread = threading.Thread(target=self._process_loop, args=(pm,), daemon=True)
        llm_thread = threading.Thread(target=self._llm_worker_loop, daemon=True)
        hb_thread.start()
        pm_thread.start()
        llm_thread.start()
        t_usb = t_act = 0.0
        log.info("Agent đang chạy. LLM: %s", "bật" if self.llm else "tắt")
        try:
            while self.running and not self._stop_event.is_set():
                try:
                    self.handle(self.q.get(timeout=1))
                except queue.Empty:
                    pass
                except Exception:  # noqa: BLE001
                    log.exception("Lỗi khi xử lý sự kiện")
                now = time.time()
                if now - t_usb >= self.cfg["usb_poll_sec"]:
                    t_usb = now
                    new, gone = usb.poll()
                    for mp in new:
                        fw.add(mp, "usb")
                        self.emit({"kind": "usb_inserted", "path": mp})
                        log.warning("Phát hiện USB: %s", mp)
                    for mp in gone:
                        fw.remove(mp)
                if now - t_act >= 2:
                    t_act = now
                    actions.run_approved(self.db, self.cfg)
        finally:
            self.running = False
            self._stop_event.set()
            try:
                self.db.set_status("state", "stopped")
            except Exception:  # noqa: BLE001
                pass
            fw.stop()
