"""Vòng lặp Agent: Quan sát (cảm biến) -> Suy luận (luật + LLM) -> Hành động (thông báo/đề xuất)."""
import json
import logging
import os
import queue
import threading
import time
from pathlib import Path

from shared.paths import is_subpath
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
        self.quarantine_dir = str(Path(cfg["quarantine_dir"]).resolve())
        self._db_norm = os.path.normcase(os.path.abspath(str(Path(cfg["db_path"]))))
        self._log_norm = os.path.normcase(os.path.abspath(str(Path(cfg["log_file"]))))
        self.exclude_dirs = [str(Path(d).resolve()) for d in cfg.get("exclude_dirs", []) if d]
        self._file_enrich_cache = {}
        self._file_cache_hits = 0
        self._file_cache_misses = 0
        self.running = False
        self._stop_event = threading.Event()
        self._busy_lock = threading.Lock()
        self.dropped_events = 0
        self.last_error = ""
        self._fw = None
        self._pm = None
        self._usb = None

    def _is_own_data_file(self, path: str) -> bool:
        norm = os.path.normcase(os.path.abspath(path))
        if norm in (
            self._db_norm,
            self._db_norm + "-wal",
            self._db_norm + "-shm",
            self._db_norm + "-journal",
            self._log_norm,
        ):
            return True
        # File log xoay vòng: agent.log.1, agent.log.2, ...
        if norm.startswith(self._log_norm + ".") and norm[len(self._log_norm) + 1:].isdigit():
            return True
        return False

    # ---------- điều khiển vòng đời ----------
    def stop(self):
        """Dừng agent an toàn (thread-safe, idempotent)."""
        log.info("Nhận tín hiệu dừng Agent...")
        self.running = False
        self._stop_event.set()

    # ---------- nhận sự kiện ----------
    def emit(self, ev):
        if not isinstance(ev, dict):
            return
        try:
            ev["ts"] = float(ev["ts"]) if ev.get("ts") is not None else time.time()
        except (TypeError, ValueError):
            ev["ts"] = time.time()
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
        if is_subpath(p, self.quarantine_dir) or self._is_own_data_file(p):
            return True
        return any(is_subpath(p, ex) for ex in self.exclude_dirs)

    def _debounced(self, ev):
        kind = ev.get("kind", "")
        if kind not in ("file_created", "file_modified", "usb_write", "process_net"):
            return False
        ts = float(ev.get("ts") or 0)
        if kind == "process_net":
            proc = ev.get("process") or {}
            key = (kind, proc.get("pid"), tuple(ev.get("remote") or ()), len(ev.get("files") or ()))
            win = 5.0
        else:
            key = (kind, ev.get("path"))
            win = 2.0
        prev_ts = self.last_seen.get(key)
        if prev_ts is not None and abs(ts - prev_ts) < win:
            return True
        self.last_seen[key] = ts
        if len(self.last_seen) > 5000:
            self.last_seen.clear()
        return False

    # ---------- xử lý ----------
    def _enrich_with_cache(self, ev):
        """Dùng bộ nhớ đệm (mtime_ns, size) tránh quét lại PII với tệp chưa thay đổi nội dung."""
        kind = ev.get("kind", "")
        path = ev.get("dest_path") or ev.get("path")
        if kind in ("file_created", "file_modified") and path and os.path.isfile(path):
            try:
                st = os.stat(path)
                sig = (st.st_mtime_ns, st.st_size)
                key = os.path.normcase(os.path.abspath(path))
                cached = self._file_enrich_cache.get(key)
                if cached and cached[0] == sig:
                    self._file_cache_hits += 1
                    merged = dict(ev)
                    merged.update(cached[1])
                    return merged
            except OSError:
                sig = None
                key = None
        else:
            sig = None
            key = None

        self._file_cache_misses += 1
        enriched = enrich(dict(ev), self.cfg)
        if sig is not None and key is not None:
            if len(self._file_enrich_cache) >= 2000:
                self._file_enrich_cache.clear()
            cached_fields = {
                k: enriched[k]
                for k in (
                    "entropy",
                    "pii",
                    "samples",
                    "sensitivity",
                    "sensitivity_level",
                    "extract_status",
                    "extract_error",
                )
                if k in enriched
            }
            self._file_enrich_cache[key] = (sig, cached_fields)
        return enriched

    def handle(self, ev):
        if self._skip(ev) or self._debounced(ev):
            return
        wait = ev["ts"] + self.cfg["settle_sec"] - time.time()
        if wait > 0 and ev["kind"].startswith(("file_", "usb_")):
            if self._stop_event.wait(wait):
                return
        ev = self._enrich_with_cache(ev)
        with self._busy_lock:
            ev_id = self.db.add_event(ev)
            for a in self.engine.evaluate(ev):
                self.handle_alert(a, event_id=ev_id)

    def handle_alert(self, a, event_id=None):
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
        alert_id = self.db.add_alert(a, sev, explanation, 0, event_id=event_id)
        if act == "quarantine":
            self.db.add_action_unique(alert_id, "quarantine", a["path"])
        elif act == "block_process":
            self.db.add_action_unique(alert_id, "block_process", a["pid"])
        log.warning("[%s] #%s %s (%s)", sev.upper(), alert_id, a["title"], a["score"])
        if sev in ("high", "critical"):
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
                        self.db.add_action_unique(alert_id, new_act, str(target))
            except Exception:  # noqa: BLE001
                log.exception("Lỗi khi worker LLM phân tích alert #%s", alert_id)

    def _publish_sensor_health(self):
        """Ghi trạng thái thực tế của từng cảm biến và hàng đợi vào SQLite status."""
        self.db.set_status("heartbeat", time.time())
        self.db.set_status("state", "running" if self.running else "stopped")
        self.db.set_status("dropped_events", self.dropped_events)
        self.db.set_status("agent.queue_size", self.q.qsize())
        self.db.set_status("agent.pid", os.getpid())
        self.db.set_status("agent.last_error", self.last_error)

        if self._fw is not None:
            fw_health = self._fw.get_health()
            fw_health["exclude_dirs"] = self.exclude_dirs
            self.db.set_status("sensor.file_watcher", json.dumps(fw_health, ensure_ascii=False))
        if self._pm is not None:
            self.db.set_status("sensor.process_monitor", json.dumps(self._pm.get_health(), ensure_ascii=False))
        if self._usb is not None:
            self.db.set_status("sensor.usb_monitor", json.dumps(self._usb.get_health(), ensure_ascii=False))

    def _heartbeat(self):
        """Ghi nhịp tim ở luồng riêng để không bị vòng lặp chính làm trễ."""
        while self.running and not self._stop_event.is_set():
            try:
                self._publish_sensor_health()
            except Exception:  # noqa: BLE001
                log.exception("Lỗi ghi heartbeat")
            self._stop_event.wait(5)

    def _process_loop(self, pm):
        """Quét tiến trình ở luồng riêng."""
        while self.running and not self._stop_event.is_set():
            try:
                pm.poll()
            except Exception as exc:  # noqa: BLE001
                self.last_error = f"process_monitor: {exc}"
                log.exception("Lỗi quét tiến trình")
            self._stop_event.wait(self.cfg["process_poll_sec"])

    # ---------- vòng lặp chính ----------
    def run(self):
        from .sensors.file_watcher import FileWatcher
        from .sensors.process_monitor import ProcessMonitor
        from .sensors.usb_monitor import USBMonitor

        fw, usb, pm = FileWatcher(self.emit), USBMonitor(), ProcessMonitor(self.cfg, self.emit)
        self._fw, self._usb, self._pm = fw, usb, pm
        fw.start()
        for d in self.cfg["watch_dirs"]:
            if fw.add(d, "fs"):
                log.info("Theo dõi thư mục: %s", d)
            else:
                log.warning("Không thể theo dõi thư mục %s (%s)", d, fw.last_error)
        for mp in usb.initial():
            fw.add(mp, "usb")
        actions.recover_quarantine_vault(self.cfg["quarantine_dir"])
        actions.recover_interrupted_actions(self.db)
        db_ok, db_msg = self.db._connection.integrity_check()
        if not db_ok:
            log.error("Cảnh báo kiểm tra toàn vẹn SQLite khi khởi động: %s", db_msg)
        self.running = True
        self._stop_event.clear()
        try:
            self._publish_sensor_health()
        except Exception:  # noqa: BLE001
            pass
        hb_thread = threading.Thread(target=self._heartbeat, daemon=True)
        pm_thread = threading.Thread(target=self._process_loop, args=(pm,), daemon=True)
        llm_thread = threading.Thread(target=self._llm_worker_loop, daemon=True)
        hb_thread.start()
        pm_thread.start()
        llm_thread.start()
        from shared.paths import get_agent_stop_signal_path
        stop_signal_path = get_agent_stop_signal_path()
        t_usb = t_act = 0.0
        log.info("Agent đang chạy. LLM: %s", "bật" if self.llm else "tắt")
        try:
            while self.running and not self._stop_event.is_set():
                if stop_signal_path.exists():
                    log.info("Nhận tín hiệu dừng an toàn từ Desktop UI.")
                    break
                try:
                    self.handle(self.q.get(timeout=1))
                except queue.Empty:
                    pass
                except Exception as exc:  # noqa: BLE001
                    self.last_error = f"event_handler: {exc}"
                    log.exception("Lỗi khi xử lý sự kiện")
                now = time.time()
                if now - t_usb >= self.cfg["usb_poll_sec"]:
                    t_usb = now
                    try:
                        new, gone = usb.poll()
                        for mp in new:
                            fw.add(mp, "usb")
                            self.emit({"kind": "usb_inserted", "path": mp})
                            log.warning("Phát hiện USB: %s", mp)
                        for mp in gone:
                            fw.remove(mp)
                            self.emit({"kind": "usb_removed", "path": mp})
                            log.info("Đã ngắt kết nối USB: %s", mp)
                    except Exception as exc:  # noqa: BLE001
                        self.last_error = f"usb_monitor: {exc}"
                        log.exception("Lỗi cảm biến USB (Agent vẫn tiếp tục chạy)")
                if now - t_act >= 2 and not self._stop_event.is_set():
                    t_act = now
                    try:
                        with self._busy_lock:
                            actions.run_approved(self.db, self.cfg)
                    except Exception:  # noqa: BLE001
                        log.exception("Lỗi thực thi hàng đợi hành động được duyệt")
        finally:
            self.running = False
            self._stop_event.set()
            fw.stop()
            for th in (hb_thread, pm_thread, llm_thread):
                th.join(timeout=1.5)
            try:
                self.db.set_status("state", "stopped")
            except Exception:  # noqa: BLE001
                pass
            try:
                self.db.close_all()
            except Exception:  # noqa: BLE001
                pass
