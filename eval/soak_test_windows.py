"""Soak Test độ ổn định dài hạn cho Windows (rò rỉ RAM, handle/FD, dropped events, SQLite WAL & integrity).

Chạy nhanh (smoke 5s): python -m eval.soak_test_windows --duration-sec 5
Chạy soak 30 phút:     python -m eval.soak_test_windows --duration-minutes 30
"""
import argparse
import json
import os
from pathlib import Path
import sys
import tempfile
import time

import psutil

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agent.agent import Agent
from agent.config import load_config


def run_soak_test(duration_sec: float = 5.0, interval_sec: float = 0.05) -> dict:
    proc = psutil.Process(os.getpid())
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        cfg = json.loads(json.dumps(load_config()))
        db_path = tmp / "soak.db"
        cfg["db_path"] = str(db_path)
        cfg["log_file"] = str(tmp / "soak.log")
        cfg["quarantine_dir"] = str(tmp / "vault")
        cfg["watch_dirs"] = [str(tmp / "watch")]
        cfg["exclude_dirs"] = []
        cfg["settle_sec"] = 0.0
        cfg["notify_desktop"] = False
        (tmp / "watch").mkdir(parents=True, exist_ok=True)
        (tmp / "vault").mkdir(parents=True, exist_ok=True)

        static_doc = tmp / "watch" / "stable_report.csv"
        static_doc.write_text("ho_ten,cccd,sdt\nAn,001203004567,0901234567\n", encoding="utf-8")

        agent = Agent(cfg, use_llm=False)
        try:
            start_rss_mb = round(proc.memory_info().rss / (1024 * 1024), 2)
            start_handles = proc.num_handles() if hasattr(proc, "num_handles") else 0

            t0 = time.perf_counter()
            iterations = 0
            while (time.perf_counter() - t0) < duration_sec:
                iterations += 1
                kind = "process_net" if iterations % 3 == 0 else "file_modified"
                if kind == "file_modified":
                    agent.last_seen.pop(("file_modified", str(static_doc)), None)
                agent.handle({
                    "ts": time.time(),
                    "kind": kind,
                    "path": str(static_doc) if kind == "file_modified" else "",
                    "dest_ip": "93.184.216.34",
                    "process": {"name": "python.exe", "pid": os.getpid()},
                })
                if interval_sec > 0:
                    time.sleep(interval_sec)

            elapsed_s = max(0.1, time.perf_counter() - t0)
            end_rss_mb = round(proc.memory_info().rss / (1024 * 1024), 2)
            end_handles = proc.num_handles() if hasattr(proc, "num_handles") else 0
            rss_delta_mb = round(end_rss_mb - start_rss_mb, 2)
            slope_mb_per_min = round(rss_delta_mb / (elapsed_s / 60.0), 2)

            integrity_ok, integrity_detail = agent.db._connection.integrity_check()
            wal_path = Path(str(db_path) + "-wal")
            wal_size_kb = round(wal_path.stat().st_size / 1024.0, 2) if wal_path.exists() else 0.0
            total_events = agent.db.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]

            return {
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                "duration_sec": round(elapsed_s, 2),
                "iterations": iterations,
                "events_persisted": total_events,
                "dropped_events": agent.dropped_events,
                "file_cache_hits": agent._file_cache_hits,
                "start_rss_mb": start_rss_mb,
                "end_rss_mb": end_rss_mb,
                "rss_delta_mb": rss_delta_mb,
                "rss_slope_mb_per_min": slope_mb_per_min,
                "start_handles": start_handles,
                "end_handles": end_handles,
                "handle_delta": end_handles - start_handles,
                "wal_size_kb": wal_size_kb,
                "sqlite_integrity_ok": integrity_ok,
                "sqlite_integrity_detail": integrity_detail,
                "passed": bool(integrity_ok and agent.dropped_events == 0 and rss_delta_mb < 35.0),
            }
        finally:
            agent.db.close_all()


def main() -> int:
    parser = argparse.ArgumentParser(description="Windows Soak Test for Sentinel DLP AI")
    parser.add_argument("--duration-sec", type=float, default=None)
    parser.add_argument("--duration-minutes", type=float, default=None)
    args = parser.parse_args()

    dur = 5.0
    if args.duration_minutes is not None:
        dur = max(1.0, args.duration_minutes * 60.0)
    elif args.duration_sec is not None:
        dur = max(1.0, args.duration_sec)

    res = run_soak_test(duration_sec=dur)
    out_dir = ROOT / "data" / "eval"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "soak_test_report.json").write_text(json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")

    md = "\n".join([
        "# BÁO CÁO KIỂM THỬ ỔN ĐỊNH DÀI HẠN (WINDOWS SOAK TEST)",
        "",
        f"- **Thời điểm:** {res['timestamp']} | **Thời lượng thực đo:** `{res['duration_sec']}s`",
        f"- **Vòng lặp xử lý:** `{res['iterations']}` | **Sự kiện lưu SQLite:** `{res['events_persisted']}` | **Bị rơi (dropped):** `{res['dropped_events']}`",
        f"- **File Cache Hits:** `{res['file_cache_hits']}`",
        f"- **RAM RSS:** `{res['start_rss_mb']} MB -> {res['end_rss_mb']} MB` (Biến thiên: `{res['rss_delta_mb']:+.2f} MB`, Tốc độ trôi: `{res['rss_slope_mb_per_min']:+.2f} MB/phút`)",
        f"- **Windows Handles:** `{res['start_handles']} -> {res['end_handles']}` (Delta: `{res['handle_delta']:+d}`)",
        f"- **SQLite WAL Size:** `{res['wal_size_kb']} KB` | **Integrity Check:** `{'OK' if res['sqlite_integrity_ok'] else 'FAIL'}`",
        f"- **Kết luận:** **{'PASS' if res['passed'] else 'FAIL'}**",
    ])
    (out_dir / "soak_test_report.md").write_text(md, encoding="utf-8")
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
