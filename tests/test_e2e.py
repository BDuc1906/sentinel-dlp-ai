"""Kiểm thử đầu-cuối: chạy agent thật trên thư mục tạm (không LLM) và kiểm tra cảnh báo."""
import os
import tempfile
import threading
import time
import unittest
import zipfile
from pathlib import Path

from agent.agent import Agent
from agent.config import load_config
from eval.synth import gen_card, gen_cccd, gen_phone, rng


class TestEndToEnd(unittest.TestCase):
    def test_pipeline(self):
        tmp = Path(tempfile.mkdtemp())
        data = tmp / "data"
        watch = data / "watch"        # vùng theo dõi nằm TRONG thư mục data: vẫn phải được giám sát
        watch.mkdir(parents=True)
        cfg = load_config()
        cfg.update(watch_dirs=[str(watch)], db_path=str(data / "a.db"),
                   quarantine_dir=str(data / "q"), log_file=str(data / "a.log"),
                   settle_sec=0.3, notify_desktop=False)
        ag = Agent(cfg, use_llm=False)
        t = threading.Thread(target=ag.run, daemon=True)
        t.start()
        time.sleep(1.5)

        r = rng(3)
        rows = [f"A,{gen_cccd(r)},{gen_phone(r)},{gen_card(r)}" for _ in range(10)]
        csv = watch / "kh.csv"
        csv.write_text("\n".join(rows), encoding="utf-8")
        time.sleep(1.5)
        with zipfile.ZipFile(watch / "kh.zip", "w") as z:
            z.write(csv, "kh.csv")
        time.sleep(1.5)
        for _ in range(5):
            try:
                os.rename(csv, watch / "kh.dat")
                break
            except PermissionError:
                time.sleep(0.5)
        time.sleep(2.5)
        (watch / "ghi_chu.txt").write_text("Không có gì nhạy cảm", encoding="utf-8")
        time.sleep(2.0)
        ag.running = False
        t.join(timeout=5)

        try:
            rules = {a["rule"] for a in ag.db.list_alerts()}
            print("Cảnh báo:", rules)
            self.assertIn("R04_ARCHIVE_SENSITIVE", rules)
            self.assertIn("R06_EXTENSION_DISGUISE", rules)
            alerts = ag.db.list_alerts()
            self.assertTrue(all("ghi_chu" not in (a["path"] or "") for a in alerts))
            for a in alerts:   # không lưu giá trị gốc
                self.assertNotIn(rows[0].split(",")[1], str(a))
        finally:
            ag.db.close_all()


if __name__ == "__main__":
    unittest.main()
