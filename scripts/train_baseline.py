"""scripts/train_baseline.py: Xây dựng và cập nhật baseline hành vi người dùng cục bộ cho mô hình UEBA."""
import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agent.config import load_config
from agent.db import Database
from agent.ueba import UEBAEngine


def main():
    parser = argparse.ArgumentParser(description="Huấn luyện mô hình UEBA Isolation Forest từ sự kiện thực tế trong SQLite.")
    parser.add_argument("--config", default="config.json", help="Đường dẫn file config.json")
    parser.add_argument("--min-samples", type=int, default=50, help="Số mẫu tối thiểu để huấn luyện")
    args = parser.parse_args()

    cfg = load_config(args.config)
    db = Database(cfg["db_path"])
    events = db.list_events(limit=5000)

    print(f"[*] Tìm thấy {len(events)} sự kiện trong cơ sở dữ liệu: {cfg['db_path']}")
    ueba = UEBAEngine(model_path=cfg.get("ueba_model_path", "data/ueba_model.joblib"))

    ok, msg = ueba.fit_from_events(events)
    if ok:
        print(f"[SUCCESS] {msg}")
        print(f"[*] Mô hình đã được lưu tại: {ueba.model_path}")
    else:
        print(f"[WARNING] {msg}")
        print("[*] Giữ nguyên mô hình baseline ban đầu.")


if __name__ == "__main__":
    main()
