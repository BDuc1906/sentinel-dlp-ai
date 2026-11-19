"""Chạy agent nền:  python run_agent.py [--no-llm] [--check] [--config config.json]"""
import argparse
import logging
import os
import sys
from logging.handlers import RotatingFileHandler
from pathlib import Path

from agent.config import load_config


def setup_logging(path):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    for h in (logging.StreamHandler(sys.stdout),
              RotatingFileHandler(path, maxBytes=2_000_000, backupCount=3, encoding="utf-8")):
        h.setFormatter(fmt)
        root.addHandler(h)


def check(cfg):
    from agent.llm import LLMAnalyzer
    print("Cấu hình:", cfg["_path"])
    for d in cfg["watch_dirs"]:
        print(f"  [{'OK' if os.path.isdir(d) else 'THIẾU'}] thư mục theo dõi: {d}")
    llm = LLMAnalyzer(cfg)
    print(f"  [{'OK' if llm.available() else 'CHƯA CHẠY'}] Ollama {cfg['ollama']['url']} "
          f"(model {cfg['ollama']['model']})")
    print("  Gợi ý: ollama pull", cfg["ollama"]["model"])


def main():
    ap = argparse.ArgumentParser(description="DLP Agent cục bộ")
    ap.add_argument("--config")
    ap.add_argument("--no-llm", action="store_true", help="chỉ dùng luật, không gọi LLM")
    ap.add_argument("--check", action="store_true", help="kiểm tra môi trường rồi thoát")
    args = ap.parse_args()
    cfg = load_config(args.config)
    if args.check:
        return check(cfg)
    setup_logging(cfg["log_file"])
    from agent.agent import Agent
    try:
        Agent(cfg, use_llm=not args.no_llm).run()
    except KeyboardInterrupt:
        logging.getLogger("dlp").info("Đã dừng agent")


if __name__ == "__main__":
    main()
