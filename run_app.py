"""Khởi động ứng dụng Desktop Native Windows PySide6: DLP Sentinel AI."""
import sys
from pathlib import Path

# Đảm bảo đường dẫn import
ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from app.main import run_desktop

if __name__ == "__main__":
    sys.exit(run_desktop(sys.argv))
