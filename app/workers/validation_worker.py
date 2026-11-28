"""ValidationWorker: QThread worker điều phối việc thực thi Bộ kiểm định khoa học Validated MVP.
Chạy trong luồng nền bất đồng bộ để đảm bảo giao diện Desktop PySide6 luôn mượt mà.
"""
from typing import Any, Dict
from PySide6.QtCore import QThread, Signal


class ValidationWorker(QThread):
    """Worker chạy kiểm định thực nghiệm 5 trụ cột Validated MVP trong tiến trình nền."""
    progress = Signal(int, str)
    finished = Signal(dict)
    error = Signal(str)

    def run(self):
        try:
            from eval.validate_mvp import MVPValidator

            def progress_cb(pct: int, msg: str):
                self.progress.emit(pct, msg)

            validator = MVPValidator(progress_callback=progress_cb)
            results = validator.run_all()
            self.finished.emit(results)
        except Exception as e:
            self.error.emit(str(e))
