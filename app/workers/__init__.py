"""app.workers package.
Hỗ trợ lazy loading để không nạp các thư viện nặng (scikit-learn, numpy) khi khởi động ứng dụng.
"""
from typing import Any


def __getattr__(name: str) -> Any:
    if name == "AIWorker":
        from .ai_worker import AIWorker
        return AIWorker
    elif name == "OllamaCheckWorker":
        from .ollama_worker import OllamaCheckWorker
        return OllamaCheckWorker
    elif name == "ScanWorker":
        from .scan_worker import ScanWorker
        return ScanWorker
    elif name == "UEBAWorker":
        from .ueba_worker import UEBAWorker
        return UEBAWorker
    elif name == "ValidationWorker":
        from .validation_worker import ValidationWorker
        return ValidationWorker
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = ["AIWorker", "OllamaCheckWorker", "ScanWorker", "UEBAWorker", "ValidationWorker"]
