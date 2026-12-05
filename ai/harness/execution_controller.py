"""ai.harness.execution_controller: Kiểm soát số vòng lặp (Iteration Limit), Timeout, Retry & Hủy tác vụ."""
import concurrent.futures
import threading
import time
from typing import Any, Callable, Tuple


class ExecutionController:
    """Giới hạn tài nguyên và thời gian thực thi cho AI Agent Loop."""

    def __init__(
        self,
        max_iterations: int = 4,
        llm_timeout_sec: float = 45.0,
        tool_timeout_sec: float = 5.0,
        max_retries: int = 1,
    ):
        self.max_iterations = max(1, int(max_iterations))
        self.llm_timeout_sec = float(llm_timeout_sec)
        self.tool_timeout_sec = float(tool_timeout_sec)
        self.max_retries = max(0, int(max_retries))
        self._cancelled = threading.Event()

    def cancel(self) -> None:
        self._cancelled.set()

    def reset(self) -> None:
        self._cancelled.clear()

    @property
    def is_cancelled(self) -> bool:
        return self._cancelled.is_set()

    def run_tool_with_timeout(self, fn: Callable[..., Any], **kwargs) -> Tuple[bool, Any, float]:
        """Thực thi công cụ trong giới hạn thời gian `tool_timeout_sec`, trả về `(ok, result, elapsed_ms)`."""
        t0 = time.perf_counter()
        pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        fut = pool.submit(fn, **kwargs)
        try:
            res = fut.result(timeout=self.tool_timeout_sec)
            pool.shutdown(wait=False)
            return True, res, round((time.perf_counter() - t0) * 1000.0, 2)
        except concurrent.futures.TimeoutError:
            fut.cancel()
            pool.shutdown(wait=False, cancel_futures=True)
            return (
                False,
                {"error": f"Công cụ vượt quá giới hạn thời gian ({self.tool_timeout_sec}s)"},
                round((time.perf_counter() - t0) * 1000.0, 2),
            )
        except Exception as exc:
            pool.shutdown(wait=False)
            return False, {"error": str(exc)}, round((time.perf_counter() - t0) * 1000.0, 2)
