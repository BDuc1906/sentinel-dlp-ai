"""ai.llm.ollama_client: Kết nối Ollama cục bộ hỗ trợ Streaming NDJSON, keep_alive và chẩn đoán CPU/GPU runtime."""
import json
import threading
import time
from typing import Any, Callable, Dict, List, Optional
import urllib.error
import urllib.request


class OllamaClient:
    """Client HTTP nhẹ cho Ollama `/api/chat`, `/api/tags`, `/api/ps`, `/api/show`."""

    def __init__(
        self,
        base_url: str = "http://localhost:11434",
        model: str = "qwen3.5:4b",
        timeout_sec: float = 60.0,
        keep_alive: str = "10m",
        num_ctx: int = 2048,
        num_predict: int = 512,
    ):
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout_sec = float(timeout_sec)
        self.keep_alive = keep_alive
        self.num_ctx = int(num_ctx)
        self.num_predict = int(num_predict)

    def chat_stream(
        self,
        messages: List[Dict[str, Any]],
        tools: Optional[List[Dict[str, Any]]] = None,
        on_token: Optional[Callable[[str], None]] = None,
        cancel_event: Optional[threading.Event] = None,
        temperature: float = 0.2,
        think: Optional[bool] = False,
    ) -> Dict[str, Any]:
        """Gọi `/api/chat` ở chế độ streaming để hiển thị token tức thời và đo TTFT / Load / Gen latency."""
        t_start = time.perf_counter()
        first_token_ms: Optional[float] = None

        payload: Dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "stream": True,
            "keep_alive": self.keep_alive,
            "options": {
                "temperature": temperature,
                "num_ctx": self.num_ctx,
                "num_predict": self.num_predict,
            },
        }
        if think is not None:
            payload["think"] = think
        if tools:
            payload["tools"] = tools

        def _open_stream(pl: Dict[str, Any]):
            req = urllib.request.Request(
                f"{self.base_url}/api/chat",
                data=json.dumps(pl).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            return urllib.request.urlopen(req, timeout=self.timeout_sec)

        content_parts: List[str] = []
        tool_calls: List[Dict[str, Any]] = []
        last_chunk: Dict[str, Any] = {}

        try:
            resp_ctx = _open_stream(payload)
        except urllib.error.HTTPError as exc:
            if exc.code == 400 and "think" in payload:
                payload.pop("think", None)
                resp_ctx = _open_stream(payload)
            else:
                raise

        with resp_ctx as resp:
            if resp.status != 200:
                raise RuntimeError(f"Ollama trả về mã HTTP {resp.status}")
            for raw_line in resp:
                if cancel_event is not None and cancel_event.is_set():
                    break
                line = raw_line.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                chunk = json.loads(line)
                last_chunk = chunk
                msg = chunk.get("message") or {}
                delta = msg.get("content") or ""
                if delta:
                    if first_token_ms is None:
                        first_token_ms = (time.perf_counter() - t_start) * 1000.0
                    content_parts.append(delta)
                    if on_token is not None:
                        on_token(delta)
                if msg.get("tool_calls"):
                    tool_calls.extend(msg["tool_calls"])
                if chunk.get("done"):
                    break

        total_ms = (time.perf_counter() - t_start) * 1000.0
        load_ms = round(float(last_chunk.get("load_duration", 0) or 0) / 1e6, 1)
        eval_ms = round(float(last_chunk.get("eval_duration", 0) or 0) / 1e6, 1)
        eval_count = int(last_chunk.get("eval_count", 0) or 0)
        tps = round((eval_count / (eval_ms / 1000.0)), 1) if eval_ms > 0 and eval_count > 0 else 0.0

        return {
            "message": {
                "role": "assistant",
                "content": "".join(content_parts),
                "tool_calls": tool_calls,
            },
            "metrics": {
                "model": self.model,
                "total_ms": round(total_ms, 1),
                "ttft_ms": round(first_token_ms, 1) if first_token_ms is not None else round(total_ms, 1),
                "load_duration_ms": load_ms,
                "eval_duration_ms": eval_ms,
                "eval_count": eval_count,
                "tokens_per_sec": tps,
            },
        }

    def inspect_runtime(self) -> Dict[str, Any]:
        """Kiểm tra trạng thái nạp model (/api/ps) để biết CPU/GPU offload và thông số mô hình."""
        info: Dict[str, Any] = {
            "model": self.model,
            "loaded": False,
            "processor": "unknown",
            "vram_bytes": 0,
            "ram_bytes": 0,
        }
        try:
            req = urllib.request.Request(f"{self.base_url}/api/ps", headers={"User-Agent": "Sentinel-DLP/1.0"})
            with urllib.request.urlopen(req, timeout=2.0) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            for m in data.get("models", []):
                name = str(m.get("name", ""))
                if name.lower() == self.model.lower() or name.lower().startswith(self.model.split(":")[0].lower() + ":"):
                    size = int(m.get("size", 0) or 0)
                    vram = int(m.get("size_vram", 0) or 0)
                    if size > 0:
                        gpu_pct = int(round((vram / size) * 100))
                        proc_label = "100% GPU" if gpu_pct >= 98 else ("100% CPU" if gpu_pct == 0 else f"{gpu_pct}% GPU / {100 - gpu_pct}% CPU")
                    else:
                        proc_label = "Loaded"
                    info.update({
                        "loaded": True,
                        "processor": proc_label,
                        "vram_bytes": vram,
                        "ram_bytes": max(0, size - vram),
                    })
                    break
        except Exception:
            pass
        return info
