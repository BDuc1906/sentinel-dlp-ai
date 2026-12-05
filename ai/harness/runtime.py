"""ai.harness.runtime: Điều phối thực thi AI Agent qua 8 lớp kiểm soát an toàn của AI Harness."""
from dataclasses import dataclass, field
import json
import time
from typing import Any, Callable, Dict, List, Optional

from .audit_logger import HarnessAuditLogger
from .context_manager import ContextManager
from .execution_controller import ExecutionController
from .input_validator import InputValidator
from .output_validator import OutputValidator
from .policy_engine import PolicyEngine
from .safety_guard import SafetyGuard
from .tool_registry import ToolRegistry


@dataclass
class HarnessRunResult:
    answer: str
    tools_used: List[Dict[str, Any]] = field(default_factory=list)
    proposals: List[Dict[str, Any]] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    metrics: Dict[str, Any] = field(default_factory=dict)
    blocked: bool = False
    cancelled: bool = False


class AIHarnessRuntime:
    """Lớp kiểm soát trung tâm (8 thành phần) bao quanh Local LLM & Controlled AI Tools."""

    def __init__(
        self,
        llm_client: Any,
        tool_registry: ToolRegistry,
        db_service: Any = None,
        system_prompt: str = "",
        protected_dirs: Optional[List[str]] = None,
        max_iterations: int = 4,
        llm_timeout_sec: float = 45.0,
        tool_timeout_sec: float = 5.0,
    ):
        self.llm_client = llm_client
        self.tool_registry = tool_registry
        self.system_prompt = system_prompt
        self.context = ContextManager(max_history_turns=4)
        self.safety_guard = SafetyGuard(protected_dirs=protected_dirs)
        self.policy = PolicyEngine(self.safety_guard)
        self.exec_ctrl = ExecutionController(
            max_iterations=max_iterations,
            llm_timeout_sec=llm_timeout_sec,
            tool_timeout_sec=tool_timeout_sec,
        )
        self.audit = HarnessAuditLogger(db_service=db_service)

    def cancel(self) -> None:
        self.exec_ctrl.cancel()

    def run_turn_loop(
        self,
        prompt: str,
        on_token: Optional[Callable[[str], None]] = None,
        on_tool: Optional[Callable[[str, dict], None]] = None,
        include_history: bool = True,
    ) -> HarnessRunResult:
        t_start = time.perf_counter()
        self.exec_ctrl.reset()

        # 1. Input Validation & Prompt Injection Guard
        val = InputValidator.validate_prompt(prompt)
        if not val.ok:
            self.audit.log(
                action="ai_policy_block",
                target="prompt_input",
                status="blocked",
                detail={"flags": val.flags, "reason": val.reason},
            )
            return HarnessRunResult(
                answer=val.reason,
                warnings=val.flags,
                blocked=True,
                metrics={"total_ms": round((time.perf_counter() - t_start) * 1000.0, 1)},
            )

        self.audit.log(
            action="ai_request",
            target="local_llm",
            status="started",
            detail={"prompt_preview": val.sanitized_prompt[:200], "flags": val.flags},
        )

        # 2. Context Manager (lịch sử giới hạn + prompt tinh gọn)
        messages = self.context.build_messages(
            self.system_prompt,
            val.sanitized_prompt,
            include_history=include_history,
        )
        tools_schema = self.tool_registry.get_schemas()
        tools_used: List[Dict[str, Any]] = []
        proposals: List[Dict[str, Any]] = []
        all_warnings: List[str] = list(val.flags)
        last_llm_metrics: Dict[str, Any] = {}
        final_answer = ""

        # 3. Execution Controller Loop (Tool calling nhiều lượt có giới hạn vòng)
        for turn in range(self.exec_ctrl.max_iterations):
            if self.exec_ctrl.is_cancelled:
                return HarnessRunResult(
                    answer=final_answer or "Đã dừng sinh câu trả lời theo yêu cầu.",
                    tools_used=tools_used,
                    proposals=proposals,
                    cancelled=True,
                    metrics=last_llm_metrics,
                )

            allow_tools_this_turn = tools_schema if (tools_schema and turn < self.exec_ctrl.max_iterations - 1) else None
            res = self.llm_client.chat_stream(
                messages=messages,
                tools=allow_tools_this_turn,
                on_token=on_token if not allow_tools_this_turn else None,
                cancel_event=self.exec_ctrl._cancelled,
            )
            last_llm_metrics = res.get("metrics", {})
            msg = res.get("message", {})
            tool_calls = msg.get("tool_calls") or []

            if not tool_calls:
                raw_content = msg.get("content", "")
                # Nếu turn trước đã truyền allow_tools nên chưa stream token, đẩy delta 1 lần nếu có callback
                if allow_tools_this_turn and on_token is not None and raw_content:
                    on_token(raw_content)
                final_answer = raw_content
                break

            messages.append(msg)
            for tc in tool_calls:
                if self.exec_ctrl.is_cancelled:
                    break
                fn = tc.get("function", {})
                name = str(fn.get("name", ""))
                args = fn.get("arguments", {})
                if isinstance(args, str):
                    try:
                        args = json.loads(args)
                    except Exception:
                        args = {}

                # 4. Policy Engine + Tool Registry + Safety Guard
                decision = self.policy.authorize_tool(name, args)
                if not decision.allowed or not self.tool_registry.is_registered(name):
                    self.audit.log(
                        action="ai_policy_block",
                        target=name,
                        status="denied",
                        detail={"reason": decision.reason, "args": args},
                    )
                    all_warnings.append(decision.reason)
                    messages.append({
                        "role": "tool",
                        "content": json.dumps({"error": decision.reason}, ensure_ascii=False),
                    })
                    continue

                if on_tool is not None:
                    on_tool(name, decision.clean_args)

                handler = self.tool_registry.get_handler(name)
                ok, tool_res, elapsed_ms = self.exec_ctrl.run_tool_with_timeout(handler, **decision.clean_args)
                tools_used.append({
                    "name": name,
                    "args": decision.clean_args,
                    "mode": decision.mode,
                    "elapsed_ms": elapsed_ms,
                    "ok": ok,
                })
                if decision.mode == "proposal_hitl" and isinstance(tool_res, dict) and tool_res.get("proposal_created"):
                    proposals.append(tool_res)

                self.audit.log(
                    action="ai_tool_call",
                    target=name,
                    status="ok" if ok else "failed",
                    detail={"args": decision.clean_args, "mode": decision.mode, "elapsed_ms": elapsed_ms},
                )

                # Cô lập dữ liệu tool khỏi chỉ thị & che PII
                isolated_payload = ContextManager.wrap_untrusted_data(name, tool_res)
                messages.append({"role": "tool", "content": isolated_payload})
        else:
            # Nếu vẫn chưa kết thúc sau max_iterations, ép trả lời tổng hợp cuối (streaming)
            if not self.exec_ctrl.is_cancelled and not final_answer:
                res = self.llm_client.chat_stream(
                    messages=messages,
                    tools=None,
                    on_token=on_token,
                    cancel_event=self.exec_ctrl._cancelled,
                )
                last_llm_metrics = res.get("metrics", {})
                final_answer = res.get("message", {}).get("content", "")

        # 5. Output Validation (zero raw PII & no fake execution claims)
        out_val = OutputValidator.validate_text_response(final_answer, executed_destructive_actions=False)
        all_warnings.extend(out_val.warnings)

        total_wall_ms = round((time.perf_counter() - t_start) * 1000.0, 1)
        merged_metrics = dict(last_llm_metrics)
        merged_metrics["orchestration_total_ms"] = total_wall_ms

        if out_val.text and not self.exec_ctrl.is_cancelled:
            self.context.add_turn(val.sanitized_prompt, out_val.text)

        self.audit.log(
            action="ai_response",
            target=getattr(self.llm_client, "model", "local_llm"),
            status="cancelled" if self.exec_ctrl.is_cancelled else "ok",
            detail={
                "tools_count": len(tools_used),
                "proposals_count": len(proposals),
                "warnings": all_warnings,
                "total_ms": total_wall_ms,
            },
        )

        return HarnessRunResult(
            answer=out_val.text,
            tools_used=tools_used,
            proposals=proposals,
            warnings=all_warnings,
            metrics=merged_metrics,
            cancelled=self.exec_ctrl.is_cancelled,
        )
