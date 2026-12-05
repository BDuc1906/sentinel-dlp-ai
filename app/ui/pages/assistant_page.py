"""AssistantPage: Trợ lý an ninh AI cục bộ kết nối mô hình Qwen qua Ollama (Streaming + AI Harness)."""
import html
from PySide6.QtCore import QSize, Qt, QTimer, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from ai.agent import SecurityAgentOrchestrator
from ai.harness.context_manager import ContextManager
from app.controllers.agent_controller import AgentController
from app.services.agent_tools import AgentTools
from app.services.database_service import DatabaseService
from app.services.settings_service import SettingsService
from app.theme.icons import COLOR_ACTIVE, COLOR_WARNING, get_icon, get_pixmap
from app.theme.palette import (
    ACCENT,
    BG_MAIN,
    BG_SURFACE,
    BORDER,
    PRIMARY,
    TEXT_MUTED,
    TEXT_PRIMARY,
    TEXT_SECONDARY,
)
from app.ui.components.status_badge import StatusBadge
from app.workers.ai_worker import AIWorker
from app.workers.ollama_worker import OllamaCheckWorker, OllamaSetupWorker


class AssistantPage(QWidget):
    def __init__(self, db_service: DatabaseService, parent=None):
        super().__init__(parent)
        self.db = db_service
        self.agent_tools = AgentTools(self.db)
        self.worker = None
        self._check_worker = None
        self._setup_worker = None
        self._orchestrator = None
        self._target_model = "qwen3.5:4b"
        self._ollama_url = "http://localhost:11434"
        self._timeout_sec = 60.0
        self._messages_html = []
        self._streaming_buffer = ""
        self._is_streaming = False

        self._stream_timer = QTimer(self)
        self._stream_timer.setSingleShot(True)
        self._stream_timer.setInterval(45)
        self._stream_timer.timeout.connect(self._flush_streaming_preview)

        self._reload_ai_config(update_banner=False)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(14)

        # 1. Header Banner
        header = QFrame()
        header.setObjectName("Card")
        header.setStyleSheet(f"QFrame#Card {{ background-color: {BG_SURFACE}; border: 1px solid {BORDER}; border-radius: 8px; }}")
        h_layout = QHBoxLayout(header)
        h_layout.setContentsMargins(18, 12, 18, 12)
        h_layout.setSpacing(12)

        lbl_icon = QLabel()
        lbl_icon.setPixmap(get_pixmap("bot", color=COLOR_ACTIVE, size=24))
        lbl_icon.setFixedSize(28, 28)
        lbl_icon.setAlignment(Qt.AlignCenter)
        h_layout.addWidget(lbl_icon)

        title_box = QVBoxLayout()
        self.lbl_h1 = QLabel(f"TRỢ LÝ AN NINH AI CỤC BỘ ({self._target_model.upper()} VIA OLLAMA)")
        self.lbl_h1.setStyleSheet(f"font-size: 14px; font-weight: 700; color: {TEXT_PRIMARY};")
        lbl_h2 = QLabel("100% Phân tích cục bộ qua AI Harness (Allowlist + Zero Raw PII + HITL) | Streaming")
        lbl_h2.setStyleSheet(f"font-size: 11px; color: {ACCENT};")
        title_box.addWidget(self.lbl_h1)
        title_box.addWidget(lbl_h2)
        h_layout.addLayout(title_box)

        h_layout.addStretch()
        self.badge_status = StatusBadge("SẴN SÀNG", "safe")
        h_layout.addWidget(self.badge_status)

        layout.addWidget(header)

        # 1.5. Local AI Setup Banner (Ẩn khi Ollama & Qwen sẵn sàng)
        self.setup_banner = QFrame()
        self.setup_banner.setStyleSheet(
            f"QFrame {{ background-color: #172337; border: 1px solid {BORDER}; "
            "border-left: 3px solid #F59E0B; border-radius: 8px; }}"
        )
        sb_layout = QHBoxLayout(self.setup_banner)
        sb_layout.setContentsMargins(14, 10, 14, 10)
        sb_layout.setSpacing(12)

        sb_icon = QLabel()
        sb_icon.setPixmap(get_pixmap("alert-triangle", color=COLOR_WARNING, size=20))
        sb_icon.setFixedSize(24, 24)
        sb_icon.setAlignment(Qt.AlignCenter)
        sb_layout.addWidget(sb_icon)

        sb_text = QVBoxLayout()
        sb_text.setSpacing(2)
        self.lbl_setup_title = QLabel("Đang kiểm tra môi trường Ollama Local AI...")
        self.lbl_setup_title.setStyleSheet(f"font-size: 12px; font-weight: 700; color: {TEXT_PRIMARY}; border: none;")
        self.lbl_setup_desc = QLabel(
            "Bảo vệ tệp, USB và UEBA vẫn hoạt động bình thường. Cài Ollama để bật phân tích AI cục bộ."
        )
        self.lbl_setup_desc.setStyleSheet(f"font-size: 11px; color: {TEXT_SECONDARY}; border: none;")
        self.lbl_setup_desc.setWordWrap(True)
        sb_text.addWidget(self.lbl_setup_title)
        sb_text.addWidget(self.lbl_setup_desc)
        sb_layout.addLayout(sb_text, 1)

        self.btn_download_ollama = QPushButton("Tải Ollama")
        self.btn_download_ollama.setIcon(get_icon("download", color="#FFFFFF", size=14))
        self.btn_download_ollama.setCursor(Qt.PointingHandCursor)
        self.btn_download_ollama.setStyleSheet(
            f"QPushButton {{ background-color: {PRIMARY}; color: #FFFFFF; border-radius: 6px; padding: 6px 12px; font-size: 11px; font-weight: 600; }}"
            "QPushButton:hover { background-color: #2563EB; }"
        )
        self.btn_download_ollama.clicked.connect(
            lambda: QDesktopServices.openUrl(QUrl("https://ollama.com/download/windows"))
        )

        self.btn_start_ollama = QPushButton("Bật dịch vụ Ollama")
        self.btn_start_ollama.setIcon(get_icon("play", color="#FFFFFF", size=14))
        self.btn_start_ollama.setCursor(Qt.PointingHandCursor)
        self.btn_start_ollama.setStyleSheet(
            "QPushButton { background-color: #059669; color: #FFFFFF; border-radius: 6px; padding: 6px 12px; font-size: 11px; font-weight: 600; }"
            "QPushButton:hover { background-color: #047857; }"
        )
        self.btn_start_ollama.clicked.connect(lambda: self._run_ollama_setup("start_service"))

        self.btn_pull_model = QPushButton("Tải mô hình qwen3.5:4b")
        self.btn_pull_model.setIcon(get_icon("download", color="#FFFFFF", size=14))
        self.btn_pull_model.setCursor(Qt.PointingHandCursor)
        self.btn_pull_model.setStyleSheet(
            "QPushButton { background-color: #0284C7; color: #FFFFFF; border-radius: 6px; padding: 6px 12px; font-size: 11px; font-weight: 600; }"
            "QPushButton:hover { background-color: #0369A1; }"
        )
        self.btn_pull_model.clicked.connect(lambda: self._run_ollama_setup("pull_model"))

        self.btn_recheck_ollama = QPushButton("Kiểm tra lại")
        self.btn_recheck_ollama.setIcon(get_icon("refresh-cw", size=14))
        self.btn_recheck_ollama.setCursor(Qt.PointingHandCursor)
        self.btn_recheck_ollama.setStyleSheet(
            f"QPushButton {{ background-color: #1E2D43; color: {TEXT_PRIMARY}; border: 1px solid {BORDER}; border-radius: 6px; padding: 6px 10px; font-size: 11px; }}"
            "QPushButton:hover { background-color: #2A3A52; }"
        )
        self.btn_recheck_ollama.clicked.connect(self.check_ollama_environment)

        sb_layout.addWidget(self.btn_download_ollama)
        sb_layout.addWidget(self.btn_start_ollama)
        sb_layout.addWidget(self.btn_pull_model)
        sb_layout.addWidget(self.btn_recheck_ollama)
        self.setup_banner.setVisible(False)
        layout.addWidget(self.setup_banner)

        # 2. Quick Prompt Chips
        chip_layout = QHBoxLayout()
        chip_layout.setSpacing(8)

        chips = [
            ("Giải thích cảnh báo mới nhất", "search", self._ask_latest_alert),
            ("Shannon Entropy & Ransomware?", "alert-triangle", self._ask_entropy),
            ("Hướng dẫn cấu hình an toàn", "shield-check", self._ask_config_advice),
            ("Tóm tắt rủi ro hiện tại", "reports", self._ask_summary),
        ]

        for text, icon_name, handler in chips:
            btn = QPushButton(text)
            btn.setIcon(get_icon(icon_name, size=14))
            btn.setIconSize(QSize(14, 14))
            btn.setCursor(Qt.PointingHandCursor)
            btn.setStyleSheet(f"""
                QPushButton {{
                    background-color: #172337;
                    border: 1px solid {BORDER};
                    border-radius: 14px;
                    padding: 5px 12px;
                    font-size: 11px;
                    color: {TEXT_SECONDARY};
                }}
                QPushButton:hover {{
                    border-color: {PRIMARY};
                    color: {TEXT_PRIMARY};
                    background-color: #1E2D43;
                }}
            """)
            btn.clicked.connect(handler)
            chip_layout.addWidget(btn)

        chip_layout.addStretch()
        layout.addLayout(chip_layout)

        # 3. Chat Display Area
        self.chat_display = QTextBrowser()
        self.chat_display.setStyleSheet(f"""
            QTextBrowser {{
                background-color: #0D1828;
                border: 1px solid {BORDER};
                border-radius: 8px;
                padding: 16px;
                font-size: 13px;
                color: {TEXT_PRIMARY};
                line-height: 1.5;
            }}
        """)
        self.chat_display.setOpenExternalLinks(False)
        layout.addWidget(self.chat_display)

        # 4. Progress / Thinking Indicator + Metrics Footer
        self.progress = QProgressBar()
        self.progress.setFixedHeight(4)
        self.progress.setRange(0, 0) # Infinite spinner
        self.progress.setVisible(False)
        layout.addWidget(self.progress)

        self.lbl_metrics = QLabel(
            f"Mô hình: {self._target_model} | Chế độ: Streaming | Lịch sử giữ tối đa 4 lượt gần nhất"
        )
        self.lbl_metrics.setStyleSheet(f"font-size: 11px; color: {TEXT_MUTED};")
        layout.addWidget(self.lbl_metrics)

        # 5. Input Area
        input_frame = QFrame()
        input_frame.setStyleSheet(f"background-color: {BG_SURFACE}; border: 1px solid {BORDER}; border-radius: 8px; padding: 4px;")
        input_layout = QHBoxLayout(input_frame)
        input_layout.setContentsMargins(8, 4, 8, 4)
        input_layout.setSpacing(8)

        self.txt_input = QLineEdit()
        self.txt_input.setPlaceholderText("Hỏi trợ lý AI về an ninh dữ liệu, giải thích sự cố hoặc tư vấn chính sách...")
        self.txt_input.setStyleSheet("border: none; background-color: transparent; font-size: 13px;")
        self.txt_input.returnPressed.connect(self._send_message)
        input_layout.addWidget(self.txt_input)

        self.btn_stop = QPushButton("Dừng")
        self.btn_stop.setCursor(Qt.PointingHandCursor)
        self.btn_stop.setVisible(False)
        self.btn_stop.setStyleSheet(
            "QPushButton { background-color: #991B1B; color: #FFFFFF; font-weight: 700; "
            "padding: 7px 14px; border-radius: 6px; }"
            "QPushButton:hover { background-color: #DC2626; }"
        )
        self.btn_stop.clicked.connect(self._stop_generation)
        input_layout.addWidget(self.btn_stop)

        self.btn_clear = QPushButton("Xóa chat")
        self.btn_clear.setCursor(Qt.PointingHandCursor)
        self.btn_clear.setStyleSheet(
            f"QPushButton {{ background-color: #1E2D43; color: {TEXT_SECONDARY}; font-weight: 600; "
            f"padding: 7px 12px; border-radius: 6px; border: 1px solid {BORDER}; }}"
            f"QPushButton:hover {{ color: {TEXT_PRIMARY}; border-color: {PRIMARY}; }}"
        )
        self.btn_clear.clicked.connect(self._clear_chat)
        input_layout.addWidget(self.btn_clear)

        self.btn_send = QPushButton("Gửi câu hỏi")
        self.btn_send.setIcon(get_icon("zap", color="#FFFFFF", size=14))
        self.btn_send.setIconSize(QSize(14, 14))
        self.btn_send.setCursor(Qt.PointingHandCursor)
        self.btn_send.setStyleSheet(f"""
            QPushButton {{
                background-color: {PRIMARY};
                color: #FFFFFF;
                font-weight: 700;
                padding: 7px 18px;
                border-radius: 6px;
            }}
            QPushButton:hover {{
                background-color: #2563EB;
            }}
        """)
        self.btn_send.clicked.connect(self._send_message)
        input_layout.addWidget(self.btn_send)

        layout.addWidget(input_frame)

        self._append_system_msg(
            "Xin chào! Tôi là Trợ lý An ninh AI Cục bộ của hệ thống DLP Sentinel. "
            "Tôi hoạt động hoàn toàn offline trên máy tính thông qua AI Harness và mô hình Qwen (Streaming), "
            "sẵn sàng điều tra cảnh báo, tóm tắt sức khỏe cảm biến và đề xuất xử lý chờ bạn phê duyệt."
        )

    def _reload_ai_config(self, update_banner: bool = True) -> None:
        try:
            cfg = SettingsService().get_config()
            o = cfg.get("ollama", {})
            self._ollama_url = str(cfg.get("ollama_url") or o.get("url") or "http://localhost:11434").rstrip("/")
            self._target_model = str(cfg.get("ollama_model") or o.get("model") or "qwen3.5:4b")
            self._timeout_sec = float(o.get("timeout_sec") or 60.0)
        except Exception:
            pass
        if update_banner and hasattr(self, "lbl_h1"):
            self.lbl_h1.setText(f"TRỢ LÝ AN NINH AI CỤC BỘ ({self._target_model.upper()} VIA OLLAMA)")

    def _ensure_orchestrator(self) -> SecurityAgentOrchestrator:
        self._reload_ai_config()
        protected = []
        db_p = getattr(self.db, "db_path", None)
        if db_p:
            protected.append(str(getattr(db_p, "parent", db_p)))
        q_dir = getattr(self.db, "quarantine_dir", None)
        if q_dir:
            protected.append(str(q_dir))

        if self._orchestrator is None:
            self._orchestrator = SecurityAgentOrchestrator(
                agent_tools=self.agent_tools,
                db_service=self.db,
                model=self._target_model,
                base_url=self._ollama_url,
                timeout_sec=self._timeout_sec,
                max_iterations=4,
                protected_dirs=protected,
            )
        else:
            self._orchestrator.llm_client.model = self._target_model
            self._orchestrator.llm_client.base_url = self._ollama_url
            self._orchestrator.llm_client.timeout_sec = self._timeout_sec
        return self._orchestrator

    def _render_chat(self, streaming_preview: str = "") -> None:
        parts = list(self._messages_html)
        if streaming_preview:
            safe_preview = html.escape(streaming_preview).replace("\n", "<br>")
            parts.append(
                "<div style='margin-bottom: 16px;'>"
                "<div style='background-color: #172337; border: 1px solid #2A3A52; "
                "border-left: 3px solid #F59E0B; color: #E5EDF7; padding: 12px 16px; border-radius: 8px;'>"
                f"<b style='color: #22D3EE;'>Trợ lý AI ({html.escape(self._target_model)}) — đang trả lời:</b><br><br>"
                f"{safe_preview}<span style='color:#F59E0B;'>&#9612;</span>"
                "</div></div>"
            )
        doc_html = (
            "<html><body style='font-family: Segoe UI, sans-serif; font-size: 13px; color: #E5EDF7;'>"
            + "".join(parts)
            + "</body></html>"
        )
        self.chat_display.setHtml(doc_html)
        sb = self.chat_display.verticalScrollBar()
        if sb is not None:
            sb.setValue(sb.maximum())

    def _append_user_msg(self, text: str):
        safe = html.escape(ContextManager.redact_raw_pii(text)).replace("\n", "<br>")
        block = f"""
        <div style="margin-bottom: 14px; text-align: right;">
            <span style="background-color: #1E3A8A; color: #FFFFFF; padding: 8px 14px; border-radius: 12px; display: inline-block;">
                <b>Bạn:</b> {safe}
            </span>
        </div>
        """
        self._messages_html.append(block)
        self._render_chat()

    def _append_ai_msg(self, text: str):
        safe = html.escape(text).replace("\n", "<br>")
        block = f"""
        <div style="margin-bottom: 16px;">
            <div style="background-color: #172337; border: 1px solid #2A3A52; border-left: 3px solid #22D3EE; color: #E5EDF7; padding: 12px 16px; border-radius: 8px;">
                <b style="color: #22D3EE;">Trợ lý AI:</b><br><br>
                {safe}
            </div>
        </div>
        """
        self._messages_html.append(block)
        self._render_chat()

    def _append_system_msg(self, text: str):
        # Cho phép tag HTML nhẹ nội bộ (<b>, <code>) cho thông báo công cụ đã sanitize
        block = f"""
        <div style="margin-bottom: 14px; color: #93A4BA; font-style: italic;">
            {text}
        </div>
        """
        self._messages_html.append(block)
        self._render_chat()

    def _clear_chat(self):
        if self.worker and self.worker.isRunning():
            return
        self._messages_html.clear()
        self._streaming_buffer = ""
        if self._orchestrator is not None:
            self._orchestrator.clear_history()
        self._append_system_msg("Đã làm mới lịch sử hội thoại AI cục bộ.")

    def _stop_generation(self):
        if self.worker and self.worker.isRunning():
            self.worker.cancel()
            self.badge_status.set_badge("ĐANG DỪNG...", "warning")
            self.btn_stop.setEnabled(False)

    def _send_message(self):
        text = self.txt_input.text().strip()
        if not text:
            return
        self.txt_input.clear()
        self._append_user_msg(text)
        self._start_query(text)

    def _start_query(self, prompt: str):
        if self.worker and self.worker.isRunning():
            return

        orch = self._ensure_orchestrator()
        self._streaming_buffer = ""
        self._is_streaming = True
        self.progress.setVisible(True)
        self.btn_send.setEnabled(False)
        self.btn_clear.setEnabled(False)
        self.btn_stop.setVisible(True)
        self.btn_stop.setEnabled(True)
        self.badge_status.set_badge("ĐANG SUY LUẬN...", "warning")
        self.lbl_metrics.setText(f"Đang gửi tới {self._target_model} (Streaming)...")

        self.worker = AIWorker(
            prompt=prompt,
            agent_tools=self.agent_tools,
            model=self._target_model,
            base_url=self._ollama_url,
            timeout_sec=self._timeout_sec,
            orchestrator=orch,
            max_turns=4,
        )
        self.worker.token_received.connect(self._on_token_received)
        self.worker.tool_called.connect(self._on_tool_called)
        self.worker.metrics_ready.connect(self._on_metrics_ready)
        self.worker.proposals_ready.connect(self._on_proposals_ready)
        self.worker.response_ready.connect(self._on_ai_response)
        self.worker.error.connect(self._on_ai_error)
        self.worker.start()

    def _on_token_received(self, delta: str):
        self._streaming_buffer += delta
        if not self._stream_timer.isActive():
            self._stream_timer.start()

    def _flush_streaming_preview(self):
        if self._is_streaming and self._streaming_buffer:
            self._render_chat(streaming_preview=self._streaming_buffer)

    def _on_tool_called(self, tool_name: str, args: dict):
        safe_args = html.escape(", ".join(f"{k}={v}" for k, v in args.items())) if args else ""
        self._append_system_msg(
            f"<b>AI Harness Tool:</b> Đang truy vấn công cụ an toàn <code>{html.escape(tool_name)}({safe_args})</code>..."
        )

    def _on_metrics_ready(self, metrics: dict):
        model = metrics.get("model", self._target_model)
        ttft = metrics.get("ttft_ms", 0)
        total = metrics.get("orchestration_total_ms") or metrics.get("total_ms", 0)
        tps = metrics.get("tokens_per_sec", 0)
        proc = metrics.get("processor", "unknown")
        load_ms = metrics.get("load_duration_ms", 0)
        note = f"Model: {model} | {proc} | TTFT: {ttft} ms | Tổng: {total} ms | Tốc độ: {tps} tok/s"
        if load_ms and float(load_ms) > 2500:
            note += f" (Load model: {load_ms} ms)"
        if "100% CPU" in str(proc):
            note += " | Cảnh báo: đang chạy hoàn toàn bằng CPU"
        self.lbl_metrics.setText(note)

    def _on_proposals_ready(self, proposals: list):
        for p in proposals:
            aid = p.get("alert_id")
            act = html.escape(str(p.get("action", "")))
            act_id = p.get("action_id")
            self._append_system_msg(
                f"<b>[YÊU CẦU DUYỆT HITL]</b> AI đã tạo đề xuất <code>{act}</code> "
                f"(#{act_id}) cho cảnh báo #{aid} ở trạng thái <b>CHỜ PHÊ DUYỆT</b>. "
                f"Vui lòng kiểm tra và xác nhận tại tab <b>Trung tâm sự cố</b>."
            )

    def _on_ai_response(self, answer: str, tools_used: list):
        self._is_streaming = False
        self._stream_timer.stop()
        self._streaming_buffer = ""
        self.progress.setVisible(False)
        self.btn_send.setEnabled(True)
        self.btn_clear.setEnabled(True)
        self.btn_stop.setVisible(False)
        self.badge_status.set_badge("SẴN SÀNG", "safe")

        provenance = ""
        if tools_used:
            tool_names = ", ".join(f"<code>{html.escape(str(t['name']))}</code>" for t in tools_used)
            provenance = (
                f"<div style='margin-top: 8px; padding-top: 6px; border-top: 1px dashed #2A3A52; color: #34D399; font-size: 11px;'>"
                f"<i>Dữ liệu đã được kiểm chứng qua AI Harness Tools: {tool_names}</i>"
                f"</div>"
            )

        formatted = html.escape(answer).replace("\n", "<br>")
        block = f"""
        <div style="margin-bottom: 16px;">
            <div style="background-color: #172337; border: 1px solid #2A3A52; border-left: 3px solid #22D3EE; color: #E5EDF7; padding: 12px 16px; border-radius: 8px;">
                <b style="color: #22D3EE;">Trợ lý AI ({html.escape(self._target_model)}):</b><br><br>
                {formatted}
                {provenance}
            </div>
        </div>
        """
        self._messages_html.append(block)
        self._render_chat()

    def _on_ai_error(self, err: str):
        self._is_streaming = False
        self._stream_timer.stop()
        self._streaming_buffer = ""
        self.progress.setVisible(False)
        self.btn_send.setEnabled(True)
        self.btn_clear.setEnabled(True)
        self.btn_stop.setVisible(False)
        self.badge_status.set_badge("LỖI KẾT NỐI", "danger")
        self.lbl_metrics.setText(f"Lỗi thực thi LLM ({self._target_model})")
        self._append_system_msg(f"Lỗi: {html.escape(err)}")

    # --- Prompt Handlers ---
    def _ask_latest_alert(self):
        alerts = self.db.list_alerts(limit=1)
        if not alerts:
            self._append_system_msg("Hiện tại hệ thống chưa ghi nhận cảnh báo nào.")
            return
        a = alerts[0]
        safe_details = ContextManager.redact_raw_pii(str(a.get("details") or "{}"))
        prompt = (
            f"Hãy dùng công cụ investigate_incident(alert_id={a.get('id')}) để phân tích cảnh báo bảo mật mới nhất:\n"
            f"- Mã cảnh báo: #{a.get('id')} | Luật: {a.get('rule')}\n"
            f"- Tiêu đề: {ContextManager.redact_raw_pii(str(a.get('title') or ''))}\n"
            f"- Mức độ: {a.get('severity')} (Điểm rủi ro: {a.get('score')}/100)\n"
            f"- Tệp/Đối tượng: {ContextManager.redact_raw_pii(str(a.get('path') or ''))}\n"
            f"- Tiến trình: {a.get('process')} (PID: {a.get('pid')})\n"
            f"- Chi tiết: {safe_details}\n"
            f"Giải thích ngắn gọn bằng tiếng Việt lý do rủi ro và đề xuất xử lý an toàn."
        )
        self._append_user_msg("Giải thích cảnh báo bảo mật mới nhất trong hệ thống.")
        self._start_query(prompt)

    def _ask_entropy(self):
        prompt = (
            "Trong giám sát an ninh dữ liệu máy tính (DLP & EDR), tại sao độ hỗn loạn byte "
            "(Shannon Entropy đạt ngưỡng > 7.6 / 8.0) lại là dấu hiệu nhận diện mã hóa tệp bởi Ransomware "
            "hoặc tệp nén che giấu? Hãy phân tích cơ chế này."
        )
        self._append_user_msg("Tại sao độ hỗn loạn byte Shannon Entropy lại liên quan đến Ransomware?")
        self._start_query(prompt)

    def _ask_config_advice(self):
        prompt = (
            "Tôi là người quản trị máy tính cá nhân. Hãy tư vấn cho tôi 4 phương pháp thiết lập chính sách "
            "để bảo vệ các tệp chứa thông tin nhạy cảm (như CCCD, thông tin ngân hàng, API keys) không bị rò rỉ "
            "qua thiết bị USB ngoài hoặc các tiến trình chạy ngầm."
        )
        self._append_user_msg("Tư vấn cấu hình chính sách bảo vệ dữ liệu nhạy cảm an toàn.")
        self._start_query(prompt)

    def _ask_summary(self):
        kpis = self.db.get_kpis()
        prompt = (
            f"Tổng hợp tình hình an ninh hệ thống dựa trên các chỉ số sau:\n"
            f"- Tổng số sự kiện giám sát: {kpis.get('total_events')}\n"
            f"- Cảnh báo mức cao: {kpis.get('high_alerts')}\n"
            f"- Cảnh báo mức trung bình: {kpis.get('medium_alerts')}\n"
            f"- Hành động chờ người dùng duyệt: {kpis.get('pending_actions')}\n"
            f"Hãy nhận định tình trạng chung của hệ thống hiện tại."
        )
        self._append_user_msg("Đánh giá tổng quan tình trạng an ninh của hệ thống.")
        self._start_query(prompt)

    # --- Local AI Environment Inspection & Setup ---
    def check_ollama_environment(self):
        """Kiểm tra trạng thái Ollama/Qwen trong luồng nền khi người dùng mở tab Trợ lý AI."""
        if self._check_worker and self._check_worker.isRunning():
            return
        ctrl = AgentController()
        self._check_worker = OllamaCheckWorker(ctrl, self._ollama_url, self._target_model, self)
        self._check_worker.environment_checked.connect(self.update_ollama_environment)
        self._check_worker.start()

    def update_ollama_environment(self, env: dict):
        """Cập nhật thanh hướng dẫn thiết lập Ollama/Qwen dựa trên kết quả kiểm tra thực tế."""
        state = env.get("state", "not_installed")
        model = env.get("target_model", self._target_model)
        self._target_model = model
        self.btn_pull_model.setText(f"Tải mô hình {model}")

        if state == "ready":
            self.setup_banner.setVisible(False)
            self.badge_status.set_badge("SẴN SÀNG", "safe")
            return

        self.setup_banner.setVisible(True)
        if state == "not_installed":
            self.badge_status.set_badge("CHƯA CÀI OLLAMA", "neutral")
            self.lbl_setup_title.setText("Chưa phát hiện Ollama trên máy tính")
            self.lbl_setup_desc.setText(
                "Các cảm biến bảo vệ DLP & UEBA vẫn chạy 100% ngoại tuyến. "
                "Để bật Trợ lý AI phân tích ngữ cảnh, hãy tải Ollama (cài riêng) rồi nhấn Kiểm tra lại."
            )
            self.btn_download_ollama.setVisible(True)
            self.btn_start_ollama.setVisible(False)
            self.btn_pull_model.setVisible(False)
        elif state == "service_stopped":
            self.badge_status.set_badge("OLLAMA TẠM DỪNG", "warning")
            self.lbl_setup_title.setText("Ollama đã cài đặt nhưng dịch vụ nền chưa chạy")
            self.lbl_setup_desc.setText("Nhấn 'Bật dịch vụ Ollama' để khởi chạy cục bộ trên cổng 11434.")
            self.btn_download_ollama.setVisible(False)
            self.btn_start_ollama.setVisible(True)
            self.btn_pull_model.setVisible(False)
        elif state == "missing_model":
            self.badge_status.set_badge("THIẾU MODEL", "warning")
            self.lbl_setup_title.setText(f"Ollama đang chạy nhưng chưa có mô hình {model}")
            self.lbl_setup_desc.setText(
                f"Bộ cài không nhúng sẵn mô hình nặng. Nhấn 'Tải mô hình {model}' để tải trực tiếp về máy."
            )
            self.btn_download_ollama.setVisible(False)
            self.btn_start_ollama.setVisible(False)
            self.btn_pull_model.setVisible(True)

    def _run_ollama_setup(self, action: str):
        if self._setup_worker and self._setup_worker.isRunning():
            return
        self.progress.setVisible(True)
        self.btn_start_ollama.setEnabled(False)
        self.btn_pull_model.setEnabled(False)
        self.btn_recheck_ollama.setEnabled(False)

        self._setup_worker = OllamaSetupWorker(action=action, model=self._target_model, url=self._ollama_url, parent=self)
        self._setup_worker.progress_line.connect(lambda msg: self.lbl_setup_desc.setText(msg))
        self._setup_worker.finished.connect(self._on_ollama_setup_finished)
        self._setup_worker.start()

    def _on_ollama_setup_finished(self, ok: bool, msg: str):
        self.progress.setVisible(False)
        self.btn_start_ollama.setEnabled(True)
        self.btn_pull_model.setEnabled(True)
        self.btn_recheck_ollama.setEnabled(True)
        self._append_system_msg(msg)
        self.check_ollama_environment()

    def refresh_data(self):
        self.check_ollama_environment()
