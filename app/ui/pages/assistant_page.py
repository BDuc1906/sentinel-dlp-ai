"""AssistantPage: Trợ lý an ninh AI cục bộ kết nối mô hình Qwen qua Ollama."""
import json
from PySide6.QtCore import Qt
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

from app.services.agent_tools import AgentTools
from app.services.database_service import DatabaseService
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


class AssistantPage(QWidget):
    def __init__(self, db_service: DatabaseService, parent=None):
        super().__init__(parent)
        self.db = db_service
        self.agent_tools = AgentTools(self.db)
        self.worker = None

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

        lbl_icon = QLabel("🤖")
        lbl_icon.setStyleSheet("font-size: 24px;")
        h_layout.addWidget(lbl_icon)

        title_box = QVBoxLayout()
        lbl_h1 = QLabel("TRỢ LÝ AN NINH AI CỤC BỘ (QWEN 3.5: 4B VIA OLLAMA)")
        lbl_h1.setStyleSheet(f"font-size: 14px; font-weight: 700; color: {TEXT_PRIMARY};")
        lbl_h2 = QLabel("100% Phân tích cục bộ trên máy tính | Không gửi log hay dữ liệu cá nhân lên Cloud")
        lbl_h2.setStyleSheet(f"font-size: 11px; color: {ACCENT};")
        title_box.addWidget(lbl_h1)
        title_box.addWidget(lbl_h2)
        h_layout.addLayout(title_box)

        h_layout.addStretch()
        self.badge_status = StatusBadge("SẴN SÀNG", "safe")
        h_layout.addWidget(self.badge_status)

        layout.addWidget(header)

        # 2. Quick Prompt Chips
        chip_layout = QHBoxLayout()
        chip_layout.setSpacing(8)

        chips = [
            ("🔍 Giải thích cảnh báo mới nhất", self._ask_latest_alert),
            ("⚠️ Shannon Entropy & Ransomware?", self._ask_entropy),
            ("🛡️ Hướng dẫn cấu hình an toàn", self._ask_config_advice),
            ("📊 Tóm tắt rủi ro hiện tại", self._ask_summary),
        ]

        for text, handler in chips:
            btn = QPushButton(text)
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

        # 4. Progress / Thinking Indicator
        self.progress = QProgressBar()
        self.progress.setFixedHeight(4)
        self.progress.setRange(0, 0) # Infinite spinner
        self.progress.setVisible(False)
        layout.addWidget(self.progress)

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

        self.btn_send = QPushButton("Gửi câu hỏi")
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
            "👋 Xin chào! Tôi là Trợ lý An ninh AI Cục bộ của hệ thống DLP Sentinel. "
            "Tôi hoạt động hoàn toàn offline trên máy tính thông qua mô hình Qwen, sẵn sàng hỗ trợ bạn "
            "phân tích các cảnh báo, giải thích hành vi đáng ngờ và tư vấn phương án xử lý."
        )

    def _append_user_msg(self, text: str):
        html = f"""
        <div style="margin-bottom: 14px; text-align: right;">
            <span style="background-color: #1E3A8A; color: #FFFFFF; padding: 8px 14px; border-radius: 12px; display: inline-block;">
                <b>Bạn:</b> {text}
            </span>
        </div>
        """
        self.chat_display.append(html)

    def _append_ai_msg(self, text: str):
        formatted = text.replace("\n", "<br>")
        html = f"""
        <div style="margin-bottom: 16px;">
            <div style="background-color: #172337; border: 1px solid #2A3A52; border-left: 3px solid #22D3EE; color: #E5EDF7; padding: 12px 16px; border-radius: 8px;">
                <b style="color: #22D3EE;">🤖 Trợ lý AI:</b><br><br>
                {formatted}
            </div>
        </div>
        """
        self.chat_display.append(html)

    def _append_system_msg(self, text: str):
        html = f"""
        <div style="margin-bottom: 14px; color: #93A4BA; font-style: italic;">
            {text}
        </div>
        """
        self.chat_display.append(html)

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

        self.progress.setVisible(True)
        self.btn_send.setEnabled(False)
        self.badge_status.set_badge("ĐANG SUY LUẬN...", "warning")

        self.worker = AIWorker(prompt=prompt, agent_tools=self.agent_tools)
        self.worker.tool_called.connect(self._on_tool_called)
        self.worker.response_ready.connect(self._on_ai_response)
        self.worker.error.connect(self._on_ai_error)
        self.worker.start()

    def _on_tool_called(self, tool_name: str, args: dict):
        args_str = ", ".join(f"{k}={v}" for k, v in args.items()) if args else ""
        self._append_system_msg(f"🛠️ <b>Vòng lặp Agent:</b> Đang gọi công cụ <code>{tool_name}({args_str})</code>...")

    def _on_ai_response(self, answer: str, tools_used: list):
        self.progress.setVisible(False)
        self.btn_send.setEnabled(True)
        self.badge_status.set_badge("SẴN SÀNG", "safe")

        provenance = ""
        if tools_used:
            tool_names = ", ".join(f"<code>{t['name']}</code>" for t in tools_used)
            provenance = (
                f"<div style='margin-top: 8px; padding-top: 6px; border-top: 1px dashed #2A3A52; color: #34D399; font-size: 11px;'>"
                f"✅ <i>Dữ liệu đã được kiểm chứng qua công cụ cục bộ: {tool_names}</i>"
                f"</div>"
            )

        formatted = answer.replace("\n", "<br>")
        html = f"""
        <div style="margin-bottom: 16px;">
            <div style="background-color: #172337; border: 1px solid #2A3A52; border-left: 3px solid #22D3EE; color: #E5EDF7; padding: 12px 16px; border-radius: 8px;">
                <b style="color: #22D3EE;">🤖 Trợ lý AI (Qwen):</b><br><br>
                {formatted}
                {provenance}
            </div>
        </div>
        """
        self.chat_display.append(html)

    def _on_ai_error(self, err: str):
        self.progress.setVisible(False)
        self.btn_send.setEnabled(True)
        self.badge_status.set_badge("LỖI KẾT NỐI", "danger")
        self._append_system_msg(f"⚠️ {err}")

    # --- Prompt Handlers ---
    def _ask_latest_alert(self):
        alerts = self.db.list_alerts(limit=1)
        if not alerts:
            self._append_system_msg("Hiện tại hệ thống chưa ghi nhận cảnh báo nào.")
            return
        a = alerts[0]
        prompt = (
            f"Hãy phân tích cảnh báo bảo mật sau đây và đề xuất biện pháp xử lý:\n"
            f"- Mã luật: {a.get('rule')}\n"
            f"- Tiêu đề: {a.get('title')}\n"
            f"- Mức độ: {a.get('severity')} (Điểm rủi ro: {a.get('score')}/100)\n"
            f"- Tệp/Đối tượng: {a.get('path')}\n"
            f"- Tiến trình liên quan: {a.get('process')} (PID: {a.get('pid')})\n"
            f"- Chi tiết kỹ thuật: {a.get('details')}\n"
            f"Hãy giải thích ngắn gọn, súc tích bằng tiếng Việt vì sao hành vi này nguy hiểm và người dùng nên làm gì."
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
