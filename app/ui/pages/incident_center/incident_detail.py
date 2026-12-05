"""Thành phần chi tiết sự cố và giải thích ngữ cảnh AI (Incident Detail & Triage)."""
import json
import time
from typing import Any, Dict, Optional

from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QTextBrowser,
    QVBoxLayout,
)

from app.theme.palette import BG_SURFACE, BORDER, TEXT_PRIMARY, TEXT_SECONDARY

ACTION_NAMES_VI = {
    "quarantine": "Cách ly tệp vào Vault an toàn",
    "block_process": "Dừng tiến trình nghi ngờ (Kill Process)",
    "ask_user": "Yêu cầu người dùng xác nhận",
    "notify": "Chỉ phát cảnh báo",
}

STATUS_NAMES_VI = {
    "open": "Chờ xử lý (Mới)",
    "handled": "Đã xử lý an toàn",
    "dismissed": "Đã bỏ qua",
    "false_positive": "Báo động giả (False Positive)",
}


class IncidentDetailWidget(QFrame):
    """Khung hiển thị chi tiết hồ sơ sự cố, bằng chứng kỹ thuật và phân tích từ LLM."""

    status_changed = Signal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("Card")
        self.setStyleSheet(
            f"QFrame#Card {{ background-color: {BG_SURFACE}; border: 1px solid {BORDER}; border-radius: 8px; }}"
        )
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(8)

        lbl_det = QLabel("CHI TIẾT SỰ CỐ & PHÂN TÍCH NGỮ CẢNH AI")
        lbl_det.setStyleSheet(f"font-size: 12px; font-weight: 700; color: {TEXT_PRIMARY};")
        layout.addWidget(lbl_det)

        self.txt_detail = QTextBrowser()
        self.txt_detail.setStyleSheet(
            f"background-color: #0D1828; border: 1px solid {BORDER}; border-radius: 6px; padding: 12px; font-size: 11.5px;"
        )
        layout.addWidget(self.txt_detail)

        # Thanh nút hành động nhanh
        act_box = QHBoxLayout()
        act_box.setSpacing(8)

        self.btn_mark_handled = QPushButton("Đã xử lý xong")
        from app.theme.icons import get_icon
        self.btn_mark_handled.setIcon(get_icon("check-circle", color="#34D399", size=15))
        self.btn_mark_handled.setStyleSheet(
            "background-color: #065F46; color: #34D399; font-size: 11px; padding: 6px 12px; font-weight: 600;"
        )
        self.btn_mark_handled.clicked.connect(lambda: self.status_changed.emit("handled"))

        self.btn_mark_dismiss = QPushButton("Bỏ qua")
        self.btn_mark_dismiss.setStyleSheet(
            f"background-color: #1E2D43; color: {TEXT_SECONDARY}; font-size: 11px; padding: 6px 12px;"
        )
        self.btn_mark_dismiss.clicked.connect(lambda: self.status_changed.emit("dismissed"))

        self.btn_mark_fp = QPushButton("Báo động giả (FP)")
        self.btn_mark_fp.setStyleSheet(
            "background-color: #78350F; color: #FBBF24; font-size: 11px; padding: 6px 12px;"
        )
        self.btn_mark_fp.clicked.connect(lambda: self.status_changed.emit("false_positive"))

        act_box.addWidget(self.btn_mark_handled)
        act_box.addWidget(self.btn_mark_dismiss)
        act_box.addWidget(self.btn_mark_fp)
        layout.addLayout(act_box)

        self.show_placeholder()

    def show_placeholder(self):
        self.txt_detail.setHtml(
            "<p style='color: #64748B; text-align: center; margin-top: 50px;'>Chọn một sự cố từ danh sách bên trái để xem phân tích chi tiết.</p>"
        )

    def display_alert(self, a: Dict[str, Any]):
        ts_str = time.strftime("%H:%M:%S ngày %d/%m/%Y", time.localtime(a.get("ts", 0)))
        try:
            pii = json.loads(a.get("pii") or "{}")
        except Exception:
            pii = {}
        try:
            details = json.loads(a.get("details") or "{}")
        except Exception:
            details = {}

        sev_badge_color = "#EF4444" if a.get("severity") in ("critical", "high") else ("#F59E0B" if a.get("severity") == "medium" else "#38BDF8")
        reasons = details.get("reasons") or []
        confidence = details.get("confidence")
        tier_bd = details.get("tier_breakdown") or {}
        reasons_html = "".join(f"<li>{r}</li>" for r in reasons) if reasons else "<li>Phát hiện theo quy tắc tiêu chuẩn.</li>"
        conf_str = f"{int(float(confidence) * 100)}%" if confidence is not None else "N/A"

        html = f"""
        <h3 style="color: #22D3EE; margin-bottom: 2px;">Sự cố #{a.get('id')}: {a.get('title')}</h3>
        <p style="color: #93A4BA; margin-top: 0; font-size: 11px;">
            <b>Thời gian:</b> {ts_str} &nbsp;|&nbsp; 
            <b>Mức độ:</b> <span style="color: {sev_badge_color}; font-weight: bold;">{str(a.get('severity', '')).upper()} ({a.get('score', 0)}/100)</span> &nbsp;|&nbsp; 
            <b>Độ tin cậy:</b> <span style="color: #34D399;">{conf_str}</span> &nbsp;|&nbsp;
            <b>Trạng thái:</b> <span style="color: #38BDF8;">{STATUS_NAMES_VI.get(a.get('status'), a.get('status'))}</span>
        </p>
        <hr style="border: 1px solid #2A3A52;">
        
        <p><b>Quy tắc vi phạm:</b> <code style="background-color: #111C2E; color: #22D3EE; padding: 2px 6px; border-radius: 4px;">{a.get('rule')}</code></p>
        <p><b>Đường dẫn tệp mục tiêu:</b> <span style="color: #FBBF24;">{a.get('path') or 'Không ghi nhận tệp trực tiếp'}</span></p>
        <p><b>Tiến trình liên quan:</b> <b>{a.get('process') or 'Hệ thống'}</b> (PID: {a.get('pid') or 'N/A'})</p>
        <p><b>Hành động hệ thống đề xuất:</b> <b style="color: #38BDF8;">{ACTION_NAMES_VI.get(a.get('suggested_action'), a.get('suggested_action'))}</b></p>

        <div style="background-color: #111C2E; border-left: 3px solid #F59E0B; padding: 8px 12px; margin: 8px 0; border-radius: 4px;">
            <b style="color: #FBBF24;">Lý do tạo cảnh báo & Phân tích 3 tầng (UEBA Score: {tier_bd.get('tier2_ueba_score', 'N/A')}):</b>
            <ul style="margin: 4px 0 0 18px; color: #E5EDF7;">{reasons_html}</ul>
        </div>
        
        <div style="background-color: #172337; border-left: 3px solid #3B82F6; padding: 10px; margin: 10px 0; border-radius: 4px;">
            <b style="color: #38BDF8;">Phân tích sự cố từ Trợ lý AI (Qwen Local):</b><br>
            <span style="color: #E5EDF7; line-height: 1.4;">{a.get('explanation') or 'Chưa có phân tích ngữ cảnh từ LLM.'}</span>
        </div>

        <p><b>Dữ liệu nhạy cảm phát hiện (Đã che giấu - Zero Raw PII):</b></p>
        <pre style="background-color: #111C2E; padding: 8px; border-radius: 4px; color: #34D399; font-size: 11px;">{json.dumps(pii, indent=2, ensure_ascii=False)}</pre>

        <p><b>Bằng chứng kỹ thuật (Technical Evidence & Shannon Entropy):</b></p>
        <pre style="background-color: #111C2E; padding: 8px; border-radius: 4px; color: #E5EDF7; font-size: 11px;">{json.dumps(details, indent=2, ensure_ascii=False)}</pre>
        """
        self.txt_detail.setHtml(html)
