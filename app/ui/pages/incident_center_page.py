"""IncidentCenterPage: Trung tâm xử lý sự cố an ninh & Phê duyệt hành động (Human-in-the-Loop v2.1).
Hỗ trợ tìm kiếm thời gian thực, lọc đa tiêu chí (Trạng thái & Mức độ rủi ro), sắp xếp cột và phân tích chi tiết.
"""
import json
import time
from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QComboBox,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from app.services.database_service import DatabaseService
from app.theme.palette import (
    ACCENT,
    BG_SURFACE,
    BORDER,
    CRITICAL,
    PRIMARY,
    SUCCESS,
    TEXT_MUTED,
    TEXT_PRIMARY,
    TEXT_SECONDARY,
    WARNING,
)
from app.ui.components.empty_state import EmptyStateWidget
from app.ui.components.status_badge import StatusBadge
from app.ui.components.toast import ToastNotification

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


class IncidentCenterPage(QWidget):
    def __init__(self, db_service: DatabaseService, parent=None):
        super().__init__(parent)
        self.db = db_service
        self.current_alert_id = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(14)

        # 1. Top Section: Hàng đợi phê duyệt Human-in-the-Loop
        hitl_card = QFrame()
        hitl_card.setObjectName("Card")
        hitl_card.setStyleSheet(f"QFrame#Card {{ background-color: {BG_SURFACE}; border: 1px solid {BORDER}; border-left: 4px solid {ACCENT}; border-radius: 8px; }}")
        hitl_layout = QVBoxLayout(hitl_card)
        hitl_layout.setContentsMargins(16, 10, 16, 10)
        hitl_layout.setSpacing(6)

        lbl_hitl = QLabel("⚡ HÀNG ĐỢI PHÊ DUYỆT HÀNH ĐỘNG CAN THIỆP (HUMAN-IN-THE-LOOP)")
        lbl_hitl.setStyleSheet(f"font-size: 12px; font-weight: 700; color: {ACCENT};")
        hitl_layout.addWidget(lbl_hitl)

        self.table_pending = QTableWidget()
        self.table_pending.setFixedHeight(110)
        self.table_pending.setColumnCount(6)
        self.table_pending.setHorizontalHeaderLabels([
            "ID", "Thời gian", "Hành động đề xuất", "Đối tượng tác động", "Sự cố liên quan", "Phê duyệt"
        ])
        self.table_pending.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.table_pending.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.table_pending.horizontalHeader().setSectionResizeMode(2, QHeaderView.Interactive)
        self.table_pending.horizontalHeader().setSectionResizeMode(3, QHeaderView.Stretch)
        self.table_pending.horizontalHeader().setSectionResizeMode(4, QHeaderView.Interactive)
        self.table_pending.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeToContents)
        self.table_pending.setColumnWidth(2, 210)
        self.table_pending.setColumnWidth(4, 180)
        self.table_pending.verticalHeader().setVisible(False)
        self.table_pending.setAlternatingRowColors(True)
        self.table_pending.setEditTriggers(QTableWidget.NoEditTriggers)

        hitl_layout.addWidget(self.table_pending)
        layout.addWidget(hitl_card)

        # 2. Main Area: Danh sách sự cố & Chi tiết (Splitter)
        splitter = QSplitter(Qt.Horizontal)

        # Left: Alerts Table & Search / Filters
        left_card = QFrame()
        left_card.setObjectName("Card")
        left_card.setStyleSheet(f"QFrame#Card {{ background-color: {BG_SURFACE}; border: 1px solid {BORDER}; border-radius: 8px; }}")
        left_layout = QVBoxLayout(left_card)
        left_layout.setContentsMargins(14, 12, 14, 12)
        left_layout.setSpacing(8)

        # Title & Count
        lbl_list = QLabel("DANH SÁCH SỰ CỐ AN NINH (INCIDENT TRIAGE)")
        lbl_list.setStyleSheet(f"font-size: 12px; font-weight: 700; color: {TEXT_PRIMARY};")
        left_layout.addWidget(lbl_list)

        # Search & Filter Controls
        filter_box = QHBoxLayout()
        filter_box.setSpacing(6)

        self.txt_search = QLineEdit()
        self.txt_search.setPlaceholderText("🔍 Tìm theo ID, tệp tin, tiến trình, quy tắc...")
        self.txt_search.setStyleSheet(f"""
            QLineEdit {{
                background-color: #0D1828;
                color: {TEXT_PRIMARY};
                border: 1px solid {BORDER};
                border-radius: 4px;
                padding: 4px 8px;
                font-size: 11px;
            }}
            QLineEdit:focus {{
                border-color: {ACCENT};
            }}
        """)
        self.txt_search.textChanged.connect(self.refresh_alerts)
        filter_box.addWidget(self.txt_search, stretch=5)

        self.cb_severity = QComboBox()
        self.cb_severity.addItem("Tất cả mức", "all")
        self.cb_severity.addItem("Critical", "critical")
        self.cb_severity.addItem("High", "high")
        self.cb_severity.addItem("Medium", "medium")
        self.cb_severity.addItem("Low", "low")
        self.cb_severity.setStyleSheet(f"font-size: 11px; padding: 3px 6px;")
        self.cb_severity.currentIndexChanged.connect(self.refresh_alerts)
        filter_box.addWidget(self.cb_severity, stretch=3)

        self.cb_status = QComboBox()
        self.cb_status.addItem("Tất cả trạng thái", "all")
        self.cb_status.addItem("Chờ xử lý (open)", "open")
        self.cb_status.addItem("Đã xử lý (handled)", "handled")
        self.cb_status.addItem("Bỏ qua", "dismissed")
        self.cb_status.addItem("Báo động giả", "false_positive")
        self.cb_status.setStyleSheet(f"font-size: 11px; padding: 3px 6px;")
        self.cb_status.currentIndexChanged.connect(self.refresh_alerts)
        filter_box.addWidget(self.cb_status, stretch=3)

        left_layout.addLayout(filter_box)

        self.table_alerts = QTableWidget()
        self.table_alerts.setColumnCount(5)
        self.table_alerts.setHorizontalHeaderLabels([
            "ID", "Mức độ", "Điểm", "Luật vi phạm", "Tiêu đề sự cố"
        ])
        self.table_alerts.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.table_alerts.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.table_alerts.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.table_alerts.horizontalHeader().setSectionResizeMode(3, QHeaderView.Interactive)
        self.table_alerts.horizontalHeader().setSectionResizeMode(4, QHeaderView.Stretch)
        self.table_alerts.setColumnWidth(3, 170)
        self.table_alerts.verticalHeader().setVisible(False)
        self.table_alerts.setAlternatingRowColors(True)
        self.table_alerts.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table_alerts.setSelectionBehavior(QTableWidget.SelectRows)
        self.table_alerts.setSortingEnabled(True)
        self.table_alerts.itemSelectionChanged.connect(self._on_alert_selected)

        left_layout.addWidget(self.table_alerts)

        self.empty_alerts = EmptyStateWidget(
            icon="🛡️",
            title="Không có sự cố nào phù hợp",
            description="Không tìm thấy bản ghi nào khớp với điều kiện tìm kiếm hoặc bộ lọc hiện tại.",
        )
        self.empty_alerts.setVisible(False)
        left_layout.addWidget(self.empty_alerts)

        splitter.addWidget(left_card)

        # Right: Detail & Triage Action
        right_card = QFrame()
        right_card.setObjectName("Card")
        right_card.setStyleSheet(f"QFrame#Card {{ background-color: {BG_SURFACE}; border: 1px solid {BORDER}; border-radius: 8px; }}")
        right_layout = QVBoxLayout(right_card)
        right_layout.setContentsMargins(14, 12, 14, 12)
        right_layout.setSpacing(8)

        lbl_det = QLabel("CHI TIẾT SỰ CỐ & PHÂN TÍCH NGỮ CẢNH AI")
        lbl_det.setStyleSheet(f"font-size: 12px; font-weight: 700; color: {TEXT_PRIMARY};")
        right_layout.addWidget(lbl_det)

        self.txt_detail = QTextBrowser()
        self.txt_detail.setStyleSheet(f"background-color: #0D1828; border: 1px solid {BORDER}; border-radius: 6px; padding: 12px; font-size: 11.5px;")
        right_layout.addWidget(self.txt_detail)

        # Action Buttons for current alert
        act_box = QHBoxLayout()
        act_box.setSpacing(8)

        self.btn_mark_handled = QPushButton("✅ Đã xử lý xong")
        self.btn_mark_handled.setStyleSheet("background-color: #065F46; color: #34D399; font-size: 11px; padding: 6px 12px; font-weight: 600;")
        self.btn_mark_handled.clicked.connect(lambda: self._set_alert_status("handled"))

        self.btn_mark_dismiss = QPushButton("Bỏ qua")
        self.btn_mark_dismiss.setStyleSheet(f"background-color: #1E2D43; color: {TEXT_SECONDARY}; font-size: 11px; padding: 6px 12px;")
        self.btn_mark_dismiss.clicked.connect(lambda: self._set_alert_status("dismissed"))

        self.btn_mark_fp = QPushButton("Báo động giả (FP)")
        self.btn_mark_fp.setStyleSheet("background-color: #78350F; color: #FBBF24; font-size: 11px; padding: 6px 12px;")
        self.btn_mark_fp.clicked.connect(lambda: self._set_alert_status("false_positive"))

        act_box.addWidget(self.btn_mark_handled)
        act_box.addWidget(self.btn_mark_dismiss)
        act_box.addWidget(self.btn_mark_fp)
        right_layout.addLayout(act_box)

        splitter.addWidget(right_card)
        splitter.setSizes([520, 480])

        layout.addWidget(splitter)
        self.refresh_all()

    def refresh_all(self):
        self.refresh_pending()
        self.refresh_alerts()

    def refresh_pending(self):
        pending = self.db.list_pending_actions()
        self.table_pending.setRowCount(len(pending))

        for row, act in enumerate(pending):
            aid = str(act.get("id"))
            ts = time.strftime("%H:%M:%S", time.localtime(act.get("timestamp", 0)))
            action_code = act.get("action", "")
            action_vi = ACTION_NAMES_VI.get(action_code, action_code)
            target = act.get("target", "-")
            title = act.get("alert_title") or f"Alert #{act.get('alert_id')}"

            item_id = QTableWidgetItem(aid)
            item_id.setTextAlignment(Qt.AlignCenter)
            item_ts = QTableWidgetItem(ts)
            item_ts.setTextAlignment(Qt.AlignCenter)
            item_act = QTableWidgetItem(action_vi)
            item_tgt = QTableWidgetItem(target)
            item_tgt.setToolTip(target)
            item_title = QTableWidgetItem(title)

            self.table_pending.setItem(row, 0, item_id)
            self.table_pending.setItem(row, 1, item_ts)
            self.table_pending.setItem(row, 2, item_act)
            self.table_pending.setItem(row, 3, item_tgt)
            self.table_pending.setItem(row, 4, item_title)

            # Button container for Approve / Reject
            btn_widget = QWidget()
            btn_l = QHBoxLayout(btn_widget)
            btn_l.setContentsMargins(4, 2, 4, 2)
            btn_l.setSpacing(6)

            btn_ok = QPushButton("Duyệt")
            btn_ok.setCursor(Qt.PointingHandCursor)
            btn_ok.setStyleSheet("background-color: #065F46; color: #34D399; font-size: 11px; padding: 3px 8px; font-weight: 600;")
            btn_ok.clicked.connect(lambda _, a_id=act.get("id"), a_data=act: self._approve_action(a_id, a_data))

            btn_no = QPushButton("Từ chối")
            btn_no.setCursor(Qt.PointingHandCursor)
            btn_no.setStyleSheet("background-color: #7F1D1D; color: #F87171; font-size: 11px; padding: 3px 8px;")
            btn_no.clicked.connect(lambda _, a_id=act.get("id"): self._reject_action(a_id))

            btn_l.addWidget(btn_ok)
            btn_l.addWidget(btn_no)
            self.table_pending.setCellWidget(row, 5, btn_widget)

    def refresh_alerts(self):
        st = self.cb_status.currentData()
        sev = self.cb_severity.currentData()
        kw = self.txt_search.text().strip()

        alerts = self.db.list_alerts(status=st, severity=sev, search_text=kw, limit=150)

        if not alerts:
            self.table_alerts.setVisible(False)
            self.empty_alerts.setVisible(True)
            self.txt_detail.setHtml("<p style='color: #64748B; text-align: center; margin-top: 50px;'>Chọn một sự cố từ danh sách bên trái để xem phân tích chi tiết.</p>")
            return

        self.table_alerts.setSortingEnabled(False)
        self.table_alerts.setVisible(True)
        self.empty_alerts.setVisible(False)
        self.table_alerts.setRowCount(len(alerts))

        for row, a in enumerate(alerts):
            aid = str(a.get("id"))
            sev_str = a.get("severity", "info").upper()
            score = str(a.get("score", 0))
            rule = a.get("rule", "")
            title = a.get("title", "")

            item_id = QTableWidgetItem(aid)
            item_id.setTextAlignment(Qt.AlignCenter)
            badge_sev = StatusBadge(sev_str, sev_str.lower())
            item_score = QTableWidgetItem(f"{score}/100")
            item_score.setTextAlignment(Qt.AlignCenter)
            item_rule = QTableWidgetItem(rule)
            item_title = QTableWidgetItem(title)

            self.table_alerts.setItem(row, 0, item_id)
            self.table_alerts.setCellWidget(row, 1, badge_sev)
            self.table_alerts.setItem(row, 2, item_score)
            self.table_alerts.setItem(row, 3, item_rule)
            self.table_alerts.setItem(row, 4, item_title)

        self.table_alerts.setSortingEnabled(True)

    def _on_alert_selected(self):
        rows = self.table_alerts.selectionModel().selectedRows()
        if not rows:
            return
        row = rows[0].row()
        aid_item = self.table_alerts.item(row, 0)
        if not aid_item:
            return
        aid = int(aid_item.text())
        self.current_alert_id = aid
        a = self.db.get_alert_detail(aid)
        if not a:
            return

        ts_str = time.strftime("%H:%M:%S ngày %d/%m/%Y", time.localtime(a.get("ts", 0)))
        pii = json.loads(a.get("pii") or "{}")
        details = json.loads(a.get("details") or "{}")

        sev_badge_color = "#EF4444" if a.get("severity") in ("critical", "high") else "#F59E0B"

        html = f"""
        <h3 style="color: #22D3EE; margin-bottom: 2px;">Sự cố #{a.get('id')}: {a.get('title')}</h3>
        <p style="color: #93A4BA; margin-top: 0; font-size: 11px;">
            <b>Thời gian:</b> {ts_str} &nbsp;|&nbsp; 
            <b>Mức độ:</b> <span style="color: {sev_badge_color}; font-weight: bold;">{a.get('severity').upper()} ({a.get('score')}/100)</span> &nbsp;|&nbsp; 
            <b>Trạng thái:</b> <span style="color: #38BDF8;">{STATUS_NAMES_VI.get(a.get('status'), a.get('status'))}</span>
        </p>
        <hr style="border: 1px solid #2A3A52;">
        
        <p><b>Quy tắc vi phạm:</b> <code style="background-color: #111C2E; color: #22D3EE; padding: 2px 6px; border-radius: 4px;">{a.get('rule')}</code></p>
        <p><b>Đường dẫn tệp mục tiêu:</b> <span style="color: #FBBF24;">{a.get('path') or 'Không ghi nhận tệp trực tiếp'}</span></p>
        <p><b>Tiến trình liên quan:</b> <b>{a.get('process') or 'Hệ thống'}</b> (PID: {a.get('pid') or 'N/A'})</p>
        <p><b>Hành động hệ thống đề xuất:</b> <b style="color: #38BDF8;">{ACTION_NAMES_VI.get(a.get('suggested_action'), a.get('suggested_action'))}</b></p>
        
        <div style="background-color: #172337; border-left: 3px solid #3B82F6; padding: 10px; margin: 10px 0; border-radius: 4px;">
            <b style="color: #38BDF8;">🧠 Giải thích sự cố từ Trợ lý AI (Qwen):</b><br>
            <span style="color: #E5EDF7; line-height: 1.4;">{a.get('explanation') or 'Chưa có phân tích ngữ cảnh từ LLM.'}</span>
        </div>

        <p><b>Dữ liệu nhạy cảm phát hiện (Đã che giấu - Zero Raw PII):</b></p>
        <pre style="background-color: #111C2E; padding: 8px; border-radius: 4px; color: #34D399; font-size: 11px;">{json.dumps(pii, indent=2, ensure_ascii=False)}</pre>

        <p><b>Bằng chứng kỹ thuật (Technical Evidence & Shannon Entropy):</b></p>
        <pre style="background-color: #111C2E; padding: 8px; border-radius: 4px; color: #E5EDF7; font-size: 11px;">{json.dumps(details, indent=2, ensure_ascii=False)}</pre>
        """
        self.txt_detail.setHtml(html)

    def _approve_action(self, action_id: int, action_data: dict = None):
        if action_data:
            from app.ui.dialogs.confirmation_dialog import ActionConfirmDialog
            action_code = action_data.get("action", "")
            action_vi = ACTION_NAMES_VI.get(action_code, action_code)
            target = action_data.get("target", "-")
            dlg = ActionConfirmDialog(action_vi, target, action_data, self)
            if dlg.exec() != ActionConfirmDialog.Accepted:
                return

        res = self.db.approve_action(action_id)
        msg = res.get("msg", "Đã phê duyệt") if isinstance(res, dict) else "Đã phê duyệt"
        is_ok = res.get("ok", True) if isinstance(res, dict) else True

        toast = ToastNotification(
            self.window(),
            "Phê duyệt hành động",
            msg,
            "success" if is_ok else "warning"
        )
        toast.show_toast()

        self.refresh_all()

    def _reject_action(self, action_id: int):
        self.db.reject_action(action_id)
        toast = ToastNotification(self.window(), "Từ chối hành động", f"Đã từ chối hành động can thiệp #{action_id}.", "info")
        toast.show_toast()
        self.refresh_all()

    def _set_alert_status(self, status: str):
        if not self.current_alert_id:
            return
        self.db.update_alert_status(self.current_alert_id, status)
        self.refresh_alerts()
        self._on_alert_selected()
